// SPDX-License-Identifier: MIT

package falsim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultControlURL is the cluster virtual coordinator endpoint inside a guest VM.
const DefaultControlURL = "http://falsim"

// DefaultTimeout is applied to ordinary control RPCs (Fork has no timeout).
const DefaultTimeout = 30 * time.Second

// MaxRequestBytes mirrors the virtual coordinator's 64 KiB request buffer cap.
const MaxRequestBytes = 64 * 1024

// SimClient talks to `http://falsim/sim/*` and `POST http://falsim/fork` from
// inside a cluster guest VM. Zero third-party dependencies.
type SimClient struct {
	BaseURL  string
	HTTP     *http.Client
	ForkHTTP *http.Client
}

// NewSimClient constructs a guest simulation control client for baseURL
// (defaulting to DefaultControlURL when empty).
func NewSimClient(baseURL string) *SimClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultControlURL
	}
	return &SimClient{
		BaseURL:  strings.TrimRight(baseURL, "/"),
		HTTP:     &http.Client{Timeout: DefaultTimeout},
		ForkHTTP: &http.Client{},
	}
}

// Sim is the default in-guest cluster control client talking to http://falsim.
var Sim = NewSimClient(DefaultControlURL)

// ForkResult is returned to a child branch by Sim.Fork.
type ForkResult struct {
	OK     bool            `json:"ok"`
	Role   string          `json:"role,omitempty"`
	Index  int             `json:"index"`
	Total  int             `json:"total"`
	Branch json.RawMessage `json:"branch"`
	Depth  int             `json:"depth"`
}

// Call invokes `POST /sim/<op>` with a JSON object payload and decodes the response.
func (c *SimClient) Call(op string, payload any) (map[string]any, error) {
	if payload == nil {
		payload = map[string]any{}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	resp, err := c.postJSON("/sim/"+op, raw)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if len(resp) > 0 {
		if err := json.Unmarshal(resp, &out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (c *SimClient) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: DefaultTimeout}
}

func (c *SimClient) forkClient() *http.Client {
	if c.ForkHTTP != nil {
		return c.ForkHTTP
	}
	return &http.Client{}
}

func (c *SimClient) postJSONWith(client *http.Client, path string, body []byte) ([]byte, error) {
	if len(body)+len(path)+256 > MaxRequestBytes {
		return nil, fmt.Errorf("POST %s body (%d bytes) exceeds 64 KiB coordinator request limit", path, len(body))
	}
	resp, err := client.Post(c.BaseURL+path, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("POST %s failed (HTTP %d): %s", path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func (c *SimClient) postJSON(path string, body []byte) ([]byte, error) {
	return c.postJSONWith(c.client(), path, body)
}

// Meta fetches `GET /meta` (this node's identity and cluster peer list).
func (c *SimClient) Meta() (map[string]any, error) {
	resp, err := c.client().Get(c.BaseURL + "/meta")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET /meta failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Signal emits a one-way trace/warmup signal via `POST /signal/<name>`.
func (c *SimClient) Signal(name string, payload any) (map[string]any, error) {
	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
	}
	resp, err := c.postJSON("/signal/"+url.PathEscape(name), body)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if len(resp) > 0 {
		if err := json.Unmarshal(resp, &out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Fork splits the entire cluster into parallel CoW child branches via `POST /fork`.
func (c *SimClient) Fork(branches []any, name string, maxWorkers int) (*ForkResult, error) {
	if len(branches) == 0 {
		return nil, fmt.Errorf("Sim.Fork requires at least one branch")
	}
	req := map[string]any{"branches": branches}
	if name != "" {
		req["name"] = name
	}
	if maxWorkers > 0 {
		req["max_workers"] = maxWorkers
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	resp, err := c.postJSONWith(c.forkClient(), "/fork", raw)
	if err != nil {
		return nil, err
	}
	var out ForkResult
	if err := json.Unmarshal(resp, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Partition isolates node group `a` from `b` (or from all other nodes if `b` is nil).
// An explicitly empty non-nil slice is rejected rather than silently treated as nil.
func (c *SimClient) Partition(a, b []string, symmetric bool) (map[string]any, error) {
	if len(a) == 0 {
		return nil, fmt.Errorf("Partition requires non-empty node group a")
	}
	body := map[string]any{"a": a, "symmetric": symmetric}
	if b != nil {
		if len(b) == 0 {
			return nil, fmt.Errorf("Partition peer group b must be nil (all peers) or non-empty")
		}
		body["b"] = b
	}
	return c.Call("partition", body)
}

// Heal restores network connectivity between `a` and `b` (or all nodes if `a` is nil).
// Explicitly empty non-nil slices are rejected rather than silently clearing all partitions.
func (c *SimClient) Heal(a, b []string) (map[string]any, error) {
	body := map[string]any{}
	if a != nil {
		if len(a) == 0 {
			return nil, fmt.Errorf("Heal group a must be nil (heal all) or non-empty")
		}
		body["a"] = a
	}
	if b != nil {
		if len(b) == 0 {
			return nil, fmt.Errorf("Heal group b must be nil (all peers) or non-empty")
		}
		body["b"] = b
	}
	return c.Call("heal", body)
}

// PartitionZone isolates all nodes in `zone` from all other zones.
func (c *SimClient) PartitionZone(zone string, symmetric bool) (map[string]any, error) {
	return c.Call("partition-zone", map[string]any{"zone": zone, "symmetric": symmetric})
}

// ClogNode delays traffic for `node` for `dur` (mode: "all", "send", or "recv").
func (c *SimClient) ClogNode(node string, dur time.Duration, mode string) (map[string]any, error) {
	if mode == "" {
		mode = "all"
	}
	return c.Call("clog-node", map[string]any{
		"node":        node,
		"duration_ns": dur.Nanoseconds(),
		"mode":        mode,
	})
}

// Unclog clears active packet clogs for `node` (or all nodes when empty).
func (c *SimClient) Unclog(node string) (map[string]any, error) {
	if node == "" {
		return c.Call("unclog", map[string]any{})
	}
	return c.Call("unclog", map[string]any{"node": node})
}

func (c *SimClient) Crash(node string) (map[string]any, error) {
	return c.Call("crash", map[string]any{"node": node})
}

func (c *SimClient) Restart(node string) (map[string]any, error) {
	return c.Call("restart", map[string]any{"node": node})
}

func (c *SimClient) Replace(node string) (map[string]any, error) {
	return c.Call("replace", map[string]any{"node": node})
}

func (c *SimClient) Pause(node string) (map[string]any, error) {
	return c.Call("pause", map[string]any{"node": node})
}

func (c *SimClient) Resume(node string) (map[string]any, error) {
	return c.Call("resume", map[string]any{"node": node})
}

func (c *SimClient) StepClock(node string, delta time.Duration) (map[string]any, error) {
	return c.Call("step-clock", map[string]any{"node": node, "delta_ns": delta.Nanoseconds()})
}

func (c *SimClient) SetClockDrift(node string, driftPPM int) (map[string]any, error) {
	return c.Call("set-clock-drift", map[string]any{"node": node, "drift_ppm": driftPPM})
}

func (c *SimClient) SetDiskFaults(node string, faults map[string]any) (map[string]any, error) {
	return c.Call("set-disk-faults", map[string]any{"node": node, "faults": faults})
}

func (c *SimClient) StallDisk(node string, dur time.Duration) (map[string]any, error) {
	return c.Call("stall-disk", map[string]any{"node": node, "duration_ns": dur.Nanoseconds()})
}

func (c *SimClient) UnstallDisk(node string) (map[string]any, error) {
	return c.Call("unstall-disk", map[string]any{"node": node})
}

func (c *SimClient) SetDiskError(node string, ioErrorPPM uint32, dur time.Duration) (map[string]any, error) {
	return c.Call("set-disk-error", map[string]any{
		"node":         node,
		"io_error_ppm": ioErrorPPM,
		"duration_ns":  dur.Nanoseconds(),
	})
}

func (c *SimClient) SetNemesis(enabled bool) (map[string]any, error) {
	return c.Call("set-nemesis", map[string]any{"enabled": enabled})
}

func (c *SimClient) SetBuggify(enabled bool) (map[string]any, error) {
	return c.Call("set-buggify", map[string]any{"enabled": enabled})
}

func (c *SimClient) Status() (map[string]any, error) {
	return c.Call("status", map[string]any{})
}

func (c *SimClient) Probes() (map[string]any, error) {
	return c.Call("probes", map[string]any{})
}

func (c *SimClient) Signals(sinceSeq uint64) (map[string]any, error) {
	return c.Call("signals", map[string]any{"since_seq": sinceSeq})
}

func (c *SimClient) Cat(node, path string) ([]byte, error) {
	raw, err := json.Marshal(map[string]any{"node": node, "path": path})
	if err != nil {
		return nil, err
	}
	return c.postJSON("/sim/cat", raw)
}

func (c *SimClient) Files(node, path string) (map[string]any, error) {
	return c.Call("files", map[string]any{"node": node, "path": path})
}

func (c *SimClient) DiskStats(node string) (map[string]any, error) {
	return c.Call("disk-stats", map[string]any{"node": node})
}

func (c *SimClient) Report(data any) (map[string]any, error) {
	return c.Call("report", map[string]any{"data": data})
}

// SPDX-License-Identifier: MIT

package falsim

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSimClientControlCalls(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/meta":
			_ = json.NewEncoder(w).Encode(map[string]any{"node": "n1", "ip": "10.0.0.1"})
		case "/fork":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "index": 0, "total": 2, "branch": "a", "depth": 1,
			})
		case "/sim/cat":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("raw\x00bytes"))
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}
	}))
	defer srv.Close()

	client := NewSimClient(srv.URL)
	meta, err := client.Meta()
	if err != nil || meta["node"] != "n1" {
		t.Fatalf("Meta() = %v, %v", meta, err)
	}
	if _, err := client.Signal("ready", map[string]any{"step": 1}); err != nil {
		t.Fatalf("Signal() error: %v", err)
	}
	if _, err := client.StallDisk("db", 25*time.Millisecond); err != nil {
		t.Fatalf("StallDisk() error: %v", err)
	}
	if _, err := client.UnstallDisk("db"); err != nil {
		t.Fatalf("UnstallDisk() error: %v", err)
	}
	if _, err := client.SetDiskError("db", 500_000, 10*time.Millisecond); err != nil {
		t.Fatalf("SetDiskError() error: %v", err)
	}
	raw, err := client.Cat("db", "/etc/hostname")
	if err != nil || string(raw) != "raw\x00bytes" {
		t.Fatalf("Cat() = %q, %v", raw, err)
	}
	if _, err := client.Files("db", "/etc"); err != nil {
		t.Fatalf("Files() error: %v", err)
	}
	forkRes, err := client.Fork([]any{"a", "b"}, "suite", 2)
	if err != nil || !forkRes.OK || forkRes.Total != 2 {
		t.Fatalf("Fork() = %+v, %v", forkRes, err)
	}
	if len(paths) != 8 {
		t.Fatalf("expected 8 requests, got %d: %v", len(paths), paths)
	}
	// Explicit empty non-nil slices must fail instead of silently acting like nil.
	if _, err := client.Partition([]string{"n1"}, []string{}, true); err == nil {
		t.Fatalf("expected error for empty non-nil Partition peer slice")
	}
	if _, err := client.Heal([]string{}, nil); err == nil {
		t.Fatalf("expected error for empty non-nil Heal group slice")
	}
}

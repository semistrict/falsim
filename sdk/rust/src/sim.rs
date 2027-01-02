// SPDX-License-Identifier: MIT
//! In-guest cluster control (`http://falsim/sim/*`, `POST http://falsim/fork`,
//! `signal`, `meta`) over plain `std::net::TcpStream` with typed `serde_json`
//! payloads and raw-byte `cat`.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Default host:port for the virtual cluster coordinator inside a guest VM.
pub const DEFAULT_CONTROL_ADDR: &str = "falsim:80";

/// Default per-request timeout for ordinary control RPCs (`fork` has no timeout).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum total HTTP request size accepted by the virtual coordinator (64 KiB).
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Raw HTTP response returned by [`SimClient::request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

type ConnPool = Arc<Mutex<Vec<(u32, BufReader<TcpStream>)>>>;

/// Client talking HTTP/1.1 to `http://falsim` inside a cluster VM.
#[derive(Clone, Debug)]
pub struct SimClient {
    addr: String,
    host_header: String,
    timeout: Option<Duration>,
    pool: ConnPool,
}

impl Default for SimClient {
    fn default() -> Self {
        Self::new(DEFAULT_CONTROL_ADDR)
    }
}

/// Preserve failure identity when a diagnostic is too long for the guest control.
#[doc(hidden)]
pub fn audit_error(error: &str) -> Value {
    use sha2::{Digest, Sha256};
    let message = if error.chars().count() > 256 {
        let prefix = error.chars().take(180).collect::<String>();
        format!("{prefix} [sha256:{:x}]", Sha256::digest(error.as_bytes()))
    } else {
        error.to_owned()
    };
    json!({"error":message})
}

impl SimClient {
    /// Creates a client targeting `addr` (for example `"falsim:80"` or `"10.0.0.254:80"`).
    pub fn new(addr: impl Into<String>) -> Self {
        let addr = addr.into();
        let host_header = addr
            .split(':')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("falsim")
            .to_string();
        Self {
            addr,
            host_header,
            timeout: Some(DEFAULT_TIMEOUT),
            pool: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Overrides the timeout for ordinary control calls (`None` disables timeout).
    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sends one HTTP/1.1 request to the virtual coordinator and returns `(status, body)`.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> io::Result<HttpResponse> {
        self.request_with_timeout(method, path, content_type, body, self.timeout)
    }

    fn request_with_timeout(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
        timeout: Option<Duration>,
    ) -> io::Result<HttpResponse> {
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n",
            self.host_header
        );
        if !body.is_empty() {
            let ct = content_type.unwrap_or("application/json");
            head.push_str(&format!(
                "Content-Type: {ct}\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        head.push_str("\r\n");
        let total_req_len = head.len().saturating_add(body.len());
        if total_req_len > MAX_REQUEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{method} {path} request ({total_req_len} bytes) exceeds {MAX_REQUEST_BYTES}-byte coordinator limit"
                ),
            ));
        }
        let deadline = timeout.map(|d| Instant::now() + d);
        let pid = std::process::id();
        let pooled = self.pool.lock().ok().and_then(|mut g| {
            while let Some((owner_pid, reader)) = g.pop() {
                if owner_pid == pid {
                    return Some(reader);
                }
            }
            None
        });
        let mut reader = match pooled {
            Some(r) => r,
            None => {
                let stream = if let Some(dl) = deadline {
                    let addrs = resolve_addrs_with_deadline(&self.addr, dl, method, path)?;
                    let mut last_err = None;
                    let mut connected = None;
                    for sock_addr in addrs {
                        let rem = dl.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("{method} {path} timed out before connecting"),
                            ));
                        }
                        match TcpStream::connect_timeout(&sock_addr, rem) {
                            Ok(s) => {
                                connected = Some(s);
                                break;
                            }
                            Err(e) => last_err = Some(e),
                        }
                    }
                    match connected {
                        Some(s) => s,
                        None => {
                            return Err(last_err.unwrap_or_else(|| {
                                io::Error::new(io::ErrorKind::TimedOut, "connect failed")
                            }));
                        }
                    }
                } else {
                    TcpStream::connect(&self.addr)?
                };
                let _ = stream.set_nodelay(true);
                BufReader::with_capacity(8192, stream)
            }
        };
        let mut req_buf = Vec::with_capacity(total_req_len);
        req_buf.extend_from_slice(head.as_bytes());
        req_buf.extend_from_slice(body);
        if let Some(dl) = deadline {
            let mut written = 0usize;
            while written < req_buf.len() {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("{method} {path} exceeded overall timeout while writing request"),
                    ));
                }
                reader.get_mut().set_write_timeout(Some(rem))?;
                match reader.get_mut().write(&req_buf[written..]) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            format!("{method} {path} wrote zero bytes"),
                        ));
                    }
                    Ok(n) => written += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        } else {
            reader.get_mut().set_write_timeout(None)?;
            reader.get_mut().write_all(&req_buf)?;
        }
        reader.get_mut().flush()?;

        // Read headers incrementally so keep-alive responses return without waiting for EOF.
        let mut head_bytes = Vec::with_capacity(256);
        loop {
            if let Some(dl) = deadline {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("{method} {path} exceeded overall timeout"),
                    ));
                }
                reader.get_mut().set_read_timeout(Some(rem))?;
            } else {
                reader.get_mut().set_read_timeout(None)?;
            }
            match reader.read_until(b'\n', &mut head_bytes) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed HTTP response",
                    ));
                }
                Ok(_) if head_bytes.ends_with(b"\r\n\r\n") => break,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let head_str = String::from_utf8_lossy(&head_bytes[..head_bytes.len() - 4]);
        let mut lines = head_str.lines();
        let status_line = lines.next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid HTTP status line: {status_line:?}"),
                )
            })?;
        let mut content_length: Option<usize> = None;
        let mut transfer_encoding: Option<String> = None;
        let mut server_keep_alive = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if key == "content-length" {
                    let parsed = val.parse::<usize>().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid Content-Length: {val:?}"),
                        )
                    })?;
                    content_length = Some(parsed);
                } else if key == "transfer-encoding" {
                    transfer_encoding = Some(val.to_ascii_lowercase());
                } else if key == "connection" {
                    server_keep_alive = val
                        .split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("keep-alive"));
                }
            }
        }
        let (body, reusable) = if let Some(te) = transfer_encoding {
            if te != "chunked" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported Transfer-Encoding: {te:?}"),
                ));
            }
            let decoded = read_chunked_with_deadline(&mut reader, deadline, method, path)?;
            (decoded, server_keep_alive)
        } else if let Some(expected) = content_length {
            let mut out = vec![0u8; expected];
            let mut got = 0usize;
            while got < expected {
                if let Some(dl) = deadline {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("{method} {path} exceeded overall timeout"),
                        ));
                    }
                    reader.get_mut().set_read_timeout(Some(rem))?;
                } else {
                    reader.get_mut().set_read_timeout(None)?;
                }
                match reader.read(&mut out[got..]) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!(
                                "incomplete HTTP response body: expected {expected} bytes, got {got}"
                            ),
                        ));
                    }
                    Ok(n) => got += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            (out, server_keep_alive)
        } else {
            let mut raw = Vec::new();
            read_to_end_with_deadline(&mut reader, deadline, method, path, &mut raw)?;
            (raw, false)
        };
        if reusable {
            if let Ok(mut pool) = self.pool.lock() {
                if pool.len() < 4 {
                    pool.push((pid, reader));
                }
            }
        }
        Ok(HttpResponse { status, body })
    }

    fn post_json_with_timeout(
        &self,
        path: &str,
        payload: &Value,
        timeout: Option<Duration>,
    ) -> io::Result<Value> {
        let encoded = serde_json::to_vec(payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let resp =
            self.request_with_timeout("POST", path, Some("application/json"), &encoded, timeout)?;
        if !(200..300).contains(&resp.status) {
            let text = String::from_utf8_lossy(&resp.body);
            return Err(io::Error::other(format!(
                "POST {path} failed ({}): {}",
                resp.status,
                text.trim()
            )));
        }
        if resp.body.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    fn post_json(&self, path: &str, payload: &Value) -> io::Result<Value> {
        self.post_json_with_timeout(path, payload, self.timeout)
    }

    /// Invokes `POST /sim/<op>` with a JSON object payload.
    pub fn call(&self, op: &str, payload: Value) -> io::Result<Value> {
        self.post_json(&format!("/sim/{op}"), &payload)
    }

    /// Fetches `GET /meta`.
    pub fn meta(&self) -> io::Result<Value> {
        let resp = self.request("GET", "/meta", None, &[])?;
        if !(200..300).contains(&resp.status) {
            let text = String::from_utf8_lossy(&resp.body);
            return Err(io::Error::other(format!(
                "GET /meta failed ({}): {}",
                resp.status,
                text.trim()
            )));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Emits `POST /signal/<name>` with an optional JSON payload.
    pub fn signal(&self, name: &str, payload: Option<Value>) -> io::Result<Value> {
        let encoded = match payload {
            Some(v) => serde_json::to_vec(&v)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            None => Vec::new(),
        };
        let escaped = percent_encode_segment(name);
        let resp = self.request(
            "POST",
            &format!("/signal/{escaped}"),
            Some("application/json"),
            &encoded,
        )?;
        if !(200..300).contains(&resp.status) {
            let text = String::from_utf8_lossy(&resp.body);
            return Err(io::Error::other(format!(
                "POST /signal/{name} failed ({}): {}",
                resp.status,
                text.trim()
            )));
        }
        if resp.body.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Run bounded disposable programs. Return JSON observations in input order.
    /// Each callback returns an object with evidence and value fields.
    pub fn audit_map(
        &self,
        observation: &str,
        variants: &[Value],
        callback: impl FnOnce(&str, &[Value]) -> io::Result<Value>,
    ) -> io::Result<Vec<Value>> {
        let invalid = |message| io::Error::new(io::ErrorKind::InvalidData, message);
        if !(1..=8).contains(&variants.len()) {
            return Err(invalid("expected 1 to 8 audit variants"));
        }
        let mut programs = variants.to_vec();
        for p in &mut programs {
            p.as_object_mut()
                .ok_or_else(|| invalid("invalid audit program"))?
                .entry("timeout_ms")
                .or_insert(json!(5000));
        }
        let mut reply = self.post_json_with_timeout(
            "/sim/audit",
            &json!({"observation":observation, "variants":programs}),
            None,
        )?;
        if let Some(results) = reply["results"].as_array_mut() {
            if results.len() != programs.len() {
                return Err(invalid("incomplete audit results"));
            }
            return Ok(std::mem::take(results));
        }
        let name = reply["index"]
            .as_u64()
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| programs.get(i))
            .and_then(|p| p["name"].as_str())
            .ok_or_else(|| invalid("invalid audit index"))?;
        let ops = reply["operations"]
            .as_array()
            .ok_or_else(|| invalid("missing audit operations"))?;
        let body = match callback(name, ops) {
            Ok(value) if value.to_string().len() <= 8192 => value,
            Ok(_) => json!({"error":"oversized audit observation"}),
            Err(e) => audit_error(&e.to_string()),
        };
        self.post_json_with_timeout("/sim/audit-return", &body, None)?;
        Err(invalid("audit child resumed after returning"))
    }

    /// Run one disposable check in a guided branch.
    pub fn audit(
        &self,
        name: &str,
        callback: impl FnOnce() -> io::Result<Value>,
    ) -> io::Result<Value> {
        self.audit_map(name, &[json!({"name":name,"operations":[]})], |_, _| {
            callback()
        })?
        .pop()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing audit observation"))
    }

    /// Arm a one-shot service reply in a guided branch.
    pub fn arm_response(&self, node: &str, site: &str, filter: Value) -> io::Result<u64> {
        self.call(
            "intervention",
            json!({"action":"arm","node":node,"site":site,"filter":filter}),
        )?["id"]
            .as_u64()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid response arm"))
    }

    /// Query a response arm. The hit is null until a match.
    pub fn poll_response(&self, id: u64) -> io::Result<Value> {
        self.call("intervention", json!({"action":"poll","id":id}))
    }

    /// Choose "deliver", "suppress" or an object with a delay_ms field.
    pub fn resolve_response(&self, id: u64, decision: Value) -> io::Result<()> {
        self.call(
            "intervention",
            json!({"action":"resolve","id":id,"decision":decision}),
        )
        .map(drop)
    }

    /// After committing the operation, send its reply only if this returns true.
    pub fn response_point(&self, site: &str, context: Value) -> io::Result<bool> {
        let reply = self.post_json_with_timeout(
            "/sim/intervention",
            &json!({"action":"point","site":site,"context":context}),
            None,
        )?;
        let decision = &reply["decision"];
        match decision.as_str() {
            Some("deliver") => Ok(true),
            Some("suppress") => Ok(false),
            _ => {
                let delay = decision["delay_ms"]
                    .as_u64()
                    .filter(|ms| (1..=60000).contains(ms))
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid response decision")
                    })?;
                thread::sleep(Duration::from_millis(delay));
                Ok(true)
            }
        }
    }

    /// Select one of the guided continuations from a common checkpoint.
    pub fn explore_alternatives(&self, values: &[Value]) -> io::Result<Value> {
        if !(1..=256).contains(&values.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected 1 to 256 alternatives",
            ));
        }
        let reply = self.call("explore-alternatives", json!({"choices": values}))?;
        reply["index"]
            .as_u64()
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| values.get(i))
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid alternative index"))
    }

    /// Forks the whole cluster into parallel CoW child branches via `POST /fork`.
    pub fn fork(
        &self,
        branches: &[Value],
        name: Option<&str>,
        max_workers: Option<usize>,
    ) -> io::Result<Value> {
        let mut body = json!({ "branches": branches });
        if let Some(n) = name {
            body["name"] = json!(n);
        }
        if let Some(w) = max_workers {
            body["max_workers"] = json!(w);
        }
        // Fork calls can span long-running child branches; leave read timeout disabled.
        self.post_json_with_timeout("/fork", &body, None)
    }

    pub fn partition(&self, a: &[&str], b: Option<&[&str]>, symmetric: bool) -> io::Result<Value> {
        let mut body = json!({ "a": a, "symmetric": symmetric });
        if let Some(peers) = b {
            body["b"] = json!(peers);
        }
        self.call("partition", body)
    }

    pub fn heal(&self) -> io::Result<Value> {
        self.call("heal", json!({}))
    }

    pub fn partition_zone(&self, zone: &str, symmetric: bool) -> io::Result<Value> {
        self.call(
            "partition-zone",
            json!({ "zone": zone, "symmetric": symmetric }),
        )
    }

    pub fn crash(&self, node: &str) -> io::Result<Value> {
        self.call("crash", json!({ "node": node }))
    }

    pub fn restart(&self, node: &str) -> io::Result<Value> {
        self.call("restart", json!({ "node": node }))
    }

    pub fn replace(&self, node: &str) -> io::Result<Value> {
        self.call("replace", json!({ "node": node }))
    }

    pub fn pause(&self, node: &str) -> io::Result<Value> {
        self.call("pause", json!({ "node": node }))
    }

    pub fn resume(&self, node: &str) -> io::Result<Value> {
        self.call("resume", json!({ "node": node }))
    }

    pub fn step_clock_ms(&self, node: &str, delta_ms: u64) -> io::Result<Value> {
        self.call("step-clock", json!({ "node": node, "delta_ms": delta_ms }))
    }

    pub fn set_clock_drift(&self, node: &str, drift_ppm: i32) -> io::Result<Value> {
        self.call(
            "set-clock-drift",
            json!({ "node": node, "drift_ppm": drift_ppm }),
        )
    }

    pub fn set_disk_faults(&self, node: &str, faults: Value) -> io::Result<Value> {
        self.call("set-disk-faults", json!({ "node": node, "faults": faults }))
    }

    pub fn stall_disk(&self, node: &str, duration_ms: u64) -> io::Result<Value> {
        self.call(
            "stall-disk",
            json!({ "node": node, "duration_ms": duration_ms }),
        )
    }

    pub fn unstall_disk(&self, node: &str) -> io::Result<Value> {
        self.call("unstall-disk", json!({ "node": node }))
    }

    pub fn set_disk_error(
        &self,
        node: &str,
        io_error_ppm: u32,
        duration_ms: u64,
    ) -> io::Result<Value> {
        self.call(
            "set-disk-error",
            json!({
                "node": node,
                "io_error_ppm": io_error_ppm,
                "duration_ms": duration_ms,
            }),
        )
    }

    pub fn set_nemesis(&self, enabled: bool) -> io::Result<Value> {
        self.call("set-nemesis", json!({ "enabled": enabled }))
    }

    pub fn set_buggify(&self, enabled: bool) -> io::Result<Value> {
        self.call("set-buggify", json!({ "enabled": enabled }))
    }

    /// Reads raw file bytes from `node`'s filesystem via `POST /sim/cat`.
    pub fn cat(&self, node: &str, path: &str) -> io::Result<Vec<u8>> {
        let encoded = serde_json::to_vec(&json!({ "node": node, "path": path }))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let resp = self.request("POST", "/sim/cat", Some("application/json"), &encoded)?;
        if (200..300).contains(&resp.status) {
            Ok(resp.body)
        } else {
            let text = String::from_utf8_lossy(&resp.body);
            Err(io::Error::other(format!(
                "POST /sim/cat failed ({}): {}",
                resp.status,
                text.trim()
            )))
        }
    }

    pub fn files(&self, node: &str, path: &str) -> io::Result<Value> {
        self.call("files", json!({ "node": node, "path": path }))
    }

    pub fn status(&self) -> io::Result<Value> {
        self.call("status", json!({}))
    }

    pub fn probes(&self) -> io::Result<Value> {
        self.call("probes", json!({}))
    }

    pub fn disk_stats(&self, node: &str) -> io::Result<Value> {
        self.call("disk-stats", json!({ "node": node }))
    }

    pub fn signals(&self, since_seq: u64) -> io::Result<Value> {
        self.call("signals", json!({ "since_seq": since_seq }))
    }

    /// Polls or long-polls `POST /sim/feed` for deterministically ordered
    /// cluster infrastructure events, signals, and observations after `since_seq`.
    /// When `wait_until_ns` is set, the virtual switch wakes the caller as soon
    /// as either a new event arrives or canonical cluster time reaches
    /// `wait_until_ns` (even when all other nodes are quiet).
    pub fn feed(
        &self,
        since_seq: u64,
        wait_until_ns: Option<u64>,
        max_events: Option<usize>,
    ) -> io::Result<Value> {
        let mut body = json!({ "since_seq": since_seq });
        if let Some(until) = wait_until_ns {
            body["wait_until_ns"] = json!(until);
        }
        if let Some(max) = max_events {
            body["max_events"] = json!(max);
        }
        let timeout = if wait_until_ns.is_some() {
            None
        } else {
            self.timeout
        };
        self.post_json_with_timeout("/sim/feed", &body, timeout)
    }

    /// Records a single structured observation `(node, step, cluster_ns, key, value)`
    /// into the cluster's ordered `/sim/feed` stream.
    pub fn observe(&self, node: Option<&str>, key: &str, value: Value) -> io::Result<Value> {
        let mut body = json!({ "key": key, "value": value });
        if let Some(n) = node {
            body["node"] = json!(n);
        }
        self.call("observe", body)
    }

    /// Sends one structured guest-LTL control record (`register`,
    /// `obligation_open`, `obligation_close`, `violation`, `finish`) to
    /// `POST /sim/ltl`.
    pub fn ltl(&self, payload: Value) -> io::Result<Value> {
        self.call("ltl", payload)
    }

    pub fn report(&self, data: Value) -> io::Result<Value> {
        self.call("report", json!({ "data": data }))
    }
}

fn resolve_addrs_with_deadline(
    addr: &str,
    deadline: Instant,
    method: &str,
    path: &str,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(vec![sock]);
    }
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{method} {path} timed out before resolving {addr:?}"),
        ));
    }
    let addr_owned = addr.to_string();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let res = addr_owned
            .to_socket_addrs()
            .map(|iter| iter.collect::<Vec<_>>());
        let _ = tx.send(res);
    });
    match rx.recv_timeout(rem) {
        Ok(Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
        Ok(Ok(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("could not resolve address {addr:?}"),
        )),
        Ok(Err(e)) => Err(e),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{method} {path} timed out resolving {addr:?}"),
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other(format!(
            "resolver thread disconnected for {addr:?}"
        ))),
    }
}

fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn read_line_with_deadline(
    reader: &mut BufReader<TcpStream>,
    deadline: Option<Instant>,
    method: &str,
    path: &str,
    out: &mut String,
) -> io::Result<usize> {
    out.clear();
    loop {
        if let Some(dl) = deadline {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{method} {path} exceeded overall timeout"),
                ));
            }
            reader.get_mut().set_read_timeout(Some(rem))?;
        } else {
            reader.get_mut().set_read_timeout(None)?;
        }
        match reader.read_line(out) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn read_exact_with_deadline(
    reader: &mut BufReader<TcpStream>,
    deadline: Option<Instant>,
    method: &str,
    path: &str,
    buf: &mut [u8],
) -> io::Result<()> {
    let mut got = 0usize;
    while got < buf.len() {
        if let Some(dl) = deadline {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{method} {path} exceeded overall timeout"),
                ));
            }
            reader.get_mut().set_read_timeout(Some(rem))?;
        } else {
            reader.get_mut().set_read_timeout(None)?;
        }
        match reader.read(&mut buf[got..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated chunked HTTP response body",
                ));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_chunked_with_deadline(
    reader: &mut BufReader<TcpStream>,
    deadline: Option<Instant>,
    method: &str,
    path: &str,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut line = String::new();
    loop {
        if read_line_with_deadline(reader, deadline, method, path, &mut line)? == 0
            || !line.ends_with("\r\n")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated chunk header",
            ));
        }
        let hex = line
            .trim_end_matches("\r\n")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid chunk size: {hex:?}"),
            ));
        }
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))?;
        if size == 0 {
            loop {
                if read_line_with_deadline(reader, deadline, method, path, &mut line)? == 0
                    || !line.ends_with("\r\n")
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated chunk trailer",
                    ));
                }
                if line == "\r\n" {
                    return Ok(out);
                }
            }
        }
        let start = out.len();
        out.resize(start + size, 0);
        read_exact_with_deadline(reader, deadline, method, path, &mut out[start..])?;
        let mut crlf = [0u8; 2];
        read_exact_with_deadline(reader, deadline, method, path, &mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk body",
            ));
        }
    }
}

fn read_to_end_with_deadline(
    reader: &mut BufReader<TcpStream>,
    deadline: Option<Instant>,
    method: &str,
    path: &str,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    if let Some(dl) = deadline {
        let mut buf = [0u8; 8192];
        loop {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{method} {path} exceeded overall timeout"),
                ));
            }
            reader.get_mut().set_read_timeout(Some(rem))?;
            match reader.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    } else {
        reader.get_mut().set_read_timeout(None)?;
        reader.read_to_end(out)?;
        Ok(())
    }
}

#[cfg(test)]
fn decode_chunked(raw: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut saw_end = false;
    while offset < raw.len() {
        let Some(rel) = raw[offset..].windows(2).position(|w| w == b"\r\n") else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunk size line",
            ));
        };
        let line = std::str::from_utf8(&raw[offset..offset + rel])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let hex = line.split(';').next().unwrap_or("").trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid chunk size {hex:?}"),
            ));
        }
        let size = usize::from_str_radix(hex, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid chunk size {hex:?}"),
            )
        })?;
        offset += rel + 2;
        if size == 0 {
            loop {
                let Some(trel) = raw[offset..].windows(2).position(|w| w == b"\r\n") else {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated final chunk trailer",
                    ));
                };
                if trel == 0 {
                    saw_end = true;
                    break;
                }
                offset += trel + 2;
            }
            break;
        }
        let Some(body_end) = offset.checked_add(size) else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "chunk size overflows buffer bounds",
            ));
        };
        let Some(next_offset) = body_end.checked_add(2) else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "chunk size overflows buffer bounds",
            ));
        };
        if next_offset > raw.len() || &raw[body_end..next_offset] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunk body",
            ));
        }
        out.extend_from_slice(&raw[offset..body_end]);
        offset = next_offset;
    }
    if !saw_end {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unterminated chunked response",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use serde_json::json;

    use super::{MAX_REQUEST_BYTES, SimClient};

    #[test]
    fn sim_client_sends_typed_json_percent_encodes_and_validates_framing() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock control server");
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            for expected in 0..10 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut req_bytes = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let n = stream.read(&mut chunk).expect("read request");
                    if n == 0 {
                        break;
                    }
                    req_bytes.extend_from_slice(&chunk[..n]);
                    if let Some(sep) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&req_bytes[..sep]);
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if req_bytes.len() >= sep + 4 + cl {
                            break;
                        }
                    }
                }
                let req = String::from_utf8_lossy(&req_bytes);
                let resp: &[u8] = match expected {
                    0 => {
                        assert!(req.starts_with("POST /sim/stall-disk HTTP/1.1"));
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"
                    }
                    1 => {
                        assert!(req.starts_with("POST /sim/cat HTTP/1.1"));
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 9\r\n\r\nraw\x00bytes"
                    }
                    2 => {
                        assert!(req.starts_with("POST /signal/db%20ready%3F%251 HTTP/1.1"));
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n{\"ok\":true}\r\n0\r\n\r\n"
                    }
                    9 => {
                        assert!(req.starts_with("POST /sim/audit HTTP/1.1"));
                        let sent: serde_json::Value = serde_json::from_str(req.split_once("\r\n\r\n").unwrap().1).unwrap();
                        assert_eq!(sent,json!({"observation":"live","variants":[{"name":"live","operations":[],"timeout_ms":5000}]}));
                        let body = json!({"results":[{"evidence":"read","value":null}]}).to_string();
                        write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
                        continue;
                    }
                    5..=8 => {
                        assert!(req.starts_with("POST /sim/intervention HTTP/1.1"));
                        let sent: serde_json::Value = serde_json::from_str(req.split_once("\r\n\r\n").unwrap().1).unwrap();
                        let (request, response) = [
                            (json!({"action":"arm","node":"db","site":"ok","filter":{"id":4}}), json!({"id":2})),
                            (json!({"action":"poll","id":2}), json!({"hit":null,"decision":null})),
                            (json!({"action":"resolve","id":2,"decision":"suppress"}), json!({"ok":true})),
                            (json!({"action":"point","site":"ok","context":{"id":4}}), json!({"decision":"suppress"})),
                        ][expected-5].clone();
                        assert_eq!(sent, request);
                        let body = response.to_string();
                        write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
                        continue;
                    }
                    3 => {
                        // Short body relative to declared Content-Length must fail closed.
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 10\r\n\r\nshort"
                    }
                    _ => {
                        b"HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n{\"ok\":false}"
                    }
                };
                stream.write_all(resp).expect("write response");
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });

        let client = SimClient::new(addr.to_string());
        assert_eq!(client.stall_disk("db", 20).unwrap(), json!({ "ok": true }));
        assert_eq!(client.cat("db", "/etc/hostname").unwrap(), b"raw\x00bytes");
        assert_eq!(
            client.signal("db ready?%1", None).unwrap(),
            json!({ "ok": true })
        );
        assert!(client.cat("db", "/truncated").is_err());
        assert!(client.fork(&[json!("a")], None, None).is_err());

        let id = client.arm_response("db", "ok", json!({"id":4})).unwrap();
        assert!(client.poll_response(id).unwrap()["hit"].is_null());
        client.resolve_response(id, json!("suppress")).unwrap();
        assert!(!client.response_point("ok", json!({"id":4})).unwrap());

        assert_eq!(
            client
                .audit("live", || panic!("callback in parent"))
                .unwrap(),
            json!({"evidence":"read","value":null})
        );

        // Oversized request is rejected client-side before connecting.
        let huge = "x".repeat(MAX_REQUEST_BYTES);
        assert!(client.report(json!(huge)).is_err());

        server.join().expect("server thread");
    }

    #[test]
    fn chunked_decoder_handles_trailers_and_rejects_malformed_or_overflow_sizes() {
        assert_eq!(
            super::decode_chunked(b"5\r\nhello\r\n0\r\nX-Check: 1\r\nX-Two: 2\r\n\r\n").unwrap(),
            b"hello"
        );
        assert!(super::decode_chunked(b"0oops\r\n\r\n").is_err());
        assert!(super::decode_chunked(b"ffffffffffffffff\r\nabc\r\n").is_err());
        assert!(super::decode_chunked(b"5\r\nhello\r\n0\r\nX-Unterminated: 1\r\n").is_err());
    }

    #[test]
    fn sim_client_enforces_overall_deadline_against_trickle_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind trickle server");
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut req = [0u8; 512];
            let _ = stream.read(&mut req);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 100\r\n\r\n",
            );
            for _ in 0..10 {
                if stream.write_all(b"a").is_err() {
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(40));
            }
        });

        let client = SimClient::new(addr.to_string())
            .with_timeout(Some(std::time::Duration::from_millis(120)));
        let err = client.cat("db", "/slow").unwrap_err();
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ),
            "expected timeout error, got {err:?}"
        );
        server.join().expect("trickle server thread");
    }

    #[test]
    fn sim_client_reuses_keep_alive_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind keep-alive server");
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept single socket");
            let mut reader = std::io::BufReader::new(stream);
            for i in 0..3u32 {
                let mut line = String::new();
                loop {
                    line.clear();
                    let n = std::io::BufRead::read_line(&mut reader, &mut line).expect("read");
                    assert!(n > 0, "unexpected eof on request {i}");
                    if line == "\r\n" {
                        break;
                    }
                }
                let body = format!("{{\"seq\":{i}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                reader.get_mut().write_all(resp.as_bytes()).expect("write");
                reader.get_mut().flush().expect("flush");
            }
        });

        let client = SimClient::new(addr.to_string());
        for i in 0..3u32 {
            assert_eq!(client.meta().expect("meta"), json!({"seq": i}));
        }
        drop(client);
        server.join().expect("keep-alive server thread");
    }

    #[test]
    fn sim_client_handles_chunked_keep_alive_without_waiting_for_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind chunked server");
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = std::io::BufReader::new(stream);
            for i in 0..2u32 {
                let mut line = String::new();
                loop {
                    line.clear();
                    assert!(std::io::BufRead::read_line(&mut reader, &mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let body = format!("{{\"seq\":{i}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                    body.len()
                );
                reader.get_mut().write_all(resp.as_bytes()).unwrap();
                reader.get_mut().flush().unwrap();
            }
        });

        let client = SimClient::new(addr.to_string())
            .with_timeout(Some(std::time::Duration::from_secs(2)));
        assert_eq!(client.meta().unwrap(), json!({"seq": 0}));
        assert_eq!(client.meta().unwrap(), json!({"seq": 1}));
        drop(client);
        server.join().expect("chunked server thread");
    }
}

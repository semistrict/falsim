// SPDX-License-Identifier: MIT
//! Zero-dependency in-guest cluster control (`http://falsim/sim/*`,
//! `POST http://falsim/fork`, `signal`, `meta`) over plain `std::net::TcpStream`.

use std::io::{self, Read, Write};
use std::net::TcpStream;

/// Default host:port for the virtual cluster coordinator inside a guest VM.
pub const DEFAULT_CONTROL_ADDR: &str = "falsim:80";

/// Raw HTTP response returned by [`SimClient::request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// Zero-dependency client talking HTTP/1.1 to `http://falsim` inside a cluster VM.
#[derive(Clone, Debug)]
pub struct SimClient {
    addr: String,
    host_header: String,
}

impl Default for SimClient {
    fn default() -> Self {
        Self::new(DEFAULT_CONTROL_ADDR)
    }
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
        Self { addr, host_header }
    }

    /// Sends one HTTP/1.1 request to the virtual coordinator and returns `(status, body)`.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> io::Result<HttpResponse> {
        let mut stream = TcpStream::connect(&self.addr)?;
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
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
        let mut req_buf = Vec::with_capacity(head.len() + body.len());
        req_buf.extend_from_slice(head.as_bytes());
        req_buf.extend_from_slice(body);
        stream.write_all(&req_buf)?;
        stream.flush()?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"))?;
        let head_str = String::from_utf8_lossy(&raw[..sep]);
        let status_line = head_str.lines().next().unwrap_or("");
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
        let body = String::from_utf8_lossy(&raw[sep + 4..]).into_owned();
        Ok(HttpResponse { status, body })
    }

    fn post_json(&self, path: &str, json_body: &str) -> io::Result<String> {
        let resp = self.request("POST", path, Some("application/json"), json_body.as_bytes())?;
        if (200..300).contains(&resp.status) {
            Ok(resp.body)
        } else {
            Err(io::Error::other(format!(
                "POST {path} failed ({}): {}",
                resp.status,
                resp.body.trim()
            )))
        }
    }

    /// Invokes `POST /sim/<op>` with a raw JSON object string.
    pub fn call(&self, op: &str, json_body: &str) -> io::Result<String> {
        self.post_json(&format!("/sim/{op}"), json_body)
    }

    /// Fetches `GET /meta` as raw JSON.
    pub fn meta(&self) -> io::Result<String> {
        let resp = self.request("GET", "/meta", None, &[])?;
        if (200..300).contains(&resp.status) {
            Ok(resp.body)
        } else {
            Err(io::Error::other(format!(
                "GET /meta failed ({}): {}",
                resp.status,
                resp.body.trim()
            )))
        }
    }

    /// Emits `POST /signal/<name>` with an optional payload.
    pub fn signal(&self, name: &str, payload: &str) -> io::Result<String> {
        let resp = self.request(
            "POST",
            &format!("/signal/{name}"),
            Some("text/plain; charset=utf-8"),
            payload.as_bytes(),
        )?;
        if (200..300).contains(&resp.status) {
            Ok(resp.body)
        } else {
            Err(io::Error::other(format!(
                "POST /signal/{name} failed ({}): {}",
                resp.status,
                resp.body.trim()
            )))
        }
    }

    /// Invokes `POST /fork` with a raw JSON body.
    pub fn fork_raw(&self, json_body: &str) -> io::Result<String> {
        self.post_json("/fork", json_body)
    }

    pub fn heal(&self) -> io::Result<String> {
        self.call("heal", "{}")
    }

    pub fn crash(&self, node: &str) -> io::Result<String> {
        self.call("crash", &format!("{{\"node\":{}}}", json_str(node)))
    }

    pub fn restart(&self, node: &str) -> io::Result<String> {
        self.call("restart", &format!("{{\"node\":{}}}", json_str(node)))
    }

    pub fn stall_disk(&self, node: &str, duration_ms: u64) -> io::Result<String> {
        self.call(
            "stall-disk",
            &format!(
                "{{\"node\":{},\"duration_ms\":{duration_ms}}}",
                json_str(node)
            ),
        )
    }

    pub fn unstall_disk(&self, node: &str) -> io::Result<String> {
        self.call("unstall-disk", &format!("{{\"node\":{}}}", json_str(node)))
    }

    pub fn set_disk_error(
        &self,
        node: &str,
        io_error_ppm: u32,
        duration_ms: u64,
    ) -> io::Result<String> {
        self.call(
            "set-disk-error",
            &format!(
                "{{\"node\":{},\"io_error_ppm\":{io_error_ppm},\"duration_ms\":{duration_ms}}}",
                json_str(node)
            ),
        )
    }

    pub fn cat(&self, node: &str, path: &str) -> io::Result<String> {
        self.call(
            "cat",
            &format!("{{\"node\":{},\"path\":{}}}", json_str(node), json_str(path)),
        )
    }

    pub fn files(&self, node: &str, path: &str) -> io::Result<String> {
        self.call(
            "files",
            &format!("{{\"node\":{},\"path\":{}}}", json_str(node), json_str(path)),
        )
    }

    pub fn status(&self) -> io::Result<String> {
        self.call("status", "{}")
    }

    pub fn signals(&self, since_seq: u64) -> io::Result<String> {
        self.call("signals", &format!("{{\"since_seq\":{since_seq}}}"))
    }

    pub fn report_raw(&self, json_value: &str) -> io::Result<String> {
        self.call("report", &format!("{{\"data\":{json_value}}}"))
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::SimClient;

    #[test]
    fn sim_client_sends_http_requests_and_checks_status() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock control server");
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            for expected in 0..3 {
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
                let resp = if expected == 0 {
                    assert!(req.starts_with("POST /sim/stall-disk HTTP/1.1"));
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"
                } else if expected == 1 {
                    assert!(req.starts_with("POST /sim/cat HTTP/1.1"));
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"found\":true}"
                } else {
                    "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n{\"ok\":false}"
                };
                stream.write_all(resp.as_bytes()).expect("write response");
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });

        let client = SimClient::new(addr.to_string());
        assert_eq!(client.stall_disk("db", 20).unwrap(), "{\"ok\":true}");
        assert_eq!(client.cat("db", "/etc/hostname").unwrap(), "{\"found\":true}");
        assert!(client.fork_raw("{\"branches\":[\"a\"]}").is_err());

        server.join().expect("server thread");
    }
}

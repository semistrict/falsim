//! Guest operations. Each request goes through the simulated switch.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::FutureExt;
use hyper::StatusCode;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Mutex, OnceLock};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::net::TcpStream as AsyncTcpStream;

mod audit;
pub use audit::{AuditVariant, Observation, audit, audit_async, audit_map, audit_map_async};
mod response;
pub use response::{
    ResponseAction, ResponseArm, ResponseMatch, arm_response, arm_response_async, response_point,
    response_point_async,
};

const MAX_RESPONSE: usize = 32 << 20;
// The switch buffers 64 KiB including the request line and headers. Reserve
// space for the fixed HTTP fields emitted by both guest clients.
const MAX_PATH_AND_BODY: usize = falsim_sdk::sim::MAX_REQUEST_BYTES - 512;

fn encode_request(path: &str, body: Option<Value>) -> Result<Option<Vec<u8>>> {
    let bytes = body.as_ref().map(serde_json::to_vec).transpose()?;
    ensure!(
        path.len() + bytes.as_ref().map_or(0, Vec::len) <= MAX_PATH_AND_BODY,
        "guest control request exceeds {MAX_PATH_AND_BODY} bytes for path and body"
    );
    Ok(bytes)
}

fn control_addr() -> Result<SocketAddr> {
    static ADDR: OnceLock<SocketAddr> = OnceLock::new();
    if let Some(&addr) = ADDR.get() {
        return Ok(addr);
    }
    let addr = ("falsim", 80u16)
        .to_socket_addrs()
        .context("resolving falsim:80")?
        .next()
        .context("no address resolved for falsim:80")?;
    let _ = ADDR.set(addr);
    Ok(addr)
}

fn format_keep_alive_request(path: &str, body: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + path.len() + body.map_or(0, <[u8]>::len));
    match body {
        Some(payload) => {
            let _ = write!(
                out,
                "POST {path} HTTP/1.1\r\nHost: falsim\r\nConnection: keep-alive\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            out.extend_from_slice(payload);
        }
        None => {
            let _ = write!(
                out,
                "GET {path} HTTP/1.1\r\nHost: falsim\r\nConnection: keep-alive\r\n\r\n"
            );
        }
    }
    out
}

fn parse_response_headers(head: &str) -> Result<(StatusCode, Option<usize>, bool, bool)> {
    let mut lines = head.split("\r\n");
    let status_line = lines.next().context("empty HTTP response")?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .context("missing HTTP status code")?
        .parse()
        .context("invalid HTTP status code")?;
    let status = StatusCode::from_u16(code).context("out-of-range HTTP status code")?;
    let mut content_length = None;
    let mut chunked = false;
    let mut keep_alive = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = Some(val.parse::<usize>().context("invalid Content-Length")?);
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.eq_ignore_ascii_case("chunked")
            {
                chunked = true;
            } else if key.eq_ignore_ascii_case("connection") {
                keep_alive = val
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("keep-alive"));
            }
        }
    }
    Ok((status, content_length, chunked, keep_alive))
}

type SyncConnPool = Mutex<Vec<(u32, BufReader<TcpStream>)>>;

fn sync_pool() -> &'static SyncConnPool {
    static POOL: OnceLock<SyncConnPool> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(Vec::new()))
}

fn take_sync_conn(pid: u32) -> Option<BufReader<TcpStream>> {
    let mut pool = sync_pool().lock().ok()?;
    while let Some((owner_pid, reader)) = pool.pop() {
        if owner_pid == pid {
            return Some(reader);
        }
    }
    None
}

fn put_sync_conn(pid: u32, reader: BufReader<TcpStream>) {
    if let Ok(mut pool) = sync_pool().lock()
        && pool.len() < 4
    {
        pool.push((pid, reader));
    }
}

fn sync_exchange(
    reader: &mut BufReader<TcpStream>,
    raw_req: &[u8],
) -> Result<(StatusCode, Vec<u8>, bool)> {
    reader.get_mut().write_all(raw_req)?;
    reader.get_mut().flush()?;

    let mut head = Vec::with_capacity(256);
    loop {
        let n = reader.read_until(b'\n', &mut head)?;
        ensure!(n > 0, "unexpected EOF reading HTTP response headers");
        ensure!(head.len() <= 64 * 1024, "HTTP response headers too large");
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head_str = std::str::from_utf8(&head[..head.len() - 4])
        .context("non-UTF-8 HTTP response headers")?;
    let (status, content_length, chunked, keep_alive) = parse_response_headers(head_str)?;
    let (body, reusable) = if chunked {
        let mut out = Vec::new();
        loop {
            let mut line = String::new();
            ensure!(reader.read_line(&mut line)? > 0, "truncated chunk header");
            let hex = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(hex, 16).context("invalid chunk size")?;
            if size == 0 {
                loop {
                    let mut trailer = String::new();
                    ensure!(reader.read_line(&mut trailer)? > 0, "truncated chunk trailer");
                    if trailer == "\r\n" || trailer == "\n" {
                        break;
                    }
                }
                break;
            }
            ensure!(
                out.len().saturating_add(size) <= MAX_RESPONSE,
                "HTTP response exceeds {MAX_RESPONSE} bytes"
            );
            let start = out.len();
            out.resize(start + size, 0);
            reader.read_exact(&mut out[start..])?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf)?;
            ensure!(&crlf == b"\r\n", "missing CRLF after chunk");
        }
        (out, keep_alive)
    } else if let Some(len) = content_length {
        ensure!(
            len <= MAX_RESPONSE,
            "HTTP response ({len} bytes) exceeds {MAX_RESPONSE} bytes"
        );
        let mut out = vec![0u8; len];
        reader.read_exact(&mut out)?;
        (out, keep_alive)
    } else {
        let mut out = Vec::new();
        reader.take((MAX_RESPONSE + 1) as u64).read_to_end(&mut out)?;
        ensure!(
            out.len() <= MAX_RESPONSE,
            "HTTP response exceeds {MAX_RESPONSE} bytes"
        );
        (out, false)
    };
    Ok((status, body, reusable))
}

fn request(path: &str, body: Option<Value>) -> Result<Value> {
    let body = encode_request(path, body)?;
    let raw_req = format_keep_alive_request(path, body.as_deref());
    let pid = std::process::id();
    let mut reader = match take_sync_conn(pid) {
        Some(r) => r,
        None => {
            let stream = TcpStream::connect(control_addr()?)?;
            let _ = stream.set_nodelay(true);
            BufReader::with_capacity(8192, stream)
        }
    };
    let (status, bytes, reusable) = sync_exchange(&mut reader, &raw_req)?;
    if reusable {
        put_sync_conn(pid, reader);
    }
    decode_response(path, status, &bytes)
}

type AsyncConnPool = Mutex<Vec<(u32, tokio::runtime::Id, AsyncBufReader<AsyncTcpStream>)>>;

fn async_pool() -> &'static AsyncConnPool {
    static POOL: OnceLock<AsyncConnPool> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(Vec::new()))
}

fn take_async_conn(pid: u32, rt: tokio::runtime::Id) -> Option<AsyncBufReader<AsyncTcpStream>> {
    let mut pool = async_pool().lock().ok()?;
    // Keep connections belonging to other live Tokio runtimes intact, dropping
    // only entries inherited across a POSIX fork.
    pool.retain(|(owner_pid, _, _)| *owner_pid == pid);
    let pos = pool.iter().rposition(|(_, owner_rt, _)| *owner_rt == rt)?;
    Some(pool.remove(pos).2)
}

fn put_async_conn(pid: u32, rt: tokio::runtime::Id, reader: AsyncBufReader<AsyncTcpStream>) {
    if let Ok(mut pool) = async_pool().lock() {
        pool.retain(|(owner_pid, _, _)| *owner_pid == pid);
        if pool.len() >= 8 {
            pool.remove(0);
        }
        pool.push((pid, rt, reader));
    }
}

async fn exchange_async(
    reader: &mut AsyncBufReader<AsyncTcpStream>,
    raw_req: &[u8],
) -> Result<(StatusCode, Vec<u8>, bool)> {
    reader.get_mut().write_all(raw_req).await?;
    reader.get_mut().flush().await?;

    let mut head = Vec::with_capacity(256);
    loop {
        let n = reader.read_until(b'\n', &mut head).await?;
        ensure!(n > 0, "unexpected EOF reading HTTP response headers");
        ensure!(head.len() <= 64 * 1024, "HTTP response headers too large");
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head_str = std::str::from_utf8(&head[..head.len() - 4])
        .context("non-UTF-8 HTTP response headers")?;
    let (status, content_length, chunked, keep_alive) = parse_response_headers(head_str)?;
    let (bytes, reusable) = if chunked {
        let mut out = Vec::new();
        loop {
            let mut line = String::new();
            ensure!(
                reader.read_line(&mut line).await? > 0,
                "truncated chunk header"
            );
            let hex = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(hex, 16).context("invalid chunk size")?;
            if size == 0 {
                loop {
                    let mut trailer = String::new();
                    ensure!(
                        reader.read_line(&mut trailer).await? > 0,
                        "truncated chunk trailer"
                    );
                    if trailer == "\r\n" || trailer == "\n" {
                        break;
                    }
                }
                break;
            }
            ensure!(
                out.len().saturating_add(size) <= MAX_RESPONSE,
                "HTTP response exceeds {MAX_RESPONSE} bytes"
            );
            let start = out.len();
            out.resize(start + size, 0);
            reader.read_exact(&mut out[start..]).await?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await?;
            ensure!(&crlf == b"\r\n", "missing CRLF after chunk");
        }
        (out, keep_alive)
    } else if let Some(len) = content_length {
        ensure!(
            len <= MAX_RESPONSE,
            "HTTP response ({len} bytes) exceeds {MAX_RESPONSE} bytes"
        );
        let mut out = vec![0u8; len];
        reader.read_exact(&mut out).await?;
        (out, keep_alive)
    } else {
        let mut out = Vec::new();
        let mut limited = (&mut *reader).take((MAX_RESPONSE + 1) as u64);
        limited.read_to_end(&mut out).await?;
        ensure!(
            out.len() <= MAX_RESPONSE,
            "HTTP response exceeds {MAX_RESPONSE} bytes"
        );
        (out, false)
    };
    Ok((status, bytes, reusable))
}

async fn request_async(path: &str, body: Option<Value>) -> Result<Value> {
    let body = encode_request(path, body)?;
    let raw_req = format_keep_alive_request(path, body.as_deref());
    let pid = std::process::id();
    let rt = tokio::runtime::Handle::current().id();
    // Drive the socket directly inside this future so dropping/cancelling the
    // future immediately drops the connection without returning it to the pool.
    let mut reader = match take_async_conn(pid, rt) {
        Some(r) => r,
        None => {
            let stream = AsyncTcpStream::connect(control_addr()?).await?;
            let _ = stream.set_nodelay(true);
            AsyncBufReader::with_capacity(8192, stream)
        }
    };
    let (status, bytes, reusable) = exchange_async(&mut reader, &raw_req).await?;
    if reusable {
        put_async_conn(pid, rt, reader);
    }
    decode_response(path, status, &bytes)
}

fn decode_response(path: &str, status: StatusCode, bytes: &[u8]) -> Result<Value> {
    ensure!(
        status.is_success(),
        "{path} ({status}): {}",
        String::from_utf8_lossy(bytes)
    );
    Ok(serde_json::from_slice(bytes)?)
}

/// Identity and peers of the current guest.
pub fn meta() -> Result<Value> {
    request("/meta", None)
}

/// Read guest metadata without blocking the Tokio executor.
pub async fn meta_async() -> Result<Value> {
    request_async("/meta", None).await
}

pub(crate) const CHECKPOINT: &str = "falsim-rust-checkpoint";

/// End setup for a search configured with `Explore::from_checkpoint`.
/// The simulated switch observes this signal before the guest receives its
/// acknowledgement, so work following this call belongs to the branch.
pub fn checkpoint() -> Result<()> {
    signal(CHECKPOINT, json!({})).map(drop)
}

/// Asynchronous variant of [`checkpoint`].
pub async fn checkpoint_async() -> Result<()> {
    signal_async(CHECKPOINT, json!({})).await.map(drop)
}

fn signal_path(name: &str) -> String {
    format!("/signal/{}", utf8_percent_encode(name, NON_ALPHANUMERIC))
}

/// Emit a named signal carrying a JSON payload.
pub fn signal(name: &str, payload: Value) -> Result<Value> {
    request(&signal_path(name), Some(payload))
}

/// Emit a named signal from a Tokio task.
pub async fn signal_async(name: &str, payload: Value) -> Result<Value> {
    request_async(&signal_path(name), Some(payload)).await
}

/// Invoke a guest control operation, e.g. `call("status", json!({}))`.
pub fn call(op: &str, payload: Value) -> Result<Value> {
    request(&format!("/sim/{op}"), Some(payload))
}

/// Invoke a guest control operation without blocking the Tokio executor.
pub async fn call_async(op: &str, payload: Value) -> Result<Value> {
    request_async(&format!("/sim/{op}"), Some(payload)).await
}

/// Attach structured data to this recording.
pub fn report(data: impl Serialize) -> Result<()> {
    let data = serde_json::to_value(data)?;
    call("report", json!({ "data": data }))?;
    Ok(())
}

/// Attach JSON to this recording from a Tokio task.
pub async fn report_async(data: impl Serialize) -> Result<()> {
    let data = serde_json::to_value(data)?;
    call_async("report", json!({ "data": data })).await?;
    Ok(())
}

/// Poll or long-poll `POST /sim/feed` for deterministically ordered cluster
/// infrastructure events, signals, and observations after `since_seq`.
pub fn feed(since_seq: u64, wait_until_ns: Option<u64>, max_events: Option<usize>) -> Result<Value> {
    let mut body = json!({ "since_seq": since_seq });
    if let Some(until) = wait_until_ns {
        body["wait_until_ns"] = json!(until);
    }
    if let Some(max) = max_events {
        body["max_events"] = json!(max);
    }
    call("feed", body)
}

/// Async version of [`feed`].
pub async fn feed_async(
    since_seq: u64,
    wait_until_ns: Option<u64>,
    max_events: Option<usize>,
) -> Result<Value> {
    let mut body = json!({ "since_seq": since_seq });
    if let Some(until) = wait_until_ns {
        body["wait_until_ns"] = json!(until);
    }
    if let Some(max) = max_events {
        body["max_events"] = json!(max);
    }
    call_async("feed", body).await
}

/// Emit one structured observation `(node, step, cluster_ns, key, value)` into
/// the cluster's ordered `/sim/feed` stream.
pub fn observe(node: Option<&str>, key: &str, value: impl Serialize) -> Result<Value> {
    let mut body = json!({ "key": key, "value": serde_json::to_value(value)? });
    if let Some(n) = node {
        body["node"] = json!(n);
    }
    call("observe", body)
}

/// Async version of [`observe`].
pub async fn observe_async(node: Option<&str>, key: &str, value: impl Serialize) -> Result<Value> {
    let mut body = json!({ "key": key, "value": serde_json::to_value(value)? });
    if let Some(n) = node {
        body["node"] = json!(n);
    }
    call_async("observe", body).await
}

/// Send one structured guest-LTL reporting payload to `POST /sim/ltl`.
pub fn ltl(payload: Value) -> Result<Value> {
    call("ltl", payload)
}

/// Async version of [`ltl`].
pub async fn ltl_async(payload: Value) -> Result<Value> {
    call_async("ltl", payload).await
}

fn operation_request<T: Serialize>(seeds: &[Vec<T>]) -> Result<(String, Value)> {
    ensure!(
        std::env::var_os("FALSIM_RUST_OPERATIONS").is_some(),
        "sim::operations requires Explore::operations()"
    );
    let path = format!("/barrier/{}", crate::spec::RUST_OPERATIONS_BARRIER);
    let body = serde_json::to_value(seeds)?;
    // A second barrier would never get a second root release.
    static CHECKPOINT: OnceLock<()> = OnceLock::new();
    ensure!(
        CHECKPOINT.set(()).is_ok(),
        "only one operation checkpoint per test"
    );
    Ok((path, body))
}

/// End setup and receive this branch's typed sequence. Call once with
/// [`crate::Explore::operations`]. Supply alternative arguments in the seeds.
/// A branch can return an empty sequence, including during minimization.
pub fn operations<T: Serialize + DeserializeOwned>(seeds: &[Vec<T>]) -> Result<Vec<T>> {
    let (path, body) = operation_request(seeds)?;
    Ok(serde_json::from_value(request(&path, Some(body))?)?)
}

/// Async version of [`operations`].
pub async fn operations_async<T: Serialize + DeserializeOwned>(seeds: &[Vec<T>]) -> Result<Vec<T>> {
    let (path, body) = operation_request(seeds)?;
    let response = request_async(&path, Some(body)).await?;
    Ok(serde_json::from_value(response)?)
}

fn alternatives_request<T: Serialize>(values: &[T]) -> Result<Value> {
    ensure!(
        (1..=256).contains(&values.len()),
        "expected 1 to 256 alternatives"
    );
    Ok(json!({"choices": serde_json::to_value(values)?}))
}

fn selected<T: Clone>(values: &[T], response: Value) -> Result<T> {
    let index: usize = serde_json::from_value(response["index"].clone())?;
    values
        .get(index)
        .cloned()
        .context("invalid alternative index")
}

/// Continue a guided branch once per value from the same live cluster.
/// Each continuation costs one branch. Call after setup or [operations].
pub fn explore_alternatives<T: Clone + Serialize>(values: &[T]) -> Result<T> {
    selected(
        values,
        call("explore-alternatives", alternatives_request(values)?)?,
    )
}

/// Async version of [explore_alternatives].
pub async fn explore_alternatives_async<T: Clone + Serialize>(values: &[T]) -> Result<T> {
    selected(
        values,
        call_async("explore-alternatives", alternatives_request(values)?).await?,
    )
}

/// Which copy of a branch-list fork is executing.
#[derive(Debug, Deserialize)]
pub struct Branch<T> {
    pub branch: T,
    pub index: usize,
    pub total: usize,
    pub depth: usize,
}

/// Continue the entire cluster once per value. Each copy gets a recording.
pub fn branches<T: Serialize + DeserializeOwned>(values: &[T]) -> Result<Branch<T>> {
    let body = branch_request(values)?;
    Ok(serde_json::from_value(request("/fork", Some(body))?)?)
}

/// Continue the cluster once per value from a Tokio task.
pub async fn branches_async<T: Serialize + DeserializeOwned>(values: &[T]) -> Result<Branch<T>> {
    let body = branch_request(values)?;
    let response = request_async("/fork", Some(body)).await?;
    Ok(serde_json::from_value(response)?)
}

fn branch_request<T: Serialize>(values: &[T]) -> Result<Value> {
    ensure!(
        (1..=256).contains(&values.len()),
        "expected 1 to 256 branches"
    );
    let values = serde_json::to_value(values)?;
    Ok(json!({"branches": values}))
}

/// Execute a closure in a disposable cluster copy. Only its result returns.
pub fn fork<T: Serialize + DeserializeOwned>(f: impl FnOnce() -> T) -> Result<T> {
    let mut values = fork_map(&[()], |()| f())?;
    values.pop().context("missing fork result")
}

/// Execute one copy per input from a common snapshot. The closure and its
/// captures stay in memory. Only return values cross the switch, in input order.
pub fn fork_map<I, T: Serialize + DeserializeOwned>(
    inputs: &[I],
    f: impl FnOnce(&I) -> T,
) -> Result<Vec<T>> {
    let body = callback_request(inputs.len())?;
    match callbacks(inputs, request("/fork", Some(body))?)? {
        Callbacks::Parent(values) => Ok(values),
        Callbacks::Child(input) => {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(input)));
            request("/fork", Some(callback_result(result)?))?;
            bail!("fork child resumed after returning")
        }
    }
}

/// Await a callback in a disposable copy of the guest's Tokio runtime.
pub async fn fork_async<T: Serialize + DeserializeOwned>(f: impl AsyncFnOnce() -> T) -> Result<T> {
    let mut values = fork_map_async(&[()], async |()| f().await).await?;
    values.pop().context("missing fork result")
}

/// Asynchronous callbacks stay on the calling task and can borrow guest state
/// across awaits.
pub async fn fork_map_async<I, T: Serialize + DeserializeOwned>(
    inputs: &[I],
    f: impl AsyncFnOnce(&I) -> T,
) -> Result<Vec<T>> {
    let body = callback_request(inputs.len())?;
    let response = request_async("/fork", Some(body)).await?;
    match callbacks(inputs, response)? {
        Callbacks::Parent(values) => Ok(values),
        Callbacks::Child(input) => {
            let result = std::panic::AssertUnwindSafe(async { f(input).await })
                .catch_unwind()
                .await;
            request_async("/fork", Some(callback_result(result)?)).await?;
            bail!("fork child resumed after returning")
        }
    }
}

fn callback_request(count: usize) -> Result<Value> {
    ensure!((1..=256).contains(&count), "expected 1 to 256 callbacks");
    Ok(json!({"callbacks": count}))
}

enum Callbacks<'a, I, T> {
    Parent(Vec<T>),
    Child(&'a I),
}

fn callbacks<I, T: DeserializeOwned>(inputs: &[I], response: Value) -> Result<Callbacks<'_, I, T>> {
    if let Some(items) = response["results"].as_array() {
        ensure!(items.len() == inputs.len(), "unexpected fork result count");
        let values = items
            .iter()
            .enumerate()
            .map(|(i, item)| decode(item).with_context(|| format!("fork callback {i}")))
            .collect::<Result<_>>()?;
        return Ok(Callbacks::Parent(values));
    }

    let index = serde_json::from_value::<usize>(response["index"].clone())?;
    let input = inputs.get(index).context("invalid fork callback index")?;
    Ok(Callbacks::Child(input))
}

fn callback_result<T: Serialize>(result: std::thread::Result<T>) -> Result<Value> {
    let encoded = encode(result.map_err(|p| {
        p.downcast_ref::<String>()
            .cloned()
            .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "callback panicked".into())
    }))?;
    Ok(json!({"result": encoded}))
}

fn encode<T: Serialize>(result: std::result::Result<T, String>) -> Result<String> {
    let bytes = match serde_json::to_vec(&result) {
        Ok(bytes) if bytes.len() <= 48_000 => bytes,
        Ok(_) => serde_json::to_vec(&json!({"Err": "fork result exceeds 48000 bytes"}))?,
        Err(e) => {
            serde_json::to_vec(&json!({"Err": format!("cannot serialize fork result: {e}")}))?
        }
    };
    Ok(STANDARD.encode(bytes))
}

fn decode<T: DeserializeOwned>(item: &Value) -> Result<T> {
    if let Some(error) = item["error"].as_str() {
        bail!("{error}");
    }
    let data = STANDARD.decode(item["result"].as_str().context("missing fork result")?)?;
    serde_json::from_slice::<std::result::Result<T, String>>(&data)?.map_err(anyhow::Error::msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn cancelling_a_parked_request_closes_its_socket() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let client = AsyncTcpStream::connect(listener.local_addr()?).await?;
        let (peer, _) = listener.accept().await?;
        let mut peer = BufReader::new(peer);
        let raw_req = format_keep_alive_request("/meta", None);
        let mut reader = AsyncBufReader::with_capacity(8192, client);
        let mut pending = Box::pin(async move { exchange_async(&mut reader, &raw_req).await });
        let read_headers = async {
            let mut line = String::new();
            loop {
                line.clear();
                ensure!(peer.read_line(&mut line).await? != 0, "missing headers");
                if line == "\r\n" {
                    return Ok::<_, anyhow::Error>(());
                }
            }
        };
        tokio::select! {
            result = &mut pending => bail!("request finished without a response: {result:?}"),
            received = timeout(Duration::from_secs(5), read_headers) => received??,
        }
        drop(pending);
        let mut byte = [0];
        assert_eq!(
            timeout(Duration::from_secs(5), peer.read(&mut byte)).await??,
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn keep_alive_reuses_single_tcp_connection_for_multiple_requests() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            let mut reader = AsyncBufReader::new(stream);
            for i in 0..3u32 {
                let mut line = String::new();
                loop {
                    line.clear();
                    ensure!(reader.read_line(&mut line).await? > 0, "unexpected eof");
                    if line == "\r\n" {
                        break;
                    }
                }
                let body = format!("{{\"seq\":{i}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                reader.get_mut().write_all(resp.as_bytes()).await?;
                reader.get_mut().flush().await?;
            }
            Ok::<_, anyhow::Error>(())
        });

        let client = AsyncTcpStream::connect(addr).await?;
        let mut reader = AsyncBufReader::with_capacity(8192, client);
        let raw_req = format_keep_alive_request("/meta", None);
        for i in 0..3u32 {
            let (status, body, reusable) = exchange_async(&mut reader, &raw_req).await?;
            assert_eq!(status, StatusCode::OK);
            assert!(reusable);
            assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"seq": i}));
        }
        drop(reader);
        server.await??;
        Ok(())
    }

    #[test]
    fn async_pool_isolates_sockets_by_tokio_runtime_id() -> Result<()> {
        let rt1 = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let rt2 = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let pid = std::process::id();
        let (addr, id1, _keep_listener) = rt1.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let stream = AsyncTcpStream::connect(addr).await?;
            let id1 = tokio::runtime::Handle::current().id();
            put_async_conn(pid, id1, AsyncBufReader::with_capacity(8192, stream));
            Ok::<_, anyhow::Error>((addr, id1, listener))
        })?;
        // A different Tokio runtime must not borrow rt1's socket.
        rt2.block_on(async {
            let id2 = tokio::runtime::Handle::current().id();
            assert_ne!(id1, id2);
            assert!(take_async_conn(pid, id2).is_none());
        });
        // rt1 can still retrieve its own pooled socket.
        rt1.block_on(async {
            assert!(take_async_conn(pid, id1).is_some());
        });
        // Finished runtimes must not permanently saturate the pool.
        for _ in 0..10 {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(async {
                let stream = AsyncTcpStream::connect(addr).await?;
                let id = tokio::runtime::Handle::current().id();
                put_async_conn(pid, id, AsyncBufReader::with_capacity(8192, stream));
                Ok::<_, anyhow::Error>(())
            })?;
        }
        let fresh = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        fresh.block_on(async {
            let stream = AsyncTcpStream::connect(addr).await?;
            let id = tokio::runtime::Handle::current().id();
            put_async_conn(pid, id, AsyncBufReader::with_capacity(8192, stream));
            assert!(take_async_conn(pid, id).is_some());
            Ok::<_, anyhow::Error>(())
        })?;
        Ok(())
    }

    #[test]
    fn callback_response_must_match_the_requested_batch() {
        for response in [
            json!({"index": 1}),
            json!({"results": []}),
            json!({"results": [{}, {}]}),
            json!({}),
        ] {
            assert!(callbacks::<_, ()>(&[1], response).is_err());
        }
    }

    #[test]
    fn callback_returns_values_and_reports_remote_errors() {
        let value = json!({"x":[1, "two"]});
        let item = json!({"result": encode(Ok(&value)).unwrap()});
        assert_eq!(decode::<Value>(&item).unwrap(), value);
        let item = json!({"result": encode::<()>(Err("boom".into())).unwrap()});
        assert_eq!(decode::<()>(&item).unwrap_err().to_string(), "boom");
        assert!(decode::<()>(&json!({"error":"stopped"})).is_err());
        assert!(decode::<()>(&json!({"result":"??"})).is_err());
        assert!(decode::<()>(&json!({})).is_err());
    }

    #[test]
    fn callback_limit_counts_the_serialized_envelope() {
        let overhead = serde_json::to_vec(&Ok::<_, String>("")).unwrap().len();
        let value = "x".repeat(48_000 - overhead);
        let item = json!({"result": encode(Ok(&value)).unwrap()});
        assert_eq!(decode::<String>(&item).unwrap(), value);
        let item = json!({"result": encode(Ok(value + "!")).unwrap()});
        assert!(
            decode::<String>(&item)
                .unwrap_err()
                .to_string()
                .contains("48000")
        );
    }

    #[tokio::test]
    async fn control_request_limit_includes_the_encoded_path_and_body() -> Result<()> {
        let path = signal_path("x /?");
        let value = "x".repeat(MAX_PATH_AND_BODY - path.len() - 2);
        encode_request(&path, Some(json!(value)))?;
        let too_big = json!(value + "x");
        for result in [
            signal("x /?", too_big.clone()),
            signal_async("x /?", too_big).await,
        ] {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("guest control request exceeds")
            );
        }
        assert!(encode_request(&"x".repeat(MAX_PATH_AND_BODY + 1), None).is_err());
        let envelope = callback_result(Ok("x".repeat(47_990)))?;
        encode_request("/fork", Some(envelope))?;
        Ok(())
    }

    #[tokio::test]
    async fn invalid_batch_sizes_fail_before_contacting_the_guest() {
        for size in [0, 257] {
            let inputs = vec![0; size];
            assert!(branches(&inputs).is_err());
            assert!(fork_map(&inputs, |_| ()).is_err());
            assert!(branches_async(&inputs).await.is_err());
            assert!(fork_map_async(&inputs, async |_| ()).await.is_err());
        }
    }
}

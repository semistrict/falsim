//! Guest operations. Each request goes through the simulated switch.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::FutureExt;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, StatusCode, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::net::TcpStream;

mod audit;
pub use audit::{AuditVariant, Observation, audit, audit_async, audit_map, audit_map_async};
mod response;
pub use response::{
    ResponseAction, ResponseArm, ResponseMatch, arm_response, arm_response_async, arm_response_id,
    arm_response_id_async, arm_response_site, arm_response_site_async, response_point,
    response_point_async, response_point_id, response_point_id_async, response_point_site,
    response_point_site_async,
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

fn request(path: &str, body: Option<Value>) -> Result<Value> {
    let body = encode_request(path, body)?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into();
    let url = format!("http://falsim{path}");
    let mut response = match body {
        Some(payload) => agent
            .post(&url)
            .content_type("application/json")
            .send(payload)?,
        None => agent.get(&url).call()?,
    };
    let status = response.status();
    let bytes = response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE as u64)
        .read_to_vec()?;
    decode_response(path, status, &bytes)
}

async fn request_async(path: &str, body: Option<Value>) -> Result<Value> {
    let body = encode_request(path, body)?;
    let stream = TcpStream::connect(("falsim", 80)).await?;
    exchange(stream, path, body).await
}

async fn exchange(stream: TcpStream, path: &str, body: Option<Vec<u8>>) -> Result<Value> {
    let builder = Request::builder()
        .uri(path)
        .header("Host", "falsim")
        .header("Connection", "close");
    let request = match body {
        Some(payload) => builder
            .method("POST")
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(payload)))?,
        None => builder.body(Full::new(Bytes::new()))?,
    };
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    // Drive the socket in this future. Dropping the request also drops its
    // connection, even when the switch has parked a fork or barrier.
    let response = async move {
        let response = sender.send_request(request).await?;
        let status = response.status();
        let bytes = Limited::new(response.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(anyhow::Error::from_boxed)?
            .to_bytes();
        decode_response(path, status, &bytes)
    };
    tokio::pin!(response);
    tokio::select! {
        result = &mut response => result,
        done = connection => {
            done?;
            response.await
        }
    }
}

fn decode_response(path: &str, status: StatusCode, bytes: &[u8]) -> Result<Value> {
    ensure!(
        status.is_success(),
        "{path} ({status}): {}",
        String::from_utf8_lossy(bytes)
    );
    Ok(serde_json::from_slice(bytes)?)
}

fn decode_symbol_ids(response: &Value, expected: usize) -> Result<Vec<u32>> {
    let ids = response
        .get("ids")
        .and_then(Value::as_array)
        .context("/symbols response missing ids array")?;
    ensure!(
        ids.len() == expected,
        "/symbols returned {} ids for {} names",
        ids.len(),
        expected
    );
    let mut out = Vec::with_capacity(expected);
    for (idx, val) in ids.iter().enumerate() {
        let raw = val
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .with_context(|| format!("/symbols returned invalid id at index {idx}: {val}"))?;
        out.push(raw);
    }
    Ok(out)
}

/// Registers all pending `Probe`, `Buggify`, `Assertion`, `Signal`, `ObsKey`,
/// and `ResponseSite` objects with `POST http://falsim/symbols` in one batch
/// request and binds their host-assigned canonical IDs atomically.
pub(crate) fn flush_pending_symbols() -> Result<usize> {
    let batch = falsim_sdk::objects::pending_symbol_slots();
    if batch.is_empty() {
        return Ok(0);
    }
    let names: Vec<&str> = batch.iter().map(|s| s.name()).collect();
    let response = request("/symbols", Some(json!({ "symbols": names })))?;
    let ids = decode_symbol_ids(&response, batch.len())?;
    falsim_sdk::objects::commit_symbol_slots(&batch, &ids);
    Ok(batch.len())
}

/// Async version of [`flush_pending_symbols`].
pub(crate) async fn flush_pending_symbols_async() -> Result<usize> {
    let batch = falsim_sdk::objects::pending_symbol_slots();
    if batch.is_empty() {
        return Ok(0);
    }
    let names: Vec<&str> = batch.iter().map(|s| s.name()).collect();
    let response = request_async("/symbols", Some(json!({ "symbols": names }))).await?;
    let ids = decode_symbol_ids(&response, batch.len())?;
    falsim_sdk::objects::commit_symbol_slots(&batch, &ids);
    Ok(batch.len())
}

/// Identity and peers of the current guest. Transparently registers any pending
/// simulation objects (`Probe`, `Buggify`, `Assertion`, `ObsKey`, `Signal`,
/// `ResponseSite`) before reading `/meta`.
pub fn meta() -> Result<Value> {
    let _ = flush_pending_symbols()?;
    request("/meta", None)
}

/// Read guest metadata without blocking the Tokio executor. Transparently
/// registers any pending simulation objects before reading `/meta`.
pub async fn meta_async() -> Result<Value> {
    let _ = flush_pending_symbols_async().await?;
    request_async("/meta", None).await
}

pub(crate) const CHECKPOINT: &str = "falsim-rust-checkpoint";

/// End setup for a search configured with `Explore::from_checkpoint`.
/// The simulated switch observes this signal before the guest receives its
/// acknowledgement, so work following this call belongs to the branch.
pub fn checkpoint() -> Result<()> {
    let _ = flush_pending_symbols()?;
    signal(CHECKPOINT, json!({})).map(drop)
}

/// Asynchronous variant of [`checkpoint`].
pub async fn checkpoint_async() -> Result<()> {
    let _ = flush_pending_symbols_async().await?;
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

/// Emit a signal addressed by canonical up-front [`crate::SymbolDef`].
pub fn signal_id(sym: crate::SymbolDef, payload: Value) -> Result<Value> {
    request(&format!("/signal/id/{}", sym.id), Some(payload))
}

/// Async version of [`signal_id`].
pub async fn signal_id_async(sym: crate::SymbolDef, payload: Value) -> Result<Value> {
    request_async(&format!("/signal/id/{}", sym.id), Some(payload)).await
}

/// Invoke a guest control operation, e.g. `call("status", json!({}))`.
pub fn call(op: &str, payload: Value) -> Result<Value> {
    let _ = flush_pending_symbols()?;
    request(&format!("/sim/{op}"), Some(payload))
}

/// Invoke a guest control operation without blocking the Tokio executor.
pub async fn call_async(op: &str, payload: Value) -> Result<Value> {
    let _ = flush_pending_symbols_async().await?;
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

/// Emit one structured observation addressed by canonical [`crate::SymbolDef`]
/// key and optional numeric `node_id`.
pub fn observe_id(
    node_id: Option<u32>,
    key: crate::SymbolDef,
    value: impl Serialize,
) -> Result<Value> {
    let mut body = json!({ "key_id": key.id, "value": serde_json::to_value(value)? });
    if let Some(id) = node_id {
        body["node_id"] = json!(id);
    }
    call("observe", body)
}

/// Async version of [`observe_id`].
pub async fn observe_id_async(
    node_id: Option<u32>,
    key: crate::SymbolDef,
    value: impl Serialize,
) -> Result<Value> {
    let mut body = json!({ "key_id": key.id, "value": serde_json::to_value(value)? });
    if let Some(id) = node_id {
        body["node_id"] = json!(id);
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
    static CHECKPOINT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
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
    let _ = flush_pending_symbols()?;
    Ok(serde_json::from_value(request(&path, Some(body))?)?)
}

/// Async version of [`operations`].
pub async fn operations_async<T: Serialize + DeserializeOwned>(seeds: &[Vec<T>]) -> Result<Vec<T>> {
    let (path, body) = operation_request(seeds)?;
    let _ = flush_pending_symbols_async().await?;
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
    let _ = flush_pending_symbols()?;
    Ok(serde_json::from_value(request("/fork", Some(body))?)?)
}

/// Continue the cluster once per value from a Tokio task.
pub async fn branches_async<T: Serialize + DeserializeOwned>(values: &[T]) -> Result<Branch<T>> {
    let body = branch_request(values)?;
    let _ = flush_pending_symbols_async().await?;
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
    let _ = flush_pending_symbols()?;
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
    let _ = flush_pending_symbols_async().await?;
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
        let client = TcpStream::connect(listener.local_addr()?).await?;
        let (peer, _) = listener.accept().await?;
        let mut peer = BufReader::new(peer);
        let mut pending = Box::pin(exchange(client, "/meta", None));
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

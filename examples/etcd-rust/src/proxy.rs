//! Async HTTP/1.1 reverse proxy running on the `proxy` node that parks
//! committed `POST /v3/kv/put` replies at `sim::response_point_async`.

use std::io;
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use falsim_test::{ResponseSite, sim};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::TcpListener;

use crate::client::parse_i64_field;

/// Environment variable set on the `proxy` guest node to enable `reply_proxy`.
pub const ENV_VAR: &str = "ETCD_REPLY_PROXY";

/// Falsim response-point site name for parked etcd `PUT` replies.
pub const REPLY_SITE: &str = "etcd.put.reply";

/// Context published to the driver when a committed `PUT` reply is held.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PutReplyHit {
    pub target: String,
    pub key: String,
    pub revision: i64,
}

async fn proxy_request(
    client: Client,
    reply_site: ResponseSite,
    req: Request<Incoming>,
) -> std::result::Result<Response<Full<Bytes>>, io::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let target = req
        .headers()
        .get("x-etcd-target")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let key = req
        .headers()
        .get("x-etcd-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    if target.is_empty() {
        return Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::new()))
            .expect("valid response"));
    }

    let req_body = req
        .into_body()
        .collect()
        .await
        .map_err(io::Error::other)?
        .to_bytes();

    let upstream = client
        .post(format!("http://{target}{path}"))
        .header("content-type", "application/json")
        .timeout(Duration::from_secs(5))
        .body(req_body)
        .send()
        .await
        .map_err(io::Error::other)?;
    let status = upstream.status();
    let resp_body = upstream.bytes().await.map_err(io::Error::other)?;

    if method == hyper::Method::POST && path == "/v3/kv/put" && status.is_success() {
        let parsed: Value = serde_json::from_slice(&resp_body).map_err(io::Error::other)?;
        let revision = parse_i64_field(&parsed["header"]["revision"])
            .ok_or_else(|| io::Error::other("missing revision in etcd put reply"))?;
        let ctx = PutReplyHit {
            target,
            key,
            revision,
        };
        // Park after etcd committed the write to Raft and before returning
        // `200 OK` to the client. Returning Err aborts the connection without
        // writing any HTTP response bytes.
        if !sim::response_point_site_async(&reply_site, ctx)
            .await
            .map_err(io::Error::other)?
        {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "suppressed",
            ));
        }
    }

    Ok(Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(resp_body))
        .expect("valid response"))
}

/// Listens on `0.0.0.0:2379` and forwards requests to the `x-etcd-target` node.
pub async fn serve() -> Result<()> {
    let reply_site = ResponseSite::new(REPLY_SITE);
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .build()?;
    let listener = TcpListener::bind("0.0.0.0:2379").await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let client = client.clone();
        let reply_site = reply_site.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            if let Err(err) = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(
                    io,
                    service_fn(move |req| proxy_request(client.clone(), reply_site.clone(), req)),
                )
                .await
            {
                let msg = err.to_string();
                if !msg.contains("suppressed") {
                    eprintln!("reply_proxy error: {msg}");
                }
            }
        });
    }
}

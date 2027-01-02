//! Cooperative service reply boundaries in guided tests.
use super::{call, call_async, flush_pending_symbols, flush_pending_symbols_async};
use anyhow::{Context, Result, ensure};
pub use falsim_trace::intervention::ResponseAction;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::time::Duration;

/// A one-shot selector owned by this driver boot.
#[derive(Clone, Copy, Debug, Deserialize)]
pub struct ResponseArm {
    id: usize,
}

/// Context supplied by the service after committing the change.
#[derive(Debug, Deserialize)]
pub struct ResponseMatch<T> {
    pub context: T,
    pub boot: u32,
    pub at_ns: u64,
    pub seq: u64,
}

fn arm(node: &str, site: &str, filter: impl Serialize) -> Result<Value> {
    Ok(json!({"action":"arm", "node":node, "site":site, "filter":serde_json::to_value(filter)?}))
}

/// Hold the first response on this node and site matching all filter fields.
pub fn arm_response(node: &str, site: &str, filter: impl Serialize) -> Result<ResponseArm> {
    Ok(serde_json::from_value(call(
        "intervention",
        arm(node, site, filter)?,
    )?)?)
}

fn arm_id(node: &str, site: crate::SymbolDef, filter: impl Serialize) -> Result<Value> {
    Ok(json!({"action":"arm", "node":node, "site_id":site.id, "filter":serde_json::to_value(filter)?}))
}

/// Hold the first response on `node` at canonical [`crate::SymbolDef`] `site`.
pub fn arm_response_id(
    node: &str,
    site: crate::SymbolDef,
    filter: impl Serialize,
) -> Result<ResponseArm> {
    Ok(serde_json::from_value(call(
        "intervention",
        arm_id(node, site, filter)?,
    )?)?)
}

/// Async version of [`arm_response_id`].
pub async fn arm_response_id_async(
    node: &str,
    site: crate::SymbolDef,
    filter: impl Serialize,
) -> Result<ResponseArm> {
    Ok(serde_json::from_value(
        call_async("intervention", arm_id(node, site, filter)?).await?,
    )?)
}

/// Hold the first response on `node` at a [`crate::ResponseSite`] object,
/// registering pending symbols transparently if needed.
pub fn arm_response_site(
    node: &str,
    site: &crate::ResponseSite,
    filter: impl Serialize,
) -> Result<ResponseArm> {
    if site.id().is_none() {
        let _ = flush_pending_symbols()?;
    }
    let id = site
        .id()
        .with_context(|| format!("ResponseSite {:?} was not bound after registration", site.name()))?;
    arm_response_id(node, crate::SymbolDef::new(id, site.name()), filter)
}

/// Async version of [`arm_response_site`].
pub async fn arm_response_site_async(
    node: &str,
    site: &crate::ResponseSite,
    filter: impl Serialize,
) -> Result<ResponseArm> {
    if site.id().is_none() {
        let _ = flush_pending_symbols_async().await?;
    }
    let id = site
        .id()
        .with_context(|| format!("ResponseSite {:?} was not bound after registration", site.name()))?;
    arm_response_id_async(node, crate::SymbolDef::new(id, site.name()), filter).await
}

/// Async version of [arm_response].
pub async fn arm_response_async(
    node: &str,
    site: &str,
    filter: impl Serialize,
) -> Result<ResponseArm> {
    Ok(serde_json::from_value(
        call_async("intervention", arm(node, site, filter)?).await?,
    )?)
}

impl ResponseArm {
    fn query(self) -> Value {
        json!({"action":"poll", "id":self.id})
    }

    /// Return the full typed context once the service has reached the point.
    pub fn poll<T: DeserializeOwned>(self) -> Result<Option<ResponseMatch<T>>> {
        Ok(serde_json::from_value(
            call("intervention", self.query())?["hit"].take(),
        )?)
    }

    /// Async version of [Self::poll].
    pub async fn poll_async<T: DeserializeOwned>(self) -> Result<Option<ResponseMatch<T>>> {
        Ok(serde_json::from_value(
            call_async("intervention", self.query()).await?["hit"].take(),
        )?)
    }

    fn decision(self, decision: ResponseAction) -> Value {
        json!({"action":"resolve", "id":self.id, "decision":decision})
    }

    /// Resolve the held response once in this continuation.
    pub fn resolve(self, decision: ResponseAction) -> Result<()> {
        call("intervention", self.decision(decision)).map(drop)
    }

    /// Async version of [Self::resolve].
    pub async fn resolve_async(self, decision: ResponseAction) -> Result<()> {
        call_async("intervention", self.decision(decision))
            .await
            .map(drop)
    }
}

fn point(site: &str, context: impl Serialize) -> Result<Value> {
    Ok(json!({"action":"point","site":site,"context":serde_json::to_value(context)?}))
}

fn delivery(mut reply: Value) -> Result<(bool, Option<Duration>)> {
    Ok(match serde_json::from_value(reply["decision"].take())? {
        ResponseAction::Deliver => (true, None),
        ResponseAction::Suppress => (false, None),
        ResponseAction::DelayMs(ms) => {
            ensure!((1..=60000).contains(&ms), "invalid response delay");
            (true, Some(Duration::from_millis(ms)))
        }
    })
}

/// Call after success, before sending a reply. Send only when this returns true.
/// Drop application locks before calling so other operations can progress.
pub fn response_point(site: &str, context: impl Serialize) -> Result<bool> {
    let (send, wait) = delivery(call("intervention", point(site, context)?)?)?;
    if let Some(duration) = wait {
        std::thread::sleep(duration);
    }
    Ok(send)
}

fn point_id(site: crate::SymbolDef, context: impl Serialize) -> Result<Value> {
    Ok(json!({"action":"point","site_id":site.id,"context":serde_json::to_value(context)?}))
}

/// Call after success, before sending a reply, addressed by canonical
/// [`crate::SymbolDef`] `site`.
pub fn response_point_id(site: crate::SymbolDef, context: impl Serialize) -> Result<bool> {
    let (send, wait) = delivery(call("intervention", point_id(site, context)?)?)?;
    if let Some(duration) = wait {
        std::thread::sleep(duration);
    }
    Ok(send)
}

/// Async version of [`response_point_id`].
pub async fn response_point_id_async(
    site: crate::SymbolDef,
    context: impl Serialize,
) -> Result<bool> {
    let (send, wait) = delivery(call_async("intervention", point_id(site, context)?).await?)?;
    if let Some(duration) = wait {
        tokio::time::sleep(duration).await;
    }
    Ok(send)
}

/// Call after success, before sending a reply, addressed by a
/// [`crate::ResponseSite`] object (registering pending symbols transparently if
/// needed).
pub fn response_point_site(site: &crate::ResponseSite, context: impl Serialize) -> Result<bool> {
    if site.id().is_none() {
        let _ = flush_pending_symbols()?;
    }
    let id = site
        .id()
        .with_context(|| format!("ResponseSite {:?} was not bound after registration", site.name()))?;
    response_point_id(crate::SymbolDef::new(id, site.name()), context)
}

/// Async version of [`response_point_site`].
pub async fn response_point_site_async(
    site: &crate::ResponseSite,
    context: impl Serialize,
) -> Result<bool> {
    if site.id().is_none() {
        let _ = flush_pending_symbols_async().await?;
    }
    let id = site
        .id()
        .with_context(|| format!("ResponseSite {:?} was not bound after registration", site.name()))?;
    response_point_id_async(crate::SymbolDef::new(id, site.name()), context).await
}

/// Hold this task's response without blocking the Tokio executor.
pub async fn response_point_async(site: &str, context: impl Serialize) -> Result<bool> {
    let (send, wait) = delivery(call_async("intervention", point(site, context)?).await?)?;
    if let Some(duration) = wait {
        tokio::time::sleep(duration).await;
    }
    Ok(send)
}

//! Bounded, disposable computations in a guided test.
use super::{call, call_async};
use anyhow::{Context, Result, bail, ensure};
use futures_util::FutureExt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// One named program. Execute only the operations passed to the callback,
/// since the minimizer can remove operations from this input.
#[derive(Debug, Serialize)]
#[must_use]
pub struct AuditVariant<O> {
    name: String,
    operations: Vec<O>,
    timeout_ms: u64,
}

impl<O> AuditVariant<O> {
    /// The default virtual deadline is five seconds per copy.
    pub fn new(name: impl Into<String>, operations: Vec<O>) -> Self {
        Self {
            name: name.into(),
            operations,
            timeout_ms: 5000,
        }
    }

    /// Limit this computation to 1 through 60,000 virtual milliseconds.
    pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

/// A stable path witness and the value the driver wants to compare.
/// Derive evidence from work actually completed in the child.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Observation<T> {
    pub evidence: String,
    pub value: T,
}

impl<T> Observation<T> {
    pub fn new(evidence: impl Into<String>, value: T) -> Self {
        Self {
            evidence: evidence.into(),
            value,
        }
    }
}

fn batch<O: Serialize>(observation: &str, variants: &[AuditVariant<O>]) -> Result<Value> {
    ensure!(
        (1..=8).contains(&variants.len()),
        "expected 1 to 8 audit variants"
    );
    Ok(json!({"observation":observation,"variants":serde_json::to_value(variants)?}))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Response<O, T> {
    Parent { results: Vec<Observation<T>> },
    Child { index: usize, operations: Vec<O> },
}

fn results<T>(items: Vec<Observation<T>>, count: usize) -> Result<Vec<Observation<T>>> {
    ensure!(items.len() == count, "incomplete audit results");
    Ok(items)
}

fn returned<T: Serialize>(result: std::thread::Result<Result<Observation<T>>>) -> Value {
    let error = match result {
        Ok(Ok(obs)) => match serde_json::to_value(obs) {
            Ok(body) if serde_json::to_vec(&body).is_ok_and(|b| b.len() <= 8192) => return body,
            Ok(_) => "oversized audit observation".to_owned(),
            Err(e) => e.to_string(),
        },
        Ok(Err(e)) => format!("{e:#}"),
        Err(payload) => {
            let detail = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("non-string panic");
            format!("audit callback panicked: {detail}")
        }
    };
    falsim_sdk::sim::audit_error(&error)
}

/// Run every program from one cluster checkpoint. Only the parent receives
/// observations, in variant order. Any unsuccessful child fails the branch.
pub fn audit_map<O: Serialize + DeserializeOwned, T: Serialize + DeserializeOwned>(
    observation: &str,
    variants: &[AuditVariant<O>],
    f: impl FnOnce(&str, &[O]) -> Result<Observation<T>>,
) -> Result<Vec<Observation<T>>> {
    let response = call("audit", batch(observation, variants)?)?;
    match serde_json::from_value::<Response<O, T>>(response)? {
        Response::Parent { results: items } => results(items, variants.len()),
        Response::Child { index, operations } => {
            let variant = variants.get(index).context("invalid audit child")?;
            let result = catch_unwind(AssertUnwindSafe(|| f(&variant.name, &operations)));
            call("audit-return", returned(result))?;
            bail!("audit child resumed after returning")
        }
    }
}

/// Async version of [audit_map]. Captures stay inside the checkpoint.
pub async fn audit_map_async<O: Serialize + DeserializeOwned, T: Serialize + DeserializeOwned>(
    observation: &str,
    variants: &[AuditVariant<O>],
    f: impl AsyncFnOnce(&str, &[O]) -> Result<Observation<T>>,
) -> Result<Vec<Observation<T>>> {
    let response = call_async("audit", batch(observation, variants)?).await?;
    match serde_json::from_value::<Response<O, T>>(response)? {
        Response::Parent { results: items } => results(items, variants.len()),
        Response::Child { index, operations } => {
            let variant = variants.get(index).context("invalid audit child")?;
            let result = AssertUnwindSafe(async { f(&variant.name, &operations).await })
                .catch_unwind()
                .await;
            call_async("audit-return", returned(result)).await?;
            bail!("audit child resumed after returning")
        }
    }
}

/// Run one destructive check and return to the original workload.
pub fn audit<T: Serialize + DeserializeOwned>(
    name: &str,
    f: impl FnOnce() -> Result<Observation<T>>,
) -> Result<Observation<T>> {
    audit_map(name, &[AuditVariant::<()>::new(name, vec![])], |_, _| f())?
        .pop()
        .context("missing observation")
}

/// Async version of [audit].
pub async fn audit_async<T: Serialize + DeserializeOwned>(
    name: &str,
    f: impl AsyncFnOnce() -> Result<Observation<T>>,
) -> Result<Observation<T>> {
    audit_map_async(
        name,
        &[AuditVariant::<()>::new(name, vec![])],
        async |_, _| f().await,
    )
    .await?
    .pop()
    .context("missing observation")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_and_error_identity_include_the_tail() {
        let long = "x".repeat(500);
        let a = returned::<()>(Err(Box::new(format!("{long}lost value"))));
        let b = returned::<()>(Err(Box::new(format!("{long}missing fixture"))));
        assert_ne!(a, b);
        assert!(a["error"].as_str().unwrap().len() <= 256);
        let panic = returned::<()>(Err(Box::new("lost value")));
        assert!(panic["error"].as_str().unwrap().contains("lost value"));
        assert_ne!(panic, returned::<()>(Err(Box::new("missing fixture"))));
    }
}

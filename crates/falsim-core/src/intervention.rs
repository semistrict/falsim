//! One-shot response gates for guided exploration. The switch parks exactly
//! one HTTP request. Its waiter lives in the VM checkpoint and its owner and
//! decision live in the observer copied alongside that checkpoint.
use crate::explore::Operation;
use crate::guest_control::GuestControlResponse;
use anyhow::{Context, Result, ensure};
use falsim_trace::intervention::ResponseAction;
use falsim_vmm::{cluster::Cluster, control::ControlSignal, net::FaultKind};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_ARMS: usize = 64;
const MAX_FIELDS: usize = 16;
const MAX_STRING: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Hit {
    pub boot: u32,
    pub seq: u64,
    pub at_ns: u64,
    pub context: Operation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Intervention {
    pub driver: usize,
    pub driver_boot: u32,
    pub node: String,
    pub site: String,
    pub filter: Operation,
    pub armed_at_ns: u64,
    pub hit: Option<Hit>,
    #[serde(deserialize_with = "optional_decision")]
    pub decision: Option<ResponseAction>,
    pub decided_at_ns: Option<u64>,
}

impl Intervention {
    /// A campaign cutoff may precede the hit or the driver's decision.
    /// Compare all evidence already observed, including exact timestamps.
    pub(crate) fn extends(&self, prefix: &Self) -> bool {
        let mut observed = self.clone();
        if prefix.hit.is_none() {
            observed.hit = None;
        }
        if prefix.decision.is_none() {
            observed.decision = None;
            observed.decided_at_ns = None;
        }
        observed == *prefix
    }

    // Shrinking can move a request and change the switch sequence number.
    pub(crate) fn identity(&self) -> String {
        serde_json::to_string(&(
            self.driver,
            self.driver_boot,
            &self.node,
            &self.site,
            &self.filter,
            self.hit.as_ref().map(|h| (h.boot, &h.context)),
            self.decision,
        ))
        .expect("serializable intervention")
    }
}

impl std::fmt::Display for Intervention {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} at {} (filter {})",
            self.node,
            self.site,
            self.filter.as_json()
        )?;
        let Some(hit) = &self.hit else {
            return f.write_str(" never matched");
        };
        write!(
            f,
            " boot {} #{} at {}ns {}",
            hit.boot,
            hit.seq,
            hit.at_ns,
            hit.context.as_json()
        )?;
        match self.decision {
            Some(d) => write!(f, " {}", json!(d)),
            None => f.write_str(" never resolved"),
        }
    }
}

#[derive(Clone, Debug)]
struct Gate {
    record: Intervention,
    filter: Value,
    waiter: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Controller(Vec<Gate>);

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Arm {
        #[serde(default)]
        node: Option<String>,
        #[serde(default)]
        node_id: Option<u32>,
        #[serde(default)]
        site: Option<String>,
        #[serde(default)]
        site_id: Option<u32>,
        filter: Value,
    },
    Point {
        #[serde(default)]
        site: Option<String>,
        #[serde(default)]
        site_id: Option<u32>,
        context: Value,
    },
    Poll {
        id: usize,
    },
    Resolve {
        id: usize,
        #[serde(deserialize_with = "decision")]
        decision: ResponseAction,
    },
}

// Serde also accepts {"suppress":null} for a unit variant. Only accept
// the documented strings and a single delay_ms field on the HTTP wire.
fn decision<'de, D: serde::Deserializer<'de>>(d: D) -> Result<ResponseAction, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged, deny_unknown_fields)]
    enum Wire {
        Unit(String),
        Delay { delay_ms: u64 },
    }
    match Wire::deserialize(d).map_err(|_| serde::de::Error::custom("invalid response decision"))? {
        Wire::Unit(s) if s == "deliver" => Ok(ResponseAction::Deliver),
        Wire::Unit(s) if s == "suppress" => Ok(ResponseAction::Suppress),
        Wire::Delay { delay_ms } if (1..=60_000).contains(&delay_ms) => {
            Ok(ResponseAction::DelayMs(delay_ms))
        }
        _ => Err(serde::de::Error::custom("invalid response decision")),
    }
}

fn optional_decision<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ResponseAction>, D::Error> {
    if !d.is_human_readable() {
        return Option::<ResponseAction>::deserialize(d);
    }
    #[derive(Deserialize)]
    struct Strict(#[serde(deserialize_with = "decision")] ResponseAction);
    Ok(Option::<Strict>::deserialize(d)?.map(|s| s.0))
}

fn live(cluster: &Cluster, node: usize, boot: u32) -> bool {
    cluster.node_boot_count(node) == boot
        && !cluster.node_is_crashed(node)
        && !cluster.node_exited(node)
}

fn validate(site: &str, context: &Value) -> Result<()> {
    ensure!(
        !site.trim().is_empty() && site.len() <= MAX_STRING,
        "invalid intervention site"
    );
    let fields = context
        .as_object()
        .context("context must be a JSON object")?;
    ensure!(fields.len() <= MAX_FIELDS, "too many intervention fields");
    for (key, value) in fields {
        ensure!(
            !key.is_empty()
                && key.len() <= MAX_STRING
                && (value.is_boolean()
                    || value.is_u64()
                    || value.as_str().is_some_and(|s| s.len() <= MAX_STRING)),
            "expected bounded string, boolean or unsigned integer field"
        );
    }
    Ok(())
}

pub(crate) struct Update {
    pub state: Controller,
    pub replies: Vec<FaultKind>,
}

fn release(node: usize, name: String, status: u16, body: Value) -> FaultKind {
    let reply = GuestControlResponse::json(status, body);
    FaultKind::ControlRelease {
        name,
        node: Some(node),
        status,
        content_type: Some(reply.content_type.into()),
        body: reply.body,
    }
}

impl Controller {
    pub(crate) fn records(&self) -> Vec<Intervention> {
        self.0.iter().map(|g| g.record.clone()).collect()
    }

    pub(crate) fn check(&self, reasons: &mut Vec<String>) {
        self.check_since(&Self::default(), reasons);
    }

    #[cfg(test)]
    pub(crate) fn with_unmatched_arm() -> Self {
        Self(vec![Gate {
            record: Intervention {
                driver: 0,
                driver_boot: 1,
                node: "backup".into(),
                site: "reply".into(),
                filter: json!({}).into(),
                armed_at_ns: 10,
                hit: None,
                decision: None,
                decided_at_ns: None,
            },
            filter: json!({}),
            waiter: None,
        }])
    }

    pub(crate) fn check_since(&self, parent: &Self, reasons: &mut Vec<String>) {
        for (id, gate) in self.0.iter().enumerate().skip(parent.0.len()) {
            let r = &gate.record;
            if r.decision.is_none() {
                // Keep incidental request times and sequence numbers out of
                // failure reasons. The outcome carries the full evidence.
                let problem = if r.hit.is_none() {
                    "never matched"
                } else {
                    "never resolved"
                };
                reasons.push(format!(
                    "intervention {id} on {} at {} {problem} (filter {})",
                    r.node,
                    r.site,
                    r.filter.as_json()
                ));
            }
        }
    }

    /// Stage both the guest releases and the observer change. Rejections
    /// leave any active waiter available to the original driver.
    pub(crate) fn stage(
        &self,
        sig: &ControlSignal,
        cluster: &Cluster,
        names: &[String],
        is_driver: impl Fn(usize) -> bool,
    ) -> Update {
        // Another signal in the same round can have restarted the sender.
        // Never deliver an old reply to the replacement or consume a gate.
        if !cluster.waiting_for(sig)
            || cluster.node_is_crashed(sig.node)
            || cluster.node_exited(sig.node)
        {
            return Update {
                state: self.clone(),
                replies: Vec::new(),
            };
        }
        let mut state = self.clone();
        let mut replies = Vec::new();
        let result = state.handle(sig, cluster, names, is_driver, &mut replies);
        match result {
            Ok(Some(body)) => replies.push(release(sig.node, sig.name.clone(), 200, body)),
            Ok(None) => {}
            Err(error) => {
                return Update {
                    state: self.clone(),
                    replies: vec![release(
                        sig.node,
                        sig.name.clone(),
                        400,
                        json!({"error":error.to_string()}),
                    )],
                };
            }
        }
        Update { state, replies }
    }

    fn handle(
        &mut self,
        sig: &ControlSignal,
        cluster: &Cluster,
        names: &[String],
        is_driver: impl Fn(usize) -> bool,
        releases: &mut Vec<FaultKind>,
    ) -> Result<Option<Value>> {
        let now = sig.ns;
        let boot = cluster.node_boot_count(sig.node);
        let request: Request = serde_json::from_str(&sig.payload)?;
        ensure!(
            is_driver(sig.node) || matches!(request, Request::Point { .. }),
            "only the driver may control a response gate"
        );
        match request {
            Request::Arm {
                node,
                node_id,
                site,
                site_id,
                filter,
            } => {
                let (target, node) = match (node_id, node) {
                    (Some(id), _) => {
                        let idx = id as usize;
                        let name = names.get(idx).cloned().context("unknown service node id")?;
                        (idx, name)
                    }
                    (None, Some(name)) => {
                        let idx = names
                            .iter()
                            .position(|n| n == &name)
                            .context("unknown service node")?;
                        (idx, name)
                    }
                    (None, None) => anyhow::bail!("arm requires `node` or `node_id`"),
                };
                let site = match (site_id, site) {
                    (Some(id), _) => cluster
                        .upfront_symbols()
                        .name_for(id)
                        .map(str::to_owned)
                        .context("unknown intervention site symbol id")?,
                    (None, Some(s)) => s,
                    (None, None) => anyhow::bail!("arm requires `site` or `site_id`"),
                };
                validate(&site, &filter)?;
                ensure!(!is_driver(target), "arm a service node");
                let id = self.0.len();
                ensure!(id < MAX_ARMS, "too many interventions in this branch");
                self.0.push(Gate {
                    record: Intervention {
                        driver: sig.node,
                        driver_boot: boot,
                        node,
                        site,
                        filter: filter.clone().into(),
                        armed_at_ns: now,
                        hit: None,
                        decision: None,
                        decided_at_ns: None,
                    },
                    filter,
                    waiter: None,
                });
                Ok(Some(json!({"id":id})))
            }
            Request::Point {
                site,
                site_id,
                context,
            } => {
                let site = match (site_id, site) {
                    (Some(id), _) => cluster
                        .upfront_symbols()
                        .name_for(id)
                        .map(str::to_owned)
                        .context("unknown intervention site symbol id")?,
                    (None, Some(s)) => s,
                    (None, None) => anyhow::bail!("point requires `site` or `site_id`"),
                };
                validate(&site, &context)?;
                let Some(gate) = self.0.iter_mut().find(|gate| {
                    let r = &gate.record;
                    r.hit.is_none()
                        && live(cluster, r.driver, r.driver_boot)
                        && names[sig.node] == r.node
                        && r.site == site
                        && gate
                            .filter
                            .as_object()
                            .expect("validated")
                            .iter()
                            .all(|(k, v)| context.get(k) == Some(v))
                }) else {
                    return Ok(Some(json!({"decision":ResponseAction::Deliver})));
                };
                gate.record.hit = Some(Hit {
                    boot,
                    seq: sig.seq,
                    at_ns: now,
                    context: context.into(),
                });
                gate.waiter = Some(sig.name.clone());
                Ok(None)
            }
            Request::Poll { id } => {
                let gate = self.owned(id, sig.node, boot)?;
                Ok(Some(
                    json!({"hit":gate.record.hit, "decision":gate.record.decision}),
                ))
            }
            Request::Resolve { id, decision } => {
                let gate = self.owned(id, sig.node, boot)?;
                let hit = gate
                    .record
                    .hit
                    .as_ref()
                    .context("intervention has not matched")?;
                let name = gate
                    .waiter
                    .take()
                    .context("intervention already resolved")?;
                let node = names
                    .iter()
                    .position(|n| n == &gate.record.node)
                    .context("service disappeared")?;
                ensure!(
                    live(cluster, node, hit.boot)
                        && cluster
                            .waiting_barriers()
                            .iter()
                            .any(|(i, n)| *i == node && n == &name),
                    "matched response is no longer waiting"
                );
                gate.record.decision = Some(decision);
                gate.record.decided_at_ns = Some(now);
                releases.push(release(node, name, 200, json!({"decision":decision})));
                Ok(Some(json!({"ok":true})))
            }
        }
    }

    fn owned(&mut self, id: usize, node: usize, boot: u32) -> Result<&mut Gate> {
        let gate = self.0.get_mut(id).context("unknown intervention")?;
        ensure!(
            (gate.record.driver, gate.record.driver_boot) == (node, boot),
            "wrong intervention owner or boot"
        );
        Ok(gate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_is_flat_typed_and_bounded_by_encoded_field_sizes() {
        let mut fields = json!({"id": u64::MAX, "ok":true, "text":"é".repeat(64)});
        for i in 3..MAX_FIELDS {
            fields[i.to_string()] = json!(i);
        }
        assert!(validate(&"x".repeat(MAX_STRING), &fields).is_ok());
        fields["extra"] = json!(true);
        assert!(validate("head", &fields).is_err());
        for value in [
            json!(-1),
            json!(1.5),
            json!(null),
            json!({}),
            json!([]),
            json!("é".repeat(65)),
        ] {
            assert!(validate("head", &json!({"field": value})).is_err());
        }
        assert!(validate(" ", &json!({})).is_err());
        assert!(validate(&"x".repeat(MAX_STRING + 1), &json!({})).is_err());
    }

    #[test]
    fn shrink_identity_ignores_only_time_and_sequence() {
        let mut gate = Intervention {
            driver: 0,
            driver_boot: 1,
            node: "head".into(),
            site: "ok".into(),
            filter: json!({"id":5}).into(),
            armed_at_ns: 7,
            hit: Some(Hit {
                boot: 2,
                seq: 4,
                at_ns: 8,
                context: json!({"id":5,"attempt":1}).into(),
            }),
            decision: Some(ResponseAction::Suppress),
            decided_at_ns: Some(9),
        };
        let raw = serde_json::to_value(&gate).unwrap();
        assert_eq!(
            serde_json::from_value::<Intervention>(raw.clone()).unwrap(),
            gate
        );
        for bad in [
            json!({"suppress":null}),
            json!({"delay_ms":0}),
            json!({"delay_ms":60001}),
        ] {
            let mut invalid = raw.clone();
            invalid["decision"] = bad;
            assert!(serde_json::from_value::<Intervention>(invalid).is_err());
        }
        let identity = gate.identity();
        gate.armed_at_ns = 2;
        gate.hit.as_mut().unwrap().seq = 1;
        gate.hit.as_mut().unwrap().at_ns = 3;
        gate.decided_at_ns = Some(4);
        assert_eq!(gate.identity(), identity);
        gate.decision = Some(ResponseAction::Deliver);
        assert_ne!(gate.identity(), identity);
        gate.decision = Some(ResponseAction::Suppress);
        gate.hit.as_mut().unwrap().boot += 1;
        assert_ne!(gate.identity(), identity);
        gate.hit.as_mut().unwrap().boot -= 1;
        gate.hit.as_mut().unwrap().context = json!({"id":5,"attempt":2}).into();
        assert_ne!(gate.identity(), identity);
    }
}

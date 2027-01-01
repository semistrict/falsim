//! Shared streaming Linear Temporal Logic (LTL) engine, cluster snapshot, and
//! Bombadil-inspired native Rust combinator DSL for online and offline Falsim
//! verification.

pub mod dsl;
pub mod engine;
pub mod monitor;
pub mod snapshot;
pub mod spec;

pub use self::dsl::{
    IntoFormula, LtlFormula, LtlProperty, RustDomain, ThunkFn, always, always_within, eventually,
    eventually_within, named, next, not, now, pure, release, release_within, thunk, until,
    until_within,
};
pub use self::monitor::{LtlMonitor, ObligationEvent, ObligationFrontier};
pub use self::snapshot::{
    AccessedFacts, ClusterSnapshot, SnapshotEvent, SnapshotView, VirtualDuration, VirtualTime,
};
pub use self::spec::{LtlFact, LtlPropertyResult, LtlPropertyStatus, LtlViolation};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::net_log::NetEvent;
    use crate::{Event, EventKind, Trace};

    fn mark_ev(step: u64, ns_ms: u64, text: &str) -> Event {
        Event {
            step,
            ns: ns_ms * 1_000_000,
            pid: 10,
            tid: 10,
            kind: EventKind::Mark {
                text: text.to_string(),
            },
        }
    }

    #[test]
    fn online_and_offline_streaming_match_with_cross_time_value_capture() {
        let props = || {
            vec![
                // Bounded partition recovery
                LtlProperty::new(
                    "partition_heals_fast",
                    always(|s: &SnapshotView<'_>| {
                        named("net_partition", s.net_partition()).implies(
                            eventually(thunk("net_heal", |s: &SnapshotView<'_>| s.net_heal()))
                                .within(Duration::from_millis(300)),
                        )
                    }),
                )
                .description("partitions heal within 300ms"),
                // Crash recovery
                LtlProperty::new(
                    "crash_recovers",
                    always(|s: &SnapshotView<'_>| {
                        named("store_crash", s.node_crashed(Some("store"))).implies(
                            eventually_within(
                                Duration::from_secs(1),
                                thunk("store_recovered", |s: &SnapshotView<'_>| {
                                    s.signal("store", "recovered")
                                }),
                            ),
                        )
                    }),
                ),
                // Tight bound fails with causal onset + violation timestamps
                LtlProperty::new(
                    "tight_heal_fails",
                    always(|s: &SnapshotView<'_>| {
                        named("net_partition", s.net_partition()).implies(eventually_within(
                            Duration::from_millis(100),
                            thunk("net_heal", |s: &SnapshotView<'_>| s.net_heal()),
                        ))
                    }),
                ),
                // Cross-time value capture: monotonic Raft term across steps
                LtlProperty::new(
                    "term_monotonic",
                    always(|s: &SnapshotView<'_>| {
                        if let Some(term) = s.obs_i64("store", "term") {
                            next(move |s: &SnapshotView<'_>| {
                                named(
                                    format!("term >= {term}"),
                                    s.obs_i64("store", "term").is_none_or(|t| t >= term),
                                )
                            })
                        } else {
                            pure(true)
                        }
                    }),
                ),
                // Vacuous implication (disk_power_loss never occurs -> UNMET)
                LtlProperty::new(
                    "vacuous_disk_recovery",
                    always(|s: &SnapshotView<'_>| {
                        named("disk_power_loss", s.disk_power_loss(None)).implies(
                            eventually_within(Duration::from_millis(500), |s: &SnapshotView<'_>| {
                                s.signal("store", "rebuilt")
                            }),
                        )
                    }),
                ),
            ]
        };

        let store_events = vec![
            mark_ev(10, 100, r#"{"falsim_signal":"ready"}"#),
            mark_ev(20, 700, r#"{"falsim_obs":{"term":2,"committed":0}}"#),
            mark_ev(30, 900, r#"{"falsim_obs":{"term":3,"committed":1}}"#),
            mark_ev(40, 1500, r#"{"falsim_signal":"recovered"}"#),
        ];
        let net_events = vec![
            NetEvent::Partition {
                ns: 200_000_000,
                blocked_pairs: 2,
                asymmetric: false,
            },
            NetEvent::Heal { ns: 450_000_000 },
            NetEvent::NodeCrash {
                ns: 600_000_000,
                node: 0,
            },
            NetEvent::NodeRestart {
                ns: 1_100_000_000,
                node: 0,
                boot_count: 2,
            },
        ];

        let store_trace = Trace {
            events: store_events.clone(),
            ..Trace::default()
        };

        // 1. Offline merge-sorted evaluation.
        let offline = LtlMonitor::offline_evaluate(
            props(),
            &[("store".to_string(), &store_trace)],
            &net_events,
            true,
        );

        // 2. Online streaming evaluation fed in identical virtual-time order.
        let mut online = LtlMonitor::new(vec!["store".into()], props(), true);
        online.on_guest_event(0, &store_events[0], 100_000_000);
        online.on_net_event(&net_events[0]);
        online.on_net_event(&net_events[1]);
        online.on_net_event(&net_events[2]);
        online.on_guest_event(0, &store_events[1], 700_000_000);
        online.on_guest_event(0, &store_events[2], 900_000_000);
        online.on_net_event(&net_events[3]);
        online.on_guest_event(0, &store_events[3], 1_500_000_000);
        let online_res = online.finalize(1_500_000_000);

        assert_eq!(offline, online_res);
        assert_eq!(offline[0].status, LtlPropertyStatus::Pass);
        assert_eq!(offline[1].status, LtlPropertyStatus::Pass);
        assert_eq!(offline[2].status, LtlPropertyStatus::Fail);
        assert_eq!(offline[2].violations[0].onset_ns, 200_000_000);
        assert_eq!(offline[2].violations[0].violation_ns, 450_000_000);
        assert!(!offline[2].violations[0].proof.is_empty());
        assert_eq!(offline[3].status, LtlPropertyStatus::Pass);
        assert_eq!(offline[4].status, LtlPropertyStatus::Unmet);
        assert_eq!(offline[4].antecedent_hits, 0);
    }

    #[test]
    fn cross_time_value_capture_catches_non_monotonic_term_regression() {
        let prop = LtlProperty::new(
            "term_monotonic",
            always(|s: &SnapshotView<'_>| {
                if let Some(term) = s.obs_i64("store", "term") {
                    next(move |s: &SnapshotView<'_>| {
                        named(
                            format!("term >= {term}"),
                            s.obs_i64("store", "term").is_none_or(|t| t >= term),
                        )
                    })
                } else {
                    pure(true)
                }
            }),
        );

        let mut monitor = LtlMonitor::new(vec!["store".into()], vec![prop], true);
        monitor.on_guest_event(
            0,
            &mark_ev(1, 100, r#"{"falsim_obs":{"term":5}}"#),
            100_000_000,
        );
        monitor.on_guest_event(
            0,
            &mark_ev(2, 200, r#"{"falsim_obs":{"term":4}}"#),
            200_000_000,
        );
        assert!(monitor.should_stop_fail_fast());
        let res = monitor.finalize(200_000_000);
        assert_eq!(res[0].status, LtlPropertyStatus::Fail);
        assert_eq!(res[0].violations[0].violation_ns, 200_000_000);
        assert!(
            res[0].violations[0]
                .proof
                .iter()
                .any(|f| f.key == "obs.term" && f.value == serde_json::json!(4))
        );
    }

    #[test]
    fn clone_for_branch_preserves_in_flight_obligations_and_emits_frontier() {
        let prop = LtlProperty::new(
            "heal_within_500ms",
            always(|s: &SnapshotView<'_>| {
                named("net_partition", s.net_partition()).implies(eventually_within(
                    Duration::from_millis(500),
                    thunk("net_heal", |s: &SnapshotView<'_>| s.net_heal()),
                ))
            }),
        );

        // Warm root opens a partition at 200ms and checkpoints before healing.
        let mut root = LtlMonitor::new(vec!["a".into(), "b".into()], vec![prop], true);
        root.on_net_event(&NetEvent::Partition {
            ns: 200_000_000,
            blocked_pairs: 2,
            asymmetric: false,
        });
        assert!(!root.drain_new_obligations().is_empty());
        assert_eq!(root.next_deadline_ns(), Some(700_000_000));

        // Branch 1 heals at 400ms -> PASS.
        let mut branch_heal = root.clone_for_branch();
        branch_heal.on_net_event(&NetEvent::Heal { ns: 400_000_000 });
        let res_ok = branch_heal.finalize(1_000_000_000);
        assert_eq!(res_ok[0].status, LtlPropertyStatus::Pass);

        // Branch 2 never heals; deadline expires on advance_time(750ms) -> FAIL.
        let mut branch_timeout = root.clone_for_branch();
        branch_timeout.advance_time(750_000_000);
        assert!(branch_timeout.should_stop_fail_fast());
        let res_fail = branch_timeout.finalize(750_000_000);
        assert_eq!(res_fail[0].status, LtlPropertyStatus::Fail);
        assert_eq!(res_fail[0].violations[0].onset_ns, 200_000_000);
        assert_eq!(res_fail[0].violations[0].violation_ns, 750_000_000);
    }

    #[test]
    fn until_operator_and_ebpf_counter_predicates() {
        let props = vec![
            LtlProperty::new(
                "partition_until_heal",
                always(|s: &SnapshotView<'_>| {
                    named("net_partition", s.net_partition()).implies(until_within(
                        Duration::from_millis(500),
                        thunk("partitioned", |s: &SnapshotView<'_>| s.partitioned()),
                        thunk("net_heal", |s: &SnapshotView<'_>| s.net_heal()),
                    ))
                }),
            ),
            LtlProperty::new(
                "ebpf_counter_bounded",
                always(|s: &SnapshotView<'_>| {
                    named(
                        "dirty_pages <= 10",
                        s.ebpf("store", "dirty_pages").is_none_or(|n| n <= 10),
                    )
                }),
            ),
        ];

        let mut monitor = LtlMonitor::new(vec!["store".into()], props, true);
        monitor.on_net_event(&NetEvent::Partition {
            ns: 100_000_000,
            blocked_pairs: 1,
            asymmetric: false,
        });
        monitor.on_ebpf_counter(0, "dirty_pages", 5, 200_000_000);
        monitor.on_net_event(&NetEvent::Heal { ns: 300_000_000 });
        monitor.on_ebpf_counter(0, "dirty_pages", 12, 400_000_000);
        assert!(monitor.should_stop_fail_fast());

        let res = monitor.finalize(400_000_000);
        assert_eq!(res[0].status, LtlPropertyStatus::Pass);
        assert_eq!(res[1].status, LtlPropertyStatus::Fail);
        assert_eq!(res[1].violations[0].violation_ns, 400_000_000);
        assert!(
            res[1].violations[0]
                .proof
                .iter()
                .any(|f| f.key == "ebpf.dirty_pages" && f.value == serde_json::json!(12))
        );
    }

    #[test]
    fn more_than_128_distinct_overlapping_obligations_catches_late_violation() {
        // Open 200 distinct overlapping bounded write-durability obligations
        // (well past the legacy 128 bound). Only obligation #199 fails to
        // commit within its 500ms window.
        let prop = LtlProperty::new(
            "every_ack_write_commits",
            always(|s: &SnapshotView<'_>| {
                if let Some(write_id) = s.obs_i64("driver", "ack_write") {
                    eventually_within(
                        Duration::from_millis(500),
                        thunk("write_committed", move |s: &SnapshotView<'_>| {
                            s.obs_i64("store", "committed") == Some(write_id)
                        }),
                    )
                } else {
                    pure(true)
                }
            }),
        )
        .scenario("ack_write_durability");

        let mut monitor = LtlMonitor::new(vec!["driver".into(), "store".into()], vec![prop], true);
        // Open 200 overlapping obligations at 1ms intervals (all active simultaneously).
        for id in 1..=200i64 {
            monitor.observe(
                "driver",
                "ack_write",
                serde_json::json!(id),
                (id as u64) * 1_000_000,
                Some(id as u64),
            );
        }
        // Commit 1..=198 and 200 (skipping 199) before any 500ms deadline expires.
        for id in (1..=198i64).chain(std::iter::once(200)) {
            monitor.observe(
                "store",
                "committed",
                serde_json::json!(id),
                300_000_000 + (id as u64) * 100_000,
                Some(1000 + id as u64),
            );
        }
        assert!(!monitor.should_stop_fail_fast());

        // Advance past obligation #199's deadline (199ms + 500ms = 699ms).
        monitor.advance_time(700_000_000);
        assert!(monitor.should_stop_fail_fast());
        let res = monitor.finalize(700_000_000);
        assert_eq!(res[0].status, LtlPropertyStatus::Fail);
        assert_eq!(res[0].violations[0].onset_ns, 199_000_000);
        assert_eq!(res[0].violations[0].violation_ns, 700_000_000);
        assert_eq!(
            res[0].violations[0].scenario.as_deref(),
            Some("ack_write_durability")
        );
    }

    #[test]
    fn explicit_pending_residual_cap_reports_resource_exhaustion_and_fails() {
        let prop = LtlProperty::new(
            "capped_obligations",
            always(|s: &SnapshotView<'_>| {
                if let Some(write_id) = s.obs_i64("driver", "ack_write") {
                    eventually_within(
                        Duration::from_millis(500),
                        thunk("write_committed", move |s: &SnapshotView<'_>| {
                            s.obs_i64("store", "committed") == Some(write_id)
                        }),
                    )
                } else {
                    pure(true)
                }
            }),
        )
        .max_pending_residuals(Some(32));

        let mut monitor = LtlMonitor::new(vec!["driver".into(), "store".into()], vec![prop], true);
        for id in 1..=40i64 {
            monitor.observe(
                "driver",
                "ack_write",
                serde_json::json!(id),
                (id as u64) * 1_000_000,
                Some(id as u64),
            );
        }
        assert!(monitor.should_stop_fail_fast());
        let res = monitor.finalize(40_000_000);
        assert_eq!(res[0].status, LtlPropertyStatus::Fail);
        assert!(
            res[0].violations[0].summary.contains("resource exhausted"),
            "unexpected summary: {}",
            res[0].violations[0].summary
        );
    }

    #[test]
    fn budget_cutoff_marks_pending_inconclusive_but_preserves_same_tick_failure() {
        let props = vec![
            LtlProperty::new(
                "pending_recovery",
                always(|s: &SnapshotView<'_>| {
                    named("net_partition", s.net_partition()).implies(eventually_within(
                        Duration::from_millis(500),
                        thunk("net_heal", |s: &SnapshotView<'_>| s.net_heal()),
                    ))
                }),
            ),
            LtlProperty::new(
                "safety_invariant",
                always(|s: &SnapshotView<'_>| {
                    named("no_corrupt", s.obs_bool("store", "corrupt") != Some(true))
                }),
            ),
        ];

        // Case 1: budget cuts off at 400ms while recovery deadline is 700ms -> Inconclusive,
        // and safety invariant passed -> Pass.
        let mut mon1 = LtlMonitor::new(vec!["store".into()], props.clone(), true);
        mon1.on_net_event(&NetEvent::Partition {
            ns: 200_000_000,
            blocked_pairs: 1,
            asymmetric: false,
        });
        let res1 = mon1.finalize_with_cutoff(400_000_000, true);
        assert_eq!(res1[0].status, LtlPropertyStatus::Inconclusive);
        assert!(res1[0].violations.is_empty());
        assert_eq!(res1[1].status, LtlPropertyStatus::Pass);

        // Case 2: real safety failure happens on the exact same cutoff tick (400ms) ->
        // must be preserved as Fail!
        let mut mon2 = LtlMonitor::new(vec!["store".into()], props, true);
        mon2.on_net_event(&NetEvent::Partition {
            ns: 200_000_000,
            blocked_pairs: 1,
            asymmetric: false,
        });
        mon2.observe(
            "store",
            "corrupt",
            serde_json::json!(true),
            400_000_000,
            Some(99),
        );
        let res2 = mon2.finalize_with_cutoff(400_000_000, true);
        assert_eq!(res2[0].status, LtlPropertyStatus::Inconclusive);
        assert_eq!(res2[1].status, LtlPropertyStatus::Fail);
        assert_eq!(res2[1].violations[0].violation_ns, 400_000_000);
    }
}

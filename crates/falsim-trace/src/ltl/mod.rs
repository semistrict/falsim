//! Shared streaming Linear Temporal Logic (LTL) engine, cluster snapshot, and
//! Bombadil-inspired native Rust combinator DSL for online and offline Falsim
//! verification.

pub mod dsl;
pub mod engine;
pub mod live;
pub mod monitor;
pub mod snapshot;
pub mod spec;

pub use self::dsl::{
    IntoFormula, LtlFormula, LtlProperty, RustDomain, ThunkFn, always, always_within, eventually,
    eventually_within, named, next, not, now, pure, release, release_within, thunk, until,
    until_within,
};
pub use self::live::LiveMonitor;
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

    #[test]
    fn outer_time_bound_preserves_nested_evaluations_opened_within_window() {
        let props = vec![
            // Always[0,5ms](next(false)) opened at 0ms must fail when step 2 runs at 6ms.
            LtlProperty::new(
                "always_bound_nested_next_fails",
                always_within(Duration::from_millis(5), next(pure(false))),
            ),
            // Eventually[0,5ms](next(true)) opened at 0ms must pass when step 2 runs at 6ms.
            LtlProperty::new(
                "eventually_bound_nested_next_passes",
                eventually_within(Duration::from_millis(5), next(pure(true))),
            ),
        ];

        let mut mon = LtlMonitor::new(vec!["n0".into()], props, true);
        mon.observe("n0", "tick", serde_json::json!(1), 0, Some(1));
        mon.observe("n0", "tick", serde_json::json!(2), 6_000_000, Some(2));
        let res = mon.finalize(6_000_000);
        assert_eq!(res[0].status, LtlPropertyStatus::Fail);
        assert_eq!(res[1].status, LtlPropertyStatus::Pass);
    }

    #[test]
    fn next_negation_is_sound_on_single_event_trace() {
        let props = vec![
            LtlProperty::new("weak_next", next(pure(true))),
            LtlProperty::new("negated_next", not(next(pure(true)))),
            LtlProperty::new(
                "next_and_not_next",
                next(pure(true)).and(not(next(pure(true)))),
            ),
        ];
        let mut mon = LtlMonitor::new(vec!["n0".into()], props, true);
        mon.observe("n0", "tick", serde_json::json!(1), 1_000_000, Some(1));
        let res = mon.finalize(1_000_000);
        assert_eq!(res[0].status, LtlPropertyStatus::Pass);
        assert_eq!(res[1].status, LtlPropertyStatus::Fail);
        assert_eq!(res[2].status, LtlPropertyStatus::Fail);
    }

    #[test]
    fn resource_exhaustion_is_never_swallowed_by_implies_or_eventually_or_until() {
        // Capped Always inside Implies antecedent must fail (never return vacuous Pass).
        let imp_prop = LtlProperty::new(
            "implies_antecedent_exhaustion",
            always(|s: &SnapshotView<'_>| {
                if let Some(id) = s.obs_i64("n0", "k") {
                    eventually_within(
                        Duration::from_secs(1),
                        thunk("never_seen", move |s: &SnapshotView<'_>| {
                            s.obs_i64("n0", "done") == Some(id)
                        }),
                    )
                } else {
                    pure(true)
                }
            })
            .implies(pure(true)),
        )
        .max_pending_residuals(Some(4));

        // Capped Always inside Eventually must fail (never discard child error).
        let ev_prop = LtlProperty::new(
            "eventually_child_exhaustion",
            eventually(always(|s: &SnapshotView<'_>| {
                if let Some(id) = s.obs_i64("n0", "k") {
                    eventually_within(
                        Duration::from_secs(1),
                        thunk("never_seen", move |s: &SnapshotView<'_>| {
                            s.obs_i64("n0", "done") == Some(id)
                        }),
                    )
                } else {
                    pure(true)
                }
            })),
        )
        .max_pending_residuals(Some(4));

        // Tree-wide Until growth (always(true) U false) must trip max_pending_residuals.
        let until_prop = LtlProperty::new(
            "until_tree_growth_exhaustion",
            until(always(pure(true)), pure(false)),
        )
        .max_pending_residuals(Some(8));

        let mut mon = LtlMonitor::new(
            vec!["n0".into()],
            vec![imp_prop, ev_prop, until_prop],
            true,
        );
        for i in 1..=20i64 {
            mon.observe("n0", "k", serde_json::json!(i), (i as u64) * 1_000_000, Some(i as u64));
        }
        let res = mon.finalize(20_000_000);
        for r in &res {
            assert_eq!(r.status, LtlPropertyStatus::Fail, "property {} should fail", r.id);
            assert!(
                r.violations[0].summary.contains("resource exhausted"),
                "property {} unexpected violation: {}",
                r.id,
                r.violations[0].summary
            );
        }
    }

    #[test]
    fn per_obligation_deadlines_and_disjunction_definitiveness() {
        let props = vec![
            LtlProperty::new(
                "conjunction_two_deadlines",
                eventually_within(
                    Duration::from_millis(5),
                    thunk("fast", |s: &SnapshotView<'_>| s.obs_bool("n0", "fast") == Some(true)),
                )
                .and(eventually_within(
                    Duration::from_millis(20),
                    thunk("slow", |s: &SnapshotView<'_>| s.obs_bool("n0", "slow") == Some(true)),
                )),
            ),
            LtlProperty::new(
                "disjunction_two_deadlines",
                eventually_within(
                    Duration::from_millis(5),
                    thunk("alt_a", |s: &SnapshotView<'_>| s.obs_bool("n0", "a") == Some(true)),
                )
                .or(eventually_within(
                    Duration::from_millis(20),
                    thunk("alt_b", |s: &SnapshotView<'_>| s.obs_bool("n0", "b") == Some(true)),
                )),
            ),
        ];

        let mut mon = LtlMonitor::new(vec!["n0".into()], props, true);
        mon.observe("n0", "start", serde_json::json!(true), 0, Some(1));
        let evs = mon.drain_obligation_events();

        let conj_opens: Vec<_> = evs
            .iter()
            .filter(|e| e.property_id == "conjunction_two_deadlines" && e.opened)
            .collect();
        assert_eq!(conj_opens.len(), 2);
        let mut conj_dls: Vec<Option<u64>> = conj_opens.iter().map(|e| e.deadline_ns).collect();
        conj_dls.sort();
        assert_eq!(conj_dls, vec![Some(5_000_000), Some(20_000_000)]);
        assert!(conj_opens.iter().all(|e| e.definitive_on_expiry));

        let disj_opens: Vec<_> = evs
            .iter()
            .filter(|e| e.property_id == "disjunction_two_deadlines" && e.opened)
            .collect();
        assert_eq!(disj_opens.len(), 2);
        assert!(disj_opens.iter().all(|e| !e.definitive_on_expiry));
    }

    #[test]
    fn pending_antecedent_and_require_antecedent_false_vacuity() {
        let props = vec![
            LtlProperty::new(
                "next_antecedent_true",
                next(thunk("p", |s: &SnapshotView<'_>| {
                    s.obs_bool("n0", "p") == Some(true)
                }))
                .implies(pure(true)),
            ),
            LtlProperty::new(
                "always_antecedent_stop_default",
                always(thunk("ok", |s: &SnapshotView<'_>| {
                    s.obs_bool("n0", "ok") == Some(true)
                }))
                .implies(pure(true)),
            ),
            LtlProperty::new(
                "optional_vacuity",
                named("never_fires", false).implies(pure(true)),
            )
            .require_antecedent(false),
        ];

        let mut mon = LtlMonitor::new(vec!["n0".into()], props, true);
        mon.observe("n0", "ok", serde_json::json!(true), 1_000_000, Some(1));
        mon.observe("n0", "p", serde_json::json!(true), 2_000_000, Some(2));
        let res = mon.finalize(2_000_000);
        assert_eq!(res[0].status, LtlPropertyStatus::Pass);
        assert!(res[0].antecedent_hits >= 1);
        assert_eq!(res[1].status, LtlPropertyStatus::Pass);
        assert!(res[1].antecedent_hits >= 1);
        assert_eq!(res[2].status, LtlPropertyStatus::Pass);
        assert!(!res[2].require_antecedent);
    }

    #[test]
    fn eventually_timeout_proof_preserves_mismatching_facts() {
        let prop = LtlProperty::new(
            "recovery_commit_proof",
            always(|s: &SnapshotView<'_>| {
                if let Some(commit) = s.obs_i64("driver", "ack_commit") {
                    named("writer_lost", s.obs_bool("driver", "writer_lost") == Some(true))
                        .implies(eventually_within(
                            Duration::from_millis(100),
                            thunk("recovered", move |s: &SnapshotView<'_>| {
                                s.obs_i64("store", "recovered_commit") == Some(commit)
                            }),
                        ))
                } else {
                    pure(true)
                }
            }),
        );

        let mut mon = LtlMonitor::new(vec!["driver".into(), "store".into()], vec![prop], true);
        mon.observe("driver", "ack_commit", serde_json::json!(7), 10_000_000, Some(1));
        mon.observe("driver", "writer_lost", serde_json::json!(true), 20_000_000, Some(2));
        mon.observe("store", "recovered_commit", serde_json::json!(0), 50_000_000, Some(3));
        mon.advance_time(130_000_000);
        let res = mon.finalize(130_000_000);
        assert_eq!(res[0].status, LtlPropertyStatus::Fail);
        let proof = &res[0].violations[0].proof;
        assert!(
            proof
                .iter()
                .any(|f| f.key == "obs.recovered_commit" && f.value == serde_json::json!(0)),
            "expected mismatching recovered_commit=0 fact in timeout proof, got: {proof:?}"
        );
    }

    fn monitor(props: Vec<LtlProperty>) -> LtlMonitor {
        LtlMonitor::new(vec!["n0".into()], props, true)
    }

    fn tick(mon: &mut LtlMonitor, key: &str, ms: u64) {
        mon.observe("n0", key, serde_json::json!(ms), ms * 1_000_000, None);
    }

    fn holds(key: &'static str) -> LtlFormula {
        thunk(key, move |s: &SnapshotView<'_>| {
            s.obs_i64("n0", key).is_some()
        })
    }

    #[test]
    fn an_expired_window_never_asks_for_a_wake_in_the_past() {
        let ms = Duration::from_millis;
        for outer in [
            always_within(ms(5), eventually_within(ms(50), holds("p"))),
            eventually_within(ms(5), eventually_within(ms(50), holds("p"))),
        ] {
            let mut mon = monitor(vec![LtlProperty::new("nested", outer)]);
            tick(&mut mon, "start", 0);
            let mut wakes = 0;
            while let Some(wake) = mon.next_wake_ns() {
                assert!(wake > mon.snapshot().now_ns, "wake {wake} is not ahead");
                mon.advance_time(wake);
                wakes += 1;
                assert!(wakes < 10, "the monitor keeps waking");
            }
            assert!(mon.has_any_violation());
        }
    }

    #[test]
    fn expiry_is_definitive_only_without_a_live_nested_candidate() {
        let ms = Duration::from_millis;
        let nested = eventually_within(ms(5), eventually_within(ms(50), holds("p")));
        let mut mon = monitor(vec![LtlProperty::new("nested", nested)]);
        tick(&mut mon, "start", 0);
        let opens = mon.drain_obligation_events();
        assert!(!opens.is_empty());
        assert!(opens.iter().all(|e| !e.definitive_on_expiry), "{opens:?}");
        tick(&mut mon, "p", 20);
        assert_eq!(mon.finalize(20_000_000)[0].status, LtlPropertyStatus::Pass);
    }

    #[test]
    fn until_and_release_stay_bounded_while_they_only_learn_facts() {
        let mut mon = monitor(vec![
            LtlProperty::new("until", until(holds("k"), holds("never")))
                .max_pending_residuals(Some(8)),
            LtlProperty::new("release", release(holds("never"), holds("k")))
                .max_pending_residuals(Some(8)),
        ]);
        for i in 1..=2_000 {
            tick(&mut mon, "k", i);
        }
        assert!(!mon.has_any_violation());
        let res = mon.finalize(2_000_000_000);
        assert_eq!(res[0].status, LtlPropertyStatus::Fail);
        assert!(!res[0].violations[0].summary.contains("exhausted"));
        assert_eq!(res[1].status, LtlPropertyStatus::Pass);
    }

    #[test]
    fn a_violated_always_keeps_one_evaluator_per_window() {
        let prop = LtlProperty::new(
            "pairs",
            always(holds("never").and(eventually_within(Duration::from_secs(9), holds("later")))),
        )
        .max_pending_residuals(Some(64));
        let mut mon = LtlMonitor::new(vec!["n0".into()], vec![prop], false);
        for i in 1..=20 {
            tick(&mut mon, "k", i);
        }
        // One violation per step, never one per duplicated evaluator, and no
        // growth beyond the twenty obligations that are really open.
        let res = mon.results(20_000_000);
        assert_eq!(res[0].violations.len(), 20);
        assert!(
            res[0]
                .violations
                .iter()
                .all(|v| !v.summary.contains("exhausted"))
        );
    }

    #[test]
    fn budget_cutoff_leaves_undetermined_properties_inconclusive() {
        let props = || {
            vec![
                LtlProperty::new("open_antecedent", always(pure(true)).implies(pure(false))),
                LtlProperty::new(
                    "open_alternative",
                    next(pure(false))
                        .implies(pure(false))
                        .or(eventually(pure(false))),
                ),
                LtlProperty::new("already_false", pure(false).and(eventually(pure(false)))),
            ]
        };
        let statuses = |cutoff: bool| {
            let mut mon = monitor(props());
            tick(&mut mon, "k", 1);
            mon.finalize_with_cutoff(1_000_000, cutoff)
                .into_iter()
                .map(|r| r.status)
                .collect::<Vec<_>>()
        };
        use LtlPropertyStatus::{Fail, Inconclusive};
        assert_eq!(statuses(true), [Inconclusive, Inconclusive, Fail]);
        assert_eq!(statuses(false), [Fail, Fail, Fail]);
    }

    #[test]
    fn a_consequent_that_is_already_true_does_not_hide_a_failure() {
        let inner = next(holds("p")).implies(pure(true));
        let mut mon = monitor(vec![LtlProperty::new("outer", inner.implies(pure(false)))]);
        tick(&mut mon, "k", 1);
        assert!(mon.has_any_violation());
        let res = mon.finalize_with_cutoff(1_000_000, true);
        assert_eq!(res[0].status, LtlPropertyStatus::Fail);
    }

    #[test]
    fn a_dropped_antecedent_still_counts_once_it_holds() {
        let pending = || next(holds("p")).implies(pure(true));
        let props = || {
            vec![
                LtlProperty::new("alone", pending()),
                LtlProperty::new("or_true", pending().or(pure(true))),
                LtlProperty::new("true_or", pure(true).or(pending())),
                LtlProperty::new(
                    "both_open",
                    next(holds("p")).implies(next(pure(true))).or(pure(true)),
                ),
            ]
        };
        for (key, want) in [
            ("p", LtlPropertyStatus::Pass),
            ("other", LtlPropertyStatus::Unmet),
        ] {
            let mut mon = monitor(props());
            tick(&mut mon, "k", 1);
            tick(&mut mon, key, 2);
            for res in mon.finalize(2_000_000) {
                assert_eq!(res.status, want, "{} after {key}", res.id);
            }
        }
    }

    #[test]
    fn a_cutoff_is_no_evidence_about_what_had_not_happened_yet() {
        let ms = Duration::from_millis;
        let mut mon = monitor(vec![
            LtlProperty::new("weak_antecedent", next(pure(false)).implies(pure(true))),
            LtlProperty::new("weak_witness", eventually_within(ms(50), next(pure(false)))),
            LtlProperty::new("safety", always(next(pure(true)))),
            LtlProperty::new("vacuous", always(holds("never").implies(pure(true)))),
        ]);
        tick(&mut mon, "k", 1);
        let res = mon.finalize_with_cutoff(1_000_000, true);
        let got: Vec<_> = res.iter().map(|r| (r.status, r.antecedent_hits)).collect();
        use LtlPropertyStatus::{Inconclusive, Pass, Unmet};
        assert_eq!(
            got,
            [(Inconclusive, 0), (Inconclusive, 0), (Pass, 0), (Unmet, 0)]
        );
    }

    #[test]
    fn the_last_candidate_of_a_closed_window_decides_the_property() {
        let ms = Duration::from_millis;
        let nested = eventually_within(ms(5), eventually_within(ms(50), holds("p")));
        let mut mon = monitor(vec![LtlProperty::new("nested", nested)]);
        tick(&mut mon, "start", 0);
        mon.drain_obligation_events();
        mon.advance_time(mon.next_wake_ns().unwrap());
        let updates = mon.drain_obligation_events();
        assert!(
            updates
                .iter()
                .any(|e| e.opened && e.definitive_on_expiry && e.deadline_ns == Some(50_000_000)),
            "{updates:?}"
        );
    }

    #[test]
    fn a_bound_at_the_end_of_time_never_wakes() {
        let forever = eventually_within(Duration::MAX, pure(false));
        let mut mon = monitor(vec![LtlProperty::new("forever", forever)]);
        tick(&mut mon, "k", 1);
        assert_eq!(mon.next_deadline_ns(), Some(u64::MAX));
        assert_eq!(mon.next_wake_ns(), None);
    }

    fn recovery() -> LtlProperty {
        LtlProperty::new(
            "heals",
            always(|s: &SnapshotView<'_>| {
                named("cut", s.net_partition()).implies(eventually_within(
                    Duration::from_nanos(100),
                    thunk("heal", |s: &SnapshotView<'_>| s.net_heal()),
                ))
            }),
        )
    }

    #[test]
    fn live_events_are_applied_in_time_order() {
        let mut live = LiveMonitor::new(monitor(vec![recovery()]));
        let cut = NetEvent::Partition {
            ns: 10,
            blocked_pairs: 1,
            asymmetric: false,
        };
        live.on_net_event(&cut);
        live.advance(50);
        // A fast node reports 120 before a slow one reports the heal at 105.
        live.observe("fast".into(), "k".into(), serde_json::json!(1), 120, None);
        live.advance(100);
        assert_eq!(live.next_wake_ns(), Some(111));
        live.on_net_event(&NetEvent::Heal { ns: 105 });
        live.advance(200);
        assert!(!live.monitor().has_any_violation());
        assert_eq!(live.finalize(200, false)[0].status, LtlPropertyStatus::Pass);
    }

    #[test]
    fn events_still_waiting_at_the_end_count() {
        let mut live = LiveMonitor::new(monitor(vec![recovery()]));
        live.on_net_event(&NetEvent::Partition {
            ns: 10,
            blocked_pairs: 1,
            asymmetric: false,
        });
        let mut healed = live.clone_for_branch();
        healed.on_net_event(&NetEvent::Heal { ns: 60 });
        assert_eq!(healed.finalize(60, false)[0].status, LtlPropertyStatus::Pass);
        assert_eq!(live.finalize(60, false)[0].status, LtlPropertyStatus::Fail);
    }

    #[test]
    fn a_trace_without_events_satisfies_only_safety() {
        let ms = Duration::from_millis;
        let mut mon = monitor(vec![
            LtlProperty::new("safety", always(holds("p"))),
            LtlProperty::new("liveness", eventually_within(ms(5), holds("p"))),
            LtlProperty::new("until", until(holds("p"), holds("q"))),
            LtlProperty::new("closure", thunk("f", |_: &SnapshotView<'_>| {
                eventually(pure(true))
            })),
            LtlProperty::new("excused", pure(false).implies(eventually(pure(true))))
                .require_antecedent(false),
        ]);
        let mut cut = mon.clone();
        let statuses = |res: Vec<LtlPropertyResult>| -> Vec<_> {
            res.into_iter().map(|r| r.status).collect()
        };
        use LtlPropertyStatus::{Fail, Inconclusive, Pass};
        assert_eq!(
            statuses(mon.finalize(9_000_000)),
            [Pass, Fail, Fail, Fail, Pass]
        );
        assert_eq!(
            statuses(cut.finalize_with_cutoff(9_000_000, true))[..4],
            [Pass, Inconclusive, Inconclusive, Inconclusive]
        );
    }

    #[test]
    fn a_negated_implication_has_nothing_to_be_vacuous_about() {
        let rejected = not(holds("request").implies(holds("accepted")));
        let nested = not(not(holds("request").implies(pure(true))));
        assert!(!rejected.has_implication());
        assert!(nested.has_implication());
        let inner = rejected.clone();
        let mut mon = monitor(vec![
            LtlProperty::new("direct", eventually(rejected)),
            LtlProperty::new(
                "closure",
                eventually(move |_: &SnapshotView<'_>| inner.clone()),
            ),
            LtlProperty::new(
                "negated_closure",
                eventually(not(|_: &SnapshotView<'_>| holds("request").implies(holds("accepted")))),
            ),
        ]);
        tick(&mut mon, "request", 1);
        for res in mon.finalize(1_000_000) {
            assert_eq!(res.status, LtlPropertyStatus::Pass, "{}", res.id);
        }
    }

    #[test]
    fn the_cap_covers_antecedents_that_outlive_their_formula() {
        let antecedent = until(always(pure(true)), pure(false));
        let prop = LtlProperty::new("side", antecedent.implies(pure(true)))
            .max_pending_residuals(Some(8));
        let mut mon = monitor(vec![prop]);
        for i in 1..=20 {
            tick(&mut mon, "k", i);
        }
        let res = mon.finalize(20_000_000);
        assert_eq!(res[0].status, LtlPropertyStatus::Fail);
        assert!(res[0].violations[0].summary.contains("exhausted"));
    }

    #[test]
    fn a_long_label_does_not_become_a_long_scenario() {
        let label = "x".repeat(62 * 1024);
        let prop = LtlProperty::new("p", named(label, true).implies(pure(false)));
        let mut mon = monitor(vec![prop]);
        tick(&mut mon, "k", 1);
        let res = mon.finalize(1_000_000);
        let encoded = serde_json::to_string(&res[0].violations[0]).unwrap();
        assert!(encoded.len() < 8 * 1024, "{}", encoded.len());
    }

    #[test]
    fn verdicts_do_not_depend_on_when_time_is_advanced() {
        let ms = Duration::from_millis;
        let props = || {
            vec![
                LtlProperty::new("next_is_heal", always(|s: &SnapshotView<'_>| {
                    named("cut", s.net_partition())
                        .implies(next(|s: &SnapshotView<'_>| named("heal", s.net_heal())))
                })),
                LtlProperty::new("timer", always_within(ms(9), pure(true))),
                LtlProperty::new("short", eventually_within(ms(3), pure(false))),
            ]
        };
        let run = |ticks: &[u64]| {
            let mut live = LiveMonitor::new(monitor(props()));
            live.on_net_event(&NetEvent::Partition {
                ns: 0,
                blocked_pairs: 1,
                asymmetric: false,
            });
            live.on_net_event(&NetEvent::Heal { ns: 10_000_000 });
            for tick in ticks {
                live.advance(*tick);
            }
            let res = live.finalize(11_000_000, false);
            res.into_iter().map(|r| r.status).collect::<Vec<_>>()
        };
        use LtlPropertyStatus::{Fail, Pass};
        let every_ms: Vec<u64> = (0..12).map(|i| i * 1_000_000).collect();
        for ticks in [&[][..], &[10_000_000], &[11_000_000], &every_ms] {
            assert_eq!(run(ticks), [Pass, Pass, Fail], "{ticks:?}");
        }
    }

    #[test]
    fn an_idle_cluster_runs_out_of_deadlines() {
        let quiet = LtlProperty::new("quiet", always(|s: &SnapshotView<'_>| {
            named("idle", s.quiescent())
                .implies(always_within(Duration::from_secs(1), pure(true)))
        }));
        let mut live = LiveMonitor::new(monitor(vec![quiet]));
        let mut now = 5;
        live.on_quiescent(now);
        let mut jumps = 0;
        while let Some(wake) = live.next_wake_ns() {
            assert!(wake > now);
            now = wake;
            live.advance(now);
            live.on_quiescent(now);
            jumps += 1;
            assert!(jumps < 5, "the monitor keeps an idle cluster running");
        }
        // Once a node has run, being idle again is news.
        live.note_activity();
        live.on_quiescent(now + 1);
        assert!(live.next_wake_ns().is_some());
    }
}

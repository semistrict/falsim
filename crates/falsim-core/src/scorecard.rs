//! Antithesis-style campaign property scorecards (terminal table + self-contained
//! HTML report) built from an [`ExploreReport`].

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use falsim_trace::sdk::PropertyKind;

use crate::explore::{ExploreReport, PropertySummary};

const SCORECARD_HTML_TEMPLATE: &str = include_str!("scorecard_template.html");

/// Single-authority evaluation status for one tracked campaign property.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PropertyStatus {
    /// Property invariant was explicitly violated (`Always`/`AlwaysOrUnreachable`
    /// evaluated false, `Unreachable` was hit, or LTL violation confirmed).
    Fail = 0,
    /// Property was cut off by the exploration budget while a bounded temporal
    /// obligation remained pending before its deadline.
    Inconclusive = 1,
    /// Property was never satisfied (`Sometimes`/`Reachable` never true,
    /// `Always` with `must_hit: true` never reached, or vacuous LTL implication).
    Unmet = 2,
    /// Property satisfied across all explored branches.
    Pass = 3,
}

impl PropertyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PropertyStatus::Fail => "FAIL",
            PropertyStatus::Inconclusive => "INCON",
            PropertyStatus::Unmet => "UNMET",
            PropertyStatus::Pass => "PASS",
        }
    }

    fn css_class(self) -> &'static str {
        match self {
            PropertyStatus::Fail => "badge-fail",
            PropertyStatus::Inconclusive => "badge-inconclusive",
            PropertyStatus::Unmet => "badge-unmet",
            PropertyStatus::Pass => "badge-pass",
        }
    }
}

/// Classifies a single campaign property into [`PropertyStatus::Fail`],
/// [`PropertyStatus::Unmet`], or [`PropertyStatus::Pass`].
pub fn classify_property(p: &PropertySummary) -> PropertyStatus {
    match p.kind {
        PropertyKind::Always | PropertyKind::AlwaysOrUnreachable => {
            if p.false_hits > 0 {
                PropertyStatus::Fail
            } else if p.kind == PropertyKind::Always && p.must_hit && p.hits == 0 {
                PropertyStatus::Unmet
            } else {
                PropertyStatus::Pass
            }
        }
        PropertyKind::Unreachable => {
            if p.hits > 0 {
                PropertyStatus::Fail
            } else {
                PropertyStatus::Pass
            }
        }
        PropertyKind::Sometimes | PropertyKind::Reachable => {
            if p.true_hits == 0 {
                PropertyStatus::Unmet
            } else {
                PropertyStatus::Pass
            }
        }
        PropertyKind::Ltl => {
            if p.false_hits > 0 {
                PropertyStatus::Fail
            } else if p.inconclusive_hits > 0 && p.true_hits == 0 {
                PropertyStatus::Inconclusive
            } else if p.must_hit && p.hits == 0 {
                // Implication property whose antecedent never fired (vacuous).
                PropertyStatus::Unmet
            } else {
                PropertyStatus::Pass
            }
        }
    }
}

fn sorted_properties(
    properties: &BTreeMap<String, PropertySummary>,
) -> Vec<(PropertyStatus, &String, &PropertySummary)> {
    let mut rows: Vec<(PropertyStatus, &String, &PropertySummary)> = properties
        .iter()
        .map(|(id, p)| (classify_property(p), id, p))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    rows
}

/// Formats a compact, aligned terminal scorecard listing all tracked campaign
/// properties ordered by severity (`FAIL`, `UNMET`, `PASS`).
pub fn format_property_scorecard(properties: &BTreeMap<String, PropertySummary>) -> Vec<String> {
    let rows = sorted_properties(properties);
    let mut out = Vec::with_capacity(rows.len());
    for (status, id, p) in rows {
        let detail = match p.kind {
            PropertyKind::Always | PropertyKind::AlwaysOrUnreachable => {
                if p.hits == 0 {
                    "0 hits".to_string()
                } else if p.false_hits > 0 {
                    if p.branches_false == 0 {
                        format!(
                            "{}/{} true, {} false (warm root)",
                            p.true_hits, p.hits, p.false_hits
                        )
                    } else {
                        format!(
                            "{}/{} true, {} false ({} branch{})",
                            p.true_hits,
                            p.hits,
                            p.false_hits,
                            p.branches_false,
                            if p.branches_false == 1 { "" } else { "es" }
                        )
                    }
                } else if p.branches_hit == 0 {
                    format!("{} true (warm root)", p.true_hits)
                } else {
                    format!(
                        "{} true ({} branch{})",
                        p.true_hits,
                        p.branches_hit,
                        if p.branches_hit == 1 { "" } else { "es" }
                    )
                }
            }
            PropertyKind::Unreachable => {
                if p.hits == 0 {
                    "never hit".to_string()
                } else if p.branches_hit == 0 {
                    format!("hit {} time(s) (warm root)", p.hits)
                } else {
                    format!(
                        "hit {} time(s) across {} branch{}",
                        p.hits,
                        p.branches_hit,
                        if p.branches_hit == 1 { "" } else { "es" }
                    )
                }
            }
            PropertyKind::Sometimes | PropertyKind::Reachable => {
                if p.branches_hit == 0 && p.hits > 0 {
                    format!("{}/{} true (warm root)", p.true_hits, p.hits)
                } else {
                    format!(
                        "{}/{} true ({}/{} branches)",
                        p.true_hits, p.hits, p.branches_true, p.branches_hit
                    )
                }
            }
            PropertyKind::Ltl => {
                if p.false_hits > 0 {
                    format!(
                        "{} violation(s) across {} branch{}",
                        p.false_hits,
                        p.branches_false,
                        if p.branches_false == 1 { "" } else { "es" }
                    )
                } else if p.inconclusive_hits > 0 && p.true_hits == 0 {
                    format!(
                        "inconclusive ({} cut-off branch{})",
                        p.branches_inconclusive.max(1),
                        if p.branches_inconclusive.max(1) == 1 {
                            ""
                        } else {
                            "es"
                        }
                    )
                } else if p.must_hit && p.hits == 0 {
                    "0 antecedent hits (vacuous)".to_string()
                } else if p.must_hit {
                    let extra = if p.inconclusive_hits > 0 {
                        format!(", {} inconclusive", p.branches_inconclusive.max(1))
                    } else {
                        String::new()
                    };
                    format!(
                        "passed ({} antecedent hit{}, {} branch{}{extra})",
                        p.hits,
                        if p.hits == 1 { "" } else { "s" },
                        p.branches_true,
                        if p.branches_true == 1 { "" } else { "es" }
                    )
                } else {
                    let extra = if p.inconclusive_hits > 0 {
                        format!(", {} inconclusive", p.branches_inconclusive.max(1))
                    } else {
                        String::new()
                    };
                    format!(
                        "passed ({} branch{}{extra})",
                        p.branches_true,
                        if p.branches_true == 1 { "" } else { "es" }
                    )
                }
            }
        };
        out.push(format!(
            "    [{:<5}] {:<21} {} ({detail})",
            status.as_str(),
            p.kind.as_str(),
            id
        ));
    }
    out
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn push_card(out: &mut String, label: &str, value: &str) {
    let _ = write!(
        out,
        "<div class=\"card\"><div class=\"card-label\">{}</div><div class=\"card-val\">{}</div></div>",
        escape_html(label),
        escape_html(value)
    );
}

fn render_template(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 2..];
        if let Some(close) = after_open.find("}}") {
            let key = &after_open[..close];
            if let Some((_, val)) = replacements.iter().find(|(k, _)| *k == key) {
                out.push_str(val);
            } else {
                out.push_str(&rest[open..open + 2 + close + 2]);
            }
            rest = &after_open[close + 2..];
        } else {
            out.push_str(&rest[open..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

/// Validates before a long campaign begins that `path` is not an existing
/// directory and its parent directory can be created and written to.
pub fn preflight_scorecard_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        anyhow::bail!("report_html path must not be empty");
    }
    if path.is_dir() {
        anyhow::bail!("report_html path {} is a directory", path.display());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory for {}", path.display()))?;
    }
    let seq = SCORECARD_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let probe = path.with_file_name(format!(
        ".{}.preflight-{}-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("scorecard.html"),
        std::process::id(),
        seq
    ));
    std::fs::write(&probe, b"")
        .with_context(|| format!("verifying scorecard destination {}", path.display()))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// Renders a self-contained offline HTML campaign scorecard for `report`.
pub fn render_campaign_scorecard_html(report: &ExploreReport) -> String {
    let (verdict_class, verdict_label) = match report.verdict.as_str() {
        "passed" => ("badge-pass", "PASSED"),
        "failed" => ("badge-fail", "FAILED"),
        _ => ("badge-unmet", "ERROR"),
    };

    let mut subtitle = format!(
        "mode={} | workers={} | warm={}ms | quiesce={}ms | explore={:.1}s",
        report.mode,
        report.workers,
        report.warm_ms,
        report.quiesce_ms,
        report.elapsed_ms as f64 / 1000.0
    );
    if report.minimize_ms > 0 {
        let _ = write!(subtitle, " | minimize={:.1}s", report.minimize_ms as f64 / 1000.0);
    }
    if report.record_ms > 0 {
        let _ = write!(subtitle, " | record={:.1}s", report.record_ms as f64 / 1000.0);
    }

    let mut cards = String::new();
    push_card(
        &mut cards,
        "Branches",
        &format!(
            "{} ({} pass / {} fail)",
            report.total_branches, report.passed, report.failed
        ),
    );
    push_card(
        &mut cards,
        "Throughput",
        &format!("{:.2}/s", report.branches_per_sec),
    );
    push_card(
        &mut cards,
        "Coverage Features",
        &format!("{} (corpus {})", report.features, report.corpus_size),
    );
    let prop_pass = report
        .properties
        .values()
        .filter(|p| classify_property(p) == PropertyStatus::Pass)
        .count();
    let prop_fail = report
        .properties
        .values()
        .filter(|p| classify_property(p) == PropertyStatus::Fail)
        .count();
    let prop_unmet = report
        .properties
        .values()
        .filter(|p| classify_property(p) == PropertyStatus::Unmet)
        .count();
    push_card(
        &mut cards,
        "Properties",
        &format!(
            "{} ({} pass / {} fail / {} unmet)",
            report.properties.len(),
            prop_pass,
            prop_fail,
            prop_unmet
        ),
    );
    if report.edge_pauses > 0 {
        push_card(&mut cards, "Edge Pauses", &report.edge_pauses.to_string());
    }
    if report.sched_fuzz_events > 0 {
        push_card(
            &mut cards,
            "Sched Fuzz Events",
            &report.sched_fuzz_events.to_string(),
        );
    }
    push_card(
        &mut cards,
        "Failure Groups",
        &report.failure_groups.len().to_string(),
    );

    let mut properties_section = render_properties_section(&report.properties);
    for audit in &report.interrupted_audits {
        let _ = write!(
            properties_section,
            "<p>Interrupted by time budget: audit {} variant {} on node {}</p>",
            escape_html(&audit.observation),
            escape_html(&audit.variant),
            audit.node
        );
    }
    for gate in &report.interrupted_interventions {
        let _ = write!(
            properties_section,
            "<p>Interrupted by time budget: {}</p>",
            escape_html(&gate.to_string())
        );
    }
    for (branch, outcome) in report.outcomes.iter().enumerate() {
        for call in outcome.lineage.iter().flat_map(|step| &step.audits) {
            let _ = write!(
                properties_section,
                "<section><h2>Branch {branch} audit {} on node {} at {}ns</h2>",
                escape_html(&call.observation),
                call.node,
                call.at_ns
            );
            if let Some(reason) = &call.rejection {
                let _ = write!(properties_section, "<p>{}</p>", escape_html(reason));
            }
            for variant in &call.variants {
                let _ = write!(
                    properties_section,
                    "<p><code>{}</code></p>",
                    escape_html(&variant.to_string())
                );
            }
            properties_section.push_str("</section>");
        }
        for gate in &outcome.interventions {
            let _ = write!(
                properties_section,
                "<p>Branch {branch} intervention on {}</p>",
                escape_html(&gate.to_string())
            );
        }
    }
    for point in &report.alternatives {
        let _ = write!(
            properties_section,
            "<section><h2>Alternatives on node {} at {}ns</h2><table>",
            point.node, point.at_ns
        );
        for (index, choice) in point.choices.iter().enumerate() {
            let status = if point.missing.contains(&index) {
                "MISSING"
            } else {
                ""
            };
            let _ = write!(
                properties_section,
                "<tr><td>#{index} <code>{}</code></td><td>{} passed / {} failed {status}</td></tr>",
                escape_html(choice.value.as_json()),
                choice.passed,
                choice.failed
            );
        }
        properties_section.push_str("</table></section>");
    }
    let guidance_section = render_guidance_section(report);
    let failures_section = render_failures_section(report);
    let escaped_title = escape_html(&report.name);
    let escaped_subtitle = escape_html(&subtitle);

    render_template(
        SCORECARD_HTML_TEMPLATE,
        &[
            ("TITLE", &escaped_title),
            ("SUBTITLE", &escaped_subtitle),
            ("VERDICT_CLASS", verdict_class),
            ("VERDICT_LABEL", verdict_label),
            ("SUMMARY_CARDS", &cards),
            ("PROPERTIES_SECTION", &properties_section),
            ("GUIDANCE_SECTION", &guidance_section),
            ("FAILURES_SECTION", &failures_section),
        ],
    )
}

fn render_properties_section(properties: &BTreeMap<String, PropertySummary>) -> String {
    if properties.is_empty() {
        return String::new();
    }
    let mut s = String::new();
    s.push_str("<section><h2>Property Scorecard</h2><table><thead><tr>");
    s.push_str("<th>Status</th><th>Kind</th><th>Property</th><th class=\"num\">True / Hits</th><th class=\"num\">Branches True / Hit</th><th class=\"num\">Must Hit</th>");
    s.push_str("</tr></thead><tbody>");
    for (status, id, p) in sorted_properties(properties) {
        let branches_cell = if p.branches_hit == 0 && p.hits > 0 {
            "warm root".to_string()
        } else {
            format!("{} / {}", p.branches_true, p.branches_hit)
        };
        let _ = write!(
            s,
            "<tr><td><span class=\"badge {}\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td class=\"num\">{} / {}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
            status.css_class(),
            status.as_str(),
            escape_html(p.kind.as_str()),
            escape_html(id),
            p.true_hits,
            p.hits,
            branches_cell,
            if p.must_hit { "yes" } else { "no" },
        );
    }
    s.push_str("</tbody></table></section>");
    s
}

fn render_guidance_section(report: &ExploreReport) -> String {
    if report.guidance.is_empty() {
        return String::new();
    }
    let mut s = String::new();
    s.push_str("<section><h2>Guidance Frontier</h2><table><thead><tr>");
    s.push_str("<th>Metric</th><th>Kind</th><th>Goal</th><th class=\"num\">Best Value</th><th class=\"num\">Hits</th>");
    s.push_str("</tr></thead><tbody>");
    for (id, g) in &report.guidance {
        let dir = if g.maximize { "maximize" } else { "minimize" };
        let kind = match g.kind {
            falsim_trace::sdk::GuidanceKind::Numeric => "numeric",
            falsim_trace::sdk::GuidanceKind::Boolean => "boolean",
        };
        let _ = write!(
            s,
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
            escape_html(id),
            kind,
            dir,
            g.best_value,
            g.hits,
        );
    }
    s.push_str("</tbody></table></section>");
    s
}

fn render_failures_section(report: &ExploreReport) -> String {
    if report.failure_groups.is_empty()
        && report.minimized_failure.is_none()
        && report.reproducer_path.is_none()
    {
        return String::new();
    }
    let mut s = String::new();
    s.push_str("<section><h2>Failures &amp; Reproducers</h2>");
    if !report.failure_groups.is_empty() {
        s.push_str("<table><thead><tr><th>Count</th><th>Signature</th><th>Replay verification</th></tr></thead><tbody>");
        for g in &report.failure_groups {
            let _ = write!(
                s,
                "<tr><td class=\"num\">{}x</td><td><code>{}</code></td><td>",
                g.count,
                escape_html(&g.signature),
            );
            for (id, verification) in g.verifications() {
                let _ = write!(s, "<pre>{}</pre>", escape_html(&verification.to_string()));
                if let Some(id) = id {
                    let _ = write!(
                        s,
                        "<code>falsim replay {} --machine every</code>",
                        escape_html(id),
                    );
                }
            }
            s.push_str("</td></tr>");
        }
        s.push_str("</tbody></table>");
    }
    if let Some(ref min) = report.minimized_failure {
        let mut_summary = match min.materialized_mutations {
            Some(mat) => format!(
                "{} -> {} (materialized {} nemesis fault(s) from {} lineage flag(s))",
                mat, min.minimized_mutations, min.nemesis_materialized_faults, min.original_mutations
            ),
            None => format!("{} -> {}", min.original_mutations, min.minimized_mutations),
        };
        let _ = write!(
            s,
            "<p><strong>Minimized failure:</strong> steps {} -&gt; {}, mutations {} ({} trials, {}ms{})</p>",
            min.original_steps,
            min.minimized_steps,
            escape_html(&mut_summary),
            min.trials,
            min.elapsed_ms,
            if min.incomplete { ", incomplete" } else { "" },
        );
    }
    if let Some(ref repro) = report.reproducer_path {
        let _ = write!(
            s,
            "<pre>falsim replay-repro {} --record</pre>",
            escape_html(repro)
        );
    }
    s.push_str("</section>");
    s
}

static SCORECARD_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically writes the rendered HTML campaign scorecard for `report` to `path`
/// (staging into a sibling temporary file and renaming into place).
pub fn write_campaign_scorecard_html_atomic(path: &Path, report: &ExploreReport) -> Result<()> {
    let html = render_campaign_scorecard_html(report);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory for {}", path.display()))?;
    }
    let seq = SCORECARD_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("scorecard.html"),
        std::process::id(),
        seq
    ));
    std::fs::write(&tmp, html.as_bytes())
        .with_context(|| format!("writing staged scorecard {}", tmp.display()))?;
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("renaming staged scorecard to {}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explore::{FailureGroup, GuidanceSummary};
    use falsim_vmm::coverage::RegionStats;

    fn prop(
        kind: PropertyKind,
        must_hit: bool,
        hits: u64,
        true_hits: u64,
        false_hits: u64,
    ) -> PropertySummary {
        PropertySummary {
            kind,
            must_hit,
            registered: true,
            hits,
            true_hits,
            false_hits,
            inconclusive_hits: 0,
            branches_hit: usize::from(hits > 0),
            branches_true: usize::from(true_hits > 0),
            branches_false: usize::from(false_hits > 0),
            branches_inconclusive: 0,
        }
    }

    #[test]
    fn classify_property_covers_all_kinds_and_statuses() {
        assert_eq!(
            classify_property(&prop(PropertyKind::Always, true, 5, 5, 0)),
            PropertyStatus::Pass
        );
        assert_eq!(
            classify_property(&prop(PropertyKind::Always, true, 0, 0, 0)),
            PropertyStatus::Unmet
        );
        assert_eq!(
            classify_property(&prop(PropertyKind::Always, false, 0, 0, 0)),
            PropertyStatus::Pass
        );
        assert_eq!(
            classify_property(&prop(PropertyKind::Always, true, 3, 2, 1)),
            PropertyStatus::Fail
        );
        assert_eq!(
            classify_property(&prop(PropertyKind::AlwaysOrUnreachable, false, 0, 0, 0)),
            PropertyStatus::Pass
        );
        assert_eq!(
            classify_property(&prop(PropertyKind::AlwaysOrUnreachable, false, 2, 1, 1)),
            PropertyStatus::Fail
        );
        assert_eq!(
            classify_property(&prop(PropertyKind::Sometimes, true, 4, 0, 4)),
            PropertyStatus::Unmet
        );
        assert_eq!(
            classify_property(&prop(PropertyKind::Sometimes, true, 4, 1, 3)),
            PropertyStatus::Pass
        );
        assert_eq!(
            classify_property(&prop(PropertyKind::Reachable, true, 0, 0, 0)),
            PropertyStatus::Unmet
        );
        assert_eq!(
            classify_property(&prop(PropertyKind::Reachable, true, 2, 2, 0)),
            PropertyStatus::Pass
        );
        assert_eq!(
            classify_property(&prop(PropertyKind::Unreachable, false, 0, 0, 0)),
            PropertyStatus::Pass
        );
        assert_eq!(
            classify_property(&prop(PropertyKind::Unreachable, false, 1, 0, 1)),
            PropertyStatus::Fail
        );
    }

    #[test]
    fn html_scorecard_escapes_user_content_and_writes_atomically() {
        let mut properties = BTreeMap::new();
        properties.insert(
            "always_ok".to_string(),
            prop(PropertyKind::Always, true, 10, 10, 0),
        );
        properties.insert(
            "sometimes_<script>".to_string(),
            prop(PropertyKind::Sometimes, true, 2, 0, 2),
        );
        properties.insert(
            "always_broken".to_string(),
            prop(PropertyKind::Always, true, 3, 2, 1),
        );

        let mut guidance = BTreeMap::new();
        guidance.insert(
            "lag_max".to_string(),
            GuidanceSummary {
                kind: falsim_trace::sdk::GuidanceKind::Numeric,
                maximize: true,
                best_value: 42.5,
                hits: 12,
            },
        );

        let report = ExploreReport {
            interrupted_audits: Vec::new(),
            interrupted_interventions: Vec::new(),
            alternatives: Vec::new(),
            name: "demo <cluster>".to_string(),
            mode: "guided".to_string(),
            workers: 2,
            warm_ms: 100,
            warm_until_signal: Some("setup_complete".to_string()),
            quiesce_ms: 500,
            warm_cache_hit: false,
            boot_ms: 120.0,
            elapsed_ms: 1500,
            minimize_ms: 250,
            record_ms: 100,
            branches_per_sec: 4.0,
            total_branches: 6,
            passed: 5,
            failed: 1,
            features: 123,
            points: 10,
            corpus_size: 4,
            probes: Vec::new(),
            max_probes: BTreeMap::new(),
            max_probes_sum: BTreeMap::new(),
            guidance,
            unmet_properties: vec!["sometimes \"sometimes_<script>\" was never true".to_string()],
            properties,
            strict_properties: true,
            properties_failed: true,
            verdict: "failed".to_string(),
            edge_pauses: 77,
            sched_fuzz_events: 0,
            buggify_sites: 0,
            trigger_probes: Vec::new(),
            trigger_forks: 0,
            probe_orders: 0,
            order_forks: 0,
            cross_node_pairs: 0,
            state_features: 0,
            cross_node_state_pairs: 0,
            switch_features: 0,
            syscall_features: 0,
            syscalls_dropped: 0,
            sancov: RegionStats::default(),
            unreached_probes: Vec::new(),
            avg_rewind_ms: 10.0,
            avg_branch_ms: 200.0,
            first_failure_ms: Some(400),
            first_failure: None,
            minimized_failure: None,
            failure_groups: vec![FailureGroup {
                signature: "always \"always_broken\" failed".to_string(),
                count: 1,
                first_seed: 1,
                first_schedule: 2,
                first_depth: 1,
                first_cluster_ns: 400_000_000,
                failure_reasons: vec!["always \"always_broken\" failed".to_string()],
                recorded_run_id: Some("deadbeef".to_string()),
                verification: crate::explore::FailureVerification::Error {
                    message: "reading <script>".into(),
                },
                additional_verifications: Vec::new(),
            }],
            errors: 0,
            first_error: None,
            aborted_reason: None,
            reproducer_path: Some("/tmp/repro.json".to_string()),
            recorded_run_id: Some("deadbeef".to_string()),
            report_html_path: None,
            report_html_error: None,
            shard_index: None,
            shard_count: None,
            coverage_digest_path: None,
            corpus_loaded: 0,
            corpus_dropped: 0,
            corpus_out_path: None,
            growth: Vec::new(),
            corpus: Vec::new(),
            outcomes: Vec::new(),
        };

        let lines = format_property_scorecard(&report.properties);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("[FAIL ]"), "fail first: {:?}", lines);
        assert!(lines[1].contains("[UNMET]"), "unmet second: {:?}", lines);
        assert!(lines[2].contains("[PASS ]"), "pass third: {:?}", lines);

        let tmp_dir = std::env::temp_dir().join(format!(
            "falsim-scorecard-test-{}",
            std::process::id()
        ));
        let out_path = tmp_dir.join("scorecard.html");
        preflight_scorecard_path(&out_path).expect("preflight scorecard path");
        assert!(preflight_scorecard_path(&tmp_dir).is_err(), "directory must be rejected");
        write_campaign_scorecard_html_atomic(&out_path, &report).expect("write scorecard");
        let html = std::fs::read_to_string(&out_path).expect("read scorecard");
        let _ = std::fs::remove_dir_all(&tmp_dir);

        assert!(html.contains("demo &lt;cluster&gt;"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("sometimes_&lt;script&gt;"));
        assert!(html.contains("verification error: reading &lt;script&gt;"));
        assert!(html.contains("falsim replay deadbeef --machine every"));
        assert!(html.contains("falsim replay-repro /tmp/repro.json --record"));
        assert!(html.contains("lag_max"));
        assert!(html.contains("42.5"));

        // Single-pass substitution must not re-expand template placeholders
        // embedded inside guest/spec names.
        let mut tricky = report;
        tricky.name = "cluster {{FAILURES_SECTION}}".to_string();
        tricky.properties.insert(
            "prop_{{GUIDANCE_SECTION}}".to_string(),
            prop(PropertyKind::Always, true, 1, 1, 0),
        );
        let tricky_html = render_campaign_scorecard_html(&tricky);
        assert!(tricky_html.contains("cluster {{FAILURES_SECTION}}"));
        assert!(tricky_html.contains("prop_{{GUIDANCE_SECTION}}"));
        assert_eq!(
            tricky_html.matches("<h2>Failures &amp; Reproducers</h2>").count(),
            1
        );
        assert_eq!(
            tricky_html.matches("<h2>Guidance Frontier</h2>").count(),
            1
        );

        // Warm-root-only properties (branches_hit == 0, hits > 0) display as
        // "warm root" instead of confusing "0/0 branches" / "0 branches".
        let mut warm_props = BTreeMap::new();
        warm_props.insert(
            "setup_done".to_string(),
            PropertySummary {
                kind: PropertyKind::Reachable,
                registered: true,
                must_hit: true,
                hits: 1,
                true_hits: 1,
                false_hits: 0,
                inconclusive_hits: 0,
                branches_hit: 0,
                branches_true: 0,
                branches_false: 0,
                branches_inconclusive: 0,
            },
        );
        warm_props.insert(
            "warm_inv".to_string(),
            PropertySummary {
                kind: PropertyKind::Always,
                registered: true,
                must_hit: true,
                hits: 2,
                true_hits: 2,
                false_hits: 0,
                inconclusive_hits: 0,
                branches_hit: 0,
                branches_true: 0,
                branches_false: 0,
                branches_inconclusive: 0,
            },
        );
        let warm_lines = format_property_scorecard(&warm_props);
        assert!(
            warm_lines.iter().all(|l| l.contains("(warm root)")),
            "expected warm root labels: {warm_lines:?}"
        );
        assert!(
            warm_lines.iter().all(|l| !l.contains("0/0 branches") && !l.contains("0 branches")),
            "must not show 0 branches for warm-root hits: {warm_lines:?}"
        );
        let warm_html = render_properties_section(&warm_props);
        assert!(warm_html.contains(">warm root<"));
        assert!(!warm_html.contains(">0 / 0<"));
    }

    #[test]
    fn ltl_properties_classify_and_format_fail_unmet_and_pass() {
        let mut props = BTreeMap::new();
        props.insert(
            "partition_heals".to_string(),
            PropertySummary {
                kind: PropertyKind::Ltl,
                registered: true,
                must_hit: true,
                hits: 3,
                true_hits: 2,
                false_hits: 0,
                inconclusive_hits: 0,
                branches_hit: 2,
                branches_true: 2,
                branches_false: 0,
                branches_inconclusive: 0,
            },
        );
        props.insert(
            "vacuous_disk_recovery".to_string(),
            PropertySummary {
                kind: PropertyKind::Ltl,
                registered: true,
                must_hit: true,
                hits: 0,
                true_hits: 0,
                false_hits: 0,
                inconclusive_hits: 0,
                branches_hit: 0,
                branches_true: 0,
                branches_false: 0,
                branches_inconclusive: 0,
            },
        );
        props.insert(
            "term_monotonic".to_string(),
            PropertySummary {
                kind: PropertyKind::Ltl,
                registered: true,
                must_hit: false,
                hits: 10,
                true_hits: 1,
                false_hits: 1,
                inconclusive_hits: 0,
                branches_hit: 2,
                branches_true: 1,
                branches_false: 1,
                branches_inconclusive: 0,
            },
        );
        props.insert(
            "cutoff_recovery".to_string(),
            PropertySummary {
                kind: PropertyKind::Ltl,
                registered: true,
                must_hit: true,
                hits: 1,
                true_hits: 0,
                false_hits: 0,
                inconclusive_hits: 1,
                branches_hit: 1,
                branches_true: 0,
                branches_false: 0,
                branches_inconclusive: 1,
            },
        );
        assert_eq!(classify_property(&props["partition_heals"]), PropertyStatus::Pass);
        assert_eq!(
            classify_property(&props["vacuous_disk_recovery"]),
            PropertyStatus::Unmet
        );
        assert_eq!(
            classify_property(&props["cutoff_recovery"]),
            PropertyStatus::Inconclusive
        );
        assert_eq!(classify_property(&props["term_monotonic"]), PropertyStatus::Fail);

        let lines = format_property_scorecard(&props);
        assert!(lines.iter().any(|l| l.contains("term_monotonic") && l.contains("1 violation(s)")));
        assert!(
            lines
                .iter()
                .any(|l| l.contains("cutoff_recovery") && l.contains("inconclusive"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("vacuous_disk_recovery") && l.contains("0 antecedent hits"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("partition_heals") && l.contains("3 antecedent hits"))
        );

        let html = render_properties_section(&props);
        assert!(html.contains("<code>ltl</code>"));
        assert!(html.contains("badge-fail"));
        assert!(html.contains("badge-inconclusive"));
        assert!(html.contains("badge-unmet"));
        assert!(html.contains("badge-pass"));
    }
}

//! Post-hoc observation uses the same full replay and comparisons as replay.
//! Keep observations private until all machine and network checks succeed.

mod runtime;

use anyhow::{Context, Result, bail, ensure};
use falsim_vmm::tracepoint::{Hit, Tracepoints};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use crate::{Home, cluster::ClusterRun, run::CompareMachine};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Plan {
    events: bool,
    network: bool,
    packets: bool,
    targets: Vec<Target>,
    snapshots: Vec<runtime::Snapshot>,
    from_ns: u64,
    to_ns: Option<u64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Target {
    node: String,
    program: Option<PathBuf>,
    guest_program: Option<String>,
    step: Option<u64>,
    pid: Option<u32>,
    #[serde(default)]
    offset: u64,
    points: Vec<Point>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Point {
    at: String,
    #[serde(default)]
    print: Vec<String>,
    when: Option<String>,
    assert: Option<String>,
    #[serde(default)]
    stack: u8,
}

struct Debugger {
    child: Child,
    _dir: tempfile::TempDir,
    config: Tracepoints,
}

// Both offline cores and native tracepoints can contain private guest data.
fn debugger_directory(parent: &Path) -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
}

impl Drop for Debugger {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Debugger {
    fn start(target: &mut Target, base: &Path, home: &Home, run: &ClusterRun) -> Result<Self> {
        ensure!(
            (1..=falsim_vmm::debug::MAX_TRAPS).contains(&target.points.len()),
            "expected 1 to 4 hardware tracepoints per node"
        );
        for point in &target.points {
            ensure!(
                !point.at.trim().is_empty() && !point.at.contains(['\n', '\r']),
                "invalid tracepoint location"
            );
            ensure!(
                point.when.as_deref() != Some("") && point.assert.as_deref() != Some(""),
                "empty trace expression"
            );
        }
        let dir = debugger_directory(Path::new("/tmp"))?;
        let path = dir.path();
        let program = path.join("program");
        match (&target.program, &target.guest_program, target.step) {
            (Some(host), None, None) => {
                fs::copy(base.join(host), &program)
                    .with_context(|| format!("opening symbols for {}", target.node))?;
            }
            (None, Some(guest), Some(step)) => {
                use crate::inspect::{self, Inspection};
                ensure!(target.offset == 0, "guest_program resolves its own offset");
                let node = run.node_run(&target.node)?;
                let step = node.check_step(step)?;
                let bytes = |result| match result {
                    Inspection::Contents(data) => Ok(data),
                    Inspection::NotFound(e) | Inspection::Failed(e) => Err(anyhow::anyhow!(e)),
                };
                let pid = target.pid.context("guest_program requires a pid")?;
                let maps = bytes(inspect::cat(
                    home,
                    &node,
                    step,
                    Some(pid),
                    &format!("/proc/{pid}/maps"),
                )?)?;
                let base = String::from_utf8_lossy(&maps)
                    .lines()
                    .filter_map(crate::maps::parse_line)
                    .find(|m| m.offset == 0 && m.path == *guest)
                    .with_context(|| format!("{guest} is not mapped by pid {pid} at step {step}"))?
                    .start;
                let data = bytes(inspect::cat(home, &node, step, Some(pid), guest)?)?;
                target.offset = crate::maps::load_offset(&mut std::io::Cursor::new(&data), base)
                    .context("cannot relocate guest program")?;
                fs::write(&program, data)?;
            }
            _ => bail!("supply program or guest_program with step"),
        }
        fs::write(path.join("trace.py"), include_bytes!("tracepoint.py"))?;
        fs::write(path.join("target.json"), serde_json::to_vec(target)?)?;
        let child = Command::new("gdb")
            .current_dir(path)
            .args([
                "-nx",
                "-q",
                "-batch",
                "-iex",
                "set auto-load off",
                "-iex",
                "set debuginfod enabled off",
                "-ex",
                "set may-call-functions off",
                "-ex",
                "set auto-solib-add off",
                "-ex",
                "set print elements 128",
                "-x",
                "trace.py",
                "program",
            ])
            .env_remove("PYTHONPATH")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .context("starting host GDB with Python")?;
        let mut debugger = Self {
            child,
            config: Tracepoints {
                socket: path.join("control"),
                pid: target.pid,
                addresses: Vec::new(),
            },
            _dir: dir,
        };
        let mut line = String::new();
        BufReader::new(debugger.child.stdout.take().context("no GDB output")?)
            .read_line(&mut line)?;
        debugger.config.addresses = serde_json::from_str(&line)
            .with_context(|| format!("cannot resolve tracepoints on {}: {line}", target.node))?;
        Ok(debugger)
    }
}

#[derive(Default)]
pub(crate) struct Collector {
    plan: Plan,
    names: Vec<String>,
    debuggers: Vec<Option<Debugger>>,
    hits: usize,
    failures: usize,
    first_failure_ns: Option<u64>,
    rows: Vec<(u64, Vec<u8>)>,
    bytes: usize,
    error: Option<anyhow::Error>,
}

impl Collector {
    pub(crate) fn points(&self, node: usize) -> Option<&Tracepoints> {
        self.debuggers[node].as_ref().map(|d| &d.config)
    }

    fn selected(&self, ns: u64) -> bool {
        ns >= self.plan.from_ns && self.plan.to_ns.is_none_or(|end| ns <= end)
    }

    fn add(&mut self, ns: u64, mut row: Value) {
        if !self.selected(ns) || self.error.is_some() {
            return;
        }
        if row["type"] == "hit" {
            self.hits += 1;
            if row["point"]["passed"] == false {
                self.failures += 1;
                self.first_failure_ns =
                    Some(self.first_failure_ns.map_or(ns, |first| first.min(ns)));
            }
        }
        row["cluster_ns"] = json!(ns);
        let mut bytes = row.to_string().into_bytes();
        bytes.push(b'\n');
        self.bytes += bytes.len();
        if self.bytes > 128 * 1024 * 1024 {
            self.error = Some(anyhow::anyhow!(
                "trace exceeds 128 MiB, narrow from_ns and to_ns or filter tracepoints"
            ));
            return;
        }
        self.rows.push((ns, bytes));
    }

    pub(crate) fn hit(&mut self, node: usize, boot: u32, ns: u64, hit: Hit) {
        match serde_json::from_str::<Value>(&hit.data) {
            Ok(detail) => self.add(
                ns,
                json!({
                    "type": "hit", "node": self.names[node], "boot": boot,
                    "step": hit.step, "local_ns": hit.local_ns,
                    "pid": hit.pid, "tid": hit.tid, "point": detail,
                }),
            ),
            Err(e) => self.error = Some(e.into()),
        }
    }

    pub(crate) fn record(&mut self, node: usize, boot: u32, ns: u64, event: &falsim_trace::Event) {
        if self.plan.events {
            self.add(
                ns,
                json!({
                    "type": "event", "node": self.names[node], "boot": boot, "event": event,
                }),
            );
        }
    }

    pub(crate) fn network(&mut self, event: &falsim_vmm::net::NetEvent) {
        if self.plan.network {
            self.add(event.ns(), json!({"type":"network","event":event}));
        }
    }

    pub(crate) fn packet(&mut self, ns: u64, node: usize, frame: &[u8]) {
        use base64::Engine as _;
        if self.plan.packets {
            let mut row = json!({
                "type": "packet", "node": self.names[node],
                "frame": base64::engine::general_purpose::STANDARD.encode(frame),
            });
            if let Some(segment) = falsim_vmm::net::transport(frame) {
                row["transport"] = json!({
                    "protocol": if segment.proto == 6 { "tcp" } else { "udp" },
                    "source_port":segment.src_port, "destination_port":segment.dst_port,
                    "text":std::str::from_utf8(segment.payload).ok(),
                });
            }
            self.add(ns, row);
        }
    }
}

/// Write verified observations as a single atomic JSON Lines export.
pub fn trace(
    home: &Home,
    run: &ClusterRun,
    plan_path: Option<&Path>,
    output: &Path,
) -> Result<Value> {
    let mut staged =
        tempfile::NamedTempFile::new_in(output.parent().context("missing output directory")?)?;
    let result = write_trace(home, run, plan_path, &mut staged)?;
    staged.as_file().sync_all()?;
    staged.persist(output)?;
    Ok(result)
}

/// Nothing reaches the writer until replay verification succeeds.
pub fn write_trace(
    home: &Home,
    run: &ClusterRun,
    plan_path: Option<&Path>,
    writer: &mut impl Write,
) -> Result<Value> {
    let (mut plan, base) = if let Some(path) = plan_path {
        let plan: Plan = serde_json::from_slice(&fs::read(path)?).context("invalid trace plan")?;
        (plan, path.parent().context("invalid plan path")?)
    } else {
        (
            Plan {
                events: true,
                network: true,
                packets: true,
                ..Plan::default()
            },
            Path::new("."),
        )
    };
    ensure!(
        plan.events
            || plan.network
            || plan.packets
            || !plan.targets.is_empty()
            || !plan.snapshots.is_empty(),
        "trace plan selects no observations"
    );
    ensure!(
        plan.to_ns.is_none_or(|end| end >= plan.from_ns),
        "to_ns precedes from_ns"
    );
    let snapshots = std::mem::take(&mut plan.snapshots);
    for target in &snapshots {
        target.validate(run)?;
    }
    let names: Vec<_> = run.manifest.nodes.iter().map(|n| n.name.clone()).collect();
    let mut debuggers: Vec<_> = names.iter().map(|_| None).collect();
    for target in &mut plan.targets {
        let index = names
            .iter()
            .position(|s| s == &target.node)
            .with_context(|| format!("unknown trace node {:?}", target.node))?;
        ensure!(
            debuggers[index].is_none(),
            "duplicate target for {}",
            target.node
        );
        debuggers[index] = Some(Debugger::start(target, base, home, run)?);
    }
    let mut collector = Collector {
        plan,
        names,
        debuggers,
        ..Collector::default()
    };
    let replay = run
        .replay_observed(home, CompareMachine::Every, None, Some(&mut collector))?
        .result;
    if !replay.identical {
        bail!(
            "trace replay diverged: {:?} {:?} {:?}",
            replay.node_diffs,
            replay.net_diff,
            replay.machine_diff
        );
    }
    for target in snapshots {
        target.collect(home, run, base, &mut collector)?;
    }
    if let Some(error) = collector.error {
        return Err(error);
    }
    collector.rows.sort_by_key(|row| row.0);
    for (_, bytes) in &collector.rows {
        writer.write_all(bytes)?;
    }
    Ok(json!({
        "cluster": run.manifest.id, "identical": true,
        "rows": collector.rows.len(), "bytes": collector.bytes,
        "hits": collector.hits, "assertion_failures": collector.failures,
        "first_failure_ns": collector.first_failure_ns,
        "keyframes_compared": replay.keyframes_compared,
        "net_events": replay.net_events, "total_events": replay.total_events,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debugger_files_are_private_until_removal() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = debugger_directory(&std::env::temp_dir())?;
        let core = dir.path().join("process.core");
        assert_eq!(
            fs::metadata(dir.path())?.permissions().mode() & 0o777,
            0o700
        );
        fs::write(&core, b"guest data")?;
        drop(dir);
        assert!(!core.try_exists()?);
        Ok(())
    }

    #[test]
    fn hit_window_uses_cluster_time_and_keeps_reboot_coordinates() {
        let mut trace = Collector {
            names: vec!["ledger".into()],
            plan: Plan {
                from_ns: 10,
                to_ns: Some(30),
                ..Plan::default()
            },
            ..Collector::default()
        };
        for (boot, ns) in [(0, 9), (1, 30), (0, 10), (1, 31)] {
            trace.hit(
                0,
                boot,
                ns,
                Hit {
                    local_ns: 1,
                    step: 44,
                    pid: 5,
                    tid: 6,
                    data: json!({"passed":false}).to_string(),
                },
            );
        }
        assert_eq!(
            (trace.hits, trace.failures, trace.first_failure_ns),
            (2, 2, Some(10))
        );
        let row: Value = serde_json::from_slice(&trace.rows[0].1).unwrap();
        assert_eq!(row["boot"], 1);
        assert_eq!(row["local_ns"], 1);
        assert_eq!(row["cluster_ns"], 30);
    }

    #[test]
    fn reject_unknown_plan_keys_and_excess_output() {
        assert!(serde_json::from_value::<Plan>(json!({"packet":true})).is_err());
        let mut collector = Collector {
            bytes: 128 * 1024 * 1024,
            ..Collector::default()
        };
        collector.add(0, json!({"type":"network"}));
        assert!(collector.rows.is_empty());
        assert!(collector.error.unwrap().to_string().contains("128 MiB"));
    }
}

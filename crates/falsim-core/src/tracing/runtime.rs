//! Runtime tools see only an offline core. All adapters share selection,
//! replay, address-space capture, output limits and publication.
use super::*;
use crate::debug::{CoreMappings, Debuggee, Scope};
use crate::inspect::{self, Inspection};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Runtime {
    Go,
    Java,
    Node,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    runtime: Runtime,
    #[serde(default)]
    node: String,
    pid: u32,
    program: PathBuf,
    steps: Vec<u64>,
    #[serde(default)]
    watch: Vec<String>,
}

impl Snapshot {
    pub(super) fn validate(&self, run: &ClusterRun) -> Result<()> {
        ensure!(self.pid != 0, "runtime snapshot needs a process ID");
        ensure!(
            !self.steps.is_empty() && self.steps.windows(2).all(|p| p[0] < p[1]),
            "supply increasing snapshot steps"
        );
        run.node_run(&self.node)?
            .check_step(*self.steps.last().context("missing snapshot step")?)?;
        ensure!(!self.program.as_os_str().is_empty(), "missing program");
        ensure!(self.watch.len() <= 32, "at most 32 watches per snapshot");
        for (index, expr) in self.watch.iter().enumerate() {
            ensure!(
                !self.watch[..index].contains(expr),
                "duplicate watch {expr:?}"
            );
            ensure!(
                valid_watch(self.runtime, expr),
                "invalid runtime watch {expr:?}"
            );
        }
        Ok(())
    }

    pub(super) fn collect(
        &self,
        home: &Home,
        run: &ClusterRun,
        base: &Path,
        out: &mut Collector,
    ) -> Result<()> {
        let name = run.resolve_node_name(&self.node)?;
        let symbols = debugger_directory(&std::env::temp_dir())?;
        let program = pin_program(&base.join(&self.program), symbols.path())?;
        let mut previous = None;
        for &step in &self.steps {
            let seek = || -> Result<_> {
                let (machine, reached, ns, boot) =
                    run.seek_node_position(home, name, step, &mut falsim_vmm::Ignore)?;
                ensure!(reached == step, "requested step {step}, reached {reached}");
                Ok((machine, (ns, boot)))
            };
            let (first, position @ (ns, boot)) = seek()?;
            if !out.selected(ns) {
                continue;
            }
            // A proc read runs the inspection helper. Consume each fork before
            // the next seek so even a single-VM host can do this. Only the
            // untouched final stop supplies process memory and registers.
            let read = |mut machine: falsim_vmm::Machine, file: &str| -> Result<Vec<u8>> {
                let path = format!("/proc/{}/{file}", self.pid);
                // Inspection budgets are local to this boot, unlike node steps.
                let local_step = machine.step();
                match inspect::cat_on_machine_bounded(
                    &mut machine,
                    local_step,
                    Some(self.pid),
                    &path,
                    Some(8 << 20),
                    Some(1_000_000),
                )? {
                    Inspection::Contents(data) => Ok(data),
                    Inspection::NotFound(e) | Inspection::Failed(e) => bail!("reading {path}: {e}"),
                }
            };
            let repeat = || -> Result<_> {
                let (machine, at) = seek()?;
                ensure!(at == position, "snapshot position changed at step {step}");
                Ok(machine)
            };
            let maps = read(first, "maps")?;
            let auxv = read(repeat()?, "auxv")?;
            let dir = debugger_directory(&std::env::temp_dir())?;
            let core = dir.path().join("process.core");
            let machine = repeat()?;
            let local_ns = machine.now();
            let mut process = Debuggee::new(machine, vec![], Scope::Process(self.pid))?;
            let mappings = match self.runtime {
                Runtime::Go => CoreMappings::ResidentOnly,
                Runtime::Java => CoreMappings::HotSpot,
                Runtime::Node => CoreMappings::Named,
            };
            process.process_core(&core, std::str::from_utf8(&maps)?, &auxv, mappings)?;
            drop(process);
            let (stacks, values) = self
                .runtime
                .observe(&program, &core, &self.watch)
                .with_context(|| format!("inspecting {name} pid {} at step {step}", self.pid))?;
            let changed = changes(previous.as_ref(), boot, &values);
            out.add(ns, json!({
                "type":"snapshot", "runtime":self.runtime, "node":name, "boot":boot,
                "pid":self.pid, "step":step, "local_ns":local_ns, "stacks":stacks, "values":values, "changed":changed,
            }));
            previous = Some((boot, values));
            if out.error.is_some() {
                break;
            }
        }
        Ok(())
    }
}

type Values = serde_json::Map<String, Value>;

fn pin_program(source: &Path, dir: &Path) -> Result<PathBuf> {
    let program = dir.join("program");
    fs::copy(source, &program)
        .with_context(|| format!("copying runtime executable {}", source.display()))?;
    Ok(program.canonicalize()?)
}

fn changes(previous: Option<&(u32, Values)>, boot: u32, values: &Values) -> Option<Vec<String>> {
    let (_, old) = previous.filter(|(epoch, _)| *epoch == boot)?;
    Some(
        values
            .keys()
            .filter(|key| old.get(*key) != values.get(*key))
            .cloned()
            .collect(),
    )
}

fn heap_address(expr: &str) -> Option<u64> {
    let hex = expr.strip_prefix("0x")?;
    // V8 uses the low bit to distinguish heap references from small integers.
    let addr = u64::from_str_radix(hex, 16).ok()?;
    (hex.bytes().all(|b| b.is_ascii_hexdigit()) && addr & 1 != 0).then_some(addr)
}

// A field inside a slice or struct can fail even when the outer value prints.
// Ignore the same words in a quoted Go string.
fn unreadable_value(line: &str) -> bool {
    let mut quoted = false;
    let mut chars = line.char_indices();
    while let Some((i, ch)) = chars.next() {
        match ch {
            '\\' if quoted => {
                chars.next();
            }
            '"' => quoted = !quoted,
            '(' if !quoted && line[i..].starts_with("(unreadable ") => return true,
            _ => {}
        }
    }
    false
}

fn argument(expr: &str) -> Option<(&str, u8)> {
    let (function, index) = expr.strip_suffix(']')?.split_once('[')?;
    if function.is_empty()
        || !function
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._$".contains(&b))
    {
        return None;
    }
    Some((function, index.parse().ok()?))
}

fn valid_watch(runtime: Runtime, expr: &str) -> bool {
    if expr.is_empty() || expr.len() > 512 {
        return false;
    }
    match runtime {
        Runtime::Go => expr
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._[]*".contains(&b)),
        Runtime::Java => {
            expr.contains('.')
                && expr.split('.').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_$".contains(&b))
                })
        }
        Runtime::Node => heap_address(expr).is_some() || argument(expr).is_some(),
    }
}

#[derive(Default, Serialize)]
struct Stack {
    thread: String,
    frames: Vec<String>,
}

// Resolve the argument again on each sample, since V8 can move its objects.
// Only accept unambiguous argument lists and pass a validated address to LLDB.
fn node_address<'a>(stacks: &'a [Stack], expr: &'a str) -> Result<&'a str> {
    if heap_address(expr).is_some() {
        return Ok(expr);
    }
    let (name, index) = argument(expr).context("invalid Node argument")?;
    let marker = format!(" {name}(this=");
    let args = stacks
        .iter()
        .flat_map(|s| &s.frames)
        .find_map(|line| line.split_once(&marker))
        .and_then(|(_, args)| args.split_once(") at "))
        .with_context(|| format!("missing JavaScript frame for {expr}"))?
        .0;
    let mut fields = args.split(", ");
    for _ in 0..=index {
        let part = fields.next().context("missing argument")?;
        ensure!(
            part.ends_with('>') && !part.contains('"'),
            "ambiguous argument list for {expr}"
        );
    }
    fields
        .next()
        .and_then(|field| field.split_once(":<"))
        .map(|(addr, _)| addr)
        .filter(|addr| heap_address(addr).is_some())
        .with_context(|| format!("{expr} is not a heap object"))
}

impl Runtime {
    fn observe(
        self,
        program: &Path,
        core: &Path,
        watch: &[String],
    ) -> Result<(Vec<Stack>, Values)> {
        let text = self.inspect(program, core, None)?;
        let stacks = self.stacks(&text)?;
        let mut values = serde_json::Map::new();
        for expr in watch {
            let query = match self {
                Runtime::Node => node_address(&stacks, expr)?,
                _ => expr,
            };
            let value = self
                .inspect(program, core, Some(query))
                .with_context(|| format!("watch {expr:?}"))?;
            values.insert(expr.clone(), Value::String(value));
        }
        Ok((stacks, values))
    }

    fn stacks(self, text: &str) -> Result<Vec<Stack>> {
        let mut stacks: Vec<Stack> = Vec::new();
        for line in text.lines() {
            let line = line.trim().trim_start_matches("* ");
            if matches!(self, Self::Java)
                && (line.contains("Error occurred during stack walking")
                    || line.contains("Error accessing address 0x"))
            {
                bail!("{line}");
            }
            let (header, frame) = match self {
                Self::Go => (
                    line.starts_with("Goroutine "),
                    line.contains(" 0x") && line.contains(" in "),
                ),
                Self::Java => (
                    line.starts_with('"') && line.contains("tid="),
                    line.starts_with("- ") && line.contains(" @bci="),
                ),
                Self::Node => (line.starts_with("thread #"), line.starts_with("frame #")),
            };
            if header {
                stacks.push(Stack {
                    thread: line.to_owned(),
                    frames: vec![],
                });
            } else if let Some(stack) = stacks.last_mut() {
                if frame {
                    stack.frames.push(line.to_owned());
                } else if (matches!(self, Self::Node) || line.starts_with("at "))
                    && let Some(last) = stack.frames.last_mut()
                {
                    last.push(' ');
                    last.push_str(line);
                }
            }
        }
        ensure!(
            stacks.iter().any(|s| !s.frames.is_empty()),
            "no runtime frames found"
        );
        if matches!(self, Self::Node) {
            ensure!(
                stacks
                    .iter()
                    .flat_map(|s| &s.frames)
                    .any(|f| f.contains(" fn=0x")),
                "no JavaScript frames decoded, check LLNode and Node compatibility or select a step in JavaScript"
            );
        }
        Ok(stacks)
    }

    fn inspect(self, program: &Path, core: &Path, watch: Option<&str>) -> Result<String> {
        let mut input = String::new();
        let mut cmd = match self {
            Self::Go => {
                let mut cmd = Command::new("dlv");
                cmd.arg("core")
                    .arg(program)
                    .arg(core)
                    .arg("--allow-non-terminal-interactive");
                input = watch.map_or_else(
                    || "goroutines -t 64".to_string(),
                    |expr| format!("print {expr}"),
                );
                input.push_str("\nexit\n");
                cmd
            }
            Self::Java => {
                if let Some(expr) = watch {
                    fs::write(
                        core.with_file_name("StaticField.java"),
                        include_bytes!("StaticField.java"),
                    )?;
                    let mut cmd = Command::new("java");
                    cmd.args(["--add-modules", "jdk.hotspot.agent"]);
                    for package in [
                        "sun.jvm.hotspot",
                        "sun.jvm.hotspot.oops",
                        "sun.jvm.hotspot.utilities",
                    ] {
                        cmd.arg("--add-exports")
                            .arg(format!("jdk.hotspot.agent/{package}=ALL-UNNAMED"));
                    }
                    cmd.arg("StaticField.java").arg(program).arg(core).arg(expr);
                    cmd
                } else {
                    let mut cmd = Command::new("jhsdb");
                    cmd.args(["jstack", "--exe"])
                        .arg(program)
                        .arg("--core")
                        .arg(core);
                    cmd
                }
            }
            Self::Node => {
                let plugin = std::env::var_os("FALSIM_LLNODE")
                    .context("set FALSIM_LLNODE to the LLNode plugin file")?;
                let mut cmd =
                    Command::new(std::env::var_os("FALSIM_LLDB").unwrap_or_else(|| "lldb".into()));
                let plugin = PathBuf::from(plugin).canonicalize()?;
                let link = core.with_extension("plugin");
                if !link.exists() {
                    std::os::unix::fs::symlink(plugin, link)?;
                }
                cmd.args([
                    "--no-lldbinit",
                    "--batch",
                    "-o",
                    "plugin load ./process.plugin",
                    "-o",
                ])
                .arg(watch.map_or_else(|| "v8 bt".to_string(), |addr| format!("v8 inspect {addr}")))
                .arg("--core")
                .arg(core)
                .arg(program);
                cmd
            }
        };
        cmd.current_dir(core.parent().context("missing core directory")?);
        let text = execute(cmd, &input)?;
        self.parse_response(&text, watch)
    }

    fn parse_response(self, text: &str, watch: Option<&str>) -> Result<String> {
        let text = match self {
            Self::Go => {
                let (_, body) = text.split_once("(dlv) ").context("no dlv response")?;
                let body = body.trim().trim_end_matches("(dlv)").trim();
                let body = body.replace("\x1b[1m", "").replace("\x1b[0m", "");
                for line in body.lines().map(str::trim_start) {
                    ensure!(
                        !line.starts_with("Command failed:")
                            && !line.starts_with("error:")
                            && !unreadable_value(line),
                        "{line}"
                    );
                }
                body
            }
            Self::Node => {
                let (_, body) = text
                    .split_once("(lldb) v8 ")
                    .context("no LLNode response")?;
                let result = body.split_once('\n').context("missing V8 output")?.1.trim();
                if let Some(query) = watch {
                    let expected = heap_address(query).context("invalid V8 heap address")?;
                    ensure!(
                        result
                            .split_once(":<")
                            .is_some_and(|(addr, value)| heap_address(addr) == Some(expected)
                                && value != "unknown>"),
                        "LLNode did not resolve heap object {query}"
                    );
                }
                result.to_owned()
            }
            Self::Java if watch.is_some() => {
                let mut records = text
                    .lines()
                    .filter_map(|line| line.strip_prefix("FALSIM_FIELD="));
                let value = records.next().context("missing Java field result")?;
                ensure!(records.next().is_none(), "multiple Java field results");
                return Ok(String::from_utf8(STANDARD.decode(value)?)?);
            }
            Self::Java => text.trim().to_owned(),
        };
        ensure!(
            !text.trim().is_empty(),
            "runtime reader returned no observations"
        );
        Ok(text)
    }
}

fn execute(mut cmd: Command, input: &str) -> Result<String> {
    const LIMIT: u64 = 8 << 20;
    let mut stdin = tempfile::tempfile()?;
    use std::io::{Read, Seek};
    stdin.write_all(input.as_bytes())?;
    stdin.rewind()?;
    let mut log = tempfile::tempfile()?;
    let tool = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd
        .stdin(stdin)
        .stdout(log.try_clone()?)
        .stderr(log.try_clone()?)
        .spawn()
        .with_context(|| format!("starting {tool} for offline runtime inspection"))?;
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() > Duration::from_secs(60) || log.metadata()?.len() > LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{tool} exceeded 60 seconds or 8 MiB of output");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    ensure!(
        log.metadata()?.len() <= LIMIT,
        "{tool} exceeded 8 MiB of output"
    );
    log.rewind()?;
    let mut text = String::new();
    log.read_to_string(&mut text)?;
    ensure!(status.success(), "{tool} failed ({status}): {text}");
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacing_the_program_cannot_change_later_samples() -> Result<()> {
        let dir = debugger_directory(&std::env::temp_dir())?;
        let source = dir.path().join("source");
        fs::write(&source, b"first")?;
        let pinned = pin_program(&source, dir.path())?;
        fs::write(&source, b"second")?;
        assert_eq!(fs::read(&pinned)?, b"first");
        Ok(())
    }

    #[test]
    fn go_rejects_partial_stacks_and_unreadable_fields() {
        for err in [
            "error: missing page",
            "Command failed: bad goroutine",
            "(unreadable address)",
        ] {
            let text = format!("(dlv) Goroutine 1\n 0  0x10 in main.credit\n  {err}\n(dlv)");
            assert!(Runtime::Go.parse_response(&text, None).is_err());
        }
        assert!(
            Runtime::Go
                .parse_response("(dlv) (unreadable address)", Some("x"))
                .is_err()
        );
        assert!(unreadable_value("Account {balance: (unreadable address)}"));
        assert!(!unreadable_value(r#"Account {name: "(unreadable text)"}"#));
    }

    #[test]
    fn java_separates_method_frames_and_field_values_from_diagnostics() {
        let header = "\"main\" tid=1\n";
        let locks = "Locked ownable synchronizers:\n - None";
        let method = "- Ledger.credit(int) @bci=2";
        assert!(Runtime::Java.stacks(&format!("{header}{locks}")).is_err());
        let valid = format!("{header}{method}\n{locks}");
        assert_eq!(Runtime::Java.stacks(&valid).unwrap()[0].frames, [method]);
        assert!(
            Runtime::Java
                .stacks(&format!("{valid}\n\"next\" Error accessing address 0x1234"))
                .is_err()
        );
        assert!(
            Runtime::Java
                .stacks(&format!(
                    "{valid}\nError occurred during stack walking: failed"
                ))
                .is_err()
        );
        let field = Some("Ledger.value");
        let log = "Picked up JAVA_TOOL_OPTIONS: -Xmx512m\nFALSIM_FIELD=IA==\n";
        assert_eq!(Runtime::Java.parse_response(log, field).unwrap(), " ");
        assert!(Runtime::Java.parse_response(&log.repeat(2), field).is_err());
        assert!(
            Runtime::Java
                .parse_response("launcher warning", field)
                .is_err()
        );
    }

    #[test]
    fn node_checks_the_returned_heap_address() {
        assert!(!valid_watch(Runtime::Node, "0x1000"));
        let node = |value| {
            Runtime::Node
                .parse_response(&format!("(lldb) v8 inspect 0x101\n{value}"), Some("0x101"))
        };
        assert!(node("<Smi: 0>").is_err());
        assert!(node("0x103:<Object>").is_err());
        assert!(node("0x101:<unknown>").is_err());
        assert!(node("0x101:<String: \"<unknown>\">").is_ok());
        assert!(node("0x0101:<Object>").is_ok());
    }

    #[test]
    fn reject_commands_and_unknown_inputs() {
        for runtime in [Runtime::Go, Runtime::Java, Runtime::Node] {
            for expr in ["", "x\nexit", "x()", "x = 1", "x;quit", "a.b\r", "x\0"] {
                assert!(!valid_watch(runtime, expr));
            }
        }
        assert!(valid_watch(Runtime::Go, "main.Accounts[3].Balance"));
        assert!(valid_watch(Runtime::Java, "pkg.Ledger$State.balance"));
        assert!(!valid_watch(Runtime::Java, ".balance"));
        assert!(valid_watch(Runtime::Node, "credit[0]"));
        assert!(!valid_watch(Runtime::Node, "0x+5"));
        assert!(!valid_watch(Runtime::Node, "credit[0].evil"));
        let mut spec = json!({"runtime":"node","pid":3,"program":"node","steps":[1,2]});
        assert!(serde_json::from_value::<Snapshot>(spec.clone()).is_ok());
        spec["command"] = json!("run");
        assert!(serde_json::from_value::<Snapshot>(spec).is_err());
    }

    #[test]
    fn history_resets_at_boot_and_tracks_only_modified_watches() {
        let old = (
            1,
            Values::from_iter([("a".into(), json!("42")), ("b".into(), json!("0"))]),
        );
        let mut values = old.1.clone();
        assert_eq!(changes(None, 1, &values), None);
        assert_eq!(changes(Some(&old), 1, &values), Some(vec![]));
        values.insert("a".into(), json!("7"));
        assert_eq!(changes(Some(&old), 1, &values), Some(vec!["a".into()]));
        assert_eq!(changes(Some(&old), 2, &values), None);
    }

    #[test]
    fn require_real_frames_and_resolve_objects_at_each_stop() {
        assert!(Runtime::Go.stacks("Command failed: unknown").is_err());
        assert!(Runtime::Java.stacks("Unable to open core").is_err());
        assert!(
            Runtime::Node
                .stacks("* thread #1\n frame #1: node`Builtins")
                .is_err()
        );
        for addr in ["0x123", "0x567"] {
            let stacks = Runtime::Node.stacks(&format!(
                "* thread #1\n frame #0: 0x1 credit(this=0x3:<Object>, {addr}:<Object>, <Smi: 1>) at /ledger.js:4 fn=0x1"
            )).unwrap();
            assert_eq!(node_address(&stacks, "credit[0]").unwrap(), addr);
            assert!(node_address(&stacks, "credit[1]").is_err());
            assert!(node_address(&stacks, "missing[0]").is_err());
        }
    }
}

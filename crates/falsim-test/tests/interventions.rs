//! Run with cargo test -p falsim-test --test interventions -- --ignored --nocapture --test-threads=1.
//! A component model of a handoff, including an intentionally unsafe cleanup.
use falsim_test::{Explore, Result, Suite, sdk, sim};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sim::ResponseAction::{DelayMs, Deliver, Suppress};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const SITE: &str = "head.replace.success";
type Wal = BTreeMap<u64, Vec<u8>>;

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
struct Move {
    request: u64,
    attempt: u64,
    cell: String,
    epoch: u64,
    backup: String,
}

#[derive(Default)]
struct Head {
    epoch: u64,
    backup: String,
    b1: Wal,
    b2: Wal,
    bucket: Wal,
}

#[derive(Serialize, Deserialize)]
enum Rpc {
    Append(u64, Vec<u8>),
    Replace(Move),
    Probe(Move),
    Read,
    Take,
    Retry(u64),
    DropB2,
    Recover,
}

fn serve(mut stream: TcpStream, state: Arc<Mutex<Head>>) -> Result<()> {
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes)?;
    let op = serde_json::from_slice(&bytes)?;
    let mut head = state.lock().expect("mock head lock");
    let reply = match op {
        Rpc::Append(id, bytes) => {
            head.b1.insert(id, bytes);
            json!(id)
        }
        Rpc::Replace(context) => {
            assert_eq!(head.epoch, context.epoch);
            head.b2 = std::mem::take(&mut head.b1);
            head.backup.clone_from(&context.backup);
            drop(head);
            // Never park while holding a shared lock. Other connections can
            // observe the committed head while this reply is outstanding.
            if !sim::response_point(SITE, context)? {
                return Ok(());
            }
            json!("ok")
        }
        Rpc::Probe(context) => {
            drop(head);
            let client = sdk::sim::SimClient::default();
            assert!(client.poll_response(0).is_err());
            json!(client.response_point(SITE, json!(context))?)
        }
        Rpc::Read => json!([head.epoch, head.backup, head.bucket.len()]),
        Rpc::Take => {
            head.epoch += 1;
            json!([head.epoch, head.backup])
        }
        Rpc::Retry(epoch) => json!(epoch == head.epoch),
        Rpc::DropB2 => {
            head.b2.clear();
            json!("ok")
        }
        Rpc::Recover => {
            assert_eq!(head.backup, "B2");
            json!(head.b2)
        }
    };
    stream.write_all(&serde_json::to_vec(&reply)?)?;
    Ok(())
}

#[test]
#[ignore = "service entry point in the guest"]
fn mock_head() -> Result<()> {
    if std::env::var_os("MOCK_HEAD").is_none() {
        return Ok(());
    }
    let state = Arc::new(Mutex::new(Head {
        epoch: 5,
        backup: "B1".into(),
        ..Head::default()
    }));
    for conn in TcpListener::bind("0.0.0.0:8000")?.incoming() {
        let stream = conn?;
        let state = state.clone();
        thread::spawn(move || serve(stream, state).unwrap());
    }
    Ok(())
}

fn send(op: Rpc) -> Result<TcpStream> {
    let mut stream = loop {
        if let Ok(stream) = TcpStream::connect("head:8000") {
            break stream;
        }
        thread::sleep(Duration::from_millis(5));
    };
    stream.write_all(&serde_json::to_vec(&op)?)?;
    stream.shutdown(Shutdown::Write)?;
    Ok(stream)
}

fn rpc(op: Rpc) -> Result<Value> {
    Ok(serde_json::from_reader(send(op)?)?)
}

fn campaign() -> Suite {
    let mode = std::env::var("HANDOFF_CASE").unwrap_or_else(|_| "fenced".into());
    let spec = serde_json::from_value(json!({
        "name":"handoff",
        "nodes":[
            {"name":"head","env":["MOCK_HEAD=1"],"entrypoint":["/app/.falsim-test"],"command":[
                "--exact","mock_head","--ignored","--nocapture","--test-threads=1"
            ]},
            {"name":"writer","command":[],"env":[format!("HANDOFF_CASE={mode}")]}
        ]
    })).expect("handoff workload");
    let suite = Suite::new(spec).test_node("writer");
    let suite = if mode == "restart" {
        suite
    } else {
        suite.runtime_dir("tests/fixtures")
    };
    suite.seed(77).explore(
        Explore::new(3)
            .operations()
            .minimize(if mode == "unsafe" { 16 } else { 1 })
            .check_coverage(|report| {
                assert_eq!(report.alternatives.len(), 1);
                let point = &report.alternatives[0];
                assert!(point.missing.is_empty());
                assert_eq!(point.choices.len(), 3);
                assert!(point.choices.iter().all(|c| c.passed == 1));
                Ok(())
            }),
    )
}

#[falsim_test::test(campaign())]
#[ignore = "requires guest images and virtualization"]
fn handoff() -> Result<()> {
    let mode = std::env::var("HANDOFF_CASE")?;
    let ops = sim::operations(&[vec![7, 42, 9]])?;
    let mut acknowledged = Wal::new();
    for op in ops {
        if op == 42 {
            for (id, bytes) in [(101, vec![0, 1, 255]), (102, vec![0, 1, 254])] {
                assert_eq!(rpc(Rpc::Append(id, bytes.clone()))?, id);
                acknowledged.insert(id, bytes);
            }
        } else {
            rpc(Rpc::Read)?;
        }
    }
    assert_eq!(rpc(Rpc::Read)?, json!([5, "B1", 0]));
    assert!(sim::arm_response("head", SITE, json!({"nested": [1]})).is_err());
    assert!(sim::arm_response("writer", SITE, json!({})).is_err());
    let arm = sim::arm_response(
        "head",
        SITE,
        json!({"request":17,"attempt":1,"cell":"A","epoch":5}),
    )?;
    assert!(arm.resolve(Deliver).is_err());
    let context = Move {
        request: 17,
        attempt: 1,
        cell: "A".into(),
        epoch: 5,
        backup: "B2".into(),
    };
    if mode == "miss" {
        rpc(Rpc::Replace(Move {
            attempt: 2,
            ..context
        }))?;
        assert!(arm.poll::<Move>()?.is_none());
        return Ok(());
    }
    let mut outstanding = send(Rpc::Replace(context))?;
    let hit = loop {
        if let Some(hit) = arm.poll::<Move>()? {
            break hit;
        }
        thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(hit.context.backup, "B2");
    assert_eq!(rpc(Rpc::Read)?, json!([5, "B2", 0]));
    // The same selector cannot park a second invocation.
    assert_eq!(rpc(Rpc::Probe(hit.context.clone()))?, true);
    if mode == "restart" {
        sim::call("crash", json!({"node":"head"}))?;
        sim::call("restart", json!({"node":"head"}))?;
        assert!(arm.resolve(Deliver).is_err());
        assert_eq!(rpc(Rpc::Read)?, json!([5, "B1", 0]));
        return Ok(());
    }
    if mode == "held" {
        return Ok(());
    }
    let action = sim::explore_alternatives(&[Deliver, DelayMs(50), Suppress])?;
    assert_eq!(rpc(Rpc::Read)?, json!([5, "B2", 0]));
    assert_eq!(arm.poll::<Move>()?.unwrap().context, hit.context);
    assert!(
        sim::call(
            "intervention",
            json!({"action":"resolve","id":0,"decision":{"suppress":null}})
        )
        .is_err()
    );
    assert!(arm.resolve(DelayMs(0)).is_err());
    let start = Instant::now();
    arm.resolve(action)?;
    assert!(arm.resolve(Deliver).is_err());
    let mut reply = Vec::new();
    outstanding.read_to_end(&mut reply)?;
    if action == Suppress {
        assert!(reply.is_empty());
    } else {
        assert_eq!(serde_json::from_slice::<Value>(&reply)?, "ok");
        if let DelayMs(ms) = action {
            assert!(start.elapsed() >= Duration::from_millis(ms));
        }
    }
    assert_eq!(rpc(Rpc::Take)?, json!([6, "B2"]));
    if action == Suppress {
        assert_eq!(rpc(Rpc::Retry(5))?, false);
        // The unsafe model mistakes a fenced retry for a failed handoff.
        if mode == "unsafe" {
            rpc(Rpc::DropB2)?;
        }
    }
    let recovered: Wal = serde_json::from_value(rpc(Rpc::Recover)?)?;
    for (id, expected) in &acknowledged {
        sdk::always!(
            recovered.get(id) == Some(expected),
            "taker-recovers-acknowledged-bytes",
            "commit={id}"
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires guest images and virtualization"]
fn verify_handoff() -> Result<()> {
    let temp = tempfile::tempdir()?;
    for case in ["unsafe", "miss", "held", "restart"] {
        let output = Command::new(std::env::current_exe()?)
            .args(["--exact", "handoff", "--ignored", "--nocapture"])
            .env("FALSIM_RUNTIME_DIR", "tests/fixtures")
            .env("HANDOFF_CASE", case)
            .env("TMPDIR", temp.path())
            .output()?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(!output.status.success(), "{stderr}");
        let path = stderr
            .lines()
            .find_map(|s| s.strip_prefix("Falsim report: "))
            .unwrap_or_else(|| panic!("{stderr}"));
        let report: Value = serde_json::from_slice(&fs::read(path)?)?;
        assert_eq!(report["failed"], 1, "{stderr}");
        let outcomes = report["outcomes"].as_array().unwrap();
        let first = &outcomes[0]["interventions"][0];
        if case != "unsafe" {
            let reason = if case == "miss" {
                "never matched"
            } else {
                "never resolved"
            };
            assert!(stderr.contains(reason), "{stderr}");
            assert_eq!(first["hit"].is_null(), case == "miss");
            assert!(first["decision"].is_null());
            assert_eq!(
                outcomes[0]["max_probes"]["__falsim_test/falsim-test/interventions::handoff/completed"],
                1,
                "{stderr}"
            );
            continue;
        }
        assert_eq!(
            report["failure_groups"][0]["verification"]["status"], "verified",
            "{stderr}"
        );
        assert_eq!(report["alternatives"][0]["missing"], json!([]));
        assert_eq!(outcomes.len(), 3);
        let actions = json!(["deliver", {"delay_ms":50}, "suppress"]);
        for (i, o) in outcomes.iter().enumerate() {
            let gate = &o["interventions"][0];
            assert_eq!(gate["hit"], first["hit"]);
            assert_eq!(gate["armed_at_ns"], first["armed_at_ns"]);
            assert_eq!(gate["decision"], actions[i]);
            assert_eq!(o["passed"], i != 2);
            assert_eq!(
                o["lineage"][0]["alternatives"][0]["checkpoint"],
                report["alternatives"][0]["checkpoint"]
            );
        }
        let repro = Path::new(path).with_file_name("repro.json");
        let mut data: Value = serde_json::from_slice(&fs::read(&repro)?)?;
        assert_eq!(data["lineage"][0]["operations"], json!([42]), "{stderr}");
        assert_eq!(data["lineage"][0]["alternatives"][0]["value"], "suppress");
        assert_eq!(data["interventions"][0]["decision"], "suppress");
        assert_eq!(
            data["interventions"][0]["hit"]["context"],
            first["hit"]["context"]
        );
        assert!(
            data["failure_reasons"]
                .to_string()
                .contains("taker-recovers-acknowledged-bytes")
        );
        if stderr.contains("hotbed falsim replay-repro") {
            let arch = if cfg!(target_arch = "aarch64") {
                "arm64"
            } else {
                "amd64"
            };
            let out = temp.path().join("replay.json");
            assert!(
                Command::new("hotbed")
                    .args(["falsim", "replay-repro", "--arch", arch, "--spec"])
                    .arg(&repro)
                    .arg("--report-out")
                    .arg(&out)
                    .status()?
                    .success()
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&fs::read(out)?)?["reproduced"],
                true
            );
        } else {
            let replay = |file: &Path| {
                Command::new(std::env::var_os("FALSIM_BIN").unwrap_or_else(|| "falsim".into()))
                    .args(["replay-repro", "--json"])
                    .arg(file)
                    .output()
            };
            let result = replay(&repro)?;
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&result.stdout)?["reproduced"],
                true
            );
            let malformed = repro.with_file_name("invalid-decision.json");
            let mut wrong = data.clone();
            wrong["interventions"][0]["decision"] = json!({"suppress":null});
            fs::write(&malformed, serde_json::to_vec(&wrong)?)?;
            let rejected = replay(&malformed)?;
            assert!(!rejected.status.success());
            assert!(
                String::from_utf8_lossy(&rejected.stderr).contains("invalid response decision")
            );
            data["interventions"][0]["hit"]["context"]["attempt"] = json!(2);
            let altered = repro.with_file_name("wrong-attempt.json");
            fs::write(&altered, serde_json::to_vec(&data)?)?;
            let rejected = replay(&altered)?;
            assert!(!rejected.status.success());
            assert!(String::from_utf8_lossy(&rejected.stderr).contains("interventions differ"));
        }
    }
    Ok(())
}

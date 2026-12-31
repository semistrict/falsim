//! Cooperative diagnostics reuse the recorded kernel's inspection shell.
//! Only the disposable fork receives SIGCONT. The original run never has
//! to contain a diagnostic agent or even know about this operation.

use crate::{Home, cluster::ClusterRun, inspect};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use falsim_vmm::Input;
use serde::Serialize;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

const BEGIN: &[u8] = b"\x1efalsim-diagnose\n";
const END: &[u8] = b"\x1efalsim-done\n";
const LIMIT: u64 = 256 << 20;

#[derive(Debug)]
pub struct Request {
    pub node: String,
    pub step: u64,
    pub pid: u32,
    pub argv: Vec<String>,
    pub artifacts: Vec<String>,
    pub packages: Vec<String>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    observation: &'static str,
    cluster: String,
    node: String,
    step: u64,
    pid: u32,
    pub exit_code: u8,
    stdout_bytes: u64,
    stderr_bytes: u64,
    artifacts: Vec<String>,
    missing_artifacts: Vec<String>,
}

struct Script(Vec<u8>);
impl Input for Script {
    fn wait(&mut self, _: Option<Duration>) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Request {
    fn script(&self) -> Result<Script> {
        ensure!(
            self.pid > 1 && self.pid <= i32::MAX as u32,
            "invalid diagnostic pid"
        );
        ensure!(
            self.argv.first().is_some_and(|s| !s.is_empty()),
            "missing diagnostic command"
        );
        let mut script = format!("set -- \"$1\" {} {}", self.pid, self.artifacts.len());
        for arg in self.artifacts.iter().chain(&self.argv) {
            ensure!(!arg.contains('\0'), "NUL in diagnostic argument");
            script.push_str(" '");
            script.push_str(&arg.replace('\'', "'\\''"));
            script.push('\'');
        }
        script.push('\n');
        script.push_str(include_str!("diagnose.sh"));
        // Keep control characters and long command lines out of interactive
        // ash. Read exactly the encoded lines, with no terminal EOF needed.
        let encoded = STANDARD.encode(script);
        ensure!(encoded.len() <= 64 * 1024, "diagnostic arguments too long");
        let lines = encoded.as_bytes().chunks(512);
        let mut bytes = format!(
            "set -- /.falsim-tools/busybox; [ -x \"$1\" ] || set -- /falsim/tools/busybox; \"$1\" stty -echo -opost && \"$1\" head -n {} | \"$1\" base64 -d | \"$1\" ash -s \"$1\"; exit\n",
            lines.len()
        ).into_bytes();
        for line in lines {
            bytes.extend(line);
            bytes.push(b'\n');
        }
        Ok(Script(bytes))
    }

    fn names(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for path in &self.artifacts {
            let name = Path::new(path)
                .file_name()
                .and_then(|s| s.to_str())
                .context("expected a guest file name")?
                .to_owned();
            ensure!(!names.contains(&name), "duplicate artifact name {name:?}");
            names.push(name);
        }
        Ok(names)
    }
}

struct Capture {
    file: File,
    size: u64,
}

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > LIMIT - self.size {
            return Err(io::Error::other("diagnostic output exceeds 256 MiB"));
        }
        let n = self.file.write(buf)?;
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Capture {
    // Never unpack guest-controlled paths, permissions or symlinks. The
    // archive is ordered and only the host chooses destination names.
    fn extract(mut self, dir: &Path, names: &[String]) -> Result<(u8, Vec<String>)> {
        self.file.rewind()?;
        let mut prefix = Vec::new();
        Read::by_ref(&mut self.file)
            .take(128 << 10)
            .read_to_end(&mut prefix)?;
        let Some(start) = prefix.windows(BEGIN.len()).position(|w| w == BEGIN) else {
            let tail = &prefix[prefix.len().saturating_sub(512)..];
            let error = String::from_utf8_lossy(tail);
            bail!(
                "diagnostic did not return an archive: {}",
                error.lines().last().unwrap_or("empty console")
            );
        };
        let offset = (start + BEGIN.len()) as u64;
        let end = self
            .size
            .checked_sub(END.len() as u64)
            .context("short diagnostic response")?;
        ensure!(end >= offset + 1024, "short diagnostic archive");
        self.file.seek(io::SeekFrom::Start(end - 1024))?;
        let mut footer = Vec::new();
        self.file.read_to_end(&mut footer)?;
        ensure!(
            footer.strip_suffix(END) == Some(&[0; 1024][..]),
            "incomplete diagnostic archive"
        );
        self.file.seek(io::SeekFrom::Start(offset))?;
        let mut archive = tar::Archive::new(self.file.take(end - offset));
        let mut files = archive.entries()?.raw(true);
        if !names.is_empty() {
            fs::create_dir(dir.join("artifacts"))?;
        }
        let mut status = String::new();
        let mut missing = Vec::new();
        for i in 0..names.len() + 3 {
            let mut file = files.next().context("missing diagnostic entry")??;
            if i >= 3 && file.path_bytes() == format!("missing-{}", i - 3).as_bytes() {
                ensure!(
                    file.header().entry_type().is_file() && file.size() == 0,
                    "invalid missing file entry"
                );
                missing.push(names[i - 3].clone());
                continue;
            }
            let key = match i {
                0 => "status".into(),
                1 => "stdout".into(),
                2 => "stderr".into(),
                _ => format!("file-{}", i - 3),
            };
            ensure!(
                file.header().entry_type().is_file() && file.path_bytes() == key.as_bytes(),
                "invalid diagnostic entry {key}"
            );
            if i == 0 {
                ensure!(file.size() <= 4, "invalid exit status");
                file.read_to_string(&mut status)?;
            } else {
                let path = if i < 3 {
                    dir.join(key)
                } else {
                    dir.join("artifacts").join(&names[i - 3])
                };
                let mut out = File::create_new(path)?;
                ensure!(
                    io::copy(&mut file, &mut out)? == file.size(),
                    "truncated diagnostic entry"
                );
                out.sync_all()?;
            }
        }
        ensure!(files.next().is_none(), "extra diagnostic entries");
        let mut tail = archive.into_inner();
        let mut chunk = [0u8; 4096];
        loop {
            let len = tail.read(&mut chunk)?;
            if len == 0 {
                break;
            }
            ensure!(
                chunk[..len].iter().all(|&b| b == 0),
                "unexpected data after diagnostic archive"
            );
        }
        let code = status
            .trim()
            .parse()
            .context("invalid diagnostic exit status")?;
        ensure!(
            code != 0 || missing.is_empty(),
            "missing diagnostic files: {missing:?}"
        );
        Ok((code, missing))
    }
}

fn stage(parent: &Path) -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
}

fn publish(mut staged: tempfile::TempDir, output: &Path) -> io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    // The destination may have appeared during replay or capture.
    renameat_with(CWD, staged.path(), CWD, output, RenameFlags::NOREPLACE)?;
    staged.disable_cleanup(true);
    Ok(())
}

/// Run one command after resuming the target. Publish the whole directory
/// on completion, including for nonzero command exit codes.
pub fn run(home: &Home, run: &ClusterRun, request: Request, output: &Path) -> Result<Report> {
    let script = request.script()?;
    let names = request.names()?;
    let timeout_ms = request.timeout_ms.unwrap_or(30_000);
    ensure!(timeout_ms > 0, "diagnostic timeout must be positive");
    ensure!(!output.try_exists()?, "diagnostic output already exists");
    let parent = output.parent().context("invalid output directory")?;
    let staged = stage(parent)?;
    let name = run.resolve_node_name(&request.node)?;
    let node = run.node_run(name)?;
    let step = node.check_step(request.step)?;
    let pid = request.pid;
    ensure!(
        node.trace()?
            .process_at(pid, step)
            .is_some_and(|p| p.alive_at(step)),
        "pid {pid} is not alive at step {step}"
    );
    let extras = (!request.packages.is_empty())
        .then(|| inspect::Extras::build(home, &request.packages))
        .transpose()?;
    let session = inspect::Session {
        pid: Some(pid),
        size: (120, 24),
        extras,
    };
    let mut capture = Capture {
        file: tempfile::tempfile_in(parent)?,
        size: 0,
    };
    let (mut machine, reached) = run.seek_node(home, name, step)?;
    ensure!(reached == step, "requested step {step}, reached {reached}");
    let interrupt = machine.interrupter();
    let (done, wait) = mpsc::channel::<()>();
    let timer = std::thread::Builder::new().spawn(move || {
        if wait.recv_timeout(Duration::from_millis(timeout_ms))
            == Err(mpsc::RecvTimeoutError::Timeout)
        {
            interrupt.interrupt();
            return true;
        }
        false
    })?;
    let result =
        inspect::capture_shell(&mut machine, step, session, Box::new(script), &mut capture);
    drop(done);
    let timed_out = timer
        .join()
        .map_err(|_| anyhow::anyhow!("diagnostic timer failed"))?;
    drop(machine);
    ensure!(!timed_out, "diagnostic timed out after {timeout_ms} ms");
    result?;
    let dir = staged.path();
    let (exit_code, missing_artifacts) = capture.extract(dir, &names)?;
    let report = Report {
        observation: "resumed_fork",
        cluster: run.manifest.id.to_string(),
        node: name.to_owned(),
        step,
        pid,
        exit_code,
        stdout_bytes: fs::metadata(dir.join("stdout"))?.len(),
        stderr_bytes: fs::metadata(dir.join("stderr"))?.len(),
        artifacts: names
            .into_iter()
            .filter(|n| !missing_artifacts.contains(n))
            .collect(),
        missing_artifacts,
    };
    fs::write(dir.join("result.json"), serde_json::to_vec(&report)?)?;
    publish(staged, output)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_is_private_and_never_replaces_a_late_destination() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let parent = tempfile::tempdir()?;
        let output = parent.path().join("result");
        let staged = stage(parent.path())?;
        let scratch = staged.path().to_owned();
        assert_eq!(fs::metadata(&scratch)?.mode() & 0o777, 0o700);
        fs::write(scratch.join("stdout"), b"private")?;
        fs::create_dir(&output)?;
        let original = fs::metadata(&output)?.ino();
        assert_eq!(
            publish(staged, &output).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::metadata(&output)?.ino(), original);
        assert!(fs::read_dir(&output)?.next().is_none());
        assert!(!scratch.try_exists()?);
        fs::remove_dir(&output)?;
        publish(stage(parent.path())?, &output)?;
        assert_eq!(fs::metadata(output)?.mode() & 0o777, 0o700);
        Ok(())
    }

    fn response(status: &[u8], key: &str, kind: tar::EntryType) -> Vec<u8> {
        let mut archive = tar::Builder::new(Vec::new());
        for (name, body) in [
            ("status", status),
            ("stdout", b"\0\r\n"),
            ("stderr", b""),
            (key, b""),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(body.len() as u64);
            if name == key {
                h.set_entry_type(kind);
            }
            archive.append_data(&mut h, name, body).unwrap();
        }
        [
            b"prompt\r\n".as_slice(),
            BEGIN,
            &archive.into_inner().unwrap(),
            END,
        ]
        .concat()
    }

    fn extract(bytes: &[u8]) -> Result<(u8, Vec<String>)> {
        let mut capture = Capture {
            file: tempfile::tempfile()?,
            size: 0,
        };
        capture.write_all(bytes)?;
        let stage = tempfile::tempdir()?;
        let result = capture.extract(stage.path(), &["dump".into()])?;
        assert_eq!(fs::read(stage.path().join("stdout"))?, b"\0\r\n");
        Ok(result)
    }

    #[test]
    fn archive_requires_the_exact_set_of_regular_files() {
        let valid = response(b"0\n", "file-0", tar::EntryType::Regular);
        assert_eq!(extract(&valid).unwrap(), (0, vec![]));
        for end in [0, BEGIN.len(), valid.len() - 1] {
            assert!(extract(&valid[..end]).is_err());
        }
        let mut corrupt = valid.clone();
        corrupt[BEGIN.len() + 16] ^= 1;
        assert!(extract(&corrupt).is_err());
        let mut trailing = valid;
        trailing.push(0);
        assert!(extract(&trailing).is_err());
        assert!(extract(&response(b"256", "file-0", tar::EntryType::Regular)).is_err());
        assert!(extract(&response(b"0", "file-1", tar::EntryType::Regular)).is_err());
        assert!(extract(&response(b"0", "file-0", tar::EntryType::Symlink)).is_err());
        assert!(extract(&response(b"0", "missing-0", tar::EntryType::Regular)).is_err());
        assert_eq!(
            extract(&response(b"7", "missing-0", tar::EntryType::Regular)).unwrap(),
            (7, vec!["dump".into()])
        );
    }

    #[test]
    fn reject_ambiguous_requests_and_overflow_before_writing() {
        let mut request = Request {
            node: String::new(),
            step: 1,
            pid: 0,
            argv: vec!["true".into()],
            artifacts: vec!["/a/file".into(), "/b/file".into()],
            packages: vec![],
            timeout_ms: None,
        };
        assert!(request.names().is_err());
        assert!(request.script().is_err());
        request.pid = 41;
        request.argv = vec!["echo".into(), "a\0b".into()];
        assert!(request.script().is_err());
        request.argv = vec!["a".repeat(65536)];
        assert!(request.script().is_err());
        let mut capture = Capture {
            file: tempfile::tempfile().unwrap(),
            size: LIMIT - 1,
        };
        assert!(capture.write_all(b"ab").is_err());
        assert_eq!(capture.file.metadata().unwrap().len(), 0);
        capture.write_all(b"z").unwrap();
        assert_eq!(capture.size, LIMIT);
    }
}

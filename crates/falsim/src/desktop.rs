//! The app owns one broker. Each invocation gets an isolated, entitled
//! worker and the caller's actual file descriptors, including terminals.
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

#[derive(serde::Serialize, serde::Deserialize)]
struct Request {
    args: Vec<OsString>,
    cwd: PathBuf,
    vars: Vec<(OsString, OsString)>,
}

const LIMIT: usize = 4 << 20;
const TIMEOUT: Duration = Duration::from_secs(10);
static STOP: AtomicBool = AtomicBool::new(false);

pub(crate) fn dispatch() -> Result<Option<ExitCode>> {
    let mode = env::var("FALSIM_DESKTOP").unwrap_or_default();
    if mode == "0" {
        return Ok(None);
    }
    let server = env::args_os()
        .nth(1)
        .is_some_and(|s| s == "--desktop-server");
    let Some(home) = env::home_dir() else {
        ensure!(!server && mode.is_empty(), "missing home directory");
        return Ok(None);
    };
    // Keep the socket below Darwin's sun_path limit even for long home paths.
    let key = blake3::hash(home.as_os_str().as_encoded_bytes()).to_hex();
    let dir = PathBuf::from(format!("/tmp/falsim-{}", &key[..24]));
    let socket = dir.join("v1.sock");
    if !server && mode.is_empty() && !socket.exists() {
        return Ok(None);
    }
    if server {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)?;
    }
    let meta = dir.symlink_metadata().context("start Falsim.app first")?;
    // SAFETY: geteuid takes no arguments and has no preconditions.
    let uid = unsafe { libc::geteuid() };
    ensure!(
        meta.is_dir() && meta.uid() == uid && meta.mode() & 0o077 == 0,
        "{} must be a private directory owned by you",
        dir.display()
    );
    if server {
        serve(&socket)?;
        return Ok(Some(ExitCode::SUCCESS));
    }
    let mut stream = UnixStream::connect(socket)
        .context("start Falsim.app or use FALSIM_DESKTOP=0 for standalone mode")?;
    let data = serde_json::to_vec(&Request {
        args: env::args_os().skip(1).collect(),
        cwd: env::current_dir()?,
        vars: env::vars_os().collect(),
    })?;
    ensure!(data.len() <= LIMIT, "command environment too large");
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(&data)?;
    let (input, output, error) = (io::stdin(), io::stdout(), io::stderr());
    let fds = [input.as_fd(), output.as_fd(), error.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    ensure!(control.push(SendAncillaryMessage::ScmRights(&fds)));
    sendmsg(
        &stream,
        &[IoSlice::new(b"F")],
        &mut control,
        SendFlags::empty(),
    )?;
    let mut status = [0];
    stream.read_exact(&mut status).context("app disconnected")?;
    let mut message = String::new();
    stream.read_to_string(&mut message)?;
    ensure!(message.is_empty(), "{message}");
    Ok(Some(ExitCode::from(status[0])))
}

fn serve(socket: &Path) -> Result<()> {
    let lock = fs::File::create(socket.with_extension("lock"))?;
    lock.try_lock()
        .context("another desktop server is running")?;
    if socket.exists() {
        fs::remove_file(socket)?;
    }
    let listener = UnixListener::bind(socket)?;
    println!("ready");
    thread::scope(|scope| -> Result<()> {
        scope.spawn(|| {
            // Electron holds this pipe open for the lifetime of the app.
            let _ = io::stdin().read_exact(&mut [0]);
            STOP.store(true, Ordering::Release);
            let _ = UnixStream::connect(socket);
        });
        for connection in listener.incoming() {
            if STOP.load(Ordering::Acquire) {
                break;
            }
            let mut stream = connection?;
            scope.spawn(move || match run(&mut stream) {
                Ok(code) => {
                    let _ = stream.write_all(&[code]);
                }
                Err(error) => {
                    let _ = write!(stream, "\x02{error:#}");
                }
            });
        }
        fs::remove_file(socket)?;
        Ok(())
    })
}

fn spawn(stream: &mut UnixStream) -> Result<Child> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let size = u32::from_be_bytes(length) as usize;
    ensure!(size <= LIMIT, "request too large");
    let mut data = vec![0; size];
    stream.read_exact(&mut data)?;
    let request: Request = serde_json::from_slice(&data)?;
    let exe = env::current_exe()?;
    let mut command = Command::new(&exe);
    command.env_clear();
    // The app supplies guest assets even to a client outside the bundle.
    for name in ["FALSIM_KERNEL", "FALSIM_INITRD"] {
        if let Some(value) = env::var_os(name) {
            command.env(name, value);
        }
    }
    let request_path = request
        .vars
        .iter()
        .find(|(key, _)| key == "PATH")
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    command
        .args(request.args)
        .current_dir(request.cwd)
        .envs(request.vars)
        .env("FALSIM_DESKTOP", "0");
    if let Some(bin) = exe.parent() {
        command.env(
            "PATH",
            env::join_paths(
                std::iter::once(bin.join("falsim-tools")).chain(env::split_paths(&request_path)),
            )?,
        );
    }
    // macOS lacks MSG_CMSG_CLOEXEC. Serialize receipt through spawn so
    // concurrent workers cannot inherit one another's pipes.
    static SPAWN: Mutex<()> = Mutex::new(());
    let _guard = SPAWN.lock().expect("worker spawn lock poisoned");
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut tag = [0];
    recvmsg(
        &*stream,
        &mut [IoSliceMut::new(&mut tag)],
        &mut control,
        RecvFlags::empty(),
    )?;
    ensure!(tag == *b"F", "invalid command");
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = control.drain().next() else {
        anyhow::bail!("missing standard streams");
    };
    let mut next = || -> Result<_> {
        let fd = fds.next().context("missing file descriptor")?;
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
        Ok(fd)
    };
    command.stdin(next()?).stdout(next()?).stderr(next()?);
    stream.set_read_timeout(Some(Duration::from_millis(25)))?;
    command.spawn().context("starting VM worker")
}

fn run(stream: &mut UnixStream) -> Result<u8> {
    let mut child = spawn(stream)?;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or_default())
                as u8);
        }
        if !STOP.load(Ordering::Acquire)
            && matches!(stream.read(&mut [0]), Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted))
        {
            continue;
        }
        // SAFETY: the child has not been reaped, so its pid cannot be reused.
        unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        child.wait()?;
        return Ok(128 + libc::SIGTERM as u8);
    }
}

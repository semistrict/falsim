//! Replay-only hardware breakpoints. The debugger can read a stopped CPU,
//! but cannot write registers, patch instructions or advance the machine.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use gdbstub::arch::Arch;
use gdbstub::stub::{GdbStub, state_machine::GdbStubStateMachine};
use gdbstub::target::{
    Target, TargetError, TargetResult,
    ext::base::{BaseOps, singlethread::SingleThreadBase},
};
use serde::{Deserialize, Serialize};

use crate::debug::{DebugStop, Stepping, Trap};
use crate::{Machine, Observer, Outcome};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tracepoints {
    pub socket: PathBuf,
    pub addresses: Vec<u64>,
    pub pid: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Hit {
    pub local_ns: u64,
    pub step: u64,
    pub pid: u32,
    pub tid: u32,
    pub data: String,
}

struct Stopped<'a>(&'a Machine);

impl Target for Stopped<'_> {
    #[cfg(target_arch = "x86_64")]
    type Arch = crate::gdb_regs::X86_64WithBases;
    #[cfg(target_arch = "aarch64")]
    type Arch = crate::gdb_regs::AArch64;
    type Error = String;

    fn base_ops(&mut self) -> BaseOps<'_, Self::Arch, Self::Error> {
        BaseOps::SingleThread(self)
    }

    fn guard_rail_implicit_sw_breakpoints(&self) -> bool {
        // The target cannot resume, and rejects all writes.
        true
    }
}

impl SingleThreadBase for Stopped<'_> {
    fn read_registers(
        &mut self,
        regs: &mut <Self::Arch as Arch>::Registers,
    ) -> TargetResult<(), Self> {
        crate::gdb_regs::read_cpu(self.0, regs).map_err(|e| TargetError::Fatal(e.to_string()))
    }
    fn read_addrs(&mut self, address: u64, buf: &mut [u8]) -> TargetResult<usize, Self> {
        self.0
            .read_virtual(address, buf)
            .map_err(|_| TargetError::NonFatal)
    }
    fn write_registers(&mut self, _: &<Self::Arch as Arch>::Registers) -> TargetResult<(), Self> {
        Err(TargetError::NonFatal)
    }
    fn write_addrs(&mut self, _: u64, _: &[u8]) -> TargetResult<(), Self> {
        Err(TargetError::NonFatal)
    }
}

const MAX_RESULT_BYTES: u64 = 1024 * 1024;
const MAX_SLICE_BYTES: usize = 128 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

fn serve(machine: &Machine, stream: UnixStream) -> Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let mut target = Stopped(machine);
    let mut state = GdbStub::new(stream)
        .run_state_machine(&mut target)
        .map_err(|e| anyhow::anyhow!("starting read-only target: {e}"))?;
    loop {
        match state {
            GdbStubStateMachine::Idle(mut idle) => {
                let mut byte = [0];
                idle.borrow_conn().read_exact(&mut byte)?;
                state = idle
                    .incoming_data(&mut target, byte[0])
                    .map_err(|e| anyhow::anyhow!("reading tracepoint: {e}"))?;
            }
            GdbStubStateMachine::Disconnected(_) => return Ok(()),
            _ => bail!("tracepoint target cannot resume"),
        }
    }
}

impl Tracepoints {
    fn capture(&self, machine: &Machine, address: u64) -> Result<String> {
        let path = self.socket.with_extension("rsp");
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        let mut control = UnixStream::connect(&self.socket)?;
        control.set_read_timeout(Some(TIMEOUT))?;
        writeln!(control, "{address}")?;
        let start = Instant::now();
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && start.elapsed() < TIMEOUT =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Err(e).context("waiting for trace debugger"),
            }
        };
        std::fs::remove_file(path)?;
        serve(machine, stream)?;
        let mut result = String::new();
        control
            .take(MAX_RESULT_BYTES + 1)
            .read_to_string(&mut result)?;
        ensure!(
            result.len() as u64 <= MAX_RESULT_BYTES,
            "tracepoint result exceeds 1 MiB"
        );
        ensure!(
            !result.is_empty(),
            "trace debugger disconnected without a result"
        );
        if let Some(error) = result.strip_prefix("error:") {
            bail!("tracepoint {address:#x}: {error}");
        }
        Ok(result)
    }

    /// Preserve both original slice bounds across every invisible debug exit.
    pub(crate) fn run(
        &self,
        machine: &mut Machine,
        horizon: u64,
        steps: u64,
        idle: bool,
        obs: &mut dyn Observer,
        hits: &mut Vec<Hit>,
    ) -> Result<Outcome> {
        let mut bytes = 0;
        let end = machine.step().saturating_add(steps);
        let traps: Vec<_> = self.addresses.iter().copied().map(Trap::Execute).collect();
        machine.set_debug(Stepping::No, &traps)?;
        loop {
            let outcome = machine.run_cluster_slice(
                horizon,
                end.saturating_sub(machine.step()),
                idle,
                obs,
            )?;
            let Outcome::Debug(DebugStop::Breakpoint(address)) = outcome else {
                machine.clear_debug()?;
                return Ok(outcome);
            };
            let layout = machine
                .task_layout()?
                .context("trace needs a kernel with task metadata")?;
            let (pid, thread) = crate::threads::Tasks::new(machine, layout).current_thread()?;
            if self.pid.is_none_or(|p| p == pid) {
                let data = self.capture(machine, address)?;
                if data != "null" {
                    bytes += data.len() + size_of::<Hit>();
                    ensure!(bytes <= MAX_SLICE_BYTES, "tracepoint slice exceeds 128 MiB");
                    hits.push(Hit {
                        local_ns: machine.now(),
                        step: machine.step(),
                        pid,
                        tid: thread.tid,
                        data,
                    });
                }
            }
            machine.pass_breakpoint()?;
        }
    }
}

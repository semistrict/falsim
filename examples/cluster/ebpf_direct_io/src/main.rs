// SPDX-License-Identifier: MIT
//! Guest storage service for the `ebpf_direct_io` example.
//!
//! Uses `libbpf-rs` and a `libbpf-cargo`-generated skeleton to load and attach
//! `src/bpf/direct_io_guard.bpf.c` once during warmup before signaling
//! `setup_complete`, then writes aligned 4 KiB blocks to `/data/store.bin`:
//!   - `bug`: round 3 omits `O_DIRECT` (buffered write -> caught by eBPF).
//!   - `buggify`: uses `falsim_sdk::buggify!("buffered_fallback", 0.35)` so
//!     guided exploration finds a branch that trips the kernel invariant.
//!   - `fix`: every open uses `O_DIRECT` (zero buffered writes).

use std::env;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::thread;
use std::time::Duration;

use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};

mod bpf {
    include!(concat!(env!("OUT_DIR"), "/direct_io_guard.skel.rs"));
}

use bpf::DirectIoGuardSkelBuilder;

const BLOCK_SIZE: usize = 4096;
const STORE_PATH: &str = "/data/store.bin";

#[repr(C, align(4096))]
struct AlignedBlock([u8; BLOCK_SIZE]);

fn emit_setup_complete() {
    if let Ok(mut f) = OpenOptions::new().append(true).open("/dev/falsim") {
        let _ = f.write_all(b"{\"antithesis_setup\":{\"status\":\"complete\"}}\n");
    }
}

fn write_block(path: &str, offset: u64, block: &AlignedBlock, use_direct: bool) -> io::Result<()> {
    let flags = if use_direct { libc::O_DIRECT } else { 0 };
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(flags)
        .open(path)?;
    file.write_all_at(&block.0, offset)?;
    file.sync_all()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "bug".to_string());
    let rounds: u32 = args
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(5);

    // 1. Open, configure, load, and attach the CO-RE eBPF skeleton once.
    //    `libbpf` resolves the `bpf_falsim_*` kfuncs and `fentry` targets from
    //    `/sys/kernel/btf/vmlinux` automatically.
    let mut open_obj = MaybeUninit::uninit();
    let mut open_skel = DirectIoGuardSkelBuilder::default().open(&mut open_obj)?;
    {
        let data = open_skel
            .maps
            .data_data
            .as_deref_mut()
            .expect("skeleton exposes .data map");
        data.cfg.target_pid = std::process::id();
        data.cfg.armed = 0;
    }
    let mut skel = open_skel.load()?;
    skel.attach()?;

    // 2. Signal warmup completion AFTER attaching both JIT-compiled BPF
    //    programs so `falsim cluster explore --warm-until-signal setup_complete`
    //    snapshots the VM with the hooks already active in the kernel.
    emit_setup_complete();
    thread::sleep(Duration::from_millis(10));

    // 3. Arm the kernel guard right before starting storage I/O.
    skel.maps
        .data_data
        .as_deref_mut()
        .expect("skeleton exposes .data map")
        .cfg
        .armed = 1;

    let mut block = AlignedBlock([0u8; BLOCK_SIZE]);
    for r in 1..=rounds {
        let use_direct = match mode.as_str() {
            "bug" => r != 3,
            "buggify" => !falsim_sdk::buggify!("buffered_fallback", 0.35),
            _ => true,
        };

        block.0.fill(0x30u8.wrapping_add(r as u8));
        falsim_sdk::state_tag(0, u64::from(r));
        falsim_sdk::probe!("storage_round");

        let offset = u64::from(r - 1) * (BLOCK_SIZE as u64);
        write_block(STORE_PATH, offset, &block, use_direct)?;
        thread::sleep(Duration::from_millis(5));
    }

    falsim_sdk::probe!("storage_done");
    Ok(())
}

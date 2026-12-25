//! A guest that rewrites its own code and is then taken back in place must run
//! the code it had. Shared by the Hypervisor.framework and ARM64 KVM machine
//! tests, which differ only in how they set and read registers.
//!
//! This checks the behavior. It does not prove the trampoline's `ic ialluis`
//! is needed: on an Apple M5 Pro it passes without it, although that CPU does
//! run stale code after a plain write from the host. The architecture still
//! requires the instruction on a CPU whose `CTR_EL0.DIC` is 0, as there.

use crate::arm64::layout::{FALSIM_MMIO_BASE, RAM_BASE};
use crate::snapshot::Pages;
use crate::{Config, DirtyLog, Machine, Observer, Outcome};
use anyhow::{Context, Result};
use std::collections::HashMap;

const MAIN_OFF: u64 = 0x02_0000;
const FUNC_OFF: u64 = 0x03_0000;
const L1_OFF: u64 = 0x10_0000;
const L2_OFF: u64 = 0x10_4000;

/// What the function returns as it was at the checkpoint, and as rewritten.
const BEFORE: u64 = 0xa;
const AFTER: u64 = 0xb;
/// `movz x8, #value`, the function's first instruction.
const fn movz_x8(value: u64) -> u32 {
    0xd280_0008 | ((value as u32) << 5)
}
const RET: u32 = 0xd65f_03c0;

/// Every `str xzr, [x4, #0x10]` leaves the guest, which ends a step.
const PROGRAM: [u32; 14] = [
    // Step 1: run the function, so its code is in the instruction cache.
    0xd63f_0020, // blr x1
    0xf900_089f, // str xzr, [x4, #0x10]
    // Step 2: what the function returns after the checkpoint.
    0xd63f_0020, // blr x1
    0xf900_089f, // str xzr, [x4, #0x10]
    // Step 3: rewrite it with the cache maintenance the architecture asks of
    // a program, and run the new code.
    0xb900_0025, // str w5, [x1]
    0xd50b_7b21, // dc cvau, x1
    0xd503_3b9f, // dsb ish
    0xd50b_7521, // ic ivau, x1
    0xd503_3b9f, // dsb ish
    0xd503_3fdf, // isb
    0xd63f_0020, // blr x1
    0xf900_089f, // str xzr, [x4, #0x10]
    // Step 4: run the new code again, so it is what the cache holds.
    0xd63f_0020, // blr x1
    0xf900_089f, // str xzr, [x4, #0x10]
];

/// Rewinds, and restores, enough times that one eviction of the stale line does
/// not hide it.
const ROUNDS: usize = 16;

/// The registers a host sets before the guest's first instruction: caches and
/// the MMU on, over an identity map with 4 KiB granules and 39-bit addresses.
pub(crate) struct BootRegisters {
    pub(crate) entry: u64,
    pub(crate) mair: u64,
    pub(crate) tcr: u64,
    pub(crate) ttbr0: u64,
    pub(crate) sctlr: u64,
    /// General registers, by number.
    pub(crate) general: [(u32, u64); 3],
}

#[derive(Default)]
struct PagesByHash(HashMap<[u8; 32], Vec<u8>>);

impl Pages for PagesByHash {
    fn put_all(&mut self, pages: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
        Ok(pages
            .iter()
            .map(|page| {
                let hash: [u8; 32] = blake3::hash(page).into();
                self.0.entry(hash).or_insert_with(|| page.to_vec());
                hash
            })
            .collect())
    }

    fn get(&self, hash: &[u8; 32], out: &mut [u8]) -> Result<()> {
        out.copy_from_slice(self.0.get(hash).context("missing test page")?);
        Ok(())
    }
}

struct Ignore;
impl Observer for Ignore {}

fn write_words(m: &mut Machine, at: u64, words: &[u32]) -> Result<()> {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    m.dev.ram.write(at, &bytes)
}

/// Runs to the end of `step` and returns what the function last returned.
fn returned_at(m: &mut Machine, step: u64, x8: &impl Fn(&Machine) -> u64) -> Result<u64> {
    assert_eq!(m.run(Some(step), &mut Ignore)?, Outcome::Paused);
    Ok(x8(m))
}

/// Runs steps 3 and 4. The checkpoint between them collects the dirty page, so
/// the new code runs, and is cached, after the page's protection last changed.
fn run_the_rewritten_code(m: &mut Machine, x8: &impl Fn(&Machine) -> u64) -> Result<()> {
    assert_eq!(returned_at(m, 3, x8)?, AFTER);
    m.checkpoint()?;
    assert_eq!(returned_at(m, 4, x8)?, AFTER);
    Ok(())
}

/// Checks both ways a machine goes back in place: to a checkpoint and to a
/// keyframe. `boot` sets the registers and starts dirty tracking; `x8` reads
/// that register.
pub(crate) fn in_place_restore_runs_the_restored_code(
    cfg: &Config,
    boot: impl Fn(&mut Machine, &BootRegisters),
    x8: impl Fn(&Machine) -> u64,
) -> Result<()> {
    let mut m = Machine::create(cfg, DirtyLog::On)?;
    write_words(&mut m, MAIN_OFF, &PROGRAM)?;
    write_words(&mut m, FUNC_OFF, &[movz_x8(BEFORE), RET])?;

    // L1[0] maps the exit register's gigabyte as device memory, and L1[1] is
    // the table whose first entry maps the 2 MiB of RAM used here as normal
    // memory the guest may write and execute.
    let device_block = (1u64 << 10) | 0x1;
    let normal_block = RAM_BASE | (1 << 10) | (3 << 8) | (1 << 2) | 0x1;
    m.dev.ram.write(L1_OFF, &device_block.to_le_bytes())?;
    m.dev
        .ram
        .write(L1_OFF + 8, &((RAM_BASE + L2_OFF) | 0x3).to_le_bytes())?;
    m.dev.ram.write(L2_OFF, &normal_block.to_le_bytes())?;

    boot(
        &mut m,
        &BootRegisters {
            entry: RAM_BASE + MAIN_OFF,
            mair: 0xff00,
            tcr: 25 | (1 << 8) | (1 << 10) | (3 << 12) | (1 << 23) | (1 << 32),
            ttbr0: RAM_BASE + L1_OFF,
            sctlr: 0x30c5_0830 | (1 << 0) | (1 << 2) | (1 << 12),
            general: [
                (1, RAM_BASE + FUNC_OFF),
                (4, FALSIM_MMIO_BASE),
                (5, u64::from(movz_x8(AFTER))),
            ],
        },
    );

    // A restored machine can go back both to a checkpoint and to a keyframe.
    assert_eq!(returned_at(&mut m, 1, &x8)?, BEFORE);
    let mut pages = PagesByHash::default();
    let keyframe = m.keyframe(&mut pages, None)?;
    drop(m);
    let mut m = Machine::restore(
        cfg,
        std::slice::from_ref(&keyframe),
        &pages,
        &[],
        DirtyLog::On,
    )?;
    let checkpoint = m.checkpoint()?;

    for round in 0..ROUNDS {
        assert_eq!(returned_at(&mut m, 2, &x8)?, BEFORE, "round {round}");
        run_the_rewritten_code(&mut m, &x8)?;
        m.rewind(checkpoint, &pages)?;
        assert_eq!(
            returned_at(&mut m, 2, &x8)?,
            BEFORE,
            "a rewind ran code from after the checkpoint, round {round}"
        );
        m.rewind(checkpoint, &pages)?;
    }

    for round in 0..ROUNDS {
        run_the_rewritten_code(&mut m, &x8)?;
        m.restore_in_place(&[&keyframe], &pages, &[])?;
        assert_eq!(
            returned_at(&mut m, 2, &x8)?,
            BEFORE,
            "an in-place restore ran code from after the keyframe, round {round}"
        );
    }
    Ok(())
}

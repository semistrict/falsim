//! Late timer interrupts undone: where a machine with fixed preemption goes
//! back to when the counter's interrupt came after the timer's branch.
//!
//! A recording keeps one [`RetryPoint`], its latest settled stop. A machine
//! a debugger or an inspector runs has no recording to go back to, so it
//! keeps a [`Resume`] of its live state instead.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use anyhow::{Context, Result, bail};

use super::{Checkpoint, Holder, KeptPages, Page, PageBitmap, page_of};
use crate::layout::PAGE_SIZE;
use crate::memory::Mapping;
use crate::snapshot::{CpuState, DeviceState, Keyframe};
use crate::{Bounds, Machine, Observer, Outcome, Skid};

// A weak reference can outlive the last worker using a page. Box the
// bytes separately so the weak reference retains only the small header.
type Contents = Box<[u8]>;

/// Parallel recordings often have identical kernel and program pages.
/// Keep one candidate per guest page number for the lifetime of a batch.
/// The candidate is only a hint. Compare every byte before sharing.
#[derive(Clone, Debug, Default)]
pub struct RetryPool {
    candidates: Arc<Mutex<HashMap<Page, Weak<Contents>>>>,
}

impl RetryPool {
    fn share(&self, page: Page, bytes: &[u8]) -> Arc<Contents> {
        let mut candidates = self.candidates.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(saved) = candidates.get(&page).and_then(Weak::upgrade)
            && saved.as_ref().as_ref() == bytes
        {
            return saved;
        }

        let saved = Arc::new(Contents::from(bytes));
        candidates.insert(page, Arc::downgrade(&saved));
        saved
    }
}

/// Each worker keeps one version of each nonzero page. A recorder can
/// update and restore the dirty pages without unpacking the rest of RAM.
#[derive(Default)]
struct RetryPages {
    pages: HashMap<Page, Arc<Contents>>,
    pool: Option<RetryPool>,
}

impl RetryPages {
    fn update(&mut self, ram: &Mapping, dirty: &[usize]) -> Result<()> {
        const LEVEL: i32 = 1;
        let mut encoder = zstd::bulk::Compressor::new(LEVEL)?;
        let mut scratch = vec![0; zstd::zstd_safe::compress_bound(PAGE_SIZE)];
        for &page in dirty {
            let at = page * PAGE_SIZE;
            let bytes = &ram.as_slice()[at..at + PAGE_SIZE];
            if bytes == [0; PAGE_SIZE] {
                self.pages.remove(&(page as Page));
                continue;
            }

            // A full page always means raw bytes. Compression can make
            // already compressed input a few bytes larger.
            let n = encoder.compress_to_buffer(bytes, scratch.as_mut_slice())?;
            let data = if n < PAGE_SIZE { &scratch[..n] } else { bytes };

            // Compression happens outside the shared lock. A dirty
            // page always replaces the worker's reference in full.
            let saved = match &self.pool {
                Some(pool) => pool.share(page as Page, data),
                None => Arc::new(Contents::from(data)),
            };
            self.pages.insert(page as Page, saved);
        }
        Ok(())
    }

    fn restore(&self, ram: &mut Mapping, dirty: &[usize]) -> Result<()> {
        let mut decoder = zstd::bulk::Decompressor::new()?;
        for &page in dirty {
            let at = page * PAGE_SIZE;
            let dest = &mut ram.as_mut_slice()[at..at + PAGE_SIZE];
            match self.pages.get(&(page as Page)) {
                None => dest.fill(0),
                Some(bytes) if bytes.len() == PAGE_SIZE => dest.copy_from_slice(bytes),
                Some(bytes) => {
                    if decoder.decompress_to_buffer(bytes, dest)? != PAGE_SIZE {
                        bail!("short recovery page {page}");
                    }
                }
            }
        }
        Ok(())
    }
}

/// The latest recording stop replaces the previous one in place.
pub(super) struct RetryPoint {
    ram: RetryPages,
    cpu: CpuState,
    irqchips: Vec<Vec<u8>>,
    devices: DeviceState,
    io: Option<falsim_trace::io_records::Encoder>,
    switches: Option<falsim_trace::switches::Encoder>,
    keyframe_dirty_pages: PageBitmap,
    virtio_irq_pending: bool,
}

/// An interactive resume can start between two instructions, after a
/// debugger changed memory, registers or traps. Keep the actual bytes
/// (including int3s) and both the settled and live branch counts.
struct Resume {
    state: Checkpoint,
    count: u64,
    int3s: crate::debug::Int3s,
    inspect: bool,
    input_sent: bool,
    typed: std::collections::VecDeque<u8>,
    timer_armed_at: Option<u64>,
}

impl Machine {
    /// Start a short-lived checkpoint of a live fork. Preserve dirty
    /// pages for the caller even on hosts that cannot fork a holder.
    fn save_resume(&mut self) -> Result<Resume> {
        self.complete_pending_exit()?;
        let pages = match Holder::fork(self.dev.ram.host_addr() as usize) {
            Ok(holder) => KeptPages {
                holder: Some(holder),
                ..KeptPages::default()
            },
            Err(_) => {
                let dirty = self.dirty_pages()?;
                self.checkpoints.pending.extend(dirty);
                let mut written = self.dev.ram.written_pages();
                self.dev.exclude_cov_counter_pages(&mut written);
                let mut copy = KeptPages::with_capacity(written.len());
                for page in written {
                    let at = page * PAGE_SIZE;
                    copy.insert(page as Page, &self.dev.ram.as_slice()[at..at + PAGE_SIZE]);
                }
                copy
            }
        };
        let saved_counters = self.snapshot_coverage_counters_if_needed();
        let (cpu, irqchips, devices) = self.state()?;
        Ok(Resume {
            state: Checkpoint {
                step: self.step(),
                cpu,
                irqchips,
                devices,
                io: self.dev.io.clone(),
                switches: self.dev.switches.clone(),
                schedule: self.dev.schedule.clone(),
                sched_fuzz_seed: self.dev.sched_fuzz_seed,
                sched_fuzz_ppm: self.dev.sched_fuzz_ppm,
                idle: self.dev.idle,
                net_rx_pending: self.dev.net_rx_pending,
                virtio_irq_pending: self.dev.virtio_irq_pending,
                stop: self.dev.stop,
                keyframe_dirty_pages: self.dev.keyframe_dirty_pages.clone(),
                saved_counters,
                pages,
            },
            count: self.branch_count()?.context("missing branch counter")?,
            int3s: self.int3s.clone(),
            inspect: self.dev.inspect,
            input_sent: self.dev.input_sent,
            typed: self.dev.typed.clone(),
            timer_armed_at: self.dev.timer_armed_at,
        })
    }

    fn restore_resume(&mut self, resume: &Resume) -> Result<()> {
        self.complete_pending_exit()?;
        let prev_counters_used = self.active_coverage_counters_len();
        let saved = &resume.state;
        let mut dirty = self.newly_dirty()?;
        self.checkpoints.pending.extend(&dirty);

        // Neither KVM nor the devices' own notes name these writes by the
        // monitor: both shared pages, and an int3 lifted to run one
        // instruction.
        dirty.extend(self.shared_page().map(|p| p as usize));
        dirty.extend(page_of(saved.devices.shared).map(|p| p as usize));
        dirty.extend(page_of(resume.int3s.lifted).map(|p| p as usize));
        for page in dirty {
            let at = page * PAGE_SIZE;
            let dest = &mut self.dev.ram.as_mut_slice()[at..at + PAGE_SIZE];
            if let Some(holder) = &saved.pages.holder {
                holder.read(at, dest)?;
            } else if let Some(bytes) = saved.pages.get(page as Page) {
                dest.copy_from_slice(bytes);
            } else {
                dest.fill(0);
            }
        }
        self.reset_coverage_counters(prev_counters_used, saved.saved_counters.as_deref());

        self.apply_state(&saved.cpu, &saved.irqchips, &saved.devices)?;
        self.dev.io = saved.io.clone();
        self.dev.switches = saved.switches.clone();
        self.dev.sched_fuzz_seed = saved.sched_fuzz_seed;
        self.dev.sched_fuzz_ppm = saved.sched_fuzz_ppm;
        self.dev.net_rx_pending = saved.net_rx_pending;
        self.dev.virtio_irq_pending = saved.virtio_irq_pending;
        self.dev.inspect = resume.inspect;
        self.dev.input_sent = resume.input_sent;
        self.dev.typed.clone_from(&resume.typed);
        self.dev.timer_armed_at = resume.timer_armed_at;
        self.int3s.clone_from(&resume.int3s);
        self.apply_guest_debug()?;

        // The clock charges the entire step even if GDB stopped halfway.
        if let crate::ClockSource::Branches(event) = self.config.clock {
            let mut work = crate::Work::open(event, resume.count)?;
            work.total = saved.devices.branches;
            self.work = Some(work);
        }
        Ok(())
    }

    /// A debugger or inspector cannot restart from the recording. Its
    /// edits and outstanding requests belong to the live machine alone.
    pub(crate) fn run_live(
        &mut self,
        limits: Bounds,
        obs: &mut dyn Observer,
    ) -> Result<Outcome> {
        // Bound the silent prefix even on a long continue through a loop.
        const INTERVAL: u64 = 100_000_000;
        loop {
            let point = self.save_resume()?;
            self.preempt.forget_through(self.step());
            let through = self.branches().saturating_add(INTERVAL);
            let mut delivered = self.step();
            let mut interrupted = false;
            loop {
                // Replay only completed steps. A second late interrupt
                // in the silent prefix cannot lower the high water mark.
                let catching_up = self.step() < delivered;
                let result = if catching_up {
                    self.run_attempt(Bounds::step(Some(delivered)), &mut crate::Ignore)
                } else if interrupted {
                    return Ok(Outcome::Interrupted);
                } else {
                    let bounds = Bounds {
                        refresh: Some(through),
                        ..limits
                    };
                    self.run_attempt(bounds, obs)
                };
                match result {
                    Err(error) => {
                        let Some(skid) = error.downcast_ref::<Skid>() else {
                            return Err(error);
                        };
                        delivered = delivered.max(skid.step - 1);
                        self.preempt.widen(skid)?;
                        self.restore_resume(&point)?;
                    }
                    // Finish a silent prefix before reporting Ctrl-C. A
                    // process-wide stop interrupts every entry, so a
                    // second interruption must return to the caller.
                    Ok(Outcome::Interrupted) if catching_up && !interrupted => interrupted = true,
                    Ok(Outcome::Paused) if catching_up => {}
                    Ok(Outcome::Debug(stop)) if catching_up => {
                        bail!("unexpected debugger stop {stop:?} while retrying step {delivered}");
                    }
                    Ok(Outcome::Paused) if !obs.stop()
                        && limits.step.is_none_or(|n| self.step() < n)
                        && limits.now.is_none_or(|n| self.now() < n) => {
                        break;
                    }
                    other => return other,
                }
            }
        }
    }

    /// Let recordings in the same batch reuse identical recovery pages.
    pub fn share_retry_pages(&mut self, pool: &RetryPool) {
        self.checkpoints.pool = Some(pool.clone());
    }

    /// Save the recording at a settled step. Pass each keyframe before
    /// trimming its dirty pages, or None throughout a recording that
    /// saves no intermediate keyframes and can consume the dirty log here.
    pub fn keep_preemption_point(&mut self, frame: Option<&Keyframe>) -> Result<()> {
        if self.config.preemption != crate::Preemption::FixedV1 {
            return Ok(());
        }

        let (cpu, irqchips, devices, dirty) = match frame {
            Some(frame) => {
                let pages = frame.pages.iter().map(|&(page, _)| page as usize).collect();
                (
                    frame.cpu.clone(),
                    frame.irqchips.clone(),
                    frame.devices.clone(),
                    pages,
                )
            }
            None => {
                self.complete_pending_exit()?;
                let dirty = self.dirty_pages()?;
                let (cpu, irqchips, devices) = self.state()?;
                (cpu, irqchips, devices, dirty)
            }
        };

        self.save_retry_point(cpu, irqchips, devices, dirty)
    }

    /// After a silent retry, keep the completed prefix so another
    /// miss does not run every earlier timer again. The next keyframe
    /// still needs to see the writes made before the miss.
    pub fn advance_preemption_point(&mut self) -> Result<()> {
        self.complete_pending_exit()?;
        let dirty = self.newly_dirty()?;
        self.checkpoints.pending.extend(&dirty);
        let (cpu, irqchips, devices) = self.state()?;
        self.save_retry_point(cpu, irqchips, devices, dirty)
    }

    /// Replay borrows a recovery point until the next comparison.
    /// A later replay may start from a different keyframe.
    pub fn discard_preemption_point(&mut self) {
        self.checkpoints.retry = None;
    }

    fn save_retry_point(
        &mut self,
        cpu: CpuState,
        irqchips: Vec<Vec<u8>>,
        devices: DeviceState,
        mut dirty: Vec<usize>,
    ) -> Result<()> {
        // A fork can start with a delta. Include the inherited pages at
        // the first stop and the monitor's shared page at every stop.
        let mut ram = match self.checkpoints.retry.take() {
            Some(previous) => previous.ram,
            None => {
                dirty = self.dev.ram.written_pages();
                RetryPages {
                    pool: self.checkpoints.pool.clone(),
                    ..RetryPages::default()
                }
            }
        };
        dirty.extend(self.shared_page().map(|p| p as usize));
        ram.update(&self.dev.ram, &dirty)?;
        self.preempt.forget_through(self.dev.step);
        self.checkpoints.retry = Some(RetryPoint {
            ram,
            cpu,
            irqchips,
            devices,
            io: self.dev.io.clone(),
            switches: self.dev.switches.clone(),
            keyframe_dirty_pages: self.dev.keyframe_dirty_pages.clone(),
            virtio_irq_pending: self.dev.virtio_irq_pending,
        });
        Ok(())
    }

    /// Undo a late interrupt in place. Before the first stop the caller
    /// retries from the original boot or inherited keyframe.
    pub fn recover_preemption(&mut self, skid: &Skid) -> Result<bool> {
        let Some(point) = self.checkpoints.retry.take() else {
            return Ok(false);
        };
        self.preempt.widen(skid)?;
        self.complete_pending_exit()?;
        let mut dirty = self.newly_dirty()?;
        dirty.extend(self.shared_page().map(|p| p as usize));
        dirty.extend(page_of(point.devices.shared).map(|p| p as usize));
        point.ram.restore(&mut self.dev.ram, &dirty)?;

        self.apply_state(&point.cpu, &point.irqchips, &point.devices)?;
        self.dev.io = point.io.clone();
        self.dev.switches = point.switches.clone();
        // The abandoned attempt's writes are undone, so they are not part
        // of the next keyframe's delta.
        self.dev.keyframe_dirty_pages = point.keyframe_dirty_pages.clone();
        self.dev.virtio_irq_pending = point.virtio_irq_pending;
        self.checkpoints.retry = Some(point);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    // The recovery pages alone, over plain mappings with no VM.
    use super::*;

    #[test]
    fn retry_pages_shrink_repeated_data_and_replace_dirty_pages() -> Result<()> {
        // Compare a full save and a delta. Include a raw page, a page
        // cleared after the first save and a first write after the last.
        const COUNT: usize = 8;
        const RAW: usize = 1;
        const CLEARED: usize = 2;
        const UNTOUCHED: usize = COUNT - 1;
        const PATTERN: u8 = 0x5a;
        let mut ram = Mapping::anonymous(COUNT * PAGE_SIZE)?;
        ram.as_mut_slice()[..UNTOUCHED * PAGE_SIZE].fill(PATTERN);

        // Reproducible noise exercises the uncompressed fallback.
        let mut state = 1u32;
        for byte in &mut ram.as_mut_slice()[RAW * PAGE_SIZE..(RAW + 1) * PAGE_SIZE] {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = state as u8;
        }
        let mut saved = RetryPages::default();
        let pages: Vec<usize> = (0..COUNT).collect();
        saved.update(&ram, &pages)?;
        let size: usize = saved.pages.values().map(|bytes| bytes.len()).sum();
        assert!(size < ram.len() / 2);
        assert_eq!(saved.pages[&(RAW as Page)].len(), PAGE_SIZE);

        ram.as_mut_slice()[CLEARED * PAGE_SIZE..(CLEARED + 1) * PAGE_SIZE].fill(0);
        saved.update(&ram, &[CLEARED])?;
        assert!(!saved.pages.contains_key(&(CLEARED as Page)));
        let expected = ram.as_slice().to_vec();
        ram.as_mut_slice().fill(!PATTERN);
        saved.restore(&mut ram, &pages)?;
        assert_eq!(ram.as_slice(), expected);
        Ok(())
    }

    #[test]
    fn parallel_retry_pages_share_only_equal_bytes() -> Result<()> {
        // Two schedules start together. Change a page in one and check
        // that each schedule can still recover its own original bytes.
        const INITIAL: u8 = 0x15;
        const CHANGED: u8 = 0x5a;
        let mut ram = Mapping::anonymous(PAGE_SIZE)?;
        let pool = RetryPool::default();
        let worker = || RetryPages {
            pool: Some(pool.clone()),
            ..RetryPages::default()
        };
        let mut left = worker();
        let mut right = worker();

        ram.as_mut_slice().fill(INITIAL);
        left.update(&ram, &[0])?;
        right.update(&ram, &[0])?;
        assert!(Arc::ptr_eq(&left.pages[&0], &right.pages[&0]));

        ram.as_mut_slice().fill(CHANGED);
        right.update(&ram, &[0])?;
        left.restore(&mut ram, &[0])?;
        assert_eq!(ram.as_slice(), [INITIAL; PAGE_SIZE]);
        right.restore(&mut ram, &[0])?;
        assert_eq!(ram.as_slice(), [CHANGED; PAGE_SIZE]);
        Ok(())
    }
}

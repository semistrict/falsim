//! Stopping a machine at a wall-clock deadline.
//!
//! A guest that computes without exits never returns from KVM_RUN on its
//! own, so a deadline needs another thread: at the deadline it marks the
//! machine expired and signals the vCPU thread, which pulls it out of
//! KVM_RUN to see the mark.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::pmu::{install_signal_handler, overflow_signal};

/// How often the watchdog signals again until its thread has stopped
/// waiting: a signal that lands just before the thread enters KVM_RUN is
/// handled outside it and does not pull it out.
const RESIGNAL: Duration = Duration::from_millis(50);

/// How often a watchdog whose limit is not set yet looks again.
const UNSET_POLL: Duration = Duration::from_millis(100);

/// A time limit another thread decides after the runs it bounds have
/// started, shared with them. Until it is set, a run under it has no
/// deadline. The first limit set is the one that holds.
#[derive(Clone, Debug, Default)]
pub struct LateLimit(Arc<OnceLock<Duration>>);

impl LateLimit {
    pub fn new() -> LateLimit {
        LateLimit::default()
    }

    /// Sets the limit, unless an earlier call set it.
    pub fn set(&self, limit: Duration) {
        let _ = self.0.set(limit);
    }

    /// The limit, once set.
    pub fn get(&self) -> Option<Duration> {
        self.0.get().copied()
    }
}

/// When a machine's run stops as timed out.
#[derive(Clone, Debug)]
pub enum Deadline {
    /// At this instant.
    At(Instant),
    /// `limit` after `from`, once another thread sets the limit.
    Late { from: Instant, limit: LateLimit },
}

impl Deadline {
    /// The instant the run stops at, once known.
    pub(crate) fn when(&self) -> Option<Instant> {
        match self {
            Deadline::At(at) => Some(*at),
            Deadline::Late { from, limit } => limit.get().map(|l| *from + l),
        }
    }
}

/// A thread to signal. pthread_t is a number with glibc and a pointer with
/// musl, which the static release build uses, and a pointer is not Send.
struct Target(libc::pthread_t);

// SAFETY: a pthread_t only names a thread; the watchdog passes it to
// pthread_kill and never dereferences it.
unsafe impl Send for Target {}

impl Target {
    /// Sends the thread the signal that pulls it out of KVM_RUN. A method
    /// rather than a field access, so a closure that calls it captures the
    /// whole Target, which is Send, and not the pthread_t inside.
    fn signal(&self) {
        // SAFETY: the target thread is alive until it drops the watchdog,
        // which joins the watchdog's thread first.
        unsafe { libc::pthread_kill(self.0, overflow_signal()) };
    }
}

/// Signals the thread that started it once a deadline passes, until
/// dropped. Dropping it, which the thread does once it has stopped
/// waiting, ends the signals.
pub(crate) struct Watchdog {
    expired: Arc<AtomicBool>,
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    /// Watches the calling thread until `deadline`.
    #[cfg_attr(
        target_os = "macos",
        allow(dead_code, reason = "used by Linux KVM backend and unit tests")
    )]
    pub(crate) fn start(deadline: Deadline) -> Watchdog {
        Self::start_with_interrupter(deadline, None)
    }

    /// Watches the calling thread until `deadline`, interrupting `interrupter`
    /// as well as signaling the thread when the deadline passes.
    pub(crate) fn start_with_interrupter(
        deadline: Deadline,
        interrupter: Option<crate::Interrupter>,
    ) -> Watchdog {
        let list = Arc::new(Mutex::new(interrupter.into_iter().collect()));
        Self::start_with_interrupters(deadline, list)
    }

    /// Watches the calling thread until `deadline`, interrupting every
    /// [`crate::Interrupter`] registered in `interrupters` as well as signaling
    /// the calling thread once the deadline passes. Lets [`crate::cluster::Cluster::run`]
    /// keep a single watchdog thread across all slices of a run instead of
    /// spawning and joining an OS thread per slice.
    pub(crate) fn start_with_interrupters(
        deadline: Deadline,
        interrupters: Arc<Mutex<Vec<crate::Interrupter>>>,
    ) -> Watchdog {
        install_signal_handler();
        let expired = Arc::new(AtomicBool::new(false));
        // SAFETY: pthread_self has no preconditions.
        let target = Target(unsafe { libc::pthread_self() });
        let (stop, stopped) = mpsc::channel::<()>();
        let mark = expired.clone();
        let thread = std::thread::spawn(move || {
            // To the deadline, looking again every UNSET_POLL while a late
            // limit is not set.
            loop {
                let now = Instant::now();
                let wait = match deadline.when() {
                    Some(at) if at <= now => break,
                    Some(at) => at - now,
                    None => UNSET_POLL,
                };
                if stopped.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
                    return;
                }
            }
            // Release-store `mark` before interrupting so any thread that
            // consumes `interrupter` sees `expired == true` with Acquire.
            mark.store(true, Ordering::Release);
            loop {
                if let Ok(list) = interrupters.lock() {
                    for intr in list.iter() {
                        intr.interrupt();
                    }
                }
                target.signal();
                if stopped.recv_timeout(RESIGNAL) != Err(RecvTimeoutError::Timeout) {
                    return;
                }
            }
        });
        Watchdog {
            expired,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// Set once the deadline has passed.
    pub(crate) fn expired(&self) -> Arc<AtomicBool> {
        self.expired.clone()
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct ArmedJob {
    target: Target,
    deadline: Deadline,
    expired: Arc<AtomicBool>,
    interrupters: Arc<Mutex<Vec<crate::Interrupter>>>,
}

struct ReusableState {
    job: Option<ArmedJob>,
    shutdown: bool,
}

/// Persistent watchdog thread reused across repeated [`crate::cluster::Cluster::run`]
/// calls so sampled exploration loops do not spawn and join hundreds of OS
/// threads per run.
pub(crate) struct ReusableWatchdog {
    shared: Arc<(Mutex<ReusableState>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl ReusableWatchdog {
    pub(crate) fn new() -> Self {
        install_signal_handler();
        let shared = Arc::new((
            Mutex::new(ReusableState {
                job: None,
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let worker_shared = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("falsim-watchdog".into())
            .spawn(move || Self::worker_loop(&worker_shared))
            .expect("spawning reusable watchdog thread");
        Self {
            shared,
            thread: Some(thread),
        }
    }

    fn worker_loop(shared: &(Mutex<ReusableState>, Condvar)) {
        let (lock, cvar) = shared;
        let mut state = lock.lock().expect("reusable watchdog lock poisoned");
        loop {
            while state.job.is_none() && !state.shutdown {
                state = cvar.wait(state).expect("reusable watchdog wait poisoned");
            }
            if state.shutdown {
                return;
            }
            let wait = match state.job.as_ref().and_then(|j| j.deadline.when()) {
                Some(at) => {
                    let now = Instant::now();
                    if at <= now {
                        Duration::ZERO
                    } else {
                        at - now
                    }
                }
                None => UNSET_POLL,
            };
            if !wait.is_zero() {
                let (guard, _) = cvar
                    .wait_timeout(state, wait)
                    .expect("reusable watchdog wait_timeout poisoned");
                state = guard;
                continue;
            }
            let Some(job) = state.job.as_ref() else {
                continue;
            };
            // Re-check deadline after waking in case the job was replaced.
            if job.deadline.when().is_none_or(|at| at > Instant::now()) {
                continue;
            }
            // Hold `state` across the non-blocking signal delivery so `disarm()`
            // is guaranteed to never observe a signal after returning.
            job.expired.store(true, Ordering::Release);
            if let Ok(list) = job.interrupters.lock() {
                for intr in list.iter() {
                    intr.interrupt();
                }
            }
            job.target.signal();
            let (guard, _) = cvar
                .wait_timeout(state, RESIGNAL)
                .expect("reusable watchdog resignal wait poisoned");
            state = guard;
        }
    }

    /// Arms the watchdog for the calling thread until `deadline`, returning a
    /// flag that transitions to `true` once the deadline expires. Call
    /// [`Self::disarm`] before the calling thread exits or drops the guard.
    pub(crate) fn arm(
        &self,
        deadline: Deadline,
        interrupters: Arc<Mutex<Vec<crate::Interrupter>>>,
    ) -> Arc<AtomicBool> {
        let expired = Arc::new(AtomicBool::new(false));
        // SAFETY: pthread_self has no preconditions; the caller disarms before
        // returning from the guarded scope.
        let target = Target(unsafe { libc::pthread_self() });
        let (lock, cvar) = &*self.shared;
        let mut state = lock.lock().expect("reusable watchdog lock poisoned");
        state.job = Some(ArmedJob {
            target,
            deadline,
            expired: Arc::clone(&expired),
            interrupters,
        });
        cvar.notify_one();
        expired
    }

    /// Disarms the currently active deadline synchronously; no further signals
    /// can be delivered after this returns.
    pub(crate) fn disarm(&self) {
        let (lock, cvar) = &*self.shared;
        let mut state = lock.lock().expect("reusable watchdog lock poisoned");
        state.job = None;
        cvar.notify_one();
    }
}

impl Drop for ReusableWatchdog {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut state) = lock.lock() {
            state.job = None;
            state.shutdown = true;
            cvar.notify_one();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    // A thread blocked in pause(), as the vCPU thread is in KVM_RUN, sees
    // the watchdog's mark once the deadline passes, and not before.
    use super::*;

    #[test]
    fn a_blocked_thread_is_woken_at_the_deadline() {
        let deadline = Instant::now() + Duration::from_millis(200);
        let blocked = std::thread::spawn(move || {
            let watchdog = Watchdog::start(Deadline::At(deadline));
            let expired = watchdog.expired();
            assert!(!expired.load(Ordering::Relaxed));
            while !expired.load(Ordering::Relaxed) {
                // SAFETY: pause has no preconditions; a signal ends it.
                unsafe { libc::pause() };
            }
            Instant::now()
        });
        let woke = blocked.join().unwrap();
        assert!(woke >= deadline);
        // Generous, so a loaded build machine does not fail it; a thread the
        // watchdog never woke would not get here at all.
        assert!(woke < deadline + Duration::from_secs(60));
    }

    // A watchdog whose limit is not set yet leaves its thread alone. Once
    // another thread sets the limit, the watchdog wakes its thread at the
    // limit from the instant the deadline counts from, and not before.
    #[test]
    fn a_limit_set_later_wakes_the_thread_at_that_limit() {
        const UNSET_FOR: Duration = Duration::from_millis(300);
        const LIMIT: Duration = Duration::from_millis(500);
        let from = Instant::now();
        let limit = LateLimit::new();
        let deadline = Deadline::Late {
            from,
            limit: limit.clone(),
        };
        let blocked = std::thread::spawn(move || {
            let watchdog = Watchdog::start(deadline);
            let expired = watchdog.expired();
            while !expired.load(Ordering::Relaxed) {
                // SAFETY: pause has no preconditions; a signal ends it.
                unsafe { libc::pause() };
            }
            Instant::now()
        });

        // Unset, the limit wakes no one.
        std::thread::sleep(UNSET_FOR);
        assert!(!blocked.is_finished());

        // Set, the limit counts from `from`, not from when it was set.
        limit.set(LIMIT);
        let woke = blocked.join().unwrap();
        assert!(woke >= from + LIMIT);
        assert!(woke < from + LIMIT + Duration::from_secs(60));
    }

    #[test]
    fn reusable_watchdog_arms_disarms_and_fires_across_cycles() {
        let wd = Arc::new(ReusableWatchdog::new());
        let empty = Arc::new(Mutex::new(Vec::new()));

        // Cycle 1: arm with a future deadline and disarm early; must not fire.
        let expired1 = wd.arm(
            Deadline::At(Instant::now() + Duration::from_secs(5)),
            empty.clone(),
        );
        assert!(!expired1.load(Ordering::Acquire));
        wd.disarm();
        assert!(!expired1.load(Ordering::Acquire));

        // Cycle 2: arm on another thread with a short deadline; must wake it.
        let wd2 = wd.clone();
        let blocked = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(80);
            let expired = wd2.arm(Deadline::At(deadline), empty);
            while !expired.load(Ordering::Acquire) {
                // SAFETY: pause has no preconditions; the watchdog signal wakes it.
                unsafe { libc::pause() };
            }
            wd2.disarm();
            (deadline, Instant::now())
        });
        let (deadline, woke) = blocked.join().unwrap();
        assert!(woke >= deadline);
        assert!(woke < deadline + Duration::from_secs(30));
    }
}

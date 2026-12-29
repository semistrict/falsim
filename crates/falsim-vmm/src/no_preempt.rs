//! Fixed preemption on hosts without an exact branch counter: refused when
//! the machine is made. The engine records and replays through the same
//! calls on every host, so these answer for a machine that no timer can
//! interrupt between exits.

use anyhow::{Result, bail};

use crate::snapshot::Keyframe;
use crate::{Config, Machine, Observer, Outcome, Preemption, Skid};

/// Shares nothing here, since no machine keeps recovery pages.
#[derive(Clone, Debug, Default)]
pub struct RetryPool {
    _nothing: (),
}

/// Validates preemption settings on hosts without an x86 hardware PMU:
/// allows `Preemption::FixedV1` when software branch counting is active.
pub(crate) fn validate(config: &Config) -> Result<()> {
    match config.preemption {
        Preemption::AtExits => Ok(()),
        Preemption::FixedV1
            if config.clock
                == crate::ClockSource::Branches(
                    crate::CounterEvent::SoftwareConditionalBranches,
                ) =>
        {
            Ok(())
        }
        Preemption::FixedV1 => bail!(
            "--preempt needs a hardware branch counter or software branch counting (--swcount on)"
        ),
    }
}

impl Machine {
    /// Runs as [`Machine::run`] does, since no timer can come late.
    pub fn run_once(&mut self, until: Option<u64>, obs: &mut dyn Observer) -> Result<Outcome> {
        self.run(until, obs)
    }

    /// Keeps nothing, since there is no late timer to undo.
    pub fn keep_preemption_point(&mut self, _frame: Option<&Keyframe>) -> Result<()> {
        Ok(())
    }

    /// As [`Machine::keep_preemption_point`].
    pub fn advance_preemption_point(&mut self) -> Result<()> {
        Ok(())
    }

    /// Nothing was kept.
    pub fn discard_preemption_point(&mut self) {}

    /// Shares nothing, since the machine keeps no recovery pages.
    pub fn share_retry_pages(&mut self, _pool: &RetryPool) {}

    /// False: there is no point to go back to.
    pub fn recover_preemption(&mut self, _skid: &Skid) -> Result<bool> {
        Ok(false)
    }

    /// Fails, since no machine here can have missed a timer.
    pub fn retry_fixed_preemption(&mut self, _previous: &mut Machine, skid: &Skid) -> Result<()> {
        bail!("a timer cannot come late on this host: {skid}")
    }

    /// Changes nothing, since no timer is armed ahead of its branch.
    pub fn set_preemption_margin(&mut self, _branches: u64) {}
}

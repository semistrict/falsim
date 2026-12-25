//! The error a run ends with when a timer's interrupt came too late.

/// The asynchronous overflow reached or passed the target. Retry from
/// a settled step with a wider margin.
#[derive(Debug)]
pub struct Skid {
    pub step: u64,
    pub past: u64,
}

impl std::fmt::Display for Skid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "counter overflow arrived {} branches past the preemption at step {}",
            self.past, self.step
        )
    }
}

impl std::error::Error for Skid {}

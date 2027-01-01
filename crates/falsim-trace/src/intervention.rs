//! Reply decisions shared by the guest SDK and guided execution.
use serde::{Deserialize, Serialize};

/// Suppress only the instrumented response. A delay uses the guest clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseAction {
    Deliver,
    Suppress,
    DelayMs(u64),
}

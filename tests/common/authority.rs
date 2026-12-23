//! A standalone controller turn nothing takes away, for tests that call a
//! speaker directly and are not about the fence.
#![allow(
    dead_code,
    reason = "Shared fixture helpers are used by different integration test crates"
)]

use prefixd::bgp::AddAuth;
use prefixd::fence::{ControllerFence, Turn};
use std::sync::{Arc, LazyLock};

static FENCE: LazyLock<Arc<ControllerFence>> =
    LazyLock::new(|| Arc::new(ControllerFence::new(true)));
static TURN: LazyLock<Turn> = LazyLock::new(|| FENCE.begin_turn().unwrap());

pub fn turn() -> &'static Turn {
    &TURN
}

pub fn fence() -> Arc<ControllerFence> {
    FENCE.clone()
}

/// An add whose mitigation has an hour left.
pub fn auth() -> AddAuth<'static> {
    let expires_at = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    AddAuth::new(turn(), expires_at, &prefixd::clock::SystemClock)
}

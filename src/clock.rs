//! The controller clock (ADR 036 §8).
//!
//! Hold decisions and TTL expiry compare against one injectable clock so tests
//! drive time explicitly. Operator extension, open-attack renewal and renewal
//! while the selected playbook waits are exceptions: their database writes keep
//! `clock_timestamp()` so a rule that expired while its row lock was awaited is
//! not revived.

use jiff::Timestamp;
use std::fmt;

/// A source of the current instant for lifecycle decisions.
pub trait Clock: Send + Sync + fmt::Debug {
    fn now(&self) -> Timestamp;
}

/// Production clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// A clock tests set explicitly. Never sleeps; the test moves it forward.
#[derive(Debug, Default)]
pub struct ManualClock {
    now: std::sync::Mutex<Timestamp>,
}

impl ManualClock {
    pub fn new(now: Timestamp) -> Self {
        Self {
            now: std::sync::Mutex::new(now),
        }
    }

    pub fn set(&self, now: Timestamp) {
        *self.now.lock().expect("manual clock poisoned") = now;
    }

    pub fn advance(&self, duration: jiff::SignedDuration) {
        let mut now = self.now.lock().expect("manual clock poisoned");
        *now += duration;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        *self.now.lock().expect("manual clock poisoned")
    }
}

//! The controller clock (ADR 036 §8).
//!
//! Hold decisions and TTL expiry compare against one injectable clock so tests
//! drive time explicitly. Operator extension, and a renewal while the selected
//! playbook waits, are the named exceptions: their database writes keep
//! `clock_timestamp()` so a rule that expired while its row lock was awaited is
//! not revived.

use chrono::{DateTime, Utc};
use std::fmt;

/// A source of the current instant for lifecycle decisions.
pub trait Clock: Send + Sync + fmt::Debug {
    fn now(&self) -> DateTime<Utc>;
}

/// Production clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// A clock tests set explicitly. Never sleeps; the test moves it forward.
#[derive(Debug, Default)]
pub struct ManualClock {
    now: std::sync::Mutex<DateTime<Utc>>,
}

impl ManualClock {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            now: std::sync::Mutex::new(now),
        }
    }

    pub fn set(&self, now: DateTime<Utc>) {
        *self.now.lock().expect("manual clock poisoned") = now;
    }

    pub fn advance(&self, duration: chrono::Duration) {
        let mut now = self.now.lock().expect("manual clock poisoned");
        *now += duration;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        *self.now.lock().expect("manual clock poisoned")
    }
}

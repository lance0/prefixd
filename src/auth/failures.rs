use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use tokio::time::Instant;

use crate::api::ratelimit::RefusalLog;

/// Only fixed diagnostic labels, never request data, identify a window.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Repeatable {
    Password,
    SigningKeys,
    Sso {
        stage: &'static str,
        reason: &'static str,
        oauth_error: Option<&'static str>,
    },
}

/// Controller-local warning counts, separate from sign-in admission.
#[derive(Debug, Default)]
pub struct SignInFailures(Mutex<BTreeMap<Repeatable, RefusalLog>>);

impl SignInFailures {
    pub(crate) fn record(&self, category: Repeatable) -> Option<u64> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(category)
            .or_default()
            .refused(Instant::now())
    }
}

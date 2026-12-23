#![forbid(unsafe_code)]
#![deny(clippy::allow_attributes_without_reason)]
#![allow(
    clippy::collapsible_if,
    reason = "Nested authorization and lifecycle guards keep validation boundaries explicit"
)]

pub mod alerting;
pub mod api;
pub mod auth;
pub mod bgp;
pub mod clock;
pub mod config;
pub mod correlation;
pub mod db;
pub mod doctor;
pub mod domain;
pub mod error;
pub mod fence;
pub mod guardrails;
pub mod observability;
pub mod policy;
pub mod scheduler;
pub mod scrubber;
pub mod time;
pub mod ws;

mod state;

#[cfg(test)]
#[path = "../tests/common/tls.rs"]
mod fixture_tls;

#[cfg(test)]
#[path = "../tests/common/log_capture.rs"]
mod test_support;

#[cfg(test)]
mod test_support_tests;

pub use api::build_identity::BuildIdentity;
pub use config::*;
pub use state::*;

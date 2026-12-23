//! Pause of automatic mitigations per POP (ADR 039).

use jiff::Timestamp;
use serde::Serialize;
use sqlx::FromRow;
use utoipa::ToSchema;
use uuid::Uuid;

/// The stored control row of one POP.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct AutomationControl {
    pub pop: String,
    pub paused: bool,
    /// Changes on every pause and every resume.
    pub revision: i64,
    #[sqlx(try_from = "crate::time::NullableColumn")]
    pub paused_at: Option<Timestamp>,
    pub paused_by: Option<String>,
    pub reason: Option<String>,
}

impl AutomationControl {
    /// A POP without a row was never paused. Only for a read that succeeded: a
    /// failed read is unknown, never this.
    pub fn never_paused(pop: &str) -> Self {
        Self {
            pop: pop.into(),
            paused: false,
            revision: 0,
            paused_at: None,
            paused_by: None,
            reason: None,
        }
    }
}

/// What a detector write requires of one POP's control row until its COMMIT.
#[derive(Debug, Clone, Copy)]
pub struct AutomationGate<'a> {
    pub pop: &'a str,
    /// The revision the ban read first. `None` only requires "not paused".
    pub revision: Option<i64>,
}

impl AutomationGate<'_> {
    pub fn check(&self, control: &AutomationControl) -> crate::error::Result<()> {
        if control.paused {
            return Err(crate::error::PrefixdError::AutomationPaused);
        }
        if self
            .revision
            .is_some_and(|revision| revision != control.revision)
        {
            return Err(crate::error::PrefixdError::AutomationChanged);
        }
        Ok(())
    }
}

/// A ban event that the current pause refused.
#[derive(Debug, Clone, Serialize, FromRow, ToSchema)]
pub struct PausedEvent {
    pub event_id: Uuid,
    /// The detector's own ID. It stays used up after resume.
    pub external_event_id: Option<String>,
    pub source: String,
    pub victim_ip: String,
    pub vector: String,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub ingested_at: Timestamp,
}

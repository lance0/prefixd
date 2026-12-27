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
    /// Refuse an automation change with a coded conflict when the stored
    /// revision differs from `expected_revision`. `None` accepts any revision.
    pub(crate) fn check_expected_revision(
        &self,
        expected_revision: Option<i64>,
    ) -> crate::error::Result<()> {
        if let Some(expected) = expected_revision.filter(|expected| *expected != self.revision) {
            return Err(crate::error::PrefixdError::conflict(
                crate::error::ConflictCause::AutomationRevision,
                format!(
                    "automation revision is {}, not the expected {expected}; read GET /v1/automation and repeat",
                    self.revision
                ),
            ));
        }
        Ok(())
    }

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

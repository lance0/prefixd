use crate::error::{PrefixdError, Result};
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

/// Database time left in one acquisition of the mitigation lifecycle lock.
/// Only a read or write preparation takes a phase, never COMMIT or a speaker call.
pub struct DbBudget {
    left: Mutex<Option<Duration>>,
    cap: Option<std::ops::Range<Instant>>,
    reserve: Duration,
}

const TOTAL: Duration = Duration::from_secs(5);

impl DbBudget {
    pub(crate) fn new(cap: Option<std::ops::Range<Instant>>, reserve: Duration) -> Self {
        Self {
            left: Mutex::new(Some(TOTAL)),
            cap,
            reserve,
        }
    }

    pub(crate) const STATEMENT_MARGIN: Duration = Duration::from_millis(500);
    const BAN_RESERVE: Duration = Duration::from_secs(1);
    pub(crate) const BAN_RECHECK: Duration = TOTAL
        .saturating_sub(Self::BAN_RESERVE)
        .saturating_sub(Self::STATEMENT_MARGIN);

    /// Re-entering ban preflight charges prior reads, backoff and queue time
    /// once. Speaker calls and COMMIT after preflight still cost no DB time.
    pub(crate) fn ban(start: Instant) -> Self {
        Self {
            left: Mutex::new(Some(TOTAL.saturating_sub(start.elapsed()))),
            cap: None,
            reserve: Self::BAN_RESERVE,
        }
    }

    pub(crate) fn phase(&self, finishing: bool) -> Result<DbPhase<'_>> {
        let left = self.left.lock().unwrap().take().ok_or_else(|| {
            PrefixdError::Internal("overlapping lifecycle database phases".into())
        })?;
        let start = Instant::now();
        let available = if finishing {
            left
        } else {
            left.saturating_sub(self.reserve)
        };
        let deadline = start + available;
        Ok(DbPhase {
            budget: self,
            start,
            left,
            deadline: self
                .cap
                .as_ref()
                .map_or(deadline, |cap| cap.end.min(deadline)),
        })
    }

    /// Only classify work that can still roll back. A timeout returned by
    /// COMMIT says nothing about whether the transaction took effect.
    pub(crate) fn before_commit<T>(
        operation: &str,
        phase: &str,
        elapsed: impl FnOnce() -> Duration,
        result: Option<Result<T>>,
    ) -> Result<T> {
        let cause = match result {
            None | Some(Err(PrefixdError::DatabaseBudgetExceeded)) => "client_deadline",
            Some(Err(PrefixdError::Database(sqlx::Error::PoolTimedOut))) => "pool_timeout",
            Some(Err(PrefixdError::ReadStatementLimit(_))) => "57014",
            Some(Err(PrefixdError::Database(sqlx::Error::Database(error)))) => {
                // 57014 also covers cancellation by an administrator. Report the
                // server code, not a claim that our own deadline fired.
                match error.code().as_deref() {
                    Some("57014") => "57014",
                    Some("55P03") => "55P03",
                    _ => return Err(sqlx::Error::Database(error).into()),
                }
            }
            Some(result) => return result,
        };
        tracing::error!(
            operation,
            phase,
            elapsed_ms = elapsed().as_millis() as u64,
            cause,
            "database work timed out before commit"
        );
        Err(PrefixdError::DatabaseBudgetExceeded)
    }
}

pub(crate) struct DbPhase<'a> {
    budget: &'a DbBudget,
    start: Instant,
    left: Duration,
    pub(crate) deadline: Instant,
}

impl DbPhase<'_> {
    pub(crate) async fn run<T>(
        self,
        operation: &str,
        phase: &str,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        // timeout_at polls the work first. Even a Ready transaction must not
        // escape to COMMIT if the last poll used up the remaining time.
        let result = if Instant::now() < self.deadline {
            tokio::time::timeout_at(self.deadline, work)
                .await
                .ok()
                .filter(|_| Instant::now() < self.deadline)
        } else {
            None
        };
        // A capped turn also charges the time before its first DB phase
        // (e.g. readiness probes). Its wall-clock limit need not be TOTAL.
        let elapsed = || match &self.budget.cap {
            Some(cap) => cap.start.elapsed(),
            None => TOTAL - self.left + self.start.elapsed(),
        };
        DbBudget::before_commit(operation, phase, elapsed, result)
    }
}

impl Drop for DbPhase<'_> {
    fn drop(&mut self) {
        *self.budget.left.lock().unwrap() = Some(self.left.saturating_sub(self.start.elapsed()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_capped_timeout_reports_time_since_the_turn_started() {
        let logs = crate::test_support::CapturedLogs::default();
        let _capture = crate::test_support::capture(
            tracing_subscriber::fmt()
                .with_writer(logs.clone())
                .with_ansi(false)
                .finish(),
        );
        let started = Instant::now();
        tokio::time::advance(Duration::from_secs(2)).await;
        let budget = DbBudget::new(
            Some(started..started + Duration::from_secs(4)),
            Duration::ZERO,
        );
        let phase = budget.phase(false).unwrap();
        tokio::time::advance(Duration::from_secs(2)).await;
        let result = phase.run("list_diversions", "read", async { Ok(()) }).await;
        assert!(matches!(result, Err(PrefixdError::DatabaseBudgetExceeded)));
        let text = logs.text();
        assert!(
            text.split_whitespace()
                .any(|field| field == "elapsed_ms=4000"),
            "{text}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_ready_result_at_the_cutoff_cannot_reach_commit() {
        let budget = DbBudget::new(None, Duration::ZERO);
        let ready = tokio::sync::Notify::new();
        let phase = budget.phase(false).unwrap();
        let mut call = std::pin::pin!(phase.run("begin_withdrawal", "prepare", async {
            ready.notified().await;
            Ok(())
        }));
        assert!(futures_util::poll!(&mut call).is_pending());
        // Work and timer are both ready on the next poll. Tokio polls work first.
        ready.notify_one();
        tokio::time::advance(TOTAL).await;
        assert!(matches!(
            call.await,
            Err(PrefixdError::DatabaseBudgetExceeded)
        ));
    }
}

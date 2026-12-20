use crate::error::{PrefixdError, Result};
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

/// Database time left in one acquisition of the mitigation lifecycle lock.
/// Only a read or write preparation takes a phase, never COMMIT or a speaker call.
pub struct DbBudget {
    left: Mutex<Option<Duration>>,
    cap: Option<Instant>,
    reserve: Duration,
}

const TOTAL: Duration = Duration::from_secs(5);

impl DbBudget {
    pub(crate) fn new(cap: Option<Instant>, reserve: Duration) -> Self {
        Self {
            left: Mutex::new(Some(TOTAL)),
            cap,
            reserve,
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
            deadline: self.cap.map_or(deadline, |cap| cap.min(deadline)),
        })
    }

    pub(crate) fn exceeded(operation: &str, phase: &str, elapsed: Duration) -> PrefixdError {
        tracing::error!(
            operation,
            phase,
            elapsed_ms = elapsed.as_millis() as u64,
            "database budget exhausted before commit"
        );
        PrefixdError::DatabaseBudgetExceeded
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
        if Instant::now() < self.deadline
            && let Ok(result) = tokio::time::timeout_at(self.deadline, work).await
            && Instant::now() < self.deadline
            && !matches!(
                result,
                Err(PrefixdError::Database(sqlx::Error::PoolTimedOut))
            )
        {
            return result;
        }
        let elapsed = match self.budget.cap {
            Some(cap) => {
                TOTAL.saturating_sub(cap.saturating_duration_since(self.start))
                    + self.start.elapsed()
            }
            None => TOTAL - self.left + self.start.elapsed(),
        };
        Err(DbBudget::exceeded(operation, phase, elapsed))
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

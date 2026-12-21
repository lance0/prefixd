mod budget;
pub use budget::DbBudget;
mod withdrawal_backlog;
pub use withdrawal_backlog::WithdrawalBacklog;
#[cfg(all(test, feature = "test-utils"))]
mod budget_tests;
pub mod migrate;
pub mod mock;
#[cfg(all(test, feature = "test-utils"))]
mod operations_incident_tests;
#[cfg(all(test, feature = "test-utils"))]
mod policy_decision_tests;
pub mod repository;
pub mod traits;
#[cfg(all(test, feature = "test-utils"))]
pub(crate) mod turn_tests;

pub use mock::*;
pub use repository::*;
pub use traits::*;

use crate::error::Result;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::str::FromStr;

/// Only the writer that committed the open → expired transition reports it.
fn record_group_timeout(group: &crate::correlation::SignalGroup) {
    use crate::observability::metrics::{CORROBORATION_TIMEOUT_TOTAL, SIGNAL_GROUP_SOURCES};

    tracing::info!(
        group_id = %group.group_id,
        victim_ip = %group.victim_ip,
        vector = %group.vector,
        source_count = group.source_count,
        "expiring signal group (corroboration timeout)"
    );
    CORROBORATION_TIMEOUT_TOTAL
        .with_label_values(&[&group.vector])
        .inc();
    SIGNAL_GROUP_SOURCES
        .with_label_values(&[&group.vector])
        .observe(f64::from(group.source_count));
}

pub async fn init_postgres_pool(connection_string: &str) -> Result<PgPool> {
    let options = PgConnectOptions::from_str(connection_string)?;

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect_with(options)
        .await?;

    migrate::run(&pool).await?;

    Ok(pool)
}

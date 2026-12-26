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
#[cfg(test)]
#[path = "../../tests/common/postgres_server.rs"]
pub(crate) mod postgres_server;
pub mod repository;
pub mod traits;
#[cfg(all(test, feature = "test-utils"))]
pub(crate) mod turn_tests;
#[cfg(all(test, feature = "test-utils"))]
mod upstream_tests;

pub use mock::*;
pub use repository::*;
pub use traits::*;

use crate::error::Result;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::str::FromStr;

/// The argument is the effective confidence half-life in seconds. Only a member
/// update may change the source count, dimensions, status or pass.
#[derive(Clone, Copy)]
pub enum GroupRefresh {
    Members(u32),
    Decay(u32),
}

impl GroupRefresh {
    pub(crate) fn aggregate(
        self,
        events: &[crate::correlation::SignalGroupEvent],
    ) -> (f32, Option<i32>) {
        use crate::correlation::CorrelationEngine;
        let half_life = match self {
            Self::Members(seconds) | Self::Decay(seconds) => seconds,
        };
        let triples: Vec<_> = events
            .iter()
            .map(|e| (e.confidence, e.source_weight, e.ingested_at))
            .collect();
        let confidence = CorrelationEngine::compute_derived_confidence_decayed(
            &triples,
            jiff::Timestamp::now(),
            half_life,
        );
        let count = matches!(self, Self::Members(_)).then(|| {
            events
                .iter()
                .filter_map(|e| e.source.as_deref())
                .collect::<std::collections::HashSet<_>>()
                .len() as i32
        });
        (confidence, count)
    }
}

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

/// Image tag for disposable PostgreSQL fixtures. An empty value counts as unset.
#[cfg(all(test, feature = "test-utils"))]
pub(crate) fn test_postgres_tag() -> String {
    std::env::var("PREFIXD_TEST_POSTGRES_TAG")
        .ok()
        .filter(|tag| !tag.is_empty())
        .unwrap_or_else(|| "16-alpine".to_string())
}

/// Bound abandoned backends on every physical connection, including lazy
/// pools and replacements. Keep stricter server or connection-string limits.
/// pg_settings reports the probe timers in seconds and both timeouts in ms.
pub fn pool_options() -> PgPoolOptions {
    PgPoolOptions::new().after_connect(|connection, _| {
        Box::pin(async move {
            sqlx::query(
                "SELECT set_config(name, LEAST(NULLIF(setting::int, 0), ceiling)::text, false)
                 FROM pg_settings JOIN (VALUES
                     ('tcp_keepalives_idle', 10),
                     ('tcp_keepalives_interval', 5),
                     ('tcp_keepalives_count', 3),
                     ('tcp_user_timeout', 25000),
                     ('idle_in_transaction_session_timeout', 25000)
                 ) AS limits(name, ceiling) USING (name)",
            )
            .execute(connection)
            .await?;
            Ok(())
        })
    })
}

pub async fn init_postgres_pool(connection_string: &str) -> Result<PgPool> {
    let options = PgConnectOptions::from_str(connection_string)?;

    let pool = pool_options()
        .max_connections(10)
        .connect_with(options)
        .await?;

    migrate::run(&pool).await?;

    Ok(pool)
}

/// Two connections for observed rules (ADR 044) and attack rates, so that work
/// never takes one from a real ban. Opened when first needed.
pub fn observation_pool(connection_string: &str) -> Result<PgPool> {
    Ok(pool_options()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect_lazy_with(
            PgConnectOptions::from_str(connection_string)?.application_name("prefixd-observe"),
        ))
}

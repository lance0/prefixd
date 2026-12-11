mod audit;
pub mod metrics;

pub use audit::*;
pub use metrics::*;

use tracing::Metadata;
use tracing_subscriber::{
    EnvFilter,
    filter::{FilterFn, filter_fn},
    fmt,
    layer::SubscriberExt,
    util::SubscriberInitExt,
};

use crate::config::LogFormat;

/// SQLx events whose named field can hold a database password: a malformed
/// `.pgpass` line, logged whole, and an unrecognized connection URL
/// parameter's value, such as `?passwd=...`.
const SECRET_EVENTS: [(&str, &str); 2] = [
    ("sqlx_postgres::options::pgpass", "line"),
    ("sqlx_postgres::options::parse", "value"),
];

fn carries_secret(metadata: &Metadata<'_>) -> bool {
    SECRET_EVENTS.iter().any(|(target, field)| {
        metadata.target() == *target && metadata.fields().field(field).is_some()
    })
}

/// Drops [`SECRET_EVENTS`] as a layer of its own, beside the level filter,
/// so neither `log_level` nor `RUST_LOG` can enable them.
fn drop_secret_events() -> FilterFn<impl Fn(&Metadata<'_>) -> bool> {
    filter_fn(|metadata: &Metadata<'_>| !carries_secret(metadata))
}

fn log_filter(level: &str, environment: Option<EnvFilter>) -> EnvFilter {
    environment.unwrap_or_else(|| {
        EnvFilter::new(if level == "info" {
            "info,sqlx::postgres::notice=warn"
        } else {
            level
        })
    })
}

pub fn init_tracing(format: LogFormat, level: &str) {
    let filter = log_filter(level, EnvFilter::try_from_default_env().ok());
    let registry = tracing_subscriber::registry()
        .with(drop_secret_events())
        .with(filter);

    match format {
        LogFormat::Json => registry.with(fmt::layer().json()).init(),
        LogFormat::Pretty => registry.with(fmt::layer().pretty()).init(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Recorded = std::sync::Arc<std::sync::Mutex<Vec<(&'static Metadata<'static>, String)>>>;

    /// Records every event with its formatted fields, with no filter.
    struct Record(Recorded);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Record {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut fields = String::new();
            event.record(
                &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                    fields += &format!("{field}={value:?} ");
                },
            );
            self.0.lock().unwrap().push((event.metadata(), fields));
        }
    }

    /// The real SQLx callsite logs an unrecognized URL parameter's value, and
    /// the drop filter matches that callsite. The pgpass callsite reads a file
    /// named by the environment, so the binary test covers it.
    #[test]
    fn the_unrecognized_parameter_event_carries_the_value_and_is_dropped() {
        use std::str::FromStr;
        const CANARY: &str = "dsn-canary-4b1e";
        let recorded = Recorded::default();
        tracing::subscriber::with_default(
            tracing_subscriber::registry().with(Record(recorded.clone())),
            || {
                // A password in the URL skips the pgpass lookup.
                sqlx::postgres::PgConnectOptions::from_str(&format!(
                    "postgres://prefixd:pw@127.0.0.1:1/prefixd?passwd={CANARY}"
                ))
                .unwrap();
            },
        );
        let recorded = recorded.lock().unwrap();
        let leaks: Vec<_> = recorded
            .iter()
            .filter(|(_, fields)| fields.contains(CANARY))
            .collect();
        // Control: unfiltered, SQLx logs the value.
        assert_eq!(leaks.len(), 1, "{recorded:?}");
        let (metadata, fields) = leaks[0];
        assert!(
            fields.contains("ignoring unrecognized connect parameter"),
            "{fields}"
        );
        assert!(carries_secret(metadata), "{metadata:?}");
    }

    #[test]
    fn notice_filter_preserves_levels_and_operator_overrides() {
        for (configured, environment, expected) in [
            ("info", None, [false, true, true, true, true]),
            ("debug", None, [true, true, true, true, true]),
            ("warn", None, [false, true, true, false, true]),
            ("error", None, [false, false, true, false, true]),
            ("off", None, [false, false, false, false, false]),
            ("info,sqlx=off", None, [false, false, false, true, true]),
            (
                "info,sqlx::postgres::notice=info",
                None,
                [true, true, true, true, true],
            ),
            ("error", Some("info"), [true, true, true, true, true]),
            ("info", Some("error"), [false, false, true, false, true]),
            ("info", Some("off"), [false, false, false, false, false]),
            ("", None, [false, false, true, false, true]),
            ("[", None, [false, false, true, false, true]),
        ] {
            let filter = log_filter(
                configured,
                environment.map(|value| EnvFilter::try_new(value).unwrap()),
            );
            let enabled = tracing::subscriber::with_default(
                tracing_subscriber::registry().with(filter),
                || {
                    [
                        tracing::enabled!(target: "sqlx::postgres::notice", tracing::Level::INFO),
                        tracing::enabled!(target: "sqlx::postgres::notice", tracing::Level::WARN),
                        tracing::enabled!(target: "sqlx::postgres::notice", tracing::Level::ERROR),
                        tracing::enabled!(target: "prefixd", tracing::Level::INFO),
                        tracing::enabled!(target: "prefixd", tracing::Level::ERROR),
                    ]
                },
            );
            assert_eq!(
                enabled, expected,
                "config={configured:?}, RUST_LOG={environment:?}"
            );
        }
    }

    #[test]
    fn configured_span_and_field_filters_are_preserved() {
        for (configured, other_span_enabled) in [
            ("info,prefixd[notice_probe]=debug", true),
            ("info,prefixd[notice_probe{kind=attack.*}]=debug", false),
        ] {
            tracing::subscriber::with_default(
                tracing_subscriber::registry().with(log_filter(configured, None)),
                || {
                    assert!(!tracing::enabled!(target: "prefixd", tracing::Level::DEBUG));
                    for (kind, expected) in [("normal", other_span_enabled), ("attack-42", true)] {
                        let span = tracing::info_span!(target: "prefixd", "notice_probe", kind);
                        let _entered = span.enter();
                        assert_eq!(
                            tracing::enabled!(target: "prefixd", tracing::Level::DEBUG),
                            expected,
                            "config={configured:?}, kind={kind}"
                        );
                    }
                },
            );
        }
    }
}

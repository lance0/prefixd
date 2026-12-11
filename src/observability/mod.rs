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

/// The level filter with the secret drop outside it: an outer `never` wins
/// over an inner `sometimes`, so the drop caches even when the level filter
/// has span or field directives.
fn filtered_registry(
    filter: EnvFilter,
) -> impl tracing::Subscriber
+ for<'a> tracing_subscriber::registry::LookupSpan<'a>
+ Send
+ Sync
+ 'static {
    tracing_subscriber::registry()
        .with(filter)
        .with(drop_secret_events())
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
    let registry = filtered_registry(log_filter(level, EnvFilter::try_from_default_env().ok()));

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

    const PROBE: &str = "PREFIXD_SQLX_SECRET_PROBE";
    const PGPASS_SECRET: &str = "pgpass-canary-7f3a9c";
    const DSN_SECRET: &str = "dsn-canary-4b1e";

    /// Parses `url` with the stack's level filter, or none, and returns the
    /// events that reached the end of the stack.
    fn parse_recorded(
        filter: Option<EnvFilter>,
        url: &str,
    ) -> Vec<(&'static Metadata<'static>, String)> {
        use std::str::FromStr;
        let recorded = Recorded::default();
        let parse = || {
            sqlx::postgres::PgConnectOptions::from_str(url).unwrap();
        };
        match filter {
            None => tracing::subscriber::with_default(
                tracing_subscriber::registry().with(Record(recorded.clone())),
                parse,
            ),
            Some(filter) => tracing::subscriber::with_default(
                filtered_registry(filter).with(Record(recorded.clone())),
                parse,
            ),
        }
        std::mem::take(&mut *recorded.lock().unwrap())
    }

    /// SQLx logs each secret at the callsite the drop matches, and the stack
    /// `init_tracing` builds drops both while SQLx's other pgpass events
    /// arrive. SQLx reads the pgpass file only from `PGPASSFILE` or `HOME`,
    /// and setting either in this process needs `unsafe`, so the test reruns
    /// itself as a child with both set.
    #[test]
    fn sqlx_secret_events_carry_the_secret_and_the_stack_drops_them() {
        if std::env::var_os(PROBE).is_none() {
            let home = tempfile::tempdir().unwrap();
            let pgpass = home.path().join("pgpass");
            // `=` instead of `:` before the password: the user field never ends.
            std::fs::write(
                &pgpass,
                format!("127.0.0.1:1:prefixd:prefixd={PGPASS_SECRET}\n"),
            )
            .unwrap();
            std::fs::set_permissions(&pgpass, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "observability::tests::sqlx_secret_events_carry_the_secret_and_the_stack_drops_them",
                ])
                .env(PROBE, "1")
                .env("HOME", home.path())
                .env("PGPASSFILE", &pgpass)
                // With a password from the environment, SQLx skips pgpass.
                .env_remove("PGPASSWORD")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout).into_owned()
                + &String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success() && text.contains("1 passed"),
                "{text}"
            );
            return;
        }
        // The URL names host, port, user and database, so only the file
        // decides what pgpass matches.
        let url = format!("postgres://prefixd@127.0.0.1:1/prefixd?passwd={DSN_SECRET}");
        // Control: unfiltered, each secret reaches one event the drop matches.
        let unfiltered = parse_recorded(None, &url);
        for (secret, message) in [
            (PGPASS_SECRET, "Malformed line in pgpass file"),
            (DSN_SECRET, "ignoring unrecognized connect parameter"),
        ] {
            let events: Vec<_> = unfiltered
                .iter()
                .filter(|(_, fields)| fields.contains(secret))
                .collect();
            assert_eq!(events.len(), 1, "{unfiltered:?}");
            let (metadata, fields) = events[0];
            assert!(fields.contains(message), "{fields}");
            assert!(carries_secret(metadata), "{metadata:?}");
        }
        let filtered = parse_recorded(Some(EnvFilter::new("trace")), &url);
        assert!(
            filtered
                .iter()
                .any(|(_, fields)| fields.contains("`.pgpass` file not found")),
            "{filtered:?}"
        );
        for secret in [PGPASS_SECRET, DSN_SECRET] {
            assert!(
                !filtered.iter().any(|(_, fields)| fields.contains(secret)),
                "{filtered:?}"
            );
        }
        // With a span directive, the level filter answers `sometimes` for an
        // event its static directives leave off; the drop's `never` must
        // still win at registration.
        let stack = filtered_registry(EnvFilter::new("error,[{line}]=trace"));
        for (metadata, fields) in &unfiltered {
            assert_eq!(
                tracing::Subscriber::register_callsite(&stack, metadata).is_never(),
                carries_secret(metadata),
                "{fields}"
            );
        }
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

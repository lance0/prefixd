mod audit;
pub mod metrics;

pub use audit::*;
pub use metrics::*;

/// Characters that must not reach a terminal or display name raw: controls,
/// line and paragraph separators, and the invisible format characters that
/// reorder text or hide content (soft hyphen, bidirectional marks, embeddings,
/// overrides and isolates, zero-width characters other than the joiners
/// U+200C and U+200D that Persian, Indic and emoji text need, invisible operators,
/// deprecated format controls, the byte order mark, interlinear annotation
/// and tag characters). Combining marks and other visible Unicode pass.
pub fn is_unsafe_display_char(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}'
            | '\u{200B}' | '\u{200E}' | '\u{200F}'
            | '\u{2028}' | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}')
}

/// Human-readable duration in days, hours and minutes.
pub fn format_duration(seconds: i64) -> String {
    if seconds <= 0 {
        return "0m".to_string();
    }
    let days = seconds / 86400;
    let hours = (seconds % 86400) / 3600;
    let minutes = (seconds % 3600) / 60;

    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else {
        format!("{minutes}m")
    }
}

use tracing::Metadata;
use tracing_subscriber::{
    EnvFilter,
    filter::{FilterFn, LevelFilter, filter_fn},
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

/// Quiets every h2 and rustls module with a warning that a client of the native
/// listener can trigger before it authenticates, some once per HTTP/2 frame or
/// TLS connection, with no limit. Their errors stay enabled. Each one also
/// reaches the caller as a connection error, or changes nothing, so outbound
/// connections still report why they failed. The other h2 and rustls modules
/// keep their warnings. Check this list when either crate is upgraded.
const QUIET_CLIENT_WARNINGS: &str = "h2::proto::ping_pong=error,h2::proto::streams=error,\
rustls::check=error,rustls::common_state=error,rustls::msgs::handshake=error";

/// `RUST_LOG`, or else `log_level`. A plain `info` or `warn` gets the quiet
/// defaults. Anything else is used as written: `debug` and `trace` ask for
/// library output, `error` and `off` already hide it, and an operator's own
/// directives win. An invalid `RUST_LOG` is ignored, and so is a blank one:
/// `EnvFilter` would take it as `off` and hide even errors.
fn log_filter(level: &str, environment: Option<&str>) -> EnvFilter {
    environment
        .filter(|value| !value.trim().is_empty())
        .and_then(|value| EnvFilter::try_new(value).ok())
        .unwrap_or_else(|| {
            EnvFilter::new(match level.trim().parse() {
                Ok(LevelFilter::INFO) => {
                    format!("info,sqlx::postgres::notice=warn,{QUIET_CLIENT_WARNINGS}")
                }
                Ok(LevelFilter::WARN) => format!("warn,{QUIET_CLIENT_WARNINGS}"),
                _ => level.to_owned(),
            })
        })
}

pub fn init_tracing(format: LogFormat, level: &str) {
    let environment = std::env::var(EnvFilter::DEFAULT_ENV).ok();
    let registry = filtered_registry(log_filter(level, environment.as_deref()));

    match format {
        LogFormat::Json => registry.with(fmt::layer().json()).init(),
        LogFormat::Pretty => registry.with(fmt::layer().pretty()).init(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{capture, dispatch};

    type Recorded = std::sync::Arc<std::sync::Mutex<Vec<(&'static Metadata<'static>, String)>>>;

    #[test]
    fn unsafe_display_chars_cover_format_separators_and_keep_visible_text() {
        for c in [
            '\u{0}',
            '\u{1b}',
            '\u{85}',
            '\u{ad}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202a}',
            '\u{202e}',
            '\u{2060}',
            '\u{2064}',
            '\u{2066}',
            '\u{206f}',
            '\u{feff}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
        ] {
            assert!(is_unsafe_display_char(c), "{:x}", c as u32);
        }
        for c in [
            'a',
            'é',
            '\u{200c}',
            '\u{200d}',
            '\u{301}',
            '\u{2010}',
            '\u{fffc}',
            '\u{e0080}',
            '😀',
        ] {
            assert!(!is_unsafe_display_char(c), "{:x}", c as u32);
        }
    }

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
            None => {
                let dispatch =
                    dispatch(tracing_subscriber::registry().with(Record(recorded.clone())));
                tracing::dispatcher::with_default(&dispatch, parse);
            }
            Some(filter) => {
                let dispatch = dispatch(filtered_registry(filter).with(Record(recorded.clone())));
                tracing::dispatcher::with_default(&dispatch, parse);
            }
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
            ("info", Some(""), [false, true, true, true, true]),
            ("info", Some(" \t"), [false, true, true, true, true]),
            ("info", Some("["), [false, true, true, true, true]),
            (" info ", None, [false, true, true, true, true]),
            ("", None, [false, false, true, false, true]),
            ("[", None, [false, false, true, false, true]),
        ] {
            let filter = log_filter(configured, environment);
            let dispatch = dispatch(tracing_subscriber::registry().with(filter));
            let enabled = tracing::dispatcher::with_default(&dispatch, || {
                [
                    tracing::enabled!(target: "sqlx::postgres::notice", tracing::Level::INFO),
                    tracing::enabled!(target: "sqlx::postgres::notice", tracing::Level::WARN),
                    tracing::enabled!(target: "sqlx::postgres::notice", tracing::Level::ERROR),
                    tracing::enabled!(target: "prefixd", tracing::Level::INFO),
                    tracing::enabled!(target: "prefixd", tracing::Level::ERROR),
                ]
            });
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
            let dispatch =
                dispatch(tracing_subscriber::registry().with(log_filter(configured, None)));
            tracing::dispatcher::with_default(&dispatch, || {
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
            });
        }
    }

    /// Whether each quiet target's warnings are enabled, then its errors, then
    /// warnings from a client-only rustls module.
    fn library_events(filter: EnvFilter) -> [bool; 3] {
        macro_rules! enabled {
            ($level:ident: $($target:literal)+) => {
                [$(tracing::enabled!(target: $target, tracing::Level::$level)),+]
            };
        }
        let dispatch = dispatch(filtered_registry(filter));
        tracing::dispatcher::with_default(&dispatch, || {
            let [warnings, errors] = [
                enabled!(WARN: "h2::proto::ping_pong" "h2::proto::streams::recv"
                    "rustls::check" "rustls::common_state" "rustls::msgs::handshake"),
                enabled!(ERROR: "h2::proto::ping_pong" "h2::proto::streams::recv"
                    "rustls::check" "rustls::common_state" "rustls::msgs::handshake"),
            ]
            .map(|targets| {
                assert_eq!(targets, [targets[0]; 5], "the targets differ");
                targets[0]
            });
            [
                warnings,
                errors,
                tracing::enabled!(target: "rustls::client::tls13", tracing::Level::WARN),
            ]
        })
    }

    #[test]
    fn only_plain_info_and_warn_quiet_the_library_warnings() {
        for (configured, environment, expected) in [
            ("info", None, [false, true, true]),
            ("INFO", None, [false, true, true]),
            ("warn", None, [false, true, true]),
            ("error", None, [false, true, false]),
            ("off", None, [false, false, false]),
            ("debug", None, [true, true, true]),
            ("trace", None, [true, true, true]),
            // An operator's own directives and RUST_LOG are used as written.
            ("info,prefixd=debug", None, [true, true, true]),
            ("info", Some("info"), [true, true, true]),
            ("info", Some("off"), [false, false, false]),
        ] {
            let filter = log_filter(configured, environment);
            assert_eq!(
                library_events(filter),
                expected,
                "config={configured:?}, RUST_LOG={environment:?}"
            );
        }
    }

    /// Compose and the systemd unit set `RUST_LOG`, which replaces the default.
    #[test]
    fn the_shipped_rust_log_is_the_default_filter() {
        let default = format!("info,sqlx::postgres::notice=warn,{QUIET_CLIENT_WARNINGS}\n");
        assert_eq!(
            log_filter("info", None).to_string(),
            EnvFilter::new(default.trim()).to_string()
        );
        let compose = include_str!("../../docker-compose.yml");
        assert!(compose.contains(&format!("    RUST_LOG: {default}")));
        let unit = include_str!("../../dist/systemd/prefixd.service");
        assert!(unit.contains(&format!("\nEnvironment=RUST_LOG={default}")));
    }

    /// Bytes a client without credentials sends, how the test knows the
    /// listener has read them all, the library line they cause, and how many
    /// of those lines one connection logs without the quiet defaults.
    struct Flood {
        tls: bool,
        bytes: Vec<u8>,
        /// What the listener then answers. `None`: it closes the connection.
        reply: Option<Vec<u8>>,
        line: &'static str,
        lines: usize,
    }

    fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0, 0, payload.len() as u8, kind, flags];
        frame.extend(stream.to_be_bytes());
        frame.extend(payload);
        frame
    }

    fn floods() -> Vec<Flood> {
        const PING: u8 = 6;
        const ACK: u8 = 1;
        let preface = [
            &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
            &h2_frame(4, 0, 0, &[]),
        ]
        .concat();
        let pings = h2_frame(PING, ACK, 0, b"unasked!").repeat(500);
        // Opened and reset at once, more than h2 keeps before it gives up.
        let resets = (0..100).flat_map(|i| {
            let stream = 2 * i + 1;
            // :method GET, :scheme http, :path /, :authority x
            let mut frames = h2_frame(1, 5, stream, b"\x82\x86\x84\x41\x01x");
            frames.extend(h2_frame(3, 0, stream, &[0, 0, 0, 8]));
            frames
        });
        // A ClientHello whose server name is an IP address, and nothing else.
        let name = b"127.0.0.1";
        let entry = [&[0, 0, name.len() as u8], &name[..]].concat();
        let list = [&[0, entry.len() as u8], &entry[..]].concat();
        let extension = [&[0, 0, 0, list.len() as u8], &list[..]].concat();
        let mut hello = vec![3, 3];
        hello.extend([7; 32]);
        hello.extend([0, 0, 2, 0x13, 1, 1, 0, 0, extension.len() as u8]);
        hello.extend(extension);
        let hello = [&[1, 0, 0, hello.len() as u8], &hello[..]].concat();
        let hello = [&[22, 3, 1, 0, hello.len() as u8], &hello[..]].concat();
        vec![
            Flood {
                tls: false,
                bytes: [&preface[..], &pings, &h2_frame(PING, 0, 0, b"all read")].concat(),
                reply: Some(h2_frame(PING, ACK, 0, b"all read")),
                line: "recv PING ack that we never sent",
                lines: 500,
            },
            Flood {
                tls: false,
                bytes: preface.iter().copied().chain(resets).collect(),
                reply: None,
                line: "remotely-reset pending-accept streams reached limit",
                lines: 1,
            },
            Flood {
                tls: true,
                // Application data before any handshake.
                bytes: b"\x17\x03\x03\x00\x05hello".to_vec(),
                reply: None,
                line: "message while expecting",
                lines: 1,
            },
            Flood {
                tls: true,
                // rustls allows four warning alerts and refuses the fifth.
                bytes: b"\x15\x03\x03\x00\x02\x01\x70".repeat(5),
                reply: None,
                line: "TLS alert warning received",
                lines: 4,
            },
            Flood {
                tls: true,
                bytes: hello,
                reply: None,
                line: "Illegal SNI extension",
                lines: 1,
            },
        ]
    }

    /// Sends `flood` on `connections` connections to the production listener
    /// and returns every event that passed `filter`.
    async fn flooded(filter: EnvFilter, flood: &Flood, connections: usize) -> Vec<String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let recorded = Recorded::default();
        // As in `init_tracing`, this also forwards `log` records, which rustls uses.
        let _subscriber = capture(filtered_registry(filter).with(Record(recorded.clone())));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = crate::api::bounded_server(listener);
        let app = axum::Router::new().into_make_service();
        let server = if flood.tls {
            let (_, certificate, key) = crate::fixture_tls::loopback_certificates();
            let directory = tempfile::tempdir().unwrap();
            let write = |name: &str, value: &str| {
                let path = directory.path().join(name);
                std::fs::write(&path, value).unwrap();
                path.to_str().unwrap().to_owned()
            };
            let tls = crate::config::TlsConfig {
                cert_path: write("server.pem", &certificate),
                key_path: write("key.pem", &key),
                ca_path: None,
            };
            let acceptor = crate::api::HttpsAcceptor::new(&tls, false).unwrap();
            tokio::spawn(server.acceptor(acceptor).serve(app))
        } else {
            tokio::spawn(server.serve(app))
        };
        for _ in 0..connections {
            let exchange = async {
                let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
                socket.write_all(&flood.bytes).await.unwrap();
                let mut received = Vec::new();
                // A close with unread input resets the connection.
                while let Ok(1..) = socket.read_buf(&mut received).await {
                    if let Some(reply) = &flood.reply
                        && received.windows(reply.len()).any(|part| part == reply)
                    {
                        return;
                    }
                }
                assert!(flood.reply.is_none(), "closed early: {received:?}");
            };
            // A bound on a broken listener, not a wait.
            tokio::time::timeout(std::time::Duration::from_secs(30), exchange)
                .await
                .unwrap_or_else(|_| panic!("no answer to {:?}", flood.line));
        }
        server.abort();
        std::mem::take(&mut *recorded.lock().unwrap())
            .into_iter()
            .map(|(_, fields)| fields)
            .collect()
    }

    #[tokio::test]
    async fn clients_cannot_flood_the_log_through_library_warnings() {
        const CONNECTIONS: usize = 3;
        for flood in floods() {
            // Control: without the quiet defaults, every one of them logs.
            let loud = flooded(EnvFilter::new("info"), &flood, CONNECTIONS).await;
            let lines = loud.iter().filter(|line| line.contains(flood.line));
            assert_eq!(lines.count(), flood.lines * CONNECTIONS, "{loud:?}");
            for level in ["info", "warn"] {
                let quiet = flooded(log_filter(level, None), &flood, CONNECTIONS).await;
                assert_eq!(quiet, [""; 0], "{level}: {:?}", flood.line);
            }
        }
    }
}

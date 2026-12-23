use axum::{
    Json,
    extract::{ConnectInfo, MatchedPath, Request, State},
    http::{Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::time::Instant;

use crate::api::handlers::ErrorResponse;
use crate::auth::oidc;
use crate::config::RateLimitConfig;
use crate::error::ApiErrorCode;
use crate::observability::metrics::HTTP_RATE_LIMITED;

/// Preserve the limiter's answer when an outer layer rewrites the error body.
#[derive(Clone, Copy)]
pub(super) struct RetryAfterSeconds(pub u32);

/// Request class with its own token buckets. Withdrawals are operator
/// mutations, so a detector flood never drains their bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateLimitClass {
    /// Detector events: `POST /v1/events` and `/v1/events/batch`.
    Ingest,
    Heartbeat,
    Preview,
    /// Detector and corroborator adapters: `POST /v1/signals/*`.
    Signals,
    /// Every other matched `POST`, `PUT` and `DELETE`, including withdrawals.
    Mutation,
    /// `GET` and other safe methods on matched routes.
    Read,
    /// `POST /v1/auth/login`, both directory sign-in routes and unmatched routes of any method, so a login
    /// storm or junk requests through a shared proxy never reach `mutation`.
    Auth,
}

impl RateLimitClass {
    pub const ALL: [Self; 7] = [
        Self::Ingest,
        Self::Heartbeat,
        Self::Preview,
        Self::Signals,
        Self::Mutation,
        Self::Read,
        Self::Auth,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ingest => "ingest",
            Self::Heartbeat => "heartbeat",
            Self::Preview => "preview",
            Self::Signals => "signals",
            Self::Mutation => "mutation",
            Self::Read => "read",
            Self::Auth => "auth",
        }
    }

    /// `None` for exempt probes and the metrics scrape.
    fn of(method: &Method, route: Option<&str>) -> Option<Self> {
        let route = match route {
            Some("/v1/health" | "/v1/ready" | "/metrics") => return None,
            None | Some("/v1/auth/login" | oidc::LOGIN_PATH | oidc::CALLBACK_PATH) => {
                return Some(Self::Auth);
            }
            Some(route) => route,
        };
        if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return Some(Self::Read);
        }
        Some(match route {
            "/v1/detectors/heartbeat" => Self::Heartbeat,
            "/v1/events/preview" => Self::Preview,
            r if r == "/v1/events" || r.starts_with("/v1/events/") => Self::Ingest,
            r if r.starts_with("/v1/signals/") => Self::Signals,
            _ => Self::Mutation,
        })
    }
}

/// Bucket key for a peer. IPv6 peers share one bucket per /64 so rotating
/// addresses within a prefix neither escapes the limit nor grows the table.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (!0u128 << 64))),
        v4 => v4,
    }
}

/// At most one warning per class in this time, however many requests are refused.
pub const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(60);

/// Decides which refusals log a warning. Refusals come before authentication,
/// so a client without credentials controls how many there are, and can use
/// many addresses: this keeps no per-client state.
#[derive(Debug, Default)]
pub struct RefusalLog {
    last_line: Option<Instant>,
    suppressed: u64,
}

impl RefusalLog {
    /// Count one refusal at `now`. `Some(n)` when its warning is due, with the
    /// `n` refusals since the last warning that logged none. Only a later
    /// refusal reports them: no timer does, so after the last refusal the rest
    /// of the count shows only in [`HTTP_RATE_LIMITED`].
    pub fn refused(&mut self, now: Instant) -> Option<u64> {
        if self
            .last_line
            .is_some_and(|last| now.duration_since(last) < REFUSAL_LOG_WINDOW)
        {
            self.suppressed += 1;
            return None;
        }
        self.last_line = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

/// A request over its bucket.
#[derive(Debug)]
pub struct Refusal {
    /// Until the bucket holds a token again.
    pub wait: Duration,
    /// See [`RefusalLog::refused`].
    pub log: Option<u64>,
}

/// Token buckets per (class, client). Each bucket holds `burst` tokens and
/// refills at `events_per_second`. Requests without connection info (in-process
/// tests) share a single client per class.
pub struct RateLimiter {
    rate: f64,
    burst: f64,
    /// Time for an empty bucket to refill; idle buckets older than this are full.
    refill: Duration,
    state: Mutex<Buckets>,
}

struct Buckets {
    map: HashMap<(RateLimitClass, Option<IpAddr>), Bucket>,
    heartbeat: Bucket,
    last_prune: Instant,
    /// Indexed by class.
    refusals: [RefusalLog; RateLimitClass::ALL.len()],
}

struct Bucket {
    tokens: f64,
    last_update: Instant,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Arc<Self> {
        let rate = config.events_per_second.max(1) as f64;
        let burst = config.burst as f64;
        Arc::new(Self {
            rate,
            burst,
            refill: Duration::from_secs_f64(burst / rate),
            state: Mutex::new(Buckets {
                map: HashMap::new(),
                heartbeat: Bucket {
                    tokens: 50.0,
                    last_update: Instant::now(),
                },
                last_prune: Instant::now(),
                refusals: Default::default(),
            }),
        })
    }

    pub fn check(&self, class: RateLimitClass, client: Option<IpAddr>) -> Result<(), Refusal> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();

        // A bucket idle for a full refill is indistinguishable from a new one,
        // so dropping it bounds the table by recently active clients.
        if now.duration_since(state.last_prune) >= self.refill {
            let refill = self.refill;
            state
                .map
                .retain(|_, b| now.duration_since(b.last_update) < refill);
            // retain keeps the allocation; release it after a surge of clients.
            let keep = (state.map.len() * 2).max(64);
            state.map.shrink_to(keep);
            state.last_prune = now;
        }

        let (bucket, rate, burst) = if class == RateLimitClass::Heartbeat {
            (&mut state.heartbeat, 5.0, 50.0)
        } else {
            let bucket = state.map.entry((class, client)).or_insert(Bucket {
                tokens: self.burst,
                last_update: now,
            });
            (bucket, self.rate, self.burst)
        };
        let elapsed = now.duration_since(bucket.last_update).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
        bucket.last_update = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let wait = Duration::from_secs_f64((1.0 - bucket.tokens) / rate);
            Err(Refusal {
                wait,
                log: state.refusals[class as usize].refused(now),
            })
        }
    }
}

/// Rate limiting middleware
pub async fn rate_limit_middleware(
    State(limiter): State<Arc<RateLimiter>>,
    request: Request,
    next: Next,
) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    let Some(class) = RateLimitClass::of(request.method(), route) else {
        return next.run(request).await;
    };
    let client = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| client_key(addr.ip()));

    match limiter.check(class, client) {
        Ok(()) => next.run(request).await,
        Err(refusal) => {
            let retry_after = refusal.wait.as_secs_f64().ceil().max(1.0) as u32;
            HTTP_RATE_LIMITED.with_label_values(&[class.as_str()]).inc();
            if let Some(suppressed) = refusal.log {
                tracing::warn!(
                    class = class.as_str(),
                    client = ?client,
                    retry_after_seconds = retry_after,
                    suppressed,
                    "rate limit exceeded"
                );
            }

            rate_limited(
                retry_after,
                matches!(class, RateLimitClass::Preview | RateLimitClass::Heartbeat),
            )
        }
    }
}

pub(super) fn rate_limited(seconds: u32, header: bool) -> Response {
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        axum::Extension(RetryAfterSeconds(seconds)),
        Json(
            ErrorResponse::new(ApiErrorCode::RateLimited, "rate_limited")
                .with_retry_after_seconds(seconds),
        ),
    )
        .into_response();
    if header {
        response
            .headers_mut()
            .insert(axum::http::header::RETRY_AFTER, seconds.into());
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{CapturedLogs, capture};
    use RateLimitClass::*;

    fn limiter(events_per_second: u32, burst: u32) -> Arc<RateLimiter> {
        RateLimiter::new(RateLimitConfig {
            events_per_second,
            burst,
        })
    }

    #[test]
    fn test_rate_limiter_allows_burst() {
        let limiter = limiter(10, 5);
        for _ in 0..5 {
            assert!(limiter.check(Ingest, None).is_ok());
        }
        assert!(limiter.check(Ingest, None).is_err());
    }

    #[tokio::test]
    async fn test_rate_limiter_replenishes() {
        let limiter = limiter(100, 1);
        assert!(limiter.check(Ingest, None).is_ok());
        assert!(limiter.check(Ingest, None).is_err());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(limiter.check(Ingest, None).is_ok());
    }

    #[test]
    fn exhausted_ingest_leaves_other_classes_and_clients_alone() {
        let limiter = limiter(1, 2);
        let detector = Some("192.0.2.1".parse().unwrap());
        let other = Some("192.0.2.2".parse().unwrap());
        while limiter.check(Ingest, detector).is_ok() {}
        assert!(limiter.check(Ingest, detector).is_err());
        for class in [Signals, Mutation, Read, Auth, Preview] {
            assert!(limiter.check(class, detector).is_ok(), "{class:?}");
        }
        assert!(limiter.check(Ingest, other).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_never_spends_report_or_mutation_quota() {
        let limiter = limiter(1, 1);
        for _ in 0..50 {
            limiter.check(Heartbeat, None).unwrap();
        }
        assert!(limiter.check(Heartbeat, None).is_err());
        for class in [Ingest, Signals, Mutation] {
            limiter.check(class, None).unwrap();
            assert!(limiter.check(class, None).is_err());
        }
        tokio::time::advance(Duration::from_millis(200)).await;
        limiter.check(Heartbeat, None).unwrap();
        assert!(limiter.check(Heartbeat, None).is_err());
    }

    #[test]
    fn classifies_routes() {
        let cases = [
            (Method::GET, Some("/v1/health"), None),
            (Method::GET, Some("/v1/ready"), None),
            (Method::GET, Some("/metrics"), None),
            (Method::POST, Some("/v1/events"), Some(Ingest)),
            (Method::POST, Some("/v1/events/batch"), Some(Ingest)),
            (
                Method::POST,
                Some("/v1/detectors/heartbeat"),
                Some(Heartbeat),
            ),
            (Method::POST, Some("/v1/events/preview"), Some(Preview)),
            (Method::GET, Some("/v1/events"), Some(Read)),
            (Method::POST, Some("/v1/signals/fastnetmon"), Some(Signals)),
            (
                Method::POST,
                Some("/v1/signals/webhook/{name}"),
                Some(Signals),
            ),
            (
                Method::GET,
                Some("/v1/signals/corroborator/cache"),
                Some(Read),
            ),
            (
                Method::POST,
                Some("/v1/mitigations/{id}/withdraw"),
                Some(Mutation),
            ),
            (
                Method::POST,
                Some("/v1/mitigations/withdraw"),
                Some(Mutation),
            ),
            (
                Method::POST,
                Some("/v1/diversions/{id}/withdraw"),
                Some(Mutation),
            ),
            (Method::POST, Some("/v1/auth/login"), Some(Auth)),
            (Method::GET, Some(oidc::LOGIN_PATH), Some(Auth)),
            (Method::GET, Some(oidc::CALLBACK_PATH), Some(Auth)),
            (
                Method::DELETE,
                Some("/v1/safelist/{*prefix}"),
                Some(Mutation),
            ),
            (Method::GET, Some("/v1/health/detail"), Some(Read)),
            (Method::POST, Some("/v1/auth/logout"), Some(Mutation)),
            (Method::POST, None, Some(Auth)),
            (Method::GET, None, Some(Auth)),
            (Method::DELETE, None, Some(Auth)),
        ];
        for (method, route, class) in cases {
            assert_eq!(
                RateLimitClass::of(&method, route),
                class,
                "{method} {route:?}"
            );
        }
    }

    #[test]
    fn ipv6_clients_share_a_slash_64() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(client_key(a), client_key(b));
        assert_ne!(client_key(a), client_key(c));
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(client_key(mapped), "192.0.2.1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn idle_full_buckets_are_pruned() {
        let limiter = limiter(1000, 1);
        for i in 0..50u8 {
            let _ = limiter.check(Ingest, Some(IpAddr::from([192, 0, 2, i])));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        let _ = limiter.check(Read, None);
        assert_eq!(limiter.state.lock().unwrap().map.len(), 1);
    }

    #[test]
    fn a_window_logs_one_refusal_and_the_next_reports_the_rest() {
        let start = Instant::now();
        let mut log = RefusalLog::default();
        assert_eq!(log.refused(start), Some(0), "the first one logs at once");
        for i in 0..1000 {
            let now = start + REFUSAL_LOG_WINDOW * i / 1000;
            assert_eq!(log.refused(now), None, "{i}");
        }
        // The window starts at the last line and not at the last refusal.
        let next = start + REFUSAL_LOG_WINDOW;
        assert_eq!(log.refused(next), Some(1000));
        assert_eq!(log.refused(next), None);
        // However long nothing was refused, the count is kept and reported once.
        let later = next + REFUSAL_LOG_WINDOW * 100;
        assert_eq!(log.refused(later), Some(1));
        assert_eq!(log.refused(later + REFUSAL_LOG_WINDOW), Some(0));
    }

    /// Every line the whole router logs at the default level, on paused time.
    #[tokio::test(start_paused = true)]
    async fn refused_requests_log_per_class_and_window_not_per_request_or_client() {
        use crate::config::{AuthMode, BgpMode, Inventory, Playbooks, Settings, parse_yaml};
        use tower::ServiceExt;

        const CLIENTS: u8 = 200;
        const REFUSED_EACH: u64 = 5;
        let per_window = u64::from(CLIENTS) * REFUSED_EACH;

        let logs = CapturedLogs::default();
        let _subscriber = capture(
            tracing_subscriber::fmt()
                .json()
                .with_writer(logs.clone())
                .finish(),
        );
        let mut settings: Settings =
            parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = AuthMode::Credentials;
        settings.http.rate_limit = RateLimitConfig {
            events_per_second: 1,
            burst: 1,
        };
        let state = crate::AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            Arc::new(crate::db::MockRepository::new()),
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        let app = crate::api::create_test_router(state);
        let send = async |method: Method, uri: &str, client: u8| {
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .extension(ConnectInfo(SocketAddr::from(([192, 0, 2, client], 4000))))
                .body(axum::body::Body::empty())
                .unwrap();
            app.clone().oneshot(request).await.unwrap().status()
        };
        // From every client, one admitted request and then refusals.
        let flood = async |method: Method, uri: &str, refused: StatusCode| {
            for client in 0..CLIENTS {
                send(method.clone(), uri, client).await;
                for _ in 0..REFUSED_EACH {
                    assert_eq!(send(method.clone(), uri, client).await, refused, "{uri}");
                }
            }
        };
        // (message, class or reason, suppressed) of each line since the last call.
        let mut seen = 0;
        let mut lines = || {
            let output = logs.text();
            let new: Vec<_> = output
                .lines()
                .skip(seen)
                .map(|line| {
                    let line: serde_json::Value = serde_json::from_str(line).unwrap();
                    assert_eq!(line["level"], "WARN", "{line}");
                    let fields = &line["fields"];
                    let text = |name: &str| fields[name].as_str().map(str::to_owned);
                    (
                        text("message").unwrap(),
                        text("class").or(text("reason")).unwrap(),
                        fields["suppressed"].as_u64().unwrap_or_default(),
                    )
                })
                .collect();
            seen += new.len();
            new
        };
        let line = |message: &str, kind: &str, suppressed: u64| {
            (message.to_owned(), kind.to_owned(), suppressed)
        };
        const LIMITED: &str = "rate limit exceeded";
        const TOO_MANY: StatusCode = StatusCode::TOO_MANY_REQUESTS;

        let counted = || HTTP_RATE_LIMITED.with_label_values(&["ingest"]).get();
        let before = counted();
        flood(Method::POST, "/v1/events", TOO_MANY).await;
        assert_eq!(lines(), [line(LIMITED, "ingest", 0)]);
        // The metric is shared with parallel tests, which add a few.
        assert!(counted() - before >= per_window as f64);

        // Another class has its own line in the same window.
        flood(Method::GET, "/v1/mitigations", TOO_MANY).await;
        assert_eq!(lines(), [line(LIMITED, "read", 0)]);

        tokio::time::advance(REFUSAL_LOG_WINDOW).await;
        flood(Method::POST, "/v1/events", TOO_MANY).await;
        assert_eq!(lines(), [line(LIMITED, "ingest", per_window - 1)]);

        // A browser sign-in route redirects instead, and logs its own line.
        // Directory sign-in is off here, so the handler's not_enabled warning
        // is sampled like a refusal rather than logged for every client.
        const SIGN_IN: &str = "SSO sign-in failed";
        flood(Method::GET, oidc::LOGIN_PATH, StatusCode::SEE_OTHER).await;
        assert_eq!(
            lines(),
            [
                line(SIGN_IN, "not_enabled", 0),
                line(LIMITED, "auth", 0),
                line(SIGN_IN, "rate_limited", 0),
            ]
        );
        tokio::time::advance(REFUSAL_LOG_WINDOW).await;
        // Admitted, then refused. Each reason reports its own count since its
        // previous line: the other admitted clients, and every refusal.
        send(Method::GET, oidc::LOGIN_PATH, 0).await;
        send(Method::GET, oidc::LOGIN_PATH, 0).await;
        assert_eq!(
            lines(),
            [
                line(SIGN_IN, "not_enabled", u64::from(CLIENTS) - 1),
                line(LIMITED, "auth", per_window - 1),
                line(SIGN_IN, "rate_limited", per_window - 1),
            ]
        );
    }
}

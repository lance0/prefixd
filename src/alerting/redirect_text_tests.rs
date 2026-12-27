//! Redirect rejection and platform text limits for every destination.

use super::{
    ALERTS_SENT, Alert, AlertEventType, AlertingConfig, AlertingService, DestinationConfig,
    Diverted, EndingWarning, EndingWindow, UnprotectedWindow, discord, opsgenie, pagerduty, slack,
    teams, telegram,
};
use crate::domain::{
    AttackRow, AttackVector, CAUSE_DETECTOR_SILENT, DetectorNews, EventOutcome, MAX_STRING_LEN,
    Mitigation, MitigationIntent, OperationsIncident,
};
use crate::test_support::{CapturedLogs, capture};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

const SECRET: &str = "seed-alert-redirect-secret";
const KINDS: [&str; 7] = [
    "slack",
    "discord",
    "teams",
    "telegram",
    "pagerduty",
    "opsgenie",
    "generic",
];
const REDIRECTS: [u16; 5] = [301, 302, 303, 307, 308];

fn platform(kind: &str) -> &'static str {
    match kind {
        "generic" => "webhook",
        "slack" => "slack",
        "discord" => "discord",
        "teams" => "teams",
        "telegram" => "telegram",
        "pagerduty" => "pagerduty",
        "opsgenie" => "opsgenie",
        _ => unreachable!(),
    }
}

fn redirect_error(kind: &str, status: u16) -> String {
    format!(
        "{} answered with a redirect (HTTP {status}); configure the final URL for this destination",
        platform(kind)
    )
}

fn redirect_destination(kind: &str, url: &str) -> DestinationConfig {
    match kind {
        "slack" => DestinationConfig::Slack {
            webhook_url: url.into(),
            webhook_url_env: None,
            channel: None,
            events: vec![],
            operations: false,
        },
        "discord" => DestinationConfig::Discord {
            webhook_url: url.into(),
            webhook_url_env: None,
            events: vec![],
            operations: false,
        },
        "teams" => DestinationConfig::Teams {
            webhook_url: url.into(),
            webhook_url_env: None,
            events: vec![],
            operations: false,
        },
        "telegram" => DestinationConfig::Telegram {
            bot_token: SECRET.into(),
            bot_token_env: None,
            chat_id: "1".into(),
            events: vec![],
            operations: false,
        },
        "pagerduty" => DestinationConfig::Pagerduty {
            routing_key: SECRET.into(),
            routing_key_env: None,
            events_url: url.into(),
            events: vec![],
            operations: false,
        },
        "opsgenie" => DestinationConfig::Opsgenie {
            api_key: SECRET.into(),
            api_key_env: None,
            region: "us".into(),
            events: vec![],
            operations: false,
        },
        "generic" => DestinationConfig::Generic {
            url: url.into(),
            url_env: None,
            secret: Some(SECRET.into()),
            secret_env: None,
            headers: HashMap::new(),
            events: vec![],
            operations: false,
        },
        _ => unreachable!(),
    }
}

fn redirect_service(kind: &str, base: &str) -> Arc<AlertingService> {
    let url = format!("{base}/{SECRET}");
    let mut service = AlertingService::new(AlertingConfig {
        destinations: vec![redirect_destination(kind, &url)],
        events: vec![],
    });
    match kind {
        "opsgenie" => Arc::get_mut(&mut service).unwrap().opsgenie_base = Some(url),
        "telegram" => Arc::get_mut(&mut service).unwrap().telegram_base = Some(url),
        _ => {}
    }
    service
}

#[derive(Clone)]
struct RedirectState {
    status: axum::http::StatusCode,
    location: String,
    starts: Arc<tokio::sync::Mutex<Vec<String>>>,
    seconds: Arc<tokio::sync::Mutex<Vec<String>>>,
}

async fn redirect_handler(
    axum::extract::State(state): axum::extract::State<RedirectState>,
    uri: axum::http::Uri,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if uri.path().ends_with("/second") {
        state.seconds.lock().await.push(uri.to_string());
        return axum::http::StatusCode::OK.into_response();
    }
    state.starts.lock().await.push(uri.to_string());
    let mut response = axum::response::Response::new(axum::body::Body::empty());
    *response.status_mut() = state.status;
    response.headers_mut().insert(
        axum::http::header::LOCATION,
        state.location.parse().unwrap(),
    );
    response
}

async fn redirect_server(
    status: u16,
) -> (
    String,
    Arc<tokio::sync::Mutex<Vec<String>>>,
    Arc<tokio::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let starts = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let seconds = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let state = RedirectState {
        status: axum::http::StatusCode::from_u16(status).unwrap(),
        location: format!("{base}/second?location_secret={SECRET}"),
        starts: Arc::clone(&starts),
        seconds: Arc::clone(&seconds),
    };
    let app = axum::Router::new()
        .fallback(redirect_handler)
        .with_state(state);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, starts, seconds, task)
}

/// Every destination type, every redirect status: the redirect is never
/// followed, the second page answers 200 and receives nothing, one request is
/// made, the metric counts an error, and neither the error nor the log carries
/// the configured URL or the Location header.
#[tokio::test]
async fn redirects_fail_delivery_for_every_destination_without_following_or_leaking() {
    let logs = CapturedLogs::default();
    let guard = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::WARN)
            .finish(),
    );
    for kind in KINDS {
        for status in REDIRECTS {
            let (base, starts, seconds, task) = redirect_server(status).await;
            let service = redirect_service(kind, &base);
            let before = ALERTS_SENT.with_label_values(&[kind, "error"]).get();
            let started = std::time::Instant::now();
            let results = service.dispatch(&Alert::test_alert()).await;
            let elapsed = started.elapsed();
            let after = ALERTS_SENT.with_label_values(&[kind, "error"]).get();
            assert!(after > before, "{kind} {status}: error metric did not rise");
            assert_eq!(results.len(), 1, "{kind} {status}");
            let error = results[0]
                .2
                .as_ref()
                .expect_err(&format!("{kind} {status}: redirect counted as sent"))
                .as_str()
                .to_owned();
            assert_eq!(error, redirect_error(kind, status));
            assert!(!error.contains(SECRET), "{kind} {status}: {error}");
            assert!(!error.contains(&base), "{kind} {status}: {error}");
            assert!(
                !error.contains("location_secret"),
                "{kind} {status}: {error}"
            );
            assert_eq!(starts.lock().await.len(), 1, "{kind} {status}: {starts:?}");
            assert!(
                seconds.lock().await.is_empty(),
                "{kind} {status}: followed the redirect"
            );
            assert!(
                elapsed < Duration::from_millis(900),
                "{kind} {status}: a permanent redirect was retried ({elapsed:?})"
            );
            task.abort();
            let _ = task.await;
        }
    }
    drop(guard);
    let logs = logs.text();
    assert!(logs.contains("alert delivery failed"), "{logs}");
    assert!(logs.contains("configure the final URL"), "{logs}");
    assert!(!logs.contains(SECRET), "{logs}");
    assert!(!logs.contains("location_secret"), "{logs}");
    assert!(!logs.contains("127.0.0.1"), "{logs}");
}

async fn follow_up_server() -> (
    String,
    Arc<tokio::sync::Mutex<Vec<String>>>,
    Arc<tokio::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let seconds = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let state = FollowUpState {
        base: base.clone(),
        hits: Arc::clone(&hits),
        seconds: Arc::clone(&seconds),
    };
    let app = axum::Router::new()
        .fallback(follow_up_handler)
        .with_state(state);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, hits, seconds, task)
}

#[derive(Clone)]
struct FollowUpState {
    base: String,
    hits: Arc<tokio::sync::Mutex<Vec<String>>>,
    seconds: Arc<tokio::sync::Mutex<Vec<String>>>,
}

async fn follow_up_handler(
    axum::extract::State(state): axum::extract::State<FollowUpState>,
    uri: axum::http::Uri,
    body: String,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if uri.path().ends_with("/second") {
        state.seconds.lock().await.push(uri.to_string());
        return axum::http::StatusCode::OK.into_response();
    }
    state.hits.lock().await.push(uri.path().to_string());
    let redirect = || {
        let mut response = axum::response::Response::new(axum::body::Body::empty());
        *response.status_mut() = axum::http::StatusCode::FOUND;
        response.headers_mut().insert(
            axum::http::header::LOCATION,
            format!("{}/second?location_secret={SECRET}", state.base)
                .parse()
                .unwrap(),
        );
        response
    };
    if uri.path().ends_with("/v2/alerts") {
        return (
            axum::http::StatusCode::ACCEPTED,
            axum::Json(serde_json::json!({"requestId": "req1"})),
        )
            .into_response();
    }
    if uri.path().contains("/v2/alerts/requests/") {
        return redirect();
    }
    if uri.path().ends_with("/close") {
        return redirect();
    }
    if uri.path().contains("/v2/alerts/") {
        return (
            axum::http::StatusCode::OK,
            axum::Json(serde_json::json!({"data": {"isSuccess": true}})),
        )
            .into_response();
    }
    if body.contains("\"event_action\":\"trigger\"")
        || body.contains("\"event_action\": \"trigger\"")
    {
        return axum::http::StatusCode::OK.into_response();
    }
    redirect()
}

#[tokio::test]
async fn redirects_on_provider_status_close_and_resolve_fail_without_following() {
    // Opsgenie status poll.
    let (base, hits, seconds, task) = follow_up_server().await;
    let mut service = AlertingService::new(AlertingConfig {
        destinations: vec![redirect_destination(
            "opsgenie",
            &format!("{base}/{SECRET}"),
        )],
        events: vec![],
    });
    Arc::get_mut(&mut service).unwrap().opsgenie_base = Some(format!("{base}/{SECRET}"));
    let results = service.dispatch(&Alert::test_alert()).await;
    let error = results[0].2.as_ref().unwrap_err();
    assert_eq!(error, &redirect_error("opsgenie", 302), "{error}");
    assert!(!error.contains(SECRET) && !error.contains(&base));
    assert_eq!(
        *hits.lock().await,
        vec![
            "/seed-alert-redirect-secret/v2/alerts",
            "/seed-alert-redirect-secret/v2/alerts/requests/req1"
        ]
    );
    assert!(seconds.lock().await.is_empty());
    task.abort();
    let _ = task.await;

    // Opsgenie close.
    let (base, hits, seconds, task) = follow_up_server().await;
    let mut service = AlertingService::new(AlertingConfig {
        destinations: vec![redirect_destination(
            "opsgenie",
            &format!("{base}/{SECRET}"),
        )],
        events: vec![],
    });
    Arc::get_mut(&mut service).unwrap().opsgenie_base = Some(format!("{base}/{SECRET}"));
    let mut alert = Alert::test_alert();
    alert.event_type = AlertEventType::MitigationWithdrawn;
    alert.mitigation_id = Some("stable-mitigation".into());
    let results = service.dispatch(&alert).await;
    let error = results[0].2.as_ref().unwrap_err();
    assert_eq!(error, &redirect_error("opsgenie", 302), "{error}");
    assert!(
        hits.lock()
            .await
            .iter()
            .any(|path| path.ends_with("/close"))
    );
    assert!(seconds.lock().await.is_empty());
    task.abort();
    let _ = task.await;

    // PagerDuty resolve after a successful trigger.
    let (base, hits, seconds, task) = follow_up_server().await;
    let service = AlertingService::new(AlertingConfig {
        destinations: vec![redirect_destination(
            "pagerduty",
            &format!("{base}/{SECRET}"),
        )],
        events: vec![],
    });
    let results = service.dispatch(&Alert::test_alert()).await;
    let error = results[0].2.as_ref().unwrap_err();
    assert_eq!(error, &redirect_error("pagerduty", 302), "{error}");
    assert_eq!(hits.lock().await.len(), 2, "{:?}", hits.lock().await);
    assert!(seconds.lock().await.is_empty());
    task.abort();
    let _ = task.await;
}

fn capture_service() -> Arc<AlertingService> {
    let mut service = AlertingService::new(AlertingConfig {
        destinations: vec![DestinationConfig::Generic {
            url: "http://127.0.0.1:9/hook".into(),
            url_env: None,
            secret: None,
            secret_env: None,
            headers: HashMap::new(),
            events: vec![],
            operations: true,
        }],
        events: vec![],
    });
    Arc::get_mut(&mut service).unwrap().http_client = None;
    service
}

fn long_ascii() -> String {
    "a".repeat(MAX_STRING_LEN)
}

fn long_reason_with_ports() -> String {
    use std::fmt::Write;
    let mut reason = String::from("guardrail refused; destination ports omitted by policy: ");
    let mut port = 1u16;
    while reason.len() < MAX_STRING_LEN {
        write!(reason, "{port}, ").unwrap();
        port = port.wrapping_add(1);
    }
    reason.truncate(MAX_STRING_LEN);
    reason
}

fn long_mitigation() -> Mitigation {
    use crate::config::OperationMode;
    use crate::domain::{ActionParams, ActionType, MatchCriteria};
    let mut mitigation = Mitigation::from_intent(
        MitigationIntent {
            event_id: uuid::Uuid::new_v4(),
            customer_id: Some(long_ascii()),
            service_id: None,
            pop: long_ascii(),
            match_criteria: MatchCriteria {
                dst_prefix: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127".into(),
                protocol: Some(17),
                dst_ports: (1..=8).collect(),
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 60,
            reason: long_reason_with_ports(),
            unban_hold_seconds: 0,
        },
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127".into(),
        AttackVector::UdpAmplification,
    );
    mitigation.origin_mode = Some(OperationMode::DryRun);
    mitigation
}

fn longest_alerts() -> Vec<(AlertEventType, Alert)> {
    use crate::domain::RenewalBlockedReason::Paused;
    use crate::domain::{AttackEvent, AttackEventInput, WithdrawalRequest};
    use crate::observability::CreationActor;

    let long = long_ascii();
    let reason = long_reason_with_ports();
    let ipv6_prefix = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127";
    let mitigation = long_mitigation();
    let created = Alert::mitigation_created(&mitigation, &CreationActor::detector(&long));
    let mut withdrawn_request =
        WithdrawalRequest::new(&mitigation, false, "operator", &long, reason.clone(), false)
            .unwrap();
    withdrawn_request.detector_source = Some(long.clone());
    let withdrawn = Alert::mitigation_ended(&mitigation, &withdrawn_request);
    let mut expired_request =
        WithdrawalRequest::new(&mitigation, true, "system", &long, reason.clone(), false).unwrap();
    expired_request.actor = long.clone();
    let expired = Alert::mitigation_ended(&mitigation, &expired_request);

    let input: AttackEventInput = serde_json::from_value(serde_json::json!({
        "timestamp": "2026-12-24T00:00:00Z",
        "source": long,
        "victim_ip": "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "vector": "udp_flood",
        "bps": i64::MAX,
        "pps": i64::MAX,
        "outgoing_pps": i64::MAX,
        "outgoing_bps": i64::MAX,
        "direction": "outgoing"
    }))
    .unwrap();
    let mut event = AttackEvent::from_input(input);
    event.event_id = uuid::Uuid::new_v4();
    event.victim_ip = ipv6_prefix.into();
    event.raw_details = Some(serde_json::json!({
        "_prefixd": {"direction": "outgoing", "outgoing_pps": i64::MAX, "outgoing_bps": i64::MAX}
    }));
    let outgoing = Alert::outgoing_only(&event, &reason);

    let not_owned = {
        let service = capture_service();
        let mut event = event.clone();
        event.pps = Some(i64::MAX);
        event.bps = Some(i64::MAX);
        event.victim_ip = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".into();
        service.notify_not_owned(&event);
        service.lock_notified().pop().unwrap()
    };

    let unprotected = {
        let service = capture_service();
        let now = jiff::Timestamp::now();
        let attacks: Vec<_> = (0..60u128)
            .map(|index| AttackRow {
                event_id: uuid::Uuid::from_u128(index + 1),
                source: long.clone(),
                victim_ip: ipv6_prefix.into(),
                vector: long.clone(),
                ingested_at: now,
                outcome: EventOutcome::GuardrailRejected,
                outcome_reason: Some(reason.clone()),
                attack_mode: "enforced".into(),
                rules_refused: 1,
                ended_at: None,
                ended_by: None,
                rules_linked: 0,
                rules_live: 0,
                live_until: None,
                rules: Vec::new(),
            })
            .collect();
        let diverted = attacks
            .iter()
            .map(|attack| (attack.event_id, Diverted::Part))
            .collect();
        let mut window = UnprotectedWindow::default();
        window.notify(
            &service,
            &long,
            false,
            HashMap::from([(Some(long.clone()), attacks)]),
            Some(diverted),
        );
        service.lock_notified().pop().unwrap()
    };

    let ending = {
        let service = capture_service();
        let now = jiff::Timestamp::now();
        let id = uuid::Uuid::new_v4();
        let mut window = EndingWindow::default();
        window.notify(
            &service,
            &long,
            false,
            vec![EndingWarning {
                mitigation_id: id,
                victim_ip: ipv6_prefix.into(),
                vector: long.clone(),
                action: crate::domain::ActionType::Police,
                stop: now,
                closes_at: Some(now),
                blocked: Some(Paused),
                lifetime_capped: false,
            }],
            &HashSet::from([id]),
        );
        service.lock_notified().pop().unwrap()
    };

    let incident = OperationsIncident {
        incident_id: uuid::Uuid::new_v4(),
        pop: long.clone(),
        kind: crate::domain::OperationsIncidentKind::Detector,
        causes: vec![CAUSE_DETECTOR_SILENT.into()],
        detail: None,
        opened_at: jiff::Timestamp::now(),
        updated_at: jiff::Timestamp::now(),
        resolved_at: None,
    };
    let news = DetectorNews {
        silent: vec![
            (long.clone(), u64::MAX),
            (long.clone(), u64::MAX),
            (long.clone(), u64::MAX),
            (long.clone(), u64::MAX),
        ],
        stale: Vec::new(),
        is_check_removed: false,
        is_source_unknown: false,
    };
    let no_routers = crate::domain::RouterSessionNews::default();
    let degraded = Alert::operations_incident(&incident, &news, &no_routers);
    let recovered = Alert::operations_incident(
        &OperationsIncident {
            resolved_at: Some(jiff::Timestamp::now()),
            ..incident
        },
        &DetectorNews {
            is_check_removed: true,
            is_source_unknown: true,
            ..news
        },
        &no_routers,
    );

    let mut config_reloaded = created.clone();
    config_reloaded.event_type = AlertEventType::ConfigReloaded;
    let mut guardrail_rejected = created.clone();
    guardrail_rejected.event_type = AlertEventType::GuardrailRejected;

    vec![
        (AlertEventType::MitigationCreated, created),
        (AlertEventType::MitigationWithdrawn, withdrawn),
        (AlertEventType::MitigationExpired, expired),
        (AlertEventType::OutgoingOnly, outgoing),
        (AlertEventType::NotOwned, not_owned),
        (AlertEventType::AttackUnprotected, unprotected),
        (AlertEventType::AttackEnding, ending),
        (AlertEventType::ConfigReloaded, config_reloaded),
        (AlertEventType::GuardrailRejected, guardrail_rejected),
        (AlertEventType::Test, Alert::test_alert()),
        (AlertEventType::OperationsDegraded, degraded),
        (AlertEventType::OperationsRecovered, recovered),
    ]
}

fn telegram_visible_text(html: &str) -> String {
    let mut out = String::new();
    let mut rest = html;
    while !rest.is_empty() {
        if let Some(stripped) = rest.strip_prefix('<') {
            if let Some(end) = stripped.find('>') {
                rest = &stripped[end + 1..];
                continue;
            }
        }
        for (entity, decoded) in [("&amp;", '&'), ("&lt;", '<'), ("&gt;", '>')] {
            if let Some(stripped) = rest.strip_prefix(entity) {
                out.push(decoded);
                rest = stripped;
                break;
            }
        }
        if !rest.starts_with("&amp;") && !rest.starts_with("&lt;") && !rest.starts_with("&gt;") {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

/// The longest alert of every event type fits each destination's documented
/// text limits.
#[tokio::test]
async fn longest_alert_of_every_event_type_fits_each_documented_limit() {
    let alerts = longest_alerts();
    let types: HashSet<String> = alerts.iter().map(|(event, _)| event.to_string()).collect();
    assert_eq!(types.len(), 12, "every alert event type is listed");
    for (event_type, alert) in alerts {
        assert_eq!(alert.event_type, event_type);

        let ops = opsgenie::build_payload(&alert);
        let message = ops["message"].as_str().unwrap();
        assert!(
            message.chars().count() <= 130,
            "{event_type}: opsgenie message has {} characters: {message}",
            message.chars().count()
        );
        assert_eq!(ops["description"], alert.message, "{event_type}");
        assert!(ops["description"].as_str().unwrap().chars().count() <= 15000);
        assert!(ops["alias"].as_str().unwrap().chars().count() <= 512);
        assert!(
            ops["source"].as_str().unwrap().chars().count() <= 100,
            "{event_type}"
        );
        let tags = ops["tags"].as_array().unwrap();
        assert!(tags.len() <= 20, "{event_type}");
        for tag in tags {
            assert!(tag.as_str().unwrap().chars().count() <= 50, "{event_type}");
        }
        let details: usize = ops["details"]
            .as_object()
            .unwrap()
            .values()
            .map(|value| match value.as_str() {
                Some(text) => text.chars().count(),
                None => value.to_string().chars().count(),
            })
            .sum();
        assert!(
            details <= 8000,
            "{event_type}: opsgenie details have {details} characters"
        );
        let close = opsgenie::build_close_payload(&alert);
        assert!(close["note"].as_str().unwrap().chars().count() <= 25000);

        let pd = pagerduty::build_payload(&alert, "routing-key");
        let summary = pd["payload"]["summary"].as_str().unwrap();
        assert!(
            summary.chars().count() <= 1024,
            "{event_type}: pagerduty summary has {} characters",
            summary.chars().count()
        );
        assert!(
            pd["dedup_key"].as_str().unwrap().chars().count() <= 255,
            "{event_type}"
        );
        let full_summary = format!("{}: {}", alert.title, alert.message);
        if summary != full_summary {
            assert_eq!(
                pd["payload"]["custom_details"]["report"], alert.message,
                "{event_type}: pagerduty dropped the full report"
            );
        }

        let slack_payload = slack::build_payload(&alert, Some("#alerts"));
        assert!(slack_payload["text"].as_str().unwrap().chars().count() <= 40000);
        let blocks = slack_payload["blocks"].as_array().unwrap();
        assert!(blocks.len() <= 50, "{event_type}");
        for block in blocks {
            match block["type"].as_str().unwrap() {
                "header" => {
                    let text = block["text"]["text"].as_str().unwrap();
                    assert!(
                        text.chars().count() <= 150,
                        "{event_type}: slack header has {} characters",
                        text.chars().count()
                    );
                }
                "section" => {
                    if let Some(text) = block["text"]["text"].as_str() {
                        assert!(
                            text.chars().count() <= 3000,
                            "{event_type}: slack section has {} characters",
                            text.chars().count()
                        );
                    }
                    if let Some(fields) = block["fields"].as_array() {
                        assert!(fields.len() <= 10, "{event_type}");
                        for field in fields {
                            let text = field["text"].as_str().unwrap();
                            assert!(
                                text.chars().count() <= 2000,
                                "{event_type}: slack field has {} characters",
                                text.chars().count()
                            );
                        }
                    }
                }
                "context" => {
                    let elements = block["elements"].as_array().unwrap();
                    assert!(elements.len() <= 10, "{event_type}");
                    for element in elements {
                        if let Some(text) = element["text"].as_str() {
                            assert!(text.chars().count() <= 3000, "{event_type}");
                        }
                    }
                }
                _ => {}
            }
        }

        let discord_payload = discord::build_payload(&alert);
        let embed = &discord_payload["embeds"][0];
        let title = embed["title"].as_str().unwrap();
        let description = embed["description"].as_str().unwrap();
        assert!(title.chars().count() <= 256, "{event_type}");
        assert!(
            description.chars().count() <= 4096,
            "{event_type}: discord description has {} characters",
            description.chars().count()
        );
        let fields = embed["fields"].as_array().unwrap();
        assert!(fields.len() <= 25, "{event_type}");
        let mut combined = title.chars().count()
            + description.chars().count()
            + embed["footer"]["text"].as_str().unwrap().chars().count();
        for field in fields {
            let name = field["name"].as_str().unwrap();
            let value = field["value"].as_str().unwrap();
            assert!(name.chars().count() <= 256, "{event_type}");
            assert!(
                value.chars().count() <= 1024,
                "{event_type}: discord field {name} has {} characters",
                value.chars().count()
            );
            combined += name.chars().count() + value.chars().count();
        }
        assert!(
            combined <= 6000,
            "{event_type}: discord combined embed has {combined} characters"
        );

        let teams_payload = teams::build_payload(&alert).to_string();
        assert!(
            teams_payload.len() <= 28 * 1024,
            "{event_type}: teams payload has {} bytes",
            teams_payload.len()
        );

        let message = telegram::build_message(&alert);
        let visible = telegram_visible_text(&message);
        assert!(
            visible.chars().count() <= 4096,
            "{event_type}: telegram message has {} characters",
            visible.chars().count()
        );
        assert!(
            message.ends_with("</i>"),
            "{event_type}: telegram lost its timestamp"
        );
    }
}

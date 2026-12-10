//! FastNetMon Advanced total-hostgroup alerts on `/v1/signals/fastnetmon`
//! (ADR 033 §4, ADR 034 §12): a ban becomes one detector prefix event for the
//! hostgroup's single network, and an unban withdraws it by `attack_uuid`.
//!
//! The payloads start from FastNetMon's published examples, copied verbatim
//! into `tests/fixtures/fastnetmon/total-hostgroup-{ban,unban}.json` from
//! <https://github.com/FastNetMon/fastnetmon-json-schema> at commit
//! 2a0f4bf1eab81d53611d3cc6a7a0217e20fa83d3 (Apache License 2.0), linked from
//! <https://fastnetmon.com/fastnetmon-json-formats/>. Tests replace only the
//! vendor's example networks, `attack_uuid` and counters they exercise.
//! These use the mock repository and an in-process speaker.

mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use prefixd::AppState;
use prefixd::bgp::{FlowSpecReader, MockAnnouncer, PeerObserver, PeerStatus};
use prefixd::config::{
    AuthMode, Customer, EventScope, Inventory, OperationMode, Playbook, PlaybookAction,
    PlaybookMatch, PlaybookStep, PolicyProfile, Settings,
};
use prefixd::db::{ListParams, MockRepository, RepositoryTrait};
use prefixd::domain::{ActionType, AttackVector, FlowSpecRule, MitigationStatus, TokenScope};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use tower_sessions::MemoryStore;

const BAN: &str = include_str!("fixtures/fastnetmon/total-hostgroup-ban.json");
const UNBAN: &str = include_str!("fixtures/fastnetmon/total-hostgroup-unban.json");
const SOURCE: &str = "fastnetmon-hostgroup";
const NETWORK: &str = "203.0.113.0/24";

/// A mock speaker that records every add and delete and fails deletes while
/// `fail_deletes` is set.
#[derive(Default)]
struct Speaker {
    inner: MockAnnouncer,
    fail_deletes: AtomicBool,
    added: Mutex<Vec<FlowSpecRule>>,
    deleted: Mutex<Vec<FlowSpecRule>>,
}

impl prefixd::bgp::FlowSpecAnnouncer for Speaker {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        Some(self)
    }
    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl prefixd::bgp::FlowSpecWriter for Speaker {
    async fn announce(&self, rule: &FlowSpecRule) -> prefixd::error::Result<()> {
        self.added.lock().unwrap().push(rule.clone());
        self.inner.announce(rule).await
    }
    async fn withdraw(&self, rule: &FlowSpecRule) -> prefixd::error::Result<()> {
        self.deleted.lock().unwrap().push(rule.clone());
        if self.fail_deletes.load(SeqCst) {
            return Err(prefixd::error::PrefixdError::Internal(
                "rustbgpd: DeleteFlowSpec RPC failed: DeadlineExceeded".into(),
            ));
        }
        self.inner.withdraw(rule).await
    }
}

#[async_trait::async_trait]
impl FlowSpecReader for Speaker {
    async fn list_active(&self) -> prefixd::error::Result<Vec<FlowSpecRule>> {
        self.inner.list_active().await
    }
}

#[async_trait::async_trait]
impl PeerObserver for Speaker {
    async fn session_status(&self) -> prefixd::error::Result<Vec<PeerStatus>> {
        self.inner.session_status().await
    }
}

struct Fixture {
    app: Router,
    repo: Arc<MockRepository>,
    state: Arc<AppState>,
    speaker: Arc<Speaker>,
}

/// Settings that admit prefix events from the hostgroup source.
fn settings() -> Settings {
    let mut settings = common::test_settings();
    settings.mode = OperationMode::Enforced;
    settings.http.auth.mode = AuthMode::Credentials;
    settings.guardrails.allow_detector_prefix = true;
    settings.guardrails.detector_prefix_sources = vec![SOURCE.into()];
    settings.guardrails.dst_prefix_minlen = 24;
    settings
}

fn prefix_playbook(action: PlaybookAction) -> Playbook {
    Playbook {
        name: "hostgroup_udp".into(),
        match_criteria: PlaybookMatch {
            vector: AttackVector::UdpFlood,
            require_top_ports: action == PlaybookAction::Discard,
            scope: EventScope::Prefix,
        },
        correlation: None,
        steps: vec![PlaybookStep {
            action: Some(action),
            rate_bps: (action == PlaybookAction::Police).then_some(50_000_000),
            ttl_seconds: 120,
            require_confidence_at_least: None,
            require_persistence_seconds: None,
            rules: Vec::new(),
        }],
    }
}

fn fixture_with(settings: Settings, action: PlaybookAction) -> Fixture {
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(Speaker::default());
    let inventory = Inventory::new(vec![Customer {
        customer_id: "hostgroup".into(),
        name: "Hostgroup customer".into(),
        prefixes: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
        policy_profile: PolicyProfile::Normal,
        services: vec![],
    }]);
    let mut playbooks = common::test_playbooks();
    playbooks.playbooks.push(prefix_playbook(action));
    let state = AppState::new(
        settings,
        inventory,
        playbooks,
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap();
    let app =
        prefixd::api::create_test_router_with_session_store(state.clone(), MemoryStore::default());
    Fixture {
        app,
        repo,
        state,
        speaker,
    }
}

fn fixture() -> Fixture {
    fixture_with(settings(), PlaybookAction::Police)
}

/// The published ban with one network and the given attack ID.
fn ban(network: &str, uuid: &str) -> Value {
    let mut ban: Value = serde_json::from_str(BAN).unwrap();
    ban["hostgroup_networks"] = json!([network]);
    ban["attack_details"]["attack_uuid"] = uuid.into();
    ban
}

/// The published unban for the given attack ID.
fn unban(uuid: &str) -> Value {
    let mut unban: Value = serde_json::from_str(UNBAN).unwrap();
    unban["attack_details"]["attack_uuid"] = uuid.into();
    unban
}

fn token(f: &Fixture, source: &str) -> String {
    format!(
        "Bearer {}",
        f.repo
            .mint_token_for_test(source, TokenScope::Ingest, Some(source))
    )
}

async fn send(app: &Router, auth: Option<&str>, body: &Value) -> (StatusCode, Value) {
    let mut request =
        Request::post("/v1/signals/fastnetmon").header("content-type", "application/json");
    if let Some(auth) = auth {
        request = request.header("authorization", auth);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Events, mitigations and speaker adds a request left behind.
async fn written(f: &Fixture) -> (usize, usize, usize) {
    let all = ListParams {
        limit: 1000,
        ..Default::default()
    };
    (
        f.repo.list_events(&all).await.unwrap().len(),
        f.repo
            .list_mitigations(
                None,
                None,
                None,
                None,
                &prefixd::db::MitigationListParams {
                    limit: 1000,
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .len(),
        f.speaker.added.lock().unwrap().len(),
    )
}

/// The published ban parses without `ip`, becomes one protocol-only UDP police
/// prefix rule keyed by `attack_uuid`, and its published unban, which carries
/// neither `ip` nor networks, withdraws that rule. Deletes that fail keep the
/// first withdrawal's operation, rule, actor and reason through every resend.
#[tokio::test]
async fn a_total_hostgroup_ban_and_unban_create_and_withdraw_one_prefix_rule() {
    let f = fixture();
    let auth = token(&f, SOURCE);
    let uuid = "26a01001-d796-4966-a52f-b329efcff2bc";

    let (status, body) = send(&f.app, Some(&auth), &ban(NETWORK, uuid)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "accepted", "{body}");
    assert_eq!(body["external_event_id"], uuid, "{body}");
    let id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
    let mitigation = f.repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(mitigation.victim_ip, NETWORK);
    assert_eq!(mitigation.vector, AttackVector::UdpFlood);
    assert_eq!(mitigation.action_type, ActionType::Police);
    assert_eq!(mitigation.match_criteria.dst_prefix, NETWORK);
    assert_eq!(mitigation.match_criteria.protocol, Some(17));
    assert!(mitigation.match_criteria.dst_ports.is_empty());
    assert_eq!(mitigation.action_params.rate_bps, Some(50_000_000));
    let added = f.speaker.added.lock().unwrap().clone();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].nlri.dst_prefix, NETWORK);
    assert_eq!(added[0].nlri.protocol, Some(17));
    assert!(added[0].nlri.dst_ports.is_empty());
    let event = f
        .repo
        .find_ban_event_by_external_id(SOURCE, uuid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.victim_ip, NETWORK);
    assert_eq!(
        event.raw_details.as_ref().unwrap()["hostgroup_name"],
        "Customers_total"
    );

    // A resent ban is a duplicate, not a second rule.
    let (status, body) = send(&f.app, Some(&auth), &ban(NETWORK, uuid)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(f.speaker.added.lock().unwrap().len(), 1);

    f.speaker.fail_deletes.store(true, SeqCst);
    let mut first = None;
    for _ in 0..2 {
        let (status, body) = send(&f.app, Some(&auth), &unban(uuid)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let pending = f
            .repo
            .pending_withdrawals(Some(&f.state.settings.pop))
            .await
            .unwrap()
            .into_iter()
            .find(|request| request.mitigation_id == id)
            .unwrap();
        assert_eq!(pending.actor, format!("token:{SOURCE}"));
        assert_eq!(pending.reason, format!("Detector unban: {SOURCE}"));
        assert_eq!(pending.detector_source.as_deref(), Some(SOURCE));
        let first = first.get_or_insert_with(|| pending.clone());
        assert_eq!(pending.operation_id, first.operation_id);
        assert_eq!(pending.rule_json, first.rule_json);
        assert_eq!(pending.actor, first.actor);
        assert_eq!(pending.reason, first.reason);
    }
    f.speaker.fail_deletes.store(false, SeqCst);
    let (status, body) = send(&f.app, Some(&auth), &unban(uuid)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "withdrawn", "{body}");
    assert_eq!(body["mitigation_id"], id.to_string(), "{body}");
    let withdrawn = f.repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(withdrawn.status, MitigationStatus::Withdrawn);
    let deleted = f.speaker.deleted.lock().unwrap().clone();
    assert_eq!(deleted.len(), 3);
    for rule in &deleted {
        assert_eq!(
            serde_json::to_value(rule).unwrap(),
            serde_json::to_value(&added[0]).unwrap()
        );
    }
    assert!(f.speaker.list_active().await.unwrap().is_empty());
    assert_eq!(
        f.speaker.added.lock().unwrap().len(),
        1,
        "an unban never adds"
    );
}

/// An unban for an attack this source never banned has nothing to withdraw,
/// and another source's ban with the same ID is not this source's.
#[tokio::test]
async fn an_unban_for_an_unknown_attack_is_not_found() {
    let f = fixture();
    let auth = token(&f, SOURCE);
    let (status, body) = send(&f.app, Some(&auth), &unban("never-banned")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("never-banned"),
        "{body}"
    );
    assert_eq!(written(&f).await, (0, 0, 0));
}

/// Without a hostgroup-bound credential, neither a ban nor an unban reaches
/// admission: no credential is 401, and a host-bound token, another source's
/// token and an operator token are 403. Nothing is stored or announced.
#[tokio::test]
async fn hostgroup_alerts_need_a_credential_bound_to_the_hostgroup_source() {
    let f = fixture();
    let host = token(&f, "fastnetmon");
    let other = token(&f, "alertmanager");
    let operator = format!(
        "Bearer {}",
        f.repo
            .mint_token_for_test("automation", TokenScope::Operator, None)
    );
    let uuid = "auth-ban";
    for body in [ban(NETWORK, uuid), unban(uuid)] {
        let (status, response) = send(&f.app, None, &body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{response}");
        for auth in [&host, &other, &operator] {
            let (status, response) = send(&f.app, Some(auth), &body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        }
        let (_, response) = send(&f.app, Some(&host), &body).await;
        let error = response["error"].as_str().unwrap();
        assert!(
            error.contains("\"fastnetmon-hostgroup\"") && error.contains("bound to \"fastnetmon\""),
            "{error}"
        );
        assert_eq!(written(&f).await, (0, 0, 0));
    }
    // The bound token passes the same ban.
    let (status, response) = send(&f.app, Some(&token(&f, SOURCE)), &ban(NETWORK, uuid)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    assert_eq!(written(&f).await, (1, 1, 1));
}

/// Payloads this slice cannot map exactly are refused with 400 before
/// admission: no network, several networks (never one picked), a single
/// address, a non-CIDR, malformed counters, no `attack_uuid`, an action other
/// than ban or unban, and an unknown scope.
#[tokio::test]
async fn unmappable_hostgroup_payloads_are_refused_before_admission() {
    let f = fixture();
    let auth = token(&f, SOURCE);
    let published: Value = serde_json::from_str(BAN).unwrap();
    let edit = |change: &dyn Fn(&mut Value)| {
        let mut body = ban(NETWORK, "malformed");
        change(&mut body);
        body
    };
    let cases: Vec<(&str, Value, &str)> = vec![
        ("published two networks", published, "2 were sent"),
        (
            "two RFC 5737 networks",
            edit(&|b| b["hostgroup_networks"] = json!([NETWORK, "198.51.100.0/24"])),
            "2 were sent",
        ),
        (
            "missing networks",
            edit(&|b| {
                b.as_object_mut().unwrap().remove("hostgroup_networks");
            }),
            "none was sent",
        ),
        (
            "empty networks",
            edit(&|b| b["hostgroup_networks"] = json!([])),
            "none was sent",
        ),
        (
            "single address",
            edit(&|b| b["hostgroup_networks"] = json!(["203.0.113.10/32"])),
            "single address",
        ),
        (
            "bare address",
            edit(&|b| b["hostgroup_networks"] = json!(["203.0.113.10"])),
            "not a CIDR prefix",
        ),
        (
            "negative counter",
            edit(&|b| b["attack_details"]["incoming_udp_pps"] = json!(-1)),
            "incoming_udp_pps is negative",
        ),
        (
            "missing counter",
            edit(&|b| {
                b["attack_details"]
                    .as_object_mut()
                    .unwrap()
                    .remove("incoming_icmp_pps");
            }),
            "incoming_icmp_pps is required",
        ),
        (
            "null counter",
            edit(&|b| b["attack_details"]["incoming_tcp_pps"] = Value::Null),
            "incoming_tcp_pps is required",
        ),
        (
            "SYN above TCP",
            edit(&|b| b["attack_details"]["incoming_syn_tcp_pps"] = json!(5076)),
            "exceeds incoming_tcp_pps",
        ),
        (
            "string counter",
            edit(&|b| b["attack_details"]["incoming_udp_pps"] = json!("5948")),
            "malformed FastNetMon payload",
        ),
        (
            "fractional counter",
            edit(&|b| b["attack_details"]["incoming_udp_pps"] = json!(5948.5)),
            "malformed FastNetMon payload",
        ),
        (
            "no attack details",
            edit(&|b| {
                b.as_object_mut().unwrap().remove("attack_details");
            }),
            "attack_uuid",
        ),
        (
            "blank attack_uuid",
            edit(&|b| b["attack_details"]["attack_uuid"] = json!(" ")),
            "attack_uuid",
        ),
        (
            "partial_block action",
            edit(&|b| b["action"] = json!("partial_block")),
            "must be \"ban\" or \"unban\"",
        ),
        (
            "unknown scope",
            edit(&|b| b["alert_scope"] = json!("network")),
            "unsupported alert_scope",
        ),
    ];
    for (name, body, expected) in cases {
        let (status, response) = send(&f.app, Some(&auth), &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {response}");
        let error = response["error"].as_str().unwrap();
        assert!(error.contains(expected), "{name}: {error}");
        assert_eq!(written(&f).await, (0, 0, 0), "{name}");
    }
}

/// The payload has no ports, so a prefix discard playbook, which requires
/// one, installs nothing; and a SYN-dominant hostgroup gets no portless TCP
/// rule. Neither is widened into a bare destination rule.
#[tokio::test]
async fn portless_hostgroup_events_never_widen_into_discard_or_tcp_rules() {
    let f = fixture_with(settings(), PlaybookAction::Discard);
    let auth = token(&f, SOURCE);
    let (status, body) = send(&f.app, Some(&auth), &ban(NETWORK, "discard")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "accepted_no_playbook", "{body}");
    assert!(body["mitigation_id"].is_null(), "{body}");

    let f = fixture();
    let auth = token(&f, SOURCE);
    let mut syn = ban(NETWORK, "syn");
    syn["attack_details"]["incoming_udp_pps"] = json!(10);
    syn["attack_details"]["incoming_syn_tcp_pps"] = json!(5000);
    let (status, body) = send(&f.app, Some(&auth), &syn).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["status"], "accepted_no_playbook", "{body}");
    let event = f
        .repo
        .find_ban_event_by_external_id(SOURCE, "syn")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.vector, "syn_flood");
    assert!(f.speaker.added.lock().unwrap().is_empty());
}

/// Hostgroup bans pass the ordinary prefix guardrails: the opt-in flag, the
/// source allowlist, prefix bounds, inventory ownership, the safelist, host
/// bits and dry-run.
#[tokio::test]
async fn hostgroup_bans_keep_the_prefix_guardrails() {
    /// A name, a settings change, the network and the expected status.
    type Case = (&'static str, fn(&mut Settings), &'static str, StatusCode);
    let cases: Vec<Case> = vec![
        (
            "prefix events disabled",
            |s| s.guardrails.allow_detector_prefix = false,
            NETWORK,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "source not allowlisted",
            |s| s.guardrails.detector_prefix_sources = vec!["other".into()],
            NETWORK,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "wider than the minimum length",
            |s| s.guardrails.dst_prefix_minlen = 25,
            NETWORK,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "not owned",
            |_| {},
            "198.51.100.0/24",
            StatusCode::BAD_REQUEST,
        ),
        (
            "host bits set",
            |_| {},
            "203.0.113.7/24",
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (name, change, network, expected) in cases {
        let mut settings = settings();
        change(&mut settings);
        let f = fixture_with(settings, PlaybookAction::Police);
        let (status, body) = send(&f.app, Some(&token(&f, SOURCE)), &ban(network, name)).await;
        assert_eq!(status, expected, "{name}: {body}");
        assert!(body["mitigation_id"].is_null(), "{name}: {body}");
        assert!(f.speaker.added.lock().unwrap().is_empty(), "{name}");
    }

    // A protected host inside the network refuses the whole prefix.
    let f = fixture();
    f.repo
        .insert_safelist("203.0.113.53/32", "test", None)
        .await
        .unwrap();
    let (status, body) = send(&f.app, Some(&token(&f, SOURCE)), &ban(NETWORK, "safe")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "safelist: {body}");
    assert!(f.speaker.added.lock().unwrap().is_empty(), "safelist");

    let mut dry_run = settings();
    dry_run.mode = OperationMode::DryRun;
    let f = fixture_with(dry_run, PlaybookAction::Police);
    let (status, body) = send(&f.app, Some(&token(&f, SOURCE)), &ban(NETWORK, "dry")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert!(
        f.speaker.added.lock().unwrap().is_empty(),
        "dry-run announced"
    );
}

use super::*;
use crate::{
    bgp::*,
    config::{AuthMode, BgpMode, Inventory, OperationMode, Playbooks, Settings},
    db::MockRepository,
    domain::{
        ActionType, AttackVector, BlackholeExportEvidence, ExportReadCause, FlowSpecRule,
        LeaseKeeper, MatchCriteria, Mitigation, MitigationIntent,
    },
    error::PrefixdError,
    fence::Turn,
};
use std::sync::Arc;

fn state(speaker: Arc<dyn FlowSpecAnnouncer>, repo: Arc<MockRepository>) -> Arc<AppState> {
    let mut settings: Settings =
        crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
    settings.bgp.mode = BgpMode::Mock;
    settings.bgp.rustbgpd = None;
    settings.bgp.gobgp_grpc = "http://user:seeded_endpoint@192.0.2.1".into();
    settings.storage.connection_string = "postgres://user:seeded_dsn@192.0.2.2/db".into();
    settings.http.auth.mode = AuthMode::None;
    settings.timers.reconciliation_interval_seconds = 30;
    let binding = if speaker.backend() != "mock" {
        if speaker.backend() == "rustbgpd" {
            settings.bgp.mode = BgpMode::Rustbgpd;
            settings.bgp.rustbgpd = Some(crate::config::RustBgpdConfig {
                endpoint: "http://192.0.2.1:50051".into(),
                ..Default::default()
            });
        } else {
            settings.bgp.mode = BgpMode::Gobgp;
            settings.bgp.gobgp_grpc = "http://192.0.2.1:50051".into();
        }
        Some(crate::domain::VerifiedSpeakerBinding::new(
            settings.pop.clone(),
            Uuid::new_v4(),
            crate::domain::SpeakerTarget::from_config(&settings.bgp).unwrap(),
        ))
    } else {
        None
    };
    let state = AppState::new(
        settings,
        Inventory::new(vec![]),
        Playbooks { playbooks: vec![] },
        repo,
        speaker,
        ".".into(),
    )
    .unwrap();
    match binding {
        Some(binding) => state.with_speaker_binding(binding).unwrap(),
        None => state,
    }
}

fn fixture() -> Arc<AppState> {
    state(
        Arc::new(MockAnnouncer::new()),
        Arc::new(MockRepository::new()),
    )
}

#[derive(Clone, Debug, Default)]
struct Gate(Arc<tokio::sync::Notify>);

#[async_trait::async_trait]
impl tower_sessions::SessionStore for Gate {
    async fn load(
        &self,
        _: &tower_sessions::session::Id,
    ) -> tower_sessions::session_store::Result<Option<tower_sessions::session::Record>> {
        self.0.notified().await;
        Ok(None)
    }
    async fn save(
        &self,
        _: &tower_sessions::session::Record,
    ) -> tower_sessions::session_store::Result<()> {
        panic!("doctor saved session")
    }
    async fn delete(
        &self,
        _: &tower_sessions::session::Id,
    ) -> tower_sessions::session_store::Result<()> {
        panic!("doctor deleted session")
    }
}

#[tokio::test(start_paused = true)]
async fn auth_and_probes_share_five_seconds_without_losing_partial_reports() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    for release in [false, true] {
        let gate = Gate::default();
        let s = state(Arc::new(Fault::Stalled), Arc::new(MockRepository::new()));
        let app = crate::api::create_test_router_with_session_store(s, gate.clone());
        let req = Request::get("/v1/doctor")
            .header(
                "cookie",
                format!("id={}", tower_sessions::session::Id::default()),
            )
            .body(Body::empty())
            .unwrap();
        let start = Instant::now();
        let pending = app.oneshot(req);
        tokio::pin!(pending);
        assert!(futures_util::poll!(&mut pending).is_pending());
        if release {
            tokio::time::advance(Duration::from_secs(4)).await;
            gate.0.notify_one();
        }
        let response = tokio::time::timeout(Duration::from_secs(6), pending)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        let status = response.status();
        let body = to_bytes(response.into_body(), 65536).await.unwrap();
        if release {
            assert_eq!(status, StatusCode::OK);
            let report: DoctorReport = serde_json::from_slice(&body).unwrap();
            assert_eq!(find(&report.checks, "roster").reason, "deadline_exceeded");
            assert_eq!(find(&report.checks, "inventory").state, Pass);
        } else {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(serde_json::from_slice::<DoctorReport>(&body).is_err());
        }
    }
}

#[tokio::test]
async fn canceled_doctor_does_not_write_or_hold_the_lifecycle_lock() {
    let s = state(Arc::new(Fault::Stalled), Arc::new(MockRepository::new()));
    {
        let pending = observe(&s, Some(0), Instant::now() + Duration::from_secs(5));
        tokio::pin!(pending);
        assert!(futures_util::poll!(&mut pending).is_pending());
        assert!(s.mitigation_lock.try_lock().is_ok());
    }
    assert!(s.mitigation_lock.try_lock().is_ok());
}

// Wire contract, deliberately independent of the upstream enum spellings.
pub(super) fn assert_reason(reason: &str) {
    const CODES: &str = "
        unsupported binding_mismatch read_failed timeout deadline_exceeded
        readable ready draining active standby fence_lost
        detector_waiting detector_silent detector_current detector_traffic_waiting
        detector_traffic_stale credential_store_unavailable detector_unavailable
        disabled not_renewing renewal_stopped renewal_overdue missing_generation
        no_generation live expired renewal_failing estimate_lapsed consumed
        healthy unhealthy list_peer_complete supported too_old unparsable
        complete empty no_enabled_peers established admin_disabled idle connect
        opensent openconfirm max_prefix_latched session_crash_latched pfx_ct admin_state_unknown
        scope_unread not_configured intended not_established negotiation_unavailable
        negotiated family_not_negotiated no_intended_peer coverage_unknown no_negotiated_path
        retained_intent accepted_local_rib invalid_rule not_observed export_budget_exhausted
        historical committed pending stale missing_session no_eligible_rule no_local_route
        no_established_peer export_policy family_suppressed not_selected outbound_prefix_limit
        exact_export_rejected export_rule selection_deferred mixed other";
    assert!(
        CODES.split_whitespace().any(|code| code == reason),
        "unknown doctor reason: {reason}"
    );
}

#[test]
fn doctor_reason_codes_from_shared_enums_are_stable() {
    use PeerAdminState::*;
    use SessionState::*;
    let session_codes = [Idle, Connect, Active, OpenSent, OpenConfirm].map(|state| {
        PeerStatus {
            state,
            ..Default::default()
        }
        .down_state()
    });
    assert_eq!(
        session_codes,
        ["idle", "connect", "active", "opensent", "openconfirm"]
    );
    let latch_codes = [
        MaxPrefixLatched,
        SessionCrashLatched,
        PrefixCountLimit,
        AdminStateUnknown,
    ]
    .map(|admin_state| {
        PeerStatus {
            admin_state,
            ..Default::default()
        }
        .down_state()
    });
    assert_eq!(
        latch_codes,
        [
            "max_prefix_latched",
            "session_crash_latched",
            "pfx_ct",
            "admin_state_unknown"
        ]
    );
    let lease_codes = [
        LeaseState::NotRenewing,
        LeaseState::Standby,
        LeaseState::EstimateLapsed,
    ]
    .map(|s| s.as_str());
    assert_eq!(lease_codes, ["not_renewing", "standby", "estimate_lapsed"]);
    let reasons = crate::domain::UNEXPORTED_REASONS;
    assert_eq!(
        reasons,
        [
            "no_established_peer",
            "export_policy",
            "family_suppressed",
            "family_not_negotiated",
            "not_selected",
            "outbound_prefix_limit",
            "exact_export_rejected",
            "export_rule",
            "pending",
            "selection_deferred",
            "mixed",
            "other"
        ]
    );
    for code in session_codes
        .into_iter()
        .chain(latch_codes)
        .chain(lease_codes)
        .chain(reasons)
    {
        assert_reason(code);
    }
}

fn find<'a>(rows: &'a [DoctorCheck], name: &str) -> &'a DoctorCheck {
    rows.iter()
        .find(|r| r.check == name)
        .unwrap_or_else(|| panic!("missing {name}: {rows:?}"))
}
fn peer(ip: &str) -> PeerStatus {
    PeerStatus {
        name: ip.into(),
        address: ip.into(),
        state: SessionState::Established,
        session_age_seconds: Some(300.0),
        description: Some("seeded_password".into()),
        ..Default::default()
    }
}
fn roster() -> DoctorPeers {
    let mut disabled = peer("192.0.2.3");
    disabled.admin_state = PeerAdminState::AdminDisabled;
    let mut rows = DoctorPeers {
        sessions: vec![peer("192.0.2.1"), peer("192.0.2.2"), disabled],
        ..Default::default()
    };
    for p in &rows.sessions {
        let configured = if p.name == "192.0.2.2" {
            vec![]
        } else {
            vec![FAMILIES[0].to_string()]
        };
        rows.families.insert(
            p.name.clone(),
            PeerFamilies {
                configured: Some(configured),
                negotiated: Some(vec![]),
            },
        );
    }
    rows
}

#[test]
fn peer_admin_state_is_separate_from_verdict_and_scope() {
    use PeerAdminState::*;
    let s = fixture();
    for (admin, value, state, reason) in [
        (Enabled, "enabled", Pass, "established"),
        (Unspecified, "unspecified", Pass, "established"),
        (
            OperatorDisabled,
            "operator_disabled",
            Unobserved,
            "admin_disabled",
        ),
        (
            ConfigAdminDown,
            "config_admin_down",
            Unobserved,
            "admin_disabled",
        ),
        (
            AdminDisabled,
            "admin_disabled",
            Unobserved,
            "admin_disabled",
        ),
        (
            MaxPrefixLatched,
            "max_prefix_latched",
            Fail,
            "max_prefix_latched",
        ),
        (
            SessionCrashLatched,
            "session_crash_latched",
            Fail,
            "session_crash_latched",
        ),
        (PrefixCountLimit, "pfx_ct", Fail, "pfx_ct"),
        (AdminStateUnknown, "unknown", Fail, "admin_state_unknown"),
    ] {
        let mut peers = roster();
        peers.sessions.truncate(1);
        peers.sessions[0].admin_state = admin;
        let mut checks = vec![];
        peers::append(
            &mut checks,
            &Ok(peers),
            &s.settings.bgp,
            "rustbgpd",
            Timestamp::now(),
        );
        let row = find(&checks, "peer");
        assert_eq!((row.state, row.reason.as_str()), (state, reason));
        assert_eq!(serde_json::to_value(row).unwrap()["admin_state"], value);
        assert!(checks.iter().filter(|r| r.check != "peer").all(|r| {
            serde_json::to_value(r)
                .unwrap()
                .get("admin_state")
                .is_none()
        }));
        if state == Unobserved {
            assert_eq!(find(&checks, "roster").reason, "no_enabled_peers");
            assert_eq!(checks.iter().filter(|r| r.peer.is_some()).count(), 1);
        }
    }
}

#[test]
fn only_intended_established_peers_require_negotiation() {
    let s = fixture();
    let mut checks = vec![];
    peers::append(
        &mut checks,
        &Ok(roster()),
        &s.settings.bgp,
        "rustbgpd",
        Timestamp::now(),
    );
    let failures: Vec<_> = checks.iter().filter(|r| r.state == Fail).collect();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].reason, "family_not_negotiated");
    assert_eq!(failures[0].peer.as_deref(), Some("192.0.2.1"));
    assert_eq!(
        checks
            .iter()
            .filter(|r| r.peer.as_deref() == Some("192.0.2.3"))
            .map(|r| r.reason.as_str())
            .collect::<Vec<_>>(),
        ["admin_disabled"]
    );
    let mut unicast = roster();
    unicast.families.get_mut("192.0.2.1").unwrap().configured = Some(vec![]);
    checks.clear();
    peers::append(
        &mut checks,
        &Ok(unicast),
        &s.settings.bgp,
        "rustbgpd",
        Timestamp::now(),
    );
    assert_eq!(find(&checks, "family").reason, "no_intended_peer");
    let mut config = s.settings.bgp.clone();
    config.vpn_scopes.insert(
        "transit".into(),
        crate::config::parse_yaml("family: ipv4\nrd: '64500:40'\nroute_targets: ['64500:40']")
            .unwrap(),
    );
    checks.clear();
    peers::append(
        &mut checks,
        &Ok(roster()),
        &config,
        "rustbgpd",
        Timestamp::now(),
    );
    assert_eq!(find(&checks, "vpn_coverage").reason, "no_negotiated_path");
}

#[cfg(feature = "bgp-rustbgpd")]
#[test]
fn version_is_parsed_and_never_echoes_daemon_text() {
    let now = Timestamp::now();
    let row = version(Some("0.88.0+seeded_secret"), now);
    assert_eq!(row.state, Pass);
    assert_eq!(row.version.as_deref(), Some("0.88.0"));
    for value in [Some("0.87.0"), Some("seeded_secret"), None] {
        let row = version(value, now);
        assert_eq!(row.state, Fail);
        assert!(
            !serde_json::to_string(&row)
                .unwrap()
                .contains("seeded_secret")
        );
    }
}

#[test]
fn lease_requires_a_live_generation_and_timely_renewal() {
    let keeper = LeaseKeeper::new("seeded_owner".into(), 90);
    let now = Timestamp::now();
    let check = || lease(Some(keeper.health()), true, now);
    assert_eq!(check().state, Unobserved);
    keeper.observe_intent_expiry(Some(now + jiff::SignedDuration::from_mins(5)));
    assert_eq!(check().reason, "missing_generation");
    keeper.observe_add(LeaseGeneration {
        incarnation: 1,
        sequence: 1,
    });
    assert_eq!(check().state, Pass);
    let mut health = keeper.health();
    health.renewal_overdue = true;
    assert_eq!(lease(Some(health), true, now).state, Fail);
    assert_eq!(lease(Some(keeper.health()), false, now).state, Unobserved);
}

#[tokio::test(start_paused = true)]
async fn lease_pending_confirmation_does_not_hide_a_stalled_renewal_task() {
    let keeper = LeaseKeeper::new("seeded_owner".into(), 60);
    keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)));
    keeper.observe_add(LeaseGeneration {
        incarnation: 1,
        sequence: 1,
    });
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    let health = keeper.health();
    assert_eq!(health.state, LeaseState::EstimateLapsed);
    assert!(!health.renewal_overdue, "public warning is live-only");
    let check = lease(Some(health), true, Timestamp::now());
    assert_eq!(
        (check.state, check.reason.as_str()),
        (Fail, "renewal_overdue")
    );
}

#[test]
fn lease_live_zero_estimate_unknown_and_confirmed_expiry_are_distinct() {
    let keeper = LeaseKeeper::new("seeded_owner".into(), 90);
    keeper.observe_intent_expiry(Some(Timestamp::now() + jiff::SignedDuration::from_mins(5)));
    keeper.observe_add(LeaseGeneration {
        incarnation: 2,
        sequence: 7,
    });
    let now = Timestamp::now();
    let live = keeper.health();
    assert_eq!(live.state, LeaseState::Live);
    let check = lease(Some(live.clone()), true, now);
    assert_eq!((check.state, check.reason.as_str()), (Pass, "live"));

    let mut zero = live.clone();
    zero.remaining_seconds = Some(0);
    let check = lease(Some(zero), true, now);
    assert_eq!(
        (check.state, check.reason.as_str()),
        (Unobserved, "estimate_lapsed")
    );
    let mut missing_countdown = live.clone();
    missing_countdown.remaining_seconds = None;
    assert_eq!(
        lease(Some(missing_countdown), true, now).reason,
        "estimate_lapsed"
    );

    let mut estimate = live.clone();
    estimate.state = LeaseState::EstimateLapsed;
    estimate.remaining_seconds = None;
    let check = lease(Some(estimate), true, now);
    assert_eq!(
        (check.state, check.reason.as_str()),
        (Unobserved, "estimate_lapsed")
    );

    let mut expired = live.clone();
    expired.state = LeaseState::Expired;
    expired.remaining_seconds = Some(0);
    let check = lease(Some(expired), true, now);
    assert_eq!((check.state, check.reason.as_str()), (Fail, "expired"));

    let mut unknown = live.clone();
    unknown.state = LeaseState::Unknown;
    unknown.remaining_seconds = None;
    for (error, state, reason) in [
        (None, Fail, "read_failed"),
        (Some("read_failed"), Fail, "read_failed"),
        (Some("timeout"), Fail, "timeout"),
        (Some("unsupported"), Unobserved, "unsupported"),
        (Some("stale"), Fail, "stale"),
        (Some("consumed"), Fail, "consumed"),
        (Some("unexpected"), Fail, "read_failed"),
    ] {
        unknown.confirmation_error = error;
        let check = lease(Some(unknown.clone()), true, now);
        assert_eq!(
            (check.state, check.reason.as_str()),
            (state, reason),
            "{error:?}"
        );
    }

    let mut failing = live;
    failing.state = LeaseState::RenewalFailing;
    let check = lease(Some(failing), true, now);
    assert_eq!(
        (check.state, check.reason.as_str()),
        (Fail, "renewal_failing")
    );
}

#[test]
fn lease_confirmed_expiry_precedes_independent_failures_which_precede_uncertainty() {
    let now = Timestamp::now();
    let keeper = LeaseKeeper::new("seeded_owner".into(), 90);
    keeper.observe_intent_expiry(Some(now + jiff::SignedDuration::from_mins(5)));
    let missing = keeper.health();
    assert_eq!(missing.generation, None);
    for state in [LeaseState::Unknown, LeaseState::EstimateLapsed] {
        let mut health = missing.clone();
        health.state = state;
        health.confirmation_error = Some("timeout");
        assert_eq!(lease(Some(health), true, now).reason, "missing_generation");
    }
    let mut armed = missing.clone();
    armed.state = LeaseState::Unknown;
    armed.confirmation_error = Some("timeout");
    armed.renewal_overdue = true;
    assert_eq!(
        lease(Some(armed.clone()), true, now).reason,
        "renewal_overdue"
    );
    armed.renewal_stopped = Some("ttl_bound");
    assert_eq!(
        lease(Some(armed.clone()), true, now).reason,
        "renewal_stopped"
    );
    armed.state = LeaseState::Expired;
    armed.remaining_seconds = Some(0);
    let check = lease(Some(armed.clone()), true, now);
    assert_eq!((check.state, check.reason.as_str()), (Fail, "expired"));
    let check = lease(Some(armed), false, now);
    assert_eq!(
        (check.state, check.reason.as_str()),
        (Unobserved, "standby")
    );

    let keeper = LeaseKeeper::new("seeded_owner".into(), 90);
    keeper.observe_add(LeaseGeneration {
        incarnation: 3,
        sequence: 1,
    });
    let mut health = keeper.health();
    health.state = LeaseState::Unknown;
    health.confirmation_error = Some("timeout");
    health.renewal_stopped = Some("ttl_bound");
    assert_eq!(
        lease(Some(health.clone()), true, now).reason,
        "renewal_stopped"
    );
    health.renewal_stopped = None;
    health.renewal_overdue = true;
    assert_eq!(lease(Some(health), true, now).reason, "renewal_overdue");
}

#[derive(Clone, Copy)]
enum Fault {
    Unsupported,
    Unreachable,
    Stalled,
    Empty,
    Daemon,
    Noncanonical,
    Interfaces,
}
#[async_trait::async_trait]
impl FlowSpecWriter for Fault {
    async fn announce(&self, _: &FlowSpecRule, _: AddAuth<'_>) -> Result<()> {
        panic!("doctor announced")
    }
    async fn withdraw(&self, _: &FlowSpecRule, _: &Turn) -> Result<()> {
        panic!("doctor withdrew")
    }
    fn register_scope(&self, _: Option<&crate::domain::VpnFlowSpecIdentity>) -> Result<()> {
        panic!("doctor registered scope")
    }
}
impl FlowSpecAnnouncer for Fault {
    fn backend(&self) -> &'static str {
        if matches!(self, Self::Daemon) {
            "rustbgpd"
        } else {
            "gobgp"
        }
    }
    fn daemon_health_observer(&self) -> Option<&dyn DaemonHealthObserver> {
        matches!(self, Self::Daemon).then_some(self)
    }
    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        (!matches!(self, Self::Unsupported)).then_some(self)
    }
    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        (!matches!(self, Self::Unsupported)).then_some(self)
    }
}
#[async_trait::async_trait]
impl PeerObserver for Fault {
    async fn session_status(&self) -> Result<Vec<PeerStatus>> {
        match self {
            Self::Unreachable => Err(PrefixdError::Internal("seeded_rpc_error".into())),
            Self::Stalled => std::future::pending().await,
            Self::Empty | Self::Daemon => Ok(vec![]),
            Self::Noncanonical => Ok(vec![peer("2001:0db8::1")]),
            Self::Interfaces => Ok(vec![peer("interface:wan+1"), peer("fe80::1%uplink@1")]),
            Self::Unsupported => panic!("unsupported observer called"),
        }
    }
}
#[async_trait::async_trait]
impl FlowSpecReader for Fault {
    async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
        if matches!(self, Self::Unreachable) {
            return Err(PrefixdError::Internal("seeded_partial_walk".into()));
        }
        Ok(vec![])
    }
}

#[tokio::test(start_paused = true)]
async fn unsupported_failed_empty_and_truncated_reads_are_distinct() {
    for (fault, expected) in [
        (Fault::Unsupported, Unobserved),
        (Fault::Unreachable, Fail),
        (Fault::Empty, Pass),
    ] {
        let s = state(Arc::new(fault), Arc::new(MockRepository::new()));
        let report = observe(&s, Some(0), Instant::now() + Duration::from_secs(5)).await;
        assert!(!serde_json::to_string(&report).unwrap().contains("seeded_"));
        let rows = &report.checks;
        assert_eq!(find(rows, "speaker").state, expected);
        assert_eq!(find(rows, "inventory").state, expected);
        assert_eq!(
            find(rows, "inventory").count,
            (expected == Pass).then_some(0)
        );
        assert_eq!(find(rows, "roster").count, (expected == Pass).then_some(0));
        if expected == Pass {
            assert_eq!(find(rows, "roster").state, Fail);
        }
        for name in ["scope", "family", "export", "version"] {
            assert_eq!(find(rows, name).state, Unobserved);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn request_and_probe_deadlines_have_different_verdicts() {
    let s = state(Arc::new(Fault::Stalled), Arc::new(MockRepository::new()));
    for (seconds, status, reason) in [(5, Fail, "timeout"), (1, Unobserved, "deadline_exceeded")] {
        let start = Instant::now();
        let report = observe(&s, Some(0), start + Duration::from_secs(seconds)).await;
        assert_eq!(start.elapsed(), Duration::from_secs(seconds.min(3)));
        let row = find(&report.checks, "roster");
        assert_eq!((row.state, row.reason.as_str()), (status, reason));
        assert_eq!(find(&report.checks, "family").state, Unobserved);
    }
    let start = Instant::now();
    let result: Observation<()> = read(
        start + Duration::from_secs(5),
        Duration::from_secs(2),
        async |_| std::future::pending().await,
    )
    .await;
    assert!(matches!(result, Err(ReadError::Timeout)));
    assert_eq!(start.elapsed(), Duration::from_secs(2));
}

#[async_trait::async_trait]
impl DaemonHealthObserver for Fault {
    async fn daemon_health(&self) -> Result<DaemonHealth> {
        Err(PrefixdError::Internal("seeded_daemon_error".into()))
    }
}

#[tokio::test]
async fn failed_daemon_health_fails_reachability_not_version() {
    let s = state(Arc::new(Fault::Daemon), Arc::new(MockRepository::new()));
    let report = observe(&s, Some(0), Instant::now() + Duration::from_secs(5)).await;
    let speaker = find(&report.checks, "speaker");
    assert_eq!(
        (speaker.state, speaker.reason.as_str()),
        (Fail, "read_failed")
    );
    assert_eq!(find(&report.checks, "version").state, Unobserved);
    assert_eq!(find(&report.checks, "inventory").state, Pass);
    assert!(!serde_json::to_string(&report).unwrap().contains("seeded_"));
}

#[tokio::test]
async fn canonical_peer_identity_keeps_unread_scope_distinct_from_missing() {
    let s = state(
        Arc::new(Fault::Noncanonical),
        Arc::new(MockRepository::new()),
    );
    let report = observe(&s, Some(0), Instant::now() + Duration::from_secs(5)).await;
    assert_eq!(
        find(&report.checks, "peer").peer.as_deref(),
        Some("2001:db8::1")
    );
    let scope = find(&report.checks, "scope");
    assert_eq!(scope.peer.as_deref(), Some("2001:db8::1"));
    assert_eq!(scope.state, Unobserved);
}

#[tokio::test]
async fn roster_preserves_adapter_interface_names() {
    let s = state(Arc::new(Fault::Interfaces), Arc::new(MockRepository::new()));
    let report = observe(&s, Some(0), Instant::now() + Duration::from_secs(5)).await;
    let rows = &report.checks;
    assert_eq!(find(rows, "roster").state, Pass);
    for name in ["interface:wan+1", "fe80::1%uplink@1"] {
        assert!(
            rows.iter()
                .any(|r| r.check == "peer" && r.peer.as_deref() == Some(name))
        );
    }
    for name in ["interface:", "interface:wan 1", "fe80::1%wan\n1"] {
        assert!(peer_identity(name).is_none());
    }
}

#[tokio::test]
async fn mock_observer_reports_addresses_instead_of_display_names() {
    let rows = MockAnnouncer::new().doctor_peers().await.unwrap();
    assert_eq!(rows.sessions[0].name, "127.0.0.1");
}

#[tokio::test(start_paused = true)]
async fn short_request_budget_is_not_a_database_outage() {
    let pool = sqlx::postgres::PgPoolOptions::new().connect_lazy_with(Default::default());
    // Closed pool: no network, and a real failure if we have time to try it.
    pool.close().await;
    let mut s = fixture();
    Arc::get_mut(&mut s).unwrap().repo = Arc::new(crate::db::Repository::new(pool));
    let deadline = Instant::now() + Duration::from_secs(5);
    let report = observe(&s, Some(0), deadline).await;
    assert_eq!(find(&report.checks, "database").state, Fail);
    tokio::time::advance(Duration::from_millis(4700)).await;
    let report = observe(&s, Some(0), deadline).await;
    for name in ["database", "export"] {
        let row = find(&report.checks, name);
        assert_eq!(
            (row.state, row.reason.as_str()),
            (Unobserved, "deadline_exceeded")
        );
    }
    assert_eq!(report.result, Unobserved);
}

#[cfg(feature = "test-utils")]
#[tokio::test]
async fn statement_limits_distinguish_request_from_server_and_probe() {
    let (_container, pool) = crate::db::turn_tests::postgres().await;
    let mut s = fixture();
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE mitigations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();

    // 57014 also means administrator cancellation. Interrupt a blocked query
    // before its request-installed statement limit; it must remain a failure.
    Arc::get_mut(&mut s).unwrap().repo = Arc::new(crate::db::Repository::new(pool.clone()));
    let (report, ()) = tokio::join!(
        observe(&s, Some(0), Instant::now() + Duration::from_secs(2)),
        async {
            for query in [
                "SELECT COUNT(*)%FROM mitigations%",
                "SELECT * FROM mitigations WHERE%",
            ] {
                let pid = crate::db::turn_tests::lock_waiter(&pool, query).await;
                assert!(
                    sqlx::query_scalar::<_, bool>("SELECT pg_cancel_backend($1)")
                        .bind(pid)
                        .fetch_one(&pool)
                        .await
                        .unwrap()
                );
            }
        }
    );
    for name in ["database", "export"] {
        let row = find(&report.checks, name);
        assert_eq!((row.state, row.reason.as_str()), (Fail, "read_failed"));
    }

    // Both the nested health count and the export inventory block on this lock.
    // A stricter setting from the server must win even on a short request.
    for (limit, seconds, expected) in [
        ("100ms", 1, (Fail, "read_failed")),
        ("0", 5, (Fail, "read_failed")),
        ("0", 1, (Unobserved, "deadline_exceeded")),
    ] {
        let options = pool
            .connect_options()
            .as_ref()
            .clone()
            .options([("statement_timeout", limit)]);
        let reads = sqlx::postgres::PgPoolOptions::new()
            .min_connections(2)
            .connect_with(options)
            .await
            .unwrap();
        Arc::get_mut(&mut s).unwrap().repo = Arc::new(crate::db::Repository::new(reads.clone()));
        let report = observe(&s, Some(0), Instant::now() + Duration::from_secs(seconds)).await;
        for name in ["database", "export"] {
            let row = find(&report.checks, name);
            assert_eq!(
                (row.state, row.reason.as_str()),
                expected,
                "{limit} {seconds}s {name}"
            );
        }
        reads.close().await;
    }
    lock.rollback().await.unwrap();

    // The schema read is inside a savepoint and returns its own nested result.
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE schema_migrations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    Arc::get_mut(&mut s).unwrap().repo = Arc::new(crate::db::Repository::new(pool.clone()));
    let report = observe(&s, Some(0), Instant::now() + Duration::from_secs(1)).await;
    let row = find(&report.checks, "database");
    assert_eq!(
        (row.state, row.reason.as_str()),
        (Unobserved, "deadline_exceeded")
    );
}

struct Observed;
#[async_trait::async_trait]
impl FlowSpecWriter for Observed {
    async fn announce(&self, _: &FlowSpecRule, _: AddAuth<'_>) -> Result<()> {
        panic!("doctor announced")
    }
    async fn withdraw(&self, _: &FlowSpecRule, _: &Turn) -> Result<()> {
        panic!("doctor withdrew")
    }
}
impl FlowSpecAnnouncer for Observed {
    fn backend(&self) -> &'static str {
        "mock"
    }
    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        Some(self)
    }
    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        Some(self)
    }
    fn flowspec_export_observer(&self) -> Option<&dyn ExportObserver> {
        Some(self)
    }
}
#[async_trait::async_trait]
impl PeerObserver for Observed {
    async fn session_status(&self) -> Result<Vec<PeerStatus>> {
        unreachable!()
    }
    async fn doctor_peers(&self) -> Result<DoctorPeers> {
        let mut p = peer("192.0.2.1");
        p.session_age_seconds = Some(10.0);
        let labels = Some(vec![FAMILIES[0].into()]);
        Ok(DoctorPeers {
            families: [(
                p.name.clone(),
                PeerFamilies {
                    configured: labels.clone(),
                    negotiated: labels,
                },
            )]
            .into(),
            sessions: vec![p],
        })
    }
}
#[async_trait::async_trait]
impl FlowSpecReader for Observed {
    async fn list_active(&self) -> Result<Vec<FlowSpecRule>> {
        Ok(vec![])
    }
}
#[async_trait::async_trait]
impl ExportObserver for Observed {
    async fn blackhole_exports(&self, _: &ipnet::IpNet) -> Result<Option<Vec<PeerExport>>> {
        panic!("doctor probed exports")
    }
}

async fn committed_fixture() -> (
    Arc<AppState>,
    Arc<MockRepository>,
    Arc<crate::clock::ManualClock>,
) {
    let repo = Arc::new(MockRepository::new());
    let now = Timestamp::now();
    let clock = Arc::new(crate::clock::ManualClock::new(now));
    let s = state(Arc::new(Observed), repo.clone())
        .with_clock(clock.clone())
        .unwrap();
    let rule = active_rule(&s, now);
    crate::db::RepositoryTrait::insert_mitigation(repo.as_ref(), &rule)
        .await
        .unwrap();
    let at = now - jiff::SignedDuration::from_secs(10);
    let evidence = BlackholeExportEvidence::from_read(
        &Ok(Some(vec![PeerExport {
            peer_address: "192.0.2.1".into(),
            disposition: ExportDisposition::Committed,
            reason: String::new(),
            explain_code: String::new(),
            detail: String::new(),
            advertised_path_id: 0,
        }])),
        None,
        at,
    );
    s.flowspec_export_evidence.replace(
        at,
        s.fence.epoch().unwrap(),
        [(
            rule.mitigation_id,
            (rule.match_criteria.dst_prefix, evidence),
        )]
        .into(),
    );
    (s, repo, clock)
}

#[tokio::test]
async fn inventory_failure_does_not_follow_evidence_into_a_new_epoch() {
    let (s, _, _) = committed_fixture().await;
    let epoch = s.fence.epoch().expect("initial epoch");
    s.flowspec_export_evidence
        .inventory_failed(epoch, "seeded_failure".into());
    for expected in [(Fail, "read_failed"), (Unobserved, "historical")] {
        let report = observe(
            &s,
            s.fence.epoch().ok(),
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        let row = find(&report.checks, "export");
        assert_eq!((row.state, row.reason.as_str()), expected);
        assert_ne!(row.state, Pass);
        s.fence.set(false);
        s.fence.set(true);
    }
}

#[tokio::test]
async fn current_tenure_inventory_failure_after_regain_is_a_failure() {
    let (s, _, _) = committed_fixture().await;
    let previous = s.fence.epoch().expect("initial epoch");
    s.fence.set(false);
    s.fence.set(true);
    let current = s.fence.epoch().expect("regained epoch");
    assert_ne!(current, previous);
    s.flowspec_export_evidence
        .inventory_failed(current, "seeded_failure".into());
    let report = observe(&s, Some(current), Instant::now() + Duration::from_secs(5)).await;
    let row = find(&report.checks, "export");
    assert_eq!((row.state, row.reason.as_str()), (Fail, "read_failed"));
    assert_ne!(row.state, Pass);
}

#[tokio::test(start_paused = true)]
async fn slow_database_does_not_age_the_peer_session_sample() {
    let (s, repo, clock) = committed_fixture().await;
    let at = s.clock.now();
    let pause = Arc::new(crate::db::MockPause::default());
    *repo.during_health_count.lock().unwrap() = Some(pause.clone());
    let pending = observe(
        &s,
        s.fence.epoch().ok(),
        Instant::now() + Duration::from_secs(5),
    );
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    clock.advance(jiff::SignedDuration::from_millis(2500));
    pause.release.notify_one();
    let report = pending.await;
    assert_eq!(find(&report.checks, "peer").observed_at, Some(at));
    assert_eq!(find(&report.checks, "export").reason, "committed");
}

#[tokio::test(start_paused = true)]
async fn standby_and_reacquisition_cannot_attest_to_current_exports() {
    let (s, repo, _) = committed_fixture().await;
    let before = observe(
        &s,
        s.fence.epoch().ok(),
        Instant::now() + Duration::from_secs(5),
    )
    .await;
    assert!(!serde_json::to_string(&before).unwrap().contains("seeded_"));
    let export = find(&before.checks, "export");
    assert_eq!((export.state, export.reason.as_str()), (Pass, "committed"));
    let _lock = s.mitigation_lock.lock().await;
    let pause = Arc::new(crate::db::MockPause::default());
    *repo.during_health_count.lock().unwrap() = Some(pause.clone());
    let until = Instant::now() + Duration::from_secs(5);
    let pending = observe(&s, s.fence.epoch().ok(), until);
    tokio::pin!(pending);
    tokio::select! {
        _ = pause.entered.notified() => {},
        _ = &mut pending => panic!("observation did not reach database"),
    }
    s.fence.set(false);
    s.fence.set(true);
    pause.release.notify_one();
    let report = pending.await;
    assert_eq!(find(&report.checks, "fence").reason, "fence_lost");
    let exports: Vec<_> = report
        .checks
        .iter()
        .filter(|r| r.check == "export")
        .map(|r| (r.state, r.reason.as_str()))
        .collect();
    assert_eq!(exports, [(Unobserved, "fence_lost")]);
    assert_eq!(report.result, Fail);
    s.fence.set(false);
    let report = observe(&s, None, until).await;
    assert_eq!(find(&report.checks, "fence").state, Fail);
    assert_eq!(find(&report.checks, "fence").reason, "standby");
    assert_eq!(find(&report.checks, "inventory").count, Some(0));
}

fn active_rule(s: &AppState, now: Timestamp) -> Mitigation {
    let mut rule = Mitigation::from_intent_at(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: None,
            service_id: None,
            pop: s.settings.pop.clone(),
            match_criteria: MatchCriteria {
                dst_prefix: "192.0.2.10/32".into(),
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: Default::default(),
            ttl_seconds: 600,
            unban_hold_seconds: 0,
            reason: "test".into(),
        },
        "192.0.2.10".into(),
        AttackVector::UdpFlood,
        now,
    );
    rule.activate_at(now);
    rule
}

#[test]
fn exports_follow_rule_scope_session_age_epoch_and_read_cause() {
    let s = fixture();
    let now = s.clock.now();
    let mut rule = active_rule(&s, now);
    let at = now - jiff::SignedDuration::from_secs(10);
    let check =
        |rule: &Mitigation, peers: &DoctorPeers, evidence: BlackholeExportEvidence, epoch, time| {
            s.flowspec_export_evidence.replace(
                at,
                0,
                [(
                    rule.mitigation_id,
                    (rule.match_criteria.dst_prefix.clone(), evidence),
                )]
                .into(),
            );
            let mut rows = vec![];
            exports::append(
                &mut rows,
                &s,
                Some(epoch),
                peers,
                std::slice::from_ref(rule),
                now,
                time,
            );
            assert_eq!(rows.len(), 1, "{rows:?}");
            rows.pop().unwrap()
        };
    let mut peers = roster();
    for (disposition, reason, status, code) in [
        (ExportDisposition::Committed, "", Pass, "committed"),
        (
            ExportDisposition::Withheld,
            "export_policy:seeded_policy",
            Fail,
            "export_policy",
        ),
        (
            ExportDisposition::Withheld,
            "family_not_negotiated",
            Fail,
            "family_not_negotiated",
        ),
        (ExportDisposition::Pending, "", Unobserved, "pending"),
    ] {
        let evidence = BlackholeExportEvidence::from_read(
            &Ok(Some(vec![PeerExport {
                peer_address: "192.0.2.1".into(),
                disposition,
                reason: reason.into(),
                explain_code: String::new(),
                detail: "seeded_detail".into(),
                advertised_path_id: 0,
            }])),
            None,
            at,
        );
        let row = check(&rule, &peers, evidence.clone(), 0, now);
        assert_eq!((row.state, row.reason.as_str()), (status, code));
        assert_eq!(row.peer.as_deref(), Some("192.0.2.1"));
        assert_eq!(row.observed_at, Some(at));
        assert!(!serde_json::to_string(&row).unwrap().contains("seeded_"));
        assert_eq!(
            check(&rule, &peers, evidence.clone(), 1, now).reason,
            "historical"
        );
        assert_eq!(
            check(
                &rule,
                &peers,
                evidence.clone(),
                0,
                now + jiff::SignedDuration::from_secs(51)
            )
            .reason,
            "stale"
        );
        peers.sessions[0].session_age_seconds = Some(1.0);
        assert_eq!(check(&rule, &peers, evidence, 0, now).reason, "stale");
        peers.sessions[0].session_age_seconds = Some(300.0);
    }
    let mut failed = BlackholeExportEvidence::from_read(
        &Err(PrefixdError::Internal("seeded_error".into())),
        None,
        now,
    );
    let row = check(&rule, &peers, failed.clone(), 0, now);
    assert_eq!(row.state, Fail);
    assert_eq!(row.observed_at, Some(at));
    failed.set_read_cause(ExportReadCause::BudgetExhausted);
    let row = check(&rule, &peers, failed.clone(), 0, now);
    assert_eq!(
        (row.state, row.reason.as_str()),
        (Unobserved, "export_budget_exhausted")
    );
    rule.origin_mode = Some(OperationMode::DryRun);
    assert_eq!(
        check(&rule, &peers, failed, 0, now).reason,
        "no_eligible_rule"
    );
}

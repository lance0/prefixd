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
    let binding = if speaker.backend() == "gobgp" {
        settings.bgp.mode = BgpMode::Gobgp;
        settings.bgp.gobgp_grpc = "http://192.0.2.1:50051".into();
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
fn only_intended_established_peers_require_negotiation() {
    let s = fixture();
    let mut checks = vec![];
    peers::append(
        &mut checks,
        &Ok(roster()),
        &s.settings.bgp,
        "rustbgpd",
        Utc::now(),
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
        Utc::now(),
    );
    assert_eq!(find(&checks, "family").reason, "no_intended_peer");
    let mut config = s.settings.bgp.clone();
    config.vpn_scopes.insert(
        "transit".into(),
        crate::config::parse_yaml("family: ipv4\nrd: '64500:40'\nroute_targets: ['64500:40']")
            .unwrap(),
    );
    checks.clear();
    peers::append(&mut checks, &Ok(roster()), &config, "rustbgpd", Utc::now());
    assert_eq!(find(&checks, "vpn_coverage").reason, "no_negotiated_path");
}

#[cfg(feature = "bgp-rustbgpd")]
#[test]
fn version_is_parsed_and_never_echoes_daemon_text() {
    let now = Utc::now();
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
    let now = Utc::now();
    let check = || lease(Some(keeper.health()), true, now);
    assert_eq!(check().state, Unobserved);
    keeper.observe_intent_expiry(Some(now + chrono::Duration::minutes(5)));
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

#[derive(Clone, Copy)]
enum Fault {
    Unsupported,
    Unreachable,
    Stalled,
    Empty,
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
        "gobgp"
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
            Self::Empty => Ok(vec![]),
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

#[tokio::test(start_paused = true)]
async fn standby_and_reacquisition_cannot_attest_to_current_exports() {
    let repo = Arc::new(MockRepository::new());
    let s = state(Arc::new(MockAnnouncer::new()), repo.clone());
    assert!(
        !serde_json::to_string(
            &observe(
                &s,
                s.fence.epoch().ok(),
                Instant::now() + Duration::from_secs(5)
            )
            .await
        )
        .unwrap()
        .contains("seeded_")
    );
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
    assert_eq!(find(&report.checks, "export").state, Unobserved);
    s.fence.set(false);
    let report = observe(&s, None, until).await;
    assert_eq!(find(&report.checks, "fence").state, Fail);
    assert_eq!(find(&report.checks, "fence").reason, "standby");
    assert_eq!(find(&report.checks, "inventory").count, Some(0));
}

#[test]
fn exports_follow_rule_scope_session_age_epoch_and_read_cause() {
    let s = fixture();
    let now = s.clock.now();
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
    let at = now - chrono::Duration::seconds(10);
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
                now + chrono::Duration::seconds(51)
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
        at,
    );
    assert_eq!(check(&rule, &peers, failed.clone(), 0, now).state, Fail);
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

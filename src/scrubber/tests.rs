use super::*;
use crate::db::{MockRepository, RepositoryTrait};

#[path = "return_leg_tests.rs"]
mod return_leg;
#[path = "turn_tests.rs"]
mod turns;
#[path = "withdrawal_marker_tests.rs"]
mod withdrawal_markers;
use async_trait::async_trait;
use std::sync::{
    Mutex as StdMutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst},
};

/// The POP of `configs/prefixd.yaml`.
const POP: &str = "iad1";

struct Fake {
    repo: Arc<dyn RepositoryTrait>,
    rows: StdMutex<HashMap<String, (GuardedRule, Instant)>>,
    other_matches: StdMutex<Vec<FlowSpecNlri>>,
    windows: StdMutex<HashMap<u64, (String, Instant)>>,
    sequence: AtomicU64,
    writes: AtomicUsize,
    queue_add: AtomicBool,
    queued: StdMutex<Option<(GuardedRule, GuardedStamp)>>,
    /// Hold a guarded add in flight until released, then report an unknown outcome.
    stall_add: AtomicBool,
    /// Return `Standby` from the next guarded add or renewal, before changing state.
    standby_add: AtomicBool,
    standby_renew: AtomicBool,
    gate: tokio::sync::Notify,
    reads: AtomicUsize,
    renewals: AtomicUsize,
    export_reads: AtomicUsize,
    export_delay: AtomicU64,
    /// Keys of attempted guarded adds, in dispatch order.
    added: StdMutex<Vec<String>>,
    /// Next add at this key: `true` applies it then reports an unknown
    /// outcome; `false` refuses it unchanged.
    fail_add: StdMutex<HashMap<String, bool>>,
    /// Next delete at this key reports an unknown outcome without deleting.
    fail_delete: StdMutex<std::collections::HashSet<String>>,
    /// Keys of attempted guarded deletes, in dispatch order.
    deleted: StdMutex<Vec<String>>,
    /// Committed export peers reported for a key.
    exports: StdMutex<HashMap<String, Vec<String>>>,
    /// Runs inside a speaker call that took effect, after this many earlier
    /// calls. Its result is the call's.
    on_call: StdMutex<Option<(usize, SpeakerHook)>>,
    /// Runs inside the next renewal before its authorization check.
    before_renew_auth: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
}
type SpeakerHook = Box<dyn FnOnce() -> Result<()> + Send>;
impl Fake {
    fn called(&self) -> Result<()> {
        let mut pending = self.on_call.lock().unwrap();
        match pending.take() {
            Some((0, hook)) => {
                drop(pending);
                hook()
            }
            later => {
                *pending = later.map(|(calls, hook)| (calls - 1, hook));
                Ok(())
            }
        }
    }
    fn new(repo: Arc<dyn RepositoryTrait>) -> Self {
        Self {
            repo,
            rows: Default::default(),
            other_matches: Default::default(),
            windows: Default::default(),
            sequence: AtomicU64::new(1),
            writes: Default::default(),
            queue_add: Default::default(),
            queued: Default::default(),
            stall_add: Default::default(),
            standby_add: Default::default(),
            standby_renew: Default::default(),
            gate: Default::default(),
            reads: Default::default(),
            renewals: Default::default(),
            export_reads: Default::default(),
            export_delay: Default::default(),
            added: Default::default(),
            fail_add: Default::default(),
            fail_delete: Default::default(),
            deleted: Default::default(),
            exports: Default::default(),
            on_call: Default::default(),
            before_renew_auth: Default::default(),
        }
    }
    fn live_window(&self, owner: &str, stamp: GuardedStamp) -> Result<Instant> {
        self.windows
            .lock()
            .unwrap()
            .get(&stamp.sequence)
            .filter(|(held, until)| held == owner && *until > Instant::now())
            .map(|(_, until)| *until)
            .ok_or_else(|| PrefixdError::conflict(ConflictCause::ScrubberState, "window not live"))
    }
    fn release(&self) -> Result<()> {
        if let Some((rule, window)) = self.queued.lock().unwrap().take() {
            let until = self.live_window(&rule.owner, window)?;
            self.rows
                .lock()
                .unwrap()
                .insert(rule.nlri.compute_hash(), (rule, until));
        }
        Ok(())
    }
}
#[async_trait]
impl FlowSpecWriter for Fake {
    fn register_scope(&self, _: Option<&VpnFlowSpecIdentity>) -> Result<()> {
        Ok(())
    }
    async fn announce(&self, _: &FlowSpecRule, _auth: crate::bgp::AddAuth<'_>) -> Result<()> {
        panic!("no ordinary add fallback")
    }
    async fn withdraw(&self, _: &FlowSpecRule, _turn: &crate::fence::Turn) -> Result<()> {
        panic!("no ordinary delete fallback")
    }
}
impl FlowSpecAnnouncer for Fake {
    fn backend(&self) -> &'static str {
        "rustbgpd"
    }
    fn guarded_flowspec(&self) -> Option<&dyn GuardedFlowSpecSpeaker> {
        Some(self)
    }
    fn flowspec_export_observer(&self) -> Option<&dyn ExportObserver> {
        Some(self)
    }
    fn match_support(&self) -> FlowSpecMatchSupport {
        FlowSpecMatchSupport::ALL
    }
}
#[async_trait]
impl ExportObserver for Fake {
    async fn blackhole_exports(&self, _: &ipnet::IpNet) -> Result<Option<Vec<PeerExport>>> {
        Ok(Some(vec![]))
    }
    async fn flowspec_exports(&self, nlri: &FlowSpecNlri) -> Result<Option<Vec<PeerExport>>> {
        self.export_reads.fetch_add(1, SeqCst);
        tokio::time::sleep(Duration::from_millis(self.export_delay.load(SeqCst))).await;
        let peers = self
            .exports
            .lock()
            .unwrap()
            .get(&nlri.compute_hash())
            .cloned()
            .unwrap_or_default();
        self.called()?;
        Ok(Some(
            peers
                .into_iter()
                .map(|peer_address| PeerExport {
                    peer_address,
                    disposition: ExportDisposition::Committed,
                    reason: String::new(),
                    explain_code: String::new(),
                    detail: String::new(),
                    advertised_path_id: 0,
                })
                .collect(),
        ))
    }
}
#[async_trait]
impl GuardedFlowSpecSpeaker for Fake {
    async fn issue_window(
        &self,
        owner: &str,
        seconds: u32,
        _turn: &crate::fence::Turn,
    ) -> Result<IssuedWindow> {
        if self
            .windows
            .lock()
            .unwrap()
            .values()
            .filter(|(held, until)| held == owner && *until > Instant::now())
            .count()
            >= 64
        {
            return Err(PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "live mutation window cap reached",
            ));
        }
        self.writes.fetch_add(1, SeqCst);
        let sequence = self.sequence.fetch_add(1, SeqCst);
        self.windows.lock().unwrap().insert(
            sequence,
            (
                owner.into(),
                Instant::now() + Duration::from_secs(seconds.into()),
            ),
        );
        self.called()?;
        Ok(IssuedWindow {
            stamp: GuardedStamp {
                incarnation: 1,
                sequence,
            },
            remaining_ms: seconds * 1000,
        })
    }
    async fn add_guarded(
        &self,
        rule: &GuardedRule,
        window: GuardedStamp,
        _: u32,
        auth: crate::bgp::AddAuth<'_>,
    ) -> Result<GuardedStamp> {
        let durable = self.repo.list_diversions(POP).await?;
        assert!(
            durable
                .iter()
                .any(|row| row.legs().any(|leg| leg.same_admission(rule))
                    && row.windows.contains(&window)),
            "window and revision must be durable before dispatch"
        );
        let key = rule.nlri.compute_hash();
        self.added.lock().unwrap().push(key.clone());
        if self.standby_add.swap(false, SeqCst) {
            self.called()?;
            return Err(PrefixdError::Standby);
        }
        auth.ensure()?;
        self.writes.fetch_add(1, SeqCst);
        let until = self.live_window(&rule.owner, window)?;
        if let Some(applied) = self.fail_add.lock().unwrap().remove(&key) {
            if applied {
                self.rows.lock().unwrap().insert(key, (rule.clone(), until));
                return Err(PrefixdError::Internal("unknown add outcome".into()));
            }
            return Err(PrefixdError::InvalidRequest(
                "add refused; nothing changed".into(),
            ));
        }
        if self.stall_add.load(SeqCst) {
            self.gate.notified().await;
            return Err(PrefixdError::Internal("unknown add outcome".into()));
        }
        if self.queue_add.load(SeqCst) {
            *self.queued.lock().unwrap() = Some((rule.clone(), window));
            return Err(PrefixdError::Internal("unknown add outcome".into()));
        }
        self.rows
            .lock()
            .unwrap()
            .insert(rule.nlri.compute_hash(), (rule.clone(), until));
        self.called()?;
        Ok(GuardedStamp {
            incarnation: 1,
            sequence: 1,
        })
    }
    async fn renew_guarded(
        &self,
        owner: &str,
        _: GuardedStamp,
        window: GuardedStamp,
        _: u32,
        auth: crate::bgp::AddAuth<'_>,
    ) -> Result<u32> {
        self.renewals.fetch_add(1, SeqCst);
        if self.standby_renew.swap(false, SeqCst) {
            self.called()?;
            return Err(PrefixdError::Standby);
        }
        if let Some(hook) = self.before_renew_auth.lock().unwrap().take() {
            hook();
        }
        auth.ensure()?;
        self.writes.fetch_add(1, SeqCst);
        let until = self.live_window(owner, window)?;
        for (rule, deadline) in self.rows.lock().unwrap().values_mut() {
            if rule.owner == owner {
                *deadline = until;
            }
        }
        self.called()?;
        Ok(30_000)
    }
    async fn delete_guarded(&self, rule: &GuardedRule, _turn: &crate::fence::Turn) -> Result<()> {
        self.writes.fetch_add(1, SeqCst);
        let mut rows = self.rows.lock().unwrap();
        let key = rule.nlri.compute_hash();
        self.deleted.lock().unwrap().push(key.clone());
        if self.fail_delete.lock().unwrap().remove(&key) {
            return Err(PrefixdError::Internal("unknown delete outcome".into()));
        }
        if rows
            .get(&key)
            .is_some_and(|(held, _)| held.owner != rule.owner || held.revision != rule.revision)
        {
            return Err(PrefixdError::conflict(
                ConflictCause::ScrubberState,
                "owner or revision mismatch",
            ));
        }
        rows.remove(&key);
        self.called()
    }
    async fn guarded_inventory(&self) -> Result<GuardedInventory> {
        self.reads.fetch_add(1, SeqCst);
        self.called()?;
        let mut rows = self.rows.lock().unwrap();
        rows.retain(|_, (_, until)| *until > Instant::now());
        Ok(GuardedInventory {
            entries: rows
                .values()
                .map(|(rule, until)| GuardedObservation {
                    rule: rule.clone(),
                    generation: GuardedStamp {
                        incarnation: 1,
                        sequence: 1,
                    },
                    remaining_ms: (*until - Instant::now()).as_millis() as u32,
                })
                .collect(),
            other_matches: self.other_matches.lock().unwrap().clone(),
        })
    }
}

fn profile(id: &str) -> ScrubberProfile {
    ScrubberProfile {
        id: id.into(),
        revision: "fixture-v1".into(),
        scope: "global".into(),
        ipv4_target: Some("192.0.2.99".parse().unwrap()),
        ipv6_target: None,
        redirect_route_target: None,
        destinations: vec!["203.0.113.0/24".parse().unwrap()],
        router_peers: vec!["192.0.2.2".into()],
        policy_binding: "fixture-policy-v1".into(),
        qualification_receipt: "isolated controller fixture; no router forwarding qualification"
            .into(),
        readiness_url: "https://127.0.0.1:1/readiness".into(),
        readiness_token_env: "PATH".into(),
        max_ttl_seconds: 3600,
        max_active: 10,
        max_new_per_minute: 20,
        reserved_targets: vec![],
        return_leg: None,
    }
}
async fn fixture(mode: OperationMode) -> (Arc<AppState>, Arc<MockRepository>, Arc<Fake>) {
    let repo = Arc::new(MockRepository::new());
    let fake = Arc::new(Fake::new(repo.clone()));
    let state = state_on(mode, repo.clone(), fake.clone()).await;
    (state, repo, fake)
}
/// One controller process on this database and speaker.
async fn state_on(
    mode: OperationMode,
    repo: Arc<dyn RepositoryTrait>,
    fake: Arc<Fake>,
) -> Arc<AppState> {
    state_on_with_clock(mode, repo, fake, None).await
}

async fn state_on_with_clock(
    mode: OperationMode,
    repo: Arc<dyn RepositoryTrait>,
    fake: Arc<Fake>,
    clock: Option<Arc<dyn crate::clock::Clock>>,
) -> Arc<AppState> {
    let mut settings: crate::config::Settings =
        crate::config::parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
    settings.mode = mode;
    settings.http.auth.mode = crate::config::AuthMode::None;
    settings.bgp.mode = crate::config::BgpMode::Rustbgpd;
    settings.bgp.rustbgpd = Some(crate::config::RustBgpdConfig {
        endpoint: "http://127.0.0.1:50051".into(),
        ..Default::default()
    });
    settings.scrubber = ScrubberConfig {
        enabled: true,
        profiles: vec![profile("a"), profile("b")],
        readiness_ca_cert: None,
    };
    let binding = repo
        .register_speaker_target(
            &settings.pop,
            &SpeakerTarget::from_config(&settings.bgp).unwrap(),
            false,
        )
        .await
        .unwrap();
    let inventory: crate::config::Inventory =
        crate::config::parse_yaml(include_str!("../../configs/inventory.yaml")).unwrap();
    let playbooks =
        crate::config::parse_yaml(include_str!("../../configs/playbooks.yaml")).unwrap();
    let state = AppState::new(
        settings,
        crate::config::Inventory::new(inventory.customers),
        playbooks,
        repo,
        fake,
        std::path::PathBuf::new(),
    )
    .unwrap();
    let state = match clock {
        Some(clock) => state.with_clock(clock).unwrap(),
        None => state,
    };
    state.with_speaker_binding(binding).unwrap()
}
fn request(profile: &str, host: u8) -> super::super::api::CreateDiversion {
    super::super::api::CreateDiversion {
        profile: profile.into(),
        scope: FlowSpecNlri {
            dst_prefix: format!("203.0.113.{host}/32"),
            protocol: Some(6),
            dst_ports: vec![443],
            ..Default::default()
        },
        ttl_seconds: 60,
        reason: "isolated fixture".into(),
        confirmation: None,
    }
}
async fn confirmed(
    state: &AppState,
    profile: &str,
    host: u8,
) -> super::super::api::CreateDiversion {
    let mut request = request(profile, host);
    let row = state
        .scrubber
        .prepare(state, &request, "admin", &state.fence.begin_turn().unwrap())
        .await
        .unwrap();
    request.confirmation = Some(ScrubberController::confirmation(&row).unwrap());
    request
}
#[tokio::test(start_paused = true)]
async fn health_detail_bounds_independent_count_and_profile_waits() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    let (state, repo, _) = fixture(OperationMode::DryRun).await;
    let app = crate::api::create_test_router(state.clone());
    for (database, profiles) in [(true, false), (false, true), (true, true)] {
        repo.stall_active_count.store(database, SeqCst);
        let _busy = profiles.then(|| state.scrubber.runtime.try_lock().unwrap());
        for path in ["/v1/health", "/v1/ready", "/v1/health/detail"] {
            let start = Instant::now();
            let response = tokio::time::timeout(
                Duration::from_secs(6),
                app.clone()
                    .oneshot(Request::get(path).body(Body::empty()).unwrap()),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(response.status(), 200);
            let bytes = axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            if path != "/v1/health/detail" {
                assert_eq!(start.elapsed(), Duration::ZERO);
                assert_eq!(
                    json["status"],
                    if path == "/v1/ready" { "ready" } else { "ok" }
                );
                continue;
            }
            assert_eq!(start.elapsed(), Duration::from_secs(3));
            assert_eq!(json["status"], "degraded");
            assert_eq!(
                json["database"],
                if database {
                    "error: unavailable"
                } else {
                    "connected"
                }
            );
            assert_eq!(
                json.get("active_mitigations"),
                Some(&serde_json::json!((!database).then_some(0)))
            );
            assert_eq!(
                json["speaker"].get("scrubbers_unavailable"),
                profiles.then_some(&serde_json::Value::Bool(true))
            );
            assert_eq!(json["speaker"]["scrubbers"].get("a").is_some(), !profiles);
        }
    }
}

async fn ready(state: &AppState) {
    let mut runtime = state.scrubber.runtime.lock().await;
    runtime.initialized = true;
    runtime.epoch = state.fence.with_observation_epoch(|epoch| epoch);
    for profile in runtime.profiles.values_mut() {
        *profile = ProfileState {
            armed: true,
            ready: true,
            readiness: ReadinessState::Ready,
            valid_until: Some(Instant::now() + Duration::from_secs(10)),
            observed_at: Some(Timestamp::now()),
            latch_reason: None,
        };
    }
}

#[tokio::test]
async fn dry_run_sends_no_window_add_renew_or_delete() {
    let (state, repo, fake) = fixture(OperationMode::DryRun).await;
    let request = confirmed(&state, "a", 20).await;
    let row = state
        .scrubber
        .create(&state, &request, "admin")
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Simulated);
    state.scrubber.tick(&state).await.unwrap();
    state
        .scrubber
        .withdraw(&state, row.id, "admin", "operator withdrawal".into())
        .await
        .unwrap();
    assert_eq!(fake.writes.load(SeqCst), 0);
    assert!(
        repo.list_diversions(&state.settings.pop)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn diversion_scope_refuses_icmp_type_and_code_without_speaker_calls() {
    for mode in [OperationMode::DryRun, OperationMode::Enforced] {
        let (mut state, repo, fake) = fixture(mode).await;
        Arc::get_mut(&mut state)
            .unwrap()
            .settings
            .guardrails
            .allow_icmp_type_code_match = true;
        ready(&state).await;
        for (icmp_type, icmp_code) in [(Some(8), None), (Some(8), Some(0))] {
            let mut request = request("a", 20);
            request.scope.protocol = Some(1);
            request.scope.dst_ports.clear();
            request.scope.icmp_type = icmp_type;
            request.scope.icmp_code = icmp_code;
            let error = state
                .scrubber
                .prepare(
                    &state,
                    &request,
                    "admin",
                    &state.fence.begin_turn().unwrap(),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(&error, PrefixdError::InvalidRequest(message) if message == "diversion scope does not accept ICMP type or code"),
                "{error}"
            );
            assert!(
                state
                    .scrubber
                    .create(&state, &request, "admin")
                    .await
                    .is_err()
            );
            assert_eq!(fake.writes.load(SeqCst), 0);
            assert_eq!(fake.reads.load(SeqCst), 0);
            assert!(
                repo.list_diversions(&state.settings.pop)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }
}

#[tokio::test]
async fn diversion_scope_refuses_tcp_flags_without_speaker_calls() {
    for mode in [OperationMode::DryRun, OperationMode::Enforced] {
        let (mut state, repo, fake) = fixture(mode).await;
        // Even with the manual opt-in on, a diversion never takes request flags.
        Arc::get_mut(&mut state)
            .unwrap()
            .settings
            .guardrails
            .allow_tcp_flags_match = true;
        ready(&state).await;
        let mut request = request("a", 20);
        request.scope.tcp_flags = Some(crate::domain::TcpFlagsMatch {
            set: [crate::domain::TcpFlag::Syn, crate::domain::TcpFlag::Ack].into(),
            not_set: Default::default(),
        });
        let error = state
            .scrubber
            .prepare(
                &state,
                &request,
                "admin",
                &state.fence.begin_turn().unwrap(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&error, PrefixdError::InvalidRequest(message) if message == "diversion scope does not accept TCP flags"),
            "{error}"
        );
        assert!(
            state
                .scrubber
                .create(&state, &request, "admin")
                .await
                .is_err()
        );
        assert_eq!(fake.writes.load(SeqCst), 0);
        assert_eq!(fake.reads.load(SeqCst), 0);
        assert!(
            repo.list_diversions(&state.settings.pop)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

/// A port matches only TCP and UDP packets (RFC 8955), so a diversion that adds
/// one to another protocol would divert nothing.
#[tokio::test]
async fn diversions_refuse_ports_beside_a_protocol_without_them() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    for (vpn, prefix, protocols) in [
        (None, "203.0.113.20/32", [1, 47]),
        (Some("ipv4"), "203.0.113.20/32", [1, 47]),
        (Some("ipv6"), "2001:db8:100::20/128", [58, 47]),
    ] {
        let (mut state, repo, fake) = fixture(OperationMode::Enforced).await;
        let settings = &mut Arc::get_mut(&mut state).unwrap().settings;
        if let Some(family) = vpn {
            let scope = format!("family: {family}\nrd: '64500:40'\nroute_targets: ['64500:777']");
            settings
                .bgp
                .vpn_scopes
                .insert("TRANSIT".into(), crate::config::parse_yaml(&scope).unwrap());
            let profile = &mut settings.scrubber.profiles[0];
            profile.scope = "TRANSIT".into();
            profile.ipv6_target = Some("2001:db8::99".parse().unwrap());
            profile
                .destinations
                .push("2001:db8:100::/48".parse().unwrap());
            state.inventory.write().await.customers[0]
                .prefixes
                .push("2001:db8:100::/48".into());
            let customers = state.inventory.read().await.customers.clone();
            *state.inventory.write().await = crate::config::Inventory::new(customers);
        }
        ready(&state).await;
        let router = crate::api::create_test_router(state.clone());
        let call = async |route: &str, scope: serde_json::Value| {
            let mut body = serde_json::json!({
                "profile": "a", "scope": scope, "ttl_seconds": 60, "reason": "fixture"
            });
            let mut path = format!("/v1/{route}");
            if vpn.is_some() {
                body = serde_json::json!({"scope": "TRANSIT", "diversion": body});
                path = format!("/v1/vpn/{route}");
            }
            let request = Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = router.clone().oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
            (status, answer)
        };
        let scope = |protocol: u8, field: &str, ports: &[u16]| {
            let mut scope = serde_json::json!({"dst_prefix": prefix, "protocol": protocol});
            scope["dst_ports"] = serde_json::json!([]);
            scope[field] = serde_json::json!(ports);
            scope
        };
        for protocol in protocols {
            for route in ["diversions/preview", "diversions"] {
                for ports in [&[2048][..], &[0]] {
                    let (status, answer) = call(route, scope(protocol, "dst_ports", ports)).await;
                    let case = format!("{vpn:?} {route} {protocol} {ports:?}: {answer}");
                    assert_eq!(status, StatusCode::BAD_REQUEST, "{case}");
                    assert_eq!(
                        answer["error"],
                        format!(
                            "invalid request: protocol {protocol} cannot be combined with dst_ports: only TCP and UDP have ports"
                        ),
                        "{case}"
                    );
                }
                // Source ports need UDP, which the match rules already check.
                let (status, answer) = call(route, scope(protocol, "src_ports", &[53])).await;
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
                assert_eq!(answer["code"], "invalid_match", "{answer}");
            }
            let (status, answer) =
                call("diversions/preview", scope(protocol, "dst_ports", &[])).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
        }
        for protocol in [6, 17] {
            let (status, answer) =
                call("diversions/preview", scope(protocol, "dst_ports", &[443])).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
        }
        assert_eq!(fake.writes.load(SeqCst), 0);
        assert!(repo.list_diversions(POP).await.unwrap().is_empty());
        assert!(state.scrubber.profiles().await["a"].armed);
    }
}

/// The refusal is for new requests only: a diversion that 0.31.0 stored with ICMP
/// and a port stays readable, and the restarted controller removes exactly that rule.
#[tokio::test(start_paused = true)]
async fn a_stored_icmp_diversion_with_ports_is_read_and_removed_exactly() {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let mut request = request("a", 20);
    request.scope.protocol = Some(1);
    request.scope.dst_ports = vec![];
    let mut stored = state
        .scrubber
        .prepare(
            &state,
            &request,
            "admin",
            &state.fence.begin_turn().unwrap(),
        )
        .await
        .unwrap();
    // The same match without the port, held by another owner.
    let mut other = stored.rule.clone();
    other.owner = "other-owner".into();
    stored.rule.nlri.dst_ports = vec![2048];
    stored.controller_incarnation = Uuid::new_v4();
    let stored = repo
        .admit_diversion(&stored, &profile("a"), &state.settings.quotas, None)
        .await
        .unwrap();
    let until = Instant::now() + Duration::from_secs(3600);
    for rule in [&stored.rule, &other] {
        let key = rule.nlri.compute_hash();
        fake.rows.lock().unwrap().insert(key, (rule.clone(), until));
    }

    let response = crate::api::create_test_router(state.clone())
        .oneshot(
            Request::get(format!("/v1/diversions/{}", stored.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let read: Diversion = serde_json::from_slice(&body).unwrap();
    assert_eq!(read.rule.nlri.dst_ports, [2048]);

    let mut rows = [stored.clone()];
    renew_pass(&state, &mut rows).await;
    assert_eq!(rows[0].status, DiversionStatus::Withdrawing);
    tokio::time::advance(SERVER_WINDOW_CAP).await;
    renew_pass(&state, &mut rows).await;
    assert_eq!(rows[0].status, DiversionStatus::Withdrawn);
    assert!(rows[0].rule.same_admission(&stored.rule));
    let key = stored.rule.nlri.compute_hash();
    assert!(fake.deleted.lock().unwrap().iter().all(|k| *k == key));
    assert!(fake.added.lock().unwrap().is_empty());
    let left: Vec<_> = fake.rows.lock().unwrap().keys().cloned().collect();
    assert_eq!(left, [other.nlri.compute_hash()]);
}

#[tokio::test]
async fn startup_is_unarmed_and_confirmation_is_exact() {
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    let mut request = confirmed(&state, "a", 20).await;
    assert!(
        state
            .scrubber
            .create(&state, &request, "admin")
            .await
            .is_err()
    );
    ready(&state).await;
    request.confirmation = Some("different target".into());
    assert!(
        state
            .scrubber
            .create(&state, &request, "admin")
            .await
            .is_err()
    );
    assert_eq!(fake.writes.load(SeqCst), 0);
    assert!(
        repo.list_diversions(&state.settings.pop)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(start_paused = true)]
async fn ambiguous_add_keeps_exclusion_until_window_barrier_and_final_absence() {
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    fake.queue_add.store(true, SeqCst);
    let request = confirmed(&state, "a", 20).await;
    let row = state
        .scrubber
        .create(&state, &request, "admin")
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawing);
    assert_eq!(row.windows.len(), 1);
    assert!(!state.scrubber.profiles().await["a"].armed);
    let row = state
        .scrubber
        .withdraw(&state, row.id, "admin", "operator withdrawal".into())
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawing);
    // A late add can recreate the key before its original window ends.
    tokio::time::advance(Duration::from_secs(10)).await;
    fake.release().unwrap();
    assert_eq!(fake.rows.lock().unwrap().len(), 1);
    let other = state
        .scrubber
        .prepare(
            &state,
            &self::request("b", 20),
            "admin",
            &state.fence.begin_turn().unwrap(),
        )
        .await
        .unwrap();
    assert!(
        repo.admit_diversion(&other, &profile("b"), &state.settings.quotas, None)
            .await
            .is_err()
    );
    let row = state
        .scrubber
        .withdraw(&state, row.id, "admin", "operator withdrawal".into())
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawing);
    tokio::time::advance(Duration::from_secs(20)).await;
    let row = state
        .scrubber
        .withdraw(&state, row.id, "admin", "operator withdrawal".into())
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawn);
    assert!(fake.rows.lock().unwrap().is_empty());
    assert!(
        repo.list_diversions(&state.settings.pop)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        !state.scrubber.profiles().await["a"].armed,
        "absence cannot automatically re-arm"
    );
}

#[tokio::test]
async fn failed_profile_cannot_renew_through_a_healthy_profile() {
    let (state, _repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let mut a = state
        .scrubber
        .create(&state, &confirmed(&state, "a", 20).await, "admin")
        .await
        .unwrap();
    let mut b = state
        .scrubber
        .create(&state, &confirmed(&state, "b", 21).await, "admin")
        .await
        .unwrap();
    assert_ne!(a.rule.owner, b.rule.owner);
    let mut runtime = state.scrubber.runtime.lock().await;
    runtime
        .profiles
        .get_mut("a")
        .unwrap()
        .latch("readiness lost");
    state
        .scrubber
        .drive(
            &ScrubberDb::interactive(&state).unwrap(),
            &mut runtime,
            &state.fence.begin_turn().unwrap(),
            &mut a,
        )
        .await
        .unwrap();
    state
        .scrubber
        .drive(
            &ScrubberDb::interactive(&state).unwrap(),
            &mut runtime,
            &state.fence.begin_turn().unwrap(),
            &mut b,
        )
        .await
        .unwrap();
    assert_eq!(a.status, DiversionStatus::Withdrawing);
    let inventory = fake.guarded_inventory().await.unwrap();
    assert!(!inventory.has_key(&a.rule.nlri));
    assert!(inventory.has_key(&b.rule.nlri));
}

#[tokio::test(start_paused = true)]
async fn an_expired_report_latches_even_when_fresh_readiness_later_returns() {
    let (state, _repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let mut row = state
        .scrubber
        .create(&state, &confirmed(&state, "a", 20).await, "admin")
        .await
        .unwrap();
    tokio::time::advance(Duration::from_secs(11)).await;
    // An authenticated status read must latch the stale authorization in memory.
    assert!(!state.scrubber.profiles().await["a"].armed);
    {
        let mut runtime = state.scrubber.runtime.lock().await;
        let profile = runtime.profiles.get_mut("a").unwrap();
        profile.ready = true;
        profile.readiness = ReadinessState::Ready;
        profile.valid_until = Some(Instant::now() + Duration::from_secs(10));
        state
            .scrubber
            .drive(
                &ScrubberDb::interactive(&state).unwrap(),
                &mut runtime,
                &state.fence.begin_turn().unwrap(),
                &mut row,
            )
            .await
            .unwrap();
    }
    assert_eq!(row.status, DiversionStatus::Withdrawing);
    assert!(fake.guarded_inventory().await.unwrap().is_empty());
    let writes = fake.writes.load(SeqCst);
    assert!(
        state
            .scrubber
            .create(&state, &confirmed(&state, "a", 21).await, "admin")
            .await
            .is_err()
    );
    assert_eq!(
        fake.writes.load(SeqCst),
        writes,
        "fresh reports never re-arm a latched profile"
    );
}

/// `announced` follows the real lifecycle, also where the stored row still says
/// `active`.
#[tokio::test(start_paused = true)]
async fn announced_ends_with_the_authorization_not_with_the_stored_status() {
    for end in [
        "nothing",
        "time limit",
        "withdrawal",
        "not ready",
        "readiness expired",
        "failed save",
        "failed read",
        "fence",
        "restart",
    ] {
        let repo = Arc::new(MockRepository::new());
        let fake = Arc::new(Fake::new(repo.clone()));
        let clock = Arc::new(crate::clock::ManualClock::new(Timestamp::now()));
        let state = state_on_with_clock(
            OperationMode::Enforced,
            repo.clone(),
            fake.clone(),
            Some(clock.clone()),
        )
        .await;
        ready(&state).await;
        let announced = async |state: &AppState| {
            let rows = repo.list_diversions(&state.settings.pop).await.unwrap();
            let turn = state.fence.begin_turn().unwrap();
            let announced = state.scrubber.announced(&rows, &turn, state.clock.as_ref());
            let status = rows.first().map(|row| row.status);
            (announced.await.len(), status)
        };
        let active = Some(DiversionStatus::Active);
        let row = state
            .scrubber
            .create(&state, &confirmed(&state, "a", 20).await, "admin")
            .await
            .unwrap();
        assert_eq!(announced(&state).await, (1, active), "{end}");
        let expected = match end {
            "nothing" => (1, active),
            "time limit" => {
                clock.advance(jiff::SignedDuration::from_secs(60));
                (0, active)
            }
            "withdrawal" => {
                state
                    .scrubber
                    .withdraw(&state, row.id, "admin", "attack over".into())
                    .await
                    .unwrap();
                (0, Some(DiversionStatus::Withdrawing))
            }
            // The probe of the fixture finds no monitor.
            "not ready" => {
                state.scrubber.tick(&state).await.unwrap();
                (0, Some(DiversionStatus::Withdrawing))
            }
            "readiness expired" => {
                tokio::time::advance(Duration::from_secs(11)).await;
                (0, active)
            }
            "failed save" => {
                repo.fail_diversion_saves.store(true, SeqCst);
                let _ = state.scrubber.tick(&state).await;
                (0, active)
            }
            "failed read" => {
                repo.fail_diversion_reads.store(true, SeqCst);
                assert!(state.scrubber.tick(&state).await.is_err());
                repo.fail_diversion_reads.store(false, SeqCst);
                (0, active)
            }
            "fence" => {
                state.fence.set(false);
                state.fence.set(true);
                (0, active)
            }
            _ => {
                let next = state_on(OperationMode::Enforced, repo.clone(), fake.clone()).await;
                ready(&next).await;
                assert_eq!(announced(&next).await, (0, active), "{end}");
                continue;
            }
        };
        assert_eq!(announced(&state).await, expected, "{end}");
    }
}

#[tokio::test]
async fn storage_and_fence_loss_stop_renewal_and_latch_in_memory() {
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    state
        .scrubber
        .create(&state, &confirmed(&state, "a", 20).await, "admin")
        .await
        .unwrap();
    let writes = fake.writes.load(SeqCst);
    repo.fail_diversion_reads.store(true, SeqCst);
    assert!(state.scrubber.tick(&state).await.is_err());
    assert!(!state.scrubber.profiles().await["a"].armed);
    assert_eq!(fake.writes.load(SeqCst), writes);
    repo.fail_diversion_reads.store(false, SeqCst);
    ready(&state).await;
    state.fence.set(false);
    state.scrubber.tick(&state).await.unwrap();
    assert!(!state.scrubber.profiles().await["a"].armed);
    assert_eq!(fake.writes.load(SeqCst), writes);
}

#[tokio::test(start_paused = true)]
async fn late_admission_from_an_old_controller_or_epoch_is_drained_without_add() {
    for previous_process in [true, false] {
        let (state, repo, fake) = fixture(OperationMode::Enforced).await;
        ready(&state).await;
        let mut late = state
            .scrubber
            .prepare(
                &state,
                &request("a", 20),
                "original-admin",
                &state.fence.begin_turn().unwrap(),
            )
            .await
            .unwrap();
        if previous_process {
            let old_controller = ScrubberController::new(&state.settings).unwrap();
            late.controller_incarnation = old_controller.incarnation;
        } else {
            state.fence.set(false);
            state.fence.set(true);
        }
        // The new controller has already checked an empty durable inventory.
        ready(&state).await;
        let mut row = repo
            .admit_diversion(&late, &profile("a"), &state.settings.quotas, None)
            .await
            .unwrap();
        let mut runtime = state.scrubber.runtime.lock().await;
        state
            .scrubber
            .drive(
                &ScrubberDb::interactive(&state).unwrap(),
                &mut runtime,
                &state.fence.begin_turn().unwrap(),
                &mut row,
            )
            .await
            .unwrap();
        assert_eq!(row.status, DiversionStatus::Withdrawing);
        assert!(
            row.windows.is_empty(),
            "late commits never receive new authorization"
        );
        assert!(fake.guarded_inventory().await.unwrap().is_empty());
        assert!(fake.windows.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn unknown_same_owner_inventory_stops_renewal_without_deleting_foreign_intent() {
    let (state, _repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let a = state
        .scrubber
        .create(&state, &confirmed(&state, "a", 20).await, "admin")
        .await
        .unwrap();
    let mut unknown = a.rule.clone();
    unknown.nlri.dst_prefix = "203.0.113.99/32".into();
    unknown.revision += 999;
    fake.rows.lock().unwrap().insert(
        unknown.nlri.compute_hash(),
        (unknown.clone(), Instant::now() + Duration::from_secs(30)),
    );
    let writes = fake.writes.load(SeqCst);
    let b = state
        .scrubber
        .create(&state, &confirmed(&state, "a", 21).await, "admin")
        .await
        .unwrap();
    assert_eq!(b.status, DiversionStatus::Withdrawing);
    assert!(!state.scrubber.profiles().await["a"].armed);
    assert_eq!(
        fake.writes.load(SeqCst),
        writes,
        "unknown owned state cannot receive a lease renewal"
    );
    let observed = fake.guarded_inventory().await.unwrap();
    assert!(
        observed
            .iter()
            .any(|entry| entry.rule.same_admission(&unknown)),
        "untracked intent is retained for expiry, never broadly deleted"
    );
}

#[tokio::test]
async fn untracked_local_victim_overlaps_refuse_diversion_without_touching_foreign_rules() {
    for (prefix, guarded) in [
        ("203.0.113.20/32", false),
        ("203.0.113.0/24", false),
        ("203.0.113.20/32", true),
    ] {
        let (state, _repo, fake) = fixture(OperationMode::Enforced).await;
        ready(&state).await;
        let foreign = FlowSpecNlri {
            dst_prefix: prefix.into(),
            protocol: Some(17),
            dst_ports: vec![53],
            ..Default::default()
        };
        if guarded {
            let rule = GuardedRule {
                route_targets: vec![],
                nlri: foreign.clone(),
                target: Some("192.0.2.98".parse().unwrap()),
                redirect_route_target: None,
                owner: "another-tool".into(),
                revision: 999,
                export_community: None,
            };
            fake.rows.lock().unwrap().insert(
                foreign.compute_hash(),
                (rule, Instant::now() + Duration::from_secs(30)),
            );
        } else {
            fake.other_matches.lock().unwrap().push(foreign.clone());
        }
        let row = state
            .scrubber
            .create(&state, &confirmed(&state, "a", 20).await, "admin")
            .await
            .unwrap();
        assert_eq!(row.status, DiversionStatus::Withdrawing);
        assert_eq!(
            fake.writes.load(SeqCst),
            0,
            "a different selector for the same victim cannot bypass exclusion"
        );
        assert!(fake.guarded_inventory().await.unwrap().has_key(&foreign));
        assert!(!state.scrubber.profiles().await["a"].armed);
    }
    let (state, _repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    fake.other_matches.lock().unwrap().push(FlowSpecNlri {
        dst_prefix: "203.0.113.21/32".into(),
        ..Default::default()
    });
    let row = state
        .scrubber
        .create(&state, &confirmed(&state, "a", 20).await, "admin")
        .await
        .unwrap();
    assert_eq!(
        row.status,
        DiversionStatus::Active,
        "unaffected victims remain independent"
    );
}

#[tokio::test(start_paused = true)]
async fn withdrawal_retries_preserve_the_requesting_operator() {
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let mut updates = state.ws_broadcast.subscribe();
    let row = state
        .scrubber
        .create(&state, &confirmed(&state, "a", 20).await, "creator")
        .await
        .unwrap();
    let crate::ws::WsMessage::DiversionUpdated { diversion } = updates.try_recv().unwrap() else {
        panic!("admission must publish its durable diversion snapshot")
    };
    assert_eq!(diversion.id, row.id);
    assert_eq!(
        repo.get_diversion(diversion.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        diversion.status
    );
    let row = state
        .scrubber
        .withdraw(
            &state,
            row.id,
            "withdrawing-admin",
            "operator withdrawal".into(),
        )
        .await
        .unwrap();
    assert_eq!(row.withdrawal_actor.as_deref(), Some("withdrawing-admin"));
    tokio::time::advance(Duration::from_secs(30)).await;
    let row = state
        .scrubber
        .withdraw(
            &state,
            row.id,
            "retrying-admin",
            "operator withdrawal".into(),
        )
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawn);
    let row = repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(row.actor, "creator");
    assert_eq!(row.withdrawal_actor.as_deref(), Some("withdrawing-admin"));
    let audit = row.audit("scrubber_withdrawn");
    assert_eq!(audit.actor_id.as_deref(), Some("withdrawing-admin"));
    assert_eq!(
        audit.details["match"],
        serde_json::to_value(&row.rule.nlri).unwrap()
    );
}

#[tokio::test]
async fn fresh_safelist_prevents_repair_and_ordinary_admission_conflicts() {
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let mut row = state
        .scrubber
        .create(&state, &confirmed(&state, "a", 20).await, "admin")
        .await
        .unwrap();
    repo.insert_safelist("203.0.113.20/32", "admin", None)
        .await
        .unwrap();
    let mut runtime = state.scrubber.runtime.lock().await;
    state
        .scrubber
        .drive(
            &ScrubberDb::interactive(&state).unwrap(),
            &mut runtime,
            &state.fence.begin_turn().unwrap(),
            &mut row,
        )
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawing);
    let mut ordinary = Mitigation::from_intent(
        MitigationIntent {
            event_id: Uuid::new_v4(),
            customer_id: Some("cust_example".into()),
            service_id: None,
            pop: state.settings.pop.clone(),
            match_criteria: MatchCriteria {
                dst_prefix: "203.0.113.20/32".into(),
                ..Default::default()
            },
            action_type: ActionType::Discard,
            action_params: ActionParams::default(),
            ttl_seconds: 60,
            reason: "conflicting intent".into(),

            unban_hold_seconds: 0,
        },
        "203.0.113.20".into(),
        AttackVector::Unknown,
    );
    ordinary.origin_mode = Some(OperationMode::Enforced);
    ordinary.activate();
    assert!(
        repo.admit_mitigation(
            &ordinary,
            &state.settings.quotas,
            &state.settings.blackhole,
            &crate::observability::CreationActor::Operator("admin".into()),
            None
        )
        .await
        .is_err()
    );
}

#[test]
fn readiness_rejects_stale_future_wrong_profile_and_policy_reports() {
    let now = Timestamp::now();
    let profile = profile("a");
    for case in 0..8 {
        let mut report = Readiness {
            profile: "a".into(),
            revision: profile.revision.clone(),
            policy_binding: profile.policy_binding.clone(),
            observed_at: now,
            valid_until: now + jiff::SignedDuration::from_secs(8),
            process_ready: true,
            filters_ready: true,
            target_reachable: true,
            capacity_available: true,
            canary_passed: true,
            export_isolated: true,
            return_leg: None,
        };
        match case {
            0 => {}
            1 => report.profile = "b".into(),
            2 => report.revision = "old".into(),
            3 => report.policy_binding = "other".into(),
            4 => report.observed_at = now + jiff::SignedDuration::from_secs(3),
            5 => report.valid_until = now,
            6 => report.valid_until = now + jiff::SignedDuration::from_secs(11),
            7 => report.canary_passed = false,
            _ => unreachable!(),
        }
        let result = report.state(&profile, now);
        if case == 0 {
            assert!(result.unwrap().ready);
        } else if case == 7 {
            assert!(!result.unwrap().ready);
        } else {
            assert!(result.is_err(), "case {case}");
        }
    }
}

#[tokio::test]
async fn manual_api_refuses_arbitrary_targets_and_operator_role() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    let (state, _repo, fake) = fixture(OperationMode::DryRun).await;
    let router = crate::api::create_test_router(state.clone());
    let body = serde_json::json!({"profile":"a","scope":{"dst_prefix":"203.0.113.20/32","protocol":6,"dst_ports":[443]},"ttl_seconds":60,"reason":"fixture","target":"192.0.2.1"});
    let response = router
        .oneshot(
            Request::post("/v1/diversions/preview")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(fake.writes.load(SeqCst), 0);
    let (mut state, repo, fake) = fixture(OperationMode::DryRun).await;
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.settings.http.auth.mode = crate::config::AuthMode::Credentials;
    let token =
        repo.mint_token_for_test("fixture-token", crate::domain::TokenScope::Operator, None);
    let router = crate::api::create_test_router(state);
    let mut body = body;
    body.as_object_mut().unwrap().remove("target");
    let response = router
        .clone()
        .oneshot(
            Request::post("/v1/diversions/preview")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "operator tokens cannot divert traffic"
    );
    assert_eq!(fake.writes.load(SeqCst), 0);
    for path in [
        "/v1/scrubbers".to_string(),
        "/v1/diversions".to_string(),
        format!("/v1/diversions/{}", Uuid::new_v4()),
    ] {
        let response = router
            .clone()
            .oneshot(Request::get(&path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{path} exposes targets, victims and router peers"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn profile_list_times_out_instead_of_waiting_on_a_stalled_pass() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    let (state, _, _) = fixture(OperationMode::DryRun).await;
    let router = crate::api::create_test_router(state.clone());
    let get = || {
        router
            .clone()
            .oneshot(Request::get("/v1/scrubbers").body(Body::empty()).unwrap())
    };
    let busy = state.scrubber.runtime.lock().await;
    let reply = tokio::time::timeout(Duration::from_secs(4), get())
        .await
        .expect("scrubber list still blocked")
        .unwrap();
    assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(busy);
    assert_eq!(get().await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn profile_shares_windows_within_the_speaker_cap_and_refuses_retargeting() {
    let (mut state, _repo, fake) = fixture(OperationMode::Enforced).await;
    let settings = &mut Arc::get_mut(&mut state).unwrap().settings;
    settings.scrubber.profiles[0].max_active = 100;
    settings.scrubber.profiles[0].max_new_per_minute = 100;
    settings.quotas.max_active_per_customer = 100;
    settings.quotas.max_active_per_pop = 100;
    settings.quotas.max_active_global = 100;
    settings.quotas.max_new_per_minute = 100;
    ready(&state).await;
    for host in 20..100 {
        let row = state
            .scrubber
            .create(&state, &confirmed(&state, "a", host).await, "admin")
            .await
            .unwrap();
        assert_eq!(
            row.status,
            DiversionStatus::Active,
            "all configured capacity stays usable"
        );
    }
    assert_eq!(fake.rows.lock().unwrap().len(), 80);
    assert!(
        fake.windows.lock().unwrap().len() <= 64,
        "live windows must remain within the released owner cap"
    );
    Arc::get_mut(&mut state).unwrap().settings.scrubber.profiles[0].ipv4_target =
        Some("192.0.2.98".parse().unwrap());
    assert!(
        ScrubberController::check_startup(&state).await.is_err(),
        "outstanding snapshots prevent retargeting"
    );
}

/// Without its client, readiness is an error and never "ready". Diversions
/// saved earlier still refuse a startup with scrubbers disabled.
#[tokio::test]
async fn a_missing_readiness_client_fails_closed() {
    let (mut state, _repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let row = state
        .scrubber
        .create(&state, &confirmed(&state, "a", 20).await, "admin")
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Active);
    let writes = fake.writes.load(SeqCst);

    let state = Arc::get_mut(&mut state).unwrap();
    state.scrubber.client = None;
    let error = state.scrubber.probe(&profile("a")).await.err().unwrap();
    assert_eq!(
        error.to_string(),
        PrefixdError::Internal("scrubber readiness client unavailable".into()).to_string()
    );
    let armed = state.scrubber.arm(state, "a", "fixture-v1", "admin").await;
    assert!(armed.is_err(), "a profile was armed without a probe");

    state.settings.scrubber.enabled = false;
    let error = ScrubberController::check_startup(state).await.unwrap_err();
    assert!(error.to_string().contains("drain enforced diversions"));
    assert_eq!(fake.writes.load(SeqCst), writes, "nothing was written");
}

use crate::fixture_tls;

#[tokio::test]
async fn authenticated_https_readiness_refuses_redirects_large_bodies_and_bad_credentials() {
    use axum::{
        Router,
        http::{
            HeaderMap, StatusCode,
            header::{AUTHORIZATION, LOCATION},
        },
        response::IntoResponse,
        routing::get,
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (state, _repo, _fake) = fixture(OperationMode::Enforced).await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let mode = Arc::new(AtomicUsize::new(0));
    let redirected = Arc::new(AtomicUsize::new(0));
    let expected = state.scrubber.tokens["a"].clone();
    let handler_mode = mode.clone();
    let redirect_count = redirected.clone();
    let router=Router::new().route("/readiness",get(move |headers:HeaderMap| {
        let mode=handler_mode.clone();let expected=expected.clone();
        async move {
            if headers.get(AUTHORIZATION).and_then(|value|value.to_str().ok())!=Some(format!("Bearer {expected}").as_str()) { return StatusCode::UNAUTHORIZED.into_response(); }
            match mode.load(SeqCst) {
                1=>(StatusCode::FOUND,[(LOCATION,"/must-not-follow")]).into_response(),
                2=>"x".repeat(5000).into_response(),
                _=>axum::Json(serde_json::json!({"profile":"a","revision":"fixture-v1","policy_binding":"fixture-policy-v1","observed_at":Timestamp::now(),"valid_until":Timestamp::now()+jiff::SignedDuration::from_secs(8),"process_ready":true,"filters_ready":true,"target_reachable":true,"capacity_available":true,"canary_passed":true,"export_isolated":true})).into_response(),
            }
        }
    })).route("/must-not-follow",get(move || { let count=redirect_count.clone();async move {count.fetch_add(1,SeqCst);StatusCode::OK} }));
    let (ca, certificate, key) = fixture_tls::loopback_certificates();
    let tls =
        axum_server::tls_rustls::RustlsConfig::from_pem(certificate.into_bytes(), key.into_bytes())
            .await
            .unwrap();
    let handle = axum_server::Handle::new();
    let server = axum_server::from_tcp_rustls(listener, tls)
        .unwrap()
        .handle(handle.clone())
        .serve(router.into_make_service());
    let server = tokio::spawn(server);
    let mut settings = state.settings.clone();
    let directory = tempfile::tempdir().unwrap();
    let ca_path = directory.path().join("ca.pem");
    std::fs::write(&ca_path, ca).unwrap();
    settings.scrubber.readiness_ca_cert = Some(ca_path);
    let mut controller = ScrubberController::new(&settings).unwrap();
    let mut profile = profile("a");
    profile.readiness_url = format!("https://{address}/readiness");
    assert!(controller.probe(&profile).await.unwrap().ready);
    mode.store(1, SeqCst);
    assert!(controller.probe(&profile).await.is_err());
    assert_eq!(
        redirected.load(SeqCst),
        0,
        "credentials and requests never follow redirects"
    );
    mode.store(2, SeqCst);
    assert!(controller.probe(&profile).await.is_err());
    mode.store(0, SeqCst);
    controller.tokens.insert("a".into(), "wrong-token".into());
    assert!(controller.probe(&profile).await.is_err());
    handle.graceful_shutdown(Some(Duration::from_secs(1)));
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

async fn audits(repo: &MockRepository) -> usize {
    repo.list_audit(&crate::db::ListParams {
        limit: u32::MAX,
        cursor: None,
        start: None,
        end: None,
    })
    .await
    .unwrap()
    .len()
}

/// One lifecycle pass with readiness already refreshed, then the saved rows.
async fn renew_pass(state: &AppState, rows: &mut [Diversion]) {
    state
        .scrubber
        .pass(state, vec![], Instant::now())
        .await
        .unwrap();
    for row in rows.iter_mut() {
        *row = state.repo.get_diversion(row.id).await.unwrap().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn renewal_survives_the_worst_gap_between_lifecycle_passes() {
    // Passes start every five seconds and may each use their whole budget, so
    // consecutive renewals of one owner can be a period plus a budget apart.
    for offset in 0..9 {
        let (state, _repo, _fake) = fixture(OperationMode::Enforced).await;
        ready(&state).await;
        let mut rows = vec![];
        for host in [20, 21] {
            rows.push(
                state
                    .scrubber
                    .create(&state, &confirmed(&state, "a", host).await, "admin")
                    .await
                    .unwrap(),
            );
        }
        tokio::time::advance(Duration::from_secs(offset)).await;
        for _ in 0..5 {
            tokio::time::advance(Duration::from_secs(9)).await;
            ready(&state).await;
            renew_pass(&state, &mut rows).await;
            assert!(
                rows.iter().all(|row| row.status == DiversionStatus::Active),
                "offset {offset}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn steady_lifecycle_passes_write_no_audit_rows() {
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let mut rows = vec![
        state
            .scrubber
            .create(&state, &confirmed(&state, "a", 20).await, "admin")
            .await
            .unwrap(),
    ];
    let before = audits(&repo).await;
    for _ in 0..12 {
        tokio::time::advance(Duration::from_secs(5)).await;
        ready(&state).await;
        renew_pass(&state, &mut rows).await;
    }
    assert_eq!(
        audits(&repo).await,
        before,
        "steady renewal is not an audit event"
    );
    state
        .scrubber
        .withdraw(&state, rows[0].id, "admin", "operator withdrawal".into())
        .await
        .unwrap();
    assert!(
        audits(&repo).await > before,
        "a real transition still audits"
    );
}

#[tokio::test]
async fn abandoned_create_requests_still_record_ambiguous_outcomes() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    fake.stall_add.store(true, SeqCst);
    let request = confirmed(&state, "a", 20).await;
    let body = serde_json::json!({"profile":"a","scope":request.scope,"ttl_seconds":request.ttl_seconds,"reason":request.reason,"confirmation":request.confirmation});
    let call = crate::api::create_test_router(state.clone()).oneshot(
        Request::post("/v1/diversions")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    );
    // The client disconnects while the guarded add is in flight.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), call)
            .await
            .is_err()
    );
    fake.gate.notify_one();
    let mut rows = vec![];
    for _ in 0..200 {
        rows = repo.list_diversions(&state.settings.pop).await.unwrap();
        if rows
            .iter()
            .all(|row| row.status == DiversionStatus::Withdrawing)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].status,
        DiversionStatus::Withdrawing,
        "an abandoned request cannot leave an unrecorded ambiguous add"
    );
    assert!(rows[0].last_error.is_some());
    assert!(!state.scrubber.profiles().await["a"].armed);
}

#[tokio::test]
async fn saved_withdrawal_cannot_move_backwards_or_change_its_reason() {
    let (state, repo, _fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let row = state
        .scrubber
        .create(&state, &confirmed(&state, "a", 20).await, "admin")
        .await
        .unwrap();
    let row = state
        .scrubber
        .withdraw(&state, row.id, "admin", "investigated".into())
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawing);
    assert_eq!(row.withdrawal_reason.as_deref(), Some("investigated"));
    let audit = row.audit("scrubber_withdraw_requested");
    assert_eq!(audit.details["reason"], "investigated");
    for blank in ["", " \t"] {
        assert!(
            state
                .scrubber
                .withdraw(&state, row.id, "admin", blank.into())
                .await
                .is_err(),
            "a withdrawal reason must contain text"
        );
    }
    let mut backwards = row.clone();
    backwards.status = DiversionStatus::Active;
    assert!(
        repo.save_diversion(&backwards, "invalid", None)
            .await
            .is_err()
    );
    let mut reason = row.clone();
    reason.withdrawal_reason = Some("rewritten".into());
    assert!(repo.save_diversion(&reason, "invalid", None).await.is_err());
    let mut actor = row.clone();
    actor.withdrawal_actor = Some("someone-else".into());
    assert!(repo.save_diversion(&actor, "invalid", None).await.is_err());
    let saved = repo.get_diversion(row.id).await.unwrap().unwrap();
    assert_eq!(saved.status, DiversionStatus::Withdrawing);
    assert_eq!(saved.withdrawal_reason, row.withdrawal_reason);
}

#[test]
fn profile_targets_cannot_fall_inside_their_own_destinations() {
    let mut config = ScrubberConfig {
        enabled: true,
        profiles: vec![profile("a")],
        readiness_ca_cert: None,
    };
    config.validate().unwrap();
    config.profiles[0].ipv4_target = Some("203.0.113.99".parse().unwrap());
    assert!(config.validate().is_err());
    config.profiles.clear();
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("at least one profile")
    );
}

#[tokio::test]
async fn api_statuses_distinguish_disabled_and_unknown_resources() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    let (state, _repo, _fake) = fixture(OperationMode::DryRun).await;
    let router = crate::api::create_test_router(state.clone());
    let status = |request: Request<Body>| {
        let router = router.clone();
        async move { router.oneshot(request).await.unwrap().status() }
    };
    let unknown = Uuid::new_v4();
    assert_eq!(
        status(
            Request::get(format!("/v1/diversions/{unknown}"))
                .body(Body::empty())
                .unwrap()
        )
        .await,
        StatusCode::NOT_FOUND
    );
    let withdraw = |body: &'static str| {
        Request::post(format!("/v1/diversions/{unknown}/withdraw"))
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    assert_eq!(
        status(withdraw(r#"{"reason":"attack ended"}"#)).await,
        StatusCode::NOT_FOUND
    );
    // A withdrawal must say why: blank is refused before lookup, missing at the schema.
    for blank in [r#"{"reason":""}"#, r#"{"reason":" \t"}"#] {
        assert_eq!(
            status(withdraw(blank)).await,
            StatusCode::BAD_REQUEST,
            "{blank}"
        );
    }
    assert_eq!(
        status(withdraw("{}")).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // The body is required: a bare POST has no JSON content type.
    assert_eq!(
        status(
            Request::post(format!("/v1/diversions/{unknown}/withdraw"))
                .body(Body::empty())
                .unwrap()
        )
        .await,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    assert_eq!(status(withdraw("")).await, StatusCode::BAD_REQUEST);
    assert_eq!(
        status(
            Request::post("/v1/scrubbers/missing/arm")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"revision":"fixture-v1"}"#))
                .unwrap()
        )
        .await,
        StatusCode::NOT_FOUND
    );
    let (mut state, _repo, _fake) = fixture(OperationMode::DryRun).await;
    Arc::get_mut(&mut state).unwrap().settings.scrubber.enabled = false;
    let router = crate::api::create_test_router(state);
    let body = serde_json::json!({"profile":"a","scope":{"dst_prefix":"203.0.113.20/32","protocol":6,"dst_ports":[443]},"ttl_seconds":60,"reason":"fixture"});
    let response = router
        .oneshot(
            Request::post("/v1/diversions/preview")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::CONFLICT,
        "disabled is not a server error"
    );
}

#[tokio::test(start_paused = true)]
async fn many_active_diversions_renew_once_per_owner_and_slow_exports_only_degrade_evidence() {
    let (mut state, repo, fake) = fixture(OperationMode::Enforced).await;
    let settings = &mut Arc::get_mut(&mut state).unwrap().settings;
    settings.scrubber.profiles[0].max_active = 1000;
    settings.scrubber.profiles[0].max_new_per_minute = 1000;
    settings.quotas.max_active_per_customer = 1000;
    settings.quotas.max_active_per_pop = 1000;
    settings.quotas.max_active_global = 1000;
    settings.quotas.max_new_per_minute = 1000;
    ready(&state).await;
    for host in 1..=250 {
        let row = state
            .scrubber
            .create(&state, &confirmed(&state, "a", host).await, "admin")
            .await
            .unwrap();
        assert_eq!(row.status, DiversionStatus::Active);
    }
    let (reads, renewals, windows) = (
        fake.reads.load(SeqCst),
        fake.renewals.load(SeqCst),
        fake.sequence.load(SeqCst),
    );
    fake.export_delay.store(400, SeqCst);
    let before = audits(&repo).await;
    ready(&state).await;
    let started = Instant::now();
    state.scrubber.pass(&state, vec![], started).await.unwrap();
    assert!(
        Instant::now() - started <= EXPORT_BUDGET,
        "export reads stop inside the pass budget"
    );
    assert_eq!(
        fake.reads.load(SeqCst) - reads,
        2,
        "one inventory read and one read-back per pass"
    );
    assert_eq!(
        fake.renewals.load(SeqCst) - renewals,
        1,
        "one renewal per owner"
    );
    assert!(
        fake.sequence.load(SeqCst) - windows <= 1,
        "at most one window per owner"
    );
    // Seven reads complete and the eighth reaches the budget.
    assert_eq!(fake.export_reads.load(SeqCst), 250 + 8);
    assert_eq!(state.scrubber.runtime.lock().await.export_cursor, 8);
    let rows = repo.list_diversions(&state.settings.pop).await.unwrap();
    assert!(rows.iter().all(|row| row.status == DiversionStatus::Active));
    let degraded: Vec<_> = rows
        .iter()
        .filter_map(|row| row.export_observation.as_ref()?.error.as_ref())
        .collect();
    assert_eq!(degraded.len(), 1, "a cut-off read is historical evidence");
    assert_eq!(
        audits(&repo).await,
        before + 1,
        "only the changed evidence is persisted"
    );
    assert!(state.scrubber.profiles().await["a"].armed);
    // A stalled export observer degrades evidence and never latches.
    fake.export_delay.store(60_000, SeqCst);
    ready(&state).await;
    let started = Instant::now();
    state.scrubber.pass(&state, vec![], started).await.unwrap();
    assert!(Instant::now() - started <= EXPORT_BUDGET);
    assert!(state.scrubber.profiles().await["a"].armed);
    assert!(
        repo.list_diversions(&state.settings.pop)
            .await
            .unwrap()
            .iter()
            .all(|row| row.status == DiversionStatus::Active)
    );
}

#[tokio::test(start_paused = true)]
async fn draining_another_controllers_admission_waits_the_server_window_cap() {
    let (state, repo, fake) = fixture(OperationMode::Enforced).await;
    ready(&state).await;
    let mut late = state
        .scrubber
        .prepare(
            &state,
            &request("a", 20),
            "original-admin",
            &state.fence.begin_turn().unwrap(),
        )
        .await
        .unwrap();
    // A previous process may have issued windows longer than this one's.
    late.controller_incarnation = Uuid::new_v4();
    let mut row = repo
        .admit_diversion(&late, &profile("a"), &state.settings.quotas, None)
        .await
        .unwrap();
    let mut runtime = state.scrubber.runtime.lock().await;
    state
        .scrubber
        .drive(
            &ScrubberDb::interactive(&state).unwrap(),
            &mut runtime,
            &state.fence.begin_turn().unwrap(),
            &mut row,
        )
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawing);
    tokio::time::advance(Duration::from_secs(u64::from(WINDOW_SECONDS) + 1)).await;
    state
        .scrubber
        .drive(
            &ScrubberDb::interactive(&state).unwrap(),
            &mut runtime,
            &state.fence.begin_turn().unwrap(),
            &mut row,
        )
        .await
        .unwrap();
    assert_eq!(
        row.status,
        DiversionStatus::Withdrawing,
        "this process's window lifetime cannot bound another's"
    );
    tokio::time::advance(SERVER_WINDOW_CAP).await;
    state
        .scrubber
        .drive(
            &ScrubberDb::interactive(&state).unwrap(),
            &mut runtime,
            &state.fence.begin_turn().unwrap(),
            &mut row,
        )
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawn);
    assert!(fake.windows.lock().unwrap().is_empty());
}

#[test]
fn source_only_inventory_blocks_diversion_across_rds() {
    let source_only = FlowSpecNlri {
        scope: Some(VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, "64500:41").unwrap()),
        src_prefix: Some("198.51.100.0/24".into()),
        ..Default::default()
    };
    let inventory = GuardedInventory {
        entries: vec![],
        other_matches: vec![source_only],
    };
    let observed = Observed::new(&inventory, &[]).unwrap();
    let victim: std::net::IpAddr = "203.0.113.1".parse().unwrap();
    assert!(
        observed
            .selectors
            .iter()
            .any(|(prefix, _)| prefix.contains(&victim))
    );
}

#[tokio::test]
async fn configured_vpn_profile_freezes_rd_and_rt_in_guarded_admission() {
    let (mut state, _, _) = fixture(OperationMode::DryRun).await;
    let configured = Arc::get_mut(&mut state).unwrap();
    let scope: crate::config::VpnScopeConfig =
        crate::config::parse_yaml("family: ipv4\nrd: '64500:40'\nroute_targets: ['64500:777']")
            .unwrap();
    configured
        .settings
        .bgp
        .vpn_scopes
        .insert("TRANSIT".into(), scope);
    configured.settings.scrubber.profiles[0].scope = "TRANSIT".into();
    let row = state
        .scrubber
        .prepare(
            &state,
            &request("a", 20),
            "admin",
            &state.fence.begin_turn().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(row.rule.nlri.scope.as_ref().unwrap().rd(), "64500:40");
    assert_eq!(row.rule.route_targets, ["64500:777"]);
    let original_confirmation = ScrubberController::confirmation(&row).unwrap();
    let mut changed_targets = row.clone();
    changed_targets.rule.route_targets = vec!["64500:778".into()];
    assert_ne!(
        original_confirmation,
        ScrubberController::confirmation(&changed_targets).unwrap()
    );
    assert!(
        ScrubberController::scope_agrees(&state, &state.settings.scrubber.profiles[0], &row.rule)
            .unwrap()
    );
    let mut saved = row.rule.clone();
    saved.route_targets = vec!["64500:778".into()];
    assert!(
        !ScrubberController::scope_agrees(&state, &state.settings.scrubber.profiles[0], &saved)
            .unwrap()
    );
    let mut wrong = request("a", 20);
    wrong.scope.scope =
        Some(VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, "64500:41").unwrap());
    assert!(
        state
            .scrubber
            .prepare(&state, &wrong, "admin", &state.fence.begin_turn().unwrap())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn vpn_diversion_routes_authenticate_before_scope_lookup_and_refuse_mismatches() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    for authorized in [false, true] {
        let (mut state, repo, fake) = fixture(OperationMode::DryRun).await;
        let inner = Arc::get_mut(&mut state).unwrap();
        inner.settings.http.auth.mode = crate::config::AuthMode::Credentials;
        let token =
            repo.mint_token_for_test("fixture-token", crate::domain::TokenScope::Operator, None);
        let router = crate::api::create_test_router(state.clone());
        for path in ["/v1/vpn/diversions", "/v1/vpn/diversions/preview"] {
            let body = serde_json::json!({"scope":"MISSING","diversion":{
                "profile":"missing","scope":{"dst_prefix":"203.0.113.20/32","protocol":6,"dst_ports":[443]},
                "ttl_seconds":60,"reason":"fixture"
            }});
            let mut req = Request::post(path).header("content-type", "application/json");
            if authorized {
                req = req.header("authorization", format!("Bearer {token}"));
            }
            let response = router
                .clone()
                .oneshot(req.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                if authorized {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
        }
        assert!(
            repo.list_diversions(&state.settings.pop)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(fake.writes.load(SeqCst), 0);
        assert_eq!(fake.reads.load(SeqCst), 0);
    }
    let (mut state, repo, fake) = fixture(OperationMode::DryRun).await;
    let inner = Arc::get_mut(&mut state).unwrap();
    inner.settings.bgp.vpn_scopes.insert(
        "TRANSIT".into(),
        crate::config::parse_yaml("family: ipv4\nrd: '64500:40'\nroute_targets: ['64500:777']")
            .unwrap(),
    );
    inner.settings.scrubber.profiles[0].scope = "TRANSIT".into();
    let router = crate::api::create_test_router(state.clone());
    for path in ["/v1/vpn/diversions", "/v1/vpn/diversions/preview"] {
        for case in ["global", "unknown", "profile", "rd", "extra"] {
            let mut body = serde_json::json!({"scope":"TRANSIT","diversion":{
                "profile":"a","scope":{"dst_prefix":"203.0.113.20/32","protocol":6,"dst_ports":[443]},
                "ttl_seconds":60,"reason":"fixture"
            }});
            match case {
                "global" => body["scope"] = "global".into(),
                "unknown" => body["scope"] = "MISSING".into(),
                "profile" => body["diversion"]["profile"] = "b".into(),
                "rd" => {
                    body["diversion"]["scope"]["scope"] =
                        serde_json::json!({"family":"ipv4","rd":"64500:41"})
                }
                "extra" => body["fallback"] = true.into(),
                _ => unreachable!(),
            }
            let response = router
                .clone()
                .oneshot(
                    Request::post(path)
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                if case == "extra" {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::BAD_REQUEST
                },
                "{path}: {case}"
            );
        }
    }
    assert!(
        repo.list_diversions(&state.settings.pop)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(fake.writes.load(SeqCst), 0);
    assert_eq!(fake.reads.load(SeqCst), 0);
}

#[tokio::test]
async fn vpn_diversion_routes_acknowledge_both_families_and_keep_confirmation() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    for (family, name, prefix, target) in [
        ("ipv4", "TRANSIT4", "203.0.113.20/32", "192.0.2.99"),
        ("ipv6", "TRANSIT6", "2001:db8:100::20/128", "2001:db8::99"),
    ] {
        let (mut state, repo, fake) = fixture(OperationMode::DryRun).await;
        let inner = Arc::get_mut(&mut state).unwrap();
        inner.settings.bgp.vpn_scopes.insert(
            name.into(),
            crate::config::parse_yaml(&format!(
                "family: {family}\nrd: '64500:40'\nroute_targets: ['64500:777']"
            ))
            .unwrap(),
        );
        let profile = &mut inner.settings.scrubber.profiles[0];
        profile.scope = name.into();
        if family == "ipv6" {
            profile.ipv6_target = Some(target.parse().unwrap());
            profile.destinations = vec!["2001:db8:100::/48".parse().unwrap()];
        }
        if family == "ipv6" {
            let mut inventory = state.inventory.write().await;
            let mut customer = inventory.customers[0].clone();
            customer.prefixes = vec!["2001:db8:100::/48".into()];
            customer.services.clear();
            *inventory = crate::config::Inventory::new(vec![customer]);
        }
        let router = crate::api::create_test_router(state.clone());
        let mut body = serde_json::json!({"scope":name,"diversion":{
            "profile":"a","scope":{"dst_prefix":prefix,"protocol":6,"dst_ports":[443]},
            "ttl_seconds":60,"reason":"operator scope confirmation"
        }});
        let preview = router
            .clone()
            .oneshot(
                Request::post("/v1/vpn/diversions/preview")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preview.status(), StatusCode::OK, "{family}");
        let preview: serde_json::Value =
            serde_json::from_slice(&to_bytes(preview.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(preview["candidate"]["profile"]["scope"], name);
        assert_eq!(
            preview["candidate"]["rule"]["nlri"]["scope"],
            serde_json::json!({"family":family,"rd":"64500:40"})
        );
        assert_eq!(
            preview["candidate"]["rule"]["route_targets"],
            serde_json::json!(["64500:777"])
        );
        assert!(
            repo.list_diversions(&state.settings.pop)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(fake.writes.load(SeqCst), 0);
        body["diversion"]["confirmation"] = preview["confirmation"].clone();
        let created = router
            .oneshot(
                Request::post("/v1/vpn/diversions")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::ACCEPTED, "{family}");
        let created: Diversion =
            serde_json::from_slice(&to_bytes(created.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        let saved = repo.get_diversion(created.id).await.unwrap().unwrap();
        assert_eq!(saved.status, DiversionStatus::Simulated);
        assert_eq!(saved.profile.scope, name);
        assert_eq!(saved.rule.nlri.scope.as_ref().unwrap().rd(), "64500:40");
        assert_eq!(saved.rule.route_targets, ["64500:777"]);
        assert_eq!(saved.reason, "operator scope confirmation");
        assert_eq!(saved.actor, "anonymous");
        assert!(
            repo.list_diversions(&state.settings.pop)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(fake.writes.load(SeqCst), 0);
    }
}

#[test]
fn vrf_profiles_canonicalize_action_rt_and_refuse_mixed_targets() {
    let legacy = profile("a");
    let legacy_json = serde_json::to_value(&legacy).unwrap();
    assert!(legacy_json.get("redirect_route_target").is_none());
    let mut input = legacy_json;
    input["ipv4_target"] = serde_json::Value::Null;
    input["ipv6_target"] = serde_json::Value::Null;
    input["redirect_route_target"] = "65536:888".into();
    let configured: ScrubberProfile = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(configured.redirect_route_target.as_deref(), Some("1.0:888"));
    let mut config = ScrubberConfig {
        enabled: true,
        profiles: vec![configured],
        readiness_ca_cert: None,
    };
    assert!(
        config.validate().is_err(),
        "global VRF redirect profile is refused before any RPC"
    );
    config.profiles[0].scope = "TRANSIT".into();
    config.validate().unwrap();
    assert_eq!(
        config.profiles[0]
            .snapshot()
            .redirect_route_target
            .as_deref(),
        Some("1.0:888")
    );
    config.profiles[0].ipv4_target = legacy.ipv4_target;
    assert!(config.validate().is_err());
    input["redirect_route_target"] = "not-a-route-target".into();
    assert!(serde_json::from_value::<ScrubberProfile>(input).is_err());
}

#[test]
fn vpn_profiles_resolve_their_scope_family_and_action_rt_at_startup() {
    let blackhole = crate::config::BlackholeConfig::default();
    let mut bgp: crate::config::BgpConfig =
        crate::config::parse_yaml("backend: mock\nlocal_asn: 65000\nrouter_id: 192.0.2.1\n")
            .unwrap();
    let mut config = ScrubberConfig {
        enabled: true,
        profiles: vec![profile("a")],
        readiness_ca_cert: None,
    };
    // Global IP-target profiles need no VPN scope.
    config.validate_with(&blackhole, &bgp).unwrap();
    let check = |config: &ScrubberConfig, bgp: &crate::config::BgpConfig| {
        config
            .validate_with(&blackhole, bgp)
            .unwrap_err()
            .to_string()
    };

    config.profiles[0].scope = "TRANSIT".into();
    // Negative control: profile-local validation alone accepts the unknown scope.
    config.validate().unwrap();
    assert!(check(&config, &bgp).contains("scrubber profile a: unknown VPN scope TRANSIT"));

    bgp.vpn_scopes.insert(
        "TRANSIT".into(),
        crate::config::parse_yaml("family: ipv4\nrd: '64500:40'\nroute_targets: ['64500:777']")
            .unwrap(),
    );
    config.validate_with(&blackhole, &bgp).unwrap();

    bgp.vpn_scopes.insert(
        "TRANSIT6".into(),
        crate::config::parse_yaml("family: ipv6\nrd: '64500:41'\nroute_targets: ['64500:778']")
            .unwrap(),
    );
    let mut ipv6 = config.clone();
    let p6 = &mut ipv6.profiles[0];
    p6.scope = "TRANSIT6".into();
    p6.ipv4_target = None;
    p6.ipv6_target = Some("2001:db8:ffff::99".parse().unwrap());
    p6.destinations = vec!["2001:db8:100::/48".parse().unwrap()];
    ipv6.validate_with(&blackhole, &bgp).unwrap();

    // Negative control for each case: profile-local validation accepts it.
    let family = |base: &ScrubberConfig, edit: &dyn Fn(&mut ScrubberProfile), expected: &str| {
        let mut changed = base.clone();
        edit(&mut changed.profiles[0]);
        changed.validate().unwrap();
        let error = check(&changed, &bgp);
        assert!(
            error.contains(&format!("scrubber profile a: {expected}")),
            "{error}"
        );
    };
    let v4 = "VPN scope TRANSIT is ipv4";
    family(
        &config,
        &|p| p.destinations.push("2001:db8:100::/48".parse().unwrap()),
        &format!("destination 2001:db8:100::/48 is not ipv4; {v4}"),
    );
    family(
        &config,
        &|p| p.ipv6_target = Some("2001:db8::99".parse().unwrap()),
        &format!("ipv6_target is set; {v4}"),
    );
    family(
        &config,
        &|p| {
            p.ipv4_target = None;
            p.ipv6_target = Some("2001:db8::99".parse().unwrap());
        },
        &format!("ipv4_target is missing; {v4}"),
    );
    let v6 = "VPN scope TRANSIT6 is ipv6";
    family(
        &ipv6,
        &|p| p.destinations.push("203.0.113.0/24".parse().unwrap()),
        &format!("destination 203.0.113.0/24 is not ipv6; {v6}"),
    );
    family(
        &ipv6,
        &|p| p.ipv4_target = Some("192.0.2.99".parse().unwrap()),
        &format!("ipv4_target is set; {v6}"),
    );
    family(
        &ipv6,
        &|p| {
            p.ipv6_target = None;
            p.ipv4_target = Some("192.0.2.99".parse().unwrap());
        },
        &format!("ipv6_target is missing; {v6}"),
    );

    let profile = &mut config.profiles[0];
    profile.ipv4_target = None;
    profile.redirect_route_target = Some("64500:777".into());
    config.validate().unwrap();
    assert!(check(&config, &bgp).contains("redirect_route_target must differ"));
    config.profiles[0].redirect_route_target = Some("64500:888".into());
    config.validate_with(&blackhole, &bgp).unwrap();
}

#[tokio::test(start_paused = true)]
async fn vrf_diversion_keeps_action_target_in_confirmation_audit_and_readiness_drain() {
    let (mut state, repo, fake) = fixture(OperationMode::Enforced).await;
    let configured = Arc::get_mut(&mut state).unwrap();
    configured.settings.bgp.vpn_scopes.insert(
        "TRANSIT".into(),
        crate::config::parse_yaml("family: ipv4\nrd: '64500:40'\nroute_targets: ['64500:777']")
            .unwrap(),
    );
    let profile = &mut configured.settings.scrubber.profiles[0];
    profile.scope = "TRANSIT".into();
    profile.ipv4_target = None;
    profile.redirect_route_target = Some("64500:888".into());
    ready(&state).await;
    let req = confirmed(&state, "a", 20).await;
    assert!(
        req.confirmation
            .as_deref()
            .unwrap()
            .contains("VRF RT 64500:888")
    );
    let mut row = state
        .scrubber
        .create(&state, &req, "original-admin")
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Active);
    assert_eq!(row.rule.target, None);
    assert_eq!(row.rule.redirect_route_target.as_deref(), Some("64500:888"));
    assert_eq!(row.rule.route_targets, ["64500:777"]);
    let audit = serde_json::to_value(row.audit("scrubber_admit")).unwrap();
    assert!(audit.to_string().contains("redirect_route_target"));
    assert!(audit.to_string().contains("64500:888"));
    let mut changed = row.clone();
    changed.rule.redirect_route_target = Some("64500:889".into());
    assert!(
        repo.save_diversion(&changed, "invalid_action_retarget", None)
            .await
            .is_err()
    );
    let mut runtime = state.scrubber.runtime.lock().await;
    runtime
        .profiles
        .get_mut("a")
        .unwrap()
        .latch("configured VRF clean-path canary failed");
    state
        .scrubber
        .drive(
            &ScrubberDb::interactive(&state).unwrap(),
            &mut runtime,
            &state.fence.begin_turn().unwrap(),
            &mut row,
        )
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawing);
    assert_eq!(row.rule.redirect_route_target.as_deref(), Some("64500:888"));
    tokio::time::advance(Duration::from_secs(WINDOW_SECONDS.into())).await;
    state
        .scrubber
        .drive(
            &ScrubberDb::interactive(&state).unwrap(),
            &mut runtime,
            &state.fence.begin_turn().unwrap(),
            &mut row,
        )
        .await
        .unwrap();
    assert_eq!(row.status, DiversionStatus::Withdrawn);
    assert!(fake.rows.lock().unwrap().is_empty());
    assert!(!runtime.profiles["a"].armed);
}

/// `prefixdctl rollback` writes a saved snapshot again and compares its hash.
#[test]
fn export_observations_keep_the_text_of_their_time() {
    for time in ["10:00:00Z", "10:00:00.120Z", "10:00:00.123400Z"] {
        let text = format!(r#"{{"observed_at":"2026-12-22T{time}","peers":[],"error":null}}"#);
        let read: DiversionExportObservation = serde_json::from_str(&text).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), text);
    }
}

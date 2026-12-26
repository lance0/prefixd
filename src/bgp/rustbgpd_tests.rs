use super::*;
use crate::test_support::{CapturedLogs, capture};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering::SeqCst},
};
use tonic::{Response, Status};

/// Match components of a leased rule and the owner holding it.
type HeldOwner = (Vec<pb::FlowSpecComponent>, String);

#[derive(Clone, Default)]
struct Fake {
    rules: Arc<Mutex<Vec<pb::AddFlowSpecRequest>>>,
    mode: Arc<AtomicUsize>,
    refusal: Arc<Mutex<Option<Status>>>,
    attempts: Arc<AtomicUsize>,
    deletes: Arc<AtomicUsize>,
    delete_requests: Arc<Mutex<Vec<pb::DeleteFlowSpecRequest>>>,
    health_calls: Arc<AtomicUsize>,
    families: Arc<Mutex<Vec<i32>>>,
    /// Injection owner per leased rule, by match components.
    owners: Arc<Mutex<Vec<HeldOwner>>>,
    leased: Arc<Mutex<Vec<pb::AddLeasedFlowSpecRequest>>>,
    delete_owners: Arc<Mutex<Vec<String>>>,
    /// Raw guarded rows returned after the ordinary rules of their family.
    guarded_rows: Arc<Mutex<Vec<pb::FlowSpecRouteEntry>>>,
}

const FLOWSPEC_LEASE_EXPIRED: usize = 31;

impl Fake {
    fn owner_of(&self, components: &[pb::FlowSpecComponent]) -> String {
        self.owners
            .lock()
            .unwrap()
            .iter()
            .find(|(held, _)| held.as_slice() == components)
            .map(|(_, owner)| owner.clone())
            .unwrap_or_default()
    }
}

fn auth<T>(request: &Request<T>) -> std::result::Result<(), Status> {
    if request
        .metadata()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        != Some("Bearer test-secret")
    {
        return Err(Status::unauthenticated("denied"));
    }
    assert!(request.metadata().contains_key("grpc-timeout"));
    Ok(())
}

#[tonic::async_trait]
impl pb::control_service_server::ControlService for Fake {
    async fn check_liveness(
        &self,
        request: Request<pb::CheckLivenessRequest>,
    ) -> std::result::Result<Response<pb::CheckLivenessResponse>, Status> {
        auth(&request)?;
        match self.mode.load(SeqCst) {
            41 => Err(Status::permission_denied("secret upstream diagnostic")),
            42 => Ok(Response::new(pb::CheckLivenessResponse { incarnation: 0 })),
            _ => Ok(Response::new(pb::CheckLivenessResponse {
                incarnation: 0xfeed,
            })),
        }
    }

    async fn get_health(
        &self,
        request: Request<pb::HealthRequest>,
    ) -> std::result::Result<Response<pb::HealthResponse>, Status> {
        self.health_calls.fetch_add(1, SeqCst);
        auth(&request)?;
        match self.mode.load(SeqCst) {
            20 => return Err(Status::unavailable("secret upstream diagnostic")),
            21 => return Err(Status::permission_denied("secret upstream diagnostic")),
            22 => {
                return Ok(Response::new(pb::HealthResponse {
                    healthy: false,
                    uptime_seconds: 0,
                    daemon_version: String::new(),
                    ..Default::default()
                }));
            }
            _ => {}
        }
        let daemon_version = match self.mode.load(SeqCst) {
            23 => "0.87.0",
            24 => "0.88.0",
            25 => "0.89.0-dev",
            _ => "observed-daemon-version",
        };
        Ok(Response::new(pb::HealthResponse {
            healthy: true,
            uptime_seconds: 123,
            daemon_version: daemon_version.into(),
            ..Default::default()
        }))
    }
}

#[test]
fn daemon_versions_parse_as_major_minor_patch() {
    assert_eq!(parse_version("0.79.0"), Some([0, 79, 0]));
    assert_eq!(parse_version("1.2.3-rc.1+build"), Some([1, 2, 3]));
    for bad in ["", "0.79", "0.79.0.1", "v0.79.0", "observed-daemon-version"] {
        assert_eq!(parse_version(bad), None, "{bad}");
    }
    assert!(parse_version("0.100.0").unwrap() > MINIMUM_DAEMON_VERSION);
}

#[tokio::test]
async fn startup_refuses_a_daemon_older_than_the_minimum_contract() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fake = Fake::default();
    let incoming = futures_util::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(pb::control_service_server::ControlServiceServer::new(
                fake.clone(),
            ))
            .serve_with_incoming(incoming),
    );
    let config = RustBgpdConfig {
        endpoint: format!("http://{address}"),
        bearer_token_env: "unused".into(),
        ..Default::default()
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    for mode in [24, 25] {
        fake.mode.store(mode, SeqCst);
        speaker.require_minimum_version().await.unwrap();
    }
    fake.mode.store(23, SeqCst);
    let error = speaker
        .require_minimum_version()
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(
        error,
        "rustbgpd 0.87.0 is older than the minimum 0.88.0; upgrade the speaker first"
    );
    // No version, an unreadable one or a failed read refuses too, without upstream detail.
    for (mode, expected) in [
        (22, "no readable version"),
        (0, "no readable version"),
        (21, "cannot read the rustbgpd version"),
    ] {
        fake.mode.store(mode, SeqCst);
        let error = speaker
            .require_minimum_version()
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("secret"), "{error}");
    }
    server.abort();
}

#[tokio::test]
async fn authenticated_daemon_metadata_preserves_missing_zero_and_failed_observations() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fake = Fake::default();
    let incoming = futures_util::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(pb::control_service_server::ControlServiceServer::new(
                fake.clone(),
            ))
            .serve_with_incoming(incoming),
    );
    let config = RustBgpdConfig {
        endpoint: format!("http://{address}"),
        bearer_token_env: "unused".into(),
        ..Default::default()
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    let health = speaker.daemon_health().await.unwrap();
    assert_eq!(health.version.as_deref(), Some("observed-daemon-version"));
    assert_eq!(health.uptime_seconds, 123);
    assert!(health.ready);
    fake.mode.store(22, SeqCst);
    let health = speaker.daemon_health().await.unwrap();
    assert!(health.version.is_none());
    assert_eq!(health.uptime_seconds, 0);
    assert!(!health.ready);
    for (mode, expected_attempts) in [(20, 3), (21, 1)] {
        fake.mode.store(mode, SeqCst);
        let before = fake.health_calls.load(SeqCst);
        let error = speaker.daemon_health().await.unwrap_err().to_string();
        assert_eq!(fake.health_calls.load(SeqCst), before + expected_attempts);
        assert!(!error.contains("secret"));
    }
    for (mode, expected) in [(0, 0xfeed), (42, 0)] {
        fake.mode.store(mode, SeqCst);
        assert_eq!(speaker.incarnation().await.unwrap(), expected);
    }
    fake.mode.store(41, SeqCst);
    let error = speaker.incarnation().await.unwrap_err().to_string();
    assert!(!error.contains("secret"));
    assert!(error.contains("CheckLiveness"));
    fake.mode.store(0, SeqCst);
    let rejected = RustBgpdAnnouncer::connect_with_token(&config, "wrong-token")
        .await
        .unwrap();
    let before = fake.health_calls.load(SeqCst);
    assert!(rejected.daemon_health().await.is_err());
    assert!(rejected.incarnation().await.is_err());
    assert_eq!(fake.health_calls.load(SeqCst), before + 1);
    server.abort();
}

#[tonic::async_trait]
impl pb::injection_service_server::InjectionService for Fake {
    async fn add_flow_spec(
        &self,
        request: Request<pb::AddFlowSpecRequest>,
    ) -> std::result::Result<Response<pb::AddFlowSpecResponse>, Status> {
        let attempt = self.attempts.fetch_add(1, SeqCst);
        auth(&request)?;
        if let Some(status) = self.refusal.lock().unwrap().clone() {
            return Err(status);
        }
        match self.mode.load(SeqCst) {
            1 => return Err(Status::unavailable("temporary")),
            2 => return Err(Status::invalid_argument("bad input")),
            3 => return Ok(Response::new(pb::AddFlowSpecResponse { outcome: 0 })),
            9 if attempt == 0 => return Err(Status::unavailable("once")),
            10 => return Err(Status::deadline_exceeded("deadline")),
            11 => tokio::time::sleep(Duration::from_secs(60)).await,
            _ => {}
        }
        let request = request.into_inner();
        assert!(matches!(request.afi_safi, 3 | 4));
        // The daemon requires strictly ascending component types and does not reorder.
        assert!(
            request
                .components
                .windows(2)
                .all(|c| c[0].r#type < c[1].r#type)
        );
        let mut rules = self.rules.lock().unwrap();
        let existing = rules.iter().position(|old| {
            old.afi_safi == request.afi_safi && old.components == request.components
        });
        let outcome = match existing {
            Some(index) if rules[index] == request => 3,
            Some(index) => {
                rules[index] = request;
                2
            }
            None => {
                rules.push(request);
                1
            }
        };
        Ok(Response::new(pb::AddFlowSpecResponse { outcome }))
    }

    async fn add_leased_flow_spec(
        &self,
        request: Request<pb::AddLeasedFlowSpecRequest>,
    ) -> std::result::Result<Response<pb::AddLeasedFlowSpecResponse>, Status> {
        auth(&request)?;
        if let Some(status) = self.refusal.lock().unwrap().clone() {
            return Err(status);
        }
        let request = request.into_inner();
        self.leased.lock().unwrap().push(request.clone());
        let rule = request.rule.unwrap();
        self.owners
            .lock()
            .unwrap()
            .push((rule.components.clone(), request.lease.unwrap().owner));
        let mut rules = self.rules.lock().unwrap();
        rules.retain(|old| old.afi_safi != rule.afi_safi || old.components != rule.components);
        rules.push(rule);
        Ok(Response::new(pb::AddLeasedFlowSpecResponse {
            result: Some(pb::AddFlowSpecResponse { outcome: 1 }),
            generation: Some(LIVE),
        }))
    }

    async fn delete_flow_spec(
        &self,
        request: Request<pb::DeleteFlowSpecRequest>,
    ) -> std::result::Result<Response<pb::DeleteFlowSpecResponse>, Status> {
        self.deletes.fetch_add(1, SeqCst);
        auth(&request)?;
        if let Some(status) = self.refusal.lock().unwrap().clone() {
            return Err(status);
        }
        let request = request.into_inner();
        assert!(request.allow_missing);
        assert!(!request.override_owner, "prefixd never overrides the owner");
        self.delete_requests.lock().unwrap().push(request.clone());
        self.delete_owners
            .lock()
            .unwrap()
            .push(request.owner.clone());
        if self.rules.lock().unwrap().iter().any(|old| {
            old.afi_safi == request.afi_safi
                && old.rd == request.rd
                && old.components == request.components
        }) && self.owner_of(&request.components) != request.owner
        {
            return Err(Status::failed_precondition("key is held by another owner"));
        }
        match self.mode.load(SeqCst) {
            4 => return Err(Status::not_found("absent")),
            5 => return Ok(Response::new(pb::DeleteFlowSpecResponse { outcome: 0 })),
            _ => {}
        }
        let mut rules = self.rules.lock().unwrap();
        let before = rules.len();
        rules.retain(|old| {
            old.afi_safi != request.afi_safi
                || old.rd != request.rd
                || old.components != request.components
        });
        Ok(Response::new(pb::DeleteFlowSpecResponse {
            outcome: if rules.len() == before { 2 } else { 1 },
        }))
    }
}

#[tonic::async_trait]
impl pb::rib_service_server::RibService for Fake {
    async fn list_flow_spec_routes(
        &self,
        request: Request<pb::ListFlowSpecRequest>,
    ) -> std::result::Result<Response<pb::ListFlowSpecResponse>, Status> {
        auth(&request)?;
        let request = request.into_inner();
        assert_eq!(request.received_peer_address, "0.0.0.0");
        assert!(request.advertised_peer_address.is_empty());
        self.families.lock().unwrap().push(request.afi_safi);
        let mut received_routes: Vec<_> = self
            .rules
            .lock()
            .unwrap()
            .iter()
            .filter(|rule| rule.afi_safi == request.afi_safi)
            .map(|rule| {
                let Some(pb::flow_spec_action::Action::TrafficRate(rate)) = &rule.actions[0].action
                else {
                    panic!("expected rate action")
                };
                let mut components = rule.components.clone();
                super::tests::read_back(&mut components);
                if self.mode.load(SeqCst) == 8 {
                    components.push(pb::FlowSpecComponent {
                        r#type: 10,
                        value: ">80".into(),
                        ..Default::default()
                    });
                }
                let owner = self.owner_of(&rule.components);
                let leased = !owner.is_empty();
                pb::ReceivedFlowSpecRouteEntry {
                    route: Some(pb::FlowSpecRouteEntry {
                        components,
                        actions: rule.actions.clone(),
                        peer_address: "0.0.0.0".into(),
                        afi_safi: rule.afi_safi,
                        extended_communities: vec![
                            (0x8006_u64 << 48) | u64::from(rate.rate.to_bits()),
                        ],
                        injection_owner: owner,
                        lease_generation: leased.then_some(LIVE),
                        lease_remaining_ms: leased.then_some(
                            if self.mode.load(SeqCst) == FLOWSPEC_LEASE_EXPIRED {
                                0
                            } else {
                                59_000
                            },
                        ),
                        ..Default::default()
                    }),
                    selected: false,
                    validation: 3,
                    ..Default::default()
                }
            })
            .collect();
        received_routes.extend(
            self.guarded_rows
                .lock()
                .unwrap()
                .iter()
                .filter(|route| route.afi_safi == request.afi_safi)
                .map(|route| pb::ReceivedFlowSpecRouteEntry {
                    route: Some(route.clone()),
                    validation: 3,
                    ..Default::default()
                }),
        );
        let total_count = received_routes.len() as u64;
        Ok(Response::new(pb::ListFlowSpecResponse {
            received_view: self.mode.load(SeqCst) != 6,
            received_routes,
            total_count,
            page_version: Some(pb::RoutePageVersion {
                epoch: 1,
                generation: 7,
            }),
            ..Default::default()
        }))
    }
}

#[tonic::async_trait]
impl pb::neighbor_service_server::NeighborService for Fake {
    async fn list_neighbors(
        &self,
        request: Request<pb::ListNeighborsRequest>,
    ) -> std::result::Result<Response<pb::ListNeighborsResponse>, Status> {
        auth(&request)?;
        let mut neighbors = vec![pb::NeighborState {
            config: Some(pb::NeighborConfig {
                address: "192.0.2.1".into(),
                description: "shared edge".into(),
                ..Default::default()
            }),
            state: 6,
            stale: self.mode.load(SeqCst) == 7,
            ..Default::default()
        }];
        if self.mode.load(SeqCst) == 12 {
            neighbors.insert(
                0,
                pb::NeighborState {
                    config: Some(pb::NeighborConfig {
                        address: "192.0.2.2".into(),
                        description: "shared edge".into(),
                        ..Default::default()
                    }),
                    state: 1,
                    ..Default::default()
                },
            );
        }
        Ok(Response::new(pb::ListNeighborsResponse {
            neighbors,
            ..Default::default()
        }))
    }
}

#[test]
fn peer_status_decodes_description_admin_state_and_uptime() {
    let neighbor = |admin_state: i32, retention_only: Option<bool>| pb::NeighborState {
        config: Some(pb::NeighborConfig {
            address: "192.0.2.1".into(),
            description: "edge-a".into(),
            ..Default::default()
        }),
        state: 6,
        uptime_seconds: 90,
        admin_state,
        retention_only,
        ..Default::default()
    };
    let peer = decode_peer_status(neighbor(1, None)).unwrap();
    assert_eq!(peer.description.as_deref(), Some("edge-a"));
    assert_eq!(peer.admin_state, PeerAdminState::Enabled);
    assert_eq!(peer.session_age_seconds, Some(90.0));
    for (raw, expected) in [
        (0, "unspecified"),
        (1, "enabled"),
        (2, "operator_disabled"),
        (3, "config_admin_down"),
        (4, "max_prefix_latched"),
        (5, "session_crash_latched"),
        (99, "unknown"),
    ] {
        let peer = decode_peer_status(neighbor(raw, None)).unwrap();
        assert_eq!(peer.admin_state.as_str(), expected);
        assert_eq!(peer.is_admin_disabled(), matches!(raw, 2 | 3));
        assert!(
            peer.state.is_established(),
            "admin state must not replace the FSM"
        );
    }
    let unknown = decode_peer_status(neighbor(6, None)).unwrap();
    assert!(!unknown.is_admin_disabled());
    assert_eq!(unknown.down_state(), "admin_state_unknown");
    let mut long = neighbor(1, None);
    long.config.as_mut().unwrap().description = "é".repeat(70);
    assert_eq!(
        decode_peer_status(long)
            .unwrap()
            .description
            .unwrap()
            .chars()
            .count(),
        64
    );
    let peers = decode_peer_statuses(vec![neighbor(1, Some(true)), neighbor(1, None)]).unwrap();
    assert_eq!(peers.len(), 1);
}

fn rule(prefix: &str, rate: u64) -> FlowSpecRule {
    FlowSpecRule::new(
        FlowSpecNlri {
            dst_prefix: prefix.into(),
            protocol: Some(6),
            dst_ports: vec![443, 80, 80],
            ..Default::default()
        },
        if rate == 0 {
            FlowSpecAction::discard()
        } else {
            FlowSpecAction::police(rate)
        },
    )
}

#[tokio::test]
async fn authenticated_controller_rpc_contract() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fake = Fake::default();
    let incoming = futures_util::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(pb::injection_service_server::InjectionServiceServer::new(
                fake.clone(),
            ))
            .add_service(pb::rib_service_server::RibServiceServer::new(fake.clone()))
            .add_service(pb::neighbor_service_server::NeighborServiceServer::new(
                fake.clone(),
            ))
            .serve_with_incoming(incoming),
    );
    let config = RustBgpdConfig {
        endpoint: format!("http://{address}"),
        bearer_token_env: "unused".into(),
        ca_cert_path: None,
        ..Default::default()
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    let v4 = rule("192.0.2.231/32", 0);
    let v6 = rule("2001:0DB8:0:0:0:0:0:231/128", 8_000_000);
    for template in [&v4, &v6] {
        for actions in [
            vec![],
            vec![FlowSpecAction::discard(), FlowSpecAction::police(8)],
            vec![FlowSpecAction {
                dscp: None,
                action_type: crate::domain::ActionType::Police,
                rate_bps: None,
            }],
            vec![FlowSpecAction::police(0)],
            vec![FlowSpecAction::police(16_777_217)],
            vec![FlowSpecAction::police(u64::MAX)],
            vec![FlowSpecAction {
                dscp: None,
                action_type: crate::domain::ActionType::Discard,
                rate_bps: Some(8),
            }],
        ] {
            let mut invalid = template.clone();
            invalid.actions = actions;
            assert!(
                speaker
                    .announce(&invalid, crate::fence::fixture::auth())
                    .await
                    .is_err()
            );
            assert_eq!(fake.attempts.load(SeqCst), 0);
        }
    }
    speaker
        .announce(&v4, crate::fence::fixture::auth())
        .await
        .unwrap();
    speaker
        .announce(&v4, crate::fence::fixture::auth())
        .await
        .unwrap();
    speaker
        .announce(&v6, crate::fence::fixture::auth())
        .await
        .unwrap();
    for expected in [&v4, &v6] {
        let active = speaker.list_active().await.unwrap();
        let actual = active
            .iter()
            .find(|r| r.nlri_hash() == expected.nlri_hash())
            .unwrap();
        assert_eq!(actual.actions[0].rate_bps, expected.actions[0].rate_bps);
        assert_eq!(
            actual.actions[0].action_type,
            expected.actions[0].action_type
        );
    }
    assert!(
        fake.families
            .lock()
            .unwrap()
            .iter()
            .all(|family| matches!(family, 3 | 4))
    );
    let replacement = rule("192.0.2.231/32", 8_000);
    speaker
        .announce(&replacement, crate::fence::fixture::auth())
        .await
        .unwrap();
    let active = speaker.list_active().await.unwrap();
    assert_eq!(
        active
            .iter()
            .find(|r| r.nlri_hash() == replacement.nlri_hash())
            .unwrap()
            .actions[0]
            .rate_bps,
        Some(8_000)
    );
    assert_eq!(speaker.session_status().await.unwrap()[0].name, "192.0.2.1");
    fake.mode.store(12, SeqCst);
    let peers = speaker.session_status().await.unwrap();
    // Match the scheduler's peer-name label without sharing global test metrics.
    let sessions = prometheus::GaugeVec::new(
        prometheus::Opts::new("test_bgp_session_up", "Session state"),
        &["peer"],
    )
    .unwrap();
    for peer in peers {
        assert_eq!(peer.name, peer.address);
        sessions
            .with_label_values(&[&peer.name])
            .set(if peer.state.is_established() {
                1.0
            } else {
                0.0
            });
    }
    assert_eq!(sessions.with_label_values(&["192.0.2.2"]).get(), 0.0);
    assert_eq!(sessions.with_label_values(&["192.0.2.1"]).get(), 1.0);
    use prometheus::core::Collector;
    assert_eq!(sessions.collect()[0].get_metric().len(), 2);
    fake.mode.store(0, SeqCst);
    for (mode, expected_attempts) in [(1, 3), (2, 1), (3, 1), (10, 3)] {
        fake.mode.store(mode, SeqCst);
        fake.attempts.store(0, SeqCst);
        assert!(
            speaker
                .announce(&v4, crate::fence::fixture::auth())
                .await
                .is_err()
        );
        assert_eq!(fake.attempts.load(SeqCst), expected_attempts);
    }
    fake.mode.store(9, SeqCst);
    fake.attempts.store(0, SeqCst);
    speaker
        .announce(&v4, crate::fence::fixture::auth())
        .await
        .unwrap();
    assert_eq!(fake.attempts.load(SeqCst), 2);
    fake.mode.store(4, SeqCst);
    speaker
        .withdraw(&v4, crate::fence::fixture::turn())
        .await
        .unwrap();
    fake.mode.store(5, SeqCst);
    assert!(
        speaker
            .withdraw(&v4, crate::fence::fixture::turn())
            .await
            .is_err()
    );
    fake.mode.store(6, SeqCst);
    assert!(speaker.list_active().await.is_err());
    fake.mode.store(7, SeqCst);
    assert!(speaker.session_status().await.is_err());
    fake.mode.store(8, SeqCst);
    assert!(speaker.list_active().await.is_err());
    fake.mode.store(0, SeqCst);
    for rule in [&v4, &v6] {
        speaker
            .withdraw(rule, crate::fence::fixture::turn())
            .await
            .unwrap();
        speaker
            .withdraw(rule, crate::fence::fixture::turn())
            .await
            .unwrap();
    }
    assert!(speaker.list_active().await.unwrap().is_empty());
    let wrong_token = RustBgpdAnnouncer::connect_with_token(&config, "incorrect")
        .await
        .unwrap();
    fake.attempts.store(0, SeqCst);
    assert!(
        wrong_token
            .announce(&v4, crate::fence::fixture::auth())
            .await
            .is_err()
    );
    assert_eq!(fake.attempts.load(SeqCst), 1);
    fake.mode.store(11, SeqCst);
    fake.attempts.store(0, SeqCst);
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    assert!(
        speaker
            .announce(&v4, crate::fence::fixture::auth())
            .await
            .is_err()
    );
    assert!(start.elapsed() >= Duration::from_secs(30));
    assert!(start.elapsed() <= Duration::from_secs(95));
    assert!((1..=3).contains(&fake.attempts.load(SeqCst)));
    tokio::time::resume();
    server.abort();
}

#[tokio::test]
async fn rejects_unsafe_transport_and_credentials() {
    for endpoint in [
        "http://192.0.2.1:50051",
        "http://localhost:50051",
        "ftp://127.0.0.1:50051",
        "http://user@127.0.0.1:50051",
    ] {
        let config = RustBgpdConfig {
            endpoint: endpoint.into(),
            bearer_token_env: "unused".into(),
            ca_cert_path: None,
            ..Default::default()
        };
        assert!(
            RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
                .await
                .is_err()
        );
    }
    let config = RustBgpdConfig {
        endpoint: "http://127.0.0.1:1".into(),
        bearer_token_env: "PREFIXD_UNSET_TEST_TOKEN_7CA4".into(),
        ca_cert_path: None,
        ..Default::default()
    };
    for token in ["", "secret\n", "two words"] {
        assert!(
            RustBgpdAnnouncer::connect_with_token(&config, token)
                .await
                .is_err()
        );
    }
    assert!(RustBgpdAnnouncer::connect(&config).await.is_err());
}

#[tokio::test]
async fn complete_rpc_deadline_bounds_stalled_response_body() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let incoming = futures_util::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    let headers_sent = Arc::new(AtomicUsize::new(0));
    let observed = headers_sent.clone();
    // The real HTTP/2 response sends headers, then never sends body frames or trailers.
    let stall_body = tower::util::MapResponseLayer::new(
        move |mut response: tonic::codegen::http::Response<tonic::body::Body>| {
            observed.fetch_add(1, SeqCst);
            *response.body_mut() = tonic::body::Body::new(axum::body::Body::from_stream(
                futures_util::stream::pending::<
                    std::result::Result<axum::body::Bytes, std::io::Error>,
                >(),
            ));
            response
        },
    );
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .layer(stall_body)
            .add_service(pb::injection_service_server::InjectionServiceServer::new(
                Fake::default(),
            ))
            .add_service(pb::control_service_server::ControlServiceServer::new(
                Fake::default(),
            ))
            .serve_with_incoming(incoming),
    );
    // Omit the transport's header timeout so only the complete-RPC bound can end this call.
    let speaker = RustBgpdAnnouncer::new(
        Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap(),
        Some("Bearer test-secret".parse().unwrap()),
    );
    tokio::time::pause();
    for daemon in [true, false] {
        headers_sent.store(0, SeqCst);
        let start = tokio::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(95), async {
            if daemon {
                speaker.daemon_health().await.map(|_| ())
            } else {
                speaker
                    .announce(&rule("192.0.2.231/32", 0), crate::fence::fixture::auth())
                    .await
            }
        })
        .await
        .expect("stalled unary body must not outlive its budget");
        assert!(result.unwrap_err().to_string().contains("DeadlineExceeded"));
        // Only reads retain independent per-attempt deadlines.
        let attempts = if daemon { 3 } else { 1 };
        assert_eq!(headers_sent.load(SeqCst), attempts);
        let budget = Duration::from_secs(30 * attempts as u64);
        assert!((budget..budget + Duration::from_secs(1)).contains(&start.elapsed()));
    }
    tokio::time::resume();
    server.abort();
}

#[tokio::test]
async fn secure_transport_configuration_rejects_partial_identity_without_leaking_paths() {
    for endpoint in [
        "https://127.0.0.1:1",
        "http://127.0.0.1:1",
        "unix:///private/socket",
    ] {
        for (cert, key) in [(Some("private-cert"), None), (None, Some("private-key"))] {
            let config = RustBgpdConfig {
                endpoint: endpoint.into(),
                client_cert_path: cert.map(str::to_owned),
                client_key_path: key.map(str::to_owned),
                ..Default::default()
            };
            let error = RustBgpdAnnouncer::connect(&config)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("configured together"));
            assert!(!error.contains("private-"));
        }
    }
    let config = RustBgpdConfig {
        endpoint: "https://127.0.0.1:1".into(),
        client_cert_path: Some("private-cert".into()),
        client_key_path: Some("private-key".into()),
        ..Default::default()
    };
    let error = RustBgpdAnnouncer::connect(&config)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("private-"));
}

#[cfg(unix)]
fn socket_facts(
    is_directory: bool,
    is_socket: bool,
    is_symlink: bool,
    uid: u32,
    mode: u32,
) -> SocketPathFacts {
    SocketPathFacts {
        is_directory,
        is_socket,
        is_symlink,
        uid,
        mode,
    }
}

#[cfg(unix)]
fn refusal_message(result: std::result::Result<(), SocketRefusal>) -> String {
    result.unwrap_err().to_string()
}

#[cfg(unix)]
#[test]
fn socket_refusal_names_directory_mode() {
    let directory = std::path::Path::new("/var/lib/rustbgpd");
    assert_eq!(
        refusal_message(check_socket_directory(
            directory,
            999,
            socket_facts(true, false, false, 999, 0o755)
        )),
        "socket directory /var/lib/rustbgpd has mode 0755; prefixd requires 0700 or stricter and owner uid 999"
    );
}

#[cfg(unix)]
#[test]
fn socket_refusal_names_directory_owner() {
    let directory = std::path::Path::new("/var/lib/rustbgpd");
    assert_eq!(
        refusal_message(check_socket_directory(
            directory,
            999,
            socket_facts(true, false, false, 0, 0o700)
        )),
        "socket directory /var/lib/rustbgpd is owned by uid 0; prefixd requires 0700 or stricter and owner uid 999"
    );
}

#[cfg(unix)]
#[test]
fn socket_refusal_names_directory_symlink_and_not_directory() {
    let directory = std::path::Path::new("/var/lib/rustbgpd");
    assert_eq!(
        refusal_message(check_socket_directory(
            directory,
            999,
            socket_facts(false, false, true, 999, 0o700)
        )),
        "socket directory /var/lib/rustbgpd is a symbolic link, not a directory; prefixd requires 0700 or stricter and owner uid 999"
    );
    assert_eq!(
        refusal_message(check_socket_directory(
            directory,
            999,
            socket_facts(false, false, false, 999, 0o700)
        )),
        "socket directory /var/lib/rustbgpd is not a directory; prefixd requires 0700 or stricter and owner uid 999"
    );
}

#[cfg(unix)]
#[test]
fn socket_refusal_names_ancestor_owner_and_mode() {
    let ancestor = std::path::Path::new("/var/lib");
    assert_eq!(
        refusal_message(check_socket_ancestor(
            ancestor,
            999,
            socket_facts(true, false, false, 4242, 0o755)
        )),
        "socket ancestor /var/lib is owned by uid 4242; prefixd requires owner uid 0 or 999"
    );
    assert_eq!(
        refusal_message(check_socket_ancestor(
            ancestor,
            999,
            socket_facts(true, false, false, 0, 0o777)
        )),
        "socket ancestor /var/lib has mode 0777; prefixd requires group and world write to be off or the sticky bit set (for example 0755 or 1777)"
    );
}

#[cfg(unix)]
#[test]
fn socket_refusal_names_ancestor_symlink_and_not_directory() {
    let ancestor = std::path::Path::new("/var/lib");
    assert_eq!(
        refusal_message(check_socket_ancestor(
            ancestor,
            999,
            socket_facts(false, false, true, 0, 0o755)
        )),
        "socket ancestor /var/lib is a symbolic link, not a directory; prefixd requires a directory owned by uid 0 or 999"
    );
    assert_eq!(
        refusal_message(check_socket_ancestor(
            ancestor,
            999,
            socket_facts(false, false, false, 0, 0o755)
        )),
        "socket ancestor /var/lib is not a directory; prefixd requires a directory owned by uid 0 or 999"
    );
}

#[cfg(unix)]
#[test]
fn socket_refusal_names_socket_not_socket_and_symlink() {
    let path = std::path::Path::new("/var/lib/rustbgpd/grpc.sock");
    assert_eq!(
        refusal_message(check_socket_file(
            path,
            999,
            socket_facts(false, false, false, 999, 0o600)
        )),
        "socket /var/lib/rustbgpd/grpc.sock is not a Unix socket; prefixd requires a socket with mode 0600 or stricter owned by uid 999"
    );
    assert_eq!(
        refusal_message(check_socket_file(
            path,
            999,
            socket_facts(false, false, true, 999, 0o600)
        )),
        "socket /var/lib/rustbgpd/grpc.sock is a symbolic link, not a socket; prefixd requires a socket with mode 0600 or stricter owned by uid 999"
    );
}

#[cfg(unix)]
#[test]
fn socket_refusal_names_socket_owner_and_mode() {
    let path = std::path::Path::new("/var/lib/rustbgpd/grpc.sock");
    assert_eq!(
        refusal_message(check_socket_file(
            path,
            999,
            socket_facts(false, true, false, 0, 0o600)
        )),
        "socket /var/lib/rustbgpd/grpc.sock is owned by uid 0; prefixd requires a socket with mode 0600 or stricter owned by uid 999"
    );
    assert_eq!(
        refusal_message(check_socket_file(
            path,
            999,
            socket_facts(false, true, false, 999, 0o660)
        )),
        "socket /var/lib/rustbgpd/grpc.sock has mode 0660; prefixd requires 0600 or stricter and owner uid 999"
    );
}

#[cfg(unix)]
#[test]
fn socket_refusal_names_peer_uid_and_noncanonical_parent() {
    let path = std::path::Path::new("/var/lib/rustbgpd/grpc.sock");
    assert_eq!(
        refusal_message(check_socket_peer(path, 999, 0)),
        "socket /var/lib/rustbgpd/grpc.sock is served by peer uid 0; prefixd requires uid 999"
    );
    assert_eq!(
        refusal_message(check_socket_parent(
            std::path::Path::new("/var/lib/rustbgpd"),
            std::path::Path::new("/mnt/rustbgpd"),
            999
        )),
        "socket directory /var/lib/rustbgpd resolves to /mnt/rustbgpd; prefixd requires a real directory path with mode 0700 or stricter and owner uid 999"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn socket_refusal_names_missing_parent() {
    let uid = rustix::process::geteuid().as_raw();
    let error = connect_owner_socket(std::path::Path::new("/"))
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "socket path / has no parent directory; prefixd requires mode 0700 or stricter and owner uid {uid}"
        )
    );
}

#[cfg(unix)]
#[tokio::test]
async fn owner_socket_rejects_permissive_directory_socket_and_symlinks() {
    use std::os::unix::fs::PermissionsExt;
    let uid = rustix::process::geteuid().as_raw();
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = directory.path().join("grpc.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(connect_owner_socket(&path).await.is_ok());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
    assert_eq!(
        connect_owner_socket(&path).await.unwrap_err().to_string(),
        format!(
            "socket {} has mode 0660; prefixd requires 0600 or stricter and owner uid {uid}",
            path.display()
        )
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        connect_owner_socket(&path).await.unwrap_err().to_string(),
        format!(
            "socket directory {} has mode 0750; prefixd requires 0700 or stricter and owner uid {uid}",
            directory.path().display()
        )
    );
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = directory.path().join("link.sock");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert_eq!(
        connect_owner_socket(&link).await.unwrap_err().to_string(),
        format!(
            "socket {} is a symbolic link, not a socket; prefixd requires a socket with mode 0600 or stricter owned by uid {uid}",
            link.display()
        )
    );
    let regular = directory.path().join("regular.sock");
    std::fs::write(&regular, b"not a socket").unwrap();
    std::fs::set_permissions(&regular, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        connect_owner_socket(&regular)
            .await
            .unwrap_err()
            .to_string(),
        format!(
            "socket {} is not a Unix socket; prefixd requires a socket with mode 0600 or stricter owned by uid {uid}",
            regular.display()
        )
    );
    drop(listener);
}

#[cfg(unix)]
#[tokio::test]
async fn owner_socket_rejects_ancestors_that_allow_untrusted_directory_replacement() {
    use std::os::unix::fs::PermissionsExt;
    let uid = rustix::process::geteuid().as_raw();
    let ancestor = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let private = ancestor.path().join("private");
    std::fs::create_dir(&private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = private.join("grpc.sock");
    let _listener = tokio::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(ancestor.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        connect_owner_socket(&path).await.unwrap_err().to_string(),
        format!(
            "socket ancestor {} has mode 0777; prefixd requires group and world write to be off or the sticky bit set (for example 0755 or 1777)",
            ancestor.path().display()
        )
    );
    std::fs::set_permissions(ancestor.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
    assert!(connect_owner_socket(&path).await.is_ok());
    std::fs::set_permissions(ancestor.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(connect_owner_socket(&path).await.is_ok());
    let alias = ancestor.path().join("alias");
    std::os::unix::fs::symlink(&private, &alias).unwrap();
    assert_eq!(
        connect_owner_socket(&alias.join("grpc.sock"))
            .await
            .unwrap_err()
            .to_string(),
        format!(
            "socket directory {} is a symbolic link, not a directory; prefixd requires 0700 or stricter and owner uid {uid}",
            alias.display()
        )
    );
}

/// What the server saw of one completed TLS handshake.
#[derive(Debug)]
struct Accepted {
    version: rustls::ProtocolVersion,
    group: rustls::NamedGroup,
    kind: rustls::HandshakeKind,
    /// The SNI name the client sent; none for an IP address.
    sni: Option<String>,
}

impl Accepted {
    fn negotiated(
        &self,
    ) -> (
        rustls::ProtocolVersion,
        rustls::NamedGroup,
        rustls::HandshakeKind,
    ) {
        (self.version, self.group, self.kind)
    }
}

/// One handshake, or the server's own handshake error.
type Handshake = std::result::Result<Accepted, Option<rustls::Error>>;

/// The fake daemon served over TLS by a rustls acceptor, so each test sets the
/// server's exact policy.
struct TlsServer {
    handshakes: tokio::sync::mpsc::UnboundedReceiver<Handshake>,
    /// Each request's URI as the server received it.
    uris: Arc<Mutex<Vec<tonic::codegen::http::Uri>>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl TlsServer {
    fn start(config: rustls::ServerConfig, listener: tokio::net::TcpListener, fake: Fake) -> Self {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let (report, handshakes) = tokio::sync::mpsc::unbounded_channel();
        let incoming = futures_util::stream::unfold(
            (listener, acceptor, report),
            |(listener, acceptor, report)| async move {
                loop {
                    let (stream, _) = listener.accept().await.ok()?;
                    match acceptor.accept(stream).await {
                        Ok(stream) => {
                            let connection = stream.get_ref().1;
                            let _ = report.send(Ok(Accepted {
                                version: connection.protocol_version().unwrap(),
                                group: connection.negotiated_key_exchange_group().unwrap().name(),
                                kind: connection.handshake_kind().unwrap(),
                                sni: connection.server_name().map(str::to_owned),
                            }));
                            return Some((
                                Ok::<_, std::io::Error>(stream),
                                (listener, acceptor, report),
                            ));
                        }
                        Err(error) => {
                            let _ = report.send(Err(error
                                .get_ref()
                                .and_then(|error| error.downcast_ref::<rustls::Error>())
                                .cloned()));
                        }
                    }
                }
            },
        );
        let uris = Arc::new(Mutex::new(Vec::new()));
        let seen = uris.clone();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .trace_fn(move |request| {
                    seen.lock().unwrap().push(request.uri().clone());
                    tracing::Span::none()
                })
                .add_service(pb::injection_service_server::InjectionServiceServer::new(
                    fake,
                ))
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = stopped.await;
                })
                .await;
        });
        Self {
            handshakes,
            uris,
            stop: Some(stop),
            task,
        }
    }

    /// Shuts down gracefully, as a restarting daemon does, and waits for it.
    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        (&mut self.task).await.unwrap();
    }
}

impl Drop for TlsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn testdata(name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/bgp/testdata")
        .join(name)
        .to_str()
        .unwrap()
        .to_owned()
}

/// A server configuration with only `versions` and `groups`, offering h2, for
/// a certificate and key in PEM.
fn server_tls(
    versions: &[&'static rustls::SupportedProtocolVersion],
    groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
    certificate: &[u8],
    key: &[u8],
) -> rustls::ServerConfig {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: groups.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    });
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(certificate).unwrap()],
            PrivateKeyDer::from_pem_slice(key).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    config
}

/// `server_tls` with the local test server's own certificate, which is valid
/// for 127.0.0.1. This key belongs only to the local test server.
fn fixture_server_tls(
    versions: &[&'static rustls::SupportedProtocolVersion],
    groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
) -> rustls::ServerConfig {
    server_tls(
        versions,
        groups,
        include_bytes!("testdata/server-cert.pem"),
        include_bytes!("testdata/server-key.pem"),
    )
}

/// A client configuration for `address` that trusts the fixture certificate.
fn fixture_client(address: std::net::SocketAddr) -> RustBgpdConfig {
    RustBgpdConfig {
        endpoint: format!("https://{address}"),
        ca_cert_path: Some(testdata("server-cert.pem")),
        ..Default::default()
    }
}

/// Serves the fake daemon on loopback with only `versions` and `groups`, as a
/// rustbgpd listener with that policy would, and returns a client
/// configuration that trusts its certificate.
async fn tls_policy_speaker(
    versions: &[&'static rustls::SupportedProtocolVersion],
    groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
) -> (RustBgpdConfig, TlsServer) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = fixture_client(listener.local_addr().unwrap());
    let server = TlsServer::start(
        fixture_server_tls(versions, groups),
        listener,
        Fake::default(),
    );
    (config, server)
}

/// A self-signed certificate for `names`, its key, and a file holding the
/// certificate as the client's trust anchor.
fn self_signed(names: &[&str]) -> (String, String, tempfile::NamedTempFile) {
    let issued = rcgen::generate_simple_self_signed(
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let certificate = issued.cert.pem();
    let anchor = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(anchor.path(), &certificate).unwrap();
    (certificate, issued.signing_key.serialize_pem(), anchor)
}

/// One `AddFlowSpec` call under `policy`, returning the final status code.
async fn add_once(
    speaker: &RustBgpdAnnouncer,
    policy: RetryPolicy,
) -> std::result::Result<(), Code> {
    let payload = encode(&rule("192.0.2.231/32", 0)).unwrap();
    speaker
        .call_with_policy("AddFlowSpec", policy, || async {
            pb::injection_service_client::InjectionServiceClient::new(speaker.channel.clone())
                .add_flow_spec(speaker.request_within(payload.clone(), policy.attempt_deadline()))
                .await
        })
        .await
        .map(drop)
        .map_err(|status| status.code())
}

#[tokio::test]
async fn tls_verifies_the_server_certificate() {
    let (mut config, mut server) = tls_policy_speaker(
        &[&rustls::version::TLS13],
        rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS,
    )
    .await;
    config.ca_cert_path = None;
    assert!(
        RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
            .await
            .is_err()
    );
    assert!(server.handshakes.recv().await.unwrap().is_err());
    config.ca_cert_path = Some(testdata("server-cert.pem"));
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    speaker
        .announce(&rule("192.0.2.231/32", 0), crate::fence::fixture::auth())
        .await
        .unwrap();
}

/// The rustls error behind a refused `TlsDial` connection.
fn tls_refusal(
    connection: std::io::Result<
        hyper_util::rt::TokioIo<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    >,
) -> rustls::Error {
    let error = connection.expect_err("the connection was accepted");
    error
        .get_ref()
        .and_then(|error| error.downcast_ref::<rustls::Error>())
        .cloned()
        .unwrap_or_else(|| panic!("{error}"))
}

/// With `ca_cert_path` set, the system store is never loaded, so a speaker
/// certificate from another CA (standing in for a public CA) is refused even
/// when the system store holds that CA.
#[tokio::test]
async fn configured_ca_replaces_the_system_store() {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let public = CertificateDer::from_pem_slice(include_bytes!("testdata/transport-ca.pem"))
        .unwrap()
        .into_owned();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    // `server-cert.pem` is the private CA, a self-signed anchor.
    let mut config = fixture_client(listener.local_addr().unwrap());
    let uri: tonic::codegen::http::Uri = config.endpoint.parse().unwrap();
    let mut server = TlsServer::start(
        server_tls(
            &[&rustls::version::TLS13],
            rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS,
            include_bytes!("testdata/transport-server-cert.pem"),
            include_bytes!("testdata/transport-server-key.pem"),
        ),
        listener,
        Fake::default(),
    );
    let loaded = std::cell::Cell::new(false);
    let dial = TlsDial::new(&config, &uri, || {
        loaded.set(true);
        vec![public.clone()]
    })
    .unwrap();
    assert_eq!(
        tls_refusal(dial.connect().await),
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
    );
    assert!(!loaded.get(), "the system store was loaded");
    assert!(server.handshakes.recv().await.unwrap().is_err());
    // Control: without `ca_cert_path`, that system store accepts the speaker.
    config.ca_cert_path = None;
    let dial = TlsDial::new(&config, &uri, || vec![public.clone()]).unwrap();
    dial.connect().await.unwrap();
    assert!(server.handshakes.recv().await.unwrap().is_ok());
}

/// A certificate from the configured CA for another name is refused.
#[tokio::test]
async fn tls_client_refuses_a_certificate_for_another_name() {
    let (certificate, key, anchor) = self_signed(&["localhost"]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _server = TlsServer::start(
        server_tls(
            &[&rustls::version::TLS13],
            rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS,
            certificate.as_bytes(),
            key.as_bytes(),
        ),
        listener,
        Fake::default(),
    );
    let dial = |host: &str| {
        let config = RustBgpdConfig {
            endpoint: format!("https://{host}:{port}"),
            ca_cert_path: Some(anchor.path().to_str().unwrap().to_owned()),
            ..Default::default()
        };
        TlsDial::new(&config, &config.endpoint.parse().unwrap(), Vec::new).unwrap()
    };
    let refusal = tls_refusal(dial("127.0.0.1").connect().await);
    assert!(
        matches!(
            refusal,
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                    | rustls::CertificateError::NotValidForNameContext { .. }
            )
        ),
        "{refusal:?}"
    );
    // Control: the same certificate is accepted for its own name.
    dial("localhost").connect().await.unwrap();
}

#[tokio::test]
async fn native_mtls_presents_the_client_certificate() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(include_bytes!("testdata/transport-ca.pem")).unwrap())
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![
                CertificateDer::from_pem_slice(include_bytes!(
                    "testdata/transport-server-cert.pem"
                ))
                .unwrap(),
            ],
            PrivateKeyDer::from_pem_slice(include_bytes!("testdata/transport-server-key.pem"))
                .unwrap(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = RustBgpdConfig {
        endpoint: format!("https://{}", listener.local_addr().unwrap()),
        ca_cert_path: Some(testdata("transport-ca.pem")),
        ..Default::default()
    };
    let _server = TlsServer::start(tls, listener, Fake::default());
    if let Ok(client) = RustBgpdAnnouncer::connect_with_token(&config, "test-secret").await {
        assert!(
            client
                .announce(&rule("192.0.2.231/32", 0), crate::fence::fixture::auth())
                .await
                .is_err()
        );
    }
    config.client_cert_path = Some(testdata("transport-client-cert.pem"));
    config.client_key_path = Some(testdata("transport-client-key.pem"));
    let client = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    client
        .announce(&rule("192.0.2.231/32", 0), crate::fence::fixture::auth())
        .await
        .unwrap();
}

#[tokio::test]
async fn tls_client_refuses_a_tls12_only_speaker() {
    let (config, mut server) = tls_policy_speaker(
        &[&rustls::version::TLS12],
        rustls::crypto::aws_lc_rs::ALL_KX_GROUPS,
    )
    .await;
    assert!(
        RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
            .await
            .is_err()
    );
    // The client offers only TLS 1.3.
    assert_eq!(
        server.handshakes.recv().await.unwrap().unwrap_err(),
        Some(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled
        ))
    );
}

#[tokio::test]
async fn tls_client_negotiates_p384_with_a_classical_speaker() {
    // A TLS-terminating proxy that offers only X25519, P-256 and P-384.
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519};
    let (config, mut server) = tls_policy_speaker(
        &[&rustls::version::TLS12, &rustls::version::TLS13],
        &[X25519, SECP256R1, SECP384R1],
    )
    .await;
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    speaker
        .announce(&rule("192.0.2.231/32", 0), crate::fence::fixture::auth())
        .await
        .unwrap();
    // The client sends key shares for X25519MLKEM768 and for P-384, its first
    // classical group, so the server needs no HelloRetryRequest.
    assert_eq!(
        server
            .handshakes
            .recv()
            .await
            .unwrap()
            .unwrap()
            .negotiated(),
        (
            rustls::ProtocolVersion::TLSv1_3,
            rustls::NamedGroup::secp384r1,
            rustls::HandshakeKind::Full,
        )
    );
}

#[tokio::test]
async fn tls_client_negotiates_x25519mlkem768_with_a_post_quantum_speaker() {
    let (config, mut server) = tls_policy_speaker(
        &[&rustls::version::TLS12, &rustls::version::TLS13],
        rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS,
    )
    .await;
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    speaker
        .announce(&rule("192.0.2.231/32", 0), crate::fence::fixture::auth())
        .await
        .unwrap();
    assert_eq!(
        server
            .handshakes
            .recv()
            .await
            .unwrap()
            .unwrap()
            .negotiated(),
        (
            rustls::ProtocolVersion::TLSv1_3,
            rustls::NamedGroup::X25519MLKEM768,
            rustls::HandshakeKind::Full,
        )
    );
}

#[tokio::test]
async fn tls_client_refuses_a_speaker_limited_to_x25519_and_p256() {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519};
    let (config, mut server) = tls_policy_speaker(
        &[&rustls::version::TLS12, &rustls::version::TLS13],
        &[X25519, SECP256R1],
    )
    .await;
    assert!(
        RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
            .await
            .is_err()
    );
    assert_eq!(
        server.handshakes.recv().await.unwrap().unwrap_err(),
        Some(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::NoKxGroupsInCommon
        ))
    );
}

#[tokio::test]
async fn tls_client_refuses_a_speaker_without_h2() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = fixture_client(listener.local_addr().unwrap());
    let mut tls = fixture_server_tls(
        &[&rustls::version::TLS13],
        rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS,
    );
    tls.alpn_protocols.clear();
    let mut server = TlsServer::start(tls, listener, Fake::default());
    assert!(
        RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
            .await
            .is_err()
    );
    // The handshake itself succeeded; the client refused the missing h2.
    assert!(server.handshakes.recv().await.unwrap().is_ok());
}

#[tokio::test]
async fn tls_requests_carry_the_configured_origin() {
    let (config, server) = tls_policy_speaker(
        &[&rustls::version::TLS13],
        rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS,
    )
    .await;
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    speaker
        .announce(&rule("192.0.2.231/32", 0), crate::fence::fixture::auth())
        .await
        .unwrap();
    let configured: tonic::codegen::http::Uri = config.endpoint.parse().unwrap();
    let uris = server.uris.lock().unwrap().clone();
    assert!(!uris.is_empty());
    for uri in uris {
        assert_eq!(uri.scheme_str(), Some("https"), "{uri}");
        assert_eq!(uri.authority(), configured.authority(), "{uri}");
    }
}

#[tokio::test]
async fn tls_client_verifies_a_dns_name_and_sends_it_as_sni() {
    let (certificate, key, anchor) = self_signed(&["localhost"]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut server = TlsServer::start(
        server_tls(
            &[&rustls::version::TLS13],
            rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS,
            certificate.as_bytes(),
            key.as_bytes(),
        ),
        listener,
        Fake::default(),
    );
    let config = RustBgpdConfig {
        endpoint: format!("https://localhost:{port}"),
        ca_cert_path: Some(anchor.path().to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    speaker
        .announce(&rule("192.0.2.231/32", 0), crate::fence::fixture::auth())
        .await
        .unwrap();
    assert_eq!(
        server
            .handshakes
            .recv()
            .await
            .unwrap()
            .unwrap()
            .sni
            .as_deref(),
        Some("localhost")
    );
    let uris = server.uris.lock().unwrap().clone();
    assert!(
        uris.iter()
            .all(|uri| uri.authority().unwrap().as_str() == format!("localhost:{port}"))
    );
}

#[tokio::test]
async fn tls_client_connects_to_an_ipv6_literal() {
    let (certificate, key, anchor) = self_signed(&["::1"]);
    let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut server = TlsServer::start(
        server_tls(
            &[&rustls::version::TLS13],
            rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS,
            certificate.as_bytes(),
            key.as_bytes(),
        ),
        listener,
        Fake::default(),
    );
    let config = RustBgpdConfig {
        endpoint: format!("https://[::1]:{port}"),
        ca_cert_path: Some(anchor.path().to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    speaker
        .announce(&rule("192.0.2.231/32", 0), crate::fence::fixture::auth())
        .await
        .unwrap();
    // An IP address is verified against the certificate, never sent as SNI.
    assert_eq!(server.handshakes.recv().await.unwrap().unwrap().sni, None);
}

#[tokio::test]
async fn tls_channel_reconnects_after_the_speaker_restarts() {
    let logs = CapturedLogs::default();
    let _guard = capture(tracing_subscriber::fmt().with_writer(logs.clone()).finish());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = fixture_client(address);
    let policy = || {
        fixture_server_tls(
            &[&rustls::version::TLS13],
            rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS,
        )
    };
    let first = TlsServer::start(policy(), listener, Fake::default());
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    add_once(&speaker, RetryPolicy::Bounded).await.unwrap();
    first.stop().await;
    // Let the client read the server's GOAWAY and close before the next call.
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    // Nothing listens, so the reconnect fails, and the failure is retryable.
    assert_eq!(
        add_once(&speaker, RetryPolicy::Bounded).await,
        Err(Code::Unavailable)
    );
    let listener = tokio::net::TcpListener::bind(address).await.unwrap();
    let mut second = TlsServer::start(policy(), listener, Fake::default());
    add_once(&speaker, RetryPolicy::Bounded).await.unwrap();
    assert!(second.handshakes.recv().await.unwrap().is_ok());
    let text = logs.text();
    assert_eq!(text.matches("rustbgpd TLS connection lost").count(), 1);
    assert_eq!(text.matches("rustbgpd TLS connection restored").count(), 1);
    assert!(!text.contains("test-secret"));
}

/// Forwards each connection to `target` until told to stall; from then on it
/// accepts each connection, reports it and never answers.
struct Relay {
    address: std::net::SocketAddr,
    stalled: tokio::sync::mpsc::UnboundedReceiver<()>,
    stall: Arc<std::sync::atomic::AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Relay {
    async fn start(target: std::net::SocketAddr) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stall = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stalling = stall.clone();
        let (report, stalled) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            let mut links = tokio::task::JoinSet::new();
            loop {
                let (mut client, _) = listener.accept().await.unwrap();
                if stalling.load(SeqCst) {
                    held.push(client);
                    let _ = report.send(());
                } else {
                    links.spawn(async move {
                        let mut server = tokio::net::TcpStream::connect(target).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    });
                }
            }
        });
        Self {
            address,
            stalled,
            stall,
            task,
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A reconnect that times out must reach the caller as `Unavailable`, so a
/// durable call retries it. tonic reports a timeout wrapped around its
/// connector as `Unknown`, which nothing retries.
#[tokio::test]
async fn tls_reconnect_timeout_is_unavailable_and_retried() {
    let (config, server) = tls_policy_speaker(
        &[&rustls::version::TLS13],
        rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS,
    )
    .await;
    let target: tonic::codegen::http::Uri = config.endpoint.parse().unwrap();
    let mut relay = Relay::start(
        format!("127.0.0.1:{}", target.port_u16().unwrap())
            .parse()
            .unwrap(),
    )
    .await;
    let config = RustBgpdConfig {
        endpoint: format!("https://{}", relay.address),
        ..config
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    add_once(&speaker, RetryPolicy::Durable).await.unwrap();

    // The daemon goes away and every new connection stalls in the handshake.
    relay.stall.store(true, SeqCst);
    server.stop().await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    let result = add_once(&speaker, RetryPolicy::Durable).await;
    let elapsed = start.elapsed();
    tokio::time::resume();
    assert_eq!(result, Err(Code::Unavailable));
    let mut reconnects = 0;
    while relay.stalled.try_recv().is_ok() {
        reconnects += 1;
    }
    assert_eq!(reconnects, RetryPolicy::Durable.attempts());
    // Each attempt waited out the connection budget, then retried.
    assert!(
        elapsed >= CONNECT_BUDGET * RetryPolicy::Durable.attempts(),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn malformed_tls_credentials_fail_as_configuration() {
    let file = |contents: &str| {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), contents).unwrap();
        file
    };
    let empty = file("");
    let not_a_certificate = file(include_str!("testdata/server-key.pem"));
    let bad_der = file("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    let path = |file: &tempfile::NamedTempFile| file.path().to_str().unwrap().to_owned();
    let https = |ca: Option<String>, client: Option<String>| RustBgpdConfig {
        endpoint: "https://127.0.0.1:1".into(),
        ca_cert_path: ca,
        client_key_path: client
            .as_ref()
            .map(|_| testdata("transport-client-key.pem")),
        client_cert_path: client,
        ..Default::default()
    };
    // Negative control: valid files pass.
    prepare(
        &https(
            Some(testdata("transport-ca.pem")),
            Some(testdata("transport-client-cert.pem")),
        ),
        "test-secret",
    )
    .unwrap();
    for (name, config) in [
        ("empty CA", https(Some(path(&empty)), None)),
        (
            "CA without a certificate",
            https(Some(path(&not_a_certificate)), None),
        ),
        ("CA with bad DER", https(Some(path(&bad_der)), None)),
        ("empty client certificate", https(None, Some(path(&empty)))),
    ] {
        let Err(error) = prepare(&config, "test-secret") else {
            panic!("{name} was accepted");
        };
        assert_eq!(
            error.to_string(),
            "invalid rustbgpd TLS configuration",
            "{name}"
        );
    }
}

#[tokio::test]
async fn initial_connection_bounds_a_stalled_tls_handshake() {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (hello_sent, hello_seen) = tokio::sync::oneshot::channel();
    let (release, hold) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut header = [0; 5];
        stream.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 22, "TLS handshake record");
        let mut hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
        stream.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello[0], 1, "TLS ClientHello");
        hello_sent.send(()).unwrap();
        let _ = hold.await;
    });
    let config = RustBgpdConfig {
        endpoint: format!("https://{address}"),
        ..Default::default()
    };
    let mut connection =
        tokio::spawn(
            async move { RustBgpdAnnouncer::connect_with_token(&config, "test-secret").await },
        );
    tokio::time::timeout(Duration::from_secs(5), hello_seen)
        .await
        .expect("server must receive ClientHello before checking the TLS deadline")
        .unwrap();
    assert!(!connection.is_finished());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    let result = tokio::time::timeout(Duration::from_secs(1), &mut connection).await;
    tokio::time::resume();
    release.send(()).unwrap();
    server.await.unwrap();
    assert!(
        result.is_ok(),
        "stalled TLS negotiation exceeded the connection budget"
    );
    let error = result.unwrap().unwrap().err().unwrap().to_string();
    assert_eq!(
        error,
        format!("rustbgpd connection to {address} failed: connection timed out")
    );
}

/// The startup error for `config`, which must fail.
async fn connect_error(config: &RustBgpdConfig) -> String {
    RustBgpdAnnouncer::connect_with_token(config, "test-secret")
        .await
        .err()
        .expect("the connection was accepted")
        .to_string()
}

/// Serves the fake daemon over `tls` on a loopback port.
async fn serve_tls(tls: rustls::ServerConfig) -> (std::net::SocketAddr, TlsServer) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (address, TlsServer::start(tls, listener, Fake::default()))
}

fn connect_failure(address: impl std::fmt::Display, cause: &str) -> String {
    format!("rustbgpd connection to {address} failed: {cause}")
}

/// Each TLS refusal names the endpoint and its own cause, read from the rustls
/// error in the source chain.
#[tokio::test]
async fn startup_error_names_the_endpoint_and_the_tls_cause() {
    use rustls::crypto::aws_lc_rs::{
        ALL_KX_GROUPS, DEFAULT_KX_GROUPS,
        kx_group::{SECP256R1, X25519},
    };
    use rustls::version::{TLS12, TLS13};

    // A speaker certificate from another CA than `ca_cert_path`.
    let (address, _server) = serve_tls(server_tls(
        &[&TLS13],
        DEFAULT_KX_GROUPS,
        include_bytes!("testdata/transport-server-cert.pem"),
        include_bytes!("testdata/transport-server-key.pem"),
    ))
    .await;
    assert_eq!(
        connect_error(&fixture_client(address)).await,
        connect_failure(address, cause::UNKNOWN_CA)
    );

    // A certificate from the configured CA for another name. Its name is
    // certificate content and stays out of the message.
    let (certificate, key, anchor) = self_signed(&["canary-san.example"]);
    let (address, _server) = serve_tls(server_tls(
        &[&TLS13],
        DEFAULT_KX_GROUPS,
        certificate.as_bytes(),
        key.as_bytes(),
    ))
    .await;
    let config = RustBgpdConfig {
        ca_cert_path: Some(anchor.path().to_str().unwrap().to_owned()),
        ..fixture_client(address)
    };
    let error = connect_error(&config).await;
    assert_eq!(error, connect_failure(address, cause::NAME_MISMATCH));
    assert!(!error.contains("canary"), "{error}");

    let (config, _server) = tls_policy_speaker(&[&TLS12], ALL_KX_GROUPS).await;
    let address = config.endpoint.strip_prefix("https://").unwrap().to_owned();
    assert_eq!(
        connect_error(&config).await,
        connect_failure(&address, cause::NO_VERSION)
    );

    // No common group sends `handshake_failure`, which also covers signature
    // schemes and policy, so the cause names only the refusal.
    let (config, _server) = tls_policy_speaker(&[&TLS12, &TLS13], &[X25519, SECP256R1]).await;
    let address = config.endpoint.strip_prefix("https://").unwrap().to_owned();
    assert_eq!(
        connect_error(&config).await,
        connect_failure(
            &address,
            "TLS handshake failed: the server refused the handshake"
        )
    );
}

/// A server that ignores ALPN, and one that advertises only `http/1.1` and so
/// answers the `h2` offer with `no_application_protocol`, both fail as no h2.
#[tokio::test]
async fn startup_error_names_missing_http2() {
    use rustls::{crypto::aws_lc_rs::DEFAULT_KX_GROUPS, version::TLS13};
    let no_h2 = "the server did not negotiate HTTP/2 (ALPN h2)";
    for (alpn, refused) in [(vec![], false), (vec![b"http/1.1".to_vec()], true)] {
        let mut tls = fixture_server_tls(&[&TLS13], DEFAULT_KX_GROUPS);
        tls.alpn_protocols = alpn;
        let (address, mut server) = serve_tls(tls).await;
        assert_eq!(
            connect_error(&fixture_client(address)).await,
            connect_failure(address, no_h2)
        );
        // The http/1.1-only server refused the handshake itself.
        let handshake = server.handshakes.recv().await.unwrap();
        assert_eq!(
            handshake.err(),
            refused.then_some(Some(rustls::Error::NoApplicationProtocol))
        );
    }
}

/// Refused, unresolvable and unusable endpoints each name their own cause,
/// through tonic's plaintext connector, `TlsDial` and the Unix connector.
#[tokio::test]
async fn startup_error_names_refused_unresolved_and_unusable_endpoints() {
    // Port 0 is unassignable, so no parallel test can take this target.
    let address: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    let refused = format!(
        "rustbgpd connection to {address} failed: connection refused: nothing listens there"
    );
    let plaintext = RustBgpdConfig {
        endpoint: format!("http://{address}"),
        ..Default::default()
    };
    assert_eq!(connect_error(&plaintext).await, refused);
    assert_eq!(connect_error(&fixture_client(address)).await, refused);

    // `.invalid` never resolves (RFC 6761).
    let unresolved = RustBgpdConfig {
        endpoint: "https://prefixd-test.invalid:50051".into(),
        ..fixture_client(address)
    };
    assert_eq!(
        connect_error(&unresolved).await,
        "rustbgpd connection to prefixd-test.invalid:50051 failed: \
         DNS lookup of the endpoint host failed"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let uid = rustix::process::geteuid().as_raw();
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = directory.path().join("grpc.sock");
        let socket = RustBgpdConfig {
            endpoint: format!("unix://{}", path.display()),
            ..Default::default()
        };
        assert_eq!(
            connect_error(&socket).await,
            format!(
                "rustbgpd connection to unix:{} failed: no such socket",
                path.display()
            )
        );
        let _listener = tokio::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert_eq!(
            connect_error(&socket).await,
            format!(
                "rustbgpd connection to unix:{} failed: socket {} has mode 0660; \
                 prefixd requires 0600 or stricter and owner uid {uid}",
                path.display(),
                path.display()
            )
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            connect_error(&socket).await,
            format!(
                "rustbgpd connection to unix:{} failed: socket directory {} has mode 0755; \
                 prefixd requires 0700 or stricter and owner uid {uid}",
                path.display(),
                directory.path().display()
            )
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn socket_refusal_detail_reaches_startup_error_and_retry_log() {
    use std::os::unix::fs::PermissionsExt;
    let uid = rustix::process::geteuid().as_raw();
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = directory.path().join("grpc.sock");
    let _listener = tokio::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let io_error = connect_owner_socket(&path).await.unwrap_err();
    let detail = format!(
        "socket directory {} has mode 0755; prefixd requires 0700 or stricter and owner uid {uid}",
        directory.path().display()
    );
    assert_eq!(io_error.to_string(), detail);
    let config = RustBgpdConfig {
        endpoint: format!("unix://{}", path.display()),
        ..Default::default()
    };
    assert_eq!(
        connect_error(&config).await,
        format!(
            "rustbgpd connection to unix:{} failed: {detail}",
            path.display()
        )
    );

    let logs = CapturedLogs::default();
    let _guard = capture(
        tracing_subscriber::fmt()
            .json()
            .with_writer(logs.clone())
            .finish(),
    );
    let mut status = Status::unavailable("transport");
    status.set_source(Arc::new(io_error));
    warn_retry("AddFlowSpec", 1, &status);
    let error = failed("AddFlowSpec", &status).to_string();
    assert!(error.contains(&detail), "{error}");
    let text = logs.text();
    let fields = text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .map(|value| value["fields"].clone())
        .find(|fields| fields["message"] == "retrying rustbgpd RPC")
        .unwrap_or_else(|| panic!("no retry log in {text}"));
    assert_eq!(fields["cause"], detail);
}

/// An OS error of the kind prefixd's own refusals use is not taken for one:
/// a TCP `EACCES` from a firewall or SELinux is plain permission denied, and
/// `ENOTSUP` is not a missing h2.
#[test]
fn os_errors_do_not_pass_for_prefixd_refusals() {
    use std::io::{Error, ErrorKind};
    let of = |error: Error| connect_cause(&error).map(|cause| cause.into_owned());
    assert_eq!(
        of(Error::from(ErrorKind::PermissionDenied)),
        Some("permission denied".into())
    );
    assert_eq!(of(Error::from(ErrorKind::Unsupported)), None);
    #[cfg(unix)]
    assert_eq!(
        of(Error::new(
            ErrorKind::PermissionDenied,
            SocketRefusal::DirectoryMode {
                path: "/var/lib/rustbgpd".into(),
                actual: 0o755,
                expected_uid: 999,
            }
        )),
        Some(
            "socket directory /var/lib/rustbgpd has mode 0755; prefixd requires 0700 or stricter and owner uid 999"
                .into()
        )
    );
    assert_eq!(
        of(Error::other(Refusal(cause::NO_H2))),
        Some("the server did not negotiate HTTP/2 (ALPN h2)".into())
    );
}

/// A TLS alert names only what it proves; the specific group or suite phrase
/// is for rustls's own finding.
#[test]
fn tls_alerts_name_only_what_they_prove() {
    use rustls::{AlertDescription as Alert, Error, PeerIncompatible as Peer};
    let of = |error: Error| connect_cause(&error).map(|cause| cause.into_owned());
    assert_eq!(
        of(Error::AlertReceived(Alert::HandshakeFailure)),
        Some("TLS handshake failed: the server refused the handshake".into())
    );
    assert_eq!(
        of(Error::AlertReceived(Alert::AccessDenied)),
        Some(
            "TLS handshake failed: the server denied access, \
             for example because its policy rejects the client certificate"
                .into()
        )
    );
    for peer in [Peer::NoKxGroupsInCommon, Peer::NoCipherSuitesInCommon] {
        assert_eq!(
            of(Error::PeerIncompatible(peer)),
            Some("TLS handshake failed: no common key exchange group or cipher suite".into())
        );
    }
}

/// The connection-errors reference lists every cause a connection can report.
#[test]
fn every_connect_cause_is_documented() {
    let reference = include_str!("../../docs/reference/speaker-backends.md");
    let table = &reference[reference.find("### Connection errors").unwrap()..];
    let table = &table[..table[1..].find("\n### ").unwrap()];
    for phrase in cause::ALL {
        assert!(
            table.contains(&format!("| `{phrase}` |")),
            "{phrase} is missing from the connection-errors table"
        );
    }
}

#[cfg(unix)]
#[test]
fn socket_refusals_are_documented() {
    let reference = include_str!("../../docs/reference/speaker-backends.md");
    for phrase in [
        "socket path {path} has no parent directory",
        "socket directory {path} is a symbolic link, not a directory",
        "socket directory {path} is not a directory",
        "socket directory {path} is owned by uid {actual}",
        "socket directory {path} has mode {actual:04o}",
        "socket ancestor {path} is a symbolic link, not a directory",
        "socket ancestor {path} is not a directory",
        "socket ancestor {path} is owned by uid {actual}",
        "socket ancestor {path} has mode {actual:04o}",
        "socket {path} is a symbolic link, not a socket",
        "socket {path} is not a Unix socket",
        "socket {path} is owned by uid {actual}",
        "socket {path} has mode {actual:04o}",
        "socket directory {path} resolves to {canonical}",
        "socket {path} is served by peer uid {actual}",
    ] {
        assert!(
            reference.contains(phrase),
            "{phrase} is missing from the speaker-backends reference"
        );
    }
}

/// A reconnect failure names its cause in the retry log and the final error,
/// and neither carries endpoint userinfo, credential paths or the token.
#[tokio::test]
async fn reconnect_failure_names_the_cause_without_secrets() {
    let logs = CapturedLogs::default();
    let _guard = capture(
        tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(logs.clone())
            .finish(),
    );
    // Every credential file sits under a canary path.
    let canary = tempfile::Builder::new()
        .prefix("canary-path")
        .tempdir()
        .unwrap();
    let copy = |name: &str| {
        let path = canary.path().join(name);
        std::fs::copy(testdata(name), &path).unwrap();
        Some(path.to_str().unwrap().to_owned())
    };
    let (config, server) = tls_policy_speaker(
        &[&rustls::version::TLS13],
        rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS,
    )
    .await;
    let config = RustBgpdConfig {
        ca_cert_path: copy("server-cert.pem"),
        client_cert_path: copy("transport-client-cert.pem"),
        client_key_path: copy("transport-client-key.pem"),
        ..config
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    add_once(&speaker, RetryPolicy::Durable).await.unwrap();
    // `stop` returns only after the server task, and with it the listener,
    // is gone. Its graceful shutdown waits for the client to answer GOAWAY,
    // and the client closes its idle connection when it reads that GOAWAY, so
    // the first attempt reconnects and is refused.
    server.stop().await;
    // Bound but not listening, the port refuses and no parallel test gets it.
    let port = tokio::net::TcpSocket::new_v4().unwrap();
    port.set_reuseaddr(true).unwrap();
    let address = config.endpoint.strip_prefix("https://").unwrap();
    port.bind(address.parse().unwrap()).unwrap();
    let payload = encode(&rule("192.0.2.231/32", 0)).unwrap();
    let status = speaker
        .call_with_policy("AddFlowSpec", RetryPolicy::Durable, || async {
            pb::injection_service_client::InjectionServiceClient::new(speaker.channel.clone())
                .add_flow_spec(speaker.request(payload.clone()))
                .await
        })
        .await
        .unwrap_err();
    let refused = "connection refused: nothing listens there";
    let error = failed("AddFlowSpec", &status).to_string();
    assert_eq!(
        error,
        format!("internal error: rustbgpd: AddFlowSpec RPC failed: Unavailable: {refused}")
    );
    let text = logs.text();
    let causes: Vec<_> = text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["fields"].clone())
        .filter(|fields| fields["message"] == "retrying rustbgpd RPC")
        .map(|fields| fields["cause"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        causes,
        vec![refused; RetryPolicy::Durable.attempts() as usize - 1]
    );

    // Userinfo never gets past configuration, and `host_port` drops it anyway.
    let address = config.endpoint.strip_prefix("https://").unwrap().to_owned();
    for endpoint in [
        format!("https://user:canary-secret@{address}"),
        format!("http://user:canary-secret@{address}"),
    ] {
        let error = connect_error(&RustBgpdConfig {
            endpoint,
            ..config.clone()
        })
        .await;
        assert_eq!(error, "invalid rustbgpd endpoint");
    }
    assert_eq!(
        host_port(
            &format!("https://user:canary-secret@{address}")
                .parse()
                .unwrap()
        ),
        address
    );
    assert_eq!(
        host_port(
            &"https://user:canary-secret@speaker.example"
                .parse()
                .unwrap()
        ),
        "speaker.example:443"
    );
    for (name, output) in [("error", &error), ("log", &text)] {
        assert!(!output.contains("canary"), "{name}: {output}");
        assert!(!output.contains("test-secret"), "{name}: {output}");
        assert!(!output.contains("BEGIN"), "{name}: {output}");
    }
}

/// Retained unicast local intent served one route per page, so a family with
/// several routes needs a complete token walk.
#[derive(Clone, Default)]
struct UnicastFake {
    paths: Arc<Mutex<Vec<pb::AddPathRequest>>>,
    mode: Arc<AtomicUsize>,
    refusal: Arc<Mutex<Option<Status>>>,
    pages: Arc<AtomicUsize>,
    /// Injection owner per prefix; absent for an unowned path.
    owners: Arc<Mutex<std::collections::HashMap<String, String>>>,
    plain_adds: Arc<AtomicUsize>,
    leased: Arc<Mutex<Vec<pb::AddLeasedPathRequest>>>,
    lease_listing: Arc<Mutex<Option<Vec<pb::InjectionLeaseEntry>>>>,
    deletes_seen: Arc<Mutex<Vec<pb::DeletePathRequest>>>,
    renewals: Arc<Mutex<Vec<pb::RenewLeaseRequest>>>,
    renew_attempts: Arc<AtomicUsize>,
    renew_deadlines: Arc<Mutex<Vec<Option<String>>>>,
    /// Every `ListReceivedRoutes` request received.
    listed: Arc<Mutex<Vec<pb::ListRoutesRequest>>>,
    /// Report the requested family as releasing on every page, and end each
    /// family with an empty terminal page, as a daemon mid-release does.
    releasing: Arc<std::sync::atomic::AtomicBool>,
    /// While releasing, hold every page read that does not opt in, as
    /// rustbgpd's release fence does, and signal `held`.
    holds_unopted: Arc<std::sync::atomic::AtomicBool>,
    held: Arc<tokio::sync::Notify>,
    /// Return each matching row twice, as an ambiguous multi-path key.
    duplicate: Arc<std::sync::atomic::AtomicBool>,
}

/// The fake daemon's one live generation.
const LIVE: pb::LeaseGeneration = pb::LeaseGeneration {
    incarnation: 0xfeed,
    sequence: 7,
};

const ABORT_SECOND_PAGE: usize = 1;
const DELETE_NOT_FOUND: usize = 2;
const DELETE_DENIED: usize = 3;
const DELETE_INTERNAL: usize = 4;
const LIST_UNIMPLEMENTED: usize = 5;
const VERSION_CHANGES: usize = 6;
const REPEATED_TOKEN: usize = 7;
const WRONG_TOTAL: usize = 8;
/// Ownership refusals on adds and deletes; renewal of a dead generation.
const PRECONDITION: usize = 9;
/// Leased rows and the lease report no time left.
const LEASE_EXPIRED: usize = 10;
/// A leased row without its generation.
const LEASE_INCONSISTENT: usize = 11;
/// Adds answer OK without an outcome (UNSPECIFIED, or no leased `result`).
const ADD_UNSPECIFIED: usize = 12;
/// Adds answer OK with an outcome value the contract does not define.
const ADD_UNKNOWN_VALUE: usize = 13;
/// Deletes answer OK with outcome UNSPECIFIED.
const DELETE_UNSPECIFIED: usize = 14;
/// Route pages carry no `page_version`.
const NO_PAGE_VERSION: usize = 15;
const ZERO_TOTAL: usize = 16;
const TOTAL_CHANGES: usize = 17;
const FOREIGN_BASE: usize = 100;

fn same_key(left: &pb::AddPathRequest, prefix: &str, length: u32) -> bool {
    left.prefix == prefix && left.prefix_length == length
}

impl UnicastFake {
    /// Upserts and returns the daemon's outcome against the previous local route.
    fn insert(&self, request: pb::AddPathRequest) -> pb::AddPathResponse {
        assert_eq!((request.origin, request.path_id), (0, 0));
        assert!(request.as_path.is_empty() && request.extended_communities.is_empty());
        assert!(request.local_pref.is_none() && request.med.is_none());
        assert!(
            request
                .communities
                .contains(&crate::bgp::BLACKHOLE_COMMUNITY)
        );
        let mut paths = self.paths.lock().unwrap();
        let outcome = match paths
            .iter()
            .find(|old| same_key(old, &request.prefix, request.prefix_length))
        {
            None => pb::PathInjectOutcome::Created,
            Some(old) if *old == request => pb::PathInjectOutcome::Unchanged,
            Some(_) => pb::PathInjectOutcome::Replaced,
        } as i32;
        paths.retain(|old| !same_key(old, &request.prefix, request.prefix_length));
        paths.push(request);
        pb::AddPathResponse {
            outcome: match self.mode.load(SeqCst) {
                ADD_UNSPECIFIED => pb::PathInjectOutcome::Unspecified as i32,
                ADD_UNKNOWN_VALUE => 99,
                _ => outcome,
            },
        }
    }
}

#[tonic::async_trait]
impl pb::injection_service_server::InjectionService for UnicastFake {
    async fn add_path(
        &self,
        request: Request<pb::AddPathRequest>,
    ) -> std::result::Result<Response<pb::AddPathResponse>, Status> {
        auth(&request)?;
        self.plain_adds.fetch_add(1, SeqCst);
        if let Some(status) = self.refusal.lock().unwrap().clone() {
            return Err(status);
        }
        if self.mode.load(SeqCst) == PRECONDITION {
            return Err(Status::failed_precondition("key is held by owner"));
        }
        Ok(Response::new(self.insert(request.into_inner())))
    }

    async fn add_leased_path(
        &self,
        request: Request<pb::AddLeasedPathRequest>,
    ) -> std::result::Result<Response<pb::AddLeasedPathResponse>, Status> {
        auth(&request)?;
        if let Some(status) = self.refusal.lock().unwrap().clone() {
            return Err(status);
        }
        if self.mode.load(SeqCst) == PRECONDITION {
            return Err(Status::failed_precondition("key is held by no owner"));
        }
        let request = request.into_inner();
        self.leased.lock().unwrap().push(request.clone());
        let path = request.path.unwrap();
        self.owners
            .lock()
            .unwrap()
            .insert(path.prefix.clone(), request.lease.unwrap().owner);
        let result = self.insert(path);
        Ok(Response::new(pb::AddLeasedPathResponse {
            result: (self.mode.load(SeqCst) != ADD_UNSPECIFIED).then_some(result),
            generation: Some(LIVE),
        }))
    }

    async fn renew_lease(
        &self,
        request: Request<pb::RenewLeaseRequest>,
    ) -> std::result::Result<Response<pb::RenewLeaseResponse>, Status> {
        self.renew_attempts.fetch_add(1, SeqCst);
        self.renew_deadlines.lock().unwrap().push(
            request
                .metadata()
                .get("grpc-timeout")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
        );
        auth(&request)?;
        if let Some(status) = self.refusal.lock().unwrap().clone() {
            return Err(status);
        }
        if self.mode.load(SeqCst) == PRECONDITION {
            return Err(Status::failed_precondition(
                "lease generation is not live; re-add the owner's desired state",
            ));
        }
        let request = request.into_inner();
        self.renewals.lock().unwrap().push(request.clone());
        Ok(Response::new(pb::RenewLeaseResponse {
            generation: request.generation,
            lease_remaining_ms: request.lease_seconds * 1000,
        }))
    }

    async fn list_injection_leases(
        &self,
        request: Request<pb::ListInjectionLeasesRequest>,
    ) -> std::result::Result<Response<pb::ListInjectionLeasesResponse>, Status> {
        auth(&request)?;
        if let Some(status) = self.refusal.lock().unwrap().clone() {
            return Err(status);
        }
        if let Some(leases) = self.lease_listing.lock().unwrap().take() {
            return Ok(Response::new(pb::ListInjectionLeasesResponse { leases }));
        }
        let owner = request.into_inner().owner;
        let held = self.owners.lock().unwrap().values().any(|o| *o == owner);
        Ok(Response::new(pb::ListInjectionLeasesResponse {
            leases: held
                .then(|| pb::InjectionLeaseEntry {
                    owner,
                    generation: Some(LIVE),
                    lease_seconds: 60,
                    lease_remaining_ms: if self.mode.load(SeqCst) == LEASE_EXPIRED {
                        0
                    } else {
                        59_000
                    },
                })
                .into_iter()
                .collect(),
        }))
    }

    async fn delete_path(
        &self,
        request: Request<pb::DeletePathRequest>,
    ) -> std::result::Result<Response<pb::DeletePathResponse>, Status> {
        auth(&request)?;
        if let Some(status) = self.refusal.lock().unwrap().clone() {
            return Err(status);
        }
        let request = request.into_inner();
        assert_eq!(request.path_id, 0);
        assert!(request.allow_missing, "deletes are idempotent");
        assert!(!request.override_owner, "prefixd never overrides the owner");
        self.deletes_seen.lock().unwrap().push(request.clone());
        match self.mode.load(SeqCst) {
            DELETE_NOT_FOUND => return Err(Status::not_found("absent")),
            DELETE_DENIED => return Err(Status::permission_denied("denied")),
            DELETE_INTERNAL => return Err(Status::internal("failed")),
            PRECONDITION => return Err(Status::failed_precondition("key is held by owner")),
            _ => {}
        }
        let mut paths = self.paths.lock().unwrap();
        let before = paths.len();
        paths.retain(|old| !same_key(old, &request.prefix, request.prefix_length));
        let outcome = if self.mode.load(SeqCst) == DELETE_UNSPECIFIED {
            pb::PathDeleteOutcome::Unspecified
        } else if paths.len() == before {
            pb::PathDeleteOutcome::NotPresent
        } else {
            pb::PathDeleteOutcome::Deleted
        };
        Ok(Response::new(pb::DeletePathResponse {
            outcome: outcome as i32,
        }))
    }
}

#[tonic::async_trait]
impl pb::rib_service_server::RibService for UnicastFake {
    async fn list_received_routes(
        &self,
        request: Request<pb::ListRoutesRequest>,
    ) -> std::result::Result<Response<pb::ListRoutesResponse>, Status> {
        auth(&request)?;
        let request = request.into_inner();
        assert_eq!(request.neighbor_address, "0.0.0.0");
        assert!(request.page_size > 0);
        self.listed.lock().unwrap().push(request.clone());
        self.pages.fetch_add(1, SeqCst);
        if self.holds_unopted.load(SeqCst)
            && self.releasing.load(SeqCst)
            && !request.accept_releasing
        {
            self.held.notify_one();
            std::future::pending::<()>().await;
        }
        let mode = self.mode.load(SeqCst);
        if mode == LIST_UNIMPLEMENTED {
            return Err(Status::unimplemented("older daemon"));
        }
        let index: usize = if request.page_token.is_empty() {
            0
        } else if mode == ABORT_SECOND_PAGE {
            return Err(Status::aborted("route table changed"));
        } else {
            request.page_token[5..].parse().unwrap()
        };
        let ipv4 = request.afi_safi == pb::AddressFamily::Ipv4Unicast as i32;
        let mut family: Vec<_> = self
            .paths
            .lock()
            .unwrap()
            .iter()
            .filter(|path| path.prefix.contains('.') == ipv4)
            .filter(|path| {
                request.prefix_filter.is_empty()
                    || (path.prefix == request.prefix_filter
                        && path.prefix_length == request.prefix_filter_length)
            })
            .cloned()
            .collect();
        if self.duplicate.load(SeqCst) && family.len() == 1 {
            family.push(family[0].clone());
        }
        let routes = family
            .get(index)
            .map(|path| {
                let mut route = pb::Route {
                    prefix: path.prefix.clone(),
                    prefix_length: path.prefix_length,
                    next_hop: path.next_hop.clone(),
                    peer_address: "0.0.0.0".into(),
                    local_pref: 100,
                    communities: path.communities.clone(),
                    large_communities: path.large_communities.clone(),
                    validation_state: "not_found".into(),
                    aspa_state: "unknown".into(),
                    best: true,
                    ..Default::default()
                };
                // Mutate one row per family; the others must still be returned.
                if mode >= FOREIGN_BASE && route.prefix.ends_with('2') {
                    mutate_row(&mut route, mode);
                }
                if let Some(owner) = self.owners.lock().unwrap().get(&path.prefix) {
                    route.injection_owner = owner.clone();
                    route.lease_generation = (mode != LEASE_INCONSISTENT).then_some(LIVE);
                    route.lease_remaining_ms = Some(if mode == LEASE_EXPIRED { 0 } else { 59_000 });
                }
                route
            })
            .into_iter()
            .collect();
        let next = index + 1;
        let releasing = self.releasing.load(SeqCst);
        let next_page_token = match mode {
            _ if next >= family.len() + usize::from(releasing) => String::new(),
            REPEATED_TOKEN => "page-1".into(),
            _ => format!("page-{next}"),
        };
        let selection_release = Some(pb::SelectionReleaseState {
            releasing_families: if releasing {
                vec![request.afi_safi]
            } else {
                vec![]
            },
        });
        Ok(Response::new(pb::ListRoutesResponse {
            routes,
            next_page_token,
            total_count: match mode {
                ZERO_TOTAL => 0,
                WRONG_TOTAL => family.len() as u64 + 1,
                TOTAL_CHANGES if index == 0 => family.len() as u64 + 1,
                _ => family.len() as u64,
            },
            page_version: (mode != NO_PAGE_VERSION).then_some(pb::RoutePageVersion {
                epoch: 1,
                generation: if mode == VERSION_CHANGES {
                    index as u64
                } else {
                    7
                },
            }),
            selection_release,
        }))
    }
}

const ATTRIBUTES: &str = "unexpected path attributes";
const COMMUNITIES: &str = "missing BLACKHOLE or non-canonical communities";
const NEXT_HOP: &str = "next hop is not a same-family unicast address";

/// Well-formed local rows that are not prefixd-shaped, with the reported reason.
const FOREIGN_ROWS: [(usize, &str); 17] = [
    (100, ATTRIBUTES),
    (101, ATTRIBUTES),
    (102, ATTRIBUTES),
    (103, ATTRIBUTES),
    (104, ATTRIBUTES),
    (105, ATTRIBUTES),
    (106, ATTRIBUTES),
    (107, ATTRIBUTES),
    (108, ATTRIBUTES),
    (109, ATTRIBUTES),
    (110, "nonzero path_id"),
    (111, COMMUNITIES),
    (112, COMMUNITIES),
    (113, "not a host route"),
    (114, NEXT_HOP),
    (115, NEXT_HOP),
    // rustbgpd reads an unspecified next hop as next-hop self, never an RTBH discard.
    (116, NEXT_HOP),
];

/// Rows the daemon cannot produce for this view; the read cannot be trusted.
const MALFORMED_ROWS: [usize; 7] = [200, 201, 202, 203, 204, 205, 206];

fn mutate_row(route: &mut pb::Route, case: usize) {
    let ipv4 = route.prefix.contains('.');
    match case {
        100 => route.origin = 2,
        101 => route.as_path = vec![64512],
        102 => route.local_pref_attr = Some(100),
        103 => route.med_attr = Some(0),
        104 => route.med_attr = Some(10),
        105 => route.extended_communities = vec![1],
        106 => {
            route.aggregator = Some(pb::RouteAggregator {
                asn: 64512,
                router_id: "192.0.2.1".into(),
            })
        }
        107 => route.atomic_aggregate = true,
        108 => route.stale = true,
        109 => route.llgr_stale = true,
        110 => route.path_id = 1,
        111 => route
            .communities
            .retain(|c| *c != crate::bgp::BLACKHOLE_COMMUNITY),
        112 => route.communities.reverse(),
        113 => {
            (route.prefix, route.prefix_length) = if ipv4 {
                ("192.0.2.0".into(), 24)
            } else {
                ("2001:db8::".into(), 64)
            }
        }
        114 => route.next_hop = if ipv4 { "2001:db8::66" } else { "192.0.2.66" }.into(),
        115 => route.next_hop = if ipv4 { "224.0.0.1" } else { "ff02::1" }.into(),
        116 => route.next_hop = if ipv4 { "0.0.0.0" } else { "::" }.into(),
        200 => route.peer_address = "192.0.2.9".into(),
        201 => route.large_communities = vec!["1:2".into()],
        202 => route.prefix_length = 24,
        203 => route.prefix_length = if ipv4 { 33 } else { 129 },
        204 => route.prefix = if ipv4 { "2001:db8::9" } else { "192.0.2.9" }.into(),
        205 => route.prefix = "not-an-address".into(),
        206 => route.next_hop = "not-an-address".into(),
        _ => unreachable!(),
    }
}

async fn unicast_speaker() -> (RustBgpdAnnouncer, UnicastFake, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fake = UnicastFake::default();
    let incoming = futures_util::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    let server = tonic::transport::Server::builder()
        .add_service(pb::injection_service_server::InjectionServiceServer::new(
            fake.clone(),
        ))
        .add_service(pb::rib_service_server::RibServiceServer::new(fake.clone()))
        .serve_with_incoming(incoming);
    let server = tokio::spawn(async move { server.await.unwrap() });
    let config = RustBgpdConfig {
        endpoint: format!("http://{address}"),
        bearer_token_env: "unused".into(),
        ..Default::default()
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    (speaker, fake, server)
}

fn blackhole(prefix: &str, next_hop: &str, extra: u32) -> BlackholeRoute {
    BlackholeRoute::new(
        prefix.parse().unwrap(),
        next_hop.parse().unwrap(),
        vec![64512 << 16 | extra],
        vec![[64512, 666, 1]],
    )
    .unwrap()
}

#[tokio::test]
async fn inventory_reads_only_registered_vpn_families() {
    let (speaker, fake, server) = flowspec_speaker().await;
    for (family, expected) in [
        (None, &[3, 4][..]),
        (Some(VpnFlowSpecFamily::Ipv6), &[3, 4, 14]),
        (Some(VpnFlowSpecFamily::Ipv4), &[3, 4, 13, 14]),
    ] {
        if let Some(family) = family {
            speaker
                .register_scope(Some(&VpnFlowSpecIdentity::new(family, "64500:40").unwrap()))
                .unwrap();
        }
        speaker.list_active().await.unwrap();
        assert_eq!(
            std::mem::take(&mut *fake.families.lock().unwrap()),
            expected
        );
    }
    server.abort();
}

/// Two IPv4 and three IPv6 host routes, served one per page.
async fn seed_blackholes(speaker: &RustBgpdAnnouncer) -> Vec<BlackholeRoute> {
    let routes = vec![
        blackhole("192.0.2.1/32", "192.0.2.66", 1),
        blackhole("192.0.2.2/32", "192.0.2.66", 1),
        blackhole("2001:db8::1/128", "2001:db8::66", 1),
        blackhole("2001:db8::2/128", "2001:db8::66", 1),
        blackhole("2001:db8::3/128", "2001:db8::66", 1),
    ];
    for route in &routes {
        speaker
            .announce_blackhole(route, crate::fence::fixture::auth())
            .await
            .unwrap();
    }
    routes
}

#[tokio::test]
async fn blackhole_read_back_pages_to_completion_in_both_families() {
    let _lock = crate::observability::METRICS_TEST_LOCK.lock().await;
    let (speaker, fake, server) = unicast_speaker().await;
    assert!(speaker.blackhole().is_some());
    let mut expected = seed_blackholes(&speaker).await;
    assert_eq!(speaker.list_blackholes().await.unwrap().routes, expected);
    assert_eq!(fake.pages.load(SeqCst), 5, "one route per page");
    // Upsert replaces the attributes of the same host key.
    let replacement = blackhole("192.0.2.1/32", "192.0.2.67", 2);
    speaker
        .announce_blackhole(&replacement, crate::fence::fixture::auth())
        .await
        .unwrap();
    expected.remove(0);
    expected.insert(1, replacement);
    assert_eq!(speaker.list_blackholes().await.unwrap().routes, expected);
    for mode in [VERSION_CHANGES, REPEATED_TOKEN] {
        fake.mode.store(mode, SeqCst);
        assert!(speaker.list_blackholes().await.is_err());
    }
    server.abort();
}

#[tokio::test]
async fn blackhole_key_read_uses_an_exact_prefix_filter_and_shared_read_checks() {
    let (speaker, fake, server) = unicast_speaker().await;
    let routes = seed_blackholes(&speaker).await;
    assert_eq!(
        speaker.read_blackhole(&routes[0]).await.unwrap(),
        BlackholeRouteRead::Same
    );
    assert_eq!(
        speaker.read_blackhole(&routes[2]).await.unwrap(),
        BlackholeRouteRead::Same
    );
    let absent = blackhole("192.0.2.99/32", "192.0.2.66", 1);
    assert_eq!(
        speaker.read_blackhole(&absent).await.unwrap(),
        BlackholeRouteRead::Absent
    );
    let listed = fake.listed.lock().unwrap().clone();
    assert_eq!(listed.len(), 3);
    for request in [&listed[0], &listed[2]] {
        assert_eq!(request.neighbor_address, "0.0.0.0");
        assert_eq!(request.afi_safi, pb::AddressFamily::Ipv4Unicast as i32);
        assert_eq!(request.prefix_filter_length, 32);
        assert!(!request.longer_prefixes);
        assert!(request.accept_releasing);
        assert!(request.page_size > 0);
    }
    assert_eq!(listed[0].prefix_filter, "192.0.2.1");
    assert_eq!(listed[2].prefix_filter, "192.0.2.99");
    assert_eq!(listed[1].afi_safi, pb::AddressFamily::Ipv6Unicast as i32);
    assert_eq!(listed[1].prefix_filter, "2001:db8::1");
    assert_eq!(listed[1].prefix_filter_length, 128);
    server.abort();
}
#[tokio::test]
async fn blackhole_key_read_classifies_changed_foreign_expired_unrecognized_and_ambiguous() {
    let (speaker, fake, server) = unicast_speaker().await;
    let route = blackhole("192.0.2.1/32", "192.0.2.66", 1);
    speaker
        .announce_blackhole(&route, crate::fence::fixture::auth())
        .await
        .unwrap();
    assert_eq!(
        speaker.read_blackhole(&route).await.unwrap(),
        BlackholeRouteRead::Same
    );
    let changed = blackhole("192.0.2.1/32", "192.0.2.67", 1);
    speaker
        .announce_blackhole(&changed, crate::fence::fixture::auth())
        .await
        .unwrap();
    assert_eq!(
        speaker.read_blackhole(&route).await.unwrap(),
        BlackholeRouteRead::Changed
    );
    let leased = blackhole("192.0.2.5/32", "192.0.2.66", 1).with_owner(LEASE_OWNER);
    speaker
        .announce_leased_blackhole(&leased, 60, crate::fence::fixture::auth())
        .await
        .unwrap();
    assert_eq!(
        speaker.read_blackhole(&leased).await.unwrap(),
        BlackholeRouteRead::Same
    );
    assert_eq!(
        speaker
            .read_blackhole(&leased.clone().with_owner(""))
            .await
            .unwrap(),
        BlackholeRouteRead::Foreign
    );
    let expiring = blackhole("192.0.2.2/32", "192.0.2.66", 1).with_owner(LEASE_OWNER);
    speaker
        .announce_leased_blackhole(&expiring, 60, crate::fence::fixture::auth())
        .await
        .unwrap();
    fake.mode.store(LEASE_EXPIRED, SeqCst);
    assert_eq!(
        speaker.read_blackhole(&expiring).await.unwrap(),
        BlackholeRouteRead::Expired
    );
    fake.mode.store(0, SeqCst);
    let unrecognized = blackhole("192.0.2.12/32", "192.0.2.66", 1);
    speaker
        .announce_blackhole(&unrecognized, crate::fence::fixture::auth())
        .await
        .unwrap();
    fake.mode.store(100, SeqCst);
    assert_eq!(
        speaker.read_blackhole(&unrecognized).await.unwrap(),
        BlackholeRouteRead::Changed
    );
    fake.mode.store(0, SeqCst);
    fake.duplicate.store(true, SeqCst);
    assert_eq!(
        speaker.read_blackhole(&route).await.unwrap(),
        BlackholeRouteRead::Ambiguous
    );
    server.abort();
}
#[tokio::test]
async fn blackhole_key_read_rejects_partial_or_malformed_reads() {
    let _lock = crate::observability::METRICS_TEST_LOCK.lock().await;
    let (speaker, fake, server) = unicast_speaker().await;
    let route = blackhole("192.0.2.1/32", "192.0.2.66", 1);
    speaker
        .announce_blackhole(&route, crate::fence::fixture::auth())
        .await
        .unwrap();
    fake.duplicate.store(true, SeqCst);
    fake.mode.store(ABORT_SECOND_PAGE, SeqCst);
    assert!(speaker.read_blackhole(&route).await.is_err());
    fake.mode.store(VERSION_CHANGES, SeqCst);
    assert!(speaker.read_blackhole(&route).await.is_err());
    fake.duplicate.store(false, SeqCst);
    for mode in [WRONG_TOTAL, NO_PAGE_VERSION, LIST_UNIMPLEMENTED] {
        fake.mode.store(mode, SeqCst);
        assert!(speaker.read_blackhole(&route).await.is_err(), "mode {mode}");
    }
    fake.mode.store(200, SeqCst);
    let malformed = blackhole("192.0.2.2/32", "192.0.2.66", 1);
    speaker
        .announce_blackhole(&malformed, crate::fence::fixture::auth())
        .await
        .unwrap();
    assert!(speaker.read_blackhole(&malformed).await.is_err());
    server.abort();
}

/// Every page of the blackhole read opts in to a startup selection release and
/// keeps its family filter: the release does not publish injected routes.
#[tokio::test]
async fn blackhole_read_opts_in_to_releasing_pages_for_each_family() {
    let (speaker, fake, server) = unicast_speaker().await;
    seed_blackholes(&speaker).await;
    speaker.list_blackholes().await.unwrap();
    let sent: Vec<_> = fake
        .listed
        .lock()
        .unwrap()
        .iter()
        .map(|request| (request.afi_safi, request.accept_releasing))
        .collect();
    assert_eq!(
        sent,
        [(1, true), (1, true), (2, true), (2, true), (2, true)]
    );
    server.abort();
}

/// Release state is information only: a family reported as releasing on every
/// page, including its empty final page, still yields the full inventory.
#[tokio::test]
async fn blackhole_read_ignores_release_state_and_returns_every_route() {
    let (speaker, fake, server) = unicast_speaker().await;
    let expected = seed_blackholes(&speaker).await;
    fake.releasing.store(true, SeqCst);
    assert_eq!(speaker.list_blackholes().await.unwrap().routes, expected);
    assert_eq!(
        fake.pages.load(SeqCst),
        7,
        "five routes and two empty final pages"
    );
    server.abort();
}

/// A daemon mid-release holds every page read that does not opt in. The
/// opted-in read is served; without the opt-in it would wait out its deadline
/// and fail, never return an empty inventory.
#[tokio::test]
async fn blackhole_read_is_served_while_a_release_holds_unopted_reads() {
    let (speaker, fake, server) = unicast_speaker().await;
    let expected = seed_blackholes(&speaker).await;
    fake.releasing.store(true, SeqCst);
    fake.holds_unopted.store(true, SeqCst);
    let held = fake.held.clone();
    let mut reader = tokio::spawn(async move { speaker.list_blackholes().await });
    tokio::select! {
        result = &mut reader => {
            assert_eq!(result.unwrap().unwrap().routes, expected);
            assert_eq!(fake.pages.load(SeqCst), 7, "every page served");
        }
        () = held.notified() => {
            // Only the deadline can end a held read; paused time reaches it.
            tokio::time::pause();
            let started = tokio::time::Instant::now();
            let result = reader.await.unwrap();
            let elapsed = started.elapsed();
            tokio::time::resume();
            assert!(result.is_err(), "a held read must fail: {result:?}");
            panic!("a page without the opt-in was held; the read failed after {elapsed:?}: {result:?}");
        }
    }
    server.abort();
}

#[tokio::test]
async fn blackhole_read_requires_exact_counts_even_on_an_empty_table() {
    let _lock = crate::observability::METRICS_TEST_LOCK.lock().await;
    let (speaker, fake, server) = unicast_speaker().await;
    fake.mode.store(WRONG_TOTAL, SeqCst);
    assert!(speaker.list_blackholes().await.is_err());
    seed_blackholes(&speaker).await;
    for mode in [WRONG_TOTAL, ZERO_TOTAL, TOTAL_CHANGES] {
        fake.mode.store(mode, SeqCst);
        assert!(speaker.list_blackholes().await.is_err(), "mode {mode}");
    }
    server.abort();
}

#[tokio::test]
async fn blackhole_read_requires_versions_even_on_an_empty_table() {
    let (speaker, fake, server) = unicast_speaker().await;
    fake.mode.store(NO_PAGE_VERSION, SeqCst);
    assert!(speaker.list_blackholes().await.is_err());
    seed_blackholes(&speaker).await;
    let pages = fake.pages.load(SeqCst);
    let error = speaker.list_blackholes().await.unwrap_err();
    assert!(
        error.to_string().contains("carried no page version"),
        "{error}"
    );
    assert_eq!(
        fake.pages.load(SeqCst),
        pages + 1,
        "fails on the first page"
    );
    server.abort();
}

#[tokio::test]
async fn blackhole_read_back_aborted_mid_walk_is_an_error() {
    let _lock = crate::observability::METRICS_TEST_LOCK.lock().await;
    for mode in [ABORT_SECOND_PAGE, VERSION_CHANGES] {
        let (speaker, fake, server) = unicast_speaker().await;
        seed_blackholes(&speaker).await;
        fake.mode.store(mode, SeqCst);
        let [failed, recovered] = abort_counts("ListReceivedRoutes");
        let error = speaker.list_blackholes().await.unwrap_err().to_string();
        assert!(error.contains("speaker's view changed during the read"));
        assert_eq!(fake.pages.load(SeqCst), 2);
        assert_eq!(
            abort_counts("ListReceivedRoutes"),
            [failed + 1.0, recovered]
        );
        server.abort();
    }
}

#[tokio::test]
async fn blackhole_empty_view_is_success_distinct_from_unsupported_and_failed() {
    let (speaker, fake, server) = unicast_speaker().await;
    assert_eq!(
        speaker.list_blackholes().await.unwrap(),
        crate::bgp::BlackholeInventory::default()
    );
    assert_eq!(fake.pages.load(SeqCst), 2, "one empty page per family");
    fake.mode.store(LIST_UNIMPLEMENTED, SeqCst);
    assert!(speaker.list_blackholes().await.is_err());
    let gobgp = crate::bgp::GoBgpAnnouncer::new("http://127.0.0.1:1".into());
    assert!(gobgp.blackhole().is_none());
    server.abort();
}

#[tokio::test]
async fn blackhole_unrecognized_local_rows_are_returned_not_dropped_or_errors() {
    let (speaker, fake, server) = unicast_speaker().await;
    let seeded = seed_blackholes(&speaker).await;
    let untouched: Vec<_> = seeded
        .iter()
        .filter(|route| !route.prefix().addr().to_string().ends_with('2'))
        .cloned()
        .collect();
    assert_eq!(untouched.len(), 3);
    for (case, reason) in FOREIGN_ROWS {
        fake.mode.store(case, SeqCst);
        let inventory = speaker
            .list_blackholes()
            .await
            .unwrap_or_else(|error| panic!("foreign row case {case} failed the read: {error}"));
        assert_eq!(inventory.routes, untouched, "case {case}");
        let expected: Vec<_> = if case == 113 {
            ["192.0.2.0/24", "2001:db8::/64"]
        } else {
            ["192.0.2.2/32", "2001:db8::2/128"]
        }
        .into_iter()
        .map(|prefix| crate::bgp::UnrecognizedRoute {
            prefix: prefix.parse().unwrap(),
            reason,
        })
        .collect();
        assert_eq!(inventory.unrecognized, expected, "case {case}");
    }
    server.abort();
}

#[tokio::test]
async fn blackhole_malformed_local_rows_fail_the_whole_read() {
    let (speaker, fake, server) = unicast_speaker().await;
    seed_blackholes(&speaker).await;
    for case in MALFORMED_ROWS {
        fake.mode.store(case, SeqCst);
        assert!(
            speaker.list_blackholes().await.is_err(),
            "malformed row case {case} was accepted"
        );
    }
    server.abort();
}

#[tokio::test]
async fn blackhole_delete_is_idempotent_and_not_found_is_an_error() {
    let (speaker, fake, server) = unicast_speaker().await;
    let routes = seed_blackholes(&speaker).await;
    let v4 = routes[0].prefix();
    // DELETED removes the route.
    speaker
        .withdraw_blackhole(&v4, "", crate::fence::fixture::turn())
        .await
        .unwrap();
    assert!(
        !speaker
            .list_blackholes()
            .await
            .unwrap()
            .routes
            .iter()
            .any(|route| route.prefix() == v4)
    );
    // NOT_PRESENT for the same key, as after a retry or a daemon restart, is absent.
    speaker
        .withdraw_blackhole(&v4, "", crate::fence::fixture::turn())
        .await
        .unwrap();
    assert!(
        fake.deletes_seen
            .lock()
            .unwrap()
            .iter()
            .all(|d| d.allow_missing)
    );
    // With allow_missing a 0.79.0 daemon never answers NOT_FOUND: it is an error,
    // as are other codes and a reply without an outcome.
    let v6 = routes[2].prefix();
    for mode in [
        DELETE_NOT_FOUND,
        DELETE_DENIED,
        DELETE_INTERNAL,
        DELETE_UNSPECIFIED,
    ] {
        fake.mode.store(mode, SeqCst);
        assert!(
            speaker
                .withdraw_blackhole(&v6, "", crate::fence::fixture::turn())
                .await
                .is_err(),
            "mode {mode}"
        );
    }
    fake.mode.store(0, SeqCst);
    assert_eq!(speaker.list_blackholes().await.unwrap().routes.len(), 3);
    assert!(
        speaker
            .withdraw_blackhole(
                &"2001:db8::/64".parse().unwrap(),
                "",
                crate::fence::fixture::turn()
            )
            .await
            .is_err()
    );
    assert_eq!(speaker.list_blackholes().await.unwrap().routes.len(), 3);
    server.abort();
}

#[tokio::test]
async fn blackhole_adds_report_the_daemon_outcome() {
    let (speaker, fake, server) = unicast_speaker().await;
    let route = blackhole("192.0.2.1/32", "192.0.2.66", 1);
    let replaced = blackhole("192.0.2.1/32", "192.0.2.67", 1);
    for (route, outcome) in [
        (&route, AddOutcome::Created),
        (&route, AddOutcome::Unchanged),
        (&replaced, AddOutcome::Replaced),
    ] {
        assert_eq!(
            speaker
                .announce_blackhole(route, crate::fence::fixture::auth())
                .await
                .unwrap(),
            outcome
        );
    }
    let leased = blackhole("192.0.2.2/32", "192.0.2.66", 1).with_owner(LEASE_OWNER);
    for outcome in [AddOutcome::Created, AddOutcome::Unchanged] {
        assert_eq!(
            speaker
                .announce_leased_blackhole(&leased, 60, crate::fence::fixture::auth())
                .await
                .unwrap(),
            (live(), outcome)
        );
    }
    for mode in [ADD_UNSPECIFIED, ADD_UNKNOWN_VALUE] {
        fake.mode.store(mode, SeqCst);
        assert!(
            speaker
                .announce_blackhole(&route, crate::fence::fixture::auth())
                .await
                .is_err()
        );
        assert!(
            speaker
                .announce_leased_blackhole(&leased, 60, crate::fence::fixture::auth())
                .await
                .is_err()
        );
    }
    server.abort();
}

#[tokio::test]
async fn amplification_components_inject_read_back_and_delete_through_rpc() {
    use crate::domain::{FragmentMatch, PacketLengthRange};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fake = Fake::default();
    let incoming = futures_util::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(pb::injection_service_server::InjectionServiceServer::new(
                fake.clone(),
            ))
            .add_service(pb::rib_service_server::RibServiceServer::new(fake.clone()))
            .serve_with_incoming(incoming),
    );
    let config = RustBgpdConfig {
        endpoint: format!("http://{address}"),
        bearer_token_env: "unused".into(),
        ..Default::default()
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    assert_eq!(
        (&speaker as &dyn FlowSpecAnnouncer)
            .capabilities()
            .flowspec_match,
        crate::bgp::FlowSpecMatchSupport::ALL
    );
    let mut rules = vec![];
    for prefix in ["192.0.2.1/32", "2001:db8::1/128"] {
        let mut ports = rule(prefix, 0);
        ports.nlri.protocol = Some(17);
        ports.nlri.dst_ports.clear();
        ports.nlri.src_ports = vec![389, 123];
        let mut length = ports.clone();
        length.nlri.packet_length = Some(PacketLengthRange {
            min: 468,
            max: 65535,
        });
        let mut fragment = ports.clone();
        fragment.nlri.src_ports.clear();
        fragment.nlri.fragment = Some(FragmentMatch::NonFirst);
        rules.extend([ports, length, fragment]);
    }
    for rule in &rules {
        speaker
            .announce(rule, crate::fence::fixture::auth())
            .await
            .unwrap();
    }
    let sent: Vec<Vec<(u32, String)>> = fake
        .rules
        .lock()
        .unwrap()
        .iter()
        .map(|request| {
            request.components[2..]
                .iter()
                .map(|c| (c.r#type, c.value.clone()))
                .collect()
        })
        .collect();
    let ports = (6, "=123, =389".to_string());
    let expected = vec![
        vec![ports.clone()],
        vec![ports, (10, ">=468 & <=65535".into())],
        vec![(12, "0x02".into())],
    ];
    assert_eq!(sent, [expected.clone(), expected].concat());
    let active = speaker.list_active().await.unwrap();
    assert_eq!(active.len(), rules.len());
    for rule in &rules {
        let observed = active
            .iter()
            .find(|r| r.nlri_hash() == rule.nlri_hash())
            .unwrap();
        assert!(speaker.matches_nlri(&rule.nlri, &observed.nlri).unwrap());
    }
    for rule in &rules {
        speaker
            .withdraw(rule, crate::fence::fixture::turn())
            .await
            .unwrap();
    }
    assert!(speaker.list_active().await.unwrap().is_empty());
    assert_eq!(fake.deletes.load(SeqCst), rules.len());
    server.abort();
}

const LEASE_OWNER: &str = "prefixd.pop-a.0123456789abcdef";

fn live() -> LeaseGeneration {
    LeaseGeneration {
        incarnation: LIVE.incarnation,
        sequence: LIVE.sequence,
    }
}

#[tokio::test]
async fn leased_blackhole_add_read_renew_and_delete_carry_the_owner() {
    let (speaker, fake, server) = unicast_speaker().await;
    let route = blackhole("192.0.2.1/32", "192.0.2.66", 1).with_owner(LEASE_OWNER);
    // Each add refuses the other kind before any RPC.
    assert!(
        speaker
            .announce_blackhole(&route, crate::fence::fixture::auth())
            .await
            .is_err()
    );
    let unowned = blackhole("192.0.2.2/32", "192.0.2.66", 1);
    assert!(
        speaker
            .announce_leased_blackhole(&unowned, 60, crate::fence::fixture::auth())
            .await
            .is_err()
    );
    assert!(fake.paths.lock().unwrap().is_empty());

    let generation = speaker
        .announce_leased_blackhole(&route, 45, crate::fence::fixture::auth())
        .await
        .unwrap()
        .0;
    assert_eq!(generation, live());
    let sent = fake.leased.lock().unwrap()[0].lease.clone().unwrap();
    assert_eq!((sent.owner.as_str(), sent.lease_seconds), (LEASE_OWNER, 45));
    assert_eq!(fake.plain_adds.load(SeqCst), 0);
    // Read-back matches only under the recorded owner.
    let inventory = speaker.list_blackholes().await.unwrap();
    assert_eq!(inventory.routes, std::slice::from_ref(&route));
    assert_ne!(inventory.routes, [route.clone().with_owner("")]);

    assert_eq!(
        speaker.observe_lease(LEASE_OWNER).await.unwrap(),
        Some(LeaseObservation {
            generation,
            remaining_ms: 59_000
        })
    );
    assert_eq!(speaker.observe_lease("other.owner").await.unwrap(), None);
    assert!(
        speaker
            .renew_lease(LEASE_OWNER, generation, 45)
            .await
            .unwrap()
    );
    let renewal = fake.renewals.lock().unwrap()[0].clone();
    assert_eq!(
        (
            renewal.owner.as_str(),
            renewal.lease_seconds,
            renewal.generation
        ),
        (LEASE_OWNER, 45, Some(LIVE))
    );

    speaker
        .withdraw_blackhole(&route.prefix(), LEASE_OWNER, crate::fence::fixture::turn())
        .await
        .unwrap();
    let delete = fake.deletes_seen.lock().unwrap()[0].clone();
    assert_eq!(delete.owner, LEASE_OWNER);
    assert!(!delete.override_owner);
    server.abort();
}

#[tokio::test]
async fn adoption_refuses_malformed_owner_rows_even_at_zero() {
    let (speaker, fake, server) = unicast_speaker().await;
    for lease_remaining_ms in [0, 1] {
        let row = pb::InjectionLeaseEntry {
            owner: LEASE_OWNER.into(),
            generation: Some(LIVE),
            lease_seconds: 60,
            lease_remaining_ms,
        };
        for rows in [
            vec![row.clone(), row.clone()],
            vec![pb::InjectionLeaseEntry {
                owner: "another.owner".into(),
                ..row.clone()
            }],
            vec![pb::InjectionLeaseEntry {
                generation: None,
                ..row
            }],
        ] {
            *fake.lease_listing.lock().unwrap() = Some(rows);
            let keeper = crate::domain::LeaseKeeper::new(LEASE_OWNER.into(), 60);
            assert!(keeper.recover(&speaker).await.is_err());
            assert_eq!(keeper.generation(), None);
        }
    }
    server.abort();
}

#[tokio::test]
async fn failed_lease_rpcs_never_imply_absence_or_fall_back_to_add_path() {
    let (speaker, fake, server) = unicast_speaker().await;
    let route = blackhole("192.0.2.1/32", "192.0.2.66", 1).with_owner(LEASE_OWNER);
    *fake.refusal.lock().unwrap() = Some(Status::permission_denied("denied"));
    assert!(
        speaker
            .announce_leased_blackhole(&route, 60, crate::fence::fixture::auth())
            .await
            .is_err()
    );
    assert_eq!(fake.plain_adds.load(SeqCst), 0, "no AddPath fallback");
    assert!(fake.paths.lock().unwrap().is_empty());
    assert!(speaker.observe_lease(LEASE_OWNER).await.is_err());
    assert!(speaker.renew_lease(LEASE_OWNER, live(), 60).await.is_err());
    *fake.refusal.lock().unwrap() = Some(Status::unimplemented("not supported"));
    assert!(matches!(
        speaker.observe_lease(LEASE_OWNER).await,
        Err(PrefixdError::LeaseReadUnsupported)
    ));
    *fake.refusal.lock().unwrap() = Some(Status::deadline_exceeded("timed out"));
    assert!(matches!(
        speaker.observe_lease(LEASE_OWNER).await,
        Err(PrefixdError::LeaseReadTimeout)
    ));
    server.abort();
}

#[tokio::test]
async fn helper_lease_renewal_is_one_attempt_with_a_five_second_wire_deadline() {
    let (speaker, fake, server) = unicast_speaker().await;
    let window = Duration::from_secs(5);
    assert!(
        speaker
            .renew_lease_once(LEASE_OWNER, live(), 60, window)
            .await
            .unwrap()
    );
    assert_eq!(fake.renew_attempts.load(SeqCst), 1);
    assert_eq!(
        *fake.renew_deadlines.lock().unwrap(),
        vec![Some("5000000u".to_owned())]
    );
    assert_eq!(fake.renewals.lock().unwrap().len(), 1);

    // FAILED_PRECONDITION still means only "that generation is not live".
    fake.mode.store(PRECONDITION, SeqCst);
    assert!(
        !speaker
            .renew_lease_once(LEASE_OWNER, live(), 60, window)
            .await
            .unwrap()
    );
    fake.mode.store(0, SeqCst);

    // A transient failure costs the helper one attempt, never a retry.
    *fake.refusal.lock().unwrap() = Some(Status::unavailable("restarting"));
    fake.renew_attempts.store(0, SeqCst);
    fake.renew_deadlines.lock().unwrap().clear();
    assert!(
        speaker
            .renew_lease_once(LEASE_OWNER, live(), 60, window)
            .await
            .is_err()
    );
    assert_eq!(fake.renew_attempts.load(SeqCst), 1);

    // The controller's durable renewal still retries three times with its
    // unchanged 30 s attempt deadline.
    let before = fake.renew_attempts.load(SeqCst);
    assert!(speaker.renew_lease(LEASE_OWNER, live(), 60).await.is_err());
    assert_eq!(fake.renew_attempts.load(SeqCst) - before, 3);
    assert_eq!(
        *fake.renew_deadlines.lock().unwrap(),
        vec![
            Some("5000000u".to_owned()),
            Some("30000000u".to_owned()),
            Some("30000000u".to_owned()),
            Some("30000000u".to_owned()),
        ]
    );
    server.abort();
}

#[tokio::test]
async fn ownership_refusals_and_dead_generations_map_by_status_code() {
    let (speaker, fake, server) = unicast_speaker().await;
    let route = blackhole("192.0.2.1/32", "192.0.2.66", 1).with_owner(LEASE_OWNER);
    fake.mode.store(PRECONDITION, SeqCst);
    for error in [
        speaker
            .announce_leased_blackhole(&route, 60, crate::fence::fixture::auth())
            .await
            .unwrap_err(),
        speaker
            .announce_blackhole(
                &blackhole("192.0.2.2/32", "192.0.2.66", 1),
                crate::fence::fixture::auth(),
            )
            .await
            .unwrap_err(),
        speaker
            .withdraw_blackhole(&route.prefix(), LEASE_OWNER, crate::fence::fixture::turn())
            .await
            .unwrap_err(),
    ] {
        assert!(
            matches!(error, PrefixdError::InjectionOwnerMismatch { .. }),
            "{error}"
        );
    }
    // The plain add reached the daemon and was refused there; nothing was created.
    assert!(fake.paths.lock().unwrap().is_empty());
    // On RenewLease the code means only "that generation is not live".
    assert!(!speaker.renew_lease(LEASE_OWNER, live(), 60).await.unwrap());
    server.abort();
}

fn refusal_status(reason: &str) -> Status {
    rich_refusal(Code::FailedPrecondition, "rustbgpd", reason)
}

fn rich_refusal(code: Code, domain: &str, reason: &str) -> Status {
    let info = ErrorInfo {
        domain: domain.into(),
        reason: reason.into(),
    };
    Status::with_details(
        code,
        "private upstream diagnostic",
        RpcStatus {
            code: code as i32,
            details: vec![prost_types::Any {
                type_url: "type.googleapis.com/google.rpc.ErrorInfo".into(),
                value: info.encode_to_vec(),
            }],
        }
        .encode_to_vec()
        .into(),
    )
}

#[test]
fn injection_refusal_details_require_one_matching_typed_reason() {
    for (wire, expected) in [
        ("OWNER_MISMATCH", InjectionRefusalReason::OwnerMismatch),
        ("KEY_UNOWNED", InjectionRefusalReason::KeyUnowned),
        (
            "GENERATION_NOT_LIVE",
            InjectionRefusalReason::GenerationNotLive,
        ),
    ] {
        assert_eq!(
            injection_refusal_reason(&refusal_status(wire)),
            Some(expected)
        );
    }
    let valid = refusal_status("OWNER_MISMATCH");
    let rich = RpcStatus::decode(valid.details()).unwrap();
    let mut mismatched_code = rich.clone();
    mismatched_code.code = Code::Ok as i32;
    let mut wrong_type = rich.clone();
    wrong_type.details[0].type_url = "untrusted/google.rpc.ErrorInfo".into();
    let mut malformed_info = rich.clone();
    malformed_info.details[0].value = vec![0xff];
    let mut contradictory = rich.clone();
    contradictory.details.push(
        RpcStatus::decode(refusal_status("KEY_UNOWNED").details())
            .unwrap()
            .details
            .remove(0),
    );
    let mut duplicate = rich.clone();
    duplicate.details.extend(rich.details.clone());
    let mut controls = vec![
        Status::failed_precondition("OWNER_MISMATCH"),
        Status::with_details(
            Code::FailedPrecondition,
            "OWNER_MISMATCH",
            vec![0xff].into(),
        ),
        rich_refusal(Code::InvalidArgument, "rustbgpd", "OWNER_MISMATCH"),
        rich_refusal(Code::FailedPrecondition, "other", "OWNER_MISMATCH"),
        refusal_status("A_NEW_REASON"),
    ];
    controls.extend(
        [
            mismatched_code,
            wrong_type,
            malformed_info,
            contradictory,
            duplicate,
        ]
        .map(|rich| {
            Status::with_details(
                Code::FailedPrecondition,
                "OWNER_MISMATCH",
                rich.encode_to_vec().into(),
            )
        }),
    );
    for status in controls {
        assert_eq!(injection_refusal_reason(&status), None, "{status:?}");
    }
}

#[tokio::test]
async fn typed_refusals_round_trip_over_grpc_without_mutating_routes() {
    let (speaker, fake, server) = unicast_speaker().await;
    let (flowspec, flow_fake, flow_server) = flowspec_speaker().await;
    let route = blackhole("192.0.2.1/32", "192.0.2.66", 1).with_owner(LEASE_OWNER);
    let flow = rule("192.0.2.1/32", 0).with_owner(LEASE_OWNER);
    for (status, expected) in [
        (
            refusal_status("OWNER_MISMATCH"),
            InjectionRefusalReason::OwnerMismatch,
        ),
        (
            refusal_status("KEY_UNOWNED"),
            InjectionRefusalReason::KeyUnowned,
        ),
        (
            refusal_status("GENERATION_NOT_LIVE"),
            InjectionRefusalReason::Unspecified,
        ),
        (
            rich_refusal(Code::FailedPrecondition, "other", "KEY_UNOWNED"),
            InjectionRefusalReason::Unspecified,
        ),
        (
            Status::failed_precondition("OWNER_MISMATCH"),
            InjectionRefusalReason::Unspecified,
        ),
        (
            refusal_status("A_NEW_REASON"),
            InjectionRefusalReason::Unspecified,
        ),
        (
            Status::with_details(
                Code::FailedPrecondition,
                "private upstream diagnostic",
                vec![0xff].into(),
            ),
            InjectionRefusalReason::Unspecified,
        ),
    ] {
        *fake.refusal.lock().unwrap() = Some(status.clone());
        *flow_fake.refusal.lock().unwrap() = Some(status);
        for error in [
            speaker
                .announce_leased_blackhole(&route, 60, crate::fence::fixture::auth())
                .await
                .unwrap_err(),
            speaker
                .announce_blackhole(
                    &blackhole("192.0.2.2/32", "192.0.2.66", 1),
                    crate::fence::fixture::auth(),
                )
                .await
                .unwrap_err(),
            speaker
                .withdraw_blackhole(&route.prefix(), LEASE_OWNER, crate::fence::fixture::turn())
                .await
                .unwrap_err(),
            flowspec
                .announce_leased(&flow, 60, crate::fence::fixture::auth())
                .await
                .unwrap_err(),
            flowspec
                .announce(&rule("192.0.2.2/32", 0), crate::fence::fixture::auth())
                .await
                .unwrap_err(),
            flowspec
                .withdraw(&flow, crate::fence::fixture::turn())
                .await
                .unwrap_err(),
        ] {
            assert!(
                matches!(error, PrefixdError::InjectionOwnerMismatch { reason, .. } if reason == expected),
                "{error}"
            );
            assert_eq!(error.status_code(), axum::http::StatusCode::CONFLICT);
            assert!(!error.to_string().contains("private upstream"));
        }
        assert!(!speaker.renew_lease(LEASE_OWNER, live(), 60).await.unwrap());
    }
    assert!(fake.paths.lock().unwrap().is_empty());
    assert!(fake.leased.lock().unwrap().is_empty());
    assert!(flow_fake.rules.lock().unwrap().is_empty());
    assert!(flow_fake.leased.lock().unwrap().is_empty());
    server.abort();
    flow_server.abort();
}

#[tokio::test]
async fn leased_read_back_reports_expired_rows_and_rejects_partial_lease_fields() {
    let (speaker, fake, server) = unicast_speaker().await;
    let route = blackhole("192.0.2.1/32", "192.0.2.66", 1).with_owner(LEASE_OWNER);
    speaker
        .announce_leased_blackhole(&route, 60, crate::fence::fixture::auth())
        .await
        .unwrap();
    fake.mode.store(LEASE_EXPIRED, SeqCst);
    let inventory = speaker.list_blackholes().await.unwrap();
    assert!(inventory.routes.is_empty());
    assert_eq!(inventory.expired, [route]);
    assert_eq!(
        speaker.observe_lease(LEASE_OWNER).await.unwrap(),
        Some(LeaseObservation {
            generation: live(),
            remaining_ms: 0
        })
    );
    fake.mode.store(LEASE_INCONSISTENT, SeqCst);
    assert!(speaker.list_blackholes().await.is_err());
    server.abort();
}

async fn flowspec_speaker() -> (RustBgpdAnnouncer, Fake, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fake = Fake::default();
    let incoming = futures_util::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    let server = tonic::transport::Server::builder()
        .add_service(pb::injection_service_server::InjectionServiceServer::new(
            fake.clone(),
        ))
        .add_service(pb::rib_service_server::RibServiceServer::new(fake.clone()))
        .serve_with_incoming(incoming);
    let server = tokio::spawn(async move { server.await.unwrap() });
    let config = RustBgpdConfig {
        endpoint: format!("http://{address}"),
        bearer_token_env: "unused".into(),
        ..Default::default()
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    (speaker, fake, server)
}

/// A daemon that accepts the request and never answers costs one bounded attempt
/// while a caller holds the lifecycle mutex, and the full attempt deadline on the
/// reconciliation path. Retryable failures keep the reconciler's retry budget.
#[tokio::test]
async fn mute_daemon_costs_one_bounded_attempt_instead_of_the_retry_budget() {
    let (speaker, service, server) = flowspec_speaker().await;
    let rule = rule("192.0.2.231/32", 0);
    // Mode 11: the handler sleeps past every client deadline.
    service.mode.store(11, SeqCst);
    tokio::time::pause();
    let before = service.attempts.load(SeqCst);
    let started = tokio::time::Instant::now();
    let auth = crate::fence::fixture::auth().with_cutoff(started + GUARDED_RPC_DEADLINE);
    assert!(matches!(
        speaker.announce_bounded(&rule, auth).await,
        Err(crate::error::PrefixdError::BgpAddTimeout(_))
    ));
    let bounded = started.elapsed();
    // Tokio documents at most 1 ms of upward rounding on paused timers.
    assert!(
        bounded <= GUARDED_RPC_DEADLINE + Duration::from_millis(1),
        "{bounded:?}"
    );
    assert_eq!(
        service.attempts.load(SeqCst) - before,
        1,
        "one attempt while the mutex is held"
    );
    // Negative control: the same mute daemon costs the repair path a full
    // attempt deadline, ten times what the mutex-held caller may spend.
    let before = service.attempts.load(SeqCst);
    let started = tokio::time::Instant::now();
    let error = speaker
        .announce(&rule, crate::fence::fixture::auth())
        .await
        .unwrap_err();
    let repair = started.elapsed();
    assert!(
        repair >= Duration::from_secs(30),
        "the repair path spends its whole attempt deadline: {repair:?}: {error}"
    );
    assert_eq!(service.attempts.load(SeqCst) - before, 1);

    // A retryable failure keeps the reconciler's retry budget: three attempts
    // there, one under the mutex.
    service.mode.store(1, SeqCst);
    let before = service.attempts.load(SeqCst);
    assert!(
        speaker
            .announce(&rule, crate::fence::fixture::auth())
            .await
            .is_err()
    );
    assert_eq!(
        service.attempts.load(SeqCst) - before,
        3,
        "the reconciliation path retries"
    );
    let before = service.attempts.load(SeqCst);
    assert!(
        speaker
            .announce_bounded(&rule, crate::fence::fixture::auth())
            .await
            .is_err()
    );
    assert_eq!(service.attempts.load(SeqCst) - before, 1);

    // The delete path spends the same budget: a retryable failure costs three
    // attempts on the reconciliation path and one under the mutex.
    *service.refusal.lock().unwrap() = Some(Status::unavailable("mute"));
    let before = service.deletes.load(SeqCst);
    assert!(
        speaker
            .withdraw(&rule, crate::fence::fixture::turn())
            .await
            .is_err()
    );
    assert_eq!(service.deletes.load(SeqCst) - before, 3);
    let before = service.deletes.load(SeqCst);
    assert!(
        speaker
            .withdraw_bounded(&rule, crate::fence::fixture::turn())
            .await
            .is_err()
    );
    assert_eq!(service.deletes.load(SeqCst) - before, 1);
    tokio::time::resume();
    server.abort();
}

#[tokio::test]
async fn source_prefix_rpc_identity_delete_and_whole_inventory_failure() {
    let (speaker, fake, server) = flowspec_speaker().await;
    let mut rules = Vec::new();
    for (destination, sources) in [
        (
            "192.0.2.1/32",
            [
                None,
                Some("0.0.0.0/0"),
                Some("198.51.100.129/24"),
                Some("198.51.100.128/25"),
            ],
        ),
        (
            "2001:db8::1/128",
            [
                None,
                Some("::/0"),
                Some("2001:DB8:1::1/48"),
                Some("2001:db8:1::/64"),
            ],
        ),
    ] {
        for source in sources {
            let mut rule = rule(destination, 0);
            rule.nlri.src_prefix = source.map(str::to_owned);
            speaker
                .announce(&rule, crate::fence::fixture::auth())
                .await
                .unwrap();
            speaker
                .announce(&rule, crate::fence::fixture::auth())
                .await
                .unwrap();
            rules.push(rule);
        }
    }
    let active = speaker.list_active().await.unwrap();
    assert_eq!(active.len(), rules.len());
    for rule in &rules {
        let read = active
            .iter()
            .find(|read| read.nlri_hash() == rule.nlri_hash())
            .unwrap();
        assert!(speaker.matches_nlri(&rule.nlri, &read.nlri).unwrap());
    }
    // A malformed source at the end of an otherwise valid view fails the whole read.
    let index = fake
        .rules
        .lock()
        .unwrap()
        .iter()
        .position(|rule| rule.components.iter().any(|c| c.r#type == 2))
        .unwrap();
    fake.rules.lock().unwrap()[index].components[1].offset = 1;
    assert!(speaker.list_active().await.is_err());
    fake.rules.lock().unwrap()[index].components[1].offset = 0;
    for (index, rule) in rules.iter().enumerate() {
        speaker
            .withdraw(rule, crate::fence::fixture::turn())
            .await
            .unwrap();
        speaker
            .withdraw(rule, crate::fence::fixture::turn())
            .await
            .unwrap();
        let active = speaker.list_active().await.unwrap();
        assert_eq!(active.len(), rules.len() - index - 1);
        for remaining in &rules[index + 1..] {
            assert!(
                active
                    .iter()
                    .any(|read| read.nlri_hash() == remaining.nlri_hash())
            );
        }
    }
    server.abort();
}

#[tokio::test]
async fn leased_flowspec_adds_reads_and_deletes_under_the_recorded_owner() {
    let (speaker, fake, server) = flowspec_speaker().await;
    let leased = rule("192.0.2.1/32", 0).with_owner(LEASE_OWNER);
    // Each add refuses the other kind before any RPC.
    assert!(
        speaker
            .announce(&leased, crate::fence::fixture::auth())
            .await
            .is_err()
    );
    assert!(
        speaker
            .announce_leased(&rule("192.0.2.2/32", 0), 60, crate::fence::fixture::auth())
            .await
            .is_err()
    );
    assert_eq!(fake.attempts.load(SeqCst), 0);

    let generation = speaker
        .announce_leased(&leased, 45, crate::fence::fixture::auth())
        .await
        .unwrap();
    assert_eq!(generation, live());
    let sent = fake.leased.lock().unwrap()[0].clone();
    let lease = sent.lease.unwrap();
    assert_eq!(
        (lease.owner.as_str(), lease.lease_seconds),
        (LEASE_OWNER, 45)
    );
    assert_eq!(sent.rule.unwrap(), encode(&leased).unwrap());
    assert_eq!(fake.attempts.load(SeqCst), 0, "no AddFlowSpec");
    // An unleased rule beside it keeps the plain RPC and an empty owner.
    let unleased = rule("192.0.2.3/32", 0);
    speaker
        .announce(&unleased, crate::fence::fixture::auth())
        .await
        .unwrap();
    let mut owners: Vec<_> = speaker
        .list_active()
        .await
        .unwrap()
        .into_iter()
        .map(|rule| (rule.nlri.dst_prefix, rule.owner))
        .collect();
    owners.sort();
    assert_eq!(
        owners,
        [
            ("192.0.2.1/32".to_string(), LEASE_OWNER.to_string()),
            ("192.0.2.3/32".to_string(), String::new()),
        ]
    );
    // A leased row with no time left is lost intent, not a retained rule.
    fake.mode.store(FLOWSPEC_LEASE_EXPIRED, SeqCst);
    let remaining = speaker.list_active().await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert!(remaining[0].owner.is_empty());
    fake.mode.store(0, SeqCst);
    // Deletes pass the recorded owner; a mismatch is the daemon's refusal.
    assert!(matches!(
        speaker
            .withdraw(&rule("192.0.2.1/32", 0), crate::fence::fixture::turn())
            .await,
        Err(PrefixdError::InjectionOwnerMismatch { .. })
    ));
    speaker
        .withdraw(&leased, crate::fence::fixture::turn())
        .await
        .unwrap();
    speaker
        .withdraw(&unleased, crate::fence::fixture::turn())
        .await
        .unwrap();
    assert_eq!(*fake.delete_owners.lock().unwrap(), ["", LEASE_OWNER, ""]);
    server.abort();
}

#[tokio::test]
async fn failed_leased_flowspec_never_falls_back_to_add_flowspec() {
    let (speaker, fake, server) = flowspec_speaker().await;
    *fake.refusal.lock().unwrap() = Some(Status::permission_denied("denied"));
    let leased = rule("192.0.2.1/32", 0).with_owner(LEASE_OWNER);
    assert!(
        speaker
            .announce_leased(&leased, 60, crate::fence::fixture::auth())
            .await
            .is_err()
    );
    assert_eq!(fake.attempts.load(SeqCst), 0, "no AddFlowSpec fallback");
    assert!(fake.rules.lock().unwrap().is_empty());
    server.abort();
}

/// Export dispositions served two peers per page, whatever the request asks.
#[derive(Clone, Default)]
struct ExportFake {
    rows: Arc<Mutex<Vec<pb::PathExportDispositionEntry>>>,
    mode: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<pb::ListPathExportDispositionsRequest>>>,
    flowspec_requests: Arc<Mutex<Vec<pb::ListFlowSpecExportDispositionsRequest>>>,
    /// Later pages answer ABORTED this many times.
    aborts: Arc<AtomicUsize>,
}

const EXPORT_NO_ROUTE: usize = 1;
const EXPORT_NO_ROUTE_SECOND_PAGE: usize = 2;
const EXPORT_UNAVAILABLE: usize = 3;
const EXPORT_DENIED_SECOND_PAGE: usize = 4;
const EXPORT_REPEATED_TOKEN: usize = 5;
const EXPORT_REPEATED_PEER: usize = 6;
const EXPORT_ABORT_FIRST: usize = 7;

#[tonic::async_trait]
impl pb::injection_service_server::InjectionService for ExportFake {
    async fn list_flow_spec_export_dispositions(
        &self,
        request: Request<pb::ListFlowSpecExportDispositionsRequest>,
    ) -> std::result::Result<Response<pb::ListPathExportDispositionsResponse>, Status> {
        auth(&request)?;
        let (metadata, extensions, request) = request.into_parts();
        self.flowspec_requests.lock().unwrap().push(request.clone());
        self.list_path_export_dispositions(Request::from_parts(
            metadata,
            extensions,
            pb::ListPathExportDispositionsRequest {
                prefix: "203.0.113.1".into(),
                prefix_length: 32,
                path_id: 0,
                page_size: request.page_size,
                page_token: request.page_token,
                include_configured: request.include_configured,
            },
        ))
        .await
    }

    async fn list_path_export_dispositions(
        &self,
        request: Request<pb::ListPathExportDispositionsRequest>,
    ) -> std::result::Result<Response<pb::ListPathExportDispositionsResponse>, Status> {
        self.calls.fetch_add(1, SeqCst);
        auth(&request)?;
        let request = request.into_inner();
        self.requests.lock().unwrap().push(request.clone());
        let first = request.page_token.is_empty();
        let mode = self.mode.load(SeqCst);
        match mode {
            EXPORT_NO_ROUTE => return Err(Status::not_found("no local route")),
            EXPORT_NO_ROUTE_SECOND_PAGE if !first => {
                return Err(Status::not_found("no local route"));
            }
            EXPORT_UNAVAILABLE => return Err(Status::unavailable("speaker restarting")),
            EXPORT_DENIED_SECOND_PAGE if !first => {
                return Err(Status::permission_denied("denied"));
            }
            _ => {}
        }
        if (mode == EXPORT_ABORT_FIRST || !first) && self.aborts.load(SeqCst) > 0 {
            self.aborts.fetch_sub(1, SeqCst);
            return Err(Status::aborted("export walk changed"));
        }
        let rows = self.rows.lock().unwrap().clone();
        // A repeated-peer page restarts one row too early.
        let start = match (first, mode) {
            (true, _) => 0,
            (false, EXPORT_REPEATED_PEER) => 1,
            (false, _) => {
                rows.iter()
                    .position(|row| row.peer_address == request.page_token)
                    .unwrap()
                    + 1
            }
        };
        let page: Vec<_> = rows.iter().skip(start).take(2).cloned().collect();
        let more = start + page.len() < rows.len();
        let next_page_token = match mode {
            _ if !more => String::new(),
            EXPORT_REPEATED_TOKEN if !first => request.page_token,
            _ => page.last().unwrap().peer_address.clone(),
        };
        Ok(Response::new(pb::ListPathExportDispositionsResponse {
            peers: page,
            next_page_token,
        }))
    }
}

async fn export_speaker() -> (RustBgpdAnnouncer, ExportFake, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fake = ExportFake::default();
    let incoming = futures_util::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    let server = tonic::transport::Server::builder()
        .add_service(pb::injection_service_server::InjectionServiceServer::new(
            fake.clone(),
        ))
        .serve_with_incoming(incoming);
    let server = tokio::spawn(async move { server.await.unwrap() });
    let config = RustBgpdConfig {
        endpoint: format!("http://{address}"),
        bearer_token_env: "unused".into(),
        ..Default::default()
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    (speaker, fake, server)
}

fn export_row(
    peer: &str,
    disposition: pb::PathExportDisposition,
    reason: &str,
    explain_code: &str,
) -> pb::PathExportDispositionEntry {
    pb::PathExportDispositionEntry {
        peer_address: peer.into(),
        disposition: disposition as i32,
        reason: reason.into(),
        explain_code: explain_code.into(),
        detail: format!("detail for {peer}"),
        advertised_path_id: u32::from(disposition == pb::PathExportDisposition::Committed),
        ..Default::default()
    }
}

/// Five peers, three pages: committed, two withheld reasons, pending.
fn export_rows() -> Vec<pb::PathExportDispositionEntry> {
    use pb::PathExportDisposition::{Committed, Pending, Withheld};
    vec![
        export_row("192.0.2.1", Committed, "", ""),
        export_row("192.0.2.2", Withheld, "export_policy", "policy_denied"),
        export_row(
            "192.0.2.3",
            Withheld,
            "family_suppressed:missing_ipv6_next_hop",
            "family_not_sendable",
        ),
        export_row("2001:db8::4", Pending, "not_yet_committed", ""),
        export_row("2001:db8::5", Withheld, "not_selected", ""),
    ]
}

#[tokio::test]
async fn export_dispositions_page_to_completion_and_keep_every_field() {
    let (speaker, fake, server) = export_speaker().await;
    assert!(speaker.export_observer().is_some());
    let expected = export_rows();
    *fake.rows.lock().unwrap() = expected.clone();
    let prefix: ipnet::IpNet = "2001:db8::7/128".parse().unwrap();
    let peers = speaker.blackhole_exports(&prefix).await.unwrap().unwrap();
    assert_eq!(fake.calls.load(SeqCst), 3, "two peers per page");
    let requests = fake.requests.lock().unwrap().clone();
    for (request, token) in requests.iter().zip(["", "192.0.2.2", "2001:db8::4"]) {
        assert_eq!(
            (
                request.prefix.as_str(),
                request.prefix_length,
                request.path_id
            ),
            ("2001:db8::7", 128, 0)
        );
        assert_eq!(request.page_size, ROUTE_PAGE_SIZE);
        assert!(
            request.include_configured,
            "configured peers must be part of every export page"
        );
        assert_eq!(request.page_token, token);
    }
    let dispositions: Vec<_> = peers.iter().map(|peer| peer.disposition).collect();
    use ExportDisposition::{Committed, Pending, Withheld};
    assert_eq!(
        dispositions,
        [Committed, Withheld, Withheld, Pending, Withheld]
    );
    for (peer, row) in peers.iter().zip(&expected) {
        assert_eq!(peer.peer_address, row.peer_address);
        assert_eq!(peer.reason, row.reason);
        assert_eq!(peer.explain_code, row.explain_code);
        assert_eq!(peer.detail, row.detail);
        assert_eq!(peer.advertised_path_id, row.advertised_path_id);
    }
    server.abort();
}

#[tokio::test]
async fn configured_peers_decode_for_both_export_rpcs_without_session_observation() {
    let (speaker, fake, server) = export_speaker().await;
    let mut rows = export_rows();
    rows[0] = export_row(
        "fe80::1",
        pb::PathExportDisposition::NotEstablished,
        "not_established",
        "",
    );
    rows[0].peer_interface = "eth0".into();
    *fake.rows.lock().unwrap() = rows;
    let nlri = FlowSpecNlri {
        dst_prefix: "203.0.113.1/32".into(),
        ..Default::default()
    };
    for read in [
        speaker
            .blackhole_exports(&"203.0.113.1/32".parse().unwrap())
            .await,
        speaker.flowspec_exports(&nlri).await,
    ] {
        let peers = read.unwrap().unwrap();
        assert_eq!(peers[0].disposition, ExportDisposition::NotEstablished);
        assert_eq!(peers[0].peer_address, "fe80::1%eth0");
        let evidence = crate::domain::BlackholeExportEvidence::from_read(
            &Ok(Some(peers)),
            None,
            jiff::Timestamp::now(),
        );
        let down = evidence.not_established_peers.unwrap();
        assert_eq!(down.len(), 1);
        assert_eq!(down[0].state, None);
        assert_eq!(evidence.counts.committed, 0);
        assert_eq!(evidence.counts.withheld, 3);
        assert_eq!(evidence.counts.pending, 1);
    }
    assert!(
        fake.requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| request.include_configured)
    );
    assert!(
        fake.flowspec_requests
            .lock()
            .unwrap()
            .iter()
            .all(|request| request.include_configured)
    );
    server.abort();
}

/// A speaker-restart selection hold decodes as PENDING with its reason and is
/// reported as held, never committed.
#[tokio::test]
async fn selection_deferred_rows_decode_as_pending_and_are_never_committed() {
    use pb::PathExportDisposition::Pending;
    let (speaker, fake, server) = export_speaker().await;
    *fake.rows.lock().unwrap() = vec![
        export_row("192.0.2.1", Pending, "selection_deferred", ""),
        export_row("2001:db8::2", Pending, "selection_deferred", ""),
    ];
    let prefix: ipnet::IpNet = "192.0.2.7/32".parse().unwrap();
    let peers = speaker.blackhole_exports(&prefix).await.unwrap().unwrap();
    assert!(peers.iter().all(|peer| {
        peer.disposition == ExportDisposition::Pending && peer.reason == "selection_deferred"
    }));
    let evidence = crate::domain::BlackholeExportEvidence::from_read(
        &Ok(Some(peers)),
        None,
        jiff::Timestamp::now(),
    );
    assert_eq!(evidence.counts.committed, 0);
    assert_eq!(evidence.counts.pending, 2);
    assert_eq!(evidence.warning.unwrap().reason, "selection_deferred");
    server.abort();
}

/// ABORTED mid-walk discards the pages read and restarts once from the first
/// page; a second ABORTED is an error, never a partial or empty list.
#[tokio::test]
async fn export_walk_restarts_once_after_aborted() {
    let read_kind = "ListPathExportDispositions";
    let [failed, recovered] = abort_counts(read_kind);
    let (speaker, fake, server) = export_speaker().await;
    *fake.rows.lock().unwrap() = export_rows();
    let prefix: ipnet::IpNet = "192.0.2.7/32".parse().unwrap();
    fake.aborts.store(1, SeqCst);
    let peers = speaker.blackhole_exports(&prefix).await.unwrap().unwrap();
    let addresses: Vec<_> = peers
        .iter()
        .map(|peer| peer.peer_address.as_str())
        .collect();
    let expected: Vec<_> = export_rows()
        .into_iter()
        .map(|row| row.peer_address)
        .collect();
    assert_eq!(addresses, expected, "one complete walk, no repeated rows");
    assert_eq!(abort_counts(read_kind), [failed, recovered + 1.0]);
    let tokens: Vec<_> = fake
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|request| request.page_token.clone())
        .collect();
    assert_eq!(tokens, ["", "192.0.2.2", "", "192.0.2.2", "2001:db8::4"]);

    fake.requests.lock().unwrap().clear();
    fake.aborts.store(2, SeqCst);
    let read = speaker.blackhole_exports(&prefix).await;
    let error = read.unwrap_err().to_string();
    assert!(error.contains("speaker's view changed during the read"));
    assert_eq!(abort_counts(read_kind), [failed + 2.0, recovered + 1.0]);
    assert_eq!(fake.requests.lock().unwrap().len(), 4, "one restart only");
    server.abort();
}

/// An empty list is a successful read: no Established peer, not an error.
/// A missing route is `None`, and every failure is an error, never a list.
#[tokio::test]
async fn export_read_distinguishes_empty_absent_and_failed() {
    let (speaker, fake, server) = export_speaker().await;
    let prefix: ipnet::IpNet = "192.0.2.7/32".parse().unwrap();
    assert_eq!(
        speaker.blackhole_exports(&prefix).await.unwrap(),
        Some(vec![])
    );
    fake.mode.store(EXPORT_NO_ROUTE, SeqCst);
    assert_eq!(speaker.blackhole_exports(&prefix).await.unwrap(), None);

    *fake.rows.lock().unwrap() = export_rows();
    for mode in [
        EXPORT_NO_ROUTE_SECOND_PAGE,
        EXPORT_DENIED_SECOND_PAGE,
        EXPORT_REPEATED_TOKEN,
        EXPORT_REPEATED_PEER,
    ] {
        fake.mode.store(mode, SeqCst);
        let read = speaker.blackhole_exports(&prefix).await;
        assert!(read.is_err(), "mode {mode}: partial read {read:?}");
    }
    fake.mode.store(EXPORT_UNAVAILABLE, SeqCst);
    let before = fake.calls.load(SeqCst);
    assert!(speaker.blackhole_exports(&prefix).await.is_err());
    assert_eq!(fake.calls.load(SeqCst), before + 3, "transient retries");

    fake.mode.store(0, SeqCst);
    for malformed in [
        export_row(
            "not-an-address",
            pb::PathExportDisposition::Committed,
            "",
            "",
        ),
        export_row("192.0.2.9", pb::PathExportDisposition::Unspecified, "", ""),
        pb::PathExportDispositionEntry {
            disposition: 9,
            ..export_row("192.0.2.9", pb::PathExportDisposition::Committed, "", "")
        },
    ] {
        *fake.rows.lock().unwrap() = vec![malformed];
        assert!(speaker.blackhole_exports(&prefix).await.is_err());
    }
    // GoBGP has no export read: unsupported, which is neither empty nor failed.
    let gobgp = crate::bgp::GoBgpAnnouncer::new("http://127.0.0.1:1".into());
    assert!(gobgp.export_observer().is_none());
    assert!(
        !(&gobgp as &dyn FlowSpecAnnouncer)
            .capabilities()
            .blackhole_export
    );
    assert!(
        (&speaker as &dyn FlowSpecAnnouncer)
            .capabilities()
            .blackhole_export
    );
    server.abort();
}

#[tokio::test]
async fn flowspec_export_key_matches_add_for_both_families_and_scoped_peers() {
    for dst in ["203.0.113.1/32", "2001:db8::1/128"] {
        let (speaker, fake, server) = export_speaker().await;
        let mut rows = export_rows();
        rows[0].peer_address = "fe80::1".into();
        rows[0].peer_interface = "eth0".into();
        rows[1].peer_address = "fe80::1".into();
        rows[1].peer_interface = "eth1".into();
        rows.truncate(2);
        *fake.rows.lock().unwrap() = rows;
        let rule = FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: dst.into(),
                protocol: Some(17),
                dst_ports: vec![53, 123],
                src_ports: vec![53],
                ..Default::default()
            },
            FlowSpecAction::discard(),
        );
        let add = encode(&rule).unwrap();
        let peers = speaker.flowspec_exports(&rule.nlri).await.unwrap().unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].peer_address, "fe80::1%eth0");
        assert_eq!(peers[1].peer_address, "fe80::1%eth1");
        for request in fake.flowspec_requests.lock().unwrap().iter() {
            assert_eq!(request.afi_safi, add.afi_safi);
            assert_eq!(request.components, add.components);
            assert!(request.include_configured);
        }
        server.abort();
    }
}

#[tokio::test]
async fn flowspec_export_reads_refuse_partial_invalid_and_repeated_snapshots() {
    let nlri = FlowSpecNlri {
        dst_prefix: "203.0.113.1/32".into(),
        ..Default::default()
    };
    for mode in [
        EXPORT_NO_ROUTE_SECOND_PAGE,
        EXPORT_DENIED_SECOND_PAGE,
        EXPORT_REPEATED_TOKEN,
        EXPORT_REPEATED_PEER,
    ] {
        let (speaker, fake, server) = export_speaker().await;
        *fake.rows.lock().unwrap() = export_rows();
        fake.mode.store(mode, SeqCst);
        assert!(
            speaker.flowspec_exports(&nlri).await.is_err(),
            "mode {mode}"
        );
        server.abort();
    }
    let (speaker, fake, server) = export_speaker().await;
    fake.mode.store(EXPORT_NO_ROUTE, SeqCst);
    assert_eq!(speaker.flowspec_exports(&nlri).await.unwrap(), None);
    fake.mode.store(0, SeqCst);
    assert_eq!(speaker.flowspec_exports(&nlri).await.unwrap(), Some(vec![]));
    for invalid in [pb::PathExportDisposition::Unspecified as i32, 999] {
        let mut row = export_rows().remove(0);
        row.disposition = invalid;
        *fake.rows.lock().unwrap() = vec![row];
        assert!(speaker.flowspec_exports(&nlri).await.is_err());
    }
    server.abort();
}

#[tokio::test]
async fn flowspec_export_walk_restarts_once_even_when_first_page_is_aborted() {
    let nlri = FlowSpecNlri {
        dst_prefix: "203.0.113.1/32".into(),
        ..Default::default()
    };
    for mode in [0, EXPORT_ABORT_FIRST] {
        for aborts in [1, 2] {
            let (speaker, fake, server) = export_speaker().await;
            *fake.rows.lock().unwrap() = export_rows();
            fake.mode.store(mode, SeqCst);
            fake.aborts.store(aborts, SeqCst);
            let kind = "ListFlowSpecExportDispositions";
            let [failed, recovered] = abort_counts(kind);
            let read = speaker.flowspec_exports(&nlri).await;
            if aborts == 1 {
                assert_eq!(read.unwrap().unwrap().len(), export_rows().len());
                assert_eq!(abort_counts(kind), [failed, recovered + 1.0]);
            } else {
                let error = read.unwrap_err().to_string();
                assert!(error.contains("speaker's view changed during the read"));
                assert_eq!(abort_counts(kind), [failed + 2.0, recovered]);
            }
            let requests = fake.flowspec_requests.lock().unwrap();
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| request.page_token.is_empty())
                    .count(),
                2
            );
            server.abort();
        }
    }
}

/// A guarded row as rustbgpd v0.81 reads it back: one target-IP action.
fn guarded_row(owner: &str, prefix: &str, target: &str, copy: bool) -> pb::FlowSpecRouteEntry {
    let address: std::net::IpAddr = target.parse().unwrap();
    let (extended, ipv6_extended) = match address {
        std::net::IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            (
                vec![u64::from_be_bytes([1, 12, a, b, c, d, 0, u8::from(copy)])],
                vec![],
            )
        }
        std::net::IpAddr::V6(ip) => {
            let mut raw = vec![0, 12];
            raw.extend(ip.octets());
            raw.extend([0, u8::from(copy)]);
            (vec![], vec![raw])
        }
    };
    pb::FlowSpecRouteEntry {
        components: vec![pb::FlowSpecComponent {
            r#type: 1,
            prefix: prefix.into(),
            ..Default::default()
        }],
        actions: vec![pb::FlowSpecAction {
            action: Some(pb::flow_spec_action::Action::RedirectIp(
                pb::FlowSpecRedirectIp {
                    address: target.into(),
                    copy,
                },
            )),
        }],
        peer_address: "0.0.0.0".into(),
        afi_safi: if address.is_ipv4() { 3 } else { 4 },
        extended_communities: extended,
        ipv6_extended_communities: ipv6_extended,
        injection_owner: format!("guarded:{owner}"),
        lease_generation: Some(LIVE),
        lease_remaining_ms: Some(20_000),
        admission_revision: Some(7),
        ..Default::default()
    }
}

#[tokio::test]
async fn foreign_guarded_rules_are_occupied_keys_never_read_failures() {
    use crate::bgp::GuardedFlowSpecSpeaker;
    let (speaker, fake, server) = flowspec_speaker().await;
    let ordinary = rule("192.0.2.231/32", 8_000);
    speaker
        .announce(&ordinary, crate::fence::fixture::auth())
        .await
        .unwrap();
    // Another tool's CIDR copy diversion, and another owner's host diversion
    // carrying attributes prefixd never writes.
    let mut foreign_v6 = guarded_row("other.tool", "2001:db8::5/128", "2001:db8::99", false);
    foreign_v6.communities = vec![1];
    *fake.guarded_rows.lock().unwrap() = vec![
        guarded_row("other.tool", "198.51.100.0/24", "192.0.2.99", true),
        foreign_v6,
    ];
    let active = speaker
        .list_active()
        .await
        .expect("a foreign guarded rule must not fail ordinary reconciliation");
    assert_eq!(
        active.len(),
        1,
        "foreign guarded rules are never prefixd intent"
    );
    assert_eq!(active[0].nlri_hash(), ordinary.nlri_hash());
    let inventory = speaker
        .guarded_inventory()
        .await
        .expect("a foreign guarded rule must not fail the scrubber read");
    assert!(inventory.is_empty(), "foreign guarded rules are never ours");
    assert_eq!(inventory.other_matches.len(), 3);
    assert!(inventory.has_key(&ordinary.nlri));
    for prefix in ["198.51.100.0/24", "2001:db8::5/128"] {
        assert!(
            inventory.has_key(&FlowSpecNlri {
                dst_prefix: prefix.into(),
                ..Default::default()
            }),
            "{prefix} stays an occupied key"
        );
    }
    server.abort();
}

#[tokio::test]
async fn malformed_guarded_rules_of_ours_still_fail_both_reads() {
    use crate::bgp::GuardedFlowSpecSpeaker;
    let (speaker, fake, server) = flowspec_speaker().await;
    let ours = guarded_row("prefixd.scrub.a", "192.0.2.1/32", "192.0.2.99", false);
    *fake.guarded_rows.lock().unwrap() = vec![ours.clone()];
    assert!(speaker.list_active().await.unwrap().is_empty());
    assert_eq!(speaker.guarded_inventory().await.unwrap().len(), 1);
    let mut no_owner = ours.clone();
    no_owner.injection_owner = "prefixd.scrub.a".into();
    for bad in [
        guarded_row("prefixd.scrub.a", "192.0.2.0/24", "192.0.2.99", false),
        guarded_row("prefixd.scrub.a", "192.0.2.1/32", "192.0.2.99", true),
        no_owner,
    ] {
        *fake.guarded_rows.lock().unwrap() = vec![bad.clone()];
        assert!(speaker.list_active().await.is_err(), "{bad:?}");
        assert!(speaker.guarded_inventory().await.is_err(), "{bad:?}");
    }
    server.abort();
}

/// A small deterministic rustbgpd stand-in for scheduler lease re-add tests.
/// It implements the minimal FlowSpec, blackhole and local-intent RPCs, and
/// generates error statuses through the real announcer's RPC mapping.
#[derive(Clone)]
pub(crate) struct LeasedRepairHandle {
    state: Arc<Mutex<LeasedRepairState>>,
}

struct LeasedRepairState {
    flowspec: Vec<LeasedFlowSpec>,
    blackholes: Vec<LeasedPath>,
    add_generation: pb::LeaseGeneration,
    failure: Option<LeasedFailure>,
}

struct LeasedFlowSpec {
    request: pb::AddFlowSpecRequest,
    owner: String,
    generation: pb::LeaseGeneration,
    adds: usize,
}

struct LeasedPath {
    request: pb::AddPathRequest,
    owner: String,
    generation: pb::LeaseGeneration,
    adds: usize,
}

struct LeasedFailure {
    after: usize,
    remaining: usize,
    code: Code,
    message: String,
}

fn leased_add_failure(state: &mut LeasedRepairState) -> Option<Status> {
    let plan = state.failure.as_mut()?;
    if plan.after > 0 {
        plan.after -= 1;
        return None;
    }
    if plan.remaining == 0 {
        state.failure = None;
        return None;
    }
    plan.remaining -= 1;
    let status = Status::new(plan.code, plan.message.clone());
    if plan.remaining == 0 {
        state.failure = None;
    }
    Some(status)
}

pub(crate) async fn leased_repair_speaker() -> (
    RustBgpdAnnouncer,
    LeasedRepairHandle,
    tokio::task::JoinHandle<()>,
) {
    let handle = LeasedRepairHandle {
        state: Arc::new(Mutex::new(LeasedRepairState {
            flowspec: Vec::new(),
            blackholes: Vec::new(),
            add_generation: pb::LeaseGeneration {
                incarnation: 1,
                sequence: 1,
            },
            failure: None,
        })),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let incoming = futures_util::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    let service = handle.clone();
    let server = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(pb::injection_service_server::InjectionServiceServer::new(
                service.clone(),
            ))
            .add_service(pb::rib_service_server::RibServiceServer::new(service))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    let config = RustBgpdConfig {
        endpoint: format!("http://{address}"),
        bearer_token_env: "unused".into(),
        ..Default::default()
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    (speaker, handle, server)
}

impl LeasedRepairHandle {
    pub(crate) fn set_add_generation(&self, incarnation: u64, sequence: u64) {
        self.state.lock().unwrap().add_generation = pb::LeaseGeneration {
            incarnation,
            sequence,
        };
    }

    pub(crate) fn fail_after_successes(
        &self,
        after: usize,
        remaining: usize,
        code: Code,
        message: &str,
    ) {
        self.state.lock().unwrap().failure = Some(LeasedFailure {
            after,
            remaining,
            code,
            message: message.into(),
        });
    }

    pub(crate) fn flow_spec_adds(&self, rule: &FlowSpecRule) -> usize {
        let encoded = encode(rule).unwrap();
        self.state
            .lock()
            .unwrap()
            .flowspec
            .iter()
            .find(|entry| {
                entry.request.afi_safi == encoded.afi_safi
                    && entry.request.components == encoded.components
            })
            .map_or(0, |entry| entry.adds)
    }

    pub(crate) fn blackhole_adds(&self, route: &BlackholeRoute) -> usize {
        let encoded = encode_blackhole(route);
        self.state
            .lock()
            .unwrap()
            .blackholes
            .iter()
            .find(|entry| {
                entry.request.prefix == encoded.prefix
                    && entry.request.prefix_length == encoded.prefix_length
            })
            .map_or(0, |entry| entry.adds)
    }

    pub(crate) fn flow_spec_generation(&self, rule: &FlowSpecRule) -> Option<(u64, u64)> {
        let encoded = encode(rule).unwrap();
        self.state
            .lock()
            .unwrap()
            .flowspec
            .iter()
            .find(|entry| {
                entry.request.afi_safi == encoded.afi_safi
                    && entry.request.components == encoded.components
            })
            .map(|entry| (entry.generation.incarnation, entry.generation.sequence))
    }

    pub(crate) fn blackhole_generation(&self, route: &BlackholeRoute) -> Option<(u64, u64)> {
        let encoded = encode_blackhole(route);
        self.state
            .lock()
            .unwrap()
            .blackholes
            .iter()
            .find(|entry| {
                entry.request.prefix == encoded.prefix
                    && entry.request.prefix_length == encoded.prefix_length
            })
            .map(|entry| (entry.generation.incarnation, entry.generation.sequence))
    }
}

#[tonic::async_trait]
impl pb::injection_service_server::InjectionService for LeasedRepairHandle {
    async fn add_leased_flow_spec(
        &self,
        request: Request<pb::AddLeasedFlowSpecRequest>,
    ) -> std::result::Result<Response<pb::AddLeasedFlowSpecResponse>, Status> {
        auth(&request)?;
        let request = request.into_inner();
        let mut state = self.state.lock().unwrap();
        if let Some(status) = leased_add_failure(&mut state) {
            return Err(status);
        }
        let rule = request
            .rule
            .ok_or_else(|| Status::invalid_argument("missing rule"))?;
        let owner = request.lease.map_or_else(String::new, |lease| lease.owner);
        let generation = state.add_generation;
        if let Some(entry) = state.flowspec.iter_mut().find(|entry| {
            entry.request.afi_safi == rule.afi_safi && entry.request.components == rule.components
        }) {
            entry.request = rule;
            entry.owner = owner;
            entry.generation = generation;
            entry.adds += 1;
        } else {
            state.flowspec.push(LeasedFlowSpec {
                request: rule,
                owner,
                generation,
                adds: 1,
            });
        }
        Ok(Response::new(pb::AddLeasedFlowSpecResponse {
            result: Some(pb::AddFlowSpecResponse {
                outcome: pb::FlowSpecInjectOutcome::Created as i32,
            }),
            generation: Some(generation),
        }))
    }

    async fn add_leased_path(
        &self,
        request: Request<pb::AddLeasedPathRequest>,
    ) -> std::result::Result<Response<pb::AddLeasedPathResponse>, Status> {
        auth(&request)?;
        let request = request.into_inner();
        let mut state = self.state.lock().unwrap();
        if let Some(status) = leased_add_failure(&mut state) {
            return Err(status);
        }
        let path = request
            .path
            .ok_or_else(|| Status::invalid_argument("missing path"))?;
        let owner = request.lease.map_or_else(String::new, |lease| lease.owner);
        let generation = state.add_generation;
        if let Some(entry) = state.blackholes.iter_mut().find(|entry| {
            entry.request.prefix == path.prefix && entry.request.prefix_length == path.prefix_length
        }) {
            entry.request = path;
            entry.owner = owner;
            entry.generation = generation;
            entry.adds += 1;
        } else {
            state.blackholes.push(LeasedPath {
                request: path,
                owner,
                generation,
                adds: 1,
            });
        }
        Ok(Response::new(pb::AddLeasedPathResponse {
            result: Some(pb::AddPathResponse {
                outcome: pb::PathInjectOutcome::Created as i32,
            }),
            generation: Some(generation),
        }))
    }
}

#[tonic::async_trait]
impl pb::rib_service_server::RibService for LeasedRepairHandle {
    async fn list_flow_spec_routes(
        &self,
        request: Request<pb::ListFlowSpecRequest>,
    ) -> std::result::Result<Response<pb::ListFlowSpecResponse>, Status> {
        auth(&request)?;
        let request = request.into_inner();
        let state = self.state.lock().unwrap();
        let received_routes: Vec<pb::ReceivedFlowSpecRouteEntry> = state
            .flowspec
            .iter()
            .filter(|entry| entry.request.afi_safi == request.afi_safi)
            .map(|entry| {
                let mut components = entry.request.components.clone();
                super::tests::read_back(&mut components);
                let pb::flow_spec_action::Action::TrafficRate(rate) =
                    &entry.request.actions[0].action.as_ref().expect("action")
                else {
                    panic!("expected rate action")
                };
                pb::ReceivedFlowSpecRouteEntry {
                    route: Some(pb::FlowSpecRouteEntry {
                        components,
                        actions: entry.request.actions.clone(),
                        peer_address: "0.0.0.0".into(),
                        afi_safi: entry.request.afi_safi,
                        extended_communities: vec![
                            (0x8006_u64 << 48) | u64::from(rate.rate.to_bits()),
                        ],
                        injection_owner: entry.owner.clone(),
                        lease_generation: Some(entry.generation),
                        lease_remaining_ms: Some(59_000),
                        ..Default::default()
                    }),
                    selected: false,
                    validation: 3,
                    ..Default::default()
                }
            })
            .collect();
        let total_count = received_routes.len() as u64;
        Ok(Response::new(pb::ListFlowSpecResponse {
            received_view: true,
            received_routes,
            total_count,
            page_version: Some(pb::RoutePageVersion {
                epoch: 1,
                generation: 7,
            }),
            ..Default::default()
        }))
    }

    async fn list_received_routes(
        &self,
        request: Request<pb::ListRoutesRequest>,
    ) -> std::result::Result<Response<pb::ListRoutesResponse>, Status> {
        auth(&request)?;
        let request = request.into_inner();
        let ipv4 = request.afi_safi == pb::AddressFamily::Ipv4Unicast as i32;
        let state = self.state.lock().unwrap();
        let routes: Vec<_> = state
            .blackholes
            .iter()
            .filter(|entry| entry.request.prefix.contains('.') == ipv4)
            .map(|entry| pb::Route {
                prefix: entry.request.prefix.clone(),
                prefix_length: entry.request.prefix_length,
                next_hop: entry.request.next_hop.clone(),
                peer_address: "0.0.0.0".into(),
                communities: entry.request.communities.clone(),
                large_communities: entry.request.large_communities.clone(),
                injection_owner: entry.owner.clone(),
                lease_generation: Some(entry.generation),
                lease_remaining_ms: Some(59_000),
                ..Default::default()
            })
            .collect();
        Ok(Response::new(pb::ListRoutesResponse {
            total_count: routes.len() as u64,
            routes,
            page_version: Some(pb::RoutePageVersion {
                epoch: 1,
                generation: 7,
            }),
            selection_release: Some(pb::SelectionReleaseState::default()),
            ..Default::default()
        }))
    }
}

#[tokio::test]
async fn historical_mark_scope_policy_never_blocks_exact_key_delete_rpc() {
    use crate::domain::{VpnFlowSpecFamily, VpnFlowSpecIdentity};
    for (family, destination, source) in [
        (VpnFlowSpecFamily::Ipv4, "192.0.2.21/32", "198.51.100.0/24"),
        (
            VpnFlowSpecFamily::Ipv6,
            "2001:db8::21/128",
            "2001:db8:bad::/64",
        ),
    ] {
        for source_only in [false, true] {
            let (speaker, fake, server) = flowspec_speaker().await;
            let global = FlowSpecRule::new(
                FlowSpecNlri {
                    dst_prefix: destination.into(),
                    src_prefix: Some(source.into()),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                FlowSpecAction::discard(),
            )
            .with_owner("historical-owner");
            let mut siblings = Vec::new();
            for rd in ["64500:40", "64500:41"] {
                let mut sibling = global.clone();
                sibling.nlri.scope = Some(VpnFlowSpecIdentity::new(family, rd).unwrap());
                sibling.route_targets = vec!["64500:777".into()];
                if source_only {
                    sibling.nlri.dst_prefix.clear();
                }
                siblings.push(sibling);
            }
            // Synthetic preexisting keys: unsupported historical actions are not admitted today.
            for held in std::iter::once(&global).chain(&siblings) {
                let encoded = encode(held).unwrap();
                fake.owners
                    .lock()
                    .unwrap()
                    .push((encoded.components.clone(), held.owner.clone()));
                fake.rules.lock().unwrap().push(encoded);
            }
            let key = if source_only { &siblings[0] } else { &global };
            let expected = encode(key).unwrap();
            let mut historical = key.clone();
            historical.actions = vec![FlowSpecAction::mark(46)];
            let mut unleased = historical.clone();
            unleased.owner.clear();
            assert!(
                speaker
                    .announce(&unleased, crate::fence::fixture::auth())
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("requires a VPN destination")
            );
            assert!(
                speaker
                    .announce_leased(&historical, 60, crate::fence::fixture::auth())
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("requires a VPN destination")
            );
            assert_eq!(fake.attempts.load(SeqCst), 0);
            assert!(fake.leased.lock().unwrap().is_empty());
            historical.actions[0].dscp = None;
            historical.actions[0].rate_bps = Some(8);
            speaker
                .withdraw(&historical, crate::fence::fixture::turn())
                .await
                .unwrap();
            assert_eq!(fake.deletes.load(SeqCst), 1);
            let request = fake.delete_requests.lock().unwrap().pop().unwrap();
            assert_eq!(request.afi_safi, expected.afi_safi);
            assert_eq!(request.rd, expected.rd);
            assert_eq!(request.components, expected.components);
            assert_eq!(request.owner, "historical-owner");
            assert!(request.allow_missing);
            assert!(!request.override_owner);
            let remaining = fake.rules.lock().unwrap();
            assert_eq!(remaining.len(), 2);
            assert!(
                remaining
                    .iter()
                    .all(|held| held.afi_safi != request.afi_safi
                        || held.rd != request.rd
                        || held.components != request.components)
            );
            for sibling in std::iter::once(&global)
                .chain(&siblings)
                .filter(|held| held.nlri_hash() != key.nlri_hash())
            {
                let expected = encode(sibling).unwrap();
                assert!(
                    remaining
                        .iter()
                        .any(|held| held.afi_safi == expected.afi_safi
                            && held.rd == expected.rd
                            && held.components == expected.components)
                );
            }
            drop(remaining);
            server.abort();
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum BatchRpc {
    Path,
    FlowSpec,
}

#[derive(Clone)]
enum BatchAnswer {
    Absent,
    Error {
        code: &'static str,
        message: &'static str,
    },
    Found(Vec<pb::PathExportDispositionEntry>),
}

const BATCH_NOT_FOUND_FIRST: usize = 1;
const BATCH_NOT_FOUND_LATER: usize = 2;
const BATCH_UNAVAILABLE: usize = 3;
const BATCH_DENIED_LATER: usize = 4;
const BATCH_REPEATED_TOKEN: usize = 5;
const BATCH_KEY_ORDER: usize = 6;
const BATCH_KEY_MISMATCH: usize = 7;
const BATCH_MISSING_KEY: usize = 8;
const BATCH_EOF_GAP: usize = 9;
const BATCH_FOUND_CHANGED: usize = 10;
const BATCH_FALSE_WITH_PEERS: usize = 11;
const BATCH_ABORT_FIRST: usize = 12;
const BATCH_ERROR_MALFORMED: usize = 13;
const BATCH_KEY_SPLIT_IN_PAGE: usize = 14;

#[derive(Clone)]
struct BatchFlat<K> {
    key: K,
    found: bool,
    peer: Option<pb::PathExportDispositionEntry>,
    error: Option<(String, String)>,
}

#[derive(Clone)]
struct BatchGroup<K> {
    key: K,
    found: bool,
    peers: Vec<pb::PathExportDispositionEntry>,
    error: Option<(String, String)>,
}

fn flatten_batch_answer<K: Clone>(key: &K, answer: BatchAnswer, entries: &mut Vec<BatchFlat<K>>) {
    match answer {
        BatchAnswer::Absent => entries.push(BatchFlat {
            key: key.clone(),
            found: false,
            peer: None,
            error: None,
        }),
        BatchAnswer::Error { code, message } => entries.push(BatchFlat {
            key: key.clone(),
            found: false,
            peer: None,
            error: Some((code.into(), message.into())),
        }),
        BatchAnswer::Found(rows) if rows.is_empty() => entries.push(BatchFlat {
            key: key.clone(),
            found: true,
            peer: None,
            error: None,
        }),
        BatchAnswer::Found(rows) => {
            for row in rows {
                entries.push(BatchFlat {
                    key: key.clone(),
                    found: true,
                    peer: Some(row),
                    error: None,
                });
            }
        }
    }
}

/// Serves one page at the configured entry cap and applies a malformed-page
/// mode. Tokens are opaque cursor strings; a repeated token never advances.
fn batch_page<K: Clone + PartialEq>(
    entries: &[BatchFlat<K>],
    request_token: &str,
    page_entries: usize,
    mode: usize,
) -> (Vec<BatchGroup<K>>, String) {
    let offset = if request_token.is_empty() {
        0
    } else {
        request_token
            .strip_prefix("cursor:")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0)
    };
    let page: Vec<_> = entries
        .iter()
        .skip(offset)
        .take(page_entries)
        .cloned()
        .collect();
    let mut next_page_token = if offset + page.len() < entries.len() {
        format!("cursor:{}", offset + page.len())
    } else {
        String::new()
    };
    let mut groups: Vec<BatchGroup<K>> = Vec::new();
    for entry in page {
        let BatchFlat {
            key,
            found,
            peer,
            error,
        } = entry;
        if let Some(last) = groups.last_mut()
            && last.key == key
        {
            if let Some(peer) = peer.clone() {
                last.peers.push(peer);
            }
            if last.error.is_none() {
                last.error = error.clone();
            }
            continue;
        }
        groups.push(BatchGroup {
            key,
            found,
            peers: peer.into_iter().collect(),
            error,
        });
    }
    match mode {
        BATCH_REPEATED_TOKEN if !request_token.is_empty() => {
            next_page_token = request_token.to_owned();
        }
        BATCH_KEY_ORDER if groups.len() >= 2 => groups.reverse(),
        BATCH_EOF_GAP if next_page_token.is_empty() && !groups.is_empty() => {
            groups.pop();
        }
        BATCH_FOUND_CHANGED if !request_token.is_empty() => {
            if let Some(first) = groups.first_mut() {
                first.found = !first.found;
                if !first.found {
                    first.peers.clear();
                    first.error = None;
                }
            }
        }
        BATCH_FALSE_WITH_PEERS => {
            if let Some(group) = groups.iter_mut().find(|group| !group.peers.is_empty()) {
                group.found = false;
            }
        }
        BATCH_ERROR_MALFORMED => {
            if let Some(group) = groups.iter_mut().find(|group| group.error.is_some()) {
                group.found = true;
                group.peers.push(pb::PathExportDispositionEntry::default());
            }
        }
        // Two adjacent groups for one key with disjoint peers on one page.
        BATCH_KEY_SPLIT_IN_PAGE => {
            if let Some(index) = groups.iter().position(|group| group.peers.len() >= 2) {
                let mut tail = groups[index].clone();
                tail.peers = groups[index].peers.split_off(1);
                groups.insert(index + 1, tail);
            }
        }
        _ => {}
    }
    (groups, next_page_token)
}

/// Paged batch export fake. Single-key export RPCs stay unimplemented so a
/// fallback to one RPC per key fails the positive batch tests.
#[derive(Clone)]
struct BatchExportFake {
    path_default: Arc<Mutex<BatchAnswer>>,
    flow_default: Arc<Mutex<BatchAnswer>>,
    path_overrides: Arc<Mutex<Vec<(pb::LeasedPathKey, BatchAnswer)>>>,
    flow_overrides: Arc<Mutex<Vec<(pb::LeasedFlowSpecKey, BatchAnswer)>>>,
    page_entries: Arc<AtomicUsize>,
    mode: Arc<AtomicUsize>,
    /// Calls answered ABORTED once mid-walk, or on every page in abort-first mode.
    aborts: Arc<AtomicUsize>,
    path_calls: Arc<AtomicUsize>,
    flow_calls: Arc<AtomicUsize>,
    path_requests: Arc<Mutex<Vec<pb::BatchListPathExportDispositionsRequest>>>,
    flow_requests: Arc<Mutex<Vec<pb::BatchListFlowSpecExportDispositionsRequest>>>,
}

impl Default for BatchExportFake {
    fn default() -> Self {
        Self {
            path_default: Arc::new(Mutex::new(BatchAnswer::Absent)),
            flow_default: Arc::new(Mutex::new(BatchAnswer::Absent)),
            path_overrides: Arc::new(Mutex::new(Vec::new())),
            flow_overrides: Arc::new(Mutex::new(Vec::new())),
            page_entries: Arc::new(AtomicUsize::new(crate::bgp::MAX_EXPORT_KEYS)),
            mode: Arc::new(AtomicUsize::new(0)),
            aborts: Arc::new(AtomicUsize::new(0)),
            path_calls: Arc::new(AtomicUsize::new(0)),
            flow_calls: Arc::new(AtomicUsize::new(0)),
            path_requests: Arc::new(Mutex::new(Vec::new())),
            flow_requests: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl BatchExportFake {
    fn reset(&self) {
        self.mode.store(0, SeqCst);
        self.aborts.store(0, SeqCst);
        self.page_entries.store(crate::bgp::MAX_EXPORT_KEYS, SeqCst);
        self.path_calls.store(0, SeqCst);
        self.flow_calls.store(0, SeqCst);
        self.path_requests.lock().unwrap().clear();
        self.flow_requests.lock().unwrap().clear();
        *self.path_default.lock().unwrap() = BatchAnswer::Absent;
        *self.flow_default.lock().unwrap() = BatchAnswer::Absent;
        self.path_overrides.lock().unwrap().clear();
        self.flow_overrides.lock().unwrap().clear();
    }

    fn calls(&self, kind: BatchRpc) -> usize {
        match kind {
            BatchRpc::Path => self.path_calls.load(SeqCst),
            BatchRpc::FlowSpec => self.flow_calls.load(SeqCst),
        }
    }

    fn tokens(&self, kind: BatchRpc) -> Vec<String> {
        match kind {
            BatchRpc::Path => self
                .path_requests
                .lock()
                .unwrap()
                .iter()
                .map(|request| request.page_token.clone())
                .collect(),
            BatchRpc::FlowSpec => self
                .flow_requests
                .lock()
                .unwrap()
                .iter()
                .map(|request| request.page_token.clone())
                .collect(),
        }
    }

    fn clear_requests(&self, kind: BatchRpc) {
        match kind {
            BatchRpc::Path => {
                self.path_requests.lock().unwrap().clear();
                self.path_calls.store(0, SeqCst);
            }
            BatchRpc::FlowSpec => {
                self.flow_requests.lock().unwrap().clear();
                self.flow_calls.store(0, SeqCst);
            }
        }
    }

    fn assert_walk_requests(&self, kind: BatchRpc, expected_keys_len: usize) {
        match kind {
            BatchRpc::Path => {
                let requests = self.path_requests.lock().unwrap();
                assert!(!requests.is_empty(), "no path batch request recorded");
                for request in requests.iter() {
                    assert_eq!(
                        request.page_size,
                        crate::bgp::MAX_EXPORT_KEYS as u32,
                        "batch page_size"
                    );
                    assert!(request.include_configured);
                    assert_eq!(request.keys.len(), expected_keys_len);
                    assert_eq!(request.keys, requests[0].keys);
                }
            }
            BatchRpc::FlowSpec => {
                let requests = self.flow_requests.lock().unwrap();
                assert!(!requests.is_empty(), "no FlowSpec batch request recorded");
                for request in requests.iter() {
                    assert_eq!(
                        request.page_size,
                        crate::bgp::MAX_EXPORT_KEYS as u32,
                        "batch page_size"
                    );
                    assert!(request.include_configured);
                    assert_eq!(request.keys.len(), expected_keys_len);
                    assert_eq!(request.keys, requests[0].keys);
                }
            }
        }
    }

    fn guard(&self, page_token: &str) -> std::result::Result<(), Status> {
        let first = page_token.is_empty();
        let mode = self.mode.load(SeqCst);
        match mode {
            BATCH_NOT_FOUND_FIRST if first => {
                return Err(Status::not_found("no local route"));
            }
            BATCH_NOT_FOUND_LATER if !first => {
                return Err(Status::not_found("no local route"));
            }
            BATCH_UNAVAILABLE => return Err(Status::unavailable("speaker restarting")),
            BATCH_DENIED_LATER if !first => {
                return Err(Status::permission_denied("denied"));
            }
            _ => {}
        }
        if (mode == BATCH_ABORT_FIRST || !first) && self.aborts.load(SeqCst) > 0 {
            self.aborts.fetch_sub(1, SeqCst);
            return Err(Status::aborted("export walk changed"));
        }
        Ok(())
    }

    fn path_page(
        &self,
        request: &pb::BatchListPathExportDispositionsRequest,
    ) -> (Vec<pb::PathExportDispositions>, String) {
        let mode = self.mode.load(SeqCst);
        let default = self.path_default.lock().unwrap().clone();
        let overrides = self.path_overrides.lock().unwrap().clone();
        let mut entries = Vec::new();
        for key in &request.keys {
            let answer = overrides
                .iter()
                .find(|(candidate, _)| candidate == key)
                .map(|(_, answer)| answer.clone())
                .unwrap_or_else(|| default.clone());
            flatten_batch_answer(key, answer, &mut entries);
        }
        let (groups, next_page_token) = batch_page(
            &entries,
            &request.page_token,
            self.page_entries.load(SeqCst),
            mode,
        );
        let mut routes: Vec<pb::PathExportDispositions> = groups
            .into_iter()
            .map(|group| pb::PathExportDispositions {
                key: Some(group.key),
                found: group.found,
                peers: group.peers,
                error: group
                    .error
                    .map(|(code, message)| pb::PathKeyError { code, message }),
            })
            .collect();
        match mode {
            BATCH_MISSING_KEY => {
                if let Some(route) = routes.first_mut() {
                    route.key = None;
                }
            }
            BATCH_KEY_MISMATCH => {
                if let Some(key) = routes.first_mut().and_then(|route| route.key.as_mut()) {
                    key.prefix_length = key.prefix_length.wrapping_add(1);
                }
            }
            _ => {}
        }
        (routes, next_page_token)
    }

    fn flow_page(
        &self,
        request: &pb::BatchListFlowSpecExportDispositionsRequest,
    ) -> (Vec<pb::FlowSpecExportDispositions>, String) {
        let mode = self.mode.load(SeqCst);
        let default = self.flow_default.lock().unwrap().clone();
        let overrides = self.flow_overrides.lock().unwrap().clone();
        let mut entries = Vec::new();
        for key in &request.keys {
            let answer = overrides
                .iter()
                .find(|(candidate, _)| candidate == key)
                .map(|(_, answer)| answer.clone())
                .unwrap_or_else(|| default.clone());
            flatten_batch_answer(key, answer, &mut entries);
        }
        let (groups, next_page_token) = batch_page(
            &entries,
            &request.page_token,
            self.page_entries.load(SeqCst),
            mode,
        );
        let mut rules: Vec<pb::FlowSpecExportDispositions> = groups
            .into_iter()
            .map(|group| pb::FlowSpecExportDispositions {
                key: Some(group.key),
                found: group.found,
                peers: group.peers,
                error: group
                    .error
                    .map(|(code, message)| pb::FlowSpecKeyError { code, message }),
            })
            .collect();
        match mode {
            BATCH_MISSING_KEY => {
                if let Some(rule) = rules.first_mut() {
                    rule.key = None;
                }
            }
            BATCH_KEY_MISMATCH => {
                if let Some(key) = rules.first_mut().and_then(|rule| rule.key.as_mut()) {
                    key.afi_safi = match key.afi_safi {
                        3 => 4,
                        4 => 3,
                        13 => 14,
                        14 => 13,
                        _ => 3,
                    };
                }
            }
            _ => {}
        }
        (rules, next_page_token)
    }
}

#[tonic::async_trait]
impl pb::injection_service_server::InjectionService for BatchExportFake {
    async fn batch_list_path_export_dispositions(
        &self,
        request: Request<pb::BatchListPathExportDispositionsRequest>,
    ) -> std::result::Result<Response<pb::BatchListPathExportDispositionsResponse>, Status> {
        self.path_calls.fetch_add(1, SeqCst);
        auth(&request)?;
        let request = request.into_inner();
        self.path_requests.lock().unwrap().push(request.clone());
        self.guard(&request.page_token)?;
        let (routes, next_page_token) = self.path_page(&request);
        Ok(Response::new(pb::BatchListPathExportDispositionsResponse {
            routes,
            next_page_token,
        }))
    }

    async fn batch_list_flow_spec_export_dispositions(
        &self,
        request: Request<pb::BatchListFlowSpecExportDispositionsRequest>,
    ) -> std::result::Result<Response<pb::BatchListFlowSpecExportDispositionsResponse>, Status>
    {
        self.flow_calls.fetch_add(1, SeqCst);
        auth(&request)?;
        let request = request.into_inner();
        self.flow_requests.lock().unwrap().push(request.clone());
        self.guard(&request.page_token)?;
        let (rules, next_page_token) = self.flow_page(&request);
        Ok(Response::new(
            pb::BatchListFlowSpecExportDispositionsResponse {
                rules,
                next_page_token,
            },
        ))
    }
}

async fn batch_export_speaker() -> (
    RustBgpdAnnouncer,
    BatchExportFake,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fake = BatchExportFake::default();
    let incoming = futures_util::stream::unfold(listener, |listener| async {
        Some((listener.accept().await.map(|(stream, _)| stream), listener))
    });
    let server = tonic::transport::Server::builder()
        .add_service(pb::injection_service_server::InjectionServiceServer::new(
            fake.clone(),
        ))
        .serve_with_incoming(incoming);
    let server = tokio::spawn(async move { server.await.unwrap() });
    let config = RustBgpdConfig {
        endpoint: format!("http://{address}"),
        bearer_token_env: "unused".into(),
        ..Default::default()
    };
    let speaker = RustBgpdAnnouncer::connect_with_token(&config, "test-secret")
        .await
        .unwrap();
    (speaker, fake, server)
}

fn batch_roster() -> Vec<pb::PathExportDispositionEntry> {
    use pb::PathExportDisposition::{Committed, Pending, Withheld};
    vec![
        export_row("192.0.2.1", Committed, "", ""),
        export_row("192.0.2.2", Withheld, "export_policy", "policy_denied"),
        export_row("2001:db8::4", Pending, "not_yet_committed", ""),
    ]
}

fn expected_peer_exports(rows: &[pb::PathExportDispositionEntry]) -> Vec<PeerExport> {
    rows.iter()
        .cloned()
        .map(|row| decode_export(row).unwrap())
        .collect()
}

fn batch_path_key(prefix: &ipnet::IpNet) -> pb::LeasedPathKey {
    pb::LeasedPathKey {
        prefix: prefix.addr().to_string(),
        prefix_length: prefix.prefix_len().into(),
        path_id: 0,
    }
}

fn batch_flow_key(nlri: &FlowSpecNlri) -> pb::LeasedFlowSpecKey {
    let (afi_safi, components) =
        encode_components(nlri, crate::bgp::is_return_shape(nlri)).unwrap();
    pb::LeasedFlowSpecKey {
        afi_safi,
        components,
        rd: nlri
            .scope
            .as_ref()
            .map_or_else(String::new, |scope| scope.rd().to_owned()),
    }
}

fn batch_path_three() -> Vec<ipnet::IpNet> {
    ["192.0.2.0/24", "2001:db8::/64", "198.51.100.0/24"]
        .into_iter()
        .map(|prefix| prefix.parse().unwrap())
        .collect()
}

fn batch_flow_three() -> Vec<FlowSpecNlri> {
    vec![
        FlowSpecNlri {
            dst_prefix: "203.0.113.0/24".into(),
            dst_ports: vec![443, 80],
            ..Default::default()
        },
        FlowSpecNlri {
            dst_prefix: "2001:db8::/32".into(),
            dst_ports: vec![53],
            ..Default::default()
        },
        FlowSpecNlri {
            dst_prefix: "198.51.100.0/24".into(),
            protocol: Some(17),
            ..Default::default()
        },
    ]
}

async fn call_batch(
    speaker: &RustBgpdAnnouncer,
    kind: BatchRpc,
    take: usize,
) -> crate::error::Result<Vec<crate::bgp::ExportRead>> {
    match kind {
        BatchRpc::Path => {
            let keys = batch_path_three();
            speaker.blackhole_export_batch(&keys[..take]).await
        }
        BatchRpc::FlowSpec => {
            let keys = batch_flow_three();
            let refs: Vec<&FlowSpecNlri> = keys[..take].iter().collect();
            speaker.flowspec_export_batch(&refs).await
        }
    }
}

fn set_batch_default(fake: &BatchExportFake, kind: BatchRpc, answer: BatchAnswer) {
    match kind {
        BatchRpc::Path => *fake.path_default.lock().unwrap() = answer,
        BatchRpc::FlowSpec => *fake.flow_default.lock().unwrap() = answer,
    }
}

fn override_batch_key(fake: &BatchExportFake, kind: BatchRpc, index: usize, answer: BatchAnswer) {
    match kind {
        BatchRpc::Path => {
            let keys = batch_path_three();
            let key = batch_path_key(&keys[index]);
            fake.path_overrides.lock().unwrap().push((key, answer));
        }
        BatchRpc::FlowSpec => {
            let keys = batch_flow_three();
            let key = batch_flow_key(&keys[index]);
            fake.flow_overrides.lock().unwrap().push((key, answer));
        }
    }
}

fn set_batch_page_entries(fake: &BatchExportFake, entries: usize) {
    fake.page_entries.store(entries, SeqCst);
}

#[tokio::test]
async fn batch_export_enforces_max_keys_and_requests_1000_for_both_rpcs() {
    let (speaker, fake, server) = batch_export_speaker().await;
    assert_eq!(speaker.export_batch_size(), crate::bgp::MAX_EXPORT_KEYS);
    assert_eq!(crate::bgp::MAX_EXPORT_KEYS, 1000);

    let no_path: [ipnet::IpNet; 0] = [];
    assert!(speaker.blackhole_export_batch(&no_path).await.is_err());
    assert_eq!(fake.calls(BatchRpc::Path), 0);
    let no_flow: [&FlowSpecNlri; 0] = [];
    assert!(speaker.flowspec_export_batch(&no_flow).await.is_err());
    assert_eq!(fake.calls(BatchRpc::FlowSpec), 0);

    let over_paths: Vec<ipnet::IpNet> = (0..=1000)
        .map(|i| format!("10.{}.{}.1/32", i / 256, i % 256).parse().unwrap())
        .collect();
    assert_eq!(over_paths.len(), 1001);
    assert!(speaker.blackhole_export_batch(&over_paths).await.is_err());
    assert_eq!(fake.calls(BatchRpc::Path), 0);
    let over_flow: Vec<FlowSpecNlri> = (0..=1000)
        .map(|i| FlowSpecNlri {
            dst_prefix: format!("10.{}.{}.1/32", i / 256, i % 256),
            ..Default::default()
        })
        .collect();
    let over_refs: Vec<&FlowSpecNlri> = over_flow.iter().collect();
    assert!(speaker.flowspec_export_batch(&over_refs).await.is_err());
    assert_eq!(fake.calls(BatchRpc::FlowSpec), 0);

    let paths = &over_paths[..1000];
    let reads = speaker.blackhole_export_batch(paths).await.unwrap();
    assert_eq!(reads.len(), 1000);
    assert!(reads.iter().all(|read| read.as_ref().unwrap().is_none()));
    assert_eq!(fake.calls(BatchRpc::Path), 1);
    fake.assert_walk_requests(BatchRpc::Path, 1000);
    {
        let path_requests = fake.path_requests.lock().unwrap();
        assert_eq!(path_requests.len(), 1);
        assert!(path_requests[0].page_token.is_empty());
        assert_eq!(
            path_requests[0].keys,
            paths.iter().map(batch_path_key).collect::<Vec<_>>()
        );
    }

    let flows = &over_flow[..1000];
    let reads = speaker
        .flowspec_export_batch(&over_refs[..1000])
        .await
        .unwrap();
    assert_eq!(reads.len(), 1000);
    assert!(reads.iter().all(|read| read.as_ref().unwrap().is_none()));
    assert_eq!(fake.calls(BatchRpc::FlowSpec), 1);
    fake.assert_walk_requests(BatchRpc::FlowSpec, 1000);
    let flow_requests = fake.flow_requests.lock().unwrap();
    assert_eq!(flow_requests.len(), 1);
    assert!(flow_requests[0].page_token.is_empty());
    assert_eq!(
        flow_requests[0].keys,
        flows.iter().map(batch_flow_key).collect::<Vec<_>>()
    );
    drop(flow_requests);
    server.abort();
}

#[tokio::test]
async fn batch_export_blackholes_dedup_and_fan_out() {
    let (speaker, fake, server) = batch_export_speaker().await;
    let roster = batch_roster();
    let expected = expected_peer_exports(&roster);
    set_batch_default(&fake, BatchRpc::Path, BatchAnswer::Found(roster.clone()));
    let absent: ipnet::IpNet = "198.51.100.9/32".parse().unwrap();
    let absent_key = batch_path_key(&absent);
    fake.path_overrides
        .lock()
        .unwrap()
        .push((absent_key.clone(), BatchAnswer::Absent));
    let v4_host: ipnet::IpNet = "192.0.2.7/32".parse().unwrap();
    let v6: ipnet::IpNet = "2001:db8::1/128".parse().unwrap();
    let v4_duplicate: ipnet::IpNet = "192.0.2.7/32".parse().unwrap();
    // Admission stores host routes only, so host bits never reach a real
    // pass. rustbgpd masks them, though, and refuses a batch naming one key
    // twice: these two must encode as one network key.
    let network: ipnet::IpNet = "198.51.100.0/24".parse().unwrap();
    let host_bits: ipnet::IpNet = "198.51.100.5/24".parse().unwrap();
    let keys = vec![v4_host, v6, absent, v4_duplicate, network, host_bits];
    let reads = speaker.blackhole_export_batch(&keys).await.unwrap();
    assert_eq!(reads.len(), 6);
    for index in [0, 1, 3, 4, 5] {
        assert_eq!(
            reads[index].as_ref().unwrap().as_ref().unwrap(),
            &expected,
            "index {index}"
        );
    }
    assert!(reads[2].as_ref().unwrap().is_none());
    assert_eq!(
        reads[0].as_ref().unwrap(),
        reads[3].as_ref().unwrap(),
        "duplicate keys fan out"
    );
    assert_eq!(fake.calls(BatchRpc::Path), 1);
    fake.assert_walk_requests(BatchRpc::Path, 4);
    let requests = fake.path_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].page_token.is_empty());
    assert_eq!(
        requests[0].keys,
        vec![
            batch_path_key(&v4_host),
            batch_path_key(&v6),
            absent_key,
            batch_path_key(&network),
        ]
    );
    assert_eq!(
        requests[0].keys[0],
        pb::LeasedPathKey {
            prefix: "192.0.2.7".into(),
            prefix_length: 32,
            path_id: 0,
        }
    );
    drop(requests);
    let first = &reads[0].as_ref().unwrap().as_ref().unwrap()[0];
    assert_eq!(first.peer_address, roster[0].peer_address);
    assert_eq!(first.disposition, ExportDisposition::Committed);
    assert_eq!(first.reason, roster[0].reason);
    assert_eq!(first.explain_code, roster[0].explain_code);
    assert_eq!(first.detail, roster[0].detail);
    assert_eq!(first.advertised_path_id, roster[0].advertised_path_id);
    server.abort();
}

#[tokio::test]
async fn batch_export_flowspec_canonicalize_dedup_and_mix_scope_families() {
    let (speaker, fake, server) = batch_export_speaker().await;
    let roster = batch_roster();
    let expected = expected_peer_exports(&roster);
    set_batch_default(
        &fake,
        BatchRpc::FlowSpec,
        BatchAnswer::Found(roster.clone()),
    );
    let global_v4 = FlowSpecNlri {
        dst_prefix: "203.0.113.0/24".into(),
        dst_ports: vec![443, 80],
        ..Default::default()
    };
    let global_v6 = FlowSpecNlri {
        dst_prefix: "2001:db8::/32".into(),
        dst_ports: vec![53],
        ..Default::default()
    };
    let vpn_v4 = FlowSpecNlri {
        scope: Some(
            crate::domain::VpnFlowSpecIdentity::new(
                crate::domain::VpnFlowSpecFamily::Ipv4,
                "64500:40",
            )
            .unwrap(),
        ),
        dst_prefix: "192.0.2.0/24".into(),
        dst_ports: vec![179],
        ..Default::default()
    };
    let vpn_v6 = FlowSpecNlri {
        scope: Some(
            crate::domain::VpnFlowSpecIdentity::new(
                crate::domain::VpnFlowSpecFamily::Ipv6,
                "64500:41",
            )
            .unwrap(),
        ),
        dst_prefix: "2001:db8:1::/48".into(),
        dst_ports: vec![80],
        ..Default::default()
    };
    let absent = FlowSpecNlri {
        dst_prefix: "198.51.100.0/24".into(),
        ..Default::default()
    };
    let duplicate_global = FlowSpecNlri {
        dst_prefix: "203.0.113.0/24".into(),
        dst_ports: vec![80, 443],
        ..Default::default()
    };
    let duplicate_vpn = vpn_v4.clone();
    let absent_key = batch_flow_key(&absent);
    fake.flow_overrides
        .lock()
        .unwrap()
        .push((absent_key.clone(), BatchAnswer::Absent));
    let keys = vec![
        &global_v4,
        &global_v6,
        &vpn_v4,
        &vpn_v6,
        &duplicate_global,
        &duplicate_vpn,
        &absent,
    ];
    let reads = speaker.flowspec_export_batch(&keys).await.unwrap();
    assert_eq!(reads.len(), keys.len());
    for index in [0, 1, 2, 3, 4, 5] {
        assert_eq!(
            reads[index].as_ref().unwrap().as_ref().unwrap(),
            &expected,
            "index {index}"
        );
    }
    assert!(reads[6].as_ref().unwrap().is_none());
    assert_eq!(reads[0].as_ref().unwrap(), reads[4].as_ref().unwrap());
    assert_eq!(reads[2].as_ref().unwrap(), reads[5].as_ref().unwrap());
    assert_eq!(fake.calls(BatchRpc::FlowSpec), 1);
    fake.assert_walk_requests(BatchRpc::FlowSpec, 5);
    let requests = fake.flow_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].page_token.is_empty());
    assert_eq!(
        requests[0].keys,
        vec![
            batch_flow_key(&global_v4),
            batch_flow_key(&global_v6),
            batch_flow_key(&vpn_v4),
            batch_flow_key(&vpn_v6),
            absent_key,
        ]
    );
    assert_eq!(
        requests[0]
            .keys
            .iter()
            .map(|key| (key.afi_safi, key.rd.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (3, ""),
            (4, ""),
            (13, "64500:40"),
            (14, "64500:41"),
            (3, ""),
        ]
    );
    drop(requests);
    server.abort();
}

#[tokio::test]
async fn batch_export_split_pages_stitch_adjacent_keys_for_both_rpcs() {
    for kind in [BatchRpc::Path, BatchRpc::FlowSpec] {
        let (speaker, fake, server) = batch_export_speaker().await;
        let roster = batch_roster();
        let expected = expected_peer_exports(&roster);
        set_batch_default(&fake, kind, BatchAnswer::Found(roster));
        set_batch_page_entries(&fake, 2);
        let reads = call_batch(&speaker, kind, 2).await.unwrap();
        assert_eq!(reads.len(), 2);
        for read in &reads {
            assert_eq!(
                read.as_ref().unwrap().as_ref().unwrap(),
                &expected,
                "{kind:?}"
            );
        }
        assert_eq!(fake.calls(kind), 3, "{kind:?}");
        fake.assert_walk_requests(kind, 2);
        assert_eq!(
            fake.tokens(kind),
            vec![
                String::new(),
                "cursor:2".to_string(),
                "cursor:4".to_string()
            ],
            "{kind:?}"
        );
        server.abort();
    }
}

#[tokio::test]
async fn batch_export_aborted_restarts_once_then_fails_for_both_rpcs() {
    for kind in [BatchRpc::Path, BatchRpc::FlowSpec] {
        for first_page in [false, true] {
            let (speaker, fake, server) = batch_export_speaker().await;
            let roster = batch_roster();
            let expected = expected_peer_exports(&roster);
            set_batch_default(&fake, kind, BatchAnswer::Found(roster));
            set_batch_page_entries(&fake, 2);
            if first_page {
                fake.mode.store(BATCH_ABORT_FIRST, SeqCst);
            }
            let operation = match kind {
                BatchRpc::Path => "BatchListPathExportDispositions",
                BatchRpc::FlowSpec => "BatchListFlowSpecExportDispositions",
            };
            let [failed, recovered] = abort_counts(operation);
            fake.aborts.store(1, SeqCst);
            let reads = call_batch(&speaker, kind, 2).await.unwrap();
            assert_eq!(abort_counts(operation), [failed, recovered + 1.0]);
            assert_eq!(reads.len(), 2, "{kind:?} first_page={first_page}");
            for read in &reads {
                assert_eq!(
                    read.as_ref().unwrap().as_ref().unwrap(),
                    &expected,
                    "{kind:?} first_page={first_page}"
                );
            }
            fake.assert_walk_requests(kind, 2);
            let expected_tokens = if first_page {
                vec![
                    String::new(),
                    String::new(),
                    "cursor:2".to_string(),
                    "cursor:4".to_string(),
                ]
            } else {
                vec![
                    String::new(),
                    "cursor:2".to_string(),
                    String::new(),
                    "cursor:2".to_string(),
                    "cursor:4".to_string(),
                ]
            };
            assert_eq!(
                fake.tokens(kind),
                expected_tokens,
                "{kind:?} first_page={first_page}"
            );

            fake.clear_requests(kind);
            fake.aborts.store(2, SeqCst);
            let error = call_batch(&speaker, kind, 2).await.unwrap_err().to_string();
            assert!(error.contains("speaker's view changed during the read"));
            assert_eq!(abort_counts(operation), [failed + 2.0, recovered + 1.0]);
            let tokens = fake.tokens(kind);
            assert_eq!(
                tokens.iter().filter(|token| token.is_empty()).count(),
                2,
                "one restart only for {kind:?} first_page={first_page}"
            );
            assert_eq!(
                tokens.len(),
                if first_page { 2 } else { 4 },
                "{kind:?} first_page={first_page}"
            );
            server.abort();
        }
    }
}

#[tokio::test]
async fn batch_export_rpc_errors_fail_whole_walk_for_both_rpcs() {
    for kind in [BatchRpc::Path, BatchRpc::FlowSpec] {
        let (speaker, fake, server) = batch_export_speaker().await;
        let roster = batch_roster();
        for (mode, page_entries, expected_calls, second_page) in [
            (BATCH_NOT_FOUND_FIRST, 1000usize, 1usize, false),
            (BATCH_NOT_FOUND_LATER, 1usize, 2usize, true),
            (BATCH_DENIED_LATER, 1usize, 2usize, true),
            (BATCH_UNAVAILABLE, 1000usize, 3usize, false),
        ] {
            fake.reset();
            set_batch_default(&fake, kind, BatchAnswer::Found(roster.clone()));
            set_batch_page_entries(&fake, page_entries);
            fake.mode.store(mode, SeqCst);
            let read = call_batch(&speaker, kind, 2).await;
            assert!(read.is_err(), "{kind:?} mode {mode}");
            assert_eq!(fake.calls(kind), expected_calls, "{kind:?} mode {mode}");
            let tokens = fake.tokens(kind);
            assert_eq!(tokens[0], "", "{kind:?} mode {mode}");
            if second_page {
                assert_eq!(tokens[1], "cursor:1", "{kind:?} mode {mode}");
            }
            if mode == BATCH_NOT_FOUND_FIRST {
                assert_eq!(tokens.len(), 1, "{kind:?} mode {mode}");
            }
        }
        server.abort();
    }
}

#[tokio::test]
async fn batch_export_malformed_pages_fail_whole_walk_for_both_rpcs() {
    for kind in [BatchRpc::Path, BatchRpc::FlowSpec] {
        let (speaker, fake, server) = batch_export_speaker().await;
        let roster = batch_roster();

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Absent);
        fake.mode.store(BATCH_KEY_ORDER, SeqCst);
        assert!(
            call_batch(&speaker, kind, 2).await.is_err(),
            "{kind:?} key order"
        );
        assert_eq!(fake.calls(kind), 1, "{kind:?} key order");

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Absent);
        fake.mode.store(BATCH_KEY_MISMATCH, SeqCst);
        assert!(
            call_batch(&speaker, kind, 2).await.is_err(),
            "{kind:?} key mismatch"
        );
        assert_eq!(fake.calls(kind), 1, "{kind:?} key mismatch");

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Absent);
        fake.mode.store(BATCH_MISSING_KEY, SeqCst);
        assert!(
            call_batch(&speaker, kind, 2).await.is_err(),
            "{kind:?} missing key"
        );
        assert_eq!(fake.calls(kind), 1, "{kind:?} missing key");

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Absent);
        fake.mode.store(BATCH_EOF_GAP, SeqCst);
        assert!(
            call_batch(&speaker, kind, 2).await.is_err(),
            "{kind:?} EOF gap"
        );
        assert_eq!(fake.calls(kind), 1, "{kind:?} EOF gap");

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Found(roster.clone()));
        set_batch_page_entries(&fake, 2);
        fake.mode.store(BATCH_REPEATED_TOKEN, SeqCst);
        assert!(
            call_batch(&speaker, kind, 2).await.is_err(),
            "{kind:?} repeated token"
        );
        assert_eq!(fake.calls(kind), 2, "{kind:?} repeated token");
        assert_eq!(
            fake.tokens(kind),
            vec![String::new(), "cursor:2".to_string()],
            "{kind:?} repeated token"
        );

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Found(roster.clone()));
        set_batch_page_entries(&fake, 2);
        fake.mode.store(BATCH_FOUND_CHANGED, SeqCst);
        assert!(
            call_batch(&speaker, kind, 1).await.is_err(),
            "{kind:?} found changed"
        );
        assert_eq!(fake.calls(kind), 2, "{kind:?} found changed");

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Found(roster.clone()));
        fake.mode.store(BATCH_FALSE_WITH_PEERS, SeqCst);
        assert!(
            call_batch(&speaker, kind, 1).await.is_err(),
            "{kind:?} false with peers"
        );
        assert_eq!(fake.calls(kind), 1, "{kind:?} false with peers");

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Absent);
        override_batch_key(
            &fake,
            kind,
            1,
            BatchAnswer::Error {
                code: "invalid_key",
                message: "keys[1]: malformed key",
            },
        );
        fake.mode.store(BATCH_ERROR_MALFORMED, SeqCst);
        assert!(
            call_batch(&speaker, kind, 2).await.is_err(),
            "{kind:?} malformed key error"
        );
        assert_eq!(fake.calls(kind), 1, "{kind:?} malformed key error");

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Found(roster.clone()));
        fake.mode.store(BATCH_KEY_SPLIT_IN_PAGE, SeqCst);
        assert!(
            call_batch(&speaker, kind, 1).await.is_err(),
            "{kind:?} key repeated within one page"
        );
        assert_eq!(fake.calls(kind), 1, "{kind:?} key repeated within one page");

        let duplicate_row = export_row("192.0.2.1", pb::PathExportDisposition::Committed, "", "");
        let duplicate_rows = vec![duplicate_row.clone(), duplicate_row];
        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Found(duplicate_rows.clone()));
        assert!(
            call_batch(&speaker, kind, 1).await.is_err(),
            "{kind:?} duplicate peer on one page"
        );
        assert_eq!(fake.calls(kind), 1, "{kind:?} duplicate peer on one page");

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Found(duplicate_rows));
        set_batch_page_entries(&fake, 1);
        assert!(
            call_batch(&speaker, kind, 1).await.is_err(),
            "{kind:?} duplicate peer across pages"
        );
        assert_eq!(fake.calls(kind), 2, "{kind:?} duplicate peer across pages");

        let mut bad_row = export_row("192.0.2.1", pb::PathExportDisposition::Committed, "", "");
        bad_row.disposition = 999;
        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Found(vec![bad_row]));
        assert!(
            call_batch(&speaker, kind, 1).await.is_err(),
            "{kind:?} invalid row"
        );
        assert_eq!(fake.calls(kind), 1, "{kind:?} invalid row");

        server.abort();
    }
}

#[tokio::test]
async fn batch_export_peer_rosters_are_scoped_and_must_match_for_both_rpcs() {
    for kind in [BatchRpc::Path, BatchRpc::FlowSpec] {
        let (speaker, fake, server) = batch_export_speaker().await;
        let mut scoped_roster = vec![
            export_row(
                "fe80::1",
                pb::PathExportDisposition::NotEstablished,
                "not_established",
                "",
            ),
            export_row(
                "fe80::1",
                pb::PathExportDisposition::NotEstablished,
                "not_established",
                "",
            ),
            export_row("192.0.2.7", pb::PathExportDisposition::Committed, "", ""),
        ];
        scoped_roster[0].peer_interface = "eth0".into();
        scoped_roster[1].peer_interface = "eth1".into();
        set_batch_default(&fake, kind, BatchAnswer::Found(scoped_roster.clone()));
        let reads = call_batch(&speaker, kind, 2).await.unwrap();
        let expected = expected_peer_exports(&scoped_roster);
        assert_eq!(
            expected
                .iter()
                .map(|peer| peer.peer_address.as_str())
                .collect::<Vec<_>>(),
            vec!["fe80::1%eth0", "fe80::1%eth1", "192.0.2.7"]
        );
        for read in &reads {
            assert_eq!(
                read.as_ref().unwrap().as_ref().unwrap(),
                &expected,
                "{kind:?}"
            );
        }
        fake.assert_walk_requests(kind, 2);

        let full = batch_roster();
        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Found(full.clone()));
        override_batch_key(&fake, kind, 1, BatchAnswer::Found(vec![full[0].clone()]));
        assert!(
            call_batch(&speaker, kind, 2).await.is_err(),
            "{kind:?} missing peer roster"
        );

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Found(full.clone()));
        let mut extra = full[0].clone();
        extra.peer_address = "198.51.100.9".into();
        override_batch_key(
            &fake,
            kind,
            1,
            BatchAnswer::Found(vec![full[0].clone(), extra]),
        );
        assert!(
            call_batch(&speaker, kind, 2).await.is_err(),
            "{kind:?} extra peer roster"
        );

        server.abort();
    }
}

#[tokio::test]
async fn batch_export_per_key_errors_and_empty_absent_states_for_both_rpcs() {
    for kind in [BatchRpc::Path, BatchRpc::FlowSpec] {
        let (speaker, fake, server) = batch_export_speaker().await;
        let roster = batch_roster();
        let expected = expected_peer_exports(&roster);

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Found(roster));
        override_batch_key(
            &fake,
            kind,
            1,
            BatchAnswer::Error {
                code: "invalid_key",
                message: "keys[1]: malformed key",
            },
        );
        let reads = call_batch(&speaker, kind, 3).await.unwrap();
        assert_eq!(reads.len(), 3);
        assert_eq!(reads[0].as_ref().unwrap().as_ref().unwrap(), &expected);
        // Stable across passes: no batch position, no daemon free text.
        assert_eq!(
            reads[1].as_ref().unwrap_err().to_string(),
            "internal error: rustbgpd rejected export key: invalid_key",
            "{kind:?} per-key error"
        );
        assert_eq!(reads[2].as_ref().unwrap().as_ref().unwrap(), &expected);
        fake.assert_walk_requests(kind, 3);

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Found(vec![]));
        override_batch_key(&fake, kind, 1, BatchAnswer::Absent);
        let reads = call_batch(&speaker, kind, 3).await.unwrap();
        assert_eq!(reads.len(), 3);
        assert!(
            reads[0].as_ref().unwrap().as_ref().unwrap().is_empty(),
            "{kind:?} observed empty"
        );
        assert!(reads[1].as_ref().unwrap().is_none(), "{kind:?} absent");
        assert!(
            reads[2].as_ref().unwrap().as_ref().unwrap().is_empty(),
            "{kind:?} observed empty"
        );
        fake.assert_walk_requests(kind, 3);

        fake.reset();
        set_batch_default(&fake, kind, BatchAnswer::Absent);
        override_batch_key(&fake, kind, 1, BatchAnswer::Found(vec![]));
        let reads = call_batch(&speaker, kind, 3).await.unwrap();
        assert!(reads[0].as_ref().unwrap().is_none(), "{kind:?} absent");
        assert!(
            reads[1].as_ref().unwrap().as_ref().unwrap().is_empty(),
            "{kind:?} observed empty"
        );
        assert!(reads[2].as_ref().unwrap().is_none(), "{kind:?} absent");

        server.abort();
    }
}

#![cfg(all(feature = "bgp-rustbgpd", feature = "test-utils", target_os = "linux"))]
mod common;
use common::authority;
#[path = "common/speaker_contract.rs"]
mod contract;
#[path = "common/rustbgpd.rs"]
mod fixture;
use prefixd::{
    bgp::FlowSpecAnnouncer,
    domain::{FlowSpecAction, FlowSpecNlri, FlowSpecRule},
};

use prefixd::bgp::{DaemonHealthObserver, FlowSpecReader, FlowSpecWriter, PeerObserver};
fn fixture_settings(fixture: &fixture::Speaker, pop: &str) -> prefixd::config::Settings {
    let mut settings = common::test_settings();
    settings.pop = pop.into();
    settings.mode = prefixd::config::OperationMode::Enforced;
    settings.bgp.mode = prefixd::config::BgpMode::Rustbgpd;
    settings.bgp.rustbgpd = Some(prefixd::config::RustBgpdConfig {
        endpoint: fixture.endpoint.clone(),
        bearer_token_env: "PREFIXD_RUSTBGPD_TEST_TOKEN".into(),
        ca_cert_path: None,
        ..Default::default()
    });
    settings
}

fn rule() -> FlowSpecRule {
    FlowSpecRule::new(
        FlowSpecNlri {
            dst_prefix: "192.0.2.231/32".into(),
            protocol: Some(6),
            dst_ports: vec![443, 80],
            ..Default::default()
        },
        FlowSpecAction::discard(),
    )
}

#[tokio::test]
#[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_ownership_refusal_reasons_preserve_foreign_and_unowned_routes() {
    use prefixd::{
        bgp::{
            BlackholeRoute, BlackholeSpeaker, InjectionLeases, LeaseGeneration, rustbgpd_pb as pb,
        },
        error::{InjectionRefusalReason, PrefixdError},
    };
    use prost::Message as _;

    let fixture = fixture::Speaker::start().await;
    let speaker = fixture.connect().await;
    let route = |prefix: &str| {
        BlackholeRoute::new(
            prefix.parse().unwrap(),
            "192.0.2.66".parse().unwrap(),
            vec![],
            vec![],
        )
        .unwrap()
    };
    let foreign = route("192.0.2.241/32").with_owner("other.controller");
    let unowned = route("192.0.2.242/32");
    let (generation, _) = speaker
        .announce_leased_blackhole(&foreign, 60, authority::auth())
        .await
        .unwrap();
    speaker
        .announce_blackhole(&unowned, authority::auth())
        .await
        .unwrap();
    let before = speaker.list_blackholes().await.unwrap().routes;
    for (route, expected) in [
        (foreign.clone(), InjectionRefusalReason::OwnerMismatch),
        (unowned.clone(), InjectionRefusalReason::KeyUnowned),
    ] {
        let ours = route.with_owner("prefixd.test.owner");
        for error in [
            speaker
                .announce_leased_blackhole(&ours, 60, authority::auth())
                .await
                .unwrap_err(),
            speaker
                .withdraw_blackhole(&ours.prefix(), ours.owner(), authority::turn())
                .await
                .unwrap_err(),
        ] {
            assert!(
                matches!(error, PrefixdError::InjectionOwnerMismatch { reason, .. } if reason == expected),
                "{error}"
            );
            assert_eq!(error.status_code(), axum::http::StatusCode::CONFLICT);
        }
    }
    assert_eq!(
        speaker.list_blackholes().await.unwrap().routes,
        before,
        "refusals never modify either route"
    );
    let dead = LeaseGeneration {
        sequence: generation.sequence + 1,
        ..generation
    };
    assert!(
        !speaker
            .renew_lease("other.controller", dead, 60)
            .await
            .unwrap()
    );

    // Independently inspect the released daemon's rich status for renewal.
    #[derive(Clone, PartialEq, prost::Message)]
    struct RpcStatus {
        #[prost(int32, tag = "1")]
        code: i32,
        #[prost(message, repeated, tag = "3")]
        details: Vec<prost_types::Any>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct ErrorInfo {
        #[prost(string, tag = "1")]
        reason: String,
        #[prost(string, tag = "2")]
        domain: String,
    }
    let mut client =
        pb::injection_service_client::InjectionServiceClient::connect(fixture.endpoint.clone())
            .await
            .unwrap();
    let mut request = tonic::Request::new(pb::RenewLeaseRequest {
        owner: "other.controller".into(),
        generation: Some(pb::LeaseGeneration {
            incarnation: dead.incarnation,
            sequence: dead.sequence,
        }),
        lease_seconds: 60,
    });
    let token = std::env::var("PREFIXD_RUSTBGPD_TEST_TOKEN").unwrap();
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let error = client.renew_lease(request).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    let rich = RpcStatus::decode(error.details()).unwrap();
    assert_eq!(rich.code, tonic::Code::FailedPrecondition as i32);
    assert_eq!(rich.details.len(), 1);
    assert_eq!(
        rich.details[0].type_url,
        "type.googleapis.com/google.rpc.ErrorInfo"
    );
    let reason = ErrorInfo::decode(rich.details[0].value.as_slice()).unwrap();
    assert_eq!(
        (reason.domain.as_str(), reason.reason.as_str()),
        ("rustbgpd", "GENERATION_NOT_LIVE")
    );
    assert!(
        speaker
            .renew_lease("other.controller", generation, 60)
            .await
            .unwrap(),
        "failed renewal leaves the live generation usable"
    );
    assert_eq!(speaker.list_blackholes().await.unwrap().routes, before);
    fixture.container.rm().await.unwrap();
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_controller_roundtrip() {
    let fixture = fixture::Speaker::start().await;
    let speaker = fixture.connect().await;
    contract::run_readable_contract(&speaker).await.unwrap();
    let health = speaker.daemon_health().await.unwrap();
    let expected = fixture::release_version();
    assert_eq!(health.version.as_deref(), Some(expected.as_str()));
    assert!(health.ready);
}

/// The local read refuses the whole inventory, never drops the row it cannot represent.
fn assert_unrepresented<T: std::fmt::Debug>(read: prefixd::error::Result<T>) {
    match read {
        Err(prefixd::error::PrefixdError::Internal(message)) => {
            assert_eq!(message, "rustbgpd: unsupported local route attributes")
        }
        other => panic!("expected an unrepresented-attribute refusal, got {other:?}"),
    }
}

/// Forward opaque TLS records. Freeze only the first connection, keeping both
/// sockets open until prefixd closes its end. Later dials work normally.
mod keepalive {
    use super::*;
    use std::time::Duration;
    use tokio::{
        io::{copy, copy_bidirectional, sink},
        net::{TcpListener, TcpStream},
        sync::oneshot,
        task::JoinSet,
        time::timeout,
    };

    struct Proxy {
        endpoint: String,
        freeze: oneshot::Sender<bool>,
        frozen: oneshot::Receiver<()>,
        closed: oneshot::Receiver<()>,
        _tasks: JoinSet<()>,
    }

    impl Proxy {
        async fn start(fixture: &fixture::Speaker) -> Self {
            let target = fixture
                .config
                .endpoint
                .strip_prefix("https://")
                .unwrap()
                .to_owned();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("https://{}", listener.local_addr().unwrap());
            let (freeze, frozen) = oneshot::channel();
            let (report, closed) = oneshot::channel();
            let (ack, stopped) = oneshot::channel();
            let mut tasks = JoinSet::new();
            tasks.spawn(async move {
                let mut links = JoinSet::new();
                let mut first = Some((frozen, ack, report));
                loop {
                    let (mut client, _) = listener.accept().await.unwrap();
                    let mut server = TcpStream::connect(&target).await.unwrap();
                    let control = first.take();
                    links.spawn(async move {
                        if let Some((freeze, ack, report)) = control {
                            let replies_only = tokio::select! {
                                _ = copy_bidirectional(&mut client, &mut server) => return,
                                mode = freeze => mode.unwrap(),
                            };
                            ack.send(()).unwrap();
                            if replies_only {
                                let _ = copy(&mut client, &mut server).await;
                            } else {
                                let _ = copy(&mut client, &mut sink()).await;
                            }
                            let _ = report.send(());
                        } else {
                            let _ = copy_bidirectional(&mut client, &mut server).await;
                        }
                    });
                }
            });
            Self {
                endpoint,
                freeze,
                frozen: stopped,
                closed,
                _tasks: tasks,
            }
        }

        async fn connect(
            &self,
            fixture: &fixture::Speaker,
        ) -> std::sync::Arc<dyn FlowSpecAnnouncer> {
            let mut bgp = fixture_settings(fixture, "keepalive").bgp;
            bgp.rustbgpd = Some(prefixd::config::RustBgpdConfig {
                endpoint: self.endpoint.clone(),
                leased_flowspec: true,
                ..fixture.config.clone()
            });
            prefixd::bgp::speaker_factory(&bgp, Some(5)).await.unwrap()
        }
    }

    #[tokio::test]
    #[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
    async fn idle_tls_loss_preserves_the_shortest_lease() {
        let fixture = fixture::Speaker::start_secure("mtls").await;
        let mut proxy = Proxy::start(&fixture).await;
        let speaker = proxy.connect(&fixture).await;
        // Six idle ping intervals. Even a transparent reconnect fails this check:
        // closure of the original link drops its report sender.
        assert!(
            timeout(Duration::from_secs(3), &mut proxy.closed)
                .await
                .is_err()
        );
        let owner = "prefixd.test.keepalive";
        let leased = rule().with_owner(owner);
        let generation = speaker
            .announce_leased(&leased, 5, authority::auth())
            .await
            .unwrap();
        let leases = speaker.injection_leases().unwrap();
        // The lease was renewed at most one period ago, so two are left.
        let left = Duration::from_secs(5) * 2 / 3;
        proxy.freeze.send(false).unwrap();
        proxy.frozen.await.unwrap();
        timeout(left, async {
            // No RPC drives detection. The first renewal must redial.
            proxy.closed.await.unwrap();
            assert!(leases.renew_lease(owner, generation, 5).await.unwrap());
        })
        .await
        .expect("the idle connection survived or the renewal was too late for the lease");
        let current = leases.observe_lease(owner).await.unwrap().unwrap();
        assert_eq!(current.generation, generation);
        assert!(current.remaining_ms > 0);
        let rows = speaker.reader().unwrap().list_active().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].owner, owner);
        assert_eq!(rows[0].nlri_hash(), leased.nlri_hash());
        fixture.container.rm().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
    async fn lost_tls_add_reply_is_unconfirmed_until_reconciliation_reads_the_rule() {
        use prefixd::{
            db::{MockRepository, RepositoryTrait},
            domain::{
                ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation,
                MitigationIntent, SpeakerTarget, mitigation_rule,
            },
            observability::metrics,
            scheduler::ReconciliationLoop,
        };
        let fixture = fixture::Speaker::start_secure("mtls").await;
        let proxy = Proxy::start(&fixture).await;
        let speaker = proxy.connect(&fixture).await;
        let repo = std::sync::Arc::new(MockRepository::new());
        let mut settings = fixture_settings(&fixture, "keepalive");
        settings.bgp.rustbgpd.as_mut().unwrap().endpoint = proxy.endpoint.clone();
        let binding = repo
            .register_speaker_target(
                &settings.pop,
                &SpeakerTarget::from_config(&settings.bgp).unwrap(),
                false,
            )
            .await
            .unwrap();
        let mut row = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: settings.pop,
                match_criteria: MatchCriteria {
                    dst_prefix: "192.0.2.231/32".into(),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 300,
                reason: "lost response".into(),
                unban_hold_seconds: 0,
            },
            "192.0.2.231".into(),
            AttackVector::UdpFlood,
        );
        row.activate();
        repo.insert_mitigation(&row).await.unwrap();
        let wanted = mitigation_rule(&row).unwrap();
        proxy.freeze.send(true).unwrap();
        proxy.frozen.await.unwrap();
        assert!(
            speaker
                .announce_bounded(&wanted, authority::auth())
                .await
                .is_err()
        );
        let rows = fixture.connect().await.list_active().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].nlri_hash(), wanted.nlri_hash());
        let repairs = metrics::RECONCILIATION_REPAIRS.with_label_values(&["success"]);
        let before = repairs.get();
        ReconciliationLoop::new(repo, speaker.clone(), 30, false, authority::fence())
            .with_speaker_binding(binding)
            .reconcile()
            .await
            .unwrap();
        assert_eq!(repairs.get(), before);
        assert_eq!(
            speaker.reader().unwrap().list_active().await.unwrap().len(),
            1
        );
        fixture.container.rm().await.unwrap();
    }
}

/// A speaker rolled back below the minimum is refused before any intent is read or written.
#[tokio::test]
#[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_startup_refuses_a_release_older_than_the_minimum() {
    let fixture = fixture::Speaker::start_refused_release().await;
    let error = prefixd::bgp::RustBgpdAnnouncer::connect(&fixture.config)
        .await
        .err()
        .expect("prefixd connected to a daemon older than its minimum")
        .to_string();
    assert_eq!(
        error,
        "rustbgpd 0.87.0 is older than the minimum 0.88.0; upgrade the speaker first"
    );
    fixture.container.rm().await.unwrap();
}

#[tokio::test]
#[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_inventory_refuses_unrepresented_attributes_without_mutation() {
    use prefixd::bgp::rustbgpd_pb as pb;

    fn request<T>(body: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(body);
        let token = std::env::var("PREFIXD_RUSTBGPD_TEST_TOKEN").unwrap();
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        request.set_timeout(std::time::Duration::from_secs(5));
        request
    }
    let fixture = fixture::Speaker::start().await;
    let speaker = fixture.connect().await;
    let supported = rule();
    speaker
        .announce(&supported, authority::auth())
        .await
        .unwrap();
    let mut raw =
        pb::injection_service_client::InjectionServiceClient::connect(fixture.endpoint.clone())
            .await
            .unwrap();
    let mut community = vec![0; 20];
    community[1] = 2; // RFC 5701 IPv6 route target, outside prefixd's rule model.
    community[2..18].copy_from_slice(
        &"2001:db8::99"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    community[19] = 7;
    let opaque = pb::AddFlowSpecRequest {
        afi_safi: 3,
        components: vec![pb::FlowSpecComponent {
            r#type: 1,
            prefix: "192.0.2.232/32".into(),
            ..Default::default()
        }],
        actions: vec![pb::FlowSpecAction {
            action: Some(pb::flow_spec_action::Action::TrafficRate(
                pb::FlowSpecTrafficRate { rate: 0.0 },
            )),
        }],
        ipv6_extended_communities: vec![community.clone()],
        ..Default::default()
    };
    raw.add_flow_spec(request(opaque.clone())).await.unwrap();
    let before = fixture.received_flow_spec(3, "0.0.0.0").await;
    assert!(before.received_routes.iter().any(|entry| {
        entry.route.as_ref().unwrap().ipv6_extended_communities == [community.clone()]
    }));
    assert_unrepresented(speaker.list_active().await);
    assert_eq!(fixture.received_flow_spec(3, "0.0.0.0").await, before);
    raw.delete_flow_spec(request(pb::DeleteFlowSpecRequest {
        afi_safi: opaque.afi_safi,
        components: opaque.components.clone(),
        ..Default::default()
    }))
    .await
    .unwrap();
    contract::wait_inventory(&speaker, std::slice::from_ref(&supported))
        .await
        .unwrap();

    // A malformed guarded rule of ours fails closed; another owner's is foreign.
    let owner = "prefixd.scrub.fixture";
    let window = raw
        .issue_mutation_window(request(pb::IssueMutationWindowRequest {
            owner: owner.into(),
            window_seconds: 30,
        }))
        .await
        .unwrap()
        .into_inner()
        .window;
    let guarded = pb::AddFlowSpecRequest {
        ipv6_extended_communities: vec![],
        ..opaque
    };
    raw.add_guarded_flow_spec(request(pb::AddGuardedFlowSpecRequest {
        rule: Some(guarded.clone()),
        lease: Some(pb::InjectionLease {
            owner: owner.into(),
            lease_seconds: 60,
        }),
        window,
        admission_revision: 7,
    }))
    .await
    .unwrap();
    let before = fixture.received_flow_spec(3, "0.0.0.0").await;
    assert!(before.received_routes.iter().any(|entry| {
        let route = entry.route.as_ref().unwrap();
        route.injection_owner == format!("guarded:{owner}") && route.admission_revision == Some(7)
    }));
    match speaker.list_active().await {
        Err(prefixd::error::PrefixdError::Internal(message)) => {
            assert_eq!(
                message,
                "rustbgpd: guarded rule requires a target-IP or VRF redirect action"
            )
        }
        other => panic!("expected a malformed guarded refusal, got {other:?}"),
    }
    // Remaining lease time changes between reads; compare the immutable rule payload.
    let after = fixture.received_flow_spec(3, "0.0.0.0").await;
    for (before, after) in before.received_routes.iter().zip(&after.received_routes) {
        let mut before = before.route.clone().unwrap();
        let mut after = after.route.clone().unwrap();
        before.lease_remaining_ms = None;
        after.lease_remaining_ms = None;
        assert_eq!(before, after);
    }
    assert_eq!(before.received_routes.len(), after.received_routes.len());
    raw.delete_guarded_flow_spec(request(pb::DeleteGuardedFlowSpecRequest {
        afi_safi: guarded.afi_safi,
        components: guarded.components,
        owner: owner.into(),
        admission_revision: 7,
        rd: guarded.rd,
    }))
    .await
    .unwrap();
    contract::wait_inventory(&speaker, std::slice::from_ref(&supported))
        .await
        .unwrap();
    speaker
        .withdraw(&supported, authority::turn())
        .await
        .unwrap();
    fixture.container.rm().await.unwrap();
}

#[tokio::test]
#[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_observes_unbound_interface_neighbor_identity() {
    let version = fixture::release_version();
    let fixture = fixture::Speaker::start_observation_neighbors().await;
    let speaker = fixture.connect().await;
    let interface_name = format!("interface:{}", fixture::UNBOUND_INTERFACE);
    // Repeated real daemon reads retain the unbound neighbor's identity.
    // Its missing interface cannot establish a session.
    for _ in 0..2 {
        let peers = speaker.session_status().await.unwrap();
        assert_eq!(peers.len(), 1, "{peers:?}");
        let peer = &peers[0];
        assert_eq!(peer.name, interface_name);
        assert_eq!(peer.address, interface_name);
        assert!(!peer.state.is_established(), "{peer:?}");
    }
    let health = speaker.daemon_health().await.unwrap();
    assert_eq!(health.version.as_deref(), Some(version.as_str()));
    fixture.container.rm().await.unwrap();
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_source_prefix_components_are_retained_in_both_families() {
    let fixture = fixture::Speaker::start().await;
    let speaker = fixture.connect().await;
    let rules = contract::source_prefix_rules();
    for rule in &rules {
        speaker.announce(rule, authority::auth()).await.unwrap();
    }
    contract::wait_inventory(&speaker, &rules).await.unwrap();
    for family in [3, 4] {
        let mut sources: Vec<_> = fixture
            .received_flow_spec(family, "0.0.0.0")
            .await
            .received_routes
            .into_iter()
            .map(|row| {
                row.route
                    .unwrap()
                    .components
                    .into_iter()
                    .find(|c| c.r#type == 2)
                    .map(|c| {
                        assert_eq!(c.offset, 0);
                        assert!(c.value.is_empty());
                        c.prefix
                    })
            })
            .collect();
        sources.sort();
        let mut expected: Vec<_> = rules
            .iter()
            .filter(|rule| rule.nlri.dst_prefix.contains(':') == (family == 4))
            .map(|rule| rule.nlri.src_prefix.clone())
            .collect();
        expected.sort();
        assert_eq!(sources, expected);
    }
    for (index, rule) in rules.iter().enumerate() {
        speaker.withdraw(rule, authority::turn()).await.unwrap();
        contract::wait_inventory(&speaker, &rules[index + 1..])
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_amplification_components_inject_read_and_delete() {
    let fixture = fixture::Speaker::start().await;
    let speaker = fixture.connect().await;
    let version = fixture::release_version();
    // The daemon's own rendering of the injected components (ADR 028 read-back column).
    let rules = contract::amplification_rules();
    for rule in &rules {
        speaker.announce(rule, authority::auth()).await.unwrap();
    }
    for family in [3, 4] {
        let mut observed: Vec<Vec<(u32, String)>> = fixture
            .received_flow_spec(family, "0.0.0.0")
            .await
            .received_routes
            .into_iter()
            .map(|row| {
                row.route.unwrap().components[1..]
                    .iter()
                    .map(|c| (c.r#type, c.value.clone()))
                    .collect()
            })
            .collect();
        observed.sort();
        println!("rustbgpd {version} family {family} read-back: {observed:?}");
        let protocol = (3, "==17".to_string());
        assert_eq!(
            observed,
            [
                vec![protocol.clone()],
                vec![
                    protocol.clone(),
                    (6, "==11211".into()),
                    (10, ">=1000 & <=65535".into())
                ],
                vec![protocol.clone(), (6, "==53, ==123, ==389".into())],
                vec![protocol, (12, "0x0002/match".into())],
            ]
        );
    }
    for rule in &rules {
        speaker.withdraw(rule, authority::turn()).await.unwrap();
    }
    // The daemon's rendering of injected TCP flags (type 9).
    let rules = contract::tcp_flags_rules();
    for rule in &rules {
        speaker.announce(rule, authority::auth()).await.unwrap();
    }
    for family in [3, 4] {
        let mut observed: Vec<Vec<(u32, String)>> = fixture
            .received_flow_spec(family, "0.0.0.0")
            .await
            .received_routes
            .into_iter()
            .map(|row| {
                row.route
                    .unwrap()
                    .components
                    .iter()
                    .filter(|c| c.r#type > 2)
                    .map(|c| (c.r#type, c.value.clone()))
                    .collect()
            })
            .collect();
        observed.sort();
        println!("rustbgpd {version} family {family} TCP flags read-back: {observed:?}");
        let protocol = (3, "==6".to_string());
        assert_eq!(
            observed,
            [
                vec![protocol.clone()],
                vec![
                    protocol.clone(),
                    (9, "!0x0001/match & !0x0004/match".into())
                ],
                vec![protocol.clone(), (9, "!0x0010/match".into())],
                vec![protocol.clone(), (9, "0x0002/match & !0x0010/match".into())],
                vec![protocol, (9, "0x0012/match".into())],
            ]
        );
    }
    for rule in &rules {
        speaker.withdraw(rule, authority::turn()).await.unwrap();
    }
    // The daemon's rendering of injected ICMP type/code (types 7 and 8).
    let rules = contract::icmp_rules();
    for rule in &rules {
        speaker.announce(rule, authority::auth()).await.unwrap();
    }
    for family in [3, 4] {
        let mut observed: Vec<Vec<(u32, String)>> = fixture
            .received_flow_spec(family, "0.0.0.0")
            .await
            .received_routes
            .into_iter()
            .map(|row| {
                row.route
                    .unwrap()
                    .components
                    .into_iter()
                    .filter(|c| c.r#type > 2)
                    .map(|c| (c.r#type, c.value))
                    .collect()
            })
            .collect();
        let mut expected: Vec<Vec<(u32, String)>> = rules
            .iter()
            .filter(|rule| rule.nlri.dst_prefix.contains(':') == (family == 4))
            .map(|rule| {
                let mut row = vec![(3, format!("=={}", rule.nlri.protocol.unwrap()))];
                if let Some(icmp_type) = rule.nlri.icmp_type {
                    row.push((7, format!("=={icmp_type}")));
                }
                if let Some(icmp_code) = rule.nlri.icmp_code {
                    row.push((8, format!("=={icmp_code}")));
                }
                row
            })
            .collect();
        observed.sort();
        expected.sort();
        println!("rustbgpd {version} family {family} ICMP read-back: {observed:?}");
        assert_eq!(observed, expected);
    }
    for rule in &rules {
        speaker.withdraw(rule, authority::turn()).await.unwrap();
    }
    contract::run_amplification_contract(&speaker)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_blackhole_inject_read_delete_and_restart_loss() {
    use prefixd::bgp::{BlackholeRoute, BlackholeRouteRead};
    let fixture = fixture::Speaker::start().await;
    let speaker = fixture.connect().await;
    let capabilities = (&speaker as &dyn FlowSpecAnnouncer).capabilities();
    assert!(capabilities.blackhole && capabilities.blackhole_lease);
    let blackhole = speaker.blackhole().unwrap();
    let empty = prefixd::bgp::BlackholeInventory::default();
    assert_eq!(blackhole.list_blackholes().await.unwrap(), empty);
    let missing = BlackholeRoute::new(
        "192.0.2.241/32".parse().unwrap(),
        "192.0.2.66".parse().unwrap(),
        vec![(64512 << 16) | 1],
        vec![[64512, 666, 1]],
    )
    .unwrap();
    assert_eq!(
        blackhole.read_blackhole(&missing).await.unwrap(),
        BlackholeRouteRead::Absent
    );
    let route = |prefix: &str, next_hop: &str, extra: u32| {
        BlackholeRoute::new(
            prefix.parse().unwrap(),
            next_hop.parse().unwrap(),
            vec![(64512 << 16) | extra],
            vec![[64512, 666, extra]],
        )
        .unwrap()
    };
    let routes = [
        route("192.0.2.240/32", "192.0.2.66", 1),
        route("2001:db8::240/128", "2001:db8::66", 1),
    ];
    use prefixd::bgp::AddOutcome;
    for expected in &routes {
        assert_eq!(
            blackhole
                .announce_blackhole(expected, authority::auth())
                .await
                .unwrap(),
            AddOutcome::Created
        );
        // A re-add of the held route, as after a controller restart.
        assert_eq!(
            blackhole
                .announce_blackhole(expected, authority::auth())
                .await
                .unwrap(),
            AddOutcome::Unchanged
        );
        // Retained local intent: the exact prefix, next hop and communities.
        assert!(
            blackhole
                .list_blackholes()
                .await
                .unwrap()
                .routes
                .contains(expected)
        );
        assert_eq!(
            blackhole.read_blackhole(expected).await.unwrap(),
            BlackholeRouteRead::Same
        );
        let next_hop = if expected.prefix().addr().is_ipv4() {
            "192.0.2.67"
        } else {
            "2001:db8::67"
        };
        let replaced = route(&expected.prefix().to_string(), next_hop, 2);
        assert_eq!(
            blackhole
                .announce_blackhole(&replaced, authority::auth())
                .await
                .unwrap(),
            AddOutcome::Replaced
        );
        let listed = blackhole.list_blackholes().await.unwrap();
        assert_eq!(
            listed
                .routes
                .iter()
                .filter(|r| r.prefix() == expected.prefix())
                .collect::<Vec<_>>(),
            [&replaced]
        );
        assert_eq!(
            blackhole.read_blackhole(expected).await.unwrap(),
            BlackholeRouteRead::Changed
        );
        assert_eq!(
            blackhole.read_blackhole(&replaced).await.unwrap(),
            BlackholeRouteRead::Same
        );
        blackhole
            .withdraw_blackhole(&expected.prefix(), "", authority::turn())
            .await
            .unwrap();
        assert_eq!(blackhole.list_blackholes().await.unwrap(), empty);
        assert_eq!(
            blackhole.read_blackhole(&replaced).await.unwrap(),
            BlackholeRouteRead::Absent
        );
        // A double withdraw succeeds: allow_missing turns NOT_FOUND into NOT_PRESENT.
        blackhole
            .withdraw_blackhole(&expected.prefix(), "", authority::turn())
            .await
            .unwrap();
    }

    // More routes than one page, so the walk follows the daemon's own tokens.
    let many: Vec<_> = (0..130)
        .map(|host| route(&format!("198.51.100.{host}/32"), "192.0.2.66", 1))
        .collect();
    for route in &many {
        blackhole
            .announce_blackhole(route, authority::auth())
            .await
            .unwrap();
    }
    let listed = blackhole.list_blackholes().await.unwrap();
    assert_eq!(listed.routes.len(), many.len());
    assert!(many.iter().all(|route| listed.routes.contains(route)));
    assert_eq!(
        blackhole.read_blackhole(&many[0]).await.unwrap(),
        BlackholeRouteRead::Same
    );
    assert_eq!(
        blackhole.read_blackhole(&missing).await.unwrap(),
        BlackholeRouteRead::Absent
    );
    for route in &many {
        blackhole
            .withdraw_blackhole(&route.prefix(), "", authority::turn())
            .await
            .unwrap();
    }

    // Injected paths are process-local: a restart loses them, and the read says so.
    for expected in &routes {
        blackhole
            .announce_blackhole(expected, authority::auth())
            .await
            .unwrap();
    }
    // Another tool's local injections are reported as unrecognized, never an error.
    for (prefix, path_id, communities) in [
        ("192.0.2.250", 0, vec![]),
        ("192.0.2.240", 7, vec![prefixd::bgp::BLACKHOLE_COMMUNITY]),
    ] {
        fixture
            .add_raw_path(prefixd::bgp::rustbgpd_pb::AddPathRequest {
                prefix: prefix.into(),
                prefix_length: 32,
                next_hop: "192.0.2.66".into(),
                communities,
                path_id,
                ..Default::default()
            })
            .await;
    }
    let listed = blackhole.list_blackholes().await.unwrap();
    assert_eq!(listed.routes.len(), 2);
    assert!(routes.iter().all(|route| listed.routes.contains(route)));
    let mut foreign: Vec<_> = listed
        .unrecognized
        .iter()
        .map(|row| (row.prefix.to_string(), row.reason))
        .collect();
    foreign.sort();
    assert_eq!(
        foreign,
        [
            ("192.0.2.240/32".to_string(), "nonzero path_id"),
            (
                "192.0.2.250/32".to_string(),
                "missing BLACKHOLE or non-canonical communities"
            ),
        ]
    );
    fixture.container.stop_with_timeout(Some(0)).await.unwrap();
    assert!(blackhole.list_blackholes().await.is_err());
    fixture.container.start().await.unwrap();
    fixture.ready().await;
    assert_eq!(blackhole.list_blackholes().await.unwrap(), empty);
    // A withdrawal the restart overtook completes, and a re-add is a new route.
    for expected in &routes {
        blackhole
            .withdraw_blackhole(&expected.prefix(), "", authority::turn())
            .await
            .unwrap();
        assert_eq!(
            blackhole
                .announce_blackhole(expected, authority::auth())
                .await
                .unwrap(),
            AddOutcome::Created
        );
    }
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn faithful_policing_and_historical_action_withdrawal() {
    let fixture = fixture::Speaker::start().await;
    let speaker = fixture.connect().await;
    contract::run_action_contract(&speaker).await.unwrap();
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn action_drift_reconciles_exactly_once() {
    let fixture = fixture::Speaker::start().await;
    let speaker = std::sync::Arc::new(fixture.connect().await);
    let settings = fixture_settings(&fixture, "action-drift-contract");
    contract::run_action_reconciliation_contract(speaker, &settings.bgp)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_ttl_reconciliation() {
    use prefixd::{
        db::{MockRepository, RepositoryTrait},
        domain::{
            ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
            MitigationStatus,
        },
        scheduler::ReconciliationLoop,
    };
    use std::sync::Arc;

    let fixture = fixture::Speaker::start().await;
    let speaker = Arc::new(fixture.connect().await);
    let repo = Arc::new(MockRepository::new());
    let settings = fixture_settings(&fixture, "live-test");
    let binding = repo
        .register_speaker_target(
            &settings.pop,
            &prefixd::domain::SpeakerTarget::from_config(&settings.bgp).unwrap(),
            false,
        )
        .await
        .unwrap();
    let reconciler =
        ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, authority::fence())
            .with_speaker_binding(binding);
    for (ip, length) in [("192.0.2.232", 32), ("2001:db8::232", 128)] {
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "live-test".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("{ip}/{length}"),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams::default(),
                ttl_seconds: 30,
                reason: "live TTL test".into(),

                unban_hold_seconds: 0,
            },
            ip.into(),
            AttackVector::UdpFlood,
        );
        mitigation.activate();
        mitigation.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        repo.insert_mitigation(&mitigation).await.unwrap();
        let rule = FlowSpecRule::new(
            (&mitigation.match_criteria).into(),
            FlowSpecAction::discard(),
        );
        speaker.announce(&rule, authority::auth()).await.unwrap();
        assert!(
            speaker
                .list_active()
                .await
                .unwrap()
                .iter()
                .any(|r| r.nlri_hash() == rule.nlri_hash())
        );
        reconciler.reconcile().await.unwrap();
        assert_eq!(
            repo.get_mitigation(mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired
        );
        assert!(
            !speaker
                .list_active()
                .await
                .unwrap()
                .iter()
                .any(|r| r.nlri_hash() == rule.nlri_hash())
        );
    }
}

struct PollingSpeaker {
    inner: std::sync::Arc<prefixd::bgp::RustBgpdAnnouncer>,
    inventory_gate: tokio::sync::RwLock<()>,
    observed: tokio::sync::Notify,
}

impl FlowSpecAnnouncer for PollingSpeaker {
    fn backend(&self) -> &'static str {
        "rustbgpd"
    }
    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        Some(self)
    }
    fn peer_observer(&self) -> Option<&dyn PeerObserver> {
        Some(self)
    }
}

#[async_trait::async_trait]
impl FlowSpecWriter for PollingSpeaker {
    fn matches_nlri(
        &self,
        left: &prefixd::domain::FlowSpecNlri,
        right: &prefixd::domain::FlowSpecNlri,
    ) -> prefixd::error::Result<bool> {
        self.inner.matches_nlri(left, right)
    }

    async fn announce(
        &self,
        rule: &FlowSpecRule,
        auth: prefixd::bgp::AddAuth<'_>,
    ) -> prefixd::error::Result<()> {
        self.inner.announce(rule, auth).await
    }
    async fn withdraw(
        &self,
        rule: &FlowSpecRule,
        turn: &prefixd::fence::Turn,
    ) -> prefixd::error::Result<()> {
        self.inner.withdraw(rule, turn).await
    }
}
#[async_trait::async_trait]
impl FlowSpecReader for PollingSpeaker {
    async fn list_active(&self) -> prefixd::error::Result<Vec<FlowSpecRule>> {
        let _gate = self.inventory_gate.read().await;
        self.inner.list_active().await
    }
}
#[async_trait::async_trait]
impl PeerObserver for PollingSpeaker {
    async fn session_status(&self) -> prefixd::error::Result<Vec<prefixd::bgp::PeerStatus>> {
        let result = self.inner.session_status().await;
        self.observed.notify_one();
        result
    }
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_restart_recovers_with_the_same_client_and_desired_state() {
    use prefixd::{
        db::{MockRepository, RepositoryTrait},
        domain::{
            ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
            MitigationStatus,
        },
        observability::metrics,
        scheduler::ReconciliationLoop,
    };
    use std::{sync::Arc, time::Duration};
    let fixture = fixture::Speaker::start().await;
    let speaker = Arc::new(fixture.connect().await);
    let repo = Arc::new(MockRepository::new());
    let settings = fixture_settings(&fixture, "restart-test");
    let binding = repo
        .register_speaker_target(
            &settings.pop,
            &prefixd::domain::SpeakerTarget::from_config(&settings.bgp).unwrap(),
            false,
        )
        .await
        .unwrap();
    let mut desired = Vec::new();
    for (ip, length, action_type, rate_bps) in [
        ("192.0.2.233", 32, ActionType::Discard, None),
        ("2001:db8::233", 128, ActionType::Police, Some(8_000_000)),
    ] {
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: "restart-test".into(),
                match_criteria: MatchCriteria {
                    dst_prefix: format!("{ip}/{length}"),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type,
                action_params: ActionParams {
                    rate_bps,
                    ..Default::default()
                },
                ttl_seconds: 300,
                reason: "restart test".into(),

                unban_hold_seconds: 0,
            },
            ip.into(),
            AttackVector::UdpFlood,
        );
        mitigation.activate();
        repo.insert_mitigation(&mitigation).await.unwrap();
        let rule = FlowSpecRule::new(
            (&mitigation.match_criteria).into(),
            FlowSpecAction {
                dscp: None,
                action_type,
                rate_bps,
            },
        );
        speaker.announce(&rule, authority::auth()).await.unwrap();
        desired.push((mitigation, rule));
    }
    let mut foreign = rule();
    foreign.nlri.dst_prefix = "198.51.100.233/32".into();
    speaker.announce(&foreign, authority::auth()).await.unwrap();
    let observed = Arc::new(PollingSpeaker {
        inner: speaker.clone(),
        inventory_gate: tokio::sync::RwLock::new(()),
        observed: tokio::sync::Notify::new(),
    });
    let interval = Duration::from_secs(3);
    let reconciler = ReconciliationLoop::new(
        repo.clone(),
        observed.clone(),
        interval.as_secs() as u32,
        false,
        authority::fence(),
    )
    .with_speaker_binding(binding.clone());
    let (shutdown, rx) = tokio::sync::broadcast::channel(1);
    let task = tokio::spawn(async move { reconciler.run(rx).await });
    tokio::time::timeout(interval, observed.observed.notified())
        .await
        .unwrap();
    assert_eq!(speaker.list_active().await.unwrap().len(), 3);

    // Hold only the poller while proving lost intent directly through the same channel.
    let gate = observed.inventory_gate.write().await;
    fixture.container.stop_with_timeout(Some(0)).await.unwrap();
    assert!(!matches!(
        tokio::time::timeout(Duration::from_secs(2), speaker.list_active()).await,
        Ok(Ok(_))
    ));
    fixture.container.start().await.unwrap();
    fixture.ready().await;
    assert!(speaker.list_active().await.unwrap().is_empty());
    for (mitigation, _) in &desired {
        assert_eq!(
            repo.get_mitigation(mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Active
        );
    }
    speaker.announce(&foreign, authority::auth()).await.unwrap();
    let before = metrics::RECONCILIATION_REPAIRS
        .with_label_values(&["success"])
        .get();
    drop(gate);
    tokio::time::timeout(interval, async {
        loop {
            let actual = speaker.list_active().await.unwrap();
            if actual.len() == 3 {
                for (_, expected) in &desired {
                    let restored = actual
                        .iter()
                        .find(|r| r.nlri_hash() == expected.nlri_hash())
                        .unwrap();
                    assert_eq!(restored.actions.len(), expected.actions.len());
                    for (actual, wanted) in restored.actions.iter().zip(&expected.actions) {
                        assert_eq!(actual.action_type, wanted.action_type);
                        assert_eq!(actual.rate_bps, wanted.rate_bps);
                    }
                }
                assert!(actual.iter().any(|r| r.nlri_hash() == foreign.nlri_hash()
                    && r.actions.len() == 1
                    && r.actions[0].action_type == foreign.actions[0].action_type
                    && r.actions[0].rate_bps == foreign.actions[0].rate_bps));
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("recovery within one configured interval after readiness");
    tokio::time::timeout(
        interval + Duration::from_secs(1),
        observed.observed.notified(),
    )
    .await
    .unwrap();
    // The following converged poll must not inject or withdraw anything.
    tokio::time::timeout(
        interval + Duration::from_secs(1),
        observed.observed.notified(),
    )
    .await
    .unwrap();
    assert_eq!(
        metrics::RECONCILIATION_REPAIRS
            .with_label_values(&["success"])
            .get(),
        before + 2.0
    );
    assert_eq!(speaker.list_active().await.unwrap().len(), 3);

    metrics::init_metrics(&settings.pop);
    let state = prefixd::AppState::new(
        settings,
        common::test_inventory(),
        common::test_playbooks(),
        repo,
        speaker,
        ".".into(),
    )
    .unwrap()
    .with_speaker_binding(binding)
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, prefixd::api::create_test_router(state))
            .await
            .unwrap()
    });
    let scrape = reqwest::get(format!("http://{address}/metrics"))
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    for metric in [
        "prefixd_reconciliation_runs_total",
        "prefixd_reconciliation_repairs_total",
        "prefixd_lease_readds_total",
    ] {
        for status in ["success", "error"] {
            assert!(
                scrape.contains(&format!("{metric}{{status=\"{status}\"}}")),
                "missing actual status-labelled sample"
            );
        }
    }
    server.abort();
    shutdown.send(()).unwrap();
    task.await.unwrap();
}

const MTLS_ACCEPTED_LOG: &str = "accepted gRPC mTLS client certificate";
const MTLS_ACCEPTANCE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MTLS_ACCEPTANCE_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// Wait until the daemon has logged `required` distinct accepted mTLS client
/// lines. The timeout message includes only the matching acceptance lines that
/// arrived, never the rest of the daemon log.
async fn wait_for_accepted_mtls_clients(
    fixture: &fixture::Speaker,
    required: usize,
) -> (Vec<String>, std::collections::BTreeSet<String>) {
    let deadline = tokio::time::Instant::now() + MTLS_ACCEPTANCE_TIMEOUT;
    loop {
        let logs = fixture.logs().await;
        let accepted: Vec<_> = logs
            .lines()
            .filter(|line| line.contains(MTLS_ACCEPTED_LOG))
            .map(str::to_owned)
            .collect();
        let clients: std::collections::BTreeSet<_> = accepted
            .iter()
            .map(|line| {
                line.split_once(" client=")
                    .and_then(|(_, rest)| rest.split_whitespace().next())
                    .map(str::to_owned)
                    .unwrap_or_else(|| panic!("accepted connection without a client: {line}"))
            })
            .collect();
        if clients.len() >= required {
            return (accepted, clients);
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "timed out after {}s waiting for {required} distinct mTLS client acceptance log lines; \
                 got {} distinct client(s) {clients:?}; arrived lines: {accepted:#?}",
                MTLS_ACCEPTANCE_TIMEOUT.as_secs(),
                clients.len()
            );
        }
        tokio::time::sleep(MTLS_ACCEPTANCE_POLL).await;
    }
}

/// One handshake to the fixture's mTLS listener from a valid client that
/// offers only TLS 1.2.
async fn tls12_only_handshake(config: &prefixd::config::RustBgpdConfig) -> std::io::Result<()> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(config.ca_cert_path.as_ref().unwrap()).unwrap()
    {
        roots.add(certificate.unwrap()).unwrap();
    }
    let chain = CertificateDer::pem_file_iter(config.client_cert_path.as_ref().unwrap())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(config.client_key_path.as_ref().unwrap()).unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots)
    .with_client_auth_cert(chain, key)
    .unwrap();
    let address = config.endpoint.strip_prefix("https://").unwrap();
    let tcp = tokio::net::TcpStream::connect(address).await?;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls))
            .connect(ServerName::try_from("localhost").unwrap(), tcp),
    )
    .await
    .expect("bounded TLS 1.2 handshake")
    .map(drop)
}

async fn secure_controller_lifecycle(transport: &str) {
    use prefixd::bgp::RustBgpdAnnouncer;
    let fixture = fixture::Speaker::start_secure(transport).await;
    let speaker = fixture.connect().await;
    let mut rule = rule();
    for prefix in ["192.0.2.235/32", "2001:db8::235/128"] {
        rule.nlri.dst_prefix = prefix.into();
        speaker.announce(&rule, authority::auth()).await.unwrap();
        assert!(
            speaker
                .list_active()
                .await
                .unwrap()
                .iter()
                .any(|active| active.nlri_hash() == rule.nlri_hash())
        );
        speaker.withdraw(&rule, authority::turn()).await.unwrap();
    }
    if transport == "uds" {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let socket = fixture.config.unix_socket_path().unwrap().unwrap();
        let before = std::fs::metadata(&socket).unwrap();
        assert_eq!(before.mode() & 0o777, 0o600);
        eprintln!(
            "owner socket authenticated: uid={}, socket_mode={:o}",
            before.uid(),
            before.mode() & 0o777
        );
        assert_eq!(before.uid(), rustix::process::geteuid().as_raw());
        assert_eq!(
            std::fs::metadata(socket.parent().unwrap()).unwrap().mode() & 0o777,
            0o700
        );
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert!(RustBgpdAnnouncer::connect(&fixture.config).await.is_err());
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        fixture.container.stop_with_timeout(Some(0)).await.unwrap();
        fixture.container.start().await.unwrap();
        fixture.ready().await;
        assert_eq!(std::fs::metadata(&socket).unwrap().mode() & 0o777, 0o600);
        eprintln!(
            "owner socket recreated: before_inode={}, after_inode={}",
            before.ino(),
            std::fs::metadata(&socket).unwrap().ino()
        );
        speaker.announce(&rule, authority::auth()).await.unwrap();
        speaker.withdraw(&rule, authority::turn()).await.unwrap();
    } else {
        for invalid in ["missing", "wrong-ca", "wrong-client"] {
            let mut config = fixture.config.clone();
            match invalid {
                "missing" => {
                    config.client_cert_path = None;
                    config.client_key_path = None;
                    config.bearer_token_env = "PREFIXD_RUSTBGPD_TEST_TOKEN".into();
                }
                "wrong-ca" => {
                    config.ca_cert_path = Some(
                        concat!(
                            env!("CARGO_MANIFEST_DIR"),
                            "/src/bgp/testdata/server-cert.pem"
                        )
                        .into(),
                    )
                }
                "wrong-client" => {
                    config.client_cert_path = Some(
                        concat!(
                            env!("CARGO_MANIFEST_DIR"),
                            "/src/bgp/testdata/server-cert.pem"
                        )
                        .into(),
                    );
                    config.client_key_path = Some(
                        concat!(
                            env!("CARGO_MANIFEST_DIR"),
                            "/src/bgp/testdata/server-key.pem"
                        )
                        .into(),
                    );
                }
                _ => unreachable!(),
            }
            if let Ok(client) = RustBgpdAnnouncer::connect(&config).await {
                assert!(client.announce(&rule, authority::auth()).await.is_err());
            }
        }
        // The daemon serves TLS 1.3 only and logs the group each accepted
        // client negotiated. Wait for both the readiness connection and this
        // test's controller to be logged.
        let (accepted, clients) = wait_for_accepted_mtls_clients(&fixture, 2).await;
        eprintln!("accepted prefixd TLS clients: {accepted:#?}");
        assert!(clients.len() >= 2, "{clients:?}\n{accepted:#?}");
        for line in &accepted {
            assert!(
                line.contains("key_exchange_group=\"X25519MLKEM768\""),
                "{line}"
            );
        }
        let tls12 = tls12_only_handshake(&fixture.config).await;
        eprintln!("TLS 1.2-only client: {tls12:?}");
        // The listener refuses the ClientHello itself, not the connection or a
        // credential.
        let error = tls12.expect_err("the listener refuses TLS 1.2");
        assert_eq!(
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>()),
            Some(&rustls::Error::AlertReceived(
                rustls::AlertDescription::ProtocolVersion
            )),
            "{error:?}"
        );
        fixture.assert_partial_tls_rejected().await;
    }
    assert!(speaker.list_active().await.unwrap().is_empty());
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_owner_socket_lifecycle_and_recreation() {
    secure_controller_lifecycle("uds").await;
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_native_mtls_lifecycle_and_rejected_credentials() {
    secure_controller_lifecycle("mtls").await;
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_blackhole_enforced_lifecycle_restart_repair_and_expiry() {
    use prefixd::{
        config::{Customer, Inventory},
        db::{MockRepository, RepositoryTrait},
        domain::{ActionParams, ActionType, MatchCriteria, MitigationIntent, MitigationStatus},
        scheduler::ReconciliationLoop,
    };
    use std::sync::Arc;

    let fixture = fixture::Speaker::start().await;
    let speaker = Arc::new(fixture.connect().await);
    let repo = Arc::new(MockRepository::new());
    let mut settings = fixture_settings(&fixture, "blackhole-live");
    settings.blackhole = prefixd::config::BlackholeConfig {
        enabled: true,
        next_hop_ipv4: Some("192.0.2.66".parse().unwrap()),
        next_hop_ipv6: Some("2001:db8::66".parse().unwrap()),
        communities: vec!["64512:1".into()],
        ..Default::default()
    };
    let binding = repo
        .register_speaker_target(
            &settings.pop,
            &prefixd::domain::SpeakerTarget::from_config(&settings.bgp).unwrap(),
            false,
        )
        .await
        .unwrap();
    repo.insert_safelist("198.18.0.0/15", "config", None)
        .await
        .unwrap();
    prefixd::guardrails::check_blackhole_startup(&settings, speaker.as_ref(), repo.as_ref())
        .await
        .unwrap();
    let inventory = Inventory::new(vec![Customer {
        customer_id: "blackhole-live".into(),
        name: "Blackhole live test".into(),
        prefixes: vec!["192.0.2.0/24".into(), "2001:db8::/48".into()],
        services: vec![],
    }]);
    let routes = || async {
        speaker
            .blackhole()
            .unwrap()
            .list_blackholes()
            .await
            .unwrap()
            .routes
    };
    let mut admitted = Vec::new();
    for prefix in ["192.0.2.241/32", "2001:db8::241/128"] {
        let admission = prefixd::guardrails::admit_blackhole(
            repo.as_ref(),
            &settings,
            &inventory,
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: settings.pop.clone(),
                match_criteria: MatchCriteria {
                    dst_prefix: prefix.into(),
                    ..Default::default()
                },
                action_type: ActionType::Blackhole,
                action_params: ActionParams::default(),
                ttl_seconds: 600,
                reason: "live blackhole lifecycle".into(),

                unban_hold_seconds: 0,
            },
            prefixd::domain::AttackVector::Unknown,
            None,
            &prefixd::observability::CreationActor::Operator("admin".into()),
            speaker.as_ref(),
            Some(&binding),
            None,
            &prefixd::clock::SystemClock,
            authority::turn(),
        )
        .await
        .unwrap();
        assert!(!admission.unconfirmed);
        // Retained local intent holds exactly the frozen route.
        let frozen = prefixd::domain::blackhole_rule(&admission.mitigation)
            .unwrap()
            .route()
            .unwrap();
        assert!(routes().await.contains(&frozen));
        admitted.push((admission.mitigation, frozen));
    }
    assert_eq!(routes().await.len(), 2);

    // A daemon restart loses local intent; reconciliation re-adds the frozen routes.
    fixture.container.stop_with_timeout(Some(0)).await.unwrap();
    fixture.container.start().await.unwrap();
    fixture.ready().await;
    assert!(routes().await.is_empty());
    let reconciler =
        ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, authority::fence())
            .with_speaker_binding(binding);
    reconciler.reconcile().await.unwrap();
    let restored = routes().await;
    assert_eq!(restored.len(), 2);
    for (_, frozen) in &admitted {
        assert!(restored.contains(frozen));
    }

    // TTL expiry withdraws through the immutable withdrawal path.
    for (mitigation, _) in &admitted {
        let mut expired = repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        expired.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        repo.update_mitigation(&expired).await.unwrap();
    }
    reconciler.reconcile().await.unwrap();
    assert!(routes().await.is_empty());
    for (mitigation, _) in &admitted {
        assert_eq!(
            repo.get_mitigation(mitigation.mitigation_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            MitigationStatus::Expired
        );
    }
    assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
}

/// Lease length for the released-daemon lease tests: short, so expiry is quick.
const TEST_LEASE_SECONDS: u32 = 10;

struct LeasedHarness {
    fixture: fixture::Speaker,
    speaker: std::sync::Arc<prefixd::bgp::RustBgpdAnnouncer>,
    repo: std::sync::Arc<prefixd::db::MockRepository>,
    settings: prefixd::config::Settings,
    binding: prefixd::domain::VerifiedSpeakerBinding,
}

impl LeasedHarness {
    async fn start() -> Self {
        use prefixd::db::RepositoryTrait;
        let fixture = fixture::Speaker::start().await;
        let speaker = std::sync::Arc::new(fixture.connect().await);
        let repo = std::sync::Arc::new(prefixd::db::MockRepository::new());
        let mut settings = fixture_settings(&fixture, "leased-live");
        settings.blackhole = leased_config();
        let binding = repo
            .register_speaker_target(
                &settings.pop,
                &prefixd::domain::SpeakerTarget::from_config(&settings.bgp).unwrap(),
                false,
            )
            .await
            .unwrap();
        repo.insert_safelist("198.18.0.0/15", "config", None)
            .await
            .unwrap();
        Self {
            fixture,
            speaker,
            repo,
            settings,
            binding,
        }
    }

    /// What a controller does at startup: probe, adopt, refuse collisions and
    /// seed the renewal bound from the guardrail snapshot, as main.rs does.
    /// Tests drive renewal with `renew_once` instead of the spawned loop.
    async fn controller(&self) -> std::sync::Arc<prefixd::domain::LeaseKeeper> {
        let keeper = std::sync::Arc::new(prefixd::domain::LeaseKeeper::new(
            self.binding.owner(),
            TEST_LEASE_SECONDS,
        ));
        keeper.recover(self.speaker.as_ref()).await.unwrap();
        prefixd::guardrails::check_blackhole_startup(
            &self.settings,
            self.speaker.as_ref(),
            self.repo.as_ref(),
        )
        .await
        .unwrap();
        let rows = prefixd::guardrails::check_lease_startup_snapshot(
            &self.settings,
            self.speaker.as_ref(),
            self.repo.as_ref(),
            &self.binding.owner(),
        )
        .await
        .unwrap();
        keeper.seed_from_active_rows(&rows);
        keeper
    }

    fn reconciler(
        &self,
        keeper: &std::sync::Arc<prefixd::domain::LeaseKeeper>,
    ) -> prefixd::scheduler::ReconciliationLoop {
        prefixd::scheduler::ReconciliationLoop::new(
            self.repo.clone(),
            self.speaker.clone(),
            30,
            false,
            authority::fence(),
        )
        .with_speaker_binding(self.binding.clone())
        .with_lease(keeper.clone())
    }

    /// Our retained rows: (prefix, owner, generation, remaining ms).
    async fn ours(&self) -> Vec<(String, String, (u64, u64), u32)> {
        let owner = self.binding.owner();
        let mut rows: Vec<_> = self
            .fixture
            .raw_local_routes()
            .await
            .into_iter()
            .filter(|route| route.injection_owner == owner)
            .map(|route| {
                let generation = route.lease_generation.unwrap();
                (
                    format!("{}/{}", route.prefix, route.prefix_length),
                    route.injection_owner,
                    (generation.incarnation, generation.sequence),
                    route.lease_remaining_ms.unwrap(),
                )
            })
            .collect();
        rows.sort();
        rows
    }
}

/// Successful (lease re-adds, repairs) so far in this process.
fn readds_and_repairs() -> (f64, f64) {
    use prefixd::observability::metrics;
    let success = ["success"];
    (
        metrics::LEASE_READDS.with_label_values(&success).get(),
        metrics::RECONCILIATION_REPAIRS
            .with_label_values(&success)
            .get(),
    )
}

fn leased_config() -> prefixd::config::BlackholeConfig {
    prefixd::config::BlackholeConfig {
        enabled: true,
        next_hop_ipv4: Some("192.0.2.66".parse().unwrap()),
        next_hop_ipv6: Some("2001:db8::66".parse().unwrap()),
        communities: vec!["64512:1".into()],
        leased: true,
        lease_seconds: TEST_LEASE_SECONDS,
        ..Default::default()
    }
}

/// Leased add and renewal; a prefixd restart within the lease adopts the live
/// generation with no duplicate state; a prefixd stop past the lease lets the
/// daemon expire the routes without any recorded withdrawal, and the restart
/// re-adds the still-active intent; a rustbgpd restart refuses the renewal and
/// the re-add adopts the new generation. Other owners' and unowned rows stay.
#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_leased_blackhole_renewal_restart_and_expiry() {
    use prefixd::{
        bgp::InjectionLeases,
        config::{Customer, Inventory},
        db::RepositoryTrait,
        domain::{ActionParams, ActionType, MatchCriteria, MitigationIntent, MitigationStatus},
    };
    use std::time::Duration;
    let harness = LeasedHarness::start().await;
    let owner = harness.binding.owner();
    let inventory = Inventory::new(vec![Customer {
        customer_id: "leased-live".into(),
        name: "Leased live test".into(),
        prefixes: vec!["192.0.2.0/24".into(), "2001:db8::/48".into()],
        services: vec![],
    }]);

    // Another controller's leased row and an unowned row: never modified.
    let foreign_path = |prefix: &str| prefixd::bgp::rustbgpd_pb::AddPathRequest {
        prefix: prefix.into(),
        prefix_length: 32,
        next_hop: "192.0.2.66".into(),
        communities: vec![prefixd::bgp::BLACKHOLE_COMMUNITY],
        ..Default::default()
    };
    let seed_foreign = || async {
        harness
            .fixture
            .add_raw_leased_path(foreign_path("192.0.2.250"), "other.controller", 3600)
            .await;
        harness
            .fixture
            .add_raw_path(foreign_path("192.0.2.251"))
            .await;
    };
    let foreign_rows = || async {
        let mut rows: Vec<_> = harness
            .fixture
            .raw_local_routes()
            .await
            .into_iter()
            .filter(|route| route.prefix.starts_with("192.0.2.25"))
            .map(|route| (route.prefix, route.injection_owner))
            .collect();
        rows.sort();
        rows
    };
    let expected_foreign = vec![
        ("192.0.2.250".to_string(), "other.controller".to_string()),
        ("192.0.2.251".to_string(), String::new()),
    ];
    seed_foreign().await;

    // Leased add, then renew.
    let keeper = harness.controller().await;
    assert!(
        (harness.speaker.as_ref() as &dyn FlowSpecAnnouncer)
            .capabilities()
            .blackhole_lease
    );
    let mut admitted = Vec::new();
    for prefix in ["192.0.2.241/32", "2001:db8::241/128"] {
        let admission = prefixd::guardrails::admit_blackhole(
            harness.repo.as_ref(),
            &harness.settings,
            &inventory,
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: harness.settings.pop.clone(),
                match_criteria: MatchCriteria {
                    dst_prefix: prefix.into(),
                    ..Default::default()
                },
                action_type: ActionType::Blackhole,
                action_params: ActionParams::default(),
                ttl_seconds: 600,
                reason: "live leased blackhole".into(),

                unban_hold_seconds: 0,
            },
            prefixd::domain::AttackVector::Unknown,
            None,
            &prefixd::observability::CreationActor::Operator("admin".into()),
            harness.speaker.as_ref(),
            Some(&harness.binding),
            Some(&keeper),
            &prefixd::clock::SystemClock,
            authority::turn(),
        )
        .await
        .unwrap();
        assert!(!admission.unconfirmed);
        let rule = prefixd::domain::blackhole_rule(&admission.mitigation).unwrap();
        assert_eq!(rule.owner, owner);
        admitted.push(admission.mitigation);
    }
    let generation = keeper.generation().expect("adopted from the first add");
    let rows = harness.ours().await;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|row| row.2 == (generation.incarnation, generation.sequence))
    );
    keeper.renew_once(harness.speaker.as_ref()).await;
    let health = keeper.health();
    assert_eq!(health.state, prefixd::domain::LeaseState::Live);
    assert_eq!(health.last_renewal_result, Some("success"));
    // The renewal reset the deadline to now + lease_seconds.
    assert!(
        harness
            .ours()
            .await
            .iter()
            .all(|row| row.3 > (TEST_LEASE_SECONDS - 2) * 1000)
    );
    let reconciler = harness.reconciler(&keeper);
    keeper.take_readd();
    reconciler.reconcile().await.unwrap();
    assert_eq!(foreign_rows().await, expected_foreign);

    let raw_ms = harness.ours().await[0].3;
    let sample = harness
        .speaker
        .observe_lease(&owner)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sample.generation, generation);
    assert!(sample.remaining_ms <= raw_ms);
    assert!(sample.remaining_ms < TEST_LEASE_SECONDS * 1000);

    // A different local configuration must not reset the speaker's countdown.
    let changed = prefixd::domain::LeaseKeeper::new(owner.clone(), 60);
    changed.recover(harness.speaker.as_ref()).await.unwrap();
    let adopted = changed.health();
    assert_eq!(adopted.generation, Some(generation));
    assert_eq!(adopted.state, prefixd::domain::LeaseState::Live);
    assert!(adopted.remaining_seconds.unwrap() <= u64::from(TEST_LEASE_SECONDS));

    // prefixd restarts within the lease: the probe recovers the live generation,
    // and the startup re-add joins it with no duplicate state.
    let restarted = harness.controller().await;
    assert_eq!(restarted.generation(), Some(generation));
    let before = harness.ours().await;
    let (readds, repairs) = readds_and_repairs();
    harness.reconciler(&restarted).reconcile().await.unwrap();
    assert_eq!(
        readds_and_repairs(),
        (readds + 2.0, repairs),
        "a plain controller restart repairs nothing"
    );
    assert!(
        !restarted.take_readd(),
        "joining the live lease is not a loss"
    );
    assert_eq!(restarted.generation(), Some(generation));
    let after = harness.ours().await;
    assert_eq!(
        after.iter().map(|row| (&row.0, &row.2)).collect::<Vec<_>>(),
        before
            .iter()
            .map(|row| (&row.0, &row.2))
            .collect::<Vec<_>>()
    );

    // prefixd stops past the lease: the daemon expires the owner's routes.
    tokio::time::sleep(Duration::from_secs(u64::from(TEST_LEASE_SECONDS) + 3)).await;
    assert!(
        harness.ours().await.is_empty(),
        "lease expiry removed the routes"
    );
    assert_eq!(foreign_rows().await, expected_foreign);
    // Expiry is not a prefixd withdrawal: the intent stays active and unaudited.
    assert!(
        harness
            .repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .is_empty()
    );
    for mitigation in &admitted {
        let stored = harness
            .repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.status, MitigationStatus::Active);
    }
    let audit = harness
        .repo
        .list_audit(&prefixd::db::ListParams {
            limit: 1000,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        !audit
            .iter()
            .any(|entry| entry.action == "withdraw" || entry.action == "expire")
    );
    // The restart re-adds the still-active intent under a new generation.
    let returned = harness.controller().await;
    assert_eq!(
        returned.generation(),
        None,
        "an expired lease is not adopted"
    );
    let (readds, repairs) = readds_and_repairs();
    harness.reconciler(&returned).reconcile().await.unwrap();
    assert_eq!(
        readds_and_repairs(),
        (readds, repairs + 2.0),
        "lapsed intent is repaired"
    );
    let readded = returned.generation().unwrap();
    assert_ne!(readded, generation);
    assert_eq!(harness.ours().await.len(), 2);

    // Let a stopped observer's one-second proof window end while the
    // ten-second speaker lease is live. Read the raw upper bound first.
    let observer = prefixd::domain::LeaseKeeper::new(owner.clone(), 1);
    observer.recover(harness.speaker.as_ref()).await.unwrap();
    observer.seed_from_active_rows(&[]);
    let due = tokio::time::Instant::now() + Duration::from_secs(1);
    tokio::time::sleep_until(due).await;
    assert!(observer.health().renewal_stopped.is_some());
    let raw_ms = harness.ours().await[0].3;
    observer.confirm_lapse(harness.speaker.as_ref()).await;
    let confirmed = observer.health();
    assert_eq!(confirmed.generation, Some(readded));
    assert_eq!(confirmed.state, prefixd::domain::LeaseState::Live);
    assert!(confirmed.remaining_seconds.unwrap() <= u64::from(raw_ms.div_ceil(1000)));
    assert!(confirmed.renewal_stopped.is_some());

    // rustbgpd restarts: liveness invalidates the lease before another renewal.
    harness
        .fixture
        .container
        .stop_with_timeout(Some(0))
        .await
        .unwrap();
    harness.fixture.container.start().await.unwrap();
    harness.fixture.ready().await;
    assert!(harness.ours().await.is_empty());
    let previous_renewal = returned.health().last_renewal_at;
    returned.probe_restart(harness.speaker.as_ref()).await;
    assert_eq!(returned.health().last_renewal_at, previous_renewal);
    assert_eq!(returned.generation(), None);
    assert!(
        !harness
            .speaker
            .injection_leases()
            .unwrap()
            .renew_lease(&owner, readded, TEST_LEASE_SECONDS)
            .await
            .unwrap(),
        "the old generation remains non-renewable after early detection"
    );
    assert_eq!(
        returned.health().state,
        prefixd::domain::LeaseState::EstimateLapsed
    );
    returned.confirm_lapse(harness.speaker.as_ref()).await;
    assert_eq!(
        returned.health().state,
        prefixd::domain::LeaseState::Expired
    );
    assert_eq!(returned.health().remaining_seconds, Some(0));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), returned.readd_requested())
            .await
            .is_ok()
    );
    let reconciler = harness.reconciler(&returned);
    let (readds, repairs) = readds_and_repairs();
    reconciler.reconcile().await.unwrap();
    assert_eq!(
        readds_and_repairs(),
        (readds, repairs + 2.0),
        "a speaker restart loses the routes"
    );
    let after_restart = returned.generation().unwrap();
    assert_ne!(after_restart.incarnation, readded.incarnation);
    let rows = harness.ours().await;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|row| row.2 == (after_restart.incarnation, after_restart.sequence))
    );
    returned.renew_once(harness.speaker.as_ref()).await;
    assert_eq!(returned.health().state, prefixd::domain::LeaseState::Live);

    // Withdrawal deletes under the recorded owner.
    for mitigation in &admitted {
        let current = harness
            .repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        let request = prefixd::domain::request_withdrawal(
            harness.repo.as_ref(),
            &current,
            false,
            "operator",
            "alice",
            "attack over".into(),
            true,
            Some(&harness.binding),
        )
        .await
        .unwrap();
        prefixd::domain::execute_withdrawal(
            harness.repo.as_ref(),
            harness.speaker.as_ref(),
            false,
            &request,
            Some(&harness.binding),
            prefixd::bgp::RetryPolicy::Durable,
            authority::turn(),
        )
        .await
        .unwrap();
    }
    assert!(harness.ours().await.is_empty());
}

/// Leased FlowSpec on the released daemon: rules join the same owner lease and
/// generation as blackholes; a prefixd restart within the lease adopts it with
/// no duplicate state; a prefixd stop past the lease lets the daemon expire
/// the rules without any recorded withdrawal, and the restart re-adds them; a
/// rustbgpd restart changes liveness incarnation and the re-add adopts the new
/// generation before another renewal. Another owner's rule and an unowned
/// rule stay untouched.
#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_leased_flowspec_renewal_restart_and_expiry() {
    use prefixd::{
        db::RepositoryTrait,
        domain::{
            ActionParams, ActionType, AttackVector, MatchCriteria, Mitigation, MitigationIntent,
            MitigationStatus,
        },
    };
    use std::time::Duration;
    let mut harness = LeasedHarness::start().await;
    harness
        .settings
        .bgp
        .rustbgpd
        .as_mut()
        .unwrap()
        .leased_flowspec = true;
    let owner = harness.binding.owner();
    let row = |prefix: &str| {
        let mut mitigation = Mitigation::from_intent(
            MitigationIntent {
                event_id: uuid::Uuid::new_v4(),
                customer_id: None,
                service_id: None,
                pop: harness.settings.pop.clone(),
                match_criteria: MatchCriteria {
                    dst_prefix: prefix.into(),
                    protocol: Some(17),
                    dst_ports: vec![53],
                    ..Default::default()
                },
                action_type: ActionType::Discard,
                action_params: ActionParams {
                    injection_owner: owner.clone(),
                    ..Default::default()
                },
                ttl_seconds: 600,
                reason: "live leased FlowSpec".into(),

                unban_hold_seconds: 0,
            },
            prefix.split('/').next().unwrap().into(),
            AttackVector::UdpFlood,
        );
        mitigation.activate();
        mitigation.origin_mode = Some(prefixd::config::OperationMode::Enforced);
        mitigation
    };
    let desired = [row("192.0.2.245/32"), row("2001:db8::245/128")];
    for mitigation in &desired {
        harness.repo.insert_mitigation(mitigation).await.unwrap();
    }
    // Another controller's leased rule and an unowned rule: never modified.
    let other = |prefix: &str| {
        FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: prefix.into(),
                protocol: Some(6),
                dst_ports: vec![80],
                ..Default::default()
            },
            FlowSpecAction::discard(),
        )
    };
    let seed_foreign = || async {
        harness
            .speaker
            .announce_leased(
                &other("192.0.2.250/32").with_owner("other.controller"),
                3600,
                authority::auth(),
            )
            .await
            .unwrap();
        harness
            .speaker
            .announce(&other("192.0.2.251/32"), authority::auth())
            .await
            .unwrap();
    };
    seed_foreign().await;
    let rows = |owner: String| {
        let fixture = &harness.fixture;
        async move {
            let mut rows = Vec::new();
            for family in [3, 4] {
                for row in fixture
                    .received_flow_spec(family, "0.0.0.0")
                    .await
                    .received_routes
                {
                    let route = row.route.unwrap();
                    if route.injection_owner == owner {
                        let generation = route.lease_generation.unwrap();
                        rows.push((
                            route.components[0].prefix.clone(),
                            (generation.incarnation, generation.sequence),
                            route.lease_remaining_ms.unwrap(),
                        ));
                    }
                }
            }
            rows.sort();
            rows
        }
    };
    let foreign = || async {
        let mut rules: Vec<_> = harness
            .speaker
            .list_active()
            .await
            .unwrap()
            .into_iter()
            .filter(|rule| rule.nlri.dst_prefix.starts_with("192.0.2.25"))
            .map(|rule| (rule.nlri.dst_prefix, rule.owner))
            .collect();
        rules.sort();
        rules
    };
    let expected_foreign = vec![
        ("192.0.2.250/32".to_string(), "other.controller".to_string()),
        ("192.0.2.251/32".to_string(), String::new()),
    ];

    // Startup re-adds the leased intent under the controller's lease, then renews.
    let keeper = harness.controller().await;
    harness.reconciler(&keeper).reconcile().await.unwrap();
    let generation = keeper.generation().expect("adopted from the first add");
    let ours = rows(owner.clone()).await;
    assert_eq!(ours.len(), 2);
    assert!(
        ours.iter()
            .all(|row| row.1 == (generation.incarnation, generation.sequence))
    );
    keeper.renew_once(harness.speaker.as_ref()).await;
    assert_eq!(keeper.health().last_renewal_result, Some("success"));
    assert_eq!(foreign().await, expected_foreign);

    // prefixd restarts within the lease: same generation, no duplicate state.
    let restarted = harness.controller().await;
    assert_eq!(restarted.generation(), Some(generation));
    let (readds, repairs) = readds_and_repairs();
    harness.reconciler(&restarted).reconcile().await.unwrap();
    assert_eq!(
        readds_and_repairs(),
        (readds + 2.0, repairs),
        "a plain controller restart repairs nothing"
    );
    assert!(!restarted.take_readd());
    assert_eq!(restarted.generation(), Some(generation));
    assert_eq!(rows(owner.clone()).await.len(), 2);
    assert_eq!(harness.speaker.list_active().await.unwrap().len(), 4);

    // prefixd stops past the lease: the daemon expires the owner's rules only.
    tokio::time::sleep(Duration::from_secs(u64::from(TEST_LEASE_SECONDS) + 3)).await;
    assert!(
        rows(owner.clone()).await.is_empty(),
        "lease expiry removed the rules"
    );
    assert_eq!(foreign().await, expected_foreign);
    assert!(
        harness
            .repo
            .pending_withdrawals(None)
            .await
            .unwrap()
            .is_empty()
    );
    for mitigation in &desired {
        let stored = harness
            .repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.status, MitigationStatus::Active);
    }
    let returned = harness.controller().await;
    assert_eq!(returned.generation(), None);
    let (readds, repairs) = readds_and_repairs();
    harness.reconciler(&returned).reconcile().await.unwrap();
    assert_eq!(
        readds_and_repairs(),
        (readds, repairs + 2.0),
        "lapsed intent is repaired"
    );
    let readded = returned.generation().unwrap();
    assert_ne!(readded, generation);
    assert_eq!(rows(owner.clone()).await.len(), 2);

    // rustbgpd restarts: liveness invalidates the lease before another renewal.
    harness
        .fixture
        .container
        .stop_with_timeout(Some(0))
        .await
        .unwrap();
    harness.fixture.container.start().await.unwrap();
    harness.fixture.ready().await;
    let previous_renewal = returned.health().last_renewal_at;
    returned.probe_restart(harness.speaker.as_ref()).await;
    assert_eq!(returned.health().last_renewal_at, previous_renewal);
    assert_eq!(returned.generation(), None);
    assert!(
        !harness
            .speaker
            .injection_leases()
            .unwrap()
            .renew_lease(&owner, readded, TEST_LEASE_SECONDS)
            .await
            .unwrap(),
        "the old generation remains non-renewable after early detection"
    );
    let (readds, repairs) = readds_and_repairs();
    harness.reconciler(&returned).reconcile().await.unwrap();
    assert_eq!(
        readds_and_repairs(),
        (readds, repairs + 2.0),
        "a speaker restart loses the rules"
    );
    let after_restart = returned.generation().unwrap();
    assert_ne!(after_restart.incarnation, readded.incarnation);
    let ours = rows(owner.clone()).await;
    assert_eq!(ours.len(), 2);
    assert!(
        ours.iter()
            .all(|row| row.1 == (after_restart.incarnation, after_restart.sequence))
    );

    // Withdrawal deletes under the recorded owner.
    for mitigation in &desired {
        let current = harness
            .repo
            .get_mitigation(mitigation.mitigation_id)
            .await
            .unwrap()
            .unwrap();
        let request = prefixd::domain::request_withdrawal(
            harness.repo.as_ref(),
            &current,
            false,
            "operator",
            "alice",
            "attack over".into(),
            true,
            Some(&harness.binding),
        )
        .await
        .unwrap();
        assert_eq!(request.flowspec_rule().unwrap().owner, owner);
        prefixd::domain::execute_withdrawal(
            harness.repo.as_ref(),
            harness.speaker.as_ref(),
            false,
            &request,
            Some(&harness.binding),
            prefixd::bgp::RetryPolicy::Durable,
            authority::turn(),
        )
        .await
        .unwrap();
    }
    assert!(rows(owner).await.is_empty());
}

#[path = "common/destination_lifecycle.rs"]
mod destination_lifecycle;

#[path = "common/destination_upgrade.rs"]
mod destination_upgrade;

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn destination_port_repeats_survive_upgrade() {
    let fixture = fixture::Speaker::start().await;
    destination_upgrade::run(
        fixture_settings(&fixture, "destination-upgrade").bgp,
        std::sync::Arc::new(fixture.connect().await),
    )
    .await;
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn manual_destination_cidrs_survive_restart_then_withdraw_and_expire_exactly() {
    let fixture = fixture::Speaker::start().await;
    let speaker = std::sync::Arc::new(fixture.connect().await);
    let harness = destination_lifecycle::Harness::start(
        fixture_settings(&fixture, "destination-cidr").bgp,
        speaker.clone(),
    )
    .await;
    fixture.container.stop_with_timeout(Some(0)).await.unwrap();
    fixture.container.start().await.unwrap();
    fixture.ready().await;
    contract::wait_inventory(speaker.as_ref(), &[])
        .await
        .unwrap();
    harness.repair().await;
    harness.finish().await;
}

#[tokio::test]
#[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
async fn live_vpn_release_matrix_never_mutates_identical_global_keys() {
    use prefixd::{
        bgp::{ExportObserver, rustbgpd_pb as pb},
        domain::{VpnFlowSpecFamily, VpnFlowSpecIdentity},
    };

    async fn assert_global_controls(
        fixture: &fixture::Speaker,
        baseline: &[(i32, pb::ListFlowSpecResponse)],
        last_remaining: &mut u32,
    ) {
        for (family, expected) in baseline {
            let mut actual = fixture.received_flow_spec(*family, "0.0.0.0").await;
            for row in &mut actual.received_routes {
                let route = row.route.as_mut().unwrap();
                if let Some(remaining) = route.lease_remaining_ms.take() {
                    assert!(
                        remaining > 0 && remaining <= *last_remaining,
                        "VPN operations must not renew the global control's lease"
                    );
                    *last_remaining = remaining;
                }
            }
            assert_eq!(&actual, expected, "global family {family} changed");
        }
    }

    let version = fixture::release_version();
    let fixture = fixture::Speaker::start().await;
    let speaker = fixture.connect().await;
    assert_eq!(
        speaker.daemon_health().await.unwrap().version.as_deref(),
        Some(version.as_str())
    );
    let global4 = rule();
    let mut global6 = global4.clone().with_owner("prefixd.test.global-control");
    global6.nlri.dst_prefix = "2001:db8::231/128".into();
    speaker.announce(&global4, authority::auth()).await.unwrap();
    let control_generation = speaker
        .announce_leased(&global6, 60, authority::auth())
        .await
        .unwrap();
    let mut baseline = vec![
        (3, fixture.received_flow_spec(3, "0.0.0.0").await),
        (4, fixture.received_flow_spec(4, "0.0.0.0").await),
    ];
    let mut last_remaining = 0;
    for (family, response) in &mut baseline {
        assert!(response.received_view && !response.advertised_view);
        assert_eq!(response.received_routes.len(), 1);
        let route = response.received_routes[0].route.as_mut().unwrap();
        assert!(route.rd.is_empty() && route.route_targets.is_empty());
        if *family == 4 {
            assert_eq!(route.injection_owner, global6.owner);
            let generation = route.lease_generation.as_ref().unwrap();
            assert_eq!(generation.incarnation, control_generation.incarnation);
            assert_eq!(generation.sequence, control_generation.sequence);
            last_remaining = route.lease_remaining_ms.take().unwrap();
        }
    }
    for (family, global) in [
        (VpnFlowSpecFamily::Ipv4, &global4),
        (VpnFlowSpecFamily::Ipv6, &global6),
    ] {
        let mut scoped = global.clone().with_owner("");
        scoped.nlri.scope = Some(VpnFlowSpecIdentity::new(family, "64500:40").unwrap());
        scoped.route_targets = vec!["64500:777".into()];
        let leased = scoped.clone().with_owner("prefixd.test.vpn-matrix");
        speaker.register_scope(scoped.nlri.scope.as_ref()).unwrap();
        speaker.announce(&scoped, authority::auth()).await.unwrap();
        let rows = speaker.list_active().await.unwrap();
        assert!(
            rows.iter()
                .any(|row| speaker.matches_nlri(&row.nlri, &scoped.nlri).unwrap()
                    && row.owner.is_empty()
                    && row.route_targets == scoped.route_targets)
        );
        let exports = speaker.flowspec_exports(&scoped.nlri).await.unwrap();
        assert!(exports.is_some());
        assert_global_controls(&fixture, &baseline, &mut last_remaining).await;
        speaker.withdraw(&scoped, authority::turn()).await.unwrap();
        let after = speaker.list_active().await.unwrap();
        assert!(
            !after
                .iter()
                .any(|row| speaker.matches_nlri(&row.nlri, &scoped.nlri).unwrap())
        );
        let generation = speaker
            .announce_leased(&leased, 60, authority::auth())
            .await
            .unwrap();
        let rows = fixture
            .received_flow_spec(family.afi_safi(), "0.0.0.0")
            .await;
        let row = rows
            .received_routes
            .iter()
            .find_map(|row| {
                row.route
                    .as_ref()
                    .filter(|row| row.injection_owner == leased.owner)
            })
            .unwrap();
        let control = baseline[usize::from(family == VpnFlowSpecFamily::Ipv6)]
            .1
            .received_routes[0]
            .route
            .as_ref()
            .unwrap();
        assert_eq!(row.components, control.components);
        assert_eq!(row.actions, control.actions);
        assert_eq!(row.rd, "64500:40");
        assert_eq!(row.route_targets, leased.route_targets);
        let observed = row.lease_generation.as_ref().unwrap();
        assert_eq!(
            (observed.incarnation, observed.sequence),
            (generation.incarnation, generation.sequence)
        );
        let exports = speaker.flowspec_exports(&leased.nlri).await.unwrap();
        assert!(exports.is_some());
        assert_global_controls(&fixture, &baseline, &mut last_remaining).await;
        speaker.withdraw(&leased, authority::turn()).await.unwrap();
        let after = speaker.list_active().await.unwrap();
        assert!(
            !after
                .iter()
                .any(|row| speaker.matches_nlri(&row.nlri, &leased.nlri).unwrap())
        );

        // ADR 033 reflection prefix in this scope: prefix, UDP and source ports
        // with no destination port, through add, read-back and delete.
        let mut reflection = scoped.clone();
        reflection.nlri.dst_prefix = match family {
            VpnFlowSpecFamily::Ipv4 => "203.0.113.0/24",
            VpnFlowSpecFamily::Ipv6 => "2001:db8:100::/48",
        }
        .into();
        reflection.nlri.protocol = Some(17);
        reflection.nlri.dst_ports = Vec::new();
        reflection.nlri.src_ports = vec![17, 19, 53, 111, 123];
        reflection.actions = vec![FlowSpecAction::police(8_000_000)];
        speaker
            .announce(&reflection, authority::auth())
            .await
            .unwrap();
        let rows = speaker.list_active().await.unwrap();
        assert_eq!(
            rows.iter()
                .filter(
                    |row| speaker.matches_nlri(&row.nlri, &reflection.nlri).unwrap()
                        && row.nlri.src_ports == reflection.nlri.src_ports
                        && row.nlri.dst_ports.is_empty()
                )
                .count(),
            1
        );
        speaker
            .withdraw(&reflection, authority::turn())
            .await
            .unwrap();
        assert!(
            !speaker
                .list_active()
                .await
                .unwrap()
                .iter()
                .any(|row| speaker.matches_nlri(&row.nlri, &reflection.nlri).unwrap())
        );

        assert_global_controls(&fixture, &baseline, &mut last_remaining).await;
        println!(
            "rustbgpd {version} VPN family {}: global controls preserved",
            family.afi_safi()
        );
    }
    let cleanup = fixture.connect().await;
    cleanup.withdraw(&global4, authority::turn()).await.unwrap();
    cleanup.withdraw(&global6, authority::turn()).await.unwrap();
    assert!(cleanup.list_active().await.unwrap().is_empty());
    fixture.container.rm().await.unwrap();
}

#[tokio::test]
#[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
async fn live_vpn_three_key_replacement_expiry_and_restart_preserve_scope() {
    use prefixd::{
        bgp::{RustBgpdAnnouncer, rustbgpd_pb as pb},
        domain::{VpnFlowSpecFamily, VpnFlowSpecIdentity},
    };
    use std::time::Duration;

    fn same_key(left: &FlowSpecRule, right: &FlowSpecRule) -> bool {
        let mut left_ports = left.nlri.dst_ports.clone();
        let mut right_ports = right.nlri.dst_ports.clone();
        left_ports.sort_unstable();
        right_ports.sort_unstable();
        left.nlri.scope == right.nlri.scope
            && left.nlri.dst_prefix.parse::<ipnet::IpNet>().unwrap()
                == right.nlri.dst_prefix.parse::<ipnet::IpNet>().unwrap()
            && left.nlri.src_prefix == right.nlri.src_prefix
            && left.nlri.protocol == right.nlri.protocol
            && left_ports == right_ports
            && left.nlri.src_ports == right.nlri.src_ports
            && left.nlri.fragment == right.nlri.fragment
            && left.nlri.packet_length == right.nlri.packet_length
            && left.nlri.tcp_flags == right.nlri.tcp_flags
            && left.nlri.icmp_type == right.nlri.icmp_type
            && left.nlri.icmp_code == right.nlri.icmp_code
    }

    fn exact(actual: &[FlowSpecRule], expected: &[FlowSpecRule]) -> bool {
        actual.len() == expected.len()
            && expected.iter().all(|wanted| {
                let matching: Vec<_> = actual.iter().filter(|row| same_key(row, wanted)).collect();
                matching.len() == 1
                    && matching[0].owner == wanted.owner
                    && matching[0].route_targets == wanted.route_targets
                    && serde_json::to_value(&matching[0].actions).unwrap()
                        == serde_json::to_value(&wanted.actions).unwrap()
            })
    }

    async fn expect_inventory(
        speaker: &RustBgpdAnnouncer,
        expected: &[FlowSpecRule],
    ) -> Vec<FlowSpecRule> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let actual = speaker.list_active().await.unwrap();
                if exact(&actual, expected) {
                    return actual;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("exact scoped local inventory within five seconds")
    }

    async fn raw_lease_generation(
        fixture: &fixture::Speaker,
        rule: &FlowSpecRule,
    ) -> pb::LeaseGeneration {
        let scope = rule.nlri.scope.as_ref().unwrap();
        let response = fixture
            .received_flow_spec(scope.family.afi_safi(), "0.0.0.0")
            .await;
        assert!(response.received_view && !response.advertised_view);
        let matching: Vec<_> = response
            .received_routes
            .iter()
            .filter_map(|row| row.route.as_ref())
            .filter(|row| row.rd == scope.rd() && row.injection_owner == rule.owner)
            .collect();
        assert_eq!(matching.len(), 1);
        assert_eq!(matching[0].route_targets, rule.route_targets);
        matching[0].lease_generation.unwrap()
    }

    let version = fixture::release_version();
    let fixture = fixture::Speaker::start().await;
    for (family, prefix, global_family) in [
        (VpnFlowSpecFamily::Ipv4, "192.0.2.232/32", 3),
        (VpnFlowSpecFamily::Ipv6, "2001:db8::232/128", 4),
    ] {
        let speaker = fixture.connect().await;
        let mut global = rule();
        global.nlri.dst_prefix = prefix.into();
        let scoped = |rd: &str| {
            let mut scoped = global.clone();
            scoped.nlri.scope = Some(VpnFlowSpecIdentity::new(family, rd).unwrap());
            scoped.route_targets = vec!["64500:777".into()];
            scoped
        };
        let mut a = scoped("64500:40");
        let b = scoped("64500:41");
        speaker.announce(&global, authority::auth()).await.unwrap();
        for scoped in [&a, &b] {
            speaker.announce(scoped, authority::auth()).await.unwrap();
        }
        let actual = expect_inventory(&speaker, &[global.clone(), a.clone(), b.clone()]).await;
        let mut wrong_rd = a.clone();
        wrong_rd.nlri.scope = Some(VpnFlowSpecIdentity::new(family, "64500:99").unwrap());
        assert!(
            !exact(&actual, &[global.clone(), wrong_rd.clone(), b.clone()]),
            "wrong-RD oracle must reject the same components in another scope"
        );
        speaker
            .withdraw(&wrong_rd, authority::turn())
            .await
            .unwrap();
        expect_inventory(&speaker, &[global.clone(), a.clone(), b.clone()]).await;

        a.route_targets = vec!["64500:778".into()];
        speaker.announce(&a, authority::auth()).await.unwrap();
        expect_inventory(&speaker, &[global.clone(), a.clone(), b.clone()]).await;
        speaker.withdraw(&a, authority::turn()).await.unwrap();
        expect_inventory(&speaker, &[global.clone(), b.clone()]).await;
        speaker.announce(&a, authority::auth()).await.unwrap();
        expect_inventory(&speaker, &[global.clone(), a.clone(), b.clone()]).await;
        // Converting a plain key to leased ownership requires retiring the plain key.
        speaker.withdraw(&a, authority::turn()).await.unwrap();
        speaker.withdraw(&b, authority::turn()).await.unwrap();
        expect_inventory(&speaker, std::slice::from_ref(&global)).await;

        let mut leased_a = a
            .clone()
            .with_owner(format!("prefixd.test.vpn-a-{}", family.afi_safi()));
        let leased_b = b
            .clone()
            .with_owner(format!("prefixd.test.vpn-b-{}", family.afi_safi()));
        let first_generation = speaker
            .announce_leased(&leased_a, TEST_LEASE_SECONDS, authority::auth())
            .await
            .unwrap();
        speaker
            .announce_leased(&leased_b, 60, authority::auth())
            .await
            .unwrap();
        leased_a.route_targets = vec!["64500:779".into()];
        let replacement_generation = speaker
            .announce_leased(&leased_a, TEST_LEASE_SECONDS, authority::auth())
            .await
            .unwrap();
        assert_eq!(first_generation, replacement_generation);
        expect_inventory(
            &speaker,
            &[global.clone(), leased_a.clone(), leased_b.clone()],
        )
        .await;
        let observed = raw_lease_generation(&fixture, &leased_a).await;
        assert_eq!(
            (observed.incarnation, observed.sequence),
            (first_generation.incarnation, first_generation.sequence)
        );
        let global_before_expiry = fixture.received_flow_spec(global_family, "0.0.0.0").await;
        assert!(global_before_expiry.received_view && !global_before_expiry.advertised_view);
        assert_eq!(global_before_expiry.received_routes.len(), 1);
        let raw_before_expiry = fixture
            .received_flow_spec(family.afi_safi(), "0.0.0.0")
            .await;
        assert!(raw_before_expiry.received_view && !raw_before_expiry.advertised_view);
        assert_eq!(raw_before_expiry.received_routes.len(), 2);
        let mut expected_b = raw_before_expiry
            .received_routes
            .iter()
            .find_map(|row| row.route.as_ref().filter(|route| route.rd == "64500:41"))
            .unwrap()
            .clone();
        assert!(
            expected_b
                .lease_remaining_ms
                .take()
                .is_some_and(|remaining| remaining > 0)
        );
        tokio::time::timeout(
            Duration::from_secs(u64::from(TEST_LEASE_SECONDS) + 3),
            async {
                loop {
                    let raw = fixture
                        .received_flow_spec(family.afi_safi(), "0.0.0.0")
                        .await;
                    assert!(raw.received_view && !raw.advertised_view);
                    let routes: Vec<_> = raw
                        .received_routes
                        .iter()
                        .map(|row| row.route.as_ref().expect("complete raw retained route"))
                        .collect();
                    let b_rows: Vec<_> = routes
                        .iter()
                        .filter(|route| route.rd == "64500:41")
                        .collect();
                    assert_eq!(
                        b_rows.len(),
                        1,
                        "RD B remains in the daemon's raw retained view"
                    );
                    let mut actual_b = (**b_rows[0]).clone();
                    assert!(
                        actual_b
                            .lease_remaining_ms
                            .take()
                            .is_some_and(|remaining| remaining > 0)
                    );
                    assert_eq!(
                        actual_b, expected_b,
                        "RD B retains its exact scoped payload and owner generation"
                    );
                    assert_eq!(
                        fixture.received_flow_spec(global_family, "0.0.0.0").await,
                        global_before_expiry,
                        "unleased global control remains unchanged"
                    );
                    let actual = speaker.list_active().await.unwrap();
                    assert!(actual.iter().any(|row| same_key(row, &global)));
                    assert!(actual.iter().any(|row| same_key(row, &leased_b)));
                    // The adapter hides zero-remaining leases; require actual daemon removal too.
                    if routes.iter().all(|route| route.rd != "64500:40")
                        && exact(&actual, &[global.clone(), leased_b.clone()])
                    {
                        assert_eq!(routes.len(), 1, "only RD B remains in raw VPN inventory");
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        )
        .await
        .expect("raw daemon view removes only RD A within its fixed lease deadline");
        println!(
            "rustbgpd {version} family {}: raw retained view confirms expired RD A removed, exact live RD B and unleased global controls preserved",
            family.afi_safi()
        );
        expect_inventory(&speaker, &[global.clone(), leased_b.clone()]).await;

        // Replay uses the saved keys and RT payloads, not current configuration names.
        let snapshots = [global.clone(), leased_a.clone(), leased_b.clone()];
        fixture.container.stop_with_timeout(Some(0)).await.unwrap();
        fixture.container.start().await.unwrap();
        fixture.ready().await;
        let restarted = fixture.connect().await;
        for saved in &snapshots {
            restarted.register_scope(saved.nlri.scope.as_ref()).unwrap();
        }
        expect_inventory(&restarted, &[]).await;
        restarted
            .announce(&snapshots[0], authority::auth())
            .await
            .unwrap();
        let replay_generation = restarted
            .announce_leased(&snapshots[1], 60, authority::auth())
            .await
            .unwrap();
        restarted
            .announce_leased(&snapshots[2], 60, authority::auth())
            .await
            .unwrap();
        assert_ne!(replay_generation.incarnation, first_generation.incarnation);
        expect_inventory(&restarted, &snapshots).await;
        let observed = raw_lease_generation(&fixture, &snapshots[1]).await;
        assert_eq!(
            (observed.incarnation, observed.sequence),
            (replay_generation.incarnation, replay_generation.sequence)
        );
        restarted
            .withdraw(&snapshots[2], authority::turn())
            .await
            .unwrap();
        expect_inventory(&restarted, &[snapshots[0].clone(), snapshots[1].clone()]).await;
        restarted
            .withdraw(&snapshots[1], authority::turn())
            .await
            .unwrap();
        expect_inventory(&restarted, std::slice::from_ref(&snapshots[0])).await;
        restarted
            .withdraw(&snapshots[0], authority::turn())
            .await
            .unwrap();
        expect_inventory(&restarted, &[]).await;
        println!(
            "rustbgpd {version} family {}: global/RD-A/RD-B isolated through RT replacement, targeted deletion, owner lease expiry and exact snapshot restart replay; replacement proven by state (adapter returns no outcome enum)",
            family.afi_safi()
        );
    }
    fixture.container.rm().await.unwrap();
}

#[tokio::test]
#[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
async fn live_marking_release_matrix_preserves_dscp_in_both_vpn_families() {
    use prefixd::domain::{VpnFlowSpecFamily, VpnFlowSpecIdentity};
    let fixture = fixture::Speaker::start().await;
    let speaker = fixture.connect().await;
    let version = speaker.daemon_health().await.unwrap().version.unwrap();
    assert_eq!(version, fixture::release_version());
    for (family, prefix) in [
        (VpnFlowSpecFamily::Ipv4, "192.0.2.231/32"),
        (VpnFlowSpecFamily::Ipv6, "2001:db8::231/128"),
    ] {
        for dscp in [0, 63] {
            let marked = FlowSpecRule::new(
                FlowSpecNlri {
                    scope: Some(VpnFlowSpecIdentity::new(family, "64500:40").unwrap()),
                    dst_prefix: prefix.into(),
                    ..Default::default()
                },
                FlowSpecAction::mark(dscp),
            )
            .with_route_targets(vec!["64500:777".into()]);
            for leased in [false, true] {
                let desired = if leased {
                    marked.clone().with_owner("prefixd.test.mark")
                } else {
                    marked.clone()
                };
                if leased {
                    speaker
                        .announce_leased(&desired, 60, authority::auth())
                        .await
                        .unwrap();
                } else {
                    speaker.announce(&desired, authority::auth()).await.unwrap();
                }
                let rows = speaker.list_active().await.unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!(
                    rows[0].actions[0].action_type,
                    prefixd::domain::ActionType::Mark
                );
                assert_eq!(rows[0].actions[0].dscp, Some(dscp));
                assert_eq!(rows[0].owner, desired.owner);
                let raw = fixture
                    .received_flow_spec(family.afi_safi(), "0.0.0.0")
                    .await;
                let route = raw.received_routes[0].route.as_ref().unwrap();
                assert!(
                    matches!(route.actions[0].action,Some(prefixd::bgp::rustbgpd_pb::flow_spec_action::Action::TrafficMarking(ref mark)) if mark.dscp==u32::from(dscp))
                );
                assert_eq!(
                    route.extended_communities,
                    vec![
                        (0x8009u64 << 48) | u64::from(dscp),
                        prefixd::domain::route_target_bytes("64500:777").unwrap()
                    ]
                );
                // Replay uses the typed marking once, without its raw twin.
                if leased {
                    speaker
                        .announce_leased(&rows[0], 60, authority::auth())
                        .await
                        .unwrap();
                } else {
                    speaker.announce(&rows[0], authority::auth()).await.unwrap();
                }
                speaker.withdraw(&desired, authority::turn()).await.unwrap();
                assert!(speaker.list_active().await.unwrap().is_empty());
            }
        }
    }
    fixture.container.rm().await.unwrap();
}

/// A manual ICMP type/code rule lives from HTTP creation through read-back,
/// reconciliation without repair and withdrawal. Two rules that differ only in
/// the code are separate: withdrawing one leaves the other.
#[tokio::test]
#[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_icmp_type_code_full_life() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use prefixd::{
        AppState,
        api::create_test_router,
        config::{Inventory, Settings},
        db::{MockRepository, RepositoryTrait},
        domain::mitigation_rule,
        scheduler::ReconciliationLoop,
    };
    use serde_json::{Value, json};
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;

    async fn post(app: &axum::Router, path: &str, body: Value) -> (StatusCode, Value) {
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            app.clone().oneshot(
                Request::post(path)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            ),
        )
        .await
        .expect("bounded HTTP lifecycle request")
        .unwrap();
        let status = response.status();
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap_or(Value::Null);
        (status, body)
    }

    let fixture = fixture::Speaker::start().await;
    let speaker = Arc::new(fixture.connect().await);
    let repo = Arc::new(MockRepository::new());
    let mut settings: Settings = fixture_settings(&fixture, "icmp-life");
    settings.guardrails.allow_icmp_type_code_match = true;
    let inventory: Inventory = common::test_inventory();
    let playbooks = common::test_playbooks();
    let binding = repo
        .register_speaker_target(
            &settings.pop,
            &prefixd::domain::SpeakerTarget::from_config(&settings.bgp).unwrap(),
            false,
        )
        .await
        .unwrap();
    let state = AppState::new(
        settings,
        inventory,
        playbooks,
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap()
    .with_speaker_binding(binding.clone())
    .unwrap();
    let app = create_test_router(state);
    let body = |code: u8| {
        json!({
            "victim_ip":"203.0.113.10", "protocol":"icmp", "dst_ports":[],
            "icmp_type":8, "icmp_code":code, "action":"discard",
            "ttl_seconds":120, "reason":"ICMP echo request"
        })
    };
    let (status, first) = post(&app, "/v1/mitigations", body(1)).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let (status, second) = post(&app, "/v1/mitigations", body(2)).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(first["icmp_type"], 8);
    assert_eq!(first["icmp_code"], 1);
    assert_eq!(second["icmp_code"], 2);
    let first_id: uuid::Uuid = first["mitigation_id"].as_str().unwrap().parse().unwrap();
    let second_id: uuid::Uuid = second["mitigation_id"].as_str().unwrap().parse().unwrap();
    let first_saved = repo.get_mitigation(first_id).await.unwrap().unwrap();
    let second_saved = repo.get_mitigation(second_id).await.unwrap().unwrap();
    assert_eq!(first_saved.match_criteria.icmp_type, Some(8));
    assert_eq!(first_saved.match_criteria.icmp_code, Some(1));
    assert_eq!(second_saved.match_criteria.icmp_code, Some(2));
    let expected = [
        mitigation_rule(&first_saved).unwrap(),
        mitigation_rule(&second_saved).unwrap(),
    ];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rows = speaker.list_active().await.unwrap();
        let both = expected.iter().all(|wanted| {
            rows.iter().any(|row| {
                row.nlri_hash() == wanted.nlri_hash()
                    && speaker.matches_nlri(&wanted.nlri, &row.nlri).unwrap()
            })
        });
        if rows.len() == 2 && both {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "read-back of both ICMP rules"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut raw: Vec<Vec<(u32, String)>> = fixture
        .received_flow_spec(3, "0.0.0.0")
        .await
        .received_routes
        .into_iter()
        .filter_map(|row| row.route)
        .map(|route| {
            route
                .components
                .into_iter()
                .filter(|component| matches!(component.r#type, 7 | 8))
                .map(|component| (component.r#type, component.value))
                .collect()
        })
        .collect();
    raw.sort();
    assert_eq!(
        raw,
        vec![
            vec![(7, "==8".into()), (8, "==1".into())],
            vec![(7, "==8".into()), (8, "==2".into())],
        ]
    );

    // Reconciliation of the stored rules repairs nothing.
    let repairs =
        prefixd::observability::metrics::RECONCILIATION_REPAIRS.with_label_values(&["success"]);
    let before = repairs.get();
    let reconciler =
        ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, authority::fence())
            .with_speaker_binding(binding);
    reconciler.reconcile().await.unwrap();
    assert_eq!(repairs.get(), before, "matching ICMP rules need no repair");

    // Withdraw one code; the other remains the exact stored rule.
    let (status, withdrawn) = post(
        &app,
        &format!("/v1/mitigations/{first_id}/withdraw"),
        json!({"reason":"ICMP code 1 withdrawn"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rows = speaker.list_active().await.unwrap();
        if rows.len() == 1 && rows[0].nlri_hash() == expected[1].nlri_hash() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "withdrawing one code leaves the other"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(repo.pending_withdrawals(None).await.unwrap().is_empty());
    let (status, withdrawn) = post(
        &app,
        &format!("/v1/mitigations/{second_id}/withdraw"),
        json!({"reason":"ICMP code 2 withdrawn"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if speaker.list_active().await.unwrap().is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "both ICMP rules withdrawn"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    fixture.container.rm().await.unwrap();
}

/// A detector prefix event admitted under an automatic VPN scope must keep that
/// exact scope through repair after the speaker loses the rule, and through
/// withdrawal.
#[tokio::test]
#[ignore = "requires isolated pinned Linux Docker speaker; run scripts/test-rustbgpd.sh"]
async fn live_vpn_detector_prefix_scope_snapshot_survives_repair_and_withdrawal() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use prefixd::{
        AppState,
        api::create_test_router,
        bgp::{FlowSpecReader, check_vpn_startup},
        config::{
            Customer, EventScope, Inventory, OperationMode, Playbook, PlaybookAction,
            PlaybookMatch, PlaybookStep, Settings,
        },
        db::{MockRepository, RepositoryTrait},
        domain::{ActionType, AttackVector, mitigation_rule},
        scheduler::ReconciliationLoop,
    };
    use serde_json::{Value, json};
    use std::{sync::Arc, time::Duration};
    use tower::ServiceExt;

    async fn post_event(app: &axum::Router, body: Value) -> (StatusCode, Value) {
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            app.clone().oneshot(
                Request::post("/v1/events")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            ),
        )
        .await
        .expect("bounded HTTP lifecycle request")
        .unwrap();
        let status = response.status();
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        (status, body)
    }

    let fixture = fixture::Speaker::start().await;
    let speaker = Arc::new(fixture.connect().await);
    let version = speaker.daemon_health().await.unwrap().version.unwrap();
    assert_eq!(version, fixture::release_version());
    let repo = Arc::new(MockRepository::new());
    let mut settings: Settings = fixture_settings(&fixture, "vpn-prefix");
    settings.guardrails.allow_detector_prefix = true;
    settings.guardrails.detector_prefix_sources = vec!["vpn-detector".into()];
    settings.guardrails.dst_prefix_minlen = 24;
    settings.guardrails.dst_prefix_maxlen = 32;
    settings.bgp.vpn_scopes = serde_json::from_value(json!({
        "TRANSIT": {"family":"ipv4","rd":"64500:40","route_targets":["64500:777"]},
        "NEXT4": {"family":"ipv4","rd":"64500:41","route_targets":["64500:778"]}
    }))
    .unwrap();
    settings.bgp.default_scope = "TRANSIT".into();
    let inventory = Inventory::new(vec![Customer {
        customer_id: "prefix-owner".into(),
        name: "Prefix owner".into(),
        prefixes: vec!["203.0.113.0/24".into()],
        services: vec![],
    }]);
    let mut playbooks = common::test_playbooks();
    playbooks.playbooks.push(Playbook {
        name: "carpet_udp".into(),
        match_criteria: PlaybookMatch {
            vector: AttackVector::UdpFlood,
            require_top_ports: true,
            scope: EventScope::Prefix,
            ..PlaybookMatch::new(AttackVector::UdpFlood)
        },
        correlation: None,
        mode: None,
        unban_hold_seconds: None,
        steps: vec![PlaybookStep {
            action: Some(PlaybookAction::Discard),
            rate_bps: None,
            ttl_seconds: 120,
            require_confidence_at_least: None,
            require_persistence_seconds: None,
            rules: Vec::new(),
        }],
    });
    let binding = repo
        .register_speaker_target(
            &settings.pop,
            &prefixd::domain::SpeakerTarget::from_config(&settings.bgp).unwrap(),
            false,
        )
        .await
        .unwrap();
    check_vpn_startup(
        &settings.bgp,
        &settings.pop,
        speaker.as_ref(),
        repo.as_ref(),
    )
    .await
    .unwrap();
    let state = AppState::new(
        settings.clone(),
        inventory.clone(),
        playbooks.clone(),
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap()
    .with_speaker_binding(binding.clone())
    .unwrap();
    let app = create_test_router(state.clone());

    let event = |id: &str, action: &str| {
        json!({"event_id":id,"timestamp":jiff::Timestamp::now(),"source":"vpn-detector",
            "victim_ip":"203.0.113.0/24","vector":"udp_flood","action":action,
            "confidence":0.99,"top_dst_ports":[53]})
    };
    let (status, body) = post_event(&app, event("carpet", "ban")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let id: uuid::Uuid = body["mitigation_id"].as_str().unwrap().parse().unwrap();
    let saved = repo.get_mitigation(id).await.unwrap().unwrap();
    assert_eq!(saved.origin_mode, Some(OperationMode::Enforced));
    let snapshot = saved.match_criteria.scope.as_ref().unwrap();
    assert_eq!(snapshot.name, "TRANSIT");
    assert_eq!(snapshot.identity.rd(), "64500:40");
    assert_eq!(snapshot.route_targets, vec!["64500:777"]);
    assert_eq!(saved.match_criteria.dst_prefix, "203.0.113.0/24");
    assert_eq!(saved.match_criteria.protocol, Some(17));
    assert_eq!(saved.match_criteria.dst_ports, vec![53]);

    let expected = mitigation_rule(&saved).unwrap();
    let wait_for_expected = {
        let speaker = speaker.clone();
        move |expected: FlowSpecRule| {
            let speaker = speaker.clone();
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                loop {
                    let rows = speaker.list_active().await.unwrap();
                    let matching: Vec<_> = rows
                        .iter()
                        .filter(|row| {
                            speaker.matches_nlri(&row.nlri, &expected.nlri).unwrap()
                                && row.route_targets == expected.route_targets
                        })
                        .collect();
                    if matching.len() == 1 {
                        return (*matching[0]).clone();
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "exact scoped prefix rule in local inventory"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    };
    let admitted = wait_for_expected(expected.clone()).await;
    let scope = admitted.nlri.scope.as_ref().unwrap();
    assert_eq!(scope.family.afi_safi(), 13);
    assert_eq!(scope.rd(), "64500:40");
    assert_eq!(admitted.actions[0].action_type, ActionType::Discard);

    let receipt = fixture.received_flow_spec(13, "0.0.0.0").await;
    assert!(receipt.received_view && !receipt.advertised_view);
    let raw: Vec<_> = receipt
        .received_routes
        .iter()
        .filter_map(|row| row.route.as_ref())
        .filter(|row| row.rd == "64500:40")
        .collect();
    assert_eq!(raw.len(), 1);
    assert_eq!(raw[0].route_targets, vec!["64500:777"]);

    // The daemon loses the rule; a fresh controller whose automatic default now
    // names another IPv4 scope repairs the saved payload, not a NEW4 rule.
    speaker
        .withdraw(&expected, authority::turn())
        .await
        .unwrap();
    assert!(
        speaker.list_active().await.unwrap().is_empty(),
        "the speaker lost the rule before repair"
    );
    let mut changed = settings;
    changed.bgp.default_scope = "NEXT4".into();
    let restarted = AppState::new(
        changed,
        inventory,
        playbooks,
        repo.clone(),
        speaker.clone(),
        ".".into(),
    )
    .unwrap()
    .with_speaker_binding(binding)
    .unwrap();
    let reconciler =
        ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, authority::fence())
            .with_app_state(restarted.clone());
    reconciler.reconcile().await.unwrap();
    let repaired = wait_for_expected(expected).await;
    assert_eq!(
        repaired.nlri.scope.as_ref().unwrap().rd(),
        "64500:40",
        "repair uses the saved snapshot, not the new default scope"
    );
    assert_eq!(repaired.route_targets, vec!["64500:777"]);

    let app = create_test_router(restarted);
    let (status, body) = post_event(&app, event("carpet", "unban")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert!(
        speaker.list_active().await.unwrap().is_empty(),
        "withdrawal uses the saved VPN scope snapshot"
    );
    assert!(!repo.get_mitigation(id).await.unwrap().unwrap().is_active());
    fixture.container.rm().await.unwrap();
}

/// A controller-side tap for paged reads. It forwards `GetHealth`,
/// `ListFlowSpecRoutes` and `ListReceivedRoutes` to the real daemon unchanged,
/// records every page, and can hold one family's first continuation page until
/// the test has changed the daemon's table.
mod tap {
    use prefixd::bgp::{RustBgpdAnnouncer, rustbgpd_pb as pb};
    use std::sync::{Arc, Mutex};
    use tokio::sync::oneshot;
    use tonic::{Code, Request, Response, Status, transport::Channel};

    /// One `ListFlowSpecRoutes` page: the request's family, size and token,
    /// then the reply's next token, total and row count, or its error code.
    #[derive(Debug)]
    pub struct FlowSpecPage {
        pub family: i32,
        pub page_size: u32,
        pub token: String,
        pub reply: Result<(String, u64, usize), Code>,
    }

    /// One `ListReceivedRoutes` page and whether its reply reported the
    /// daemon's selection release state, or its error code.
    #[derive(Debug)]
    pub struct RoutePage {
        pub family: i32,
        pub token: String,
        pub accept_releasing: bool,
        pub live_paging: bool,
        pub reply: Result<bool, Code>,
    }

    struct Hold {
        family: i32,
        reached: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    }

    #[derive(Clone)]
    pub struct Tap {
        upstream: Channel,
        pub flowspec: Arc<Mutex<Vec<FlowSpecPage>>>,
        pub routes: Arc<Mutex<Vec<RoutePage>>>,
        hold: Arc<Mutex<Option<Hold>>>,
    }

    /// Starts a tap in front of `fixture` and a controller connected through it.
    pub async fn start(fixture: &super::fixture::Speaker) -> (Tap, RustBgpdAnnouncer) {
        let upstream = tonic::transport::Endpoint::from_shared(fixture.endpoint.clone())
            .unwrap()
            .connect()
            .await
            .unwrap();
        let tap = Tap {
            upstream,
            flowspec: Default::default(),
            routes: Default::default(),
            hold: Default::default(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let incoming = futures_util::stream::unfold(listener, |listener| async {
            Some((listener.accept().await.map(|(stream, _)| stream), listener))
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(pb::control_service_server::ControlServiceServer::new(
                    tap.clone(),
                ))
                .add_service(pb::rib_service_server::RibServiceServer::new(tap.clone()))
                .serve_with_incoming(incoming),
        );
        let config = prefixd::config::RustBgpdConfig {
            endpoint: format!("http://{address}"),
            ..fixture.config.clone()
        };
        (tap, RustBgpdAnnouncer::connect(&config).await.unwrap())
    }

    impl Tap {
        /// Holds `family`'s next continuation page. The first channel fires
        /// when that page arrives; the page goes upstream once the test fires
        /// the second.
        pub fn hold(&self, family: i32) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
            let (reached, arrived) = oneshot::channel();
            let (release, released) = oneshot::channel();
            *self.hold.lock().unwrap() = Some(Hold {
                family,
                reached,
                release: released,
            });
            (arrived, release)
        }

        async fn gate(&self, family: i32, token: &str) {
            let hold = {
                let mut hold = self.hold.lock().unwrap();
                if token.is_empty() || hold.as_ref().is_none_or(|hold| hold.family != family) {
                    return;
                }
                hold.take().unwrap()
            };
            hold.reached.send(()).unwrap();
            hold.release.await.unwrap();
        }
    }

    /// Runs `read` across a held page: once the page arrives, `change` runs and
    /// the page is released. A read that returns before the held page is
    /// requested fails the test instead of leaving the handshake waiting.
    pub async fn across_hold<T: std::fmt::Debug>(
        read: impl std::future::Future<Output = T>,
        (arrived, release): (oneshot::Receiver<()>, oneshot::Sender<()>),
        change: impl std::future::Future<Output = ()>,
    ) -> T {
        tokio::pin!(read);
        let handshake = async {
            arrived.await.unwrap();
            change.await;
            release.send(()).unwrap();
        };
        tokio::select! {
            result = &mut read => {
                panic!("held page never requested: the read returned first with {result:?}")
            }
            () = handshake => read.await,
        }
    }

    /// The same message with the controller's own credential.
    fn forward<T: Clone>(request: &Request<T>) -> Request<T> {
        let mut forwarded = Request::new(request.get_ref().clone());
        if let Some(value) = request.metadata().get("authorization") {
            forwarded
                .metadata_mut()
                .insert("authorization", value.clone());
        }
        forwarded
    }

    #[tonic::async_trait]
    impl pb::control_service_server::ControlService for Tap {
        async fn get_health(
            &self,
            request: Request<pb::HealthRequest>,
        ) -> Result<Response<pb::HealthResponse>, Status> {
            pb::control_service_client::ControlServiceClient::new(self.upstream.clone())
                .get_health(forward(&request))
                .await
        }
    }

    #[tonic::async_trait]
    impl pb::rib_service_server::RibService for Tap {
        async fn list_flow_spec_routes(
            &self,
            request: Request<pb::ListFlowSpecRequest>,
        ) -> Result<Response<pb::ListFlowSpecResponse>, Status> {
            let page = request.get_ref().clone();
            self.gate(page.afi_safi, &page.page_token).await;
            let reply = pb::rib_service_client::RibServiceClient::new(self.upstream.clone())
                .list_flow_spec_routes(forward(&request))
                .await;
            self.flowspec.lock().unwrap().push(FlowSpecPage {
                family: page.afi_safi,
                page_size: page.page_size,
                token: page.page_token,
                reply: reply
                    .as_ref()
                    .map(|reply| {
                        let reply = reply.get_ref();
                        (
                            reply.next_page_token.clone(),
                            reply.total_count,
                            reply.received_routes.len(),
                        )
                    })
                    .map_err(Status::code),
            });
            reply
        }

        async fn list_received_routes(
            &self,
            request: Request<pb::ListRoutesRequest>,
        ) -> Result<Response<pb::ListRoutesResponse>, Status> {
            let page = request.get_ref().clone();
            self.gate(page.afi_safi, &page.page_token).await;
            let reply = pb::rib_service_client::RibServiceClient::new(self.upstream.clone())
                .list_received_routes(forward(&request))
                .await;
            self.routes.lock().unwrap().push(RoutePage {
                family: page.afi_safi,
                token: page.page_token,
                accept_releasing: page.accept_releasing,
                live_paging: page.live_paging,
                reply: reply
                    .as_ref()
                    .map(|reply| reply.get_ref().selection_release.is_some())
                    .map_err(Status::code),
            });
            reply
        }
    }
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_flowspec_inventory_reads_every_page_and_restarts_an_aborted_walk() {
    use futures_util::StreamExt as _;
    use std::collections::BTreeSet;
    let fixture = fixture::Speaker::start().await;
    let writer = fixture.connect().await;
    let (tap, reader) = tap::start(&fixture).await;
    let rule = |prefix: &str, port: u16| {
        FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: prefix.into(),
                protocol: Some(6),
                dst_ports: vec![port],
                ..Default::default()
            },
            FlowSpecAction::discard(),
        )
    };
    // 2,001 IPv4 rules need three pages of 1,000; one IPv6 rule needs one.
    let mut rules: Vec<_> = (1..=2001).map(|port| rule("192.0.2.80/32", port)).collect();
    rules.push(rule("2001:db8::80/128", 443));
    let concurrent = &writer;
    futures_util::stream::iter(&rules)
        .for_each_concurrent(32, |rule| async move {
            concurrent.announce(rule, authority::auth()).await.unwrap()
        })
        .await;
    let hashes = |rules: &[FlowSpecRule]| {
        rules
            .iter()
            .map(FlowSpecRule::nlri_hash)
            .collect::<BTreeSet<_>>()
    };
    let take = || std::mem::take(&mut *tap.flowspec.lock().unwrap());

    let listed = reader.list_active().await.unwrap();
    assert_eq!(listed.len(), rules.len());
    assert_eq!(hashes(&listed), hashes(&rules));
    let pages = take();
    assert!(pages.iter().all(|page| page.page_size == 1000), "{pages:?}");
    let ipv4: Vec<_> = pages.iter().filter(|page| page.family == 3).collect();
    let ipv6: Vec<_> = pages.iter().filter(|page| page.family == 4).collect();
    assert_eq!(ipv4.len() + ipv6.len(), pages.len(), "{pages:?}");
    // Each request carries the previous reply's token, to the last page.
    let replies: Vec<_> = ipv4
        .iter()
        .map(|page| page.reply.clone().unwrap())
        .collect();
    let tokens: Vec<_> = ipv4.iter().map(|page| page.token.as_str()).collect();
    let (first, second) = (replies[0].0.as_str(), replies[1].0.as_str());
    assert!(!first.is_empty() && !second.is_empty() && first != second);
    assert_eq!(tokens, ["", first, second]);
    assert_eq!(
        replies
            .iter()
            .map(|reply| (reply.1, reply.2))
            .collect::<Vec<_>>(),
        [(2001, 1000), (2001, 1000), (2001, 1)]
    );
    assert!(replies[2].0.is_empty());
    assert_eq!(
        ipv6.iter()
            .map(|page| page.reply.clone())
            .collect::<Vec<_>>(),
        [Ok((String::new(), 1, 1))]
    );

    // A rule added between pages: the daemon aborts the held second page, and
    // the walk restarts from the first page instead of returning a partial set.
    let extra = rule("192.0.2.80/32", 2002);
    let hold = tap.hold(3);
    let listed = tap::across_hold(reader.list_active(), hold, async {
        writer.announce(&extra, authority::auth()).await.unwrap();
    })
    .await;
    let listed = listed.unwrap();
    let ipv4: Vec<_> = take().into_iter().filter(|page| page.family == 3).collect();
    rules.push(extra);
    assert_eq!(hashes(&listed), hashes(&rules));
    assert_eq!(ipv4[1].reply, Err(tonic::Code::Aborted), "{ipv4:?}");
    assert_eq!(
        ipv4.iter()
            .map(|page| page.token.is_empty())
            .collect::<Vec<_>>(),
        [true, false, true, false, false],
        "{ipv4:?}"
    );
    assert_eq!(ipv4.last().unwrap().reply.as_ref().unwrap().1, 2002);
    fixture.container.rm().await.unwrap();
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_blackhole_read_opts_in_to_release_pages_and_fails_an_aborted_walk() {
    use futures_util::StreamExt as _;
    use prefixd::bgp::BlackholeRoute;
    let fixture = fixture::Speaker::start().await;
    let writer = fixture.connect().await;
    let writer = writer.blackhole().unwrap();
    let (tap, reader) = tap::start(&fixture).await;
    let reader = reader.blackhole().unwrap();
    let route = |prefix: &str, next_hop: &str| {
        BlackholeRoute::new(
            prefix.parse().unwrap(),
            next_hop.parse().unwrap(),
            vec![(64512 << 16) | 1],
            vec![[64512, 666, 1]],
        )
        .unwrap()
    };
    // 150 IPv4 routes need two pages of 100; one IPv6 route needs one.
    let mut routes: Vec<_> = (1..=150)
        .map(|host| route(&format!("198.51.100.{host}/32"), "192.0.2.66"))
        .collect();
    routes.push(route("2001:db8::240/128", "2001:db8::66"));
    futures_util::stream::iter(&routes)
        .for_each_concurrent(32, |route| async move {
            writer
                .announce_blackhole(route, authority::auth())
                .await
                .unwrap();
        })
        .await;
    let complete = |listed: prefixd::bgp::BlackholeInventory, routes: &[BlackholeRoute]| {
        assert!(listed.unrecognized.is_empty() && listed.expired.is_empty());
        assert_eq!(listed.routes.len(), routes.len());
        assert!(routes.iter().all(|route| listed.routes.contains(route)));
    };
    let take = || std::mem::take(&mut *tap.routes.lock().unwrap());

    complete(reader.list_blackholes().await.unwrap(), &routes);
    let pages = take();
    // Every page opts in to a startup selection release and keeps the
    // version fence. The daemon reports release state on every page, and the
    // read ignores it.
    assert_eq!(
        pages
            .iter()
            .map(|page| (
                page.family,
                page.token.is_empty(),
                page.accept_releasing,
                page.live_paging,
                page.reply,
            ))
            .collect::<Vec<_>>(),
        [
            (1, true, true, false, Ok(true)),
            (1, false, true, false, Ok(true)),
            (2, true, true, false, Ok(true)),
        ]
    );

    // A route added between pages: the daemon aborts the held second page, and
    // the read fails instead of returning the first page or an empty inventory.
    let extra = route("198.51.100.200/32", "192.0.2.66");
    let read = tap::across_hold(reader.list_blackholes(), tap.hold(1), async {
        writer
            .announce_blackhole(&extra, authority::auth())
            .await
            .unwrap();
    })
    .await;
    assert!(read.is_err(), "{read:?}");
    let pages = take();
    assert_eq!(
        pages
            .iter()
            .map(|page| (page.family, page.token.is_empty(), page.reply))
            .collect::<Vec<_>>(),
        [(1, true, Ok(true)), (1, false, Err(tonic::Code::Aborted)),]
    );
    // The next pass reads the whole table again.
    routes.push(extra);
    complete(reader.list_blackholes().await.unwrap(), &routes);
    fixture.container.rm().await.unwrap();
}

/// A proxy before the speaker that can hold `RenewLease` calls.
struct RenewalGate {
    endpoint: String,
    open: tokio::sync::watch::Sender<bool>,
    seen: tokio::sync::watch::Sender<u32>,
}

impl RenewalGate {
    async fn start(speaker: &str) -> Self {
        use tower::ServiceExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (open, seen) = (
            tokio::sync::watch::Sender::new(true),
            tokio::sync::watch::Sender::new(0),
        );
        let channel = tonic::transport::Endpoint::from_shared(speaker.to_owned())
            .unwrap()
            .connect_lazy();
        let (gate, calls) = (open.clone(), seen.clone());
        let proxy = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let (channel, mut gate) = (channel.clone(), gate.subscribe());
            let renewal = request.uri().path().ends_with("/RenewLease");
            if renewal {
                calls.send_modify(|calls| *calls += 1);
            }
            async move {
                if renewal {
                    gate.wait_for(|open| *open).await.unwrap();
                }
                let answer = channel.oneshot(request.map(tonic::body::Body::new)).await;
                answer.unwrap().map(axum::body::Body::new)
            }
        });
        tokio::spawn(prefixd::api::bounded_server(listener).serve(proxy.into_make_service()));
        Self {
            endpoint,
            open,
            seen,
        }
    }

    /// Hold every later renewal; the receiver changes when one arrives.
    fn close(&self) -> tokio::sync::watch::Receiver<u32> {
        self.open.send_replace(false);
        self.seen.subscribe()
    }
}

/// A controller whose port is taken fails, starts again and fails again. Each
/// start still renews the lease, so the rule stays past the lease's own length
/// and keeps its generation, and no start records that it is ready. A failing
/// start waits for that renewal; a renewal without an answer holds up no start.
#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_repeated_failed_starts_keep_the_leased_rules() {
    failed_start_with_lease(8, None).await;
}

#[tokio::test]
#[ignore = "requires Docker on Linux; run scripts/test-rustbgpd.sh"]
async fn live_rustbgpd_before_ready_preserves_an_external_hold() {
    failed_start_with_lease(60, Some(300)).await;
}

async fn failed_start_with_lease(lease_seconds: u32, hold: Option<u32>) {
    use prefixd::bgp::InjectionLeases;
    use std::time::Duration;

    let fixture = fixture::Speaker::start().await;
    let speaker = fixture.connect().await;
    let ctx = common::TestContext::new().await;
    let gate = RenewalGate::start(&fixture.endpoint).await;
    let mut settings = fixture_settings(&fixture, "ready-live");
    settings.bgp.rustbgpd.as_mut().unwrap().endpoint = gate.endpoint.clone();
    common::controller::ephemeral(&mut settings);
    settings.bgp.rustbgpd.as_mut().unwrap().leased_flowspec = true;
    settings.blackhole.lease_seconds = lease_seconds;
    let directory = tempfile::tempdir().unwrap();
    for (name, yaml) in [
        ("prefixd.yaml", serde_saphyr::to_string(&settings).unwrap()),
        (
            "inventory.yaml",
            serde_saphyr::to_string(&common::test_inventory()).unwrap(),
        ),
        (
            "playbooks.yaml",
            serde_saphyr::to_string(&common::test_playbooks()).unwrap(),
        ),
    ] {
        common::write_yaml(directory.path(), name, &yaml);
    }
    let command = || {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd"));
        command
            .arg("--config")
            .arg(directory.path())
            .env(
                "DATABASE_URL",
                &ctx.state.settings.storage.connection_string,
            )
            .kill_on_drop(true);
        command
    };
    let ready = async |controller: &mut common::controller::Controller| {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        let address = controller.address(deadline).await;
        let base = format!("http://{address}/v1");
        controller
            .until(deadline, "ready", async {
                while !reqwest::get(format!("{base}/ready"))
                    .await
                    .is_ok_and(|answer| answer.status().is_success())
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await;
        base
    };
    let mut first = common::controller::Controller::spawn(&mut command());
    let base = ready(&mut first).await;
    let answer = reqwest::Client::new()
        .post(format!("{base}/events"))
        .json(&serde_json::json!({
            "timestamp": jiff::Timestamp::now().to_string(), "source": "ready-live",
            "victim_ip": "203.0.113.10", "vector": "syn_flood", "top_dst_ports": [443],
            "bps": 100_000_000, "pps": 50_000, "confidence": 0.9
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status().as_u16(), 202);
    let (owner, version): (String, String) =
        sqlx::query_as("SELECT owner, version FROM controller_ready")
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
    let lease = || async {
        let lease = speaker.observe_lease(&owner).await.unwrap().unwrap();
        (lease.generation, lease.remaining_ms)
    };
    let (generation, _) = lease().await;
    let rules = speaker.list_active().await.unwrap();
    assert_eq!(rules.len(), 1);
    first.stop().await;

    sqlx::query("DELETE FROM controller_ready")
        .execute(&ctx.pool)
        .await
        .unwrap();

    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    let start = || {
        let mut command = command();
        command.args(["--listen", &address]);
        command
    };
    if let Some(seconds) = hold {
        let sent = tokio::time::Instant::now();
        assert!(
            speaker
                .renew_lease(&owner, generation, seconds)
                .await
                .unwrap()
        );
        let mut process = common::controller::Controller::spawn(&mut start());
        let status = tokio::time::timeout(Duration::from_secs(6), process.wait())
            .await
            .expect("a taken port ends the start")
            .unwrap();
        assert!(!status.success());
        let (held, remaining) = lease().await;
        assert_eq!(held, generation);
        assert!(u128::from(remaining) + sent.elapsed().as_millis() >= u128::from(seconds) * 1000);
        let recorded: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM controller_ready)")
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
        assert!(!recorded);

        drop(taken);
        let mut last = common::controller::Controller::spawn(&mut command());
        ready(&mut last).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (held, remaining) = lease().await;
                assert_eq!(held, generation);
                if (1..=lease_seconds * 1000).contains(&remaining) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("ready must restore the normal lease without waiting for the next tick");
        last.stop().await;
        return;
    }
    let stopped = tokio::time::Instant::now();
    let mut starts = 0;
    while stopped.elapsed() < Duration::from_secs(20) {
        // The pause of `Restart=on-failure` and of Compose, shortened.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let before = lease().await.1;
        let started = tokio::time::Instant::now();
        let mut process = common::controller::Controller::spawn(&mut start());
        let status = tokio::time::timeout(Duration::from_secs(6), process.wait())
            .await
            .expect("a taken port ends the start")
            .unwrap();
        assert!(!status.success());
        starts += 1;
        let (held, remaining) = lease().await;
        assert_eq!(held, generation, "start {starts}");
        // Without a renewal it only falls by the time that passed.
        let passed = u32::try_from(started.elapsed().as_millis()).unwrap();
        assert!(
            remaining > before.saturating_sub(passed) + 100,
            "start {starts} did not renew: {before} ms, {passed} ms later {remaining} ms"
        );
    }
    let after = speaker.list_active().await.unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].nlri_hash(), rules[0].nlri_hash());
    let records: i64 = sqlx::query_scalar("SELECT count(*) FROM controller_ready")
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
    assert_eq!(records, 0);

    // Hold the first renewal on its way to the speaker: the start waits for it.
    let mut renewal = gate.close();
    let mut failing = common::controller::Controller::spawn(&mut start());
    tokio::select! {
        seen = renewal.changed() => seen.unwrap(),
        status = failing.wait() => panic!("exited before its first renewal: {status:?}"),
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), failing.wait())
            .await
            .is_err(),
        "exited during its first renewal"
    );
    let before = lease().await.1;
    gate.open.send_replace(true);
    let status = tokio::time::timeout(Duration::from_secs(6), failing.wait())
        .await
        .expect("a taken port ends the start")
        .unwrap();
    assert!(!status.success());
    assert!(lease().await.1 > before, "exited without the renewal");

    // A renewal that gets no answer does not hold up a start.
    drop(taken);
    let mut renewal = gate.close();
    let mut last = common::controller::Controller::spawn(&mut command());
    last.until(
        tokio::time::Instant::now() + Duration::from_secs(20),
        "renewal",
        renewal.changed(),
    )
    .await
    .unwrap();
    let held = tokio::time::Instant::now();
    ready(&mut last).await;
    assert!(held.elapsed() < Duration::from_secs(5), "{held:?}");
    gate.open.send_replace(true);
    assert_eq!(lease().await.0, generation);
    last.stop().await;
}

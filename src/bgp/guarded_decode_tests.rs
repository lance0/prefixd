use super::*;

fn route() -> pb::FlowSpecRouteEntry {
    pb::FlowSpecRouteEntry {
        components: vec![pb::FlowSpecComponent {
            r#type: 1,
            prefix: "192.0.2.1/32".into(),
            ..Default::default()
        }],
        actions: vec![pb::FlowSpecAction {
            action: Some(pb::flow_spec_action::Action::RedirectIp(
                pb::FlowSpecRedirectIp {
                    address: "192.0.2.99".into(),
                    copy: false,
                },
            )),
        }],
        peer_address: "0.0.0.0".into(),
        afi_safi: 3,
        extended_communities: vec![0x010c_c000_0263_0000],
        injection_owner: "guarded:profile.a".into(),
        lease_generation: Some(pb::LeaseGeneration {
            incarnation: 1,
            sequence: 1,
        }),
        lease_remaining_ms: Some(20_000),
        admission_revision: Some(7),
        ..Default::default()
    }
}

/// A lease generation needs both halves; either zero means none was issued.
#[test]
fn lease_generation_requires_nonzero_incarnation_and_sequence() {
    let stamp = |incarnation, sequence| {
        generation(Some(pb::LeaseGeneration {
            incarnation,
            sequence,
        }))
    };
    assert_eq!(
        stamp(2, 3).unwrap(),
        GuardedStamp {
            incarnation: 2,
            sequence: 3
        }
    );
    for (incarnation, sequence) in [(0, 3), (2, 0), (0, 0)] {
        assert!(
            stamp(incarnation, sequence).is_err(),
            "{incarnation}/{sequence}"
        );
    }
    assert!(generation(None).is_err());
    let window = pb::MutationWindow::from(GuardedStamp {
        incarnation: 2,
        sequence: 3,
    });
    assert_eq!((window.incarnation, window.sequence), (2, 3));
    let lease = pb::LeaseGeneration::from(GuardedStamp {
        incarnation: 2,
        sequence: 3,
    });
    assert_eq!((lease.incarnation, lease.sequence), (2, 3));
}

#[test]
fn guarded_readback_requires_exact_supported_action_and_lease_fields() {
    let valid = route();
    let decoded = decode_guarded(valid.clone(), 3).unwrap();
    assert_eq!(decoded.rule.owner, "profile.a");
    assert_eq!(decoded.rule.revision, 7);
    assert_eq!(decoded.rule.target.unwrap().to_string(), "192.0.2.99");
    for case in 0..13 {
        let mut bad = valid.clone();
        match case {
            0 => bad.extended_communities[0] |= 1, // copy/reserved bits cannot disappear
            1 => bad.extended_communities.push(bad.extended_communities[0]),
            2 => bad.ipv6_extended_communities = vec![vec![0; 20]],
            3 => bad.admission_revision = None,
            4 => bad.admission_revision = Some(0),
            5 => bad.injection_owner = "ordinary".into(),
            6 => bad.lease_generation = None,
            7 => bad.lease_remaining_ms = None,
            8 => bad.communities = vec![1],
            9 => bad.as_path = vec![64512],
            10 => {
                bad.actions[0].action = Some(pb::flow_spec_action::Action::RedirectIp(
                    pb::FlowSpecRedirectIp {
                        address: "192.0.2.99".into(),
                        copy: true,
                    },
                ))
            }
            11 => bad.components[0].prefix = "192.0.2.0/24".into(),
            12 => bad.actions.clear(),
            _ => unreachable!(),
        }
        assert!(decode_guarded(bad, 3).is_err(), "case {case}");
    }
}

fn status(code: Code, domain: &str, reason: Option<&str>) -> tonic::Status {
    let details = reason.map(|reason| prost_types::Any {
        type_url: "type.googleapis.com/google.rpc.ErrorInfo".into(),
        value: ErrorInfo {
            reason: reason.into(),
            domain: domain.into(),
        }
        .encode_to_vec(),
    });
    let rich = RpcStatus {
        code: code as i32,
        details: details.into_iter().collect(),
    };
    tonic::Status::with_details(code, "private diagnostic", rich.encode_to_vec().into())
}

#[test]
fn guarded_refusals_name_their_cause_and_other_failures_stay_unconfirmed() {
    let precondition = |reason| status(Code::FailedPrecondition, "rustbgpd", Some(reason));
    for (refused, expected) in [
        (
            precondition("WINDOW_NOT_LIVE"),
            GuardedRefusal::WindowNotLive,
        ),
        (
            precondition("REVISION_MISMATCH"),
            GuardedRefusal::RevisionMismatch,
        ),
        (
            precondition("OWNER_MISMATCH"),
            GuardedRefusal::OwnerMismatch,
        ),
        (precondition("KEY_UNOWNED"), GuardedRefusal::KeyUnowned),
        (
            precondition("GENERATION_NOT_LIVE"),
            GuardedRefusal::GenerationNotLive,
        ),
        (
            tonic::Status::resource_exhausted("window cap"),
            GuardedRefusal::ResourceExhausted,
        ),
        (
            tonic::Status::invalid_argument("bad"),
            GuardedRefusal::InvalidArgument,
        ),
        (
            tonic::Status::unimplemented("old"),
            GuardedRefusal::Unimplemented,
        ),
        (
            tonic::Status::permission_denied("role"),
            GuardedRefusal::PermissionDenied,
        ),
    ] {
        assert_eq!(GuardedRefusal::of(&refused), Some(expected));
        let text = guarded_status_error("AddGuardedFlowSpec", &refused).to_string();
        assert!(
            text.contains(&format!("refused ({})", expected.as_str()))
                && text.contains("nothing changed")
                && !text.contains("private"),
            "{text}"
        );
    }
    // The `reason` log field and error text are an operational surface: pin them.
    for (refusal, reason) in [
        (GuardedRefusal::InvalidArgument, "invalid_argument"),
        (GuardedRefusal::WindowNotLive, "window_not_live"),
        (GuardedRefusal::RevisionMismatch, "revision_mismatch"),
        (GuardedRefusal::OwnerMismatch, "owner_mismatch"),
        (GuardedRefusal::KeyUnowned, "key_unowned"),
        (GuardedRefusal::GenerationNotLive, "generation_not_live"),
        (GuardedRefusal::ResourceExhausted, "resource_exhausted"),
        (GuardedRefusal::Unimplemented, "unimplemented"),
        (GuardedRefusal::PermissionDenied, "permission_denied"),
    ] {
        assert_eq!(refusal.as_str(), reason);
    }
    for unknown in [
        tonic::Status::failed_precondition("WINDOW_NOT_LIVE"),
        status(Code::FailedPrecondition, "rustbgpd", None),
        precondition("A_NEW_REASON"),
        status(Code::FailedPrecondition, "other", Some("WINDOW_NOT_LIVE")),
        tonic::Status::unavailable("gone"),
        tonic::Status::deadline_exceeded("slow"),
        tonic::Status::cancelled("dropped"),
        tonic::Status::internal("panic"),
        tonic::Status::unknown("?"),
        tonic::Status::aborted("raced"),
    ] {
        assert_eq!(GuardedRefusal::of(&unknown), None, "{unknown:?}");
        let text = guarded_status_error("AddGuardedFlowSpec", &unknown).to_string();
        assert!(
            text.contains("outcome unconfirmed") && !text.contains("nothing changed"),
            "{text}"
        );
    }
}

#[test]
fn vpn_guarded_readback_preserves_scope_and_revision_payload() {
    use crate::domain::{VpnFlowSpecFamily, VpnFlowSpecIdentity};
    for (family, kind, prefix, target) in [
        (13, VpnFlowSpecFamily::Ipv4, "192.0.2.1/32", "192.0.2.99"),
        (
            14,
            VpnFlowSpecFamily::Ipv6,
            "2001:db8::1/128",
            "2001:db8::99",
        ),
    ] {
        let mut scoped = route();
        scoped.afi_safi = family;
        scoped.rd = "64500:40".into();
        scoped.route_targets = vec!["64500:777".into()];
        scoped.components[0].prefix = prefix.into();
        let ip: std::net::IpAddr = target.parse().unwrap();
        let mut action = vec![];
        match ip {
            std::net::IpAddr::V4(_) => action.push(0x010c_c000_0263_0000),
            std::net::IpAddr::V6(ip) => {
                let mut raw = vec![0, 12];
                raw.extend(ip.octets());
                raw.extend([0, 0]);
                scoped.ipv6_extended_communities = vec![raw];
            }
        }
        scoped.actions[0].action = Some(pb::flow_spec_action::Action::RedirectIp(
            pb::FlowSpecRedirectIp {
                address: target.into(),
                copy: false,
            },
        ));
        action.push(crate::domain::route_target_bytes("64500:777").unwrap());
        scoped.extended_communities = action;
        let decoded = decode_guarded(scoped.clone(), family).unwrap();
        assert_eq!(
            decoded.rule.nlri.scope,
            Some(VpnFlowSpecIdentity::new(kind, "64500:40").unwrap())
        );
        assert_eq!(decoded.rule.route_targets, ["64500:777"]);
        let encoded = encode_guarded(&decoded.rule).unwrap();
        assert_eq!(encoded.rd, "64500:40");
        assert_eq!(encoded.afi_safi, family);
        assert_eq!(encoded.route_targets, ["64500:777"]);
        assert!(encoded.extended_communities.is_empty());
        let mut changed = decoded.rule.clone();
        changed.route_targets = vec!["64500:778".into()];
        assert!(!decoded.rule.same_admission(&changed));
        changed = decoded.rule.clone();
        changed.nlri.scope = Some(VpnFlowSpecIdentity::new(kind, "64500:41").unwrap());
        assert!(!decoded.rule.same_admission(&changed));
        scoped.extended_communities.pop();
        assert!(
            decode_guarded(scoped, family).is_err(),
            "missing raw scope RT"
        );
    }
}

#[test]
fn guarded_duplicate_raw_targets_replay_without_typed_twins() {
    use crate::domain::{VpnFlowSpecFamily, VpnFlowSpecIdentity};
    let mut scoped = route();
    scoped.afi_safi = 13;
    scoped.rd = "64500:40".into();
    scoped.route_targets = vec!["64500:777".into(); 2];
    let rt = crate::domain::route_target_bytes("64500:777").unwrap();
    scoped.extended_communities.extend([rt, rt]);
    let decoded = decode_guarded(scoped.clone(), 13).unwrap();
    let encoded = encode_guarded(&decoded.rule).unwrap();
    assert!(encoded.route_targets.is_empty());
    assert_eq!(encoded.extended_communities, [rt, rt]);
    assert_eq!(
        foreign_match(scoped, 13).unwrap().scope,
        Some(VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv4, "64500:40").unwrap())
    );
}

#[test]
fn foreign_match_never_normalizes_scoped_fields_into_global_occupancy() {
    let baseline = route();
    assert_eq!(
        foreign_match(baseline.clone(), 3).unwrap().dst_prefix,
        "192.0.2.1/32"
    );
    let mut rd = baseline.clone();
    rd.rd = "64500:40".into();
    assert!(foreign_match(rd, 3).is_err());
    let mut targets = baseline;
    targets.route_targets = vec!["64500:777".into()];
    assert!(foreign_match(targets, 3).is_err());
}

#[cfg(feature = "test-utils")]
mod deadlines {
    use super::*;
    use crate::clock::ManualClock;
    use crate::fence::{ControllerFence, Turn};
    use std::collections::{HashMap, VecDeque};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    };
    use tokio::sync::{Mutex, Notify};

    #[derive(Clone, Default)]
    struct Service {
        /// Whether injection mutations wait on `mutation_gate` after entering.
        stall_mutations: Arc<AtomicBool>,
        mutation_entered: Arc<Notify>,
        mutation_gate: Arc<Notify>,
        guarded_mutations: Arc<AtomicUsize>,
        completed_mutations: Arc<AtomicUsize>,
        global_present: Arc<AtomicBool>,
        /// Local intent rows returned by family.
        routes: Arc<std::sync::Mutex<Vec<(i32, pb::FlowSpecRouteEntry)>>>,
        /// Alters each local intent view before it is returned.
        list_tamper: Arc<std::sync::Mutex<Option<ListTamper>>>,
        /// Replies that replace the default success, and the requests received.
        replies: Arc<std::sync::Mutex<Replies>>,
        requests: Arc<std::sync::Mutex<Vec<Received>>>,
        /// Scripted `ListFlowSpecRoutes` replies by family, served before the
        /// default view, and every listing request received.
        pages: Arc<std::sync::Mutex<HashMap<i32, VecDeque<Scripted>>>>,
        listed: Arc<std::sync::Mutex<Vec<pb::ListFlowSpecRequest>>>,
        stalled: Arc<Notify>,
    }

    type ListTamper = fn(&mut pb::ListFlowSpecResponse);
    /// `None` never answers.
    type Scripted = Option<std::result::Result<pb::ListFlowSpecResponse, tonic::Status>>;

    #[derive(Default)]
    struct Replies {
        issue: Option<pb::IssueMutationWindowResponse>,
        add: Option<pb::AddGuardedFlowSpecResponse>,
        renew: Option<pb::RenewGuardedLeaseResponse>,
        delete: Option<pb::DeleteGuardedFlowSpecResponse>,
    }

    #[derive(Debug, PartialEq)]
    enum Received {
        Issue(pb::IssueMutationWindowRequest),
        Add(pb::AddGuardedFlowSpecRequest),
        Renew(pb::RenewGuardedLeaseRequest),
        Delete(pb::DeleteGuardedFlowSpecRequest),
    }

    impl Service {
        fn received(&self, request: Received) {
            self.requests.lock().unwrap().push(request);
        }

        async fn mutate(&self) {
            self.guarded_mutations.fetch_add(1, SeqCst);
            self.mutation_entered.notify_one();
            if self.stall_mutations.load(SeqCst) {
                self.mutation_gate.notified().await;
            }
            self.completed_mutations.fetch_add(1, SeqCst);
        }
    }

    #[tonic::async_trait]
    impl pb::rib_service_server::RibService for Service {
        async fn list_flow_spec_routes(
            &self,
            request: Request<pb::ListFlowSpecRequest>,
        ) -> std::result::Result<tonic::Response<pb::ListFlowSpecResponse>, tonic::Status> {
            let request = request.into_inner();
            let family = request.afi_safi;
            self.listed.lock().unwrap().push(request);
            let scripted = self
                .pages
                .lock()
                .unwrap()
                .get_mut(&family)
                .and_then(VecDeque::pop_front);
            match scripted {
                Some(Some(reply)) => return reply.map(tonic::Response::new),
                Some(None) => {
                    self.stalled.notify_one();
                    std::future::pending::<()>().await;
                }
                None => {}
            }
            let received_routes: Vec<_> = self
                .routes
                .lock()
                .unwrap()
                .iter()
                .filter(|(held, _)| *held == family)
                .map(|(_, route)| pb::ReceivedFlowSpecRouteEntry {
                    route: Some(route.clone()),
                    validation: 1,
                    ..Default::default()
                })
                .collect();
            let mut response = pb::ListFlowSpecResponse {
                received_view: true,
                total_count: received_routes.len() as u64,
                received_routes,
                page_version: Some(pb::RoutePageVersion {
                    epoch: 1,
                    generation: 7,
                }),
                ..Default::default()
            };
            if let Some(tamper) = *self.list_tamper.lock().unwrap() {
                tamper(&mut response);
            }
            Ok(tonic::Response::new(response))
        }
    }

    #[tonic::async_trait]
    impl pb::injection_service_server::InjectionService for Service {
        async fn issue_mutation_window(
            &self,
            request: Request<pb::IssueMutationWindowRequest>,
        ) -> std::result::Result<tonic::Response<pb::IssueMutationWindowResponse>, tonic::Status>
        {
            self.received(Received::Issue(request.into_inner()));
            self.mutate().await;
            let reply = self.replies.lock().unwrap().issue;
            Ok(tonic::Response::new(reply.unwrap_or(
                pb::IssueMutationWindowResponse {
                    window: Some(stamp().into()),
                    window_remaining_ms: 30_000,
                },
            )))
        }
        async fn add_guarded_flow_spec(
            &self,
            request: Request<pb::AddGuardedFlowSpecRequest>,
        ) -> std::result::Result<tonic::Response<pb::AddGuardedFlowSpecResponse>, tonic::Status>
        {
            self.received(Received::Add(request.into_inner()));
            self.mutate().await;
            let reply = self.replies.lock().unwrap().add;
            Ok(tonic::Response::new(reply.unwrap_or(
                pb::AddGuardedFlowSpecResponse {
                    result: Some(pb::AddFlowSpecResponse { outcome: 1 }),
                    generation: Some(stamp().into()),
                },
            )))
        }
        async fn renew_guarded_lease(
            &self,
            request: Request<pb::RenewGuardedLeaseRequest>,
        ) -> std::result::Result<tonic::Response<pb::RenewGuardedLeaseResponse>, tonic::Status>
        {
            self.received(Received::Renew(request.into_inner()));
            self.mutate().await;
            let reply = self.replies.lock().unwrap().renew;
            Ok(tonic::Response::new(reply.unwrap_or(
                pb::RenewGuardedLeaseResponse {
                    generation: Some(stamp().into()),
                    lease_remaining_ms: 30_000,
                },
            )))
        }
        async fn delete_guarded_flow_spec(
            &self,
            request: Request<pb::DeleteGuardedFlowSpecRequest>,
        ) -> std::result::Result<tonic::Response<pb::DeleteGuardedFlowSpecResponse>, tonic::Status>
        {
            self.received(Received::Delete(request.into_inner()));
            self.mutate().await;
            let reply = self.replies.lock().unwrap().delete;
            Ok(tonic::Response::new(reply.unwrap_or(
                pb::DeleteGuardedFlowSpecResponse { outcome: 1 },
            )))
        }
        async fn delete_flow_spec(
            &self,
            _: Request<pb::DeleteFlowSpecRequest>,
        ) -> std::result::Result<tonic::Response<pb::DeleteFlowSpecResponse>, tonic::Status>
        {
            self.global_present.store(false, SeqCst);
            Ok(tonic::Response::new(pb::DeleteFlowSpecResponse {
                outcome: 1,
            }))
        }
    }

    fn stamp() -> GuardedStamp {
        GuardedStamp {
            incarnation: 1,
            sequence: 1,
        }
    }

    fn scoped_rule() -> GuardedRule {
        scoped_rule_family(VpnFlowSpecFamily::Ipv4)
    }

    fn scoped_rule_family(kind: VpnFlowSpecFamily) -> GuardedRule {
        let (family, prefix, target) = match kind {
            VpnFlowSpecFamily::Ipv4 => (13, "192.0.2.1/32", "192.0.2.99"),
            VpnFlowSpecFamily::Ipv6 => (14, "2001:db8::1/128", "2001:db8::99"),
        };
        let mut entry = route();
        entry.afi_safi = family;
        entry.rd = "64500:40".into();
        entry.route_targets = vec!["64500:777".into()];
        entry.components[0].prefix = prefix.into();
        entry.actions[0].action = Some(pb::flow_spec_action::Action::RedirectIp(
            pb::FlowSpecRedirectIp {
                address: target.into(),
                copy: false,
            },
        ));
        let mut extended = match kind {
            VpnFlowSpecFamily::Ipv4 => vec![0x010c_c000_0263_0000],
            VpnFlowSpecFamily::Ipv6 => vec![],
        };
        extended.push(route_target_bytes("64500:777").unwrap());
        entry.extended_communities = extended;
        entry.ipv6_extended_communities = match kind {
            VpnFlowSpecFamily::Ipv4 => vec![],
            VpnFlowSpecFamily::Ipv6 => {
                let mut raw = vec![0, 12];
                raw.extend(
                    "2001:db8::99"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets(),
                );
                raw.extend([0, 0]);
                vec![raw]
            }
        };
        decode_guarded(entry, family).unwrap().rule
    }

    async fn fixture() -> (
        Arc<RustBgpdAnnouncer>,
        Service,
        tokio::task::JoinHandle<std::result::Result<(), tonic::transport::Error>>,
    ) {
        let service = Service::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let incoming = futures_util::stream::unfold(listener, |listener| async move {
            Some((listener.accept().await.map(|(stream, _)| stream), listener))
        });
        let server = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(pb::rib_service_server::RibServiceServer::new(
                    service.clone(),
                ))
                .add_service(pb::injection_service_server::InjectionServiceServer::new(
                    service.clone(),
                ))
                .serve_with_incoming(incoming),
        );
        let channel = Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        (
            Arc::new(RustBgpdAnnouncer::new(channel, None)),
            service,
            server,
        )
    }

    async fn operation(speaker: &RustBgpdAnnouncer, rule: &GuardedRule, kind: u8) -> Result<()> {
        match kind {
            0 => speaker
                .issue_window(&rule.owner, 30, crate::fence::fixture::turn())
                .await
                .map(|_| ()),
            1 => speaker
                .add_guarded(rule, stamp(), 30, crate::fence::fixture::auth())
                .await
                .map(|_| ()),
            2 => speaker
                .renew_guarded(
                    &rule.owner,
                    stamp(),
                    stamp(),
                    30,
                    crate::fence::fixture::auth(),
                )
                .await
                .map(|_| ()),
            3 => {
                speaker
                    .delete_guarded(rule, crate::fence::fixture::turn())
                    .await
            }
            _ => unreachable!(),
        }
    }

    fn window(incarnation: u64, sequence: u64, remaining: u32) -> pb::IssueMutationWindowResponse {
        pb::IssueMutationWindowResponse {
            window: Some(pb::MutationWindow {
                incarnation,
                sequence,
            }),
            window_remaining_ms: remaining,
        }
    }

    /// Arguments are refused before any RPC; a reply must carry a whole
    /// window and a lifetime within the requested seconds.
    #[tokio::test]
    async fn issue_window_checks_arguments_before_rpc_and_reply_after() {
        let (speaker, service, server) = fixture().await;
        let turn = crate::fence::fixture::turn();
        let issued = speaker
            .issue_window("prefixd.scrub.a", 30, turn)
            .await
            .unwrap();
        assert_eq!((issued.stamp, issued.remaining_ms), (stamp(), 30_000));
        assert_eq!(
            service.requests.lock().unwrap().pop(),
            Some(Received::Issue(pb::IssueMutationWindowRequest {
                owner: "prefixd.scrub.a".into(),
                window_seconds: 30,
            }))
        );
        // Boundary arguments, with a reply lifetime inside the shortest window.
        service.replies.lock().unwrap().issue = Some(window(1, 1, 1_000));
        for (owner, seconds) in [(&*"a".repeat(64), 1), ("a", 120)] {
            speaker.issue_window(owner, seconds, turn).await.unwrap();
        }
        service.replies.lock().unwrap().issue = None;
        let sent = service.guarded_mutations.load(SeqCst);
        for (owner, seconds) in [
            ("a", 0),
            ("a", 121),
            ("", 30),
            (&*"a".repeat(65), 30),
            ("prefixd/scrub", 30),
        ] {
            assert!(
                speaker.issue_window(owner, seconds, turn).await.is_err(),
                "{owner:?} {seconds}"
            );
        }
        assert_eq!(service.guarded_mutations.load(SeqCst), sent, "no RPC");
        for reply in [
            window(0, 1, 30_000),
            window(1, 0, 30_000),
            window(1, 1, 0),
            window(1, 1, 30_001),
            pb::IssueMutationWindowResponse {
                window: None,
                window_remaining_ms: 30_000,
            },
        ] {
            service.replies.lock().unwrap().issue = Some(reply);
            assert!(
                speaker
                    .issue_window("prefixd.scrub.a", 30, turn)
                    .await
                    .is_err(),
                "{reply:?}"
            );
        }
        server.abort();
    }

    /// Add, renew and delete send the exact fenced payload and accept only
    /// definite outcomes and in-range lease replies.
    #[tokio::test]
    async fn guarded_mutations_send_fenced_payloads_and_check_replies() {
        let (speaker, service, server) = fixture().await;
        let rule = decode_guarded(route(), 3).unwrap().rule;
        let window = GuardedStamp {
            incarnation: 4,
            sequence: 5,
        };
        let generation = GuardedStamp {
            incarnation: 6,
            sequence: 7,
        };
        speaker
            .add_guarded(&rule, window, 30, crate::fence::fixture::auth())
            .await
            .unwrap();
        assert_eq!(
            service.requests.lock().unwrap().pop(),
            Some(Received::Add(pb::AddGuardedFlowSpecRequest {
                rule: Some(encode_guarded(&rule).unwrap()),
                lease: Some(pb::InjectionLease {
                    owner: rule.owner.clone(),
                    lease_seconds: 30,
                }),
                window: Some(window.into()),
                admission_revision: rule.revision,
            }))
        );
        // Created and unchanged are definite; a replacement is not this admission.
        for (outcome, accepted) in [(0, false), (1, true), (2, false), (3, true), (99, false)] {
            service.replies.lock().unwrap().add = Some(pb::AddGuardedFlowSpecResponse {
                result: Some(pb::AddFlowSpecResponse { outcome }),
                generation: Some(generation.into()),
            });
            let result = speaker
                .add_guarded(&rule, window, 30, crate::fence::fixture::auth())
                .await;
            assert_eq!(result.ok(), accepted.then_some(generation), "{outcome}");
        }
        service.replies.lock().unwrap().add = Some(pb::AddGuardedFlowSpecResponse {
            result: None,
            generation: Some(generation.into()),
        });
        assert!(
            speaker
                .add_guarded(&rule, window, 30, crate::fence::fixture::auth())
                .await
                .is_err()
        );

        assert_eq!(
            speaker
                .renew_guarded(
                    &rule.owner,
                    stamp(),
                    window,
                    30,
                    crate::fence::fixture::auth(),
                )
                .await
                .unwrap(),
            30_000
        );
        assert_eq!(
            service.requests.lock().unwrap().pop(),
            Some(Received::Renew(pb::RenewGuardedLeaseRequest {
                owner: rule.owner.clone(),
                generation: Some(stamp().into()),
                lease_seconds: 30,
                window: Some(window.into()),
            }))
        );
        for (held, remaining, accepted) in [
            (stamp(), 120_000, true),
            (stamp(), 0, false),
            (stamp(), 120_001, false),
            (generation, 30_000, false),
        ] {
            service.replies.lock().unwrap().renew = Some(pb::RenewGuardedLeaseResponse {
                generation: Some(held.into()),
                lease_remaining_ms: remaining,
            });
            let result = speaker
                .renew_guarded(
                    &rule.owner,
                    stamp(),
                    window,
                    30,
                    crate::fence::fixture::auth(),
                )
                .await;
            assert_eq!(
                result.ok(),
                accepted.then_some(remaining),
                "{held:?} {remaining}"
            );
        }

        speaker
            .delete_guarded(&rule, crate::fence::fixture::turn())
            .await
            .unwrap();
        let payload = encode_guarded(&rule).unwrap();
        assert_eq!(
            service.requests.lock().unwrap().pop(),
            Some(Received::Delete(pb::DeleteGuardedFlowSpecRequest {
                afi_safi: payload.afi_safi,
                components: payload.components,
                rd: payload.rd,
                owner: rule.owner.clone(),
                admission_revision: rule.revision,
            }))
        );
        for (outcome, accepted) in [(0, false), (1, true), (2, true), (99, false)] {
            service.replies.lock().unwrap().delete =
                Some(pb::DeleteGuardedFlowSpecResponse { outcome });
            assert_eq!(
                speaker
                    .delete_guarded(&rule, crate::fence::fixture::turn())
                    .await
                    .is_ok(),
                accepted,
                "{outcome}"
            );
        }
        server.abort();
    }

    /// A malformed local intent view or row fails the whole read; it is
    /// never treated as an empty or partial guarded inventory.
    #[tokio::test]
    async fn guarded_inventory_fails_closed_on_malformed_views_and_rows() {
        let (speaker, service, server) = fixture().await;
        let mut ours = route();
        ours.injection_owner = "guarded:prefixd.scrub.a".into();
        *service.routes.lock().unwrap() = vec![(3, ours.clone())];
        assert_eq!(speaker.guarded_inventory().await.unwrap().len(), 1);
        let mut revision_only = ours;
        revision_only.injection_owner.clear();
        let tampers: [ListTamper; 6] = [
            |r| r.received_view = false,
            |r| r.advertised_view = true,
            |r| r.routes = vec![Default::default()],
            |r| r.received_routes[0].validation = 2,
            |r| r.received_routes[0].path_id = 1,
            |r| r.received_routes[0].reason = "stale".into(),
        ];
        for (case, tamper) in tampers.into_iter().enumerate() {
            *service.list_tamper.lock().unwrap() = Some(tamper);
            assert!(speaker.guarded_inventory().await.is_err(), "case {case}");
        }
        *service.list_tamper.lock().unwrap() = None;
        // An admission revision without a guarded owner is decoded strictly.
        *service.routes.lock().unwrap() = vec![(3, revision_only)];
        assert!(speaker.guarded_inventory().await.is_err());
        server.abort();
    }

    /// ADR 030 R5: a destination-less rule that is not prefixd's return leg,
    /// guarded under another owner or unowned, occupies its key without
    /// failing the read; prefixd's own return leg is still decoded strictly.
    #[tokio::test]
    async fn foreign_destination_less_rules_occupy_their_keys_without_failing_the_read() {
        let (speaker, service, server) = fixture().await;
        let mut foreign = return_route();
        foreign.injection_owner = "guarded:other.tool".into();
        foreign.components[0].prefix = "192.0.2.2/32".into();
        foreign.communities = vec![1, 2];
        let unowned = pb::FlowSpecRouteEntry {
            components: vec![pb::FlowSpecComponent {
                r#type: 3,
                value: "==17".into(),
                ..Default::default()
            }],
            actions: vec![pb::FlowSpecAction {
                action: Some(pb::flow_spec_action::Action::TrafficRate(
                    pb::FlowSpecTrafficRate { rate: 0.0 },
                )),
            }],
            peer_address: "0.0.0.0".into(),
            afi_safi: 4,
            extended_communities: vec![0x8006_u64 << 48],
            communities: vec![(64496 << 16) | 7],
            ..Default::default()
        };
        // Negative control: the strict ordinary decoder refuses both shapes,
        // which made the whole guarded read fail before this change.
        let mut ordinary_foreign = foreign.clone();
        ordinary_foreign.injection_owner.clear();
        assert!(decode(ordinary_foreign, 3).is_err());
        assert!(decode(unowned.clone(), 4).is_err());
        *service.routes.lock().unwrap() = vec![(3, return_route()), (3, foreign), (4, unowned)];
        let inventory = speaker.guarded_inventory().await.unwrap();
        assert_eq!(
            inventory.len(),
            1,
            "only prefixd's own return leg is an entry"
        );
        assert_eq!(
            inventory[0].rule.export_community.as_deref(),
            Some("64496:100")
        );
        let foreign_key = FlowSpecNlri {
            dst_prefix: String::new(),
            src_prefix: Some("192.0.2.2/32".into()),
            protocol: Some(6),
            src_ports: vec![443],
            tcp_flags: Some(crate::bgp::syn_ack()),
            ..Default::default()
        };
        let unowned_key = FlowSpecNlri {
            dst_prefix: String::new(),
            protocol: Some(17),
            ..Default::default()
        };
        assert_eq!(inventory.other_matches.len(), 2);
        for key in [&foreign_key, &unowned_key] {
            assert!(inventory.has_key(key), "{key:?}");
            assert!(
                inventory
                    .other_matches
                    .iter()
                    .any(|other| other.dst_prefix.is_empty() && other.scope.is_none()),
                "kept destination-less, never normalized to a host"
            );
        }
        // A malformed row under prefixd's own owner still fails the read.
        let mut ours = return_route();
        ours.communities = vec![1, 2];
        *service.routes.lock().unwrap() = vec![(3, ours)];
        assert!(speaker.guarded_inventory().await.is_err());
        server.abort();
    }

    /// A slow guarded window, add, renew or delete call is bounded by the
    /// guarded deadline, sends once and never completes behind the caller's
    /// back. Two registered families remain visible to inventory reads.
    #[tokio::test]
    async fn bounded_guarded_calls_share_the_guarded_deadline() {
        for kind in 0..4 {
            let (speaker, service, server) = fixture().await;
            let rule = scoped_rule();
            speaker.register_scope(rule.nlri.scope.as_ref()).unwrap();
            speaker
                .register_scope(Some(
                    &VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv6, "64500:41").unwrap(),
                ))
                .unwrap();
            assert_eq!(speaker.inventory_families(), [3, 4, 13, 14]);
            service.stall_mutations.store(true, SeqCst);
            let caller = tokio::spawn(async move { operation(&speaker, &rule, kind).await });
            tokio::time::timeout(Duration::from_secs(30), service.mutation_entered.notified())
                .await
                .unwrap_or_else(|_| {
                    panic!("operation {kind}: no guarded call reached the speaker")
                });
            tokio::time::pause();
            let started = tokio::time::Instant::now();
            let result = caller.await.unwrap();
            let elapsed = started.elapsed();
            tokio::time::resume();
            let error = result.unwrap_err();
            assert!(
                error.to_string().contains("outcome unconfirmed"),
                "operation {kind}: {error}"
            );
            assert!(
                elapsed <= GUARDED_RPC_DEADLINE + Duration::from_millis(1),
                "operation {kind}: completed after {elapsed:?}"
            );
            assert_eq!(
                service.guarded_mutations.load(SeqCst),
                1,
                "operation {kind}"
            );
            assert_eq!(
                service.completed_mutations.load(SeqCst),
                0,
                "operation {kind}"
            );
            assert_eq!(
                service.requests.lock().unwrap().len(),
                1,
                "operation {kind}"
            );
            server.abort();
            let _ = server.await;
        }
    }

    /// Scoped guarded operations register their family before sending, so
    /// inventory reads include it without any capability read.
    #[tokio::test]
    async fn scoped_guarded_add_and_delete_register_their_family() {
        let (speaker, service, server) = fixture().await;
        assert_eq!(speaker.inventory_families(), [3, 4]);
        let ipv4 = scoped_rule_family(VpnFlowSpecFamily::Ipv4);
        speaker
            .add_guarded(&ipv4, stamp(), 30, crate::fence::fixture::auth())
            .await
            .unwrap();
        assert_eq!(speaker.inventory_families(), [3, 4, 13]);
        let ipv6 = scoped_rule_family(VpnFlowSpecFamily::Ipv6);
        speaker
            .delete_guarded(&ipv6, crate::fence::fixture::turn())
            .await
            .unwrap();
        assert_eq!(speaker.inventory_families(), [3, 4, 13, 14]);
        assert_eq!(service.requests.lock().unwrap().len(), 2);
        server.abort();
        let _ = server.await;
    }

    /// A stalled guarded call releases the caller locks at the guarded
    /// deadline without a retry, so an unrelated withdrawal waiting on the
    /// lifecycle mutex makes progress.
    #[tokio::test]
    async fn stalled_guarded_calls_release_caller_locks_without_retry() {
        for kind in 0..4 {
            let (speaker, service, server) = fixture().await;
            let rule = scoped_rule();
            speaker.register_scope(rule.nlri.scope.as_ref()).unwrap();
            speaker
                .register_scope(Some(
                    &VpnFlowSpecIdentity::new(VpnFlowSpecFamily::Ipv6, "64500:41").unwrap(),
                ))
                .unwrap();
            service.stall_mutations.store(true, SeqCst);
            service.global_present.store(true, SeqCst);
            // These caller locks model the runtime/admission guards held at the
            // production prepare, re-arm and withdrawal awaits.
            let runtime = Arc::new(Mutex::new(()));
            let lifecycle = Arc::new(Mutex::new(()));
            let held = (runtime.clone(), lifecycle.clone());
            let blocked_speaker = speaker.clone();
            let blocked = tokio::spawn(async move {
                let _runtime = held.0.lock().await;
                let _lifecycle = held.1.lock().await;
                let result = operation(&blocked_speaker, &rule, kind).await;
                (result, tokio::time::Instant::now())
            });
            tokio::time::timeout(Duration::from_secs(30), service.mutation_entered.notified())
                .await
                .unwrap_or_else(|_| {
                    panic!("operation {kind}: no guarded call reached the speaker")
                });
            let unrelated_speaker = speaker.clone();
            let dispatch = Arc::new(Notify::new());
            let resume_dispatch = dispatch.clone();
            let unrelated = tokio::spawn(async move {
                let _lifecycle = lifecycle.lock().await;
                // Network I/O resumes on real time after the paused deadline assertion.
                resume_dispatch.notified().await;
                unrelated_speaker
                    .withdraw(
                        &FlowSpecRule::new(
                            FlowSpecNlri {
                                dst_prefix: "192.0.2.2/32".into(),
                                ..Default::default()
                            },
                            FlowSpecAction::discard(),
                        ),
                        crate::fence::fixture::turn(),
                    )
                    .await
            });
            tokio::time::pause();
            let started = tokio::time::Instant::now();
            let (result, completed) = blocked.await.unwrap();
            let error = result.unwrap_err();
            // Tokio 1.53.3 runtime/time/mod.rs documents at most 1 ms upward timer rounding.
            assert!(
                completed.duration_since(started)
                    <= GUARDED_RPC_DEADLINE + Duration::from_millis(1),
                "operation {kind}: completed after {:?}, current clock {:?}",
                completed.duration_since(started),
                started.elapsed()
            );
            assert!(
                error.to_string().contains("outcome unconfirmed"),
                "operation {kind}: {error}"
            );
            assert_eq!(
                service.guarded_mutations.load(SeqCst),
                1,
                "operation {kind}"
            );
            tokio::time::resume();
            dispatch.notify_one();
            unrelated.await.unwrap().unwrap();
            assert!(
                !service.global_present.load(SeqCst),
                "queued global withdrawal made progress"
            );
            service.stall_mutations.store(false, SeqCst);
            service.mutation_gate.notify_one();
            assert_eq!(
                speaker
                    .renew_guarded(
                        "unrelated-owner",
                        stamp(),
                        stamp(),
                        30,
                        crate::fence::fixture::auth(),
                    )
                    .await
                    .unwrap(),
                30_000
            );
            server.abort();
            let _ = server.await;
        }
    }

    fn guarded_auth(
        lifetime: Duration,
    ) -> (Arc<ControllerFence>, Turn, ManualClock, jiff::Timestamp) {
        let now = jiff::Timestamp::now();
        let fence = Arc::new(ControllerFence::new(true));
        let turn = fence.begin_turn().unwrap();
        let clock = ManualClock::new(now);
        (fence, turn, clock, now + lifetime)
    }

    #[tokio::test]
    async fn lost_turn_or_expiry_before_guarded_call_sends_nothing() {
        for kind in ["add", "renew"] {
            let (speaker, service, server) = fixture().await;
            let rule = scoped_rule();
            let (fence, turn, clock, expires_at) = guarded_auth(Duration::from_secs(60));
            fence.set(false);
            fence.set(true);
            let auth = AddAuth::new(&turn, expires_at, &clock);
            let outcome = if kind == "add" {
                speaker
                    .add_guarded(&rule, stamp(), 30, auth)
                    .await
                    .map(drop)
            } else {
                speaker
                    .renew_guarded(&rule.owner, stamp(), stamp(), 30, auth)
                    .await
                    .map(drop)
            };
            assert!(
                matches!(outcome, Err(PrefixdError::FenceLost)),
                "{kind}: {outcome:?}"
            );
            assert_eq!(
                service.guarded_mutations.load(SeqCst),
                0,
                "{kind}: a lost turn reached the mutation"
            );
            assert!(service.requests.lock().unwrap().is_empty(), "{kind}");
            server.abort();
            let _ = server.await;

            let (speaker, service, server) = fixture().await;
            let rule = scoped_rule();
            let (_fence, turn, clock, expires_at) = guarded_auth(Duration::from_secs(5));
            let auth = AddAuth::new(&turn, expires_at, &clock);
            clock.advance(jiff::SignedDuration::from_secs(10));
            let outcome = if kind == "add" {
                speaker
                    .add_guarded(&rule, stamp(), 30, auth)
                    .await
                    .map(drop)
            } else {
                speaker
                    .renew_guarded(&rule.owner, stamp(), stamp(), 30, auth)
                    .await
                    .map(drop)
            };
            let error = outcome.unwrap_err();
            assert!(
                matches!(
                    &error,
                    PrefixdError::BgpAnnouncementFailed(message)
                        if message.contains("not sent: the mitigation expired")
                ),
                "{kind}: {error}"
            );
            assert_eq!(service.guarded_mutations.load(SeqCst), 0, "{kind}");
            assert!(service.requests.lock().unwrap().is_empty(), "{kind}");
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn expiry_during_slow_guarded_mutation_is_unconfirmed_and_never_retried() {
        for kind in ["add", "renew"] {
            let (speaker, service, server) = fixture().await;
            let rule = scoped_rule();
            service.stall_mutations.store(true, SeqCst);
            let (_fence, turn, clock, expires_at) = guarded_auth(Duration::from_secs(2));
            let auth = AddAuth::new(&turn, expires_at, &clock);
            let call = async {
                if kind == "add" {
                    speaker
                        .add_guarded(&rule, stamp(), 30, auth)
                        .await
                        .map(drop)
                } else {
                    speaker
                        .renew_guarded(&rule.owner, stamp(), stamp(), 30, auth)
                        .await
                        .map(drop)
                }
            };
            let (result, started) = tokio::join!(call, async {
                tokio::time::timeout(Duration::from_secs(30), service.mutation_entered.notified())
                    .await
                    .unwrap_or_else(|_| panic!("{kind}: no guarded call reached the speaker"));
                tokio::time::pause();
                tokio::time::Instant::now()
            });
            let elapsed = started.elapsed();
            tokio::time::resume();
            let error = result.unwrap_err();
            assert!(
                matches!(
                    &error,
                    PrefixdError::BgpAnnouncementFailed(message)
                        if message.contains("outcome unconfirmed")
                            && message.contains("the mitigation expired")
                ),
                "{kind}: {error}"
            );
            assert!(
                elapsed <= Duration::from_secs(2) + Duration::from_millis(1),
                "{kind}: completed after {elapsed:?}"
            );
            assert_eq!(service.guarded_mutations.load(SeqCst), 1, "{kind}");
            assert_eq!(service.requests.lock().unwrap().len(), 1, "{kind}");
            assert_eq!(service.completed_mutations.load(SeqCst), 0, "{kind}");
            server.abort();
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn lost_turn_after_guarded_send_is_unconfirmed_and_never_retried() {
        for kind in ["add", "renew"] {
            let (speaker, service, server) = fixture().await;
            let rule = decode_guarded(route(), 3).unwrap().rule;
            service.stall_mutations.store(true, SeqCst);
            let (fence, turn, clock, expires_at) = guarded_auth(Duration::from_secs(60));
            let auth = AddAuth::new(&turn, expires_at, &clock);
            let call = async {
                if kind == "add" {
                    speaker
                        .add_guarded(&rule, stamp(), 30, auth)
                        .await
                        .map(drop)
                } else {
                    speaker
                        .renew_guarded(&rule.owner, stamp(), stamp(), 30, auth)
                        .await
                        .map(drop)
                }
            };
            let control = async {
                tokio::time::timeout(Duration::from_secs(30), service.mutation_entered.notified())
                    .await
                    .unwrap_or_else(|_| panic!("{kind}: no guarded call reached the speaker"));
                fence.set(false);
                fence.set(true);
            };
            let (result, ()) = tokio::join!(call, control);
            let error = result.unwrap_err();
            assert!(
                matches!(
                    &error,
                    PrefixdError::BgpAnnouncementFailed(message)
                        if message.contains("outcome unconfirmed")
                            && message.contains("controller fence was lost")
                ),
                "{kind}: {error}"
            );
            assert_eq!(
                service.guarded_mutations.load(SeqCst),
                1,
                "{kind}: guarded mutations are never retried"
            );
            assert_eq!(service.requests.lock().unwrap().len(), 1, "{kind}");
            assert_eq!(service.completed_mutations.load(SeqCst), 0, "{kind}");
            server.abort();
            let _ = server.await;
        }
    }

    /// A plain local discard rule both readers accept: `list_active` returns
    /// it, and the guarded reader reports it as an occupied key.
    fn plain(host: u8) -> pb::ReceivedFlowSpecRouteEntry {
        let encoded = encode(&FlowSpecRule::new(
            FlowSpecNlri {
                dst_prefix: format!("192.0.2.{host}/32"),
                ..Default::default()
            },
            FlowSpecAction::discard(),
        ))
        .unwrap();
        pb::ReceivedFlowSpecRouteEntry {
            route: Some(pb::FlowSpecRouteEntry {
                components: encoded.components,
                actions: encoded.actions,
                peer_address: "0.0.0.0".into(),
                afi_safi: 3,
                extended_communities: vec![0x8006_u64 << 48],
                ..Default::default()
            }),
            validation: 1,
            ..Default::default()
        }
    }

    fn page(hosts: &[u8], token: &str, total: u64) -> Scripted {
        Some(Ok(pb::ListFlowSpecResponse {
            received_view: true,
            received_routes: hosts.iter().copied().map(plain).collect(),
            next_page_token: token.into(),
            total_count: total,
            page_version: Some(pb::RoutePageVersion {
                epoch: 1,
                generation: 7,
            }),
            ..Default::default()
        }))
    }

    fn aborted() -> Scripted {
        Some(Err(tonic::Status::aborted("FlowSpec view changed")))
    }

    /// Destinations each reader returned for the global families.
    async fn read(speaker: &RustBgpdAnnouncer, guarded: bool) -> Result<Vec<String>> {
        Ok(if guarded {
            let inventory = speaker.raw_guarded_inventory().await?;
            assert!(inventory.entries.is_empty());
            inventory
                .other_matches
                .into_iter()
                .map(|nlri| nlri.dst_prefix)
                .collect()
        } else {
            speaker
                .list_active()
                .await?
                .into_iter()
                .map(|rule| rule.nlri.dst_prefix)
                .collect()
        })
    }

    fn hosts(hosts: &[u8]) -> Vec<String> {
        hosts
            .iter()
            .map(|host| format!("192.0.2.{host}/32"))
            .collect()
    }

    /// (page_size, page_token) of each listing request for `family`.
    fn sent(service: &Service, family: i32) -> Vec<(u32, String)> {
        service
            .listed
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.afi_safi == family)
            .map(|request| (request.page_size, request.page_token.clone()))
            .collect()
    }

    fn walked(tokens: &[&str]) -> Vec<(u32, String)> {
        tokens.iter().map(|token| (1000, (*token).into())).collect()
    }

    /// Serves a fresh `script` for IPv4 FlowSpec to the ordinary reader, then
    /// to the guarded reader. IPv6 answers with an empty whole view. Returns
    /// `(guarded, result, family-3 requests)`; the requests show how far each
    /// walk went.
    async fn walk_both(
        script: fn() -> Vec<Scripted>,
    ) -> Vec<(bool, Result<Vec<String>>, Vec<(u32, String)>)> {
        let (speaker, service, server) = fixture().await;
        let mut outcomes = vec![];
        for guarded in [false, true] {
            service.listed.lock().unwrap().clear();
            service.pages.lock().unwrap().insert(3, script().into());
            let result = read(&speaker, guarded).await;
            if result.is_ok() {
                assert_eq!(sent(&service, 4), walked(&[""]), "guarded {guarded}");
            }
            outcomes.push((guarded, result, sent(&service, 3)));
        }
        server.abort();
        outcomes
    }

    fn message(result: &Result<Vec<String>>) -> String {
        result.as_ref().unwrap_err().to_string()
    }

    #[tokio::test]
    async fn readers_follow_page_tokens_to_rules_past_page_one() {
        for (guarded, result, sent) in
            walk_both(|| vec![page(&[1], "a", 3), page(&[2, 3], "", 3)]).await
        {
            assert_eq!(result.unwrap(), hosts(&[1, 2, 3]), "guarded {guarded}");
            assert_eq!(sent, walked(&["", "a"]), "guarded {guarded}");
        }
    }

    #[tokio::test]
    async fn readers_reject_stale_local_intent_on_later_pages() {
        fn stale_page(llgr: bool) -> Vec<Scripted> {
            let mut last = page(&[2], "", 2);
            let reply = last.as_mut().unwrap().as_mut().unwrap();
            let route = reply.received_routes[0].route.as_mut().unwrap();
            route.stale = !llgr;
            route.llgr_stale = llgr;
            vec![page(&[1], "a", 2), last]
        }
        let scripts: [fn() -> Vec<Scripted>; 2] = [|| stale_page(false), || stale_page(true)];
        for script in scripts {
            for (guarded, result, sent) in walk_both(script).await {
                assert!(
                    message(&result).contains("stale local FlowSpec"),
                    "guarded {guarded}"
                );
                assert_eq!(sent, walked(&["", "a"]));
            }
        }
    }

    #[tokio::test]
    async fn readers_fail_a_walk_that_repeats_a_token() {
        for (guarded, result, sent) in
            walk_both(|| vec![page(&[1], "a", 3), page(&[2], "b", 3), page(&[3], "a", 3)]).await
        {
            assert!(
                message(&result).contains("did not advance"),
                "guarded {guarded}"
            );
            assert_eq!(sent, walked(&["", "a", "b"]), "guarded {guarded}");
        }
    }

    fn inventory_counts() -> [[f64; 2]; 2] {
        ["ListFlowSpecRoutes", "GuardedListFlowSpecRoutes"].map(abort_counts)
    }

    #[tokio::test]
    async fn readers_restart_an_aborted_walk_from_the_first_page() {
        let _lock = crate::observability::METRICS_TEST_LOCK.lock().await;
        let before = inventory_counts();
        for (guarded, result, sent) in walk_both(|| {
            vec![
                page(&[1], "a", 2),
                aborted(),
                page(&[1], "a", 2),
                page(&[2], "", 2),
            ]
        })
        .await
        {
            assert_eq!(result.unwrap(), hosts(&[1, 2]), "guarded {guarded}");
            assert_eq!(sent, walked(&["", "a", "", "a"]), "guarded {guarded}");
        }
        assert_eq!(inventory_counts(), before.map(|[f, r]| [f, r + 1.0]));
    }

    #[tokio::test]
    async fn readers_fail_after_three_aborted_walks_instead_of_returning_empty() {
        let _lock = crate::observability::METRICS_TEST_LOCK.lock().await;
        let before = inventory_counts();
        for (guarded, result, sent) in walk_both(|| {
            [page(&[1], "a", 2), aborted()]
                .into_iter()
                .cycle()
                .take(6)
                .collect()
        })
        .await
        {
            assert!(message(&result).contains("Aborted: speaker's view changed during the read"));
            assert_eq!(
                sent,
                walked(&["", "a", "", "a", "", "a"]),
                "guarded {guarded}"
            );
        }
        assert_eq!(inventory_counts(), before.map(|[f, r]| [f + 3.0, r]));
    }

    #[tokio::test]
    async fn readers_fail_on_an_error_after_the_first_page() {
        for (guarded, result, sent) in walk_both(|| {
            vec![
                page(&[1], "a", 2),
                Some(Err(tonic::Status::invalid_argument("foreign page token"))),
            ]
        })
        .await
        {
            assert!(result.is_err(), "guarded {guarded}");
            assert_eq!(sent, walked(&["", "a"]), "guarded {guarded}");
        }
    }

    /// A later reply that changes the total count under the same page version
    /// fails the walk instead of returning the partial rows.
    #[tokio::test]
    async fn readers_fail_when_the_total_changes_with_the_same_page_version() {
        let _lock = crate::observability::METRICS_TEST_LOCK.lock().await;
        for (guarded, result, sent) in
            walk_both(|| vec![page(&[1], "a", 2), page(&[], "", 1)]).await
        {
            assert!(
                message(&result).contains("changed during the read"),
                "guarded {guarded}: {result:?}"
            );
            assert_eq!(sent, walked(&["", "a"]), "guarded {guarded}");
        }
    }

    #[tokio::test]
    async fn readers_fail_when_the_page_version_changes() {
        let _lock = crate::observability::METRICS_TEST_LOCK.lock().await;
        let before = inventory_counts();
        for (guarded, result, _) in walk_both(|| {
            let mut moved = page(&[2], "", 2);
            if let Some(Ok(reply)) = &mut moved {
                reply.page_version = Some(pb::RoutePageVersion {
                    epoch: 1,
                    generation: 8,
                });
            }
            vec![page(&[1], "a", 2), moved]
        })
        .await
        {
            assert!(
                message(&result).contains("speaker's view changed during the read"),
                "guarded {guarded}"
            );
        }
        assert_eq!(inventory_counts(), before.map(|[f, r]| [f + 1.0, r]));
    }

    /// Every reply must carry a page version, so a walk without one fails even
    /// when every other check holds.
    #[tokio::test]
    async fn readers_fail_without_a_page_version_on_any_reply() {
        fn unversioned(hosts: &[u8], token: &str, total: u64) -> Scripted {
            let mut reply = page(hosts, token, total);
            if let Some(Ok(reply)) = &mut reply {
                reply.page_version = None;
            }
            reply
        }
        let scripts: [fn() -> Vec<Scripted>; 2] = [
            || vec![unversioned(&[1], "a", 2), unversioned(&[2], "", 2)],
            || vec![unversioned(&[1, 2, 3], "", 3)],
        ];
        for (case, script) in scripts.into_iter().enumerate() {
            for (guarded, result, sent) in walk_both(script).await {
                assert!(
                    message(&result).contains("carried no page version"),
                    "case {case} guarded {guarded}: {result:?}"
                );
                assert_eq!(sent, walked(&[""]), "case {case} guarded {guarded}");
            }
        }
    }

    #[tokio::test]
    async fn readers_fail_when_a_paged_walk_misses_its_total() {
        let scripts: [fn() -> Vec<Scripted>; 2] = [
            || vec![page(&[1], "a", 3), page(&[2], "", 3)],
            || vec![page(&[1], "a", 0), page(&[2], "", 0)],
        ];
        let expected: [&[&str]; 2] = [&["", "a"], &[""]];
        for (case, script) in scripts.into_iter().enumerate() {
            for (guarded, result, sent) in walk_both(script).await {
                assert!(
                    message(&result).contains("count mismatch"),
                    "case {case} guarded {guarded}"
                );
                assert_eq!(
                    sent,
                    walked(expected[case]),
                    "case {case} guarded {guarded}"
                );
            }
        }
    }

    #[tokio::test]
    async fn readers_fail_when_a_single_page_misses_its_total() {
        for (guarded, result, sent) in walk_both(|| vec![page(&[1, 2], "", 3)]).await {
            assert!(
                message(&result).contains("count mismatch"),
                "guarded {guarded}"
            );
            assert_eq!(sent, walked(&[""]), "guarded {guarded}");
        }
        for (guarded, result, sent) in walk_both(|| vec![page(&[1, 2], "", 0)]).await {
            assert!(
                message(&result).contains("count mismatch"),
                "guarded {guarded}"
            );
            assert_eq!(sent, walked(&[""]), "guarded {guarded}");
        }
    }

    /// A single unpaged-looking reply with rows but no version or count is
    /// rejected, not treated as a whole view.
    #[tokio::test]
    async fn readers_reject_a_single_reply_without_version_or_count() {
        for (guarded, result, sent) in walk_both(|| {
            vec![Some(Ok(pb::ListFlowSpecResponse {
                received_view: true,
                received_routes: [1, 2, 3].map(plain).into(),
                ..Default::default()
            }))]
        })
        .await
        {
            assert!(
                message(&result).contains("carried no page version"),
                "guarded {guarded}"
            );
            assert_eq!(sent, walked(&[""]), "guarded {guarded}");
        }
        for (guarded, result, sent) in walk_both(|| {
            vec![Some(Ok(pb::ListFlowSpecResponse {
                received_view: true,
                received_routes: [1, 2, 3].map(plain).into(),
                page_version: Some(pb::RoutePageVersion {
                    epoch: 1,
                    generation: 7,
                }),
                ..Default::default()
            }))]
        })
        .await
        {
            assert!(
                message(&result).contains("count mismatch"),
                "guarded {guarded}"
            );
            assert_eq!(sent, walked(&[""]), "guarded {guarded}");
        }
    }

    /// A page that never answers fails the guarded walk at its per-family
    /// bound instead of the request's 30 s client deadline.
    #[tokio::test]
    async fn guarded_walk_fails_at_its_deadline_when_a_later_page_stalls() {
        let (speaker, service, server) = fixture().await;
        service
            .pages
            .lock()
            .unwrap()
            .insert(3, vec![page(&[1], "a", 2), None].into());
        let mut reader = tokio::spawn(async move { read(&speaker, true).await });
        // `stalled` uses notify_one, so a stall reached first leaves a permit.
        tokio::select! {
            biased;
            () = service.stalled.notified() => {}
            result = &mut reader => {
                panic!("stalled page never requested: the read returned first with {result:?}")
            }
        }
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let result = reader.await.unwrap();
        let elapsed = started.elapsed();
        assert!(result.is_err());
        // Tokio documents at most 1 ms of upward rounding on paused timers.
        assert!(
            elapsed <= GUARDED_RPC_DEADLINE + Duration::from_millis(1),
            "{elapsed:?}"
        );
        tokio::time::resume();
        server.abort();
    }

    /// One deadline spans pages, aborted attempts and backoff. No page here
    /// is slow, yet the walk stops at the ordinary reader's durable budget;
    /// without it the restarted walk would complete at about 120 s.
    #[tokio::test(start_paused = true)]
    async fn walk_deadline_spans_pages_attempts_and_backoff() {
        let _lock = crate::observability::METRICS_TEST_LOCK.lock().await;
        let [failed_before, recovered] = abort_counts("ListFlowSpecRoutes");
        let budget = RetryPolicy::Durable.attempt_deadline() * RetryPolicy::Durable.attempts();
        let mut script: VecDeque<Scripted> = vec![
            page(&[1], "a", 3),
            page(&[2], "b", 3),
            aborted(),
            page(&[1], "a", 3),
            page(&[2], "b", 3),
            page(&[3], "", 3),
        ]
        .into();
        let mut tokens = vec![];
        let started = tokio::time::Instant::now();
        let result = RustBgpdAnnouncer::local_intent_rows(
            "ListFlowSpecRoutes",
            3,
            budget,
            |status| failed("ListFlowSpecRoutes", status),
            |request| {
                tokens.push(request.page_token);
                let reply = script.pop_front().unwrap().unwrap();
                async move {
                    tokio::time::sleep(Duration::from_secs(20)).await;
                    reply
                }
            },
        )
        .await;
        let elapsed = started.elapsed();
        assert!(
            result
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("DeadlineExceeded"),
            "{result:?}"
        );
        assert_eq!(elapsed, budget);
        assert_eq!(tokens, ["", "a", "b", "", "a"]);
        assert_eq!(
            abort_counts("ListFlowSpecRoutes"),
            [failed_before + 1.0, recovered]
        );
    }
}

#[test]
fn vrf_redirect_actions_preserve_all_rt_forms_separately_from_scope_targets() {
    use crate::domain::{VpnFlowSpecFamily, VpnFlowSpecIdentity};
    for (family, kind, prefix) in [
        (13, VpnFlowSpecFamily::Ipv4, "192.0.2.1/32"),
        (14, VpnFlowSpecFamily::Ipv6, "2001:db8::1/128"),
    ] {
        for (input, canonical, expected_action) in [
            ("64500:888", "64500:888", 0x8008_fbf4_0000_0378u64),
            ("192.0.2.1:888", "192.0.2.1:888", 0x8108_c000_0201_0378),
            ("65536:888", "1.0:888", 0x8208_0001_0000_0378),
            ("0.64500:888", "0.64500:888", 0x8208_0000_fbf4_0378),
        ] {
            let mut scoped = route();
            scoped.afi_safi = family;
            scoped.rd = "64500:40".into();
            scoped.components[0].prefix = prefix.into();
            scoped.route_targets = vec!["64500:777".into()];
            let scope_target = crate::domain::route_target_bytes("64500:777").unwrap();
            scoped.extended_communities = vec![expected_action, scope_target];
            scoped.actions[0].action = Some(pb::flow_spec_action::Action::Redirect(
                pb::FlowSpecRedirect {
                    route_target: input.into(),
                },
            ));
            let held = decode_guarded(scoped.clone(), family).unwrap().rule;
            assert_eq!(held.target, None);
            assert_eq!(held.redirect_route_target.as_deref(), Some(canonical));
            assert_eq!(held.route_targets, ["64500:777"]);
            assert_eq!(
                held.nlri.scope,
                Some(VpnFlowSpecIdentity::new(kind, "64500:40").unwrap())
            );
            let replay = encode_guarded(&held).unwrap();
            let Some(pb::flow_spec_action::Action::Redirect(target)) =
                replay.actions[0].action.as_ref()
            else {
                panic!("expected VRF redirect")
            };
            assert_eq!(target.route_target, canonical);
            assert_eq!(replay.route_targets, ["64500:777"]);
            assert!(
                replay.extended_communities.is_empty(),
                "typed action and scope RT have no raw twins"
            );
            let mut changed = held.clone();
            changed.redirect_route_target = Some("64500:889".into());
            assert!(!held.same_admission(&changed));
            scoped.extended_communities[0] = scope_target;
            assert!(
                decode_guarded(scoped, family).is_err(),
                "scope RT cannot stand in for redirect action RT"
            );
        }
    }
}

/// A diversion return leg (ADR 030 R2): no destination, host source, TCP,
/// mirrored source ports, SYN+ACK and one standard community.
fn return_route() -> pb::FlowSpecRouteEntry {
    let component = |r#type, prefix: &str, value: &str| pb::FlowSpecComponent {
        r#type,
        prefix: prefix.into(),
        value: value.into(),
        ..Default::default()
    };
    pb::FlowSpecRouteEntry {
        components: vec![
            component(2, "192.0.2.1/32", ""),
            component(3, "", "==6"),
            component(6, "", "==443"),
            component(9, "", "0x0012/match"),
        ],
        communities: vec![(64496 << 16) | 100],
        injection_owner: "guarded:prefixd.scrub.a".into(),
        ..route()
    }
}

#[test]
fn return_leg_encodes_and_reads_back_exact_components_and_community() {
    let decoded = decode_guarded(return_route(), 3).unwrap().rule;
    assert_eq!(decoded.export_community.as_deref(), Some("64496:100"));
    assert_eq!(decoded.nlri.dst_prefix, "");
    assert_eq!(decoded.nlri.src_prefix.as_deref(), Some("192.0.2.1/32"));
    assert_eq!(decoded.nlri.src_ports, [443]);
    assert_eq!(decoded.nlri.tcp_flags, Some(crate::bgp::syn_ack()));
    let payload = encode_guarded(&decoded).unwrap();
    assert_eq!(payload.afi_safi, 3);
    assert_eq!(payload.communities, [(64496 << 16) | 100]);
    let wire: Vec<_> = payload
        .components
        .iter()
        .map(|c| (c.r#type, c.prefix.as_str(), c.value.as_str()))
        .collect();
    assert_eq!(
        wire,
        [
            (2, "192.0.2.1/32", ""),
            (3, "", "=6"),
            (6, "", "=443"),
            (9, "", "0x12")
        ],
        "ascending types and no destination component"
    );
    // The inbound leg keeps its bytes: no community is ever added.
    let inbound = encode_guarded(&decode_guarded(route(), 3).unwrap().rule).unwrap();
    assert!(inbound.communities.is_empty());
    // An IPv6 return leg takes its family from the source.
    let mut v6 = return_route();
    v6.afi_safi = 4;
    v6.components[0].prefix = "2001:db8::1/128".into();
    v6.extended_communities.clear();
    v6.ipv6_extended_communities =
        vec![hex::decode("000c20010db80000000000000000000000990000").unwrap()];
    v6.actions[0].action = Some(pb::flow_spec_action::Action::RedirectIp(
        pb::FlowSpecRedirectIp {
            address: "2001:db8::99".into(),
            copy: false,
        },
    ));
    let held = decode_guarded(v6, 4).unwrap().rule;
    assert_eq!(encode_guarded(&held).unwrap().afi_safi, 4);
    for case in 0..9 {
        let mut bad = return_route();
        match case {
            0 => bad.communities.clear(),
            1 => bad.communities.push(1 << 16),
            2 => bad.communities = vec![(65535 << 16) | 1],
            3 => bad.injection_owner = "guarded:other.tool".into(),
            4 => bad.components[0].prefix = "192.0.2.0/24".into(),
            5 => bad.components[0].r#type = 1,
            6 => bad.components[1].value = "==17".into(),
            7 => bad.components[3].value = "0x0002/match".into(),
            8 => bad.components.insert(
                0,
                pb::FlowSpecComponent {
                    r#type: 1,
                    prefix: "198.51.100.1/32".into(),
                    ..Default::default()
                },
            ),
            _ => unreachable!(),
        }
        assert!(decode_guarded(bad, 3).is_err(), "case {case}");
    }
    // Each unsupported return-leg path attribute refuses the leg on its own.
    let mut scoped = return_route();
    scoped.route_targets = vec!["64500:777".into()];
    scoped
        .extended_communities
        .push(crate::domain::route_target_bytes("64500:777").unwrap());
    let mut as_path = return_route();
    as_path.as_path = vec![64496];
    let mut peer = return_route();
    peer.peer_address = "192.0.2.254".into();
    let mut rd = return_route();
    rd.rd = "64500:40".into();
    let mut family = return_route();
    family.afi_safi = 4;
    for (name, bad) in [
        ("family", family),
        ("scope route target", scoped),
        ("AS path", as_path),
        ("peer", peer),
        ("rd", rd),
    ] {
        assert!(
            decode_guarded(bad, 3)
                .unwrap_err()
                .to_string()
                .contains("unsupported return-leg attributes"),
            "{name}"
        );
    }
    // An inbound host rule never carries the community.
    let mut inbound = route();
    inbound.injection_owner = "guarded:prefixd.scrub.a".into();
    inbound.communities = vec![(64496 << 16) | 100];
    assert!(decode_guarded(inbound, 3).is_err());
}

//! ADR 029: what a rule says about its transit providers while it lives and after
//! it ended, the health reason and the warning before the end.
use super::providers::*;
use super::renewal::{only, send};
use super::renewal_lease::leased_with;
use super::*;
use crate::bgp::{BlackholeSpeaker as _, PeerStatus, SessionState};
use crate::domain::Mitigation;
use crate::observability::metrics::METRICS_TEST_LOCK;

const EDGE: &str = "198.51.100.9";
const OTHER: &str = "198.51.100.10";
const NOT_CHECKED: &str = "Not checked yet. The next check starts within 30 seconds.";
const FAILED: &str = "The last check failed. See the controller log.";
const MISSING: &str = "The speaker did not have the route at the last check. prefixd adds it \
                       again and checks it in the next pass.";
const DIFFERENT: &str = "The speaker had a different route for this address at the last check. \
                         See the controller log.";
const LEFT_OUT: &str = "The attack can still fill this link.";

fn peers(up: &[&str], down: &[&str]) -> Vec<PeerStatus> {
    let peer = |address: &&str, state| PeerStatus {
        address: address.to_string(),
        state,
        ..Default::default()
    };
    (up.iter().map(|a| peer(a, SessionState::Established)))
        .chain(down.iter().map(|a| peer(a, SessionState::Active)))
        .collect()
}

/// `transit-a` behind two edge routers, `transit-b` as in [`providers`].
fn two_routers(settings: &mut Settings) {
    providers(settings);
    settings.blackhole.upstreams[1]
        .edge_routers
        .push(OTHER.parse().unwrap());
}

fn world(db: &Db) -> World {
    let w = World::with_playbooks(db, HOLE, two_routers);
    w.speaker.inner.set_peers(peers(&[EDGE, OTHER], &[]));
    w
}

async fn detail(w: &World, rule: &Mitigation) -> Value {
    let path = format!("{CREATE}/{}", rule.mitigation_id);
    let (status, answer) = w.call("GET", &path, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    answer
}

fn a(state: &str, warning: Option<&str>) -> Value {
    let mut line = json!({"name": "transit-a", "selected": true, "state": state});
    if let Some(warning) = warning {
        line["warning"] = json!(warning);
    }
    let left_out = json!({"name": "transit-b", "selected": false, "state": "not_selected",
        "warning": LEFT_OUT});
    json!([line, left_out])
}

async fn reconcile(w: &World) {
    let _ = reconciler(w).reconcile().await;
}

async fn reasons(w: &World) -> Vec<String> {
    let (status, answer) = w.call("GET", "/v1/health/detail", Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let codes = answer["reasons"].as_array().unwrap().iter();
    codes
        .map(|reason| reason["code"].as_str().unwrap().to_owned())
        .collect()
}

const REASON: &str = "upstream_blackhole_not_sent";

async fn not_sent(w: &World) -> bool {
    reasons(w).await.iter().any(|code| code == REASON)
}

/// Unknown until a pass that began after the last change saw the frozen route and
/// every edge router, and each cause of unknown has its own text.
async fn the_line_follows_the_last_pass(db: Db) {
    let w = world(&db);
    let mut feed = w.state.ws_broadcast.subscribe();
    let (status, created) = w.call("POST", CREATE, hole(HOST, &["transit-a"])).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["upstreams"], a("unknown", Some(NOT_CHECKED)));
    let message = serde_json::to_value(feed.try_recv().unwrap()).unwrap();
    assert_eq!(message["type"], "mitigation_created");
    assert_eq!(message["mitigation"]["upstreams"], created["upstreams"]);
    let rule = only(&w).await;
    let line = async || detail(&w, &rule).await["upstreams"].take();
    assert_eq!(line().await, a("unknown", Some(NOT_CHECKED)));

    let sent = a("sent_to_edge_router", Some("Drop not confirmed."));
    reconcile(&w).await;
    assert_eq!(line().await, sent);

    // A change of the row makes the last pass old.
    let mut changed = rule.clone();
    changed.updated_at += SignedDuration::from_micros(1);
    w.state.repo.update_mitigation(&changed).await.unwrap();
    assert_eq!(line().await, a("unknown", Some(NOT_CHECKED)));
    reconcile(&w).await;
    assert_eq!(line().await, sent);

    // One of two routers down, then down and withheld at the other.
    w.speaker.inner.set_peers(peers(&[EDGE], &[OTHER]));
    reconcile(&w).await;
    assert_eq!(line().await, a("waiting_for_session", None));
    let prefix: ipnet::IpNet = format!("{HOST}/32").parse().unwrap();
    let export = |address: &str, disposition| crate::bgp::PeerExport {
        peer_address: address.into(),
        disposition,
        reason: String::new(),
        explain_code: String::new(),
        detail: String::new(),
        advertised_path_id: 0,
    };
    use crate::bgp::ExportDisposition::*;
    for (routers, text) in [
        (
            vec![export(OTHER, NotEstablished), export(EDGE, Withheld)],
            "Edge router 198.51.100.9 is connected, but the speaker did not send it the route. \
             See the export evidence.",
        ),
        (
            vec![export(EDGE, NotEstablished), export(OTHER, Pending)],
            "Edge router 198.51.100.10 is connected, but the speaker did not send it the route. \
             See the export evidence.",
        ),
        (
            vec![export(EDGE, NotEstablished)],
            "Edge router 198.51.100.10 is not a peer of the speaker. Check edge_routers.",
        ),
    ] {
        w.speaker.inner.set_exports(prefix, Ok(routers));
        reconcile(&w).await;
        assert_eq!(line().await, a("unknown", Some(text)));
    }
    w.speaker.inner.set_exports(prefix, Err("seeded".into()));
    reconcile(&w).await;
    assert_eq!(line().await, a("unknown", Some(FAILED)));
    let all = vec![export(EDGE, Committed), export(OTHER, Committed)];
    w.speaker.inner.set_exports(prefix, Ok(all));
    reconcile(&w).await;
    assert_eq!(line().await, sent);
    w.speaker.fail_reads.store(true, SeqCst);
    reconcile(&w).await;
    assert_eq!(line().await, a("unknown", Some(FAILED)));
    w.speaker.fail_reads.store(false, SeqCst);

    // A route that this pass puts back counts from the next one.
    let frozen = w.speaker.routes().await.pop().unwrap();
    let turn = w.turn();
    (w.speaker.inner)
        .withdraw_blackhole(&prefix, frozen.owner(), &turn)
        .await
        .unwrap();
    reconcile(&w).await;
    assert_eq!(line().await, a("unknown", Some(MISSING)));
    reconcile(&w).await;
    assert_eq!(line().await, sent);

    let mut stripped = crate::domain::blackhole_rule(&rule).unwrap();
    stripped.large_communities.pop();
    (w.speaker.inner)
        .announce_blackhole(&stripped.route().unwrap(), crate::fence::fixture::auth())
        .await
        .unwrap();
    reconcile(&w).await;
    assert_eq!(line().await, a("unknown", Some(DIFFERENT)));
    reconcile(&w).await;
    assert_eq!(line().await, sent);
}

/// The provider is gone, or its marker is another one now. Its route stays.
async fn a_changed_provider_is_unknown(db: Db) {
    let first = world(&db);
    let rule = create(&first).await;
    for remove in [true, false] {
        let w = World::at(&db, first.clock.clone(), |settings| {
            two_routers(settings);
            if remove {
                settings.blackhole.upstreams.remove(1);
            } else {
                settings.blackhole.upstreams[1].marker = "64500:9:9".into();
            }
        });
        w.speaker.inner.set_peers(peers(&[EDGE, OTHER], &[]));
        reconcile(&w).await;
        reconcile(&w).await;
        let text = "Provider transit-a is no longer in the configuration, or its marker \
                    changed. prefixd cannot check its edge routers.";
        assert_eq!(
            detail(&w, &rule).await["upstreams"],
            a("unknown", Some(text))
        );
        assert!(not_sent(&w).await);
        assert_eq!(w.speaker.routes().await.len(), 1);
    }
}

/// A router that is down refuses nothing. The rule waits, and health says so.
async fn a_down_router_makes_the_rule_wait(db: Db) {
    let w = world(&db);
    w.speaker.inner.set_peers(peers(&[EDGE], &[OTHER]));
    let rule = create(&w).await;
    assert!(!not_sent(&w).await, "no pass has seen the rule yet");
    reconcile(&w).await;
    let waiting = a("waiting_for_session", None);
    assert_eq!(detail(&w, &rule).await["upstreams"], waiting);
    assert!(not_sent(&w).await);
    w.speaker.inner.set_peers(peers(&[EDGE, OTHER], &[]));
    reconcile(&w).await;
    assert!(!not_sent(&w).await);

    // A failed or partial pass read nothing: the reason stays, or comes.
    for before in [&[][..], &[OTHER]] {
        let up = if before.is_empty() {
            &[EDGE, OTHER][..]
        } else {
            &[EDGE]
        };
        w.speaker.inner.set_peers(peers(up, before));
        reconcile(&w).await;
        assert_eq!(not_sent(&w).await, !before.is_empty());
        w.speaker.fail_reads.store(true, SeqCst);
        reconcile(&w).await;
        assert!(not_sent(&w).await, "{before:?}");
        w.speaker.fail_reads.store(false, SeqCst);
        let prefix = format!("{HOST}/32").parse().unwrap();
        w.speaker.inner.set_exports(prefix, Err("seeded".into()));
        reconcile(&w).await;
        assert!(not_sent(&w).await, "{before:?}");
        w.speaker.inner.clear_exports();
    }
    let mut created = 1;
    // Its rows are unknown, not gone.
    if let Db::Mock(repo) = &db {
        w.speaker.inner.set_peers(peers(&[EDGE, OTHER], &[]));
        reconcile(&w).await;
        assert!(!not_sent(&w).await);
        repo.fail_pending_reads.store(true, SeqCst);
        reconcile(&w).await;
        assert!(not_sent(&w).await);
        repo.fail_pending_reads.store(false, SeqCst);
        // The speaker answered; only the pass failed. It did not see a later rule.
        assert_eq!(
            detail(&w, &rule).await["upstreams"],
            a("unknown", Some(FAILED))
        );
        let later = hole("203.0.113.41", &["transit-a"]);
        let (status, answer) = w.call("POST", CREATE, later).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        assert_eq!(answer["upstreams"], a("unknown", Some(NOT_CHECKED)));
        created += 1;
    }
    // No metric and no alert of its own.
    let metrics = w.state.fence.with_observation_epoch(|epoch| {
        crate::observability::metrics::gather_controller_metrics(&w.state, epoch)
    });
    let own: Vec<_> = (metrics.lines())
        // HTTP metrics name the change route. Still check the family and every other label.
        .filter(|line| {
            line.split(r#"route="/v1/mitigations/{id}/upstreams""#)
                .any(|part| part.contains("upstream") || part.contains("provider"))
        })
        .collect();
    assert!(own.is_empty(), "{own:?}");
    let alerts = std::mem::take(&mut *w.state.alerting.read().await.lock_notified());
    let kinds: Vec<_> = alerts.iter().map(|alert| alert.event_type).collect();
    assert_eq!(kinds, vec![AlertEventType::MitigationCreated; created]);
}

/// A standby checks nothing, whatever it saw while it was active. A controller in
/// dry-run mode checks an enforced rule, but adds nothing.
async fn a_controller_that_cannot_act_promises_nothing(db: Db) {
    let w = world(&db);
    let rule = create(&w).await;
    let standby = "This controller is in standby and does not check rules.";
    for fail in [None, Some(false), Some(true)] {
        if let Some(fail) = fail {
            w.speaker.fail_reads.store(fail, SeqCst);
            reconcile(&w).await;
        }
        w.state.fence.set(false);
        let line = detail(&w, &rule).await["upstreams"].take();
        assert_eq!(line, a("unknown", Some(standby)), "{fail:?}");
        w.state.fence.set(true);
    }
    // The peers are still those of the earlier turn as owner, the failure is new.
    let hole = w.speaker.routes().await[0].prefix();
    let failed = Err("ABORTED".to_owned());
    w.speaker.inner.set_exports(hole, failed);
    reconcile(&w).await;
    let line = detail(&w, &rule).await["upstreams"].take();
    assert_eq!(line, a("unknown", Some(FAILED)));

    let dry = World::at(&db, w.clock.clone(), |settings| {
        two_routers(settings);
        settings.mode = OperationMode::DryRun;
    });
    dry.speaker.inner.set_peers(peers(&[EDGE, OTHER], &[]));
    let line = async || detail(&dry, &rule).await["upstreams"].take();
    let unchecked = "Not checked yet. This controller is in dry-run mode.";
    assert_eq!(line().await, a("unknown", Some(unchecked)));
    reconcile(&dry).await;
    let missing = "The speaker did not have the route at the last check. This controller is in \
                   dry-run mode and does not add it.";
    assert_eq!(line().await, a("unknown", Some(missing)));
    assert_eq!(dry.speaker.inner.mutation_calls(), 0);
}

/// Our own route whose lease ran out is gone, not another one. That of another
/// owner is another one.
async fn a_lapsed_lease_is_a_missing_route(db: Db) {
    let w = leased_with(&db, Arc::new(ManualClock::new(now())), HOLE, |settings| {
        two_routers(settings);
        settings.blackhole.leased = true;
    });
    w.speaker.inner.set_peers(peers(&[EDGE, OTHER], &[]));
    let rule = create(&w).await;
    let route = w.speaker.routes().await.pop().unwrap();
    assert!(!route.owner().is_empty());
    for (owner, text) in [(route.owner(), MISSING), ("other.owner", DIFFERENT)] {
        (w.speaker.inner)
            .withdraw_blackhole(&route.prefix(), route.owner(), &w.turn())
            .await
            .unwrap();
        *w.speaker.expired.lock().unwrap() = vec![route.clone().with_owner(owner)];
        reconcile(&w).await;
        let line = detail(&w, &rule).await["upstreams"].take();
        assert_eq!(line, a("unknown", Some(text)), "{owner}");
        w.speaker.expired.lock().unwrap().clear();
        reconcile(&w).await;
    }
}

/// A simulation stores the selection and says nothing about delivery.
async fn a_simulation_has_no_delivery_line(db: Db) {
    let w = World::new(&db, |settings| {
        two_routers(settings);
        settings.mode = OperationMode::DryRun;
    });
    let (status, answer) = w.call("POST", CREATE, hole(HOST, &["transit-a"])).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let plain =
        json!([{"name": "transit-a", "selected": true}, {"name": "transit-b", "selected": false}]);
    assert_eq!(answer["upstreams"], plain);
    reconcile(&w).await;
    assert_eq!(detail(&w, &only(&w).await).await["upstreams"], plain);
    assert!(!not_sent(&w).await);
    assert_eq!(w.speaker.inner.mutation_calls(), 0);
}

fn not_connected(router: &str) -> String {
    format!(
        "withdrawn here. {router} was not connected and may still send this route to transit-a. \
         Check the router."
    )
}

const NOT_READ: &str = "The rule ended. prefixd could not check the edge routers for transit-a. \
                        Check the router.";

/// Withdrawal, expiry and the safelist each save the routers that may still have
/// the route, and the rule shows them afterwards.
async fn the_end_saves_the_routers_that_were_down(db: Db) {
    for how in ["withdraw", "expire", "safelist", "recheck", "bulk"] {
        for (up, down, fail, warning) in [
            (&[EDGE, OTHER][..], &[][..], false, None),
            (&[EDGE], &[OTHER], false, Some(not_connected(OTHER))),
            (
                &[],
                &[EDGE],
                false,
                Some(format!("{} {}", not_connected(EDGE), not_connected(OTHER))),
            ),
            (&[EDGE, OTHER], &[], true, Some(NOT_READ.to_owned())),
        ] {
            let db = db.fresh().await;
            let w = world(&db);
            let rule = create(&w).await;
            w.speaker.inner.set_peers(peers(up, down));
            w.speaker.inner.fail_sessions.store(fail, SeqCst);
            let id = rule.mitigation_id;
            let answer = match how {
                "withdraw" => {
                    let path = format!("{CREATE}/{id}/withdraw");
                    w.call("POST", &path, json!({"reason": "done"})).await
                }
                "bulk" => {
                    let path = format!("{CREATE}/withdraw");
                    let body = json!({"mitigation_ids": [id], "reason": "done"});
                    w.call("POST", &path, body).await
                }
                "safelist" => {
                    let body = json!({"prefix": format!("{HOST}/32"), "reason": "ours"});
                    w.call("POST", "/v1/safelist", body).await
                }
                "recheck" => {
                    db.exempt(&format!("{HOST}/32"), true).await;
                    reconcile(&w).await;
                    (StatusCode::OK, Value::Null)
                }
                _ => {
                    w.advance(600);
                    reconciler(&w).expiry_tick().await.unwrap();
                    (StatusCode::OK, Value::Null)
                }
            };
            assert!(answer.0.is_success(), "{how}: {answer:?}");
            let ended = w.state.repo.get_mitigation(id).await.unwrap().unwrap();
            assert!(!ended.is_active(), "{how}");
            assert!(w.speaker.routes().await.is_empty(), "{how}");
            let mut line = json!({"name": "transit-a", "selected": true});
            if let Some(warning) = &warning {
                line["warning"] = json!(warning);
            }
            let shown = json!([line]);
            assert_eq!(detail(&w, &rule).await["upstreams"], shown, "{how}");
            if how == "withdraw" {
                assert_eq!(answer.1["upstreams"], shown);
            }
            // Another process with nothing in memory shows the same.
            let next = World::at(&db, w.clock.clone(), two_routers);
            assert_eq!(detail(&next, &rule).await["upstreams"], shown, "{how}");
        }
    }
}

/// A rule of the enforced mode that ends in dry-run mode: the route may be at the
/// speaker and at the routers. Also if the enforced mode completes the end later.
async fn an_end_in_dry_run_mode_checks_nothing_and_warns(db: Db) {
    for how in ["withdraw", "expire", "later"] {
        let db = db.fresh().await;
        let w = world(&db);
        let rule = create(&w).await;
        let dry = World::at(&db, w.clock.clone(), |settings| {
            two_routers(settings);
            settings.mode = OperationMode::DryRun;
        });
        match how {
            "withdraw" => {
                let path = format!("{CREATE}/{}/withdraw", rule.mitigation_id);
                let (status, answer) = dry.call("POST", &path, json!({"reason": "done"})).await;
                assert_eq!(status, StatusCode::OK, "{answer}");
            }
            "expire" => {
                dry.advance(600);
                reconciler(&dry).expiry_tick().await.unwrap();
            }
            _ => {
                let repo = w.state.repo.as_ref();
                let end = crate::domain::request_withdrawal;
                end(
                    repo,
                    &rule,
                    false,
                    "system",
                    "test",
                    "done".into(),
                    false,
                    None,
                )
                .await
                .unwrap();
                reconcile(&w).await;
            }
        }
        assert_eq!(dry.speaker.inner.mutation_calls(), 0, "{how}");
        assert_eq!(dry.speaker.inner.session_reads.load(SeqCst), 0, "{how}");
        let ended = only_ended(&w, &rule).await;
        assert_eq!(ended, NOT_READ, "{how}");
    }
}

/// The warning of a rule with one provider that ended.
async fn only_ended(w: &World, rule: &Mitigation) -> Value {
    let row = w.state.repo.get_mitigation(rule.mitigation_id).await;
    assert!(!row.unwrap().unwrap().is_active());
    detail(w, rule).await["upstreams"][0]["warning"].take()
}

/// An end that finds every router connected removes no router saved before.
async fn a_clean_end_keeps_a_saved_router(db: Db) {
    let w = world(&db);
    let mut rule = create(&w).await;
    let saved = crate::domain::UnreachedRouter {
        provider: "transit-a".into(),
        router: Some(OTHER.parse().unwrap()),
    };
    let upstreams = rule.upstreams.as_mut().unwrap();
    upstreams.withdrawn_not_established = vec![saved];
    w.state.repo.update_mitigation(&rule).await.unwrap();
    assert_eq!(withdraw(&w, &rule).await, StatusCode::OK);
    assert_eq!(only_ended(&w, &rule).await, not_connected(OTHER));
}

/// A request waits for the speaker once, the delete and the session read
/// together. The scheduler has more time.
#[tokio::test(start_paused = true)]
async fn the_session_read_gets_the_rest_of_the_interactive_deadline() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (how, seconds) in [("withdraw", 3), ("expire", 5)] {
        let w = world(&Db::mock());
        let rule = create(&w).await;
        w.speaker.block_deletes.store(true, SeqCst);
        w.speaker.inner.stall_sessions.store(true, SeqCst);
        let started = tokio::time::Instant::now();
        let end = async {
            if how == "withdraw" {
                assert_eq!(withdraw(&w, &rule).await, StatusCode::OK);
            } else {
                w.advance(600);
                reconciler(&w).expiry_tick().await.unwrap();
            }
        };
        let speaker = async {
            w.speaker.delete_entered.notified().await;
            tokio::time::advance(std::time::Duration::from_secs(2)).await;
            w.speaker.release_delete.notify_one();
        };
        tokio::join!(end, speaker);
        assert_eq!(started.elapsed().as_secs(), seconds, "{how}");
        assert_eq!(only_ended(&w, &rule).await, NOT_READ, "{how}");
    }
}

/// The address or its prefix is gone: the rule stays until its end and warns.
async fn a_lost_address_warns_and_stays(db: Db) {
    let w = world(&db);
    let rule = create(&w).await;
    reconcile(&w).await;
    let stays = "The blackhole stays until its end; withdraw it if it is wrong.";
    let none = Inventory::new(vec![]);
    let kept = std::mem::replace(&mut *w.state.inventory.write().await, none);
    reconcile(&w).await;
    let text = format!("Drop not confirmed. The address is no longer in the inventory. {stays}");
    assert_eq!(
        detail(&w, &rule).await["upstreams"],
        a("sent_to_edge_router", Some(&text))
    );
    *w.state.inventory.write().await = kept;
    assert_eq!(
        detail(&w, &rule).await["upstreams"],
        a("sent_to_edge_router", Some("Drop not confirmed."))
    );

    let next = World::at(&db, w.clock.clone(), |settings| {
        two_routers(settings);
        settings.blackhole.upstreams[1].prefixes = vec!["192.0.2.0/24".parse().unwrap()];
    });
    next.speaker.inner.set_peers(peers(&[EDGE, OTHER], &[]));
    reconcile(&next).await;
    reconcile(&next).await;
    let text = format!(
        "Drop not confirmed. The address is no longer in the prefixes of this provider. {stays}"
    );
    assert_eq!(
        detail(&next, &rule).await["upstreams"],
        a("sent_to_edge_router", Some(&text))
    );
    assert_eq!(only(&next).await, rule);
    assert_eq!(next.speaker.routes().await.len(), 1);
}

async fn endings(w: &World) -> Vec<Alert> {
    let mut alerts = std::mem::take(&mut *w.state.alerting.read().await.lock_notified());
    alerts.retain(|alert| alert.event_type == AlertEventType::AttackEnding);
    alerts
}

fn text(rule: &Mitigation) -> String {
    format!(
        "prefixd withdraws this blackhole at {} UTC. Traffic to the address can return after \
         that. We cannot see if the attack has ended.",
        rule.expires_at.strftime("%H:%M")
    )
}

/// Once, ten minutes before the end or at once if less is left, with or without an
/// open attack, and never the warning of the open attack too.
async fn the_end_is_announced_once(db: Db) {
    for attack in [false, true] {
        let db = db.fresh().await;
        let w = world(&db);
        let mut window = AttackWindow::default();
        let mut request = hole(HOST, &["transit-a"]);
        request["ttl_seconds"] = json!(1800);
        assert_eq!(w.call("POST", CREATE, request).await.0, StatusCode::CREATED);
        let rule = only(&w).await;
        if attack {
            send(&w, at_host("b1", "ban")).await;
            assert_eq!(w.attack("b1").await.unwrap().rules.len(), 1);
        }
        // The open attack would warn from 15 minutes on.
        for seconds in [0, 900, 299] {
            w.advance(seconds);
            w.pass(&mut window).await;
            assert_eq!(endings(&w).await.len(), 0, "{seconds}");
        }
        w.advance(1);
        w.pass(&mut window).await;
        let sent = endings(&w).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0].message, text(&rule));
        assert_eq!(sent[0].victim_ip.as_deref(), Some(HOST));
        assert!(!sent[0].dry_run);
        for seconds in [0, 5, 300] {
            w.advance(seconds);
            w.pass(&mut window).await;
            assert_eq!(endings(&w).await.len(), 0, "{seconds}");
        }
        // Another end warns again, once.
        let mut moved = rule.clone();
        moved.expires_at += SignedDuration::from_mins(5);
        w.state.repo.update_mitigation(&moved).await.unwrap();
        for expected in [1, 0] {
            w.pass(&mut window).await;
            let sent = endings(&w).await;
            assert_eq!(sent.len(), expected);
            assert!(sent.iter().all(|alert| alert.message == text(&moved)));
        }
    }
}

async fn no_warning_for_an_end_that_is_not_ours(db: Db) {
    // A short one is announced at once; a waiting withdrawal and a simulation never.
    for (how, expected) in [("short", 1), ("pending", 0), ("simulated", 0), ("over", 0)] {
        let db = db.fresh().await;
        let w = World::with_playbooks(&db, HOLE, |settings| {
            two_routers(settings);
            if how == "simulated" {
                settings.mode = OperationMode::DryRun;
            }
        });
        let rule = create(&w).await;
        match how {
            "pending" => {
                w.speaker.withdraw_fault.store(1, SeqCst);
                assert_eq!(withdraw(&w, &rule).await, StatusCode::ACCEPTED);
            }
            "over" => w.advance(600),
            _ => w.advance(599),
        }
        w.settle().await;
        assert_eq!(endings(&w).await.len(), expected, "{how}");
    }
}

super::crossings::stores!(
    the_line_follows_the_last_pass,
    a_changed_provider_is_unknown,
    a_controller_that_cannot_act_promises_nothing,
    a_lapsed_lease_is_a_missing_route,
    a_down_router_makes_the_rule_wait,
    a_simulation_has_no_delivery_line,
    the_end_saves_the_routers_that_were_down,
    an_end_in_dry_run_mode_checks_nothing_and_warns,
    a_clean_end_keeps_a_saved_router,
    a_lost_address_warns_and_stays,
    the_end_is_announced_once,
    no_warning_for_an_end_that_is_not_ours,
);

async fn five(w: &World) {
    for host in 40..45 {
        let request = hole(&format!("203.0.113.{host}"), &["transit-a"]);
        assert_eq!(w.call("POST", CREATE, request).await.0, StatusCode::CREATED);
    }
    w.speaker.inner.session_reads.store(0, SeqCst);
}

/// Many rows that end together wait for one hanging session read, not one each.
#[tokio::test(start_paused = true)]
async fn a_batch_waits_for_the_sessions_once() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for how in ["pass", "tick", "bulk", "safelist"] {
        for hang in [true, false] {
            let w = world(&Db::mock());
            five(&w).await;
            let ids: Vec<_> = (w.rules().await.iter()).map(|r| r.mitigation_id).collect();
            // One more read would answer: only the count of reads would tell.
            (w.speaker.inner.stall_sessions).store(hang, SeqCst);
            let started = tokio::time::Instant::now();
            let own_read = match how {
                "pass" => {
                    w.advance(600);
                    reconcile(&w).await;
                    1
                }
                "tick" => {
                    w.advance(600);
                    reconciler(&w).expiry_tick().await.unwrap();
                    0
                }
                "bulk" => {
                    let path = format!("{CREATE}/withdraw");
                    let body = json!({"mitigation_ids": ids, "reason": "done"});
                    assert_eq!(w.call("POST", &path, body).await.0, StatusCode::OK);
                    0
                }
                _ => {
                    let body = json!({"prefix": "203.0.113.40/29", "reason": "ours"});
                    let (status, answer) = w.call("POST", "/v1/safelist", body).await;
                    assert!(status.is_success(), "{answer}");
                    0
                }
            };
            let waited = std::time::Duration::from_secs(if hang { 3 } else { 0 });
            assert_eq!(started.elapsed().as_secs(), waited.as_secs(), "{how}");
            let reads = w.speaker.inner.session_reads.load(SeqCst);
            assert_eq!(reads, 1 + own_read, "{how}");
            assert!(w.speaker.routes().await.is_empty(), "{how}");
            for id in ids {
                let row = w.state.repo.get_mitigation(id).await.unwrap().unwrap();
                assert!(!row.is_active(), "{how}");
                let saved = row.upstreams.unwrap().withdrawn_not_established;
                assert_eq!(saved.len(), usize::from(hang), "{how}");
                assert!(saved.iter().all(|entry| entry.router.is_none()));
            }
        }
    }
}

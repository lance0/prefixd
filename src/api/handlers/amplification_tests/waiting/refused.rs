//! The rule of the playbook an event selects is refused. The smaller rule that
//! the same source already has is renewed, and the refusal stays the answer.
use super::*;
use crate::error::ApiErrorCode;

/// `large` passes its gate at once, so its own rule decides.
pub(super) fn books(action: &str) -> String {
    BOOKS
        .replace("min_sources: 3", "min_sources: 1")
        .replace("police, rate_bps: 1000000", action)
}

/// A detector `discard` without ports is refused before correlation.
pub(in super::super) fn discard_books() -> String {
    books("discard")
}

/// The same database and speaker after a restart with other settings.
fn restart(
    f: &Fixture,
    clock: &Arc<ManualClock>,
    books: &str,
    tweak: impl FnOnce(&mut Settings),
) -> Fixture {
    let mut next = fixture_on(
        f.repo.clone(),
        f.speaker.clone(),
        OperationMode::Enforced,
        configured(books, tweak),
    );
    next.state = next.state.with_clock(clock.clone()).unwrap();
    next
}

/// The refusal of a grown event, and what it renewed.
pub(in super::super) fn split(error: PrefixdError) -> (PrefixdError, Option<Value>) {
    match error {
        PrefixdError::RefusedAndRenewed { refusal, renewed } => (*refusal, Some(renewed)),
        error => (error, None),
    }
}

async fn refuse(f: &Fixture, input: AttackEventInput) -> (PrefixdError, Option<Value>) {
    split(ban(f, input).await.unwrap_err())
}

/// The grown event is refused and no row changes.
async fn assert_lapses(f: &Fixture, id: &str, code: ApiErrorCode, case: &str) {
    let before = rows(f).await;
    let (error, renewed) = refuse(f, sized_event(id, "a", Some(5000))).await;
    assert_eq!(error.code(), code, "{case}: {error}");
    assert_eq!(renewed, None, "{case}");
    assert_eq!(rows(f).await, before, "{case}");
}

pub(super) async fn reject_audit(
    repo: &dyn RepositoryTrait,
) -> Vec<crate::observability::AuditEntry> {
    let params = crate::db::ListParams {
        limit: 100,
        ..Default::default()
    };
    let mut entries = repo.list_audit(&params).await.unwrap();
    entries.retain(|entry| entry.action == "reject");
    entries
}

type Tweak = fn(&mut Settings);

/// The reported lapse: the attack grows, the larger rule is refused every time,
/// and the working rule lives on instead of expiring under the attack.
#[tokio::test]
async fn a_refused_larger_rule_keeps_the_working_one() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let refusals: [(&str, &str, Tweak, ApiErrorCode, bool); 3] = [
        (
            "portless discard",
            "discard",
            |_| {},
            ApiErrorCode::DestinationPortsRequired,
            false,
        ),
        (
            "blackhole quota",
            "blackhole",
            |s| s.blackhole.max_active_per_pop = 0,
            ApiErrorCode::QuotaExceeded,
            true,
        ),
        (
            "blackhole disabled",
            "blackhole",
            |s| s.blackhole.enabled = false,
            ApiErrorCode::BlackholeDisabled,
            true,
        ),
    ];
    for (name, action, tweak, code, stored_event) in refusals {
        for correlation in [true, false] {
            let case = format!("{name}, correlation {correlation}");
            let start = |settings: &mut Settings| {
                settings.correlation.enabled = correlation;
                tweak(settings);
            };
            // Without a smaller rule, the same refusal has no details.
            let (bare, _) = waiting(&books(action), start);
            let (expected, none) = refuse(&bare, sized_event("l1", "a", Some(5000))).await;
            assert_eq!((expected.code(), none), (code, None), "{case}");

            let (f, clock) = waiting(&books(action), start);
            let earned = earn(&f, "s1", "a").await;
            let mutations = f.speaker.mutation_calls();
            let begin = clock.now();
            for (id, at) in [("l1", 100), ("l2", 200), ("l3", 300)] {
                clock.set(begin + SignedDuration::from_secs(at));
                let (error, renewed) = refuse(&f, sized_event(id, "a", Some(5000))).await;
                assert_eq!(error.code(), code, "{case}");
                assert_eq!(error.public_message(), expected.public_message(), "{case}");
                let now = clock.now();
                let mut row = earned.clone();
                row.updated_at = now;
                row.expires_at = now + SignedDuration::from_secs(120);
                row.unban_hold_requested_until = Some(now + SignedDuration::from_secs(30));
                assert_eq!(rows(&f).await, [row.clone()], "{case}");
                let renewed = renewed.unwrap_or_else(|| panic!("{case}: not renewed"));
                assert_eq!(
                    renewed,
                    json!({"mitigation_id": earned.mitigation_id, "action_type": "police",
                        "rate_bps": 2_000_000, "playbook": "small",
                        "expires_at": crate::time::rfc3339(row.expires_at)}),
                    "{case}"
                );
                let found = f.repo.find_ban_event_by_external_id("a", id).await.unwrap();
                assert_eq!(found.is_some(), stored_event, "{case}");
                if let Some(event) = found {
                    let outcome = event.outcome;
                    assert!(outcome.outcome_mitigation_ids.is_empty(), "{case}");
                    let note = format!("; renewed {} instead", earned.mitigation_id);
                    assert!(outcome.outcome_reason.unwrap().ends_with(&note), "{case}");
                }
                let audit = reject_audit(&*f.repo).await;
                let entry = audit.iter().find(|e| e.details["external_event_id"] == id);
                let details = &entry.unwrap().details;
                assert_eq!(details["renewed"], renewed, "{case}");
                assert_eq!(details["reason"], error.public_message(), "{case}");
                assert_eq!(details["stored"], stored_event, "{case}");
            }
            assert_eq!(f.speaker.mutation_calls(), mutations, "{case}");
            crate::scheduler::ReconciliationLoop::new(
                f.repo.clone(),
                f.speaker.clone(),
                30,
                false,
                f.state.fence.clone(),
            )
            .with_app_state(f.state.clone())
            .reconcile()
            .await
            .unwrap();
            assert_eq!(rows(&f).await[0].status, MitigationStatus::Active, "{case}");
        }
    }
}

/// `large` with rules whose match the configuration refuses, over a fallback.
fn amplified(rules: &str) -> String {
    let start = AMPLIFIED.find("          - {match: {src_ports").unwrap();
    let end = AMPLIFIED.find("  - name: small").unwrap();
    format!("{}{rules}{}", &AMPLIFIED[..start], &AMPLIFIED[end..])
        .replace("min_sources: 3", "min_sources: 1")
}

/// Each refusal reason that a host event can meet, from the event to the row.
#[tokio::test]
async fn each_reachable_refusal_reason_renews_or_does_not() {
    use ApiErrorCode::*;
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let police = |ttl: u32| {
        books("police, rate_bps: 1000000")
            .replace("ttl_seconds: 900", &format!("ttl_seconds: {ttl}"))
    };
    let rule = |matched: &str| {
        amplified(&format!(
            "          - {{match: {{{matched}}}, action: discard}}\n"
        ))
    };
    let packet = "src_ports: from_event, packet_length: {min: 1000, max: 1500}";
    let cases: Vec<(ApiErrorCode, String, Tweak, bool)> = vec![
        (
            TtlOutOfBounds,
            books("blackhole"),
            |s| s.blackhole.max_ttl_seconds = 899,
            true,
        ),
        // `large` would extend the same rule past the cap; `small` does not.
        (
            LifetimeCapExceeded,
            police(900),
            |s| s.guardrails.max_lifetime_seconds = Some(600),
            true,
        ),
        (
            TooManySourcePorts,
            rule("src_ports: [53, 123]"),
            |s| s.guardrails.max_ports = 1,
            true,
        ),
        (
            FragmentMatchNotAllowed,
            rule("fragment: non_first"),
            |s| s.guardrails.allow_fragment_match = false,
            true,
        ),
        (PacketLengthMatchNotAllowed, rule(packet), |_| {}, true),
        (
            QuotaExceeded,
            rule("fragment: non_first"),
            |s| s.quotas.max_active_per_customer = 1,
            true,
        ),
        (
            QuotaExceeded,
            rule("fragment: non_first"),
            |s| s.quotas.max_active_per_pop = 1,
            true,
        ),
        (
            QuotaExceeded,
            rule("fragment: non_first"),
            |s| s.quotas.max_active_global = 1,
            true,
        ),
        (
            NewMitigationRateExceeded,
            rule("fragment: non_first"),
            |s| s.quotas.max_new_per_minute = 1,
            true,
        ),
        (DestinationPortsRequired, discard_books(), |_| {}, true),
        (
            BlackholeDisabled,
            books("blackhole"),
            |s| s.blackhole.enabled = false,
            true,
        ),
        (
            InvalidBlackhole,
            books("blackhole"),
            |s| s.blackhole.next_hop_ipv4 = None,
            true,
        ),
        (
            BlackholeSourceNotAllowed,
            books("blackhole"),
            |s| s.blackhole.detector_sources.clear(),
            false,
        ),
        (
            PrefixLengthViolation,
            rule("fragment: non_first"),
            |s| s.guardrails.dst_prefix_maxlen = 31,
            false,
        ),
    ];
    for (code, books, tweak, renews) in cases {
        let vector = if books.contains("udp_amplification") {
            "udp_amplification"
        } else {
            "udp_flood"
        };
        let sized = |id: &str, bps| {
            let mut input = event(id, vector, Some(&[53, 123]));
            input.source = "a".into();
            input.bps = Some(bps);
            input
        };
        let (f, clock) = waiting(&books, |_| {});
        let earned = ban(&f, sized("s1", 5)).await.unwrap();
        assert_eq!(outcomes(&earned), [RuleOutcome::Created], "{code:?}");
        advance(&clock, 30);
        let f = restart(&f, &clock, &books, tweak);
        let before = rows(&f).await;
        let (error, renewed) = refuse(&f, sized("l1", 5000)).await;
        assert_eq!(error.code(), code, "{error}");
        assert_eq!(renewed.is_some(), renews, "{error}");
        let after = rows(&f).await;
        assert_eq!(
            after[0].expires_at > before[0].expires_at,
            renews,
            "{error}"
        );
        assert_eq!(after.len(), 1, "{error}");
    }

    // An action the speaker cannot encode, which a configuration load refuses.
    let (f, _) = waiting(&books("police, rate_bps: 1000000"), |_| {});
    earn(&f, "s1", "a").await;
    f.state.playbooks.write().await.value.playbooks[0].steps[0].rate_bps = Some(0);
    let (error, renewed) = refuse(&f, sized_event("l1", "a", Some(5000))).await;
    assert_eq!(error.code(), InvalidAction, "{error}");
    assert!(renewed.is_some());
}

/// The safelist, a pause and a shutdown stop every extension.
#[tokio::test]
async fn a_protected_destination_or_a_stopped_controller_renews_nothing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (action, code) in [
        ("discard", ApiErrorCode::DestinationPortsRequired),
        ("blackhole", ApiErrorCode::Safelisted),
    ] {
        let (f, _) = waiting(&books(action), |_| {});
        earn(&f, "s1", "a").await;
        f.repo
            .insert_safelist("203.0.113.0/28", "test", None)
            .await
            .unwrap();
        assert_lapses(&f, "l1", code, "safelist").await;
    }

    let (f, _) = waiting(&discard_books(), |_| {});
    earn(&f, "s1", "a").await;
    f.state.trigger_shutdown();
    assert_lapses(&f, "l1", ApiErrorCode::DestinationPortsRequired, "shutdown").await;

    let (f, _) = waiting(&discard_books(), |_| {});
    let before = [earn(&f, "s1", "a").await];
    let pop = &f.state.settings.pop;
    f.repo
        .set_automation(pop, true, "admin", None, None, None)
        .await
        .unwrap();
    assert_eq!(grow(&f, "l1", "a").await.status, "paused");
    assert_eq!(rows(&f).await, before);
}

/// `small` answers the same report, so ports it cannot use keep nothing.
#[tokio::test]
async fn ports_that_the_working_rule_does_not_match_keep_nothing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let mut quota = books("blackhole");
    quota = quota.replace("ttl_seconds: 900", "ttl_seconds: 300");
    for (case, books, ports, code) in [
        (
            "none allowed",
            discard_books(),
            80,
            ApiErrorCode::NoAllowedPorts,
        ),
        ("other ports", quota, 53, ApiErrorCode::QuotaExceeded),
    ] {
        let (f, _) = waiting(&books, |s| s.blackhole.max_active_per_pop = 0);
        earn(&f, "s1", "a").await;
        let before = rows(&f).await;
        let mut input = sized_event("l1", "a", Some(5000));
        input.top_dst_ports = Some(vec![ports]);
        let (error, renewed) = refuse(&f, input).await;
        assert_eq!((error.code(), renewed), (code, None), "{case}");
        assert_eq!(rows(&f).await, before, "{case}");
    }
}

/// With and without correlation, only the exact live rule that this source's own
/// alert still owns is renewed, inside its lifetime cap.
#[tokio::test]
async fn a_refusal_renews_only_what_current_policy_would_extend() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let code = ApiErrorCode::DestinationPortsRequired;
    for correlation in [true, false] {
        let start = |settings: &mut Settings| settings.correlation.enabled = correlation;
        for (cap, renews) in [(219, false), (220, true)] {
            let (f, clock) = waiting(&discard_books(), |settings| {
                start(settings);
                settings.guardrails.max_lifetime_seconds = Some(cap);
            });
            earn(&f, "s1", "a").await;
            advance(&clock, 100);
            if renews {
                let (_, renewed) = refuse(&f, sized_event("l1", "a", Some(5000))).await;
                assert!(renewed.is_some());
            } else {
                assert_lapses(&f, "l1", code, "lifetime cap").await;
            }
        }

        let (f, clock) = waiting(&discard_books(), start);
        earn(&f, "s1", "a").await;
        advance(&clock, 120);
        assert_lapses(&f, "l1", code, "expired").await;

        let (f, _) = waiting(&discard_books(), start);
        earn(&f, "s1", "b").await;
        assert_lapses(&f, "l1", code, "another source").await;

        let small = discard_books().find("  - name: small").unwrap();
        for (case, changed) in [
            (
                "rate",
                discard_books().replace("rate_bps: 2000000", "rate_bps: 3000000"),
            ),
            ("removed", discard_books()[..small].to_string()),
            (
                "now a blackhole",
                discard_books().replace("police, rate_bps: 2000000", "blackhole"),
            ),
        ] {
            let (f, _) = waiting(&discard_books(), start);
            earn(&f, "s1", "a").await;
            f.state.playbooks.write().await.value = Playbooks::from_yaml(&changed).unwrap();
            assert_lapses(&f, "l1", code, case).await;
        }

        // Another source extended it last, so no alert of `a` ends it any more.
        let (f, _) = waiting(&discard_books(), start);
        earn(&f, "s1", "a").await;
        let extended = ban(&f, sized_event("s2", "b", Some(5))).await.unwrap();
        assert_eq!(extended.status, "extended");
        assert_lapses(&f, "l1", code, "extended last by another source").await;

        // A withdrawal that waits for the speaker.
        let (f, _) = waiting(&discard_books(), start);
        let row = earn(&f, "s1", "a").await;
        let request = crate::domain::WithdrawalRequest::new(
            &row,
            false,
            "operator",
            "admin",
            "done".into(),
            true,
        )
        .unwrap();
        f.repo.begin_withdrawal(&request, None).await.unwrap();
        assert_lapses(&f, "l1", code, "pending withdrawal").await;

        // A blackhole is never renewed this way, leased or not.
        let blackhole = discard_books().replace("police, rate_bps: 2000000", "blackhole");
        let (f, _) = waiting(&blackhole, start);
        earn(&f, "s1", "a").await;
        assert_lapses(&f, "l1", code, "blackhole").await;
        let mut leased = rows(&f).await.remove(0);
        leased.action_params.blackhole.as_mut().unwrap().owner = "prefixd".into();
        f.repo.update_mitigation(&leased).await.unwrap();
        assert_lapses(&f, "l2", code, "leased blackhole").await;
    }

    // A rule admitted without a gate has not passed one since correlation is on.
    let (f, _) = waiting(&discard_books(), |s| s.correlation.enabled = false);
    earn(&f, "s1", "a").await;
    f.state.correlation_config.write().await.enabled = true;
    assert_lapses(&f, "l1", code, "no gate passed").await;
}

/// One rule's quota refusal is the answer, but another rule of the same event
/// met a conflict, so nothing is renewed.
#[tokio::test]
async fn a_mixed_refusal_renews_nothing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let books = AMPLIFIED.replace("min_sources: 3", "min_sources: 1");
    let sized = |id: &str, bps| {
        let mut input = event(id, "udp_amplification", Some(&[53]));
        input.source = "a".into();
        input.bps = Some(bps);
        input
    };
    for conflict in [false, true] {
        let (f, clock) = waiting(&books, |_| {});
        ban(&f, sized("s1", 5)).await.unwrap();
        advance(&clock, 30);
        if conflict {
            // A simulation owns the second of the two rules `large` would create.
            let (simulated, _) = waiting_in(OperationMode::DryRun, &books, |_| {});
            ban(&simulated, sized("l1", 5000)).await.unwrap();
            let rules = rows(&simulated).await;
            let fragment = rules.iter().find(|m| m.match_criteria.fragment.is_some());
            f.repo.insert_mitigation(fragment.unwrap()).await.unwrap();
        }
        let f = restart(&f, &clock, &books, |s| s.quotas.max_active_per_customer = 1);
        let before = rows(&f).await;
        let (error, renewed) = refuse(&f, sized("l1", 5000)).await;
        assert_eq!(error.code(), ApiErrorCode::QuotaExceeded, "{conflict}");
        assert_eq!(renewed.is_none(), conflict);
        assert_eq!(rows(&f).await == before, conflict);
    }
}

/// `source` only corroborates at this POP.
pub(super) fn corroborating(
    source: &str,
) -> std::collections::HashMap<String, crate::correlation::SourceConfig> {
    serde_json::from_value(json!({source: {
        "mode": "corroborating", "match_dimensions": ["pop"]}}))
    .unwrap()
}

pub(super) fn router_signal(
    state: &AppState,
    confidence: f32,
) -> crate::correlation::CorroboratingSignal {
    crate::correlation::CorroboratingSignal {
        signal_id: Uuid::new_v4(),
        source: "router".into(),
        vector: None,
        customer_id: None,
        pop: Some(state.settings.pop.clone()),
        service_id: None,
        interface: None,
        confidence: Some(confidence),
        weight: 1.0,
        ingested_at: Timestamp::now(),
        expires_at: Timestamp::now() + SignedDuration::from_secs(600),
        raw_details: None,
        attached_group_ids: Vec::new(),
    }
}

/// A real `PUT` that commits while the ban holds its quota read applies to the
/// next event. Under the old settings `small` lacks its second source.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn settings_saved_during_a_ban_apply_to_the_next_event() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let books = amplified("          - {match: {fragment: non_first}, action: discard}\n");
    // `small` has no gate of its own, so the global one decides.
    let cut = books.rfind("    correlation: {min_sources: 1}\n").unwrap();
    let books = [&books[..cut], books[cut..].split_once('\n').unwrap().1].concat();
    let sized = |id: &str, source: &str, bps| {
        let mut input = event(id, "udp_amplification", Some(&[53]));
        input.source = source.into();
        input.bps = Some(bps);
        input
    };
    for off in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (mut f, clock) = waiting(&books, |settings| {
            settings.correlation.min_sources = 2;
            settings.quotas.max_active_per_pop = 1;
        });
        Arc::get_mut(&mut f.state).unwrap().config_dir = dir.path().into();
        let waits = ban(&f, sized("s0", "b", 5)).await.unwrap();
        assert_eq!(waits.status, "awaiting_corroboration");
        let earned = ban(&f, sized("s1", "a", 5)).await.unwrap();
        assert_eq!(earned.status, "accepted");
        advance(&clock, 30);
        let before = rows(&f).await;

        let running = f.state.correlation_config.read().await;
        let mut config = running.value.clone();
        let revision = running.revision.clone();
        drop(running);
        if off {
            config.enabled = false;
        } else {
            config.min_sources = 1;
            config.sources = corroborating("a");
        }
        let request = axum::http::Request::put("/v1/config/correlation")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({"config": config, "revision": revision}).to_string(),
            ))
            .unwrap();
        let router = crate::api::create_test_router(f.state.clone());
        *f.repo.on_quota_read.lock().unwrap() = Some(Box::new(move || {
            use tower::ServiceExt;
            let saved = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(router.oneshot(request))
            });
            assert_eq!(saved.unwrap().status(), 200);
        }));
        let (error, renewed) = refuse(&f, sized("l1", "a", 5000)).await;
        assert!(f.repo.on_quota_read.lock().unwrap().is_none());
        assert_eq!(f.state.correlation_config.read().await.enabled, !off);
        assert_eq!(error.code(), ApiErrorCode::QuotaExceeded, "off {off}");
        assert_eq!(renewed, None, "off {off}");
        assert_eq!(rows(&f).await, before, "off {off}");

        let (error, renewed) = refuse(&f, sized("l2", "a", 5000)).await;
        let next = if off {
            ApiErrorCode::QuotaExceeded
        } else {
            ApiErrorCode::ValidationFailed
        };
        assert_eq!((error.code(), renewed.is_some()), (next, off));
    }
}

/// Every owner is refused before storage. The first refusal alone would renew,
/// but the other one is a conflict.
#[tokio::test]
async fn a_conflict_behind_the_answered_owner_refusal_renews_nothing() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let books = AMPLIFIED.replace("min_sources: 3", "min_sources: 1");
    let sized = |id: &str, bps| {
        let mut input = event(id, "udp_amplification", Some(&[53]));
        input.source = "a".into();
        input.bps = Some(bps);
        input
    };
    for conflict in [false, true] {
        let (f, clock) = waiting(&books, |_| {});
        ban(&f, sized("s1", 5)).await.unwrap();
        advance(&clock, 30);
        // Saved owners of both rules of `large`, with an action that no
        // speaker can encode.
        let (other, _) = waiting(&books, |_| {});
        ban(&other, sized("l1", 5000)).await.unwrap();
        for mut owner in rows(&other).await {
            owner.action_type = ActionType::Police;
            owner.action_params.rate_bps = Some(0);
            if conflict && owner.match_criteria.fragment.is_some() {
                owner.origin_mode = Some(OperationMode::DryRun);
            }
            f.repo.insert_mitigation(&owner).await.unwrap();
        }
        let before = rows(&f).await;
        assert_eq!(before.len(), 3);
        let (error, renewed) = refuse(&f, sized("l1", 5000)).await;
        assert_eq!(error.code(), ApiErrorCode::InvalidAction, "{conflict}");
        assert_eq!(renewed.is_none(), conflict);
        assert_eq!(rows(&f).await == before, conflict);
    }
}

/// `small` passes its own gate on the group, the cached signals and this event.
/// The refused event is not stored, and neither group nor signal changes.
pub(super) async fn assert_evidence_is_read_and_not_changed(
    controller: impl Fn(&str) -> Arc<AppState>,
) {
    use crate::correlation::SignalGroupFilter;
    let two = discard_books().replacen("min_sources: 1}", "min_sources: 2}", 2);
    let state = controller(&two);
    let send = async |id: &str, source: &str, bps: i64, confidence: f32| {
        let mut input = sized_event(id, source, Some(bps));
        input.confidence = Some(confidence);
        let grant = crate::api::auth::SourceGrant::for_test(source);
        handle_ban(state.clone(), &grant, input)
            .await
            .map(|(_, crate::api::error::Json(answer))| answer.status)
            .map_err(|AppError(error)| split(error).1.is_some())
    };
    assert_eq!(
        send("s0", "b", 5, 0.9).await.unwrap(),
        "awaiting_corroboration"
    );
    assert_eq!(send("s1", "a", 5, 0.9).await.unwrap(), "accepted");
    // The passed group is closed: this event alone is one source of two.
    assert_eq!(send("l1", "a", 5000, 0.9).await, Err(false));

    state.correlation_config.write().await.sources = corroborating("router");
    let signal = router_signal(&state, 0.9);
    let inserted = state.repo.insert_corroborating_signal(&signal).await;
    inserted.unwrap();
    let groups = async || {
        let page = crate::db::ListParams {
            limit: 100,
            ..Default::default()
        };
        let all = SignalGroupFilter::default();
        let groups = state.repo.list_signal_groups(&all, &page).await.unwrap();
        serde_json::to_value(groups).unwrap()
    };
    let before = groups().await;
    // A cached signal counts, as it would join the group of an admitted event.
    assert_eq!(send("l2", "a", 5000, 0.9).await, Err(true));
    // This event's own score counts too.
    assert_eq!(send("l3", "a", 5000, 0.0).await, Err(false));
    assert_eq!(groups().await, before);
    let mut dims = crate::correlation::EventDimensions::default();
    dims.add_pop(&state.settings.pop);
    let cached = state
        .repo
        .find_matching_corroborators("udp_flood", &dims, Timestamp::now())
        .await
        .unwrap();
    assert!(cached[0].attached_group_ids.is_empty());

    // An open group of another source is evidence, and gains no event.
    state.correlation_config.write().await.sources.clear();
    assert_eq!(send("l4", "a", 5000, 0.9).await, Err(false));
    let waits = send("s2", "b", 5, 0.9).await.unwrap();
    assert_eq!(waits, "awaiting_corroboration");
    let group = state.repo.find_open_group(VICTIM, "udp_flood").await;
    let id = group.unwrap().unwrap().group_id;
    let before = groups().await;
    assert_eq!(send("l5", "a", 5000, 0.9).await, Err(true));
    assert_eq!(groups().await, before);
    let members = state.repo.list_signal_group_events(id).await.unwrap();
    assert_eq!(members.len(), 1);
    for id in ["l1", "l2", "l3", "l4", "l5"] {
        let stored = state.repo.find_ban_event_by_external_id("a", id).await;
        assert!(stored.unwrap().is_none(), "{id}");
    }
}

#[tokio::test]
async fn the_gate_reads_fresh_evidence_and_changes_none() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    assert_evidence_is_read_and_not_changed(|books| waiting(books, |_| {}).0.state).await;
}

/// The larger alert does not take over the rule: its end leaves the rule to the
/// alert that earned it. The same refused event ID renews again.
#[tokio::test]
async fn a_refused_alert_leaves_the_episode_alone() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let books = discard_books()
        .replace("unban_hold_seconds: 60", "unban_hold_seconds: 0")
        .replace("unban_hold_seconds: 30", "unban_hold_seconds: 0");
    let (f, clock) = waiting(&books, |_| {});
    let path = "/v1/signals/alertmanager";
    let mut last = None;
    for (id, status, bps, expected) in [
        ("small", "firing", 5, "accepted"),
        ("large", "firing", 5000, "error"),
        ("large", "firing", 5000, "error"),
        ("large", "resolved", 5000, "no_active_mitigation"),
        ("small", "resolved", 5, "withdrawn"),
    ] {
        let answer = post(&f, path, alert(id, status, bps)).await;
        advance(&clock, 10);
        let result = &answer["results"][0];
        assert_eq!(result["status"], expected, "{id}: {answer}");
        if expected == "error" {
            let until = result["details"]["renewed"]["expires_at"].as_str();
            let until = until.unwrap().to_string();
            assert!(last.replace(until.clone()).is_none_or(|last| last < until));
        }
    }
    assert_eq!(rows(&f).await[0].status, MitigationStatus::Withdrawn);
}

/// A host unban does not name an alert, so the end of the larger one withdraws
/// the renewed rule, also inside one batch.
#[tokio::test]
async fn a_host_unban_withdraws_the_renewed_rule() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let books = discard_books()
        .replace("unban_hold_seconds: 60", "unban_hold_seconds: 0")
        .replace("unban_hold_seconds: 30", "unban_hold_seconds: 0");
    let (f, _) = waiting(&books, |s| s.correlation.enabled = false);
    let item = |id: &str, action: &str, bps: i64| {
        json!({"event_id": id, "timestamp": Timestamp::now(), "source": "a", "action": action,
            "victim_ip": VICTIM, "vector": "udp_flood", "bps": bps, "confidence": 0.9})
    };
    let events = [
        item("small", "ban", 5),
        item("large", "ban", 5000),
        item("large", "unban", 5000),
    ];
    let answer = post(&f, "/v1/events/batch", json!({"events": events})).await;
    let results = &answer["results"];
    assert_eq!(results[0]["status"], "accepted", "{answer}");
    assert_eq!(results[1]["code"], "destination_ports_required", "{answer}");
    let id = &results[0]["mitigation_id"];
    let renewed = &results[1]["details"]["renewed"]["mitigation_id"];
    assert_eq!(renewed, id, "{answer}");
    assert_eq!(results[2]["status"], "withdrawn", "{answer}");
    assert_eq!(&results[2]["mitigation_id"], id, "{answer}");
    assert_eq!(rows(&f).await[0].status, MitigationStatus::Withdrawn);
}

/// Every ingest route keeps the refusal, adds the renewed rule and stores its
/// later expiry.
#[tokio::test]
async fn every_ingest_route_names_the_renewed_rule() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for (path, body) in ingest_routes() {
        let mut answers = Vec::new();
        for earned in [false, true] {
            let (f, clock) = waiting(&discard_books(), |_| {});
            map_webhook(&f).await;
            if earned {
                post(&f, path, body("s1", 5)).await;
            }
            let before = rows(&f).await;
            advance(&clock, 50);
            let (status, answer) = answer_of(&f.state, path, body("l1", 5000)).await;
            let mut result = answer.get("results").map_or(&answer, |all| &all[0]).clone();
            assert_eq!(result["code"], "destination_ports_required", "{path}");
            let details = result.as_object_mut().unwrap().remove("details");
            assert_eq!(details.is_some(), earned, "{path}: {answer}");
            if let Some(details) = details {
                let now = clock.now();
                let mut row = before[0].clone();
                row.updated_at = now;
                row.expires_at = now + SignedDuration::from_secs(120);
                row.unban_hold_requested_until = Some(now + SignedDuration::from_secs(30));
                // The whole row, so also its last event.
                assert_eq!(rows(&f).await, [row.clone()], "{path}");
                let renewed = &details["renewed"];
                assert_eq!(renewed["mitigation_id"], row.mitigation_id.to_string());
                assert_eq!(renewed["expires_at"], crate::time::rfc3339(row.expires_at));
            }
            answers.push((status, result));
        }
        assert_eq!(answers[0], answers[1], "{path}");
        if ["/v1/events", "/v1/signals/fastnetmon"].contains(&path) {
            assert_eq!(answers[0].0, 422, "{path}");
        }
    }
}

/// A renewal that fails changes neither the refusal nor the rule.
#[tokio::test]
async fn a_failed_renewal_answers_the_refusal_alone() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let code = ApiErrorCode::DestinationPortsRequired;
    let (f, _) = waiting(&discard_books(), |_| {});
    earn(&f, "s1", "a").await;
    f.repo.fail_unban_reads.store(true, SeqCst);
    assert_lapses(&f, "l1", code, "rules").await;
    f.repo.fail_unban_reads.store(false, SeqCst);
    f.repo.fail_safelist.store(true, SeqCst);
    assert_lapses(&f, "l1", code, "safelist").await;
    f.repo.fail_safelist.store(false, SeqCst);

    // A controller that loses the fence answers standby, as for any refusal.
    let fence = f.state.fence.clone();
    *f.repo.before_extension_commit.lock().unwrap() = Some(Box::new(move || fence.set(false)));
    let before = rows(&f).await;
    let (error, renewed) = refuse(&f, sized_event("l1", "a", Some(5000))).await;
    assert_eq!(error.status_code(), 503, "{error}");
    assert_eq!((renewed, rows(&f).await), (None, before));
    f.state.fence.set(true);
    let (_, renewed) = refuse(&f, sized_event("l1", "a", Some(5000))).await;
    assert!(renewed.is_some());
}

/// A safelist entry, a pause or a withdrawal that lands after the renewal read
/// its owner wins over the write.
#[tokio::test]
async fn a_change_between_the_read_and_the_write_wins() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    for case in ["control", "safelist", "pause", "withdrawal"] {
        let (f, clock) = waiting(&discard_books(), |_| {});
        let row = earn(&f, "s1", "a").await;
        advance(&clock, 30);
        let pause = Arc::new(crate::db::MockPause::default());
        *f.repo.after_active_read.lock().unwrap() = Some(pause.clone());
        let change = async {
            pause.entered.notified().await;
            match case {
                "safelist" => {
                    let added = f.repo.insert_safelist("203.0.113.0/28", "test", None);
                    added.await.unwrap();
                }
                "pause" => {
                    let pop = &f.state.settings.pop;
                    let paused = f.repo.set_automation(pop, true, "admin", None, None, None);
                    paused.await.unwrap();
                }
                "withdrawal" => {
                    let request = crate::domain::WithdrawalRequest::new(
                        &row,
                        false,
                        "operator",
                        "admin",
                        "done".into(),
                        true,
                    )
                    .unwrap();
                    f.repo.begin_withdrawal(&request, None).await.unwrap();
                }
                _ => {}
            }
            pause.release.notify_one();
        };
        let refusal = refuse(&f, sized_event("l1", "a", Some(5000)));
        let both = async { tokio::join!(refusal, change) };
        let ((error, renewed), ()) = tokio::time::timeout(std::time::Duration::from_secs(5), both)
            .await
            .expect("the owner read is held and released");
        assert_eq!(error.code(), ApiErrorCode::DestinationPortsRequired);
        assert_eq!(renewed.is_some(), case == "control", "{case}");
        let after = rows(&f).await[0].expires_at;
        assert_eq!(after > row.expires_at, case == "control", "{case}");
    }
}

/// An observing playbook above, below or equal to the small one changes nothing
/// about the renewal, and one that itself observes renews nothing.
#[tokio::test]
async fn an_observing_playbook_changes_no_renewal_after_a_refusal() {
    let _metrics = METRICS_TEST_LOCK.lock().await;
    let plain = discard_books();
    let mut cases = vec![("none", plain.clone())];
    for (name, floor, rate, ttl) in [("tuned", 0, 3_000_000, 600), ("equal", 1, 2_000_000, 120)] {
        let observer = format!(
            "  - name: {name}
    mode: observe
    match: {{vector: udp_flood, min_bps: {floor}}}
    correlation: {{min_sources: 1}}
    unban_hold_seconds: 30
    steps: [{{action: police, rate_bps: {rate}, ttl_seconds: {ttl}}}]
"
        );
        let small = "  - name: small";
        cases.push((name, plain.replace(small, &format!("{observer}{small}"))));
        if name == "tuned" {
            // Below, only a different match is not covered by `small`.
            cases.push(("below", format!("{plain}{observer}")));
        }
    }
    let mut expected = None;
    for (case, books) in cases {
        let (f, clock) = waiting(&books, |_| {});
        let earned = earn(&f, "s1", "a").await;
        advance(&clock, 100);
        let (error, renewed) = refuse(&f, sized_event("l1", "a", Some(5000))).await;
        let renewed = renewed.unwrap_or_else(|| panic!("{case}: not renewed"));
        let rows = rows(&f).await;
        assert_eq!(rows.len(), 1, "{case}");
        let left = |at: Timestamp| (at - clock.now()).as_secs();
        let result = (
            error.code(),
            error.public_message(),
            renewed["playbook"].clone(),
            renewed["rate_bps"].clone(),
            rows[0].mitigation_id == earned.mitigation_id,
            left(rows[0].expires_at),
            rows[0].unban_hold_requested_until.map(left),
            rows[0].policy_record().unwrap().selection.clone(),
            f.speaker.mutation_calls(),
        );
        assert_eq!(result.2, "small", "{case}");
        assert_eq!(result, *expected.get_or_insert(result.clone()), "{case}");

        let mut guard = f.state.playbooks.write().await;
        let mut books = guard.value.playbooks.iter_mut();
        let small = books.find(|book| book.name == "small").unwrap();
        small.mode = Some(crate::config::PlaybookMode::Observe);
        drop(guard);
        let code = ApiErrorCode::DestinationPortsRequired;
        assert_lapses(&f, "l2", code, case).await;
    }
}

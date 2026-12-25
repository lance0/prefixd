//! Open attacks where they meet another feature.
use super::renewal::{only, send};
use super::*;
use crate::observability::metrics::METRICS_TEST_LOCK;

/// `configured` is the only difference: the entry is stored and deleted in both
/// runs, and the stored safelist admits the ban in both.
async fn deleted_entry(db: &Db, configured: bool) -> (Option<Value>, usize, StatusCode) {
    let entry = format!("{VICTIM}/32");
    let w = World::new(db, |s| {
        s.safelist.prefixes.clear();
        if configured {
            s.safelist.prefixes.push(entry.clone());
        }
    });
    // The first controller to hold the fence imports it.
    let repo = &w.state.repo;
    repo.insert_safelist(&entry, "config", Some("from prefixd.yaml"))
        .await
        .unwrap();
    let (status, answer) = w.event(ban("refused")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let path = format!("/v1/safelist/{entry}");
    let (status, answer) = w.call("DELETE", &path, Value::Null).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");

    assert_eq!(send(&w, ban("kept")).await["status"], "accepted");
    super::renewal::advance(db, &w, 60).await;
    let detail = super::ending_life::detail(&w, "kept").await;
    let listed = detail["attack"]["rules"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "{detail}");
    let blocked = listed[0].get("renewal_blocked_reason").cloned();
    let turn = w.turn();
    let renewed = crate::scheduler::renewal::renew_due(&w.state, &turn)
        .await
        .unwrap();
    let rule = only(&w).await.mitigation_id;
    let longer = json!({"ttl_seconds": 600, "reason": "attack goes on"});
    let (extended, _) = w
        .call("POST", &format!("/v1/mitigations/{rule}/extend"), longer)
        .await;
    (blocked, renewed, extended)
}

async fn a_deleted_configured_safelist_entry_does_not_stop_renewal(db: Db) {
    let expected = (None, 1, StatusCode::OK);
    assert_eq!(deleted_entry(&db, false).await, expected, "not configured");
    if let Db::Postgres(pool) = &db {
        reset(pool).await;
    }
    let db = match db {
        Db::Mock(_) => Db::mock(),
        postgres => postgres,
    };
    assert_eq!(deleted_entry(&db, true).await, expected, "configured");
}

const EXEMPT: &str = "203.0.113.10/31";

/// What a refused ban for this host answers, stores, audits and leaves of its
/// signal group, without its event ID and address.
async fn refused(w: &World, vector: &str, id: &str, victim: &str) -> String {
    let mut body = ban_for(id, victim);
    body["vector"] = json!(vector);
    refusal(w, id, victim, w.event(body).await).await
}

async fn refusal(w: &World, id: &str, victim: &str, answer: (StatusCode, Value)) -> String {
    let repo = &w.state.repo;
    let events = repo.list_events_filtered(&everything()).await.unwrap();
    let event = (events.iter())
        .find(|event| event.external_event_id.as_deref() == Some(id))
        .unwrap();
    let audit = repo
        .list_audit(&everything().pagination)
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.target_id == Some(event.event_id.to_string()))
        .map(|entry| (entry.action, entry.details))
        .collect::<Vec<_>>();
    assert_eq!(audit.len(), 1, "{audit:?}");
    let groups = repo
        .list_signal_groups(&Default::default(), &everything().pagination)
        .await
        .unwrap()
        .into_iter()
        .filter(|group| {
            let resolved = crate::correlation::SignalGroupStatus::Resolved;
            group.victim_ip == victim && group.status != resolved
        })
        .map(|group| (group.status, group.corroboration_met))
        .collect::<Vec<_>>();
    format!("{answer:?} {:?} {audit:?} {groups:?}", event.outcome)
        .replace(id, "ID")
        .replace(victim, "VICTIM")
        // A new blackhole names the address in its refusal, not the prefix.
        .replace("VICTIM/32", "VICTIM")
}

/// A stored entry refuses the next ban like one for a host without a rule. The
/// live rule keeps its deadline.
async fn a_ban_does_not_extend_the_rule_of_a_safelisted_host(db: Db) {
    let hole = "
playbooks:
  - name: hole
    match: {vector: udp_flood}
    steps: [{action: blackhole, ttl_seconds: 120}]
";
    for case in [
        "host",
        "lifetime cap",
        "dry run",
        "two rules",
        "blackhole",
        "group",
    ] {
        let db = match &db {
            Db::Mock(_) => Db::mock(),
            Db::Postgres(pool) => {
                reset(pool).await;
                Db::Postgres(pool.clone())
            }
        };
        let books = if case == "blackhole" { hole } else { PLAYBOOKS };
        let clock = Arc::new(ManualClock::new(now()));
        let world = |cap| {
            World::in_dir_playbooks(&db, clock.clone(), ".".into(), books, |s| {
                s.guardrails.max_lifetime_seconds = cap;
                s.blackhole.enabled = true;
                s.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
                s.blackhole.detector_sources = vec![FNM.into()];
                if case == "dry run" {
                    s.mode = OperationMode::DryRun;
                }
                if case == "group" {
                    s.correlation.enabled = true;
                    s.correlation.min_sources = 1;
                    s.correlation.confidence_threshold = 0.1;
                }
            })
        };
        let mut w = world(None);
        let vector = if case == "two rules" {
            "udp_amplification"
        } else {
            "udp_flood"
        };
        let on = |id| {
            let mut body = ban(id);
            body["vector"] = json!(vector);
            body
        };
        assert_eq!(send(&w, on("first")).await["status"], "accepted");
        super::renewal::advance(&db, &w, 60).await;
        if case == "lifetime cap" {
            // It refuses the extension too, but not in place of the safelist.
            w = world(Some(100));
        }
        let before = w.rules().await;
        assert_eq!(before.len(), 1 + usize::from(case == "two rules"), "{case}");
        let calls = w.speaker.inner.mutation_calls();
        let repo = &w.state.repo;
        repo.insert_safelist(EXEMPT, "config", None).await.unwrap();

        let label = match case {
            "blackhole" => "BlackholeSafelisted",
            _ => "Safelisted",
        };
        let counter =
            crate::observability::metrics::GUARDRAIL_REJECTIONS.with_label_values(&[label]);
        let counted = counter.get();
        let kept = refused(&w, vector, "again", VICTIM).await;
        assert_eq!(counter.get() - counted, before.len() as f64, "{case}");
        assert_eq!(w.rules().await, before, "{case}");
        let ruleless = refused(&w, vector, "other", "203.0.113.11").await;
        assert_eq!(kept, ruleless, "{case}");
        assert!(kept.starts_with("(422, "), "{case}: {kept}");
        assert!(kept.contains("\"safelisted\""), "{case}: {kept}");
        assert_eq!(w.speaker.inner.mutation_calls(), calls, "{case}");

        db.exempt(EXEMPT, false).await;
        if case == "lifetime cap" {
            let (_, answer) = w.event(on("later")).await;
            assert_eq!(answer["code"], "lifetime_cap_exceeded", "{answer}");
            continue;
        }
        assert_eq!(send(&w, on("later")).await["status"], "extended", "{case}");
        for (old, new) in before.iter().zip(w.rules().await) {
            assert!(new.expires_at > old.expires_at, "{case}");
        }
    }
}

/// Another POP commits the entry after the ban read the safelist.
async fn an_entry_committed_before_the_write_stops_the_extension(db: Db) {
    let w = World::new(&db, |_| {});
    send(&w, ban("first")).await;
    super::renewal::advance(&db, &w, 60).await;
    let before = w.rules().await;
    let answer = match &db {
        Db::Mock(repo) => {
            // The ban reads it first, then the write does.
            let (hooks, late) = (repo.clone(), repo.clone());
            *repo.on_safelist_read.lock().unwrap() = Some(Box::new(move || {
                *hooks.on_safelist_read.lock().unwrap() = Some(Box::new(move || {
                    late.safelist.lock().unwrap().push(entry(EXEMPT));
                }));
            }));
            w.event(ban("race")).await
        }
        Db::Postgres(pool) => {
            let mut barrier = pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM mitigations FOR UPDATE")
                .execute(&mut *barrier)
                .await
                .unwrap();
            while_waiting(
                pool,
                "%FROM mitigations WHERE mitigation_id%",
                w.event(ban("race")),
                async {
                    db.exempt(EXEMPT, true).await;
                    barrier.commit().await.unwrap();
                },
            )
            .await
        }
    };
    let raced = refusal(&w, "race", VICTIM, answer).await;
    assert_eq!(w.rules().await, before, "{raced}");
    // The same answer as a moment later.
    assert_eq!(raced, refused(&w, "udp_flood", "next", VICTIM).await);
    db.exempt(EXEMPT, false).await;
    assert_eq!(send(&w, ban("later")).await["status"], "extended");
}

/// A network rule and a host rule of open attacks, after one reload with this
/// customer ID and one full reconciliation pass: how many are renewed, whether
/// the network rule and the host rule live, and the answer to an extension of
/// the host rule with its code.
async fn after_customer_id(db: &Db, id: &str) -> (usize, bool, bool, StatusCode, Value) {
    const GROUP: &str = "fastnetmon-hostgroup";
    let playbooks = format!(
        "{PLAYBOOKS}  - name: network
    match: {{vector: udp_flood, scope: prefix}}
    steps: [{{action: police, rate_bps: 5000000, ttl_seconds: 120}}]
"
    );
    let w = World::with_playbooks(db, &playbooks, |s| {
        s.correlation = correlation(&[FNM, GROUP]);
        s.guardrails.allow_detector_prefix = true;
        s.guardrails.detector_prefix_sources = vec![GROUP.into()];
        s.guardrails.dst_prefix_minlen = 24;
    });
    let mut network = ban_for("network", "203.0.113.128/25");
    network["source"] = json!(GROUP);
    assert_eq!(send(&w, network).await["status"], "accepted");
    assert_eq!(send(&w, ban("host")).await["status"], "accepted");

    let mut inventory: Inventory =
        crate::config::parse_yaml(include_str!("../../../../configs/inventory.yaml")).unwrap();
    inventory.customers[0].customer_id = id.into();
    *w.state.inventory.write().await = Inventory::new(inventory.customers);
    crate::scheduler::ReconciliationLoop::new(
        w.state.repo.clone(),
        w.state.announcer.clone(),
        30,
        w.state.is_dry_run(),
        w.state.fence.clone(),
    )
    .with_app_state(w.state.clone())
    .reconcile()
    .await
    .unwrap();
    super::renewal::advance(db, &w, 60).await;
    let renewed = crate::scheduler::renewal::renew_due(&w.state, &w.turn())
        .await
        .unwrap();
    let rules = w.rules().await;
    let find = |host| rules.iter().find(|r| (r.victim_ip == VICTIM) == host);
    let (network, host) = (find(false).unwrap(), find(true).unwrap());
    let path = format!("/v1/mitigations/{}/extend", host.mitigation_id);
    let longer = json!({"ttl_seconds": 600, "reason": "attack goes on"});
    let (extended, mut answer) = w.call("POST", &path, longer).await;
    // Under either ID, a new ban of the host moves the deadline of its rule only
    // if its own TTL ends later: not after the longer extension.
    let deadline = async || {
        let rules = w.rules().await;
        let rule = rules.into_iter().find(|rule| rule.victim_ip == VICTIM);
        rule.unwrap().expires_at
    };
    let before = deadline().await;
    assert_eq!(send(&w, ban("next")).await["status"], "extended");
    assert_eq!(deadline().await > before, extended != StatusCode::OK);
    let live = (network.is_active(), host.is_active());
    (renewed, live.0, live.1, extended, answer["code"].take())
}

/// What docs/how-to/netbox.md and ADR 046 tell the operator.
async fn a_new_customer_id_withdraws_network_rules_and_stops_host_renewal(db: Db) {
    let same = after_customer_id(&db, "cust_example").await;
    assert_eq!(
        same,
        (2, true, true, StatusCode::OK, Value::Null),
        "same ID"
    );
    if let Db::Postgres(pool) = &db {
        reset(pool).await;
    }
    let db = match db {
        Db::Mock(_) => Db::mock(),
        postgres => postgres,
    };
    let new = after_customer_id(&db, "nb-lab-t1").await;
    let changed = json!("conflict_ownership_changed");
    assert_eq!(
        new,
        (0, false, true, StatusCode::CONFLICT, changed),
        "new ID"
    );
}

macro_rules! stores {
    ($($case:ident),+ $(,)?) => {
        mod mock {
            $(#[tokio::test]
            async fn $case() {
                let _metrics = super::METRICS_TEST_LOCK.lock().await;
                super::$case(super::Db::mock()).await;
            })+
        }
        mod postgres {
            $(#[tokio::test]
            async fn $case() {
                let _metrics = super::METRICS_TEST_LOCK.lock().await;
                let (_database, pool) = crate::db::turn_tests::postgres().await;
                super::$case(super::Db::Postgres(pool)).await;
            })+
        }
    };
}
pub(super) use stores;

stores!(
    a_deleted_configured_safelist_entry_does_not_stop_renewal,
    a_ban_does_not_extend_the_rule_of_a_safelisted_host,
    an_entry_committed_before_the_write_stops_the_extension,
    a_new_customer_id_withdraws_network_rules_and_stops_host_renewal,
);

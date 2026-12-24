//! Open attacks where they meet another feature.
use super::renewal::{only, send};
use super::*;
use crate::observability::metrics::METRICS_TEST_LOCK;

/// `configured` is the only difference: the entry is stored and deleted in both
/// runs, and the stored safelist admits the ban in both.
async fn deleted_entry(db: &Db, configured: bool) -> (usize, StatusCode) {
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
    let turn = w.turn();
    let renewed = crate::scheduler::renewal::renew_due(&w.state, &turn)
        .await
        .unwrap();
    let rule = only(&w).await.mitigation_id;
    let longer = json!({"ttl_seconds": 600, "reason": "attack goes on"});
    let (extended, _) = w
        .call("POST", &format!("/v1/mitigations/{rule}/extend"), longer)
        .await;
    (renewed, extended)
}

async fn a_deleted_configured_safelist_entry_does_not_stop_renewal(db: Db) {
    let expected = (1, StatusCode::OK);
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

/// A network rule and a host rule of open attacks, after one reload with this
/// customer ID and one full reconciliation pass: how many are renewed, whether
/// the network rule and the host rule live, and the answer to an extension of
/// the host rule.
async fn after_customer_id(db: &Db, id: &str) -> (usize, bool, bool, StatusCode) {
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
    let (extended, _) = w.call("POST", &path, longer).await;
    // A new ban of the host extends its rule under either ID.
    assert_eq!(send(&w, ban("next")).await["status"], "extended");
    (renewed, network.is_active(), host.is_active(), extended)
}

/// What docs/how-to/netbox.md and ADR 046 tell the operator.
async fn a_new_customer_id_withdraws_network_rules_and_stops_host_renewal(db: Db) {
    let same = after_customer_id(&db, "cust_example").await;
    assert_eq!(same, (2, true, true, StatusCode::OK), "same ID");
    if let Db::Postgres(pool) = &db {
        reset(pool).await;
    }
    let db = match db {
        Db::Mock(_) => Db::mock(),
        postgres => postgres,
    };
    let new = after_customer_id(&db, "nb-lab-t1").await;
    assert_eq!(new, (0, false, true, StatusCode::CONFLICT), "new ID");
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

stores!(
    a_deleted_configured_safelist_entry_does_not_stop_renewal,
    a_new_customer_id_withdraws_network_rules_and_stops_host_renewal,
);

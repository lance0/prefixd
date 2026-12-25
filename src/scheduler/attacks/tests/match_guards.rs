//! Detector rules and the rules operators made, on the mock and PostgreSQL.
use super::renewal::send;
use super::*;
use crate::domain::{ActionType, Mitigation};
use crate::observability::metrics::METRICS_TEST_LOCK;

async fn both_families(w: &World) {
    *w.state.inventory.write().await = Inventory::new(vec![crate::config::Customer {
        customer_id: "both".into(),
        name: "Both families".into(),
        prefixes: vec!["203.0.113.0/24".into(), "2001:db8::/48".into()],
        services: vec![],
    }]);
}

/// ADR 012: a detector never prolongs an operator's discard of all traffic. The
/// rule that an operator's own `unknown` playbook made keeps extending.
async fn a_detector_never_prolongs_a_manual_discard_of_all_traffic(db: Db) {
    let unknown = |step: &str| {
        Playbooks::from_yaml(&format!(
            "playbooks: [{{name: any, match: {{vector: unknown}}, steps: [{{{step}, ttl_seconds: 600}}]}}]"
        ))
        .unwrap()
    };
    let w = World::new(&db, |_| {});
    both_families(&w).await;
    let of = |id: &str, victim: &str| {
        let mut ban = ban_for(id, victim);
        ban["vector"] = json!("unknown");
        ban
    };
    for victim in ["203.0.113.10", "2001:db8::10"] {
        let manual = json!({"victim_ip": victim, "protocol": "any", "action": "discard",
            "ttl_seconds": 120, "reason": "operator"});
        let (status, answer) = w.call("POST", "/v1/mitigations", manual).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        let before = w.rules().await;
        for step in ["action: police, rate_bps: 5000000", "action: discard"] {
            w.state.playbooks.write().await.value = unknown(step);
            let (status, answer) = w.event(of("prolong", victim)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
            assert_eq!(answer["code"], "destination_ports_required", "{answer}");
            assert_eq!(w.rules().await, before);
            // Refused before storage, so that a resend can still act.
            assert!(w.attack("prolong").await.is_none());
        }
    }

    // The detector's own rule, from a discard step for `unknown`.
    let victim = "203.0.113.20";
    send(&w, of("first", victim)).await;
    let rule = |rules: Vec<Mitigation>| rules.into_iter().find(|m| m.victim_ip == victim).unwrap();
    let first = rule(w.rules().await);
    assert_eq!(first.action_type, ActionType::Discard);
    assert_eq!(first.match_criteria.protocol, None);
    w.advance(1);
    assert_eq!(send(&w, of("again", victim)).await["status"], "extended");
    assert!(rule(w.rules().await).expires_at > first.expires_at);
}

mod both {
    super::super::renewal::stores!(a_detector_never_prolongs_a_manual_discard_of_all_traffic,);
}

//! Detector rules and the rules operators made, on the mock and PostgreSQL.
use super::renewal::{check, send};
use super::*;
use crate::bgp::{AddAuth, FlowSpecReader as _, FlowSpecWriter as _};
use crate::domain::{ActionType, Mitigation, mitigation_rule};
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

/// 0.31.0 matched reported ports beside ICMP. After an upgrade such a rule keeps
/// its deadline, the next ban gets a rule that can match, and an unban ends both.
/// With a full quota the old rule must be withdrawn by hand first.
async fn a_stored_icmp_rule_with_ports_lapses_or_ends_with_its_unban(db: Db) {
    for (victim, protocol, end) in [
        ("203.0.113.10", 1, "deadline"),
        ("2001:db8::10", 58, "deadline"),
        ("203.0.113.11", 1, "unban"),
        ("2001:db8::11", 58, "unban"),
        ("203.0.113.12", 1, "full quota"),
    ] {
        let icmp = |id: &str, action: &str| {
            let mut body = report(id, action);
            body["vector"] = json!("icmp_flood");
            body["victim_ip"] = json!(victim);
            if action == "ban" {
                body["top_dst_ports"] = json!([2048]);
            }
            body
        };
        let start = now() - SignedDuration::from_secs(130);
        let w = World::at(&db, Arc::new(ManualClock::new(start)), |s| {
            if end == "full quota" {
                s.quotas.max_active_per_customer = 1;
            }
        });
        both_families(&w).await;
        w.state.playbooks.write().await.value = Playbooks::from_yaml(
            "playbooks: [{name: icmp, match: {vector: icmp_flood}, steps: [{action: discard, ttl_seconds: 120}]}]",
        )
        .unwrap();
        let live = async || {
            let mut rules = w.rules().await;
            rules.retain(|m| m.victim_ip == victim && m.is_active());
            rules
        };
        let routes = async || {
            let mut ports: Vec<_> = (w.speaker.list_active().await.unwrap().into_iter())
                .map(|rule| (rule.nlri.protocol, rule.nlri.dst_ports))
                .collect();
            ports.sort();
            ports
        };
        let (old_id, new_id) = (format!("old {victim}"), format!("new {victim}"));
        send(&w, icmp(&old_id, "ban")).await;
        // The row and the route as 0.31.0 made them.
        let mut old = live().await.pop().unwrap();
        let route = mitigation_rule(&old).unwrap();
        w.speaker.withdraw(&route, &w.turn()).await.unwrap();
        old.match_criteria.dst_ports = vec![2048];
        old.scope_hash = old.match_criteria.compute_scope_hash();
        w.state.repo.update_mitigation(&old).await.unwrap();
        let route = mitigation_rule(&old).unwrap();
        let turn = w.turn();
        let auth = AddAuth::new(&turn, old.expires_at, w.state.clock.as_ref());
        w.speaker.announce(&route, auth).await.unwrap();

        w.advance(70);
        check(&w, 0).await;
        if end == "full quota" {
            let (status, answer) = w.event(icmp("refused", "ban")).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
            assert_eq!(answer["code"], "quota_exceeded", "{answer}");
            let path = format!("/v1/mitigations/{}/withdraw", old.mitigation_id);
            let (status, answer) = w.call("POST", &path, json!({"reason": "replace"})).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            assert_eq!(send(&w, icmp(&new_id, "ban")).await["status"], "accepted");
            assert_eq!(routes().await, [(Some(protocol), vec![])]);
            w.event(icmp(&new_id, "unban")).await;
            continue;
        }
        assert_eq!(send(&w, icmp(&new_id, "ban")).await["status"], "accepted");
        let rules = live().await;
        assert_eq!(rules.len(), 2, "{rules:?}");
        assert_eq!(rules[0], old);
        assert_eq!(rules[1].match_criteria.protocol, Some(protocol));
        assert!(rules[1].match_criteria.dst_ports.is_empty());
        let protocol = Some(protocol);
        let portless = (protocol, vec![]);
        assert_eq!(routes().await, [portless.clone(), (protocol, vec![2048])]);

        let left = match end {
            "deadline" => {
                w.advance(50);
                w.sweep().await;
                vec![portless]
            }
            _ => {
                let answer = send(&w, icmp(&old_id, "unban")).await;
                assert_eq!(answer["status"], "withdrawn", "{answer}");
                vec![]
            }
        };
        assert_eq!(routes().await, left, "{end}");
        assert_eq!(live().await.len(), left.len(), "{end}");
        // Leave no rule that is due in the next case's renewal pass.
        w.event(icmp(&new_id, "unban")).await;
    }
}

mod both {
    super::super::renewal::stores!(
        a_detector_never_prolongs_a_manual_discard_of_all_traffic,
        a_stored_icmp_rule_with_ports_lapses_or_ends_with_its_unban,
    );
}

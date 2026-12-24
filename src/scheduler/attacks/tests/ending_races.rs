//! Stop immediately before the outlook read, after the attack read has returned.
use super::*;
use crate::domain::{Mitigation, WithdrawalRequest};
use crate::scheduler::renewal::renew_due;

#[derive(Clone, Copy)]
enum Change {
    Renew,
    Withdraw,
    Expire,
}

async fn interleave<T>(w: &World, request: impl Future<Output = T>, changes: &[Change]) -> T {
    let pause = Arc::new(crate::db::MockPause::default());
    let run = BEFORE_OUTLOOK.scope(pause.clone(), request);
    tokio::pin!(run);
    let mut changes = changes.iter();
    loop {
        tokio::select! {
            answer = &mut run => {
                assert!(changes.next().is_none(), "missed an outlook read");
                return answer;
            }
            _ = pause.entered.notified() => {
                match changes.next() {
                    Some(Change::Renew) => assert_eq!(renew_due(&w.state, &w.turn()).await.unwrap(), 1),
                    Some(Change::Withdraw) => {
                        let rule = changing(w).await;
                        let request = WithdrawalRequest::new(&rule, false, "system", "scheduler", "withdraw".into(), true).unwrap();
                        w.state.repo.begin_withdrawal(&request, None).await.unwrap();
                    }
                    Some(Change::Expire) => w.advance(51),
                    None => {}
                }
                pause.release.notify_one();
            }
        }
    }
}

async fn changing(w: &World) -> Mitigation {
    w.rules()
        .await
        .into_iter()
        .find(|rule| rule.victim_ip == VICTIM)
        .unwrap()
}

async fn fixture(db: &Db) -> World {
    // The database uses its own clock for renewal. Admit the first rule in
    // the past so both clocks are in its half-window when the read starts.
    let clock = Arc::new(ManualClock::new(now() - SignedDuration::from_secs(70)));
    let w = World::in_dir_playbooks(
        db,
        clock,
        ".".into(),
        &format!(
            "{PLAYBOOKS}\n  - name: hole\n    match: {{vector: syn_flood}}\n    steps: [{{action: blackhole, ttl_seconds: 180}}]"
        ),
        |s| {
            alerting(s);
            s.blackhole.enabled = true;
            s.blackhole.next_hop_ipv4 = Some("192.0.2.66".parse().unwrap());
            s.blackhole.detector_sources = vec![FNM.into()];
            s.guardrails.max_lifetime_seconds = Some(181);
        },
    );
    assert_eq!(w.event(ban("changing")).await.0, StatusCode::ACCEPTED);
    w
}

pub(super) async fn changing_rules_do_not_silence_other_attacks(mut db: Db) {
    for change in [Change::Renew, Change::Withdraw, Change::Expire] {
        let w = fixture(&db).await;
        let mut steady = ban_for("steady", "203.0.113.11");
        steady["vector"] = json!("syn_flood");
        assert_eq!(w.event(steady).await.0, StatusCode::ACCEPTED);
        db.fail_bans(true).await;
        assert!(
            w.event(ban_for("loose", "203.0.113.12"))
                .await
                .0
                .is_server_error()
        );
        db.fail_bans(false).await;
        w.advance(91);
        let mut window = AttackWindow::default();
        interleave(&w, w.pass(&mut window), &[change]).await;
        let alerts = w.attack_alerts().await;
        assert_eq!(alerts[0].event_type, AlertEventType::AttackUnprotected);
        assert!(alerts[0].message.contains("203.0.113.12"));
        assert_eq!(alerts[1].victim_ip.as_deref(), Some("203.0.113.11"));
        assert_eq!(alerts[1].event_type, AlertEventType::AttackEnding);
        if matches!(change, Change::Renew) {
            assert_eq!(alerts.len(), 3);
            assert_eq!(alerts[2].victim_ip.as_deref(), Some(VICTIM));
            let rule = changing(&w).await;
            assert!(rule.expires_at > rule.created_at + SignedDuration::from_secs(120));
            assert!(
                alerts[2].message.contains(
                    &(rule.created_at + SignedDuration::from_secs(181))
                        .strftime("%Y-%m-%d %H:%M:%S UTC")
                        .to_string()
                )
            );
        } else {
            assert_eq!(alerts.len(), 2);
            assert_eq!(w.attack("changing").await.unwrap().rules_live, 0);
        }
        clear(&mut db).await;
    }
    for twice in [false, true] {
        let w = fixture(&db).await;
        w.advance(70);
        let path = format!(
            "/v1/events/{}",
            w.attack("changing").await.unwrap().event_id
        );
        let changes = [Change::Renew, Change::Withdraw];
        let (status, body) = interleave(
            &w,
            w.call("GET", &path, Value::Null),
            &changes[..if twice { 2 } else { 1 }],
        )
        .await;
        if twice {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        } else {
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(
                body["attack"]["rules"][0]["expires_at"],
                json!(changing(&w).await.expires_at)
            );
        }
        clear(&mut db).await;
    }
}

async fn clear(db: &mut Db) {
    match db {
        Db::Mock(_) => *db = Db::mock(),
        Db::Postgres(pool) => reset(pool).await,
    }
}

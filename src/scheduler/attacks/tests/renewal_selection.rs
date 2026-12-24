//! ADR 045 §5: a change between the unlocked selection and the lifecycle lock
//! must be decided by the fresh locked read.
use super::*;
use crate::domain::{EventOutcome, EventOutcomeRecord, Mitigation, WithdrawalRequest};
use crate::observability::metrics::METRICS_TEST_LOCK;
use crate::scheduler::renewal::{AFTER_SELECTION, renew_due};

/// A rule at 30 seconds of a 120-second TTL, inside the 60-second renewal
/// window. It is selected before the lifecycle lock is taken.
async fn due(db: &Db) -> (World, Mitigation) {
    let start = now() - SignedDuration::from_secs(90);
    let w = World::at(db, Arc::new(ManualClock::new(start)), |_| {});
    let (status, answer) = w.event(ban("due")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let mut rules = w.rules().await;
    assert_eq!(rules.len(), 1, "{rules:?}");
    let before = rules.pop().unwrap();
    w.advance(90);
    (w, before)
}

async fn only(w: &World) -> Mitigation {
    let mut rules = w.rules().await;
    assert_eq!(rules.len(), 1, "{rules:?}");
    rules.pop().unwrap()
}

/// Insert a second successful ban linked to the rule without changing the
/// rule itself. The fresh selection must see it; the decision alone would
/// reject the unexpected link as incomplete.
async fn add_successful_ban(w: &World, rule: &Mitigation) {
    let repo = &w.state.repo;
    let mut event = repo
        .list_events_filtered(&everything())
        .await
        .unwrap()
        .into_iter()
        .find(|event| event.event_id == rule.triggering_event_id)
        .expect("triggering ban");
    event.event_id = Uuid::new_v4();
    event.external_event_id = Some(format!("late-{}", event.event_id));
    event.ingested_at = w.clock.now();
    event.outcome = EventOutcomeRecord::default();
    event.ban_admission_pop = Some(w.state.settings.pop.clone());
    event.attack_mode = Some(w.state.settings.mode);
    repo.insert_event(&event).await.unwrap();
    repo.record_event_outcome(
        event.event_id,
        &EventOutcomeRecord::new(EventOutcome::Extended, None, vec![rule.mitigation_id]),
        None,
    )
    .await
    .unwrap();
}

/// Run `renew_due` in an AFTER_SELECTION scope, perform `change` after the
/// unlocked selection has completed and before the lifecycle lock is taken,
/// then let renewal continue.
macro_rules! between_selection_and_lock {
    ($w:ident, $change:expr) => {{
        let pause = Arc::new(crate::db::MockPause::default());
        let turn = $w.turn();
        let renewal = AFTER_SELECTION.scope(pause.clone(), renew_due(&$w.state, &turn));
        tokio::pin!(renewal);
        tokio::select! {
            result = &mut renewal => {
                panic!("renewal finished before the selection pause: {result:?}")
            }
            _ = pause.entered.notified() => {}
        }
        ($change).await;
        pause.release.notify_one();
        renewal.await
    }};
}

async fn a_ban_between_selection_and_lock_is_in_the_fresh_evaluation(db: Db) {
    let (w, before) = due(&db).await;
    let result = between_selection_and_lock!(w, async {
        add_successful_ban(&w, &before).await;
    });
    assert_eq!(result.unwrap(), 1);
    let after = only(&w).await;
    assert!(after.expires_at > before.expires_at);
    assert_eq!(
        after.expires_at - after.updated_at,
        SignedDuration::from_secs(120)
    );
}

async fn an_unban_between_selection_and_lock_vetoes(db: Db) {
    let (w, before) = due(&db).await;
    let result = between_selection_and_lock!(w, async {
        super::renewal::store_unban(&w, "due").await;
    });
    assert_eq!(result.unwrap(), 0);
    assert_eq!(w.rules().await, [before]);
}

async fn a_withdrawal_between_selection_and_lock_vetoes(db: Db) {
    let (w, before) = due(&db).await;
    let request =
        WithdrawalRequest::new(&before, false, "system", "scheduler", "test".into(), true).unwrap();
    let result = between_selection_and_lock!(w, async {
        w.state.repo.begin_withdrawal(&request, None).await.unwrap();
    });
    assert_eq!(result.unwrap(), 0);
    assert_eq!(
        w.state.repo.pending_withdrawals(None).await.unwrap().len(),
        1
    );
    assert_eq!(w.rules().await, [before]);
}

async fn a_safelist_entry_between_selection_and_lock_vetoes(db: Db) {
    let (w, before) = due(&db).await;
    let result = between_selection_and_lock!(w, async {
        w.state
            .repo
            .insert_safelist(&format!("{VICTIM}/32"), "test", Some("test"))
            .await
            .unwrap();
    });
    assert_eq!(result.unwrap(), 0);
    assert_eq!(w.rules().await, [before]);
}

async fn a_playbook_change_between_selection_and_lock_is_fresh(db: Db) {
    let (w, before) = due(&db).await;
    let result = between_selection_and_lock!(w, async {
        w.state.playbooks.write().await.value =
            Playbooks::from_yaml(&PLAYBOOKS.replace("120", "300")).unwrap();
    });
    assert_eq!(result.unwrap(), 1);
    let after = only(&w).await;
    assert!(after.expires_at > before.expires_at);
    assert_eq!(
        after.expires_at - after.updated_at,
        SignedDuration::from_secs(300)
    );
}

async fn the_ban_read_uses_each_stored_rate_and_only_selected_ids(db: Db) {
    use crate::domain::RenewalWindows;
    let w = World::at(
        &db,
        Arc::new(ManualClock::new(now() - SignedDuration::from_secs(70))),
        |s| {
            s.guardrails.max_ports = 2;
        },
    );
    let mut split = ban_for("split", "203.0.113.12");
    split["top_dst_ports"] = json!([53, 123, 443, 8080]);
    for body in [ban("single"), split] {
        let (status, response) = w.event(body).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    }
    w.advance(70);
    let rules = w.rules().await;
    assert_eq!(rules.len(), 3);
    let id = rules
        .iter()
        .find(|r| r.victim_ip == VICTIM)
        .unwrap()
        .mitigation_id;
    let read = async |books: &str, ids: Option<&[Uuid]>| {
        let windows =
            RenewalWindows::new(&Playbooks::from_yaml(books).unwrap(), 2, vec![FNM.into()]);
        w.state
            .repo
            .renewal_bans(&w.state.settings, w.clock.now(), &windows, ids)
            .await
            .unwrap()
            .1
    };
    // Neither an unrelated long step nor a different rate reaches events.
    assert!(read(&PLAYBOOKS.replace("120", "30"), None).await.is_empty());
    assert!(
        read(&PLAYBOOKS.replace("5000000", "6000000"), None)
            .await
            .is_empty()
    );
    let one = read(PLAYBOOKS, Some(&[id])).await;
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].external_event_id.as_deref(), Some("single"));
    assert_eq!(renew_due(&w.state, &w.turn()).await.unwrap(), 3);
}

mod both {
    super::super::renewal::stores!(
        the_ban_read_uses_each_stored_rate_and_only_selected_ids,
        a_ban_between_selection_and_lock_is_in_the_fresh_evaluation,
        an_unban_between_selection_and_lock_vetoes,
        a_withdrawal_between_selection_and_lock_vetoes,
        a_safelist_entry_between_selection_and_lock_vetoes,
        a_playbook_change_between_selection_and_lock_is_fresh,
    );
}

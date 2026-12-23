//! Work decided in one controller turn never reaches the speaker, the ledger or
//! an operator in a later one. "A" is the controller under test. Each case has
//! it read, lose the fence, and take it back before it resumes.

use super::*;
use crate::domain::{DeferredUnban, LeaseKeeper, WithdrawalRequest};
use crate::fence::{ControllerFence, fixture};
use futures_util::FutureExt as _;

/// Inside the only customer prefix of `destination_prefix_state`. It is not a
/// host prefix, so its repair reads the safelist last, as a blackhole's does.
const PREFIX: &str = "203.0.112.0/22";

#[derive(Debug, Clone, Copy, PartialEq)]
struct Kind {
    blackhole: bool,
    leased: bool,
}

const KINDS: [Kind; 4] = [
    Kind {
        blackhole: false,
        leased: false,
    },
    Kind {
        blackhole: false,
        leased: true,
    },
    Kind {
        blackhole: true,
        leased: false,
    },
    Kind {
        blackhole: true,
        leased: true,
    },
];

impl Kind {
    fn row(self) -> Mitigation {
        match (self.blackhole, self.leased) {
            (true, true) => leased_row("192.0.2.1"),
            (true, false) => blackhole_row("192.0.2.1"),
            (false, leased) => {
                let mut row = destination_prefix_mitigation(PREFIX);
                if leased {
                    row.action_params.injection_owner = LEASE_OWNER.into();
                }
                row
            }
        }
    }

    /// The same key and owner with another next hop or rate, as drift.
    fn drifted(self) -> Mitigation {
        let mut row = self.row();
        match row.action_params.blackhole.as_mut() {
            Some(rule) => rule.next_hop = "192.0.2.99".parse().unwrap(),
            None => {
                row.action_type = ActionType::Police;
                row.action_params.rate_bps = Some(8_000_000);
            }
        }
        row
    }

    fn protected(self) -> &'static str {
        if self.blackhole {
            "192.0.2.1/32"
        } else {
            "203.0.113.10/32"
        }
    }
}

struct Scene {
    repo: Arc<MockRepository>,
    speaker: Arc<FaultyBlackholes>,
    /// A's loop, its fence and what it told operators.
    a: ReconciliationLoop,
    fence: Arc<ControllerFence>,
    lease: Arc<LeaseKeeper>,
    told: broadcast::Receiver<WsMessage>,
}

impl Scene {
    async fn new(kind: Kind) -> Self {
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let lease = Arc::new(LeaseKeeper::new(LEASE_OWNER.into(), 60));
        let (sender, told) = broadcast::channel(16);
        let a = if kind.blackhole {
            blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false)
        } else {
            let state = destination_prefix_state(repo.clone(), speaker.clone(), &[PREFIX]).await;
            ReconciliationLoop::new(repo.clone(), speaker.clone(), 30, false, fixture::fence())
                .with_app_state(state)
        };
        let a = if kind.leased {
            a.with_lease(lease.clone())
        } else {
            a
        }
        .with_ws_broadcast(sender);
        Self {
            fence: a.state.as_ref().unwrap().fence.clone(),
            repo,
            speaker,
            a,
            lease,
            told,
        }
    }

    async fn installed(&self) -> usize {
        self.speaker.routes().await.len() + self.speaker.inner.announced_count().await
    }

    async fn pending(&self) -> Vec<WithdrawalRequest> {
        self.repo.pending_withdrawals(None).await.unwrap()
    }

    /// Audit actions recorded for `row`, oldest first.
    async fn audit(&self, row: &Mitigation) -> Vec<String> {
        let id = row.mitigation_id.to_string();
        let mut entries: Vec<_> = self
            .repo
            .list_audit(&crate::db::ListParams {
                limit: 100,
                cursor: None,
                start: None,
                end: None,
            })
            .await
            .unwrap()
            .into_iter()
            .filter(|entry| entry.target_id.as_deref() == Some(id.as_str()))
            .map(|entry| entry.action)
            .collect();
        entries.reverse();
        entries
    }
}

async fn install(speaker: &MockAnnouncer, row: &Mitigation) {
    match row.action_params.blackhole.as_ref() {
        Some(rule) => {
            let route = rule.route().unwrap();
            if rule.owner.is_empty() {
                speaker
                    .announce_blackhole(&route, fixture::auth())
                    .await
                    .unwrap();
            } else {
                speaker
                    .announce_leased_blackhole(&route, 60, fixture::auth())
                    .await
                    .unwrap();
            }
        }
        None => {
            let rule = crate::domain::mitigation_rule(row).unwrap();
            if rule.owner.is_empty() {
                speaker.announce(&rule, fixture::auth()).await.unwrap();
            } else {
                speaker
                    .announce_leased(&rule, 60, fixture::auth())
                    .await
                    .unwrap();
            }
        }
    }
}

/// Loses the fence and takes it back, as A's read returns. `meanwhile` is what
/// another controller does in between, against the same database and speaker.
fn takeover(
    scene: &Scene,
    row: &Mitigation,
    withdraw: bool,
    replacement: Option<Mitigation>,
) -> Box<dyn FnOnce() + Send> {
    let (repo, speaker) = (scene.repo.clone(), scene.speaker.clone());
    let (fence, row) = (scene.fence.clone(), row.clone());
    Box::new(move || {
        fence.set(false);
        async {
            if withdraw {
                let request = request_withdrawal(
                    repo.as_ref(),
                    &row,
                    false,
                    "operator",
                    "bob",
                    "from the other controller".into(),
                    true,
                    None,
                )
                .await
                .unwrap();
                execute_withdrawal(
                    repo.as_ref(),
                    &speaker.inner,
                    false,
                    &request,
                    None,
                    RetryPolicy::Durable,
                    fixture::turn(),
                )
                .await
                .unwrap();
            }
            if let Some(replacement) = replacement {
                repo.insert_mitigation(&replacement).await.unwrap();
                install(&speaker.inner, &replacement).await;
            }
        }
        .now_or_never()
        .expect("the mock never waits");
        fence.set(true);
    })
}

/// The last read before a repair add is slow, and another controller withdraws
/// the route meanwhile. Whatever the repair was for, it restores nothing. A
/// requested full re-add that did not finish stays requested.
#[tokio::test]
async fn a_regained_fence_never_restores_a_withdrawn_route() {
    let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
    for kind in KINDS {
        for repair in ["missing", "drift", "lease re-add"] {
            if repair == "lease re-add" && !kind.leased {
                continue;
            }
            let case = format!("{kind:?}, {repair}");
            let mut scene = Scene::new(kind).await;
            let row = kind.row();
            scene.repo.insert_mitigation(&row).await.unwrap();
            match repair {
                "drift" => install(&scene.speaker.inner, &kind.drifted()).await,
                "lease re-add" => install(&scene.speaker.inner, &row).await,
                _ => {}
            }
            *scene.repo.on_safelist_read.lock().unwrap() = Some(takeover(&scene, &row, true, None));
            assert!(scene.a.reconcile().await.is_err(), "{case}");
            assert!(
                scene.repo.on_safelist_read.lock().unwrap().is_none(),
                "{case}: the repair reached its last read"
            );
            assert_eq!(scene.speaker.all_adds(), 0, "{case}");
            assert_eq!(scene.installed().await, 0, "{case}: it came back");
            assert_eq!(status(&scene.repo, &row).await, MitigationStatus::Withdrawn);
            assert_eq!(scene.audit(&row).await, ["withdraw"], "{case}");
            assert!(scene.told.try_recv().is_err(), "{case}");
            if kind.leased {
                assert_eq!(scene.lease.generation(), None, "{case}");
                assert!(scene.lease.take_readd(), "{case}: the re-add was dropped");
            }
            scene.a.reconcile().await.unwrap();
            assert_eq!(scene.speaker.all_adds(), 0, "{case}, next pass");
        }
    }
}

/// The same slow read with nothing changed: the next pass, and only that one,
/// repairs the row. Both orphan and unreadable inventories are left to the
/// tests around them.
#[tokio::test]
async fn the_next_pass_repairs_what_a_stale_one_left() {
    let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
    for kind in KINDS {
        let scene = Scene::new(kind).await;
        let row = kind.row();
        scene.repo.insert_mitigation(&row).await.unwrap();
        *scene.repo.on_safelist_read.lock().unwrap() = Some(takeover(&scene, &row, false, None));
        assert!(scene.a.reconcile().await.is_err(), "{kind:?}");
        assert_eq!(scene.speaker.all_adds(), 0, "{kind:?}");
        scene.a.reconcile().await.unwrap();
        assert_eq!(scene.speaker.all_adds(), 1, "{kind:?}");
        assert_eq!(scene.installed().await, 1, "{kind:?}");
    }
}

/// Why A is about to delete a route. Each selects its own withdrawal request.
const ORIGINS: [&str; 4] = ["pending", "expired", "deferred", "safelisted"];

/// The row `origin` selects, installed, with the recorded or stored state it
/// needs. Returns how many POP owner reads come before the last one.
async fn select_for_deletion(scene: &Scene, kind: Kind, origin: &str) -> (Mitigation, usize) {
    let mut row = kind.row();
    if matches!(origin, "expired" | "deferred") {
        row.expires_at = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
    }
    if origin == "deferred" {
        row.deferred_by = Some(DeferredUnban {
            operation_id: uuid::Uuid::new_v4(),
            event_id: uuid::Uuid::new_v4(),
            source: "detector".into(),
            actor_type: "detector".into(),
            actor: "detector".into(),
            reason: "attack over".into(),
            deferred_at: jiff::Timestamp::now(),
        });
    }
    scene.repo.insert_mitigation(&row).await.unwrap();
    install(&scene.speaker.inner, &row).await;
    match origin {
        "pending" => {
            request_withdrawal(
                scene.repo.as_ref(),
                &row,
                false,
                "operator",
                "alice",
                "investigated".into(),
                true,
                None,
            )
            .await
            .unwrap();
            (row, 0)
        }
        "safelisted" => {
            let protected = kind.protected();
            scene
                .repo
                .insert_safelist(protected, "test", None)
                .await
                .unwrap();
            (row, 1)
        }
        _ => (row, 1),
    }
}

/// Runs `then` in the POP owner read after the next `skip` ones.
fn on_owner_read(repo: &Arc<MockRepository>, skip: usize, then: Box<dyn FnOnce() + Send>) {
    let hook: Box<dyn FnOnce() + Send> = if skip == 0 {
        then
    } else {
        let next = repo.clone();
        Box::new(move || on_owner_read(&next, skip - 1, then))
    };
    *repo.on_owner_read.lock().unwrap() = Some(hook);
}

/// The last ownership read before a delete is slow. Another controller
/// finishes that withdrawal and admits a rule at the same key and injection
/// owner, so neither key nor owner tells them apart. A deletes nothing and
/// completes nothing.
#[tokio::test]
async fn a_regained_fence_never_deletes_a_replacement_at_the_same_key() {
    let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
    for kind in KINDS {
        for origin in ORIGINS {
            let case = format!("{kind:?}, {origin}");
            let mut scene = Scene::new(kind).await;
            // Nothing else asks for a full re-add of what is installed.
            scene.lease.take_readd();
            let (row, skip) = select_for_deletion(&scene, kind, origin).await;
            let replacement = kind.row();
            let then = takeover(&scene, &row, true, Some(replacement.clone()));
            on_owner_read(&scene.repo, skip, then);
            assert!(scene.a.reconcile().await.is_err(), "{case}");
            assert!(
                scene.repo.on_owner_read.lock().unwrap().is_none(),
                "{case}: the delete reached its last read"
            );
            assert_eq!(scene.speaker.all_deletes(), 0, "{case}");
            assert_eq!(
                scene.installed().await,
                1,
                "{case}: the replacement was deleted"
            );
            assert_eq!(
                status(&scene.repo, &replacement).await,
                MitigationStatus::Active,
                "{case}"
            );
            assert_eq!(scene.audit(&row).await.len(), 1, "{case}: one completion");
            assert!(scene.audit(&replacement).await.is_empty(), "{case}");
            assert!(scene.told.try_recv().is_err(), "{case}");
        }
    }
}

/// The same read with nobody else acting: the recorded request stays exactly as
/// it was and blocks its key. The next turn sends one delete and completes it.
#[tokio::test]
async fn a_stale_delete_keeps_its_request_for_the_next_turn() {
    let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
    for kind in KINDS {
        for origin in ORIGINS {
            let case = format!("{kind:?}, {origin}");
            let mut scene = Scene::new(kind).await;
            scene.lease.take_readd();
            let (row, skip) = select_for_deletion(&scene, kind, origin).await;
            on_owner_read(&scene.repo, skip, takeover(&scene, &row, false, None));
            assert!(scene.a.reconcile().await.is_err(), "{case}");
            assert!(scene.repo.on_owner_read.lock().unwrap().is_none(), "{case}");
            assert_eq!(scene.speaker.all_deletes(), 0, "{case}");
            assert_eq!(scene.installed().await, 1, "{case}");
            assert_eq!(status(&scene.repo, &row).await, MitigationStatus::Active);
            assert!(scene.audit(&row).await.is_empty(), "{case}");
            assert!(scene.told.try_recv().is_err(), "{case}");
            let [request] = &scene.pending().await[..] else {
                panic!("{case}: the request was dropped");
            };
            let blocked = crate::domain::find_mitigation_owner(
                scene.repo.as_ref(),
                "test",
                &MitigationRoute::of(&kind.row()),
                &kind.row().scope_hash,
            )
            .await;
            assert!(
                matches!(
                    blocked,
                    Err(crate::error::PrefixdError::PendingWithdrawal { .. })
                ),
                "{case}"
            );

            scene.a.reconcile().await.unwrap();
            assert!(scene.pending().await.is_empty(), "{case}");
            assert_eq!(scene.speaker.all_deletes(), 1, "{case}");
            assert_eq!(scene.installed().await, 0, "{case}");
            assert!(
                !scene
                    .repo
                    .get_mitigation(row.mitigation_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_active()
            );
            let expected = if request.is_expiry() {
                "expire"
            } else {
                "withdraw"
            };
            assert_eq!(scene.audit(&row).await, [expected], "{case}");
            assert!(scene.told.try_recv().is_ok(), "{case}");
            assert!(scene.told.try_recv().is_err(), "{case}: told once");
            if origin == "deferred" {
                let operation = row.deferred_by.as_ref().unwrap().operation_id;
                assert_eq!(request.operation_id, operation, "{case}");
            }
        }
    }
}

/// The speaker applied the change, then A lost the fence before the reply: no
/// generation, audit, completion or message from A. The next turn repairs or
/// completes it from durable intent.
#[tokio::test]
async fn a_reply_from_an_ended_turn_is_recorded_nowhere() {
    let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
    for kind in KINDS {
        let mut scene = Scene::new(kind).await;
        let row = kind.row();
        scene.repo.insert_mitigation(&row).await.unwrap();
        *scene.speaker.flicker_before_reply.lock().unwrap() = Some(scene.fence.clone());
        assert!(scene.a.reconcile().await.is_err(), "{kind:?}");
        assert_eq!(scene.speaker.all_adds(), 1, "{kind:?}: the add applied");
        assert_eq!(scene.installed().await, 1, "{kind:?}");
        assert_eq!(scene.lease.generation(), None, "{kind:?}");
        assert!(scene.audit(&row).await.is_empty(), "{kind:?}");
        scene.a.reconcile().await.unwrap();
        // Unleased, the next pass reads it back. Leased, it learns the
        // generation by adding again.
        assert_eq!(
            scene.speaker.all_adds(),
            1 + usize::from(kind.leased),
            "{kind:?}"
        );
        assert_eq!(scene.lease.generation().is_some(), kind.leased, "{kind:?}");
        assert_eq!(scene.installed().await, 1, "{kind:?}");

        for origin in ORIGINS {
            let case = format!("{kind:?}, {origin}");
            scene = Scene::new(kind).await;
            scene.lease.take_readd();
            let (row, _) = select_for_deletion(&scene, kind, origin).await;
            *scene.speaker.flicker_before_reply.lock().unwrap() = Some(scene.fence.clone());
            assert!(scene.a.reconcile().await.is_err(), "{case}");
            assert_eq!(scene.speaker.all_deletes(), 1, "{case}");
            assert_eq!(status(&scene.repo, &row).await, MitigationStatus::Active);
            assert_eq!(scene.pending().await.len(), 1, "{case}");
            assert!(scene.audit(&row).await.is_empty(), "{case}");
            assert!(scene.told.try_recv().is_err(), "{case}");
            // The route is gone already: the delete is idempotent.
            scene.a.reconcile().await.unwrap();
            assert!(scene.pending().await.is_empty(), "{case}");
            assert_eq!(scene.audit(&row).await.len(), 1, "{case}");
            assert!(scene.told.try_recv().is_ok(), "{case}");
        }
    }
}

/// The completion committed, then the turn ended. The completion and its one
/// audit entry stand, and this controller tells nobody about it.
#[tokio::test]
async fn a_completion_is_not_announced_after_its_turn() {
    let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
    for kind in KINDS {
        for origin in ORIGINS {
            for lost in [false, true] {
                let case = format!("{kind:?}, {origin}, lost {lost}");
                let mut scene = Scene::new(kind).await;
                scene.lease.take_readd();
                let (row, _) = select_for_deletion(&scene, kind, origin).await;
                if lost {
                    let fence = scene.fence.clone();
                    *scene.repo.after_withdrawal_finish.lock().unwrap() =
                        Some(Box::new(move || {
                            fence.set(false);
                            fence.set(true);
                        }));
                }
                // Whether a pass whose work is done reports the loss is open.
                let _ = scene.a.reconcile().await;
                assert!(scene.pending().await.is_empty(), "{case}");
                assert_ne!(status(&scene.repo, &row).await, MitigationStatus::Active);
                assert_eq!(scene.audit(&row).await.len(), 1, "{case}");
                assert_eq!(scene.told.try_recv().is_ok(), !lost, "{case}");
            }
        }
    }
}

/// An orphaned route is deleted only in the turn that found no owner for it. If
/// another controller admits the same route before the delete, it stays. A
/// delete whose reply came after the turn is not audited as this one's work.
#[tokio::test]
async fn an_orphan_delete_belongs_to_the_turn_that_found_it() {
    let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
    let kind = Kind {
        blackhole: true,
        leased: false,
    };
    for end in ["never", "before the delete", "before its reply"] {
        let scene = Scene::new(kind).await;
        let mut row = kind.row();
        install(&scene.speaker.inner, &row).await;
        row.status = MitigationStatus::Withdrawn;
        scene.repo.insert_mitigation(&row).await.unwrap();
        match end {
            "before the delete" => {
                let then = takeover(&scene, &row, false, Some(kind.row()));
                *scene.repo.on_history_read.lock().unwrap() = Some(then);
            }
            "before its reply" => {
                *scene.speaker.flicker_before_reply.lock().unwrap() = Some(scene.fence.clone());
            }
            _ => {}
        }
        let result = scene.a.reconcile().await;
        assert_eq!(result.is_ok(), end == "never", "{end}: {result:?}");
        let replaced = end == "before the delete";
        assert_eq!(scene.speaker.all_deletes(), usize::from(!replaced), "{end}");
        assert_eq!(scene.installed().await, usize::from(replaced), "{end}");
        let audited = scene.audit(&row).await.len();
        assert_eq!(audited, usize::from(end == "never"), "{end}");
    }
}

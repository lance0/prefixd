//! Work decided in one controller turn never reaches the speaker in a later one.

use super::*;
use crate::fence::fixture;
use futures_util::FutureExt as _;

/// What another controller does while this one has lost the fence: complete the
/// pending withdrawal of `row`, or record and complete one, then optionally
/// admit a replacement at the same key and injection owner.
fn another_controller(
    repo: &Arc<MockRepository>,
    speaker: &Arc<FaultyBlackholes>,
    row: &Mitigation,
    replacement: Option<Mitigation>,
) {
    let (repo, inner) = (repo.clone(), &speaker.inner);
    async {
        let request = request_withdrawal(
            repo.as_ref(),
            row,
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
            inner,
            false,
            &request,
            None,
            RetryPolicy::Durable,
            fixture::turn(),
        )
        .await
        .unwrap();
        if let Some(replacement) = replacement {
            repo.insert_mitigation(&replacement).await.unwrap();
            install(inner, &replacement).await;
        }
    }
    .now_or_never()
    .expect("the mock never waits");
}

async fn install(speaker: &MockAnnouncer, row: &Mitigation) {
    if row.action_type == ActionType::Blackhole {
        speaker
            .announce_blackhole(&frozen(row), fixture::auth())
            .await
            .unwrap();
    } else {
        let rule = crate::domain::mitigation_rule(row).unwrap();
        speaker.announce(&rule, fixture::auth()).await.unwrap();
    }
}

async fn installed(speaker: &FaultyBlackholes) -> usize {
    speaker.routes().await.len() + speaker.inner.announced_count().await
}

/// The last safelist read before a blackhole add is slow. Meanwhile this
/// controller loses the fence, another one withdraws the route, and this one
/// takes the fence back. It must not restore the withdrawn route.
#[tokio::test]
async fn a_regained_fence_never_restores_a_withdrawn_blackhole() {
    let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
    let repo = Arc::new(MockRepository::new());
    let speaker = Arc::new(FaultyBlackholes::default());
    let row = blackhole_row("192.0.2.1");
    repo.insert_mitigation(&row).await.unwrap();
    let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
    let fence = reconciler.state.as_ref().unwrap().fence.clone();
    let (other_repo, other_speaker, stale) = (repo.clone(), speaker.clone(), row.clone());
    *repo.on_safelist_read.lock().unwrap() = Some(Box::new(move || {
        fence.set(false);
        another_controller(&other_repo, &other_speaker, &stale, None);
        fence.set(true);
    }));
    let pass = reconciler.reconcile().await;
    assert!(repo.on_safelist_read.lock().unwrap().is_none());
    assert_eq!(status(&repo, &row).await, MitigationStatus::Withdrawn);
    assert_eq!(
        installed(&speaker).await,
        0,
        "the withdrawn route came back"
    );
    assert!(pass.is_err());
}

/// The owner read before a delete is slow. Meanwhile another controller
/// completes that withdrawal and admits a replacement at the same key and
/// injection owner. The delete must not remove the replacement.
#[tokio::test]
async fn a_regained_fence_never_deletes_a_replacement_at_the_same_key() {
    let _metrics_guard = RECONCILIATION_TEST_LOCK.lock().await;
    for blackhole in [false, true] {
        let repo = Arc::new(MockRepository::new());
        let speaker = Arc::new(FaultyBlackholes::default());
        let make = || {
            if blackhole {
                blackhole_row("192.0.2.1")
            } else {
                action_mitigation("192.0.2.1/32", FlowSpecAction::discard())
            }
        };
        let (row, replacement) = (make(), make());
        repo.insert_mitigation(&row).await.unwrap();
        install(&speaker.inner, &row).await;
        request_withdrawal(
            repo.as_ref(),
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
        let reconciler = blackhole_reconciler(repo.clone(), speaker.clone(), live_config(), false);
        let fence = reconciler.state.as_ref().unwrap().fence.clone();
        let (other_repo, other_speaker) = (repo.clone(), speaker.clone());
        let (stale, newer) = (row.clone(), replacement.clone());
        *repo.on_owner_read.lock().unwrap() = Some(Box::new(move || {
            fence.set(false);
            another_controller(&other_repo, &other_speaker, &stale, Some(newer));
            fence.set(true);
        }));
        let stage = reconciler.expire_mitigations().await;
        assert!(repo.on_owner_read.lock().unwrap().is_none());
        assert_eq!(status(&repo, &replacement).await, MitigationStatus::Active);
        assert_eq!(
            installed(&speaker).await,
            1,
            "blackhole {blackhole}: the replacement was deleted"
        );
        assert!(stage.is_err());
    }
}

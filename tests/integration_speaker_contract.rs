#[path = "common/authority.rs"]
mod authority;
#[path = "common/speaker_contract.rs"]
mod contract;

use prefixd::{
    bgp::{FlowSpecAnnouncer, FlowSpecReader, FlowSpecWriter, MockAnnouncer},
    domain::FlowSpecRule,
    error::{PrefixdError, Result},
};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

#[tokio::test]
async fn mock_passes_readable_backend_contract() {
    let speaker = MockAnnouncer::new();
    contract::run_readable_contract(&speaker).await.unwrap();
    contract::wait_peer_state(&speaker, "127.0.0.1", true)
        .await
        .unwrap();
}

#[tokio::test]
async fn mock_passes_amplification_contract() {
    contract::run_amplification_contract(&MockAnnouncer::new())
        .await
        .unwrap();
}

struct MissingActions(MockAnnouncer);
impl FlowSpecAnnouncer for MissingActions {
    fn backend(&self) -> &'static str {
        "broken-mock"
    }
    fn reader(&self) -> Option<&dyn FlowSpecReader> {
        Some(self)
    }
}
#[async_trait::async_trait]
impl FlowSpecWriter for MissingActions {
    async fn announce(
        &self,
        rule: &FlowSpecRule,
        auth: prefixd::bgp::AddAuth<'_>,
    ) -> prefixd::error::Result<()> {
        self.0.announce(rule, auth).await
    }
    async fn withdraw(
        &self,
        rule: &FlowSpecRule,
        turn: &prefixd::fence::Turn,
    ) -> prefixd::error::Result<()> {
        self.0.withdraw(rule, turn).await
    }
}
#[async_trait::async_trait]
impl FlowSpecReader for MissingActions {
    async fn list_active(&self) -> prefixd::error::Result<Vec<FlowSpecRule>> {
        let mut rules = self.0.list_active().await?;
        for rule in &mut rules {
            rule.actions.clear();
        }
        Ok(rules)
    }
}
#[tokio::test(start_paused = true)]
async fn shared_oracle_rejects_a_broken_adapter() {
    let error = contract::run_readable_contract(&MissingActions(MockAnnouncer::new()))
        .await
        .unwrap_err();
    let diagnostic = format!("{error:#}");
    assert!(
        diagnostic.contains("dual-family idempotent announce"),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("action cardinality mismatch"),
        "{diagnostic}"
    );
}

/// A speaker of another crate that applies an add without waiting.
#[derive(Default)]
struct Immediate {
    applied: AtomicUsize,
}
#[async_trait::async_trait]
impl FlowSpecWriter for Immediate {
    async fn announce(&self, _: &FlowSpecRule, auth: prefixd::bgp::AddAuth<'_>) -> Result<()> {
        auth.ensure()?;
        self.applied.fetch_add(1, SeqCst);
        Ok(())
    }
    async fn withdraw(&self, _: &FlowSpecRule, turn: &prefixd::fence::Turn) -> Result<()> {
        turn.ensure()
    }
}
#[tokio::test]
async fn an_outside_speaker_can_refuse_an_expired_add() {
    let speaker = Immediate::default();
    let rule = &contract::contract_rules()[0];
    let expired = prefixd::bgp::AddAuth::new(
        authority::turn(),
        jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1),
        &prefixd::clock::SystemClock,
    );
    let error = speaker.announce(rule, expired).await.unwrap_err();
    assert!(
        matches!(&error, PrefixdError::BgpAnnouncementFailed(message)
            if message == "add not sent: the mitigation expired"),
        "{error}"
    );
    assert_eq!(speaker.applied.load(SeqCst), 0);

    speaker.announce(rule, authority::auth()).await.unwrap();
    assert_eq!(speaker.applied.load(SeqCst), 1);
}

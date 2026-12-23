use super::AppState;
use crate::config::protection::{Coverage, Impact};
use crate::config::{ConfigSourceKind, Inventory};
use crate::db::{RepositoryTrait, SafelistEntry};
use crate::error::{PrefixdError, Result};
use ipnet::IpNet;
use serde::Serialize;
use tokio::time::{Instant, timeout_at};

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ProtectionReview {
    pub digest: String,
    pub reason: &'static str,
    pub impact: Impact,
}

pub(super) struct Snapshot {
    rows: Vec<SafelistEntry>,
    networks: Vec<IpNet>,
}

impl Snapshot {
    pub(super) async fn read(repo: &dyn RepositoryTrait) -> Result<Self> {
        let rows = repo
            .list_safelist()
            .await
            .map_err(|_| PrefixdError::StorageUnavailable)?;
        let networks = rows
            .iter()
            .map(|row| {
                crate::config::safelist_network(&row.prefix).ok_or(PrefixdError::StorageUnavailable)
            })
            .collect::<Result<_>>()?;
        Ok(Self { rows, networks })
    }

    pub(super) fn coverage(&self, inventory: &Inventory) -> Coverage {
        Coverage::new(inventory, &self.networks)
    }

    // Only compute a digest for a review or a retry. Metadata matters: even a
    // second upsert of the same prefix changes the operator's baseline.
    pub(super) fn review(
        &mut self,
        state: &AppState,
        inventory: &Inventory,
        candidate: impl Serialize,
        confirmation: Option<&str>,
        reason: &'static str,
        impact: &Impact,
    ) -> Result<Option<Box<ProtectionReview>>> {
        self.rows.sort_unstable_by(|a, b| a.prefix.cmp(&b.prefix));
        let bytes = serde_json::to_vec(&(candidate, inventory, &self.rows))
            .map_err(|_| PrefixdError::Internal("cannot encode protection review".into()))?;
        let digest =
            state
                .config_revision_key
                .revision("protection-loss", ConfigSourceKind::None, &bytes);
        if confirmation == Some(digest.as_str()) {
            Ok(None)
        } else {
            Ok(Some(Box::new(ProtectionReview {
                digest,
                reason: if confirmation.is_some() {
                    "review_changed"
                } else {
                    reason
                },
                impact: impact.clone(),
            })))
        }
    }
}

impl AppState {
    /// Called with the lifecycle lock held, before the fenced upsert.
    pub(crate) async fn review_safelist(
        &self,
        repo: &dyn RepositoryTrait,
        prefix: &str,
        network: IpNet,
        reason: Option<&str>,
        confirmation: Option<&str>,
    ) -> Result<Option<Box<ProtectionReview>>> {
        if confirmation.is_none() && network.prefix_len() == network.max_prefix_len() {
            return Ok(None);
        }
        let mut snapshot = Snapshot::read(repo).await?;
        let inventory = self.inventory.read().await;
        let old = snapshot.coverage(&inventory);
        if confirmation.is_none() && !old.risky_add(network) {
            return Ok(None);
        }
        snapshot.networks.push(network);
        let impact = old.delta(&snapshot.coverage(&inventory));
        snapshot.review(
            self,
            &inventory,
            ("safelist", prefix, reason),
            confirmation,
            "whole_prefix",
            &impact,
        )
    }

    /// No cached or partial answer. The public health endpoint never calls this.
    pub async fn protection_warnings(&self, deadline: Instant) -> Option<Vec<String>> {
        timeout_at(deadline, async {
            let repo = self.repo.clone().for_bounded_reads(deadline).ok()?;
            let snapshot = Snapshot::read(repo.as_ref()).await.ok()?;
            let inventory = self.inventory.read().await;
            Some(crate::config::protection_warnings(
                &snapshot.coverage(&inventory),
            ))
        })
        .await
        .ok()
        .flatten()
    }
}

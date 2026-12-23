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
    pub stale: bool,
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
                crate::config::safelist_network(&row.prefix).ok_or_else(|| {
                    use sha2::{Digest, Sha256};
                    tracing::error!(
                        added_at = %row.added_at,
                        prefix_sha256 = %hex::encode(Sha256::digest(row.prefix.as_bytes())),
                        "invalid stored safelist prefix"
                    );
                    PrefixdError::InvalidStoredSafelist
                })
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
                reason,
                stale: confirmation.is_some(),
                impact: impact.clone(),
            })))
        }
    }
}

/// Check the committed list off the lock session. Bound the calculation too:
/// a large inventory must not hold up promotion beyond the read budget.
pub(crate) async fn warn_protection(
    repo: std::sync::Arc<dyn RepositoryTrait>,
    inventory: std::sync::Arc<Inventory>,
    previous: Option<Vec<IpNet>>,
    budget: std::time::Duration,
) -> Option<Vec<IpNet>> {
    let deadline = Instant::now() + budget;
    let check = async {
        let repo = repo.for_bounded_reads(deadline).ok()?;
        let mut snapshot = Snapshot::read(repo.as_ref()).await.ok()?;
        tokio::task::spawn_blocking(move || {
            // Upserts change timestamps and SQL row order, not coverage.
            snapshot.networks.sort_unstable();
            let warnings = if previous.as_ref() == Some(&snapshot.networks) {
                Vec::new()
            } else {
                crate::config::protection_warnings(&snapshot.coverage(&inventory))
            };
            (warnings, snapshot.networks)
        })
        .await
        .ok()
    };
    let Ok(Some((warnings, networks))) = timeout_at(deadline, check).await else {
        tracing::warn!("customer protection coverage unknown: safelist unavailable");
        return None;
    };
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    Some(networks)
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
        let host = network.prefix_len() == network.max_prefix_len();
        if confirmation.is_none() && host {
            return Ok(None);
        }
        let mut snapshot = Snapshot::read(repo).await?;
        let inventory = self.inventory.read().await;
        let old = snapshot.coverage(&inventory);
        snapshot.networks.push(network);
        let new = snapshot.coverage(&inventory);
        let impact = old.delta(&new);
        let trigger = if old.risky_add(network) {
            "whole_prefix"
        } else if !host && (impact.ipv4.customers_removed > 0 || impact.ipv6.customers_removed > 0)
        {
            "customer_loss"
        } else if !host && old.risky_reload(&new, &impact) {
            "coverage_loss"
        } else if confirmation.is_some() {
            "change_no_longer_risky"
        } else {
            return Ok(None);
        };
        snapshot.review(
            self,
            &inventory,
            ("safelist", prefix, reason),
            confirmation,
            trigger,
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

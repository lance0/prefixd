mod announcer;
mod gobgp;
mod guarded;
mod mock;
mod proto;
mod vpn_scope;
pub use vpn_scope::check_vpn_startup;
#[cfg(feature = "bgp-rustbgpd")]
mod rustbgpd_proto;

pub use announcer::*;
pub use gobgp::*;
pub use guarded::*;
pub use mock::*;
pub use proto::apipb;
#[cfg(feature = "bgp-rustbgpd")]
pub use rustbgpd_proto::rustbgpd_pb;

/// Equality terms per port list the rustbgpd encoder emits. Settings refuse a
/// rustbgpd `guardrails.max_ports` above it, so the guardrail never admits a
/// rule this encoder would refuse at announcement. GoBGP has no per-list cap.
/// The `max_ports` default, 5, is lower: FRR resets the session on more than
/// five values in one component.
pub const RUSTBGPD_MAX_PORTS_PER_LIST: usize = 8;

#[cfg(feature = "bgp-rustbgpd")]
mod rustbgpd;
#[cfg(feature = "bgp-rustbgpd")]
pub use rustbgpd::RustBgpdAnnouncer;
#[cfg(all(test, feature = "test-utils", feature = "bgp-rustbgpd"))]
pub(crate) use rustbgpd::leased_repair_speaker;
#[cfg(feature = "bgp-rustbgpd")]
pub(crate) use rustbgpd::{MINIMUM_DAEMON_VERSION, parse_version};

pub async fn speaker_factory(
    config: &crate::config::BgpConfig,
    lease_seconds: Option<u32>,
) -> anyhow::Result<std::sync::Arc<dyn FlowSpecAnnouncer>> {
    use crate::config::BgpMode;
    check_speaker_config(config)?;
    tracing::info!(mode = ?config.mode, lease_seconds, "selecting BGP speaker");
    Ok(match config.mode {
        BgpMode::Mock => std::sync::Arc::new(MockAnnouncer::new()),
        BgpMode::Sidecar | BgpMode::Gobgp => {
            let target = crate::domain::SpeakerTarget::from_config(config)?;
            let mut speaker = GoBgpAnnouncer::new(target.endpoint().to_owned());
            speaker.connect().await?;
            std::sync::Arc::new(speaker)
        }
        BgpMode::Rustbgpd => {
            #[cfg(feature = "bgp-rustbgpd")]
            {
                std::sync::Arc::new(
                    RustBgpdAnnouncer::connect_for_lease(
                        &rustbgpd_settings(config)?,
                        lease_seconds,
                    )
                    .await?,
                )
            }
            #[cfg(not(feature = "bgp-rustbgpd"))]
            {
                anyhow::bail!("rustbgpd backend requires the bgp-rustbgpd feature")
            }
        }
    })
}

/// Every check [`speaker_factory`] makes before it contacts the speaker.
/// Startup runs it before opening the database, and `prefixd --check` runs it
/// instead of connecting.
pub fn check_speaker_config(config: &crate::config::BgpConfig) -> anyhow::Result<()> {
    use crate::config::BgpMode;
    config.validate_vpn_scopes()?;
    match config.mode {
        BgpMode::Mock => {}
        BgpMode::Sidecar | BgpMode::Gobgp => {
            anyhow::ensure!(!config.gobgp_grpc.is_empty(), "bgp.gobgp_grpc is required");
            crate::domain::SpeakerTarget::from_config(config)?;
        }
        BgpMode::Rustbgpd => {
            #[cfg(feature = "bgp-rustbgpd")]
            RustBgpdAnnouncer::check_config(&rustbgpd_settings(config)?)?;
            #[cfg(not(feature = "bgp-rustbgpd"))]
            anyhow::bail!("rustbgpd backend requires the bgp-rustbgpd feature");
        }
    }
    Ok(())
}

/// The rustbgpd section with its endpoint normalized as the speaker target.
#[cfg(feature = "bgp-rustbgpd")]
fn rustbgpd_settings(
    config: &crate::config::BgpConfig,
) -> anyhow::Result<crate::config::RustBgpdConfig> {
    let mut settings = config
        .rustbgpd
        .clone()
        .ok_or_else(|| anyhow::anyhow!("bgp.rustbgpd is required"))?;
    settings.endpoint = crate::domain::SpeakerTarget::from_config(config)?
        .endpoint()
        .to_owned();
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn factory_selects_mock_and_rejects_unavailable_backends() {
        let mut config: crate::config::BgpConfig =
            crate::config::parse_yaml("mode: mock\nlocal_asn: 65010\nrouter_id: 192.0.2.1")
                .unwrap();
        assert!(
            speaker_factory(&config, None)
                .await
                .unwrap()
                .reader()
                .unwrap()
                .list_active()
                .await
                .unwrap()
                .is_empty()
        );
        config.mode = crate::config::BgpMode::Gobgp;
        assert!(speaker_factory(&config, None).await.is_err());
        config.mode = crate::config::BgpMode::Rustbgpd;
        let error = speaker_factory(&config, None)
            .await
            .err()
            .unwrap()
            .to_string();
        #[cfg(feature = "bgp-rustbgpd")]
        assert!(error.contains("bgp.rustbgpd is required"));
        #[cfg(not(feature = "bgp-rustbgpd"))]
        assert!(error.contains("bgp-rustbgpd feature"));
    }
}

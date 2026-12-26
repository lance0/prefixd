//! What prefixd knows about a blackhole on its way to each transit provider
//! (ADR 029). None of it proves that a router installed the route, or that a
//! provider accepted it or discards the traffic.

use std::net::IpAddr;
use std::time::Duration;

use jiff::Timestamp;
use serde::Serialize;
use tokio::time::Instant;
use utoipa::ToSchema;

use super::{
    BlackholeExportEvidence, ExportObservation, LargeCommunity, Mitigation, UnreachedRouter,
    UpstreamIntent, UpstreamProvider,
};
use crate::bgp::{ExportDisposition, FlowSpecAnnouncer, PeerStatus};
use crate::config::{BlackholeConfig, UpstreamConfig};

/// What this controller does for a rule until the next answer.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Checks {
    /// Another controller holds the fence. No pass runs here.
    Standby,
    /// Passes read, but add no route.
    DryRun,
    /// Seconds between two reconciliation passes.
    Every(u32),
}

/// The path of a blackhole to one provider, as the last reconciliation pass saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamState {
    /// The speaker sent the route to every edge router of the provider. Whether
    /// the provider got it or drops the traffic is not known.
    SentToEdgeRouter,
    /// At least one edge router of the provider has no session.
    WaitingForSession,
    /// Everything else; `warning` says why.
    Unknown,
    /// The operator left this provider out.
    NotSelected,
}

/// The local route at a blackhole's prefix, compared with the frozen one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalRoute {
    Unread,
    Missing,
    Different,
    Same,
}

/// The row as a pass read it. Local routes, exports and sessions are all read
/// after it, so they belong to this version of the row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObservedRow {
    pub updated_at: Timestamp,
    pub upstreams: Option<UpstreamIntent>,
    pub local: LocalRoute,
}

/// Why a path is not known. Ordered by where the operator should look first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cause {
    ProviderChanged,
    ReadFailed,
    NotChecked,
    RouteMissing,
    RouteDifferent,
    NotAPeer(IpAddr),
    SeveralPeers(IpAddr),
    NotSent(IpAddr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Path {
    Sent,
    Waiting,
    Unknown(Cause),
}

fn configured<'a>(
    provider: &UpstreamProvider,
    config: &'a BlackholeConfig,
) -> Option<&'a UpstreamConfig> {
    config.upstreams.iter().find(|upstream| {
        upstream.name == provider.name
            && LargeCommunity::try_from(upstream.marker.clone()) == Ok(provider.marker)
    })
}

/// The speaker can report a link-local address with its interface.
fn is_router(address: &str, router: IpAddr) -> bool {
    let address = address.split('%').next().unwrap_or_default();
    address.parse() == Ok(router)
}

/// Whether more than one peer has the address of `router`. A link-local address
/// can be used once on each interface, and the configuration names none.
fn has_several_peers<'a>(router: IpAddr, addresses: impl Iterator<Item = &'a String>) -> bool {
    let mut found = addresses.filter(|address| is_router(address, router));
    let first = found.next();
    found.any(|address| Some(address) != first)
}

/// `evidence` is what the current owner's last pass kept for the row. Unknown
/// wins over a missing session, which wins over sent.
fn path(
    provider: &UpstreamProvider,
    updated_at: Timestamp,
    config: &BlackholeConfig,
    evidence: Option<&BlackholeExportEvidence>,
) -> Path {
    let Some(upstream) = configured(provider, config) else {
        return Path::Unknown(Cause::ProviderChanged);
    };
    let Some(evidence) = evidence else {
        return Path::Unknown(Cause::NotChecked);
    };
    // PostgreSQL keeps microseconds; a row just created can carry more.
    // A failed read keeps the peers of an earlier owner, but the row is its own.
    let usable = !evidence.historical || evidence.status == ExportObservation::Error;
    let seen = evidence
        .row
        .as_ref()
        .filter(|row| usable && row.updated_at.as_microsecond() == updated_at.as_microsecond());
    let Some(seen) = seen else {
        return Path::Unknown(Cause::NotChecked);
    };
    match (seen.local, evidence.status) {
        (LocalRoute::Unread, _) | (_, ExportObservation::Error) => {
            return Path::Unknown(Cause::ReadFailed);
        }
        (LocalRoute::Missing, _) | (_, ExportObservation::NoLocalRoute) => {
            return Path::Unknown(Cause::RouteMissing);
        }
        (LocalRoute::Different, _) => return Path::Unknown(Cause::RouteDifferent),
        (LocalRoute::Same, ExportObservation::Observed) => {}
        (LocalRoute::Same, _) => return Path::Unknown(Cause::NotChecked),
    }
    let mut waiting = false;
    let down_peers = || evidence.not_established_peers.iter().flatten();
    for &router in &upstream.edge_routers {
        let addresses = (evidence.peers.iter().map(|peer| &peer.peer_address))
            .chain(down_peers().map(|peer| &peer.peer_address));
        if has_several_peers(router, addresses) {
            return Path::Unknown(Cause::SeveralPeers(router));
        }
        let sent = evidence
            .peers
            .iter()
            .find(|peer| is_router(&peer.peer_address, router))
            .map(|peer| peer.disposition == ExportDisposition::Committed);
        let down = down_peers().any(|peer| is_router(&peer.peer_address, router));
        match sent {
            Some(true) => {}
            Some(false) => return Path::Unknown(Cause::NotSent(router)),
            None if down => waiting = true,
            None => return Path::Unknown(Cause::NotAPeer(router)),
        }
    }
    if waiting { Path::Waiting } else { Path::Sent }
}

/// Whether the last pass did not see the route sent to every selected provider.
pub(crate) fn not_sent(evidence: &BlackholeExportEvidence, config: &BlackholeConfig) -> bool {
    let Some((row, upstreams)) =
        (evidence.row.as_ref()).and_then(|row| Some((row, row.upstreams.as_ref()?)))
    else {
        return false;
    };
    (upstreams.providers.iter())
        .any(|provider| path(provider, row.updated_at, config, Some(evidence)) != Path::Sent)
}

/// State and text for a selected provider of a live enforced blackhole.
pub(crate) fn upstream_line(
    provider: &UpstreamProvider,
    row: &Mitigation,
    config: &BlackholeConfig,
    evidence: Option<&BlackholeExportEvidence>,
    checks: Checks,
) -> (UpstreamState, Option<String>) {
    let cause = match path(provider, row.updated_at, config, evidence) {
        Path::Sent => {
            let text = "Drop not confirmed.".to_owned();
            return (UpstreamState::SentToEdgeRouter, Some(text));
        }
        Path::Waiting => return (UpstreamState::WaitingForSession, None),
        Path::Unknown(cause) => cause,
    };
    let text = match cause {
        Cause::ReadFailed if !matches!(checks, Checks::Standby) => {
            "The last check failed. See the controller log.".into()
        }
        Cause::NotChecked | Cause::ReadFailed => match checks {
            Checks::Standby => "This controller is in standby and does not check rules.".into(),
            Checks::DryRun => "Not checked yet. This controller is in dry-run mode.".into(),
            Checks::Every(seconds) => {
                format!("Not checked yet. The next check starts within {seconds} seconds.")
            }
        },
        Cause::ProviderChanged => format!(
            "Provider {} is no longer in the configuration, or its marker changed. \
             prefixd cannot check its edge routers.",
            provider.name
        ),
        Cause::RouteMissing => {
            let next = match checks {
                Checks::DryRun => "This controller is in dry-run mode and does not add it.",
                _ => "prefixd adds it again and checks it in the next pass.",
            };
            format!("The speaker did not have the route at the last check. {next}")
        }
        Cause::RouteDifferent => "The speaker had a different route for this address at the last \
             check. See the controller log."
            .into(),
        Cause::NotAPeer(router) => {
            format!("Edge router {router} is not a peer of the speaker. Check edge_routers.")
        }
        Cause::SeveralPeers(router) => format!(
            "The speaker has more than one peer with the address {router}, on different \
             interfaces. prefixd cannot tell which one is the edge router."
        ),
        Cause::NotSent(router) => format!(
            "Edge router {router} is connected, but the speaker did not send it the route. \
             See the export evidence."
        ),
    };
    (UpstreamState::Unknown, Some(text))
}

/// What to check for `provider` after the rule ended.
pub(crate) fn withdrawn_warning(upstreams: &UpstreamIntent, provider: &str) -> Option<String> {
    let lines: Vec<_> = (upstreams.withdrawn_not_established.iter())
        .filter(|entry| entry.provider == provider)
        .map(|entry| match entry.router {
            Some(router) => format!(
                "withdrawn here. {router} was not connected and may still send this route to \
                 {provider}. Check the router."
            ),
            None => format!(
                "The rule ended. prefixd could not check the edge routers for {provider}. \
                 Check the router."
            ),
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join(" "))
}

/// The session read of one batch of withdrawals: one request, or one pass. It
/// runs under the lifecycle mutex, after the delete of the first blackhole with
/// providers and before its end is saved. Later rows of the batch reuse it.
pub struct SessionRead<'a> {
    config: &'a BlackholeConfig,
    last: tokio::sync::Mutex<Option<(Instant, Option<Vec<PeerStatus>>)>>,
}

impl<'a> SessionRead<'a> {
    /// A long pass reads again after this time: a session can drop meanwhile.
    const REUSE: Duration = Duration::from_secs(3);

    pub fn new(config: &'a BlackholeConfig) -> Self {
        Self {
            config,
            last: tokio::sync::Mutex::new(None),
        }
    }

    /// Every provider of `upstreams` as not checked, without a speaker call.
    pub(crate) fn unchecked(&self, upstreams: &UpstreamIntent) -> Vec<UnreachedRouter> {
        unreached(upstreams, self.config, None)
    }

    /// The edge routers that may still have the route of `upstreams`. A read that
    /// fails or takes longer than `budget` is not repeated for the batch, and
    /// never stops the withdrawal.
    pub(crate) async fn unreached(
        &self,
        speaker: &dyn FlowSpecAnnouncer,
        upstreams: &UpstreamIntent,
        budget: Duration,
    ) -> Vec<UnreachedRouter> {
        let mut last = self.last.lock().await;
        let reuse = last
            .as_ref()
            .is_some_and(|(at, sessions)| sessions.is_none() || at.elapsed() < Self::REUSE);
        if !reuse {
            let sessions = match speaker.peer_observer() {
                None => None,
                Some(observer) => {
                    match tokio::time::timeout(budget, observer.session_status()).await {
                        Ok(Ok(sessions)) => Some(sessions),
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "peer sessions could not be read at withdrawal");
                            None
                        }
                        Err(_) => {
                            tracing::warn!("peer session read timed out at withdrawal");
                            None
                        }
                    }
                }
            };
            *last = Some((Instant::now(), sessions));
        }
        let sessions = last.as_ref().and_then(|(_, sessions)| sessions.as_deref());
        unreached(upstreams, self.config, sessions)
    }
}

fn unreached(
    upstreams: &UpstreamIntent,
    config: &BlackholeConfig,
    sessions: Option<&[PeerStatus]>,
) -> Vec<UnreachedRouter> {
    let mut found = Vec::new();
    for provider in &upstreams.providers {
        let entry = |router| UnreachedRouter {
            provider: provider.name.clone(),
            router,
        };
        let (Some(upstream), Some(sessions)) = (configured(provider, config), sessions) else {
            found.push(entry(None));
            continue;
        };
        for &router in &upstream.edge_routers {
            let up = (sessions.iter()).any(|peer| is_router(&peer.address, router) && peer.is_up());
            if !up {
                found.push(entry(Some(router)));
            } else if has_several_peers(router, sessions.iter().map(|peer| &peer.address)) {
                // One of them is connected, but it may not be the edge router.
                found.push(entry(None));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::SessionState;

    const AT: &str = "2026-12-25T10:00:00Z";

    fn config() -> BlackholeConfig {
        crate::config::parse_yaml(
            "upstreams: [{name: transit-a, marker: '64500:900:1', prefixes: [203.0.113.0/24], \
             edge_routers: [198.51.100.9, 'fe80::9']}]",
        )
        .unwrap()
    }

    fn intent() -> UpstreamIntent {
        UpstreamIntent {
            providers: vec![UpstreamProvider {
                name: "transit-a".into(),
                marker: LargeCommunity([64500, 900, 1]),
            }],
            earlier_large_communities: vec![],
            withdrawn_not_established: vec![],
        }
    }

    fn evidence(peers: &[(&str, ExportDisposition)]) -> BlackholeExportEvidence {
        let peers = peers
            .iter()
            .map(|(address, disposition)| crate::bgp::PeerExport {
                peer_address: address.to_string(),
                disposition: *disposition,
                reason: String::new(),
                explain_code: String::new(),
                detail: String::new(),
                advertised_path_id: 0,
            })
            .collect();
        let at = AT.parse().unwrap();
        let mut evidence = BlackholeExportEvidence::from_read(&Ok(Some(peers)), None, at);
        evidence.row = Some(ObservedRow {
            updated_at: at,
            upstreams: Some(intent()),
            local: LocalRoute::Same,
        });
        evidence
    }

    fn seen(evidence: &BlackholeExportEvidence) -> Path {
        path(
            &intent().providers[0],
            AT.parse().unwrap(),
            &config(),
            Some(evidence),
        )
    }

    #[test]
    fn unknown_wins_over_waiting_and_waiting_over_sent() {
        use ExportDisposition::*;
        let first: IpAddr = "198.51.100.9".parse().unwrap();
        let second: IpAddr = "fe80::9".parse().unwrap();
        let unknown = |cause| Path::Unknown(cause);
        for (one, two, expected) in [
            (Committed, Committed, Path::Sent),
            (Committed, NotEstablished, Path::Waiting),
            (NotEstablished, Committed, Path::Waiting),
            (NotEstablished, Withheld, unknown(Cause::NotSent(second))),
            (Pending, NotEstablished, unknown(Cause::NotSent(first))),
            (Withheld, Committed, unknown(Cause::NotSent(first))),
        ] {
            let read = evidence(&[("198.51.100.9", one), ("fe80::9%eth0", two)]);
            assert_eq!(seen(&read), expected, "{one:?} {two:?}");
            assert_eq!(not_sent(&read, &config()), expected != Path::Sent);
        }
        let alone = evidence(&[("198.51.100.9", NotEstablished)]);
        assert_eq!(seen(&alone), unknown(Cause::NotAPeer(second)));
    }

    /// A link-local address can be used once on each interface.
    #[test]
    fn a_link_local_router_with_several_peers_is_unknown() {
        use ExportDisposition::*;
        let router: IpAddr = "fe80::9".parse().unwrap();
        let several = Path::Unknown(Cause::SeveralPeers(router));
        let first = ("198.51.100.9", Committed);
        for (one, two) in [
            (Committed, NotEstablished),
            (NotEstablished, Committed),
            (Committed, Committed),
            (NotEstablished, NotEstablished),
            (Withheld, Committed),
        ] {
            let read = evidence(&[first, ("fe80::9%eth0", one), ("fe80::9%eth1", two)]);
            assert_eq!(seen(&read), several, "{one:?} {two:?}");
            assert!(not_sent(&read, &config()));
        }
        // Another address on the second interface is another router.
        for (one, expected) in [(Committed, Path::Sent), (NotEstablished, Path::Waiting)] {
            let read = evidence(&[first, ("fe80::9%eth0", one), ("fe80::8%eth1", Committed)]);
            assert_eq!(seen(&read), expected);
        }

        let peer = |address: &str, up| PeerStatus {
            address: address.into(),
            state: if up {
                SessionState::Established
            } else {
                SessionState::Active
            },
            ..Default::default()
        };
        let not_checked = vec![None];
        let down = vec![Some(router)];
        for (one, two, expected) in [
            (Some(true), Some(false), &not_checked),
            (Some(false), Some(true), &not_checked),
            (Some(true), Some(true), &not_checked),
            (Some(false), Some(false), &down),
            (Some(true), None, &vec![]),
            (Some(false), None, &down),
        ] {
            let mut sessions = vec![peer("198.51.100.9", true)];
            sessions.extend(one.map(|up| peer("fe80::9%eth0", up)));
            sessions.extend(two.map(|up| peer("fe80::9%eth1", up)));
            let found = unreached(&intent(), &config(), Some(&sessions));
            let found: Vec<_> = found.into_iter().map(|entry| entry.router).collect();
            assert_eq!(&found, expected, "{one:?} {two:?}");
        }
    }

    #[test]
    fn only_this_owners_last_pass_over_this_version_counts() {
        use ExportDisposition::Committed;
        let good = evidence(&[("198.51.100.9", Committed), ("fe80::9", Committed)]);
        let provider = &intent().providers[0];
        let later = AT.parse::<Timestamp>().unwrap() + jiff::SignedDuration::from_micros(1);
        let not_checked = Path::Unknown(Cause::NotChecked);
        assert_eq!(path(provider, later, &config(), Some(&good)), not_checked);
        assert_eq!(path(provider, later, &config(), None), not_checked);
        let mut other = good.clone();
        other.historical = true;
        assert_eq!(seen(&other), not_checked);
        for (local, cause) in [
            (LocalRoute::Unread, Cause::ReadFailed),
            (LocalRoute::Missing, Cause::RouteMissing),
            (LocalRoute::Different, Cause::RouteDifferent),
        ] {
            let mut other = good.clone();
            other.row.as_mut().unwrap().local = local;
            assert_eq!(seen(&other), Path::Unknown(cause));
        }
        for (status, cause) in [
            (ExportObservation::NotObserved, Cause::NotChecked),
            (ExportObservation::NoLocalRoute, Cause::RouteMissing),
            (ExportObservation::Error, Cause::ReadFailed),
        ] {
            let mut other = good.clone();
            other.status = status;
            assert_eq!(seen(&other), Path::Unknown(cause), "{status:?}");
        }
    }

    /// A failed pass says something about the rows that it read, not about later ones.
    #[test]
    fn a_failed_pass_did_not_see_a_new_row() {
        let mut failed = BlackholeExportEvidence::unobserved(ExportObservation::Error);
        assert_eq!(seen(&failed), Path::Unknown(Cause::NotChecked));
        failed.row = evidence(&[]).row;
        assert_eq!(seen(&failed), Path::Unknown(Cause::ReadFailed));
        failed.row.as_mut().unwrap().updated_at -= jiff::SignedDuration::from_micros(1);
        assert_eq!(seen(&failed), Path::Unknown(Cause::NotChecked));
    }

    /// The store keeps the rows of a failed read, but not as an answer.
    #[test]
    fn a_failed_read_keeps_the_row_and_loses_the_answer() {
        use super::super::ExportEvidenceStore;
        use ExportDisposition::Committed;
        let store = ExportEvidenceStore::default();
        let id = uuid::Uuid::new_v4();
        let at: Timestamp = AT.parse().unwrap();
        let good = evidence(&[("198.51.100.9", Committed), ("fe80::9", Committed)]);
        let put = |epoch, evidence| {
            let row = (id, ("203.0.113.10/32".to_owned(), evidence));
            store.replace(at, epoch, std::iter::once(row).collect());
        };
        put(1, good.clone());
        assert!(!store.upstream_not_sent(Some(1), &config()));
        assert!(store.upstream_not_sent(Some(2), &config()));
        let mut failed = BlackholeExportEvidence::unobserved(ExportObservation::Error);
        failed.row.clone_from(&good.row);
        put(1, failed);
        assert!(store.upstream_not_sent(Some(1), &config()));
        put(1, good);
        assert!(!store.upstream_not_sent(Some(1), &config()));
        store.inventory_failed(1, "seeded".into());
        assert!(store.upstream_not_sent(Some(1), &config()));
    }

    /// A session can drop during a long pass, but a speaker that hangs is asked once.
    #[tokio::test(start_paused = true)]
    async fn a_good_read_ages_and_a_failed_one_stays() {
        use std::sync::atomic::Ordering::SeqCst;
        let (config, intent) = (config(), intent());
        for fail in [false, true] {
            let speaker = crate::bgp::MockAnnouncer::new();
            speaker.fail_sessions.store(fail, SeqCst);
            let sessions = SessionRead::new(&config);
            for (seconds, reads) in [(0, 1), (2, 1), (1, if fail { 1 } else { 2 })] {
                tokio::time::advance(Duration::from_secs(seconds)).await;
                let missing = (sessions.unreached(&speaker, &intent, SessionRead::REUSE)).await;
                assert_eq!(missing.len(), if fail { 1 } else { 2 });
                assert_eq!(
                    speaker.session_reads.load(SeqCst),
                    reads,
                    "{fail} {seconds}"
                );
            }
        }
    }

    /// No text claims what prefixd cannot know.
    #[test]
    fn no_text_claims_delivery_or_a_drop() {
        let sources = [
            include_str!("upstream_status.rs"),
            include_str!("../api/handlers/health.rs"),
            include_str!("../bin/prefixdctl.rs"),
            include_str!("../../docs/how-to/transit-blackhole.md"),
            include_str!("../../frontend/components/dashboard/provider-status.tsx"),
        ];
        for source in sources {
            let source = source.split("#[cfg(test)]\nmod tests").next().unwrap();
            for claim in [
                "exported to provider",
                "dropped by the provider",
                "provider drops",
            ] {
                assert!(!source.contains(claim), "{claim}");
            }
        }
    }
}

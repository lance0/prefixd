//! Read-only FlowSpec bring-up observations (ADR 041).
mod exports;
mod peers;
#[cfg(test)]
mod tests;

use crate::{
    AppState,
    bgp::{DaemonHealth, DoctorPeers, GUARDED_RPC_DEADLINE},
    domain::{LeaseHealth, LeaseState, WatchDetail, WatchLiveness, WatchTraffic},
    error::Result,
};
use DoctorState::*;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::time::Instant;
use utoipa::ToSchema;
use uuid::Uuid;

pub const FAMILIES: [&str; 4] = [
    "ipv4_flowspec",
    "ipv6_flowspec",
    "l3vpn_ipv4_flowspec",
    "l3vpn_ipv6_flowspec",
];

/// Normalize the address without losing a link-local zone or interface-only identity.
pub fn peer_identity(value: &str) -> Option<String> {
    use crate::bgp::valid_peer_interface;
    if let Some(name) = value.strip_prefix("interface:") {
        return valid_peer_interface(name).then(|| value.into());
    }
    if let Some((ip, zone)) = value.split_once('%') {
        let ip = ip.parse::<std::net::Ipv6Addr>().ok()?;
        return valid_peer_interface(zone).then(|| format!("{ip}%{zone}"));
    }
    value
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DoctorState {
    Pass,
    Unobserved,
    Fail,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub pop: String,
    pub backend: String,
    pub mode: String,
    pub checked_at: Timestamp,
    pub leased_flowspec: bool,
    pub result: DoctorState,
    pub checks: Vec<DoctorCheck>,
    /// Absent on controllers predating detector watches.
    pub detector_watches: Option<Vec<WatchDetail>>,
    pub uptime_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DoctorCheck {
    pub check: String,
    pub state: DoctorState,
    pub reason: String,
    pub observed_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Speaker administrative state on individual peer checks only.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<crate::bgp::PeerAdminState>)]
    pub admin_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitigation_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
}

impl DoctorCheck {
    pub fn new(
        check: &str,
        state: DoctorState,
        reason: &str,
        observed_at: Option<Timestamp>,
    ) -> Self {
        #[cfg(test)]
        tests::assert_reason(reason);
        Self {
            check: check.into(),
            state,
            reason: reason.into(),
            observed_at,
            peer: None,
            source: None,
            admin_state: None,
            family: None,
            mitigation_id: None,
            version: None,
            minimum: None,
            count: None,
        }
    }
}

impl WatchDetail {
    pub fn doctor_verdict(&self) -> (DoctorState, &'static str) {
        match self.liveness {
            WatchLiveness::Unknown => (
                Unobserved,
                self.reset_reason
                    .map_or("detector_unavailable", |r| r.as_str()),
            ),
            WatchLiveness::Waiting => (Unobserved, "detector_waiting"),
            WatchLiveness::Silent => (Fail, "detector_silent"),
            WatchLiveness::Current => match self.traffic {
                WatchTraffic::Stale => (Fail, "detector_traffic_stale"),
                WatchTraffic::Waiting => (Unobserved, "detector_traffic_waiting"),
                WatchTraffic::Unobserved => (Unobserved, "detector_unavailable"),
                WatchTraffic::Current | WatchTraffic::NotMonitored => (Pass, "detector_current"),
            },
        }
    }
}

impl DoctorReport {
    pub fn finish(&mut self) {
        self.checks.sort_by(|a, b| {
            (&a.check, &a.source, &a.peer, &a.family, a.mitigation_id).cmp(&(
                &b.check,
                &b.source,
                &b.peer,
                &b.family,
                b.mitigation_id,
            ))
        });
        self.result = self
            .checks
            .iter()
            .map(|r| r.state)
            .max()
            .unwrap_or(Unobserved);
    }
}

// Discard backend errors here: even a driver error can carry endpoint credentials.
#[derive(Debug, Clone, Copy, thiserror::Error)]
enum ReadError {
    #[error("unsupported")]
    Unsupported,
    #[error("binding_mismatch")]
    Unbound,
    #[error("read_failed")]
    Failed,
    #[error("timeout")]
    Timeout,
    #[error("deadline_exceeded")]
    Deadline,
}

type Observation<T> = std::result::Result<T, ReadError>;

impl ReadError {
    fn row(self, check: &str) -> DoctorCheck {
        let state = match self {
            Self::Unsupported | Self::Deadline | Self::Unbound => Unobserved,
            Self::Failed | Self::Timeout => Fail,
        };
        DoctorCheck::new(check, state, &self.to_string(), None)
    }

    fn dependent(self, check: &str) -> DoctorCheck {
        let mut row = self.row(check);
        row.state = Unobserved;
        row
    }
}

async fn read<T>(
    request: Instant,
    allowance: Duration,
    work: impl AsyncFnOnce(Instant) -> Result<T>,
) -> Observation<T> {
    let own = Instant::now() + allowance;
    let until = request.min(own);
    if until > Instant::now() {
        let result = tokio::time::timeout_at(until, work(until)).await;
        if let Ok(answer) = result
            && Instant::now() < until
        {
            use crate::error::PrefixdError;
            match answer {
                Ok(value) => return Ok(value),
                // SQL reserves release time, so either cut can arrive before
                // the client timer. Only a shortened probe is unobserved.
                Err(PrefixdError::DatabaseBudgetExceeded) => {}
                Err(PrefixdError::ReadStatementLimit(_)) if request < own => {
                    return Err(ReadError::Deadline);
                }
                Err(_) => return Err(ReadError::Failed),
            }
        }
    }
    Err(if request < own {
        ReadError::Deadline
    } else {
        ReadError::Timeout
    })
}

fn lease(health: Option<LeaseHealth>, active: bool, now: Timestamp) -> DoctorCheck {
    let Some(h) = health else {
        return DoctorCheck::new("lease", Unobserved, "disabled", None);
    };
    let (status, reason) = match h.state {
        _ if !active => (Unobserved, "standby"),
        LeaseState::NotRenewing | LeaseState::Standby => (Unobserved, h.state.as_str()),
        // A speaker-confirmed expiry names `expired` even when a local stop,
        // overdue renewal or missing generation also holds.
        LeaseState::Expired => (Fail, "expired"),
        _ if h.renewal_stopped.is_some() => (Fail, "renewal_stopped"),
        _ if h.renewal_overdue || h.overdue_at_lapse => (Fail, "renewal_overdue"),
        _ if h.has_leased_intent == Some(true) && h.generation.is_none() => {
            (Fail, "missing_generation")
        }
        LeaseState::None => (Unobserved, "no_generation"),
        LeaseState::Live
            if h.generation.is_some() && h.remaining_seconds.is_some_and(|s| s > 0) =>
        {
            (Pass, "live")
        }
        // A zero or missing local countdown is not confirmation of expiry.
        LeaseState::Live | LeaseState::EstimateLapsed => (Unobserved, "estimate_lapsed"),
        LeaseState::RenewalFailing => (Fail, "renewal_failing"),
        LeaseState::Unknown => match h.confirmation_error {
            Some(reason @ ("timeout" | "stale" | "consumed")) => (Fail, reason),
            Some("unsupported") => (Unobserved, "unsupported"),
            _ => (Fail, "read_failed"),
        },
    };
    DoctorCheck::new("lease", status, reason, Some(now))
}

#[cfg(feature = "bgp-rustbgpd")]
fn version(raw: Option<&str>, now: Timestamp) -> DoctorCheck {
    use crate::bgp::{MINIMUM_DAEMON_VERSION, parse_version};
    let parsed = raw.and_then(parse_version);
    let (status, reason) = match parsed {
        Some(v) if v >= MINIMUM_DAEMON_VERSION => (Pass, "supported"),
        Some(_) => (Fail, "too_old"),
        None => (Fail, "unparsable"),
    };
    let mut row = DoctorCheck::new("version", status, reason, Some(now));
    let display = |[major, minor, patch]: [u64; 3]| format!("{major}.{minor}.{patch}");
    row.minimum = Some(display(MINIMUM_DAEMON_VERSION));
    row.version = parsed.map(display);
    row
}

fn speaker(
    checks: &mut Vec<DoctorCheck>,
    backend: &str,
    daemon: Observation<DaemonHealth>,
    peers: &Observation<DoctorPeers>,
    now: Timestamp,
) {
    if backend == "gobgp" {
        checks.push(match peers {
            Ok(_) => DoctorCheck::new("speaker", Pass, "list_peer_complete", Some(now)),
            Err(error) => error.row("speaker"),
        });
        checks.push(ReadError::Unsupported.row("version"));
        return;
    }
    match daemon {
        Err(error) => {
            checks.push(error.row("speaker"));
            checks.push(error.dependent("version"));
        }
        Ok(health) => {
            let (status, reason) = if health.ready {
                (Pass, "healthy")
            } else {
                (Fail, "unhealthy")
            };
            checks.push(DoctorCheck::new("speaker", status, reason, Some(now)));
            #[cfg(feature = "bgp-rustbgpd")]
            if backend == "rustbgpd" {
                checks.push(version(health.version.as_deref(), now));
                return;
            }
            checks.push(ReadError::Unsupported.row("version"));
        }
    }
}

/// The epoch and deadline start before credential resolution, not after it.
pub(crate) async fn observe(
    state: &AppState,
    epoch: Option<u64>,
    deadline: Instant,
) -> DoctorReport {
    let backend = state.announcer.backend();
    let pop = &state.settings.pop;
    let mut peer_at = state.clock.now();
    let bound = state.verified_speaker_binding().is_ok();
    let export_supported = state.announcer.flowspec_export_observer().is_some();
    let (db, daemon, peers, inventory, rules) = tokio::join!(
        read(deadline, GUARDED_RPC_DEADLINE, async |until| {
            let repo = state.repo.clone().for_bounded_reads(until)?;
            let (schema, counts) = repo.read_health(pop).await?;
            schema?;
            counts?;
            Ok(())
        }),
        async {
            if !bound {
                return Err(ReadError::Unbound);
            }
            let observer = state
                .announcer
                .daemon_health_observer()
                .ok_or(ReadError::Unsupported)?;
            read(deadline, Duration::from_secs(2), async |_| {
                observer.daemon_health().await
            })
            .await
        },
        async {
            if !bound {
                return Err(ReadError::Unbound);
            }
            let observer = state
                .announcer
                .peer_observer()
                .ok_or(ReadError::Unsupported)?;
            let mut peers = read(deadline, GUARDED_RPC_DEADLINE, async |_| {
                observer.doctor_peers().await
            })
            .await?;
            peer_at = state.clock.now();
            peers::canonicalize(&mut peers)?;
            Ok(peers)
        },
        async {
            if !bound {
                return Err(ReadError::Unbound);
            }
            let reader = state.announcer.reader().ok_or(ReadError::Unsupported)?;
            read(deadline, GUARDED_RPC_DEADLINE, async |_| {
                reader.list_active().await.map(|rows| rows.len())
            })
            .await
        },
        async {
            if !export_supported || epoch.is_none() || !bound {
                return Err(ReadError::Unsupported);
            }
            read(deadline, GUARDED_RPC_DEADLINE, async |until| {
                state
                    .repo
                    .clone()
                    .for_bounded_reads(until)?
                    .active_mitigation_inventory(Some(pop))
                    .await
            })
            .await
        }
    );
    let now = state.clock.now();
    let mut checks = Vec::new();
    checks.push(match db {
        Ok(()) => DoctorCheck::new("database", Pass, "readable", Some(now)),
        Err(error) => error.row("database"),
    });
    let (status, reason) = if !bound {
        (Fail, "binding_mismatch")
    } else if state.is_shutting_down() {
        (Fail, "draining")
    } else {
        (Pass, "ready")
    };
    checks.push(DoctorCheck::new("controller", status, reason, Some(now)));
    speaker(&mut checks, backend, daemon, &peers, now);
    peers::append(&mut checks, &peers, &state.settings.bgp, backend, peer_at);
    checks.push(match inventory {
        Ok(count) => {
            let reason = match backend {
                "rustbgpd" => "retained_intent",
                "gobgp" => "accepted_local_rib",
                _ => "readable",
            };
            let mut row = DoctorCheck::new("inventory", Pass, reason, Some(now));
            row.count = Some(count);
            row
        }
        Err(error) => error.row("inventory"),
    });
    let export_start = checks.len();
    match (&peers, rules) {
        _ if !export_supported => checks.push(ReadError::Unsupported.row("export")),
        _ if !bound => checks.push(ReadError::Unbound.row("export")),
        (_, Err(error)) => checks.push(error.row("export")),
        (Err(error), _) => checks.push(error.dependent("export")),
        (Ok(peers), Ok(rules)) => {
            exports::append(&mut checks, state, epoch, peers, &rules, peer_at, now)
        }
    }
    let lease_health = state.lease.as_ref().map(|keeper| keeper.health());
    let (active, watches) = state.detector_watches.inspection(&state.fence, epoch);
    let fence = if epoch.is_none() {
        "standby"
    } else if active {
        "active"
    } else {
        "fence_lost"
    };
    if !active && export_supported {
        checks.truncate(export_start);
        checks.push(DoctorCheck::new("export", Unobserved, fence, None));
    }
    checks.push(DoctorCheck::new(
        "fence",
        if active { Pass } else { Fail },
        fence,
        Some(now),
    ));
    checks.push(if backend == "gobgp" {
        ReadError::Unsupported.row("lease")
    } else {
        lease(lease_health, active, now)
    });
    checks.extend(watches.iter().map(|watch| {
        let (state, reason) = watch.doctor_verdict();
        let mut check = DoctorCheck::new(
            "detector_heartbeat",
            state,
            reason,
            watch.reset_reason.is_none().then_some(now),
        );
        check.source = Some(watch.source.clone());
        check
    }));
    let mut report = DoctorReport {
        schema_version: 1,
        pop: pop.clone(),
        backend: backend.into(),
        mode: state.settings.mode.as_str().into(),
        checked_at: now,
        leased_flowspec: backend == "rustbgpd"
            && state
                .settings
                .bgp
                .rustbgpd
                .as_ref()
                .is_some_and(|s| s.leased_flowspec),
        result: Unobserved,
        checks,
        detector_watches: Some(watches),
        uptime_seconds: Some(state.start_time.elapsed().as_secs()),
    };
    report.finish();
    report
}

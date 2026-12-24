//! Local detector evidence (ADR 047). Always take the fence before the watch lock.
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

use crate::AppState;
use crate::correlation::CorrelationConfig;
use crate::fence::{ControllerFence, Turn};

/// The limit of a beat's token lookup and of the probe after an outage. Both
/// must use it: a more patient probe would end an outage that every beat then
/// starts again, and a dead detector would never look silent. It is shorter
/// than the two seconds after which the shipped sender disconnects.
pub(crate) const LOOKUP_LIMIT: Duration = Duration::from_secs(1);

pub(crate) struct Watches(Mutex<Registry>);

#[derive(Default)]
struct Registry {
    epoch: Option<u64>,
    generation: u64,
    blind: bool,
    /// When all receipts were last discarded.
    reset_at: Option<Instant>,
    sources: BTreeMap<String, Watch>,
}

struct Watch {
    generation: u64,
    interval: u64,
    start: Instant,
    last: Option<Instant>,
    traffic_start: Option<Instant>,
    progress: Option<(Instant, u64)>,
    /// No uninterrupted healthy run began before these. A late receipt moves
    /// them, so a gap between two evaluator steps still breaks a recovery.
    live_since: Instant,
    traffic_since: Instant,
    /// When a longer interval met overdue counters. It can make the old
    /// progress look current, so only later progress ends that fault.
    progress_after: Option<Instant>,
}

/// Every watch as one evaluator step sees it.
pub(crate) struct Evidence {
    pub blind: bool,
    pub reset_at: Option<Instant>,
    pub watches: Vec<WatchEvidence>,
}

pub(crate) struct WatchEvidence {
    pub detail: WatchDetail,
    pub live_since: Instant,
    pub traffic_since: Instant,
    /// The last beat, or the last progress, is newer than the last break.
    pub is_live_confirmed: bool,
    pub is_traffic_confirmed: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Ticket {
    epoch: u64,
    generation: u64,
}

#[derive(Debug, PartialEq)]
pub(crate) enum Refusal {
    Unavailable,
    Unwatched,
    UnexpectedTraffic,
    TooSoon,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct WatchDetail {
    pub source: String,
    pub interval_seconds: u64,
    #[schema(required = true)]
    pub watch_elapsed_seconds: Option<u64>,
    #[schema(required = true)]
    pub last_heartbeat_age_seconds: Option<u64>,
    pub liveness: WatchLiveness,
    pub traffic: WatchTraffic,
    #[schema(required = true)]
    pub traffic_age_seconds: Option<u64>,
    #[schema(required = true)]
    pub reset_reason: Option<WatchReset>,
}

// The metric labels and CLI codes are the wire names, never source names.
macro_rules! watch_codes {
    ($name:ident { $($variant:ident => $code:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
        pub enum $name {
            $(#[serde(rename = $code)] #[schema(rename = $code)] $variant),+
        }
        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $code),+ }
            }
        }
    };
}

watch_codes!(WatchLiveness {
    Waiting => "waiting", Current => "current", Silent => "silent", Unknown => "unknown",
});
watch_codes!(WatchTraffic {
    NotMonitored => "not_monitored", Waiting => "waiting", Current => "current",
    Stale => "stale", Unobserved => "unobserved",
});
watch_codes!(WatchReset {
    Standby => "standby", CredentialStoreUnavailable => "credential_store_unavailable",
    FenceLost => "fence_lost",
});

impl Registry {
    fn reset(&mut self, start: Instant) {
        self.generation += 1;
        self.reset_at = Some(start);
        for watch in self.sources.values_mut() {
            watch.generation = self.generation;
            watch.start = start;
            watch.live_since = start;
            watch.traffic_since = start;
            watch.last = None;
            watch.progress = None;
            watch.traffic_start = watch.traffic_start.map(|_| start);
        }
    }

    fn configure(&mut self, config: &CorrelationConfig, now: Instant) {
        self.generation += 1;
        self.sources.retain(|name, _| {
            config
                .sources
                .get(name)
                .is_some_and(|s| s.heartbeat_interval_seconds.is_some())
        });
        for (name, source) in &config.sources {
            let Some(interval) = source.heartbeat_interval_seconds else {
                continue;
            };
            let traffic_start = (source.heartbeat_traffic == Some(true)).then_some(now);
            if let Some(watch) = self.sources.get_mut(name) {
                let generation = self.generation;
                watch.change(now, |watch| {
                    let is_overdue = matches!(
                        watch.detail("", now, None).traffic,
                        WatchTraffic::Stale | WatchTraffic::Unobserved
                    );
                    if interval > watch.interval && is_overdue {
                        watch.progress_after = Some(now);
                    }
                    watch.interval = interval;
                    if watch.traffic_start.is_some() != traffic_start.is_some() {
                        watch.traffic_start = traffic_start;
                        watch.progress = None;
                        watch.generation = generation;
                    }
                });
            } else {
                self.sources.insert(
                    name.clone(),
                    Watch {
                        generation: self.generation,
                        interval,
                        start: now,
                        last: None,
                        traffic_start,
                        progress: None,
                        live_since: now,
                        traffic_since: now,
                        progress_after: None,
                    },
                );
            }
        }
        if self.sources.is_empty() {
            self.blind = false;
        }
    }

    fn watch(&mut self, ticket: Ticket, source: &str) -> Result<&mut Watch, Refusal> {
        if self.blind || self.epoch != Some(ticket.epoch) {
            return Err(Refusal::Unavailable);
        }
        let watch = self.sources.get_mut(source).ok_or(Refusal::Unwatched)?;
        if watch.generation > ticket.generation {
            return Err(Refusal::Unavailable);
        }
        Ok(watch)
    }
}

impl Watches {
    pub(crate) fn new(config: &CorrelationConfig) -> Self {
        let mut registry = Registry::default();
        registry.configure(config, Instant::now());
        Self(Mutex::new(registry))
    }

    fn observe<T>(
        &self,
        fence: &ControllerFence,
        f: impl FnOnce(&mut Registry, Instant) -> T,
    ) -> T {
        fence.with_observation_epoch(|epoch| self.under_fence(fence, epoch, f))
    }

    fn under_fence<T>(
        &self,
        fence: &ControllerFence,
        epoch: Option<u64>,
        f: impl FnOnce(&mut Registry, Instant) -> T,
    ) -> T {
        let mut registry = self.0.lock().unwrap();
        if epoch != registry.epoch {
            registry.epoch = epoch;
            registry.blind = false;
            registry.reset(Instant::now() - fence.active_duration());
        }
        f(&mut registry, Instant::now())
    }

    pub(crate) fn configure(&self, fence: &ControllerFence, config: &CorrelationConfig) {
        self.observe(fence, |registry, now| registry.configure(config, now));
    }

    pub(crate) fn begin(&self, fence: &ControllerFence, turn: &Turn) -> Result<Ticket, Refusal> {
        self.observe(fence, |registry, _| {
            if registry.epoch != Some(turn.epoch()) || registry.blind {
                return Err(Refusal::Unavailable);
            }
            Ok(Ticket {
                epoch: turn.epoch(),
                generation: registry.generation,
            })
        })
    }

    pub(crate) fn check(
        &self,
        fence: &ControllerFence,
        ticket: Ticket,
        source: &str,
    ) -> Result<(), Refusal> {
        self.observe(fence, |registry, _| {
            registry.watch(ticket, source).map(|_| ())
        })
    }

    pub(crate) fn accept(
        &self,
        fence: &ControllerFence,
        ticket: Ticket,
        source: &str,
        age: Option<Option<u64>>,
    ) -> Result<(), Refusal> {
        self.observe(fence, |registry, now| {
            let watch = registry.watch(ticket, source)?;
            if age.is_some() && watch.traffic_start.is_none() {
                return Err(Refusal::UnexpectedTraffic);
            }
            if watch
                .last
                .is_some_and(|last| now - last < Duration::from_secs(1))
            {
                return Err(Refusal::TooSoon);
            }
            watch.change(now, |watch| {
                watch.last = Some(now);
                if let Some(Some(age)) = age {
                    watch.progress = Some((now, age));
                }
            });
            Ok(())
        })
    }

    pub(crate) fn outage(&self, fence: &ControllerFence, ticket: Ticket) {
        self.observe(fence, |registry, now| {
            if registry.epoch == Some(ticket.epoch)
                && !registry.blind
                && !registry.sources.is_empty()
                && registry
                    .sources
                    .values()
                    .any(|w| w.generation <= ticket.generation)
            {
                registry.blind = true;
                registry.reset(now);
            }
        });
    }

    /// The evaluator is the sole prober. An indexed miss makes the same bounded
    /// read as a beat without issuing a credential or stamping a token.
    pub(crate) async fn probe(&self, state: &AppState, turn: &Turn) {
        let generation = self.observe(&state.fence, |r, _| {
            (r.blind && r.epoch == Some(turn.epoch())).then_some(r.generation)
        });
        let Some(generation) = generation else { return };
        let read = state.repo.get_api_token_by_hash(&[0; 32]);
        if matches!(tokio::time::timeout(LOOKUP_LIMIT, read).await, Ok(Ok(_))) {
            self.observe(&state.fence, |r, now| {
                if r.blind && r.generation == generation && r.epoch == Some(turn.epoch()) {
                    r.blind = false;
                    r.reset(now);
                }
            });
        }
    }

    pub(crate) fn snapshot(&self, fence: &ControllerFence) -> (Option<u64>, Vec<WatchDetail>) {
        self.observe(fence, |registry, now| {
            (registry.epoch, registry.details(now, registry.reason()))
        })
    }

    /// Evidence for incidents; `None` outside the tenure of `epoch`.
    pub(crate) fn evidence(&self, fence: &ControllerFence, epoch: u64) -> Option<Evidence> {
        self.observe(fence, |registry, now| {
            let reason = registry.reason();
            (registry.epoch == Some(epoch)).then(|| Evidence {
                blind: registry.blind,
                reset_at: registry.reset_at,
                watches: registry
                    .sources
                    .iter()
                    .map(|(name, watch)| WatchEvidence {
                        detail: watch.detail(name, now, reason),
                        live_since: watch.live_since,
                        traffic_since: watch.traffic_since,
                        is_live_confirmed: watch.last >= Some(watch.live_since),
                        is_traffic_confirmed: watch.is_traffic_confirmed(),
                    })
                    .collect(),
            })
        })
    }

    pub(crate) fn inspection(
        &self,
        fence: &ControllerFence,
        started: Option<u64>,
    ) -> (bool, Vec<WatchDetail>) {
        self.observe(fence, |registry, now| {
            let active = started.is_some() && started == registry.epoch;
            let reason = if started.is_none() {
                Some(WatchReset::Standby)
            } else if !active {
                Some(WatchReset::FenceLost)
            } else {
                registry.reason()
            };
            (active, registry.details(now, reason))
        })
    }

    /// Called only inside the scrape's with_observation_epoch. Taking that
    /// read lock again could deadlock behind a queued ownership change.
    pub(crate) fn counts_under_fence(&self, fence: &ControllerFence, epoch: u64) -> WatchCounts {
        self.under_fence(fence, Some(epoch), |registry, now| {
            let mut counts = WatchCounts::default();
            let reason = registry.reason();
            for watch in registry.sources.values() {
                let sample = watch.detail("", now, reason);
                counts.live[sample.liveness as usize] += 1;
                counts.traffic[sample.traffic as usize] += 1;
            }
            counts
        })
    }
}

#[derive(Default)]
pub(crate) struct WatchCounts {
    pub live: [usize; WatchLiveness::ALL.len()],
    pub traffic: [usize; WatchTraffic::ALL.len()],
}

impl Registry {
    fn reason(&self) -> Option<WatchReset> {
        if self.epoch.is_none() {
            Some(WatchReset::Standby)
        } else {
            self.blind.then_some(WatchReset::CredentialStoreUnavailable)
        }
    }

    fn details(&self, now: Instant, reason: Option<WatchReset>) -> Vec<WatchDetail> {
        self.sources
            .iter()
            .map(|(name, watch)| watch.detail(name, now, reason))
            .collect()
    }
}

impl Watch {
    /// Apply a receipt or new settings. A check that was not current until
    /// now cannot have been healthy without a break.
    fn change(&mut self, now: Instant, apply: impl FnOnce(&mut Self)) {
        let before = self.detail("", now, None);
        apply(self);
        if before.liveness != WatchLiveness::Current {
            self.live_since = now;
        }
        if before.traffic != WatchTraffic::Current {
            self.traffic_since = now;
        }
    }

    fn is_traffic_confirmed(&self) -> bool {
        self.progress.is_some_and(|(receipt, age)| {
            self.progress_after.is_none_or(|after| {
                receipt
                    .checked_sub(Duration::from_secs(age))
                    .is_some_and(|progress| progress >= after)
            })
        })
    }

    fn detail(&self, name: &str, now: Instant, reason: Option<WatchReset>) -> WatchDetail {
        let elapsed = |start| now.duration_since(start).as_secs();
        let last = self.last.filter(|_| reason.is_none()).map(elapsed);
        let age = self
            .progress
            .filter(|_| reason.is_none())
            .map(|(receipt, age)| age.saturating_add(elapsed(receipt)));
        let liveness = if reason.is_some() {
            WatchLiveness::Unknown
        } else if last.unwrap_or_else(|| elapsed(self.start)) >= self.interval {
            WatchLiveness::Silent
        } else if last.is_some() {
            WatchLiveness::Current
        } else {
            WatchLiveness::Waiting
        };
        let traffic = match self.traffic_start {
            None => WatchTraffic::NotMonitored,
            Some(_) if reason.is_some() || liveness == WatchLiveness::Silent => {
                WatchTraffic::Unobserved
            }
            Some(_) if age.is_some_and(|age| age < self.interval) => WatchTraffic::Current,
            Some(start) if elapsed(start) < self.interval => WatchTraffic::Waiting,
            Some(_) => WatchTraffic::Stale,
        };
        WatchDetail {
            source: name.to_owned(),
            interval_seconds: self.interval,
            watch_elapsed_seconds: reason.is_none().then(|| elapsed(self.start)),
            last_heartbeat_age_seconds: last,
            traffic_age_seconds: age,
            liveness,
            traffic,
            reset_reason: reason,
        }
    }
}

//! Local detector evidence (ADR 047). Always take the fence before the watch lock.
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

use crate::AppState;
use crate::correlation::CorrelationConfig;
use crate::fence::{ControllerFence, Turn};

pub(crate) struct Watches(Mutex<Registry>);

#[derive(Default)]
struct Registry {
    epoch: Option<u64>,
    generation: u64,
    blind: bool,
    sources: BTreeMap<String, Watch>,
}

struct Watch {
    generation: u64,
    interval: u64,
    start: Instant,
    last: Option<Instant>,
    traffic_start: Option<Instant>,
    progress: Option<(Instant, u64)>,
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

#[derive(serde::Serialize, utoipa::ToSchema)]
pub(crate) struct WatchDetail {
    source: String,
    interval_seconds: u64,
    #[schema(required = true)]
    watch_elapsed_seconds: Option<u64>,
    #[schema(required = true)]
    last_heartbeat_age_seconds: Option<u64>,
    liveness: &'static str,
    traffic: &'static str,
    #[schema(required = true)]
    traffic_age_seconds: Option<u64>,
    #[schema(required = true)]
    reset_reason: Option<&'static str>,
}

impl Registry {
    fn reset(&mut self, start: Instant) {
        self.generation += 1;
        for watch in self.sources.values_mut() {
            watch.generation = self.generation;
            watch.start = start;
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
                watch.interval = interval;
                if watch.traffic_start.is_some() != traffic_start.is_some() {
                    watch.traffic_start = traffic_start;
                    watch.progress = None;
                    watch.generation = self.generation;
                }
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
        fence.with_observation_epoch(|epoch| {
            let mut registry = self.0.lock().unwrap();
            if epoch != registry.epoch {
                registry.epoch = epoch;
                registry.blind = false;
                let elapsed = fence.active_duration();
                registry.reset(Instant::now() - elapsed);
            }
            f(&mut registry, Instant::now())
        })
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
            watch.last = Some(now);
            if let Some(Some(age)) = age {
                watch.progress = Some((now, age));
            }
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

    /// The evaluator is the sole prober. An indexed miss exercises the same
    /// credential budget without issuing a credential or stamping a token.
    pub(crate) async fn probe(&self, state: &AppState, turn: &Turn) {
        let generation = self.observe(&state.fence, |r, _| {
            (r.blind && r.epoch == Some(turn.epoch())).then_some(r.generation)
        });
        let Some(generation) = generation else { return };
        if state.repo.get_api_token_by_hash(&[0; 32]).await.is_ok() {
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
            let reason = if registry.epoch.is_none() {
                Some("standby")
            } else if registry.blind {
                Some("credential_store_unavailable")
            } else {
                None
            };
            let rows = registry
                .sources
                .iter()
                .map(|(name, watch)| watch.detail(name, now, reason))
                .collect();
            (registry.epoch, rows)
        })
    }
}

impl Watch {
    fn detail(&self, name: &str, now: Instant, reason: Option<&'static str>) -> WatchDetail {
        let elapsed = |start| now.duration_since(start).as_secs();
        let last = self.last.map(elapsed);
        let age = self
            .progress
            .map(|(receipt, age)| age.saturating_add(elapsed(receipt)));
        let liveness = if reason.is_some() {
            "unknown"
        } else if last.unwrap_or_else(|| elapsed(self.start)) >= self.interval {
            "silent"
        } else if last.is_some() {
            "current"
        } else {
            "waiting"
        };
        let traffic = match self.traffic_start {
            None => "not_monitored",
            Some(_) if reason.is_some() || liveness == "silent" => "unobserved",
            Some(_) if age.is_some_and(|age| age < self.interval) => "current",
            Some(start) if elapsed(start) < self.interval => "waiting",
            Some(_) => "stale",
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

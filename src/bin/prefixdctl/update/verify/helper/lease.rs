//! The caller persists the wall-clock limit. Anchor it to monotonic time once;
//! a backwards wall-clock adjustment must not buy another hold.
use super::{MIN_LEASE, Result};
use futures_util::{StreamExt, stream::FuturesUnordered};
use prefixd::bgp::{InjectionLeases, LeaseGeneration, LeaseObservation};
use serde::Deserialize;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};

pub(super) const SAMPLE: Duration = Duration::from_secs(2);
pub(super) const READ: Duration = Duration::from_secs(5);
const REPAIR: Duration = Duration::from_secs(5);
const MAX_LEASE: u32 = 3600;
const UNKNOWN: &str = "lease unavailable or generation changed";
const EXPIRED: &str = "upgrade hold window expired";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Lease {
    pub seconds: u32,
    incarnation: u64,
    sequence: u64,
    #[serde(default)]
    latest_ms: u64,
}

impl Lease {
    fn generation(&self) -> LeaseGeneration {
        LeaseGeneration {
            incarnation: self.incarnation,
            sequence: self.sequence,
        }
    }

    pub fn limit(&self, now_ms: u64, now: Instant) -> Result<Instant> {
        let left = self.latest_ms.checked_sub(now_ms).ok_or(EXPIRED)?;
        if left == 0 || left > latest_ms(0, self.seconds)? {
            return Err(EXPIRED);
        }
        Ok(now + Duration::from_millis(left))
    }
}

pub(super) fn latest_ms(stop_ms: u64, seconds: u32) -> Result<u64> {
    stop_ms
        .checked_add((240 + u64::from(seconds)) * 1000)
        .ok_or(EXPIRED)
}

pub(super) fn budget(copy_ms: u64, migration_ms: u64, seconds: Option<u32>) -> Result<Duration> {
    let copy = Duration::from_millis(copy_ms.max(5000)) * 2;
    let migration = Duration::from_millis(migration_ms.max(5000)) * 3;
    if let Some(seconds) = seconds {
        if !(MIN_LEASE..=MAX_LEASE).contains(&seconds) {
            return Err("leased upgrades require a lease of 20 to 3600 seconds");
        }
        let total = copy + migration + Duration::from_secs(160 + u64::from(seconds));
        if total > Duration::from_millis(latest_ms(0, seconds)?) {
            return Err("copy and migration exceed the lease budget");
        }
    }
    Ok(copy)
}

fn enough(seconds: u32, remaining_ms: u32, age: Duration) -> bool {
    // The speaker rounds up to milliseconds. Do not count time spent in transit.
    Duration::from_millis(u64::from(remaining_ms)).saturating_sub(age)
        >= Duration::from_secs(u64::from(seconds)) / 2
}

fn renewal(seconds: u32, left: Duration, remaining_ms: u32) -> Option<u32> {
    let duration = left
        .checked_sub(REPAIR)?
        .as_secs()
        .min(u64::from(MAX_LEASE)) as u32;
    (duration >= seconds.max(5) && duration * 1000 > remaining_ms).then_some(duration)
}

pub(super) struct Keeper<'a> {
    pub speaker: &'a dyn InjectionLeases,
    pub owner: &'a str,
    pub lease: &'a Lease,
}

impl Keeper<'_> {
    async fn sample(&self) -> Result<LeaseObservation> {
        timeout(READ, self.speaker.observe_lease(self.owner))
            .await
            .map_err(|_| UNKNOWN)?
            .map_err(|_| UNKNOWN)?
            .filter(|s| s.generation == self.lease.generation() && s.remaining_ms > 0)
            .ok_or(UNKNOWN)
    }

    pub async fn prepare(&self) -> Result<()> {
        timeout(Duration::from_secs(self.lease.seconds.into()), async {
            let mut ticks = interval(SAMPLE);
            loop {
                ticks.tick().await;
                let started = Instant::now();
                let sample = self.sample().await?;
                if enough(self.lease.seconds, sample.remaining_ms, started.elapsed()) {
                    return Ok(());
                }
            }
        })
        .await
        .map_err(|_| "less than half a lease remains")?
    }

    async fn repair(
        &self,
        sample: LeaseObservation,
        limit: Instant,
        stop: &watch::Receiver<bool>,
    ) -> Result<()> {
        let Some(duration) = renewal(
            self.lease.seconds,
            limit.saturating_duration_since(Instant::now()),
            sample.remaining_ms,
        ) else {
            return Ok(());
        };
        if *stop.borrow() {
            return Ok(());
        }
        if !matches!(
            timeout(
                REPAIR,
                self.speaker
                    .renew_lease(self.owner, sample.generation, duration)
            )
            .await,
            Ok(Ok(true))
        ) {
            return Err("lease renewal failed or unconfirmed");
        }
        Ok(())
    }

    pub async fn first(&self, limit: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        let sample = self.sample().await?;
        if *stop.borrow() {
            return Err("caller closed");
        }
        if limit.saturating_duration_since(Instant::now()) < self.window() {
            return Err(EXPIRED);
        }
        self.repair(sample, limit, stop).await
    }

    fn window(&self) -> Duration {
        Duration::from_secs(self.lease.seconds.into()) + REPAIR
    }

    pub async fn watch(&self, limit: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        let mut ticks = interval(SAMPLE);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut reads = FuturesUnordered::new();
        let mut writes = FuturesUnordered::new();
        let mut fresh = Instant::now();
        // Sample starts are independent of both read and write latency. Never
        // dispatch two repairs from overlapping observations of the same dip.
        loop {
            tokio::select! {
                biased;
                Some(result) = writes.next(), if !writes.is_empty() => {
                    result?;
                    fresh = Instant::now();
                }
                _ = tokio::time::sleep_until(limit - self.window()), if writes.is_empty() => return Ok(()),
                _ = ticks.tick() => {
                    reads.push(async { (Instant::now(), self.sample().await) });
                }
                Some((started, result)) = reads.next(), if !reads.is_empty() => {
                    if *stop.borrow() { return Ok(()); }
                    let sample = result?;
                    if started >= fresh && writes.is_empty() && renewal(self.lease.seconds, limit.saturating_duration_since(Instant::now()), sample.remaining_ms).is_some() {
                        writes.push(self.repair(sample, limit, stop));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration as D;

    #[test]
    fn budget_includes_stop_graces_floor_and_last_lease() {
        assert_eq!(budget(1, 0, Some(20)), Ok(D::from_secs(10)));
        for seconds in [20, 60, 3600] {
            assert_eq!(budget(10_000, 20_000, Some(seconds)), Ok(D::from_secs(20)));
            assert!(budget(10_001, 20_000, Some(seconds)).is_err());
            assert!(budget(32_501, 0, Some(seconds)).is_err());
        }
        assert!(budget(u64::MAX, u64::MAX, None).is_ok());
        assert!(budget(0, 0, Some(19)).is_err());
        assert_eq!(latest_ms(1234, 60), Ok(301234));
        assert!(latest_ms(u64::MAX, 60).is_err());
    }

    #[test]
    fn floors_and_limits() {
        assert!(enough(15, 7500, D::ZERO));
        assert!(!enough(15, 7500, D::from_millis(1)));
        assert_eq!(renewal(5, D::from_secs(10), 1), Some(5));
        assert_eq!(renewal(60, D::from_secs(10), 1), None);
        assert_eq!(renewal(60, D::from_secs(65), 60_000), None);
        assert_eq!(renewal(60, D::from_millis(65_999), 59_999), Some(60));
        assert_eq!(renewal(60, D::from_secs(3800), 1), Some(3600));
        assert_eq!(renewal(60, D::from_secs(300), 300_000), None);
    }

    struct Speaker(Mutex<Instant>);
    const GENERATION: LeaseGeneration = LeaseGeneration {
        incarnation: 1,
        sequence: 2,
    };
    #[async_trait::async_trait]
    impl InjectionLeases for Speaker {
        async fn incarnation(&self) -> prefixd::error::Result<u64> {
            Ok(1)
        }
        async fn observe_lease(&self, _: &str) -> prefixd::error::Result<Option<LeaseObservation>> {
            let remaining_ms = self
                .0
                .lock()
                .unwrap()
                .saturating_duration_since(Instant::now())
                .as_millis() as u32;
            Ok(Some(LeaseObservation {
                generation: GENERATION,
                remaining_ms,
            }))
        }
        async fn renew_lease(
            &self,
            _: &str,
            generation: LeaseGeneration,
            seconds: u32,
        ) -> prefixd::error::Result<bool> {
            assert_eq!(generation, GENERATION);
            *self.0.lock().unwrap() = Instant::now() + D::from_secs(seconds.into());
            Ok(true)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn prepare_waits_for_half_but_never_more_than_one_lease() {
        let start = Instant::now();
        let speaker = Speaker(Mutex::new(start + D::from_secs(7)));
        let lease = Lease {
            seconds: 20,
            incarnation: 1,
            sequence: 2,
            latest_ms: 0,
        };
        let keeper = Keeper {
            speaker: &speaker,
            owner: "pop",
            lease: &lease,
        };
        let (result, ()) = tokio::join!(keeper.prepare(), async {
            tokio::time::sleep(D::from_secs(1)).await;
            speaker.renew_lease("pop", GENERATION, 20).await.unwrap();
        });
        result.unwrap();
        assert_eq!(start.elapsed(), SAMPLE);
        let began = Instant::now();
        keeper.prepare().await.unwrap();
        assert_eq!(began.elapsed(), D::ZERO);
        *speaker.0.lock().unwrap() = Instant::now() + D::from_secs(7);
        let refresh = async {
            loop {
                tokio::time::sleep(SAMPLE).await;
                speaker.renew_lease("pop", GENERATION, 7).await.unwrap();
            }
        };
        tokio::select! {
            result = keeper.prepare() => assert_eq!(result, Err("less than half a lease remains")),
            _ = refresh => unreachable!(),
        }
        assert_eq!(began.elapsed(), D::from_secs(20));
    }

    // A controller cuts the hold just after the first repair lands. Its
    // replacement must not rely on a read which might predate that repair.
    struct Delayed {
        end: Mutex<Instant>,
        seconds: u32,
        sent: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl InjectionLeases for Delayed {
        async fn incarnation(&self) -> prefixd::error::Result<u64> {
            Ok(1)
        }

        async fn observe_lease(&self, _: &str) -> prefixd::error::Result<Option<LeaseObservation>> {
            let remaining_ms = self
                .end
                .lock()
                .unwrap()
                .saturating_duration_since(Instant::now())
                .as_millis() as u32;
            if self.sent.load(std::sync::atomic::Ordering::Relaxed) > 0 {
                tokio::time::sleep(D::from_millis(4900)).await;
            }
            Ok(Some(LeaseObservation {
                generation: GENERATION,
                remaining_ms,
            }))
        }

        async fn renew_lease(
            &self,
            _: &str,
            _: LeaseGeneration,
            seconds: u32,
        ) -> prefixd::error::Result<bool> {
            if self.sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                *self.end.lock().unwrap() = Instant::now() + D::from_secs(seconds.into());
                tokio::time::sleep(D::from_millis(1)).await;
                *self.end.lock().unwrap() = Instant::now() + D::from_secs(self.seconds.into());
                tokio::time::sleep(D::from_millis(4900)).await;
            } else {
                tokio::time::sleep(D::from_millis(4900)).await;
                let mut end = self.end.lock().unwrap();
                if *end <= Instant::now() {
                    return Ok(false);
                }
                *end = Instant::now() + D::from_secs(seconds.into());
            }
            Ok(true)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn controller_write_during_repair_reply_survives_a_fresh_sample() {
        for seconds in [15, MIN_LEASE] {
            let start = Instant::now();
            let speaker = Delayed {
                seconds,
                end: Mutex::new(start + D::from_secs(30)),
                sent: 0.into(),
            };
            let lease = Lease {
                seconds,
                incarnation: 1,
                sequence: 2,
                latest_ms: 0,
            };
            let keeper = Keeper {
                speaker: &speaker,
                owner: "pop",
                lease: &lease,
            };
            let limit = start + D::from_secs(240 + u64::from(seconds));
            let (_, stop) = watch::channel(false);
            let result = timeout(REPAIR + SAMPLE + READ + REPAIR, keeper.watch(limit, &stop)).await;
            let end = *speaker.end.lock().unwrap();
            if seconds == 15 {
                assert!(matches!(
                    result,
                    Ok(Err("lease renewal failed or unconfirmed"))
                ));
                assert!(end < Instant::now());
            } else {
                assert!(result.is_err());
                assert!(end > limit - D::from_secs(2) && end <= limit);
            }
            assert_eq!(speaker.sent.load(std::sync::atomic::Ordering::Relaxed), 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stale_read_cannot_cut_a_fresh_controller_lease() {
        let start = Instant::now();
        let speaker = Speaker(Mutex::new(start + D::from_secs(1)));
        let lease = Lease {
            seconds: 60,
            incarnation: 1,
            sequence: 2,
            latest_ms: 300_000,
        };
        let keeper = Keeper {
            speaker: &speaker,
            owner: "pop",
            lease: &lease,
        };
        let (_, stop) = watch::channel(false);
        let sample = keeper.sample().await.unwrap();
        speaker.renew_lease("pop", GENERATION, 60).await.unwrap();
        keeper
            .repair(sample, start + D::from_secs(10), &stop)
            .await
            .unwrap();
        assert_eq!(*speaker.0.lock().unwrap(), start + D::from_secs(60));
        speaker.renew_lease("pop", GENERATION, 5).await.unwrap();
        assert_eq!(*speaker.0.lock().unwrap(), start + D::from_secs(5));
        let limit = lease.limit(0, start).unwrap();
        keeper.first(limit, &stop).await.unwrap();
        assert_eq!(*speaker.0.lock().unwrap(), limit - REPAIR);
        tokio::time::advance(D::from_secs(100)).await;
        assert_eq!(lease.limit(100_000, Instant::now()).unwrap(), limit);
        let watcher = keeper.watch(limit, &stop);
        tokio::pin!(watcher);
        tokio::select! {
            _ = &mut watcher => panic!("early exit"),
            _ = tokio::time::sleep(D::from_millis(1)) => {}
        }
        speaker.renew_lease("pop", GENERATION, 60).await.unwrap();
        tokio::select! {
            _ = &mut watcher => panic!("early exit"),
            _ = tokio::time::sleep(SAMPLE) => {}
        }
        assert_eq!(*speaker.0.lock().unwrap(), limit - REPAIR);
        watcher.await.unwrap();
        assert_eq!(Instant::now(), limit - D::from_secs(65));
    }
}

//! Only a confirmed renewal of the observed generation establishes a hold.
use super::{
    Fence, MAX_LEASE, MIN_LEASE, Result,
    clock::{Deadline, EXPIRED},
};
use futures_util::{StreamExt, stream::FuturesUnordered};
use prefixd::bgp::{InjectionLeases, LeaseGeneration, LeaseObservation};
use serde::Deserialize;
use std::time::Duration;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};
use uuid::Uuid;

pub(super) const SAMPLE: Duration = Duration::from_secs(2);
pub(super) const READ: Duration = Duration::from_secs(5);
const REPAIR: Duration = Duration::from_secs(5);
const CONFIRM: Duration = Duration::from_secs(1);
const UNKNOWN: &str = "lease unavailable or generation changed";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Lease {
    pub seconds: u32,
    pub(super) incarnation: u64,
    pub(super) sequence: u64,
    pub(super) boot_id: Option<Uuid>,
    pub(super) latest_boot_ms: Option<u64>,
}

impl Lease {
    fn generation(&self) -> LeaseGeneration {
        LeaseGeneration {
            incarnation: self.incarnation,
            sequence: self.sequence,
        }
    }

    pub fn limit(&self) -> Result<Deadline> {
        Deadline::hold(
            self.boot_id.ok_or(EXPIRED)?,
            self.latest_boot_ms.ok_or(EXPIRED)?,
            self.seconds,
        )
    }
}

// The host does not know the speaker generation from the preview. Prepare
// observes it directly and still requires half a lease to remain.
pub(super) async fn discover(
    speaker: &dyn InjectionLeases,
    owner: &str,
    seconds: u32,
) -> Result<LeaseObservation> {
    timeout(Duration::from_secs(seconds.into()), async {
        let mut ticks = interval(SAMPLE);
        loop {
            ticks.tick().await;
            let started = Instant::now();
            let sample = timeout(READ, speaker.observe_lease(owner))
                .await
                .map_err(|_| UNKNOWN)?
                .map_err(|_| UNKNOWN)?
                .filter(|sample| sample.remaining_ms > 0)
                .ok_or(UNKNOWN)?;
            if enough(seconds, sample.remaining_ms, started.elapsed()) {
                return Ok(sample);
            }
        }
    })
    .await
    .map_err(|_| "less than half a lease remains")?
}

pub(super) fn budget(copy_ms: u64, migration_ms: u64, seconds: Option<u32>) -> Result<Duration> {
    let copy = Duration::from_millis(copy_ms.max(5000)) * 2;
    let migration = Duration::from_millis(migration_ms.max(5000)) * 3;
    if let Some(seconds) = seconds {
        if !(MIN_LEASE..=MAX_LEASE).contains(&seconds) {
            return Err("leased upgrades require a lease of 20 to 3360 seconds");
        }
        let total = copy + migration + Duration::from_secs(160 + u64::from(seconds));
        if total > Duration::from_secs(240 + u64::from(seconds)) {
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
    let duration = u32::try_from(left.checked_sub(REPAIR)?.as_secs()).ok()?;
    (duration >= seconds && duration <= 3600 && duration * 1000 > remaining_ms).then_some(duration)
}

async fn confirm_fence(check: impl Future<Output = Result<()>>) -> Result<()> {
    // A slow read has already used its own READ budget. Give the fence
    // check a separate second instead of charging it to the read.
    timeout(CONFIRM, check)
        .await
        .map_err(|_| super::LOST_FENCE)?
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

    pub async fn prepare(&self) -> Result<LeaseObservation> {
        timeout(Duration::from_secs(self.lease.seconds.into()), async {
            let mut ticks = interval(SAMPLE);
            loop {
                ticks.tick().await;
                let started = Instant::now();
                let sample = self.sample().await?;
                if enough(self.lease.seconds, sample.remaining_ms, started.elapsed()) {
                    return Ok(sample);
                }
            }
        })
        .await
        .map_err(|_| "less than half a lease remains")?
    }

    async fn renew(&self, duration: u32) -> Result<()> {
        match timeout(
            REPAIR,
            self.speaker
                .renew_lease_once(self.owner, self.lease.generation(), duration, REPAIR),
        )
        .await
        {
            Ok(Ok(true)) => Ok(()),
            _ => Err("lease renewal failed or unconfirmed"),
        }
    }

    pub async fn first(
        &self,
        limit: Deadline,
        authorize: impl Future<Output = Result<()>>,
    ) -> Result<()> {
        let sample = self.sample().await?;
        authorize.await?;
        // Admission and duration must use the same instant. After admission
        // the only reason not to write is an already-long-enough lease.
        let left = limit.left()?;
        if left < self.window() {
            return Err(EXPIRED);
        }
        if let Some(duration) = renewal(self.lease.seconds, left, sample.remaining_ms) {
            self.renew(duration).await?;
        }
        Ok(())
    }

    fn window(&self) -> Duration {
        Duration::from_secs(self.lease.seconds.into()) + REPAIR
    }

    pub async fn watch(&self, limit: Deadline, fence: Option<&Fence>) -> Result<()> {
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
                _ = tokio::time::sleep(limit.left()?.saturating_sub(self.window())), if writes.is_empty() => return Ok(()),
                _ = ticks.tick() => {
                    reads.push(async { (Instant::now(), self.sample().await) });
                }
                Some((started, result)) = reads.next(), if !reads.is_empty() => {
                    let sample = result?;
                    if started < fresh || !writes.is_empty() { continue; }
                    if renewal(self.lease.seconds, limit.left()?, sample.remaining_ms).is_some() {
                        writes.push(async move {
                            if let Some(fence) = fence {
                                confirm_fence(fence.confirm()).await?;
                            }
                            if let Some(duration) = renewal(self.lease.seconds, limit.left()?, sample.remaining_ms) {
                                self.renew(duration).await?;
                            }
                            Ok::<_, &'static str>(())
                        });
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
        for seconds in [20, 60, 300, 3360] {
            assert_eq!(budget(10_000, 20_000, Some(seconds)), Ok(D::from_secs(20)));
            assert!(budget(10_001, 20_000, Some(seconds)).is_err());
            assert!(budget(32_501, 0, Some(seconds)).is_err());
        }
        assert!(budget(u64::MAX, u64::MAX, None).is_ok());
        assert!(budget(0, 0, Some(19)).is_err());
        assert!(budget(0, 0, Some(3361)).is_err());
        assert!(budget(0, 0, Some(3600)).is_err());
    }

    #[test]
    fn floors_and_limits() {
        assert!(enough(15, 7500, D::ZERO));
        assert!(!enough(15, 7500, D::from_millis(1)));
        assert_eq!(renewal(5, D::from_secs(10), 1), Some(5));
        assert_eq!(renewal(60, D::from_secs(10), 1), None);
        assert_eq!(renewal(60, D::from_secs(65), 60_000), None);
        assert_eq!(renewal(60, D::from_millis(65_999), 59_999), Some(60));
        assert_eq!(renewal(3360, D::from_secs(3600), 1), Some(3595));
        assert_eq!(renewal(60, D::from_secs(3800), 1), None);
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
        async fn renew_lease_once(
            &self,
            owner: &str,
            generation: LeaseGeneration,
            seconds: u32,
            deadline: D,
        ) -> prefixd::error::Result<bool> {
            assert_eq!(deadline, D::from_secs(5));
            self.renew_lease(owner, generation, seconds).await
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
            boot_id: None,
            latest_boot_ms: None,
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

        async fn renew_lease_once(
            &self,
            owner: &str,
            generation: LeaseGeneration,
            seconds: u32,
            deadline: D,
        ) -> prefixd::error::Result<bool> {
            assert_eq!(deadline, D::from_secs(5));
            self.renew_lease(owner, generation, seconds).await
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
    async fn fence_check_keeps_its_own_second_after_a_slow_read() {
        let started = Instant::now();
        tokio::time::advance(D::from_millis(4900)).await;
        let result = confirm_fence(async {
            tokio::time::sleep(D::from_secs(10)).await;
            Ok::<(), &'static str>(())
        })
        .await;
        assert_eq!(result, Err(super::super::LOST_FENCE));
        assert_eq!(started.elapsed(), D::from_millis(5900));
    }

    #[test]
    fn repair_chain_fits_the_minimum_lease() {
        let chain = READ + SAMPLE + READ + CONFIRM + REPAIR;
        assert_eq!(chain, D::from_secs(18));
        assert!(chain < D::from_secs(MIN_LEASE.into()));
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
                boot_id: None,
                latest_boot_ms: None,
            };
            let keeper = Keeper {
                speaker: &speaker,
                owner: "pop",
                lease: &lease,
            };
            let limit = start + D::from_secs(240 + u64::from(seconds));
            let result = timeout(
                REPAIR + SAMPLE + READ + REPAIR,
                keeper.watch(Deadline::Local(limit), None),
            )
            .await;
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
            boot_id: None,
            latest_boot_ms: None,
        };
        let keeper = Keeper {
            speaker: &speaker,
            owner: "pop",
            lease: &lease,
        };
        let authorize = async { Ok(()) };
        let near = Deadline::Local(start + D::from_secs(65));
        let result = keeper
            .first(near, async {
                tokio::time::advance(D::from_millis(1)).await;
                Ok(())
            })
            .await;
        assert_eq!(result, Err(EXPIRED));
        let limit = start + D::from_secs(300);
        assert_eq!(
            keeper
                .first(Deadline::Local(limit), async { Err("caller closed") })
                .await,
            Err("caller closed")
        );
        assert_eq!(*speaker.0.lock().unwrap(), start + D::from_secs(1));
        let sample = keeper.sample().await.unwrap();
        speaker.renew_lease("pop", GENERATION, 60).await.unwrap();
        assert_eq!(renewal(60, D::from_secs(10), sample.remaining_ms), None);
        keeper
            .first(Deadline::Local(limit), authorize)
            .await
            .unwrap();
        assert!(*speaker.0.lock().unwrap() <= limit - REPAIR);
        tokio::time::advance(D::from_millis(99_999)).await;
        let watcher = keeper.watch(Deadline::Local(limit), None);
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
        let end = *speaker.0.lock().unwrap();
        assert!(end <= limit - REPAIR && end > limit - REPAIR - D::from_secs(1));
        watcher.await.unwrap();
        assert_eq!(Instant::now(), limit - D::from_secs(65));
    }
}

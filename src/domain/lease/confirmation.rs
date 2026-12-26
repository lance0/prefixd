//! Read-only evidence. Only the writer and restart probe may change a
//! generation, request repair, or change the local renewal proof.

use super::{Held, InjectionLeases, Instant, LeaseKeeper, LeaseState, PrefixdError};
use std::time::Duration;
use tokio::sync::watch;

const READ_TIMEOUT: Duration = Duration::from_secs(2);
const RETRY: Duration = Duration::from_secs(2);

#[derive(Debug)]
enum Answer {
    Positive,
    Dead,
    Unknown(&'static str),
}

#[derive(Debug)]
pub(super) struct Confirmation {
    // A watch version detects even coalesced active -> standby -> active transitions.
    tenure: Option<watch::Receiver<bool>>,
    answer: Answer,
    next: Instant,
}

impl Confirmation {
    fn stale(&self) -> bool {
        self.tenure
            .as_ref()
            .is_some_and(|role| role.has_changed().unwrap_or(true))
    }
}

impl Held {
    pub(super) fn reset_confirmation(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.confirmation = None;
        self.lost = None;
    }

    pub(super) fn invalidate(&mut self) {
        self.reset_confirmation();
        self.lost = self.generation.take();
        self.adopted_until = None;
        self.renewal_cap = None;
        self.state = LeaseState::EstimateLapsed;
    }

    pub(super) fn can_join_deadline(&self) -> bool {
        self.confirmation
            .as_ref()
            .is_none_or(|c| !c.stale() && matches!(c.answer, Answer::Positive))
    }
}

impl LeaseKeeper {
    /// Health and metrics project one locked sample at one instant. A read can
    /// replace the deadline but never the age used by the overdue alarm.
    pub(super) fn project(
        &self,
        held: &Held,
        active: bool,
        now: Instant,
    ) -> (LeaseState, Option<u64>, Option<&'static str>) {
        use LeaseState::{EstimateLapsed, Expired, NotRenewing, Standby, Unknown};
        if !self.renewing {
            return (NotRenewing, None, None);
        }
        if held.generation.is_none() && held.lost.is_none() {
            return (LeaseState::None, None, None);
        }
        if !active && self.stopped_at_bound(held) {
            return (Standby, None, None);
        }
        if let Some(c) = &held.confirmation {
            if c.stale() {
                return (Unknown, None, Some("stale"));
            }
            match c.answer {
                Answer::Dead => return (Expired, Some(0), None),
                Answer::Unknown(error) => return (Unknown, None, Some(error)),
                Answer::Positive => {}
            }
        }
        if held.generation.is_some()
            && let Some(sample) = held.live
            && sample.deadline > now
        {
            // A long adoption outlasts local proof. Only a positive owner
            // confirmation can keep its countdown visible past that boundary.
            if held.confirmation.is_none() && now >= sample.at + self.lease_duration() {
                return (EstimateLapsed, None, None);
            }
            let left = sample.deadline - now;
            return (
                held.state,
                Some(left.as_secs() + u64::from(left.subsec_nanos() != 0)),
                None,
            );
        }
        (EstimateLapsed, None, None)
    }

    fn next_confirmation(&self, held: &Held, active: bool, now: Instant) -> Option<Instant> {
        if !self.renewing || (!active && self.stopped_at_bound(held)) {
            return None;
        }
        if let Some(c) = &held.confirmation {
            if c.stale() {
                return Some(now);
            }
            return match c.answer {
                Answer::Dead => None,
                Answer::Unknown(_) => Some(c.next),
                Answer::Positive => held.live.map(|sample| sample.deadline.min(c.next)),
            };
        }
        if held.lost.is_some() {
            return Some(now);
        }
        // An adopted lease is not renewed while it is long. Another process can
        // shorten it to a normal one, so look before that one would end.
        let wait = match held.adopted_until {
            Some(_) => self.renew_interval(),
            None => self.lease_duration(),
        };
        held.live
            .map(|sample| sample.deadline.min(sample.at + wait))
    }

    /// One owner read, only when due. The owner and speaker binding are fixed
    /// for the life of the worker. No lifecycle, fence or keeper lock spans I/O.
    pub async fn confirm_lapse(&self, leases: &dyn InjectionLeases) {
        let _flight = self.confirming.lock().await;
        let tenure = self.fence.as_ref().map(|fence| fence.subscribe());
        let active = !self.standby();
        let (generation, revision) = {
            let held = self.held.lock().unwrap();
            let now = Instant::now();
            if self
                .next_confirmation(&held, active, now)
                .is_none_or(|due| due > now)
            {
                return;
            }
            let Some(pair) = held.generation.or(held.lost) else {
                return;
            };
            (pair, held.revision)
        };
        let started = Instant::now();
        let result = tokio::time::timeout(READ_TIMEOUT, leases.observe_lease(&self.owner)).await;
        let mut held = self.held.lock().unwrap();
        if held.revision != revision
            || tenure
                .as_ref()
                .is_some_and(|role| role.has_changed().unwrap_or(true))
        {
            return;
        }
        let now = Instant::now();
        let answer = match result {
            Err(_) | Ok(Err(PrefixdError::LeaseReadTimeout)) => Answer::Unknown("timeout"),
            Ok(Err(PrefixdError::LeaseReadUnsupported)) => Answer::Unknown("unsupported"),
            Ok(Err(_)) => Answer::Unknown("read_failed"),
            Ok(Ok(None)) => Answer::Dead,
            Ok(Ok(Some(row))) if row.generation != generation || row.remaining_ms == 0 => {
                Answer::Dead
            }
            Ok(Ok(Some(row))) => {
                // Only a new positive observation revises the protected end.
                // Failed reads leave the previous monotonic countdown running.
                let lease = self.lease_duration();
                let cap = held.renewal_cap;
                if let Some(end) = &mut held.adopted_until {
                    let seen = started + Duration::from_millis(u64::from(row.remaining_ms));
                    // An unfinished renewal can still shorten what this read saw.
                    *end = cap.map_or(seen, |cap| seen.min(cap));
                    // The last tick may have skipped it, and the next one can be too late.
                    if *end < now + lease {
                        self.renew_requested.notify_one();
                    }
                }
                // The wire value rounds up to ms. Use the lower edge and
                // charge transit to the sample, never to the next retry.
                let deadline = started + Duration::from_millis(u64::from(row.remaining_ms - 1));
                let deadline = cap.map_or(deadline, |cap| deadline.min(cap));
                if let (Some(_), Some(sample)) = (held.generation, held.live.as_mut()) {
                    if deadline <= now {
                        Answer::Unknown("consumed")
                    } else {
                        sample.deadline = deadline;
                        Answer::Positive
                    }
                } else {
                    // A diagnostic read cannot restore a lost writer.
                    Answer::Unknown("stale")
                }
            }
        };
        let delay = if matches!(answer, Answer::Positive) {
            self.renew_interval()
        } else {
            RETRY
        };
        held.confirmation = Some(Confirmation {
            tenure,
            answer,
            next: now + delay,
        });
    }

    pub(super) async fn confirmations(&self, leases: &dyn InjectionLeases) {
        let mut role = self.fence.as_ref().map(|fence| fence.subscribe());
        loop {
            let active = !self.standby();
            let due = self.next_confirmation(&self.held.lock().unwrap(), active, Instant::now());
            tokio::select! {
                _ = self.confirmation_changed.notified() => {},
                result = async { role.as_mut()?.changed().await.ok() }, if role.is_some() => {
                    if result.is_none() {
                        role = None;
                    }
                },
                _ = async { if let Some(at) = due { tokio::time::sleep_until(at).await; } }, if due.is_some() => {
                    self.confirm_lapse(leases).await;
                }
            }
        }
    }
}

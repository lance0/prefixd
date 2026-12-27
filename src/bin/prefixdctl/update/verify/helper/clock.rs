//! Linux boot time includes suspend. Never reconstruct a hold from wall time.
use super::Result;
use std::{fs, time::Duration};
use tokio::time::Instant;
use uuid::Uuid;

pub(super) const EXPIRED: &str = "upgrade hold window expired";
const CLOCK: &str = "cannot verify host boot clock";
const BOOT: &str = "upgrade hold belongs to a different boot";

fn uptime(text: &str) -> Option<u64> {
    let (whole, fraction) = text.split_whitespace().next()?.split_once('.')?;
    if fraction.len() != 2 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(1000)?
        .checked_add(fraction.parse::<u64>().ok()? * 10)
}

pub(super) fn now_ms() -> Result<u64> {
    uptime(&fs::read_to_string("/proc/uptime").map_err(|_| CLOCK)?).ok_or(CLOCK)
}

#[derive(Clone, Copy)]
pub(super) enum Deadline {
    Boot(u64),
    Local(Instant),
}

impl Deadline {
    pub fn hold(boot_id: Uuid, end_ms: u64, seconds: u32) -> Result<Self> {
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| CLOCK)?;
        if Uuid::parse_str(boot.trim()).map_err(|_| CLOCK)? != boot_id {
            return Err(BOOT);
        }
        // A time namespace can share the boot ID but shift CLOCK_BOOTTIME.
        match fs::read_to_string("/proc/self/timens_offsets") {
            Ok(text)
                if text
                    .lines()
                    .any(|line| line.split_whitespace().eq(["boottime", "0", "0"])) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {} // pre-5.6 kernels
            _ => return Err(CLOCK),
        }
        Self::at(end_ms, seconds, now_ms()?)
    }

    fn at(end_ms: u64, seconds: u32, now: u64) -> Result<Self> {
        let left = end_ms.checked_sub(now).ok_or(EXPIRED)?;
        if left <= 10 || left > (240 + u64::from(seconds)) * 1000 {
            return Err(EXPIRED);
        }
        // /proc/uptime truncates to centiseconds. Charge the whole current tick.
        Ok(Self::Boot(end_ms - 10))
    }

    pub fn left(self) -> Result<Duration> {
        match self {
            Self::Boot(end) => Ok(Duration::from_millis(end.saturating_sub(now_ms()?))),
            Self::Local(end) => Ok(end.saturating_duration_since(Instant::now())),
        }
    }

    pub async fn expired(self) -> Result<()> {
        loop {
            let left = self.left()?;
            if left.is_zero() {
                return Err(EXPIRED);
            }
            tokio::time::sleep(left.min(Duration::from_secs(1))).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_never_reanchors_the_original_limit() {
        assert_eq!(uptime("123.45 999.00\n"), Some(123450));
        assert_eq!(uptime("123.4 999.00"), None);
        let end = 1_300_000;
        for now in [1_000_000, 1_180_000] {
            let Deadline::Boot(bound) = Deadline::at(end, 60, now).unwrap() else {
                panic!()
            };
            assert_eq!(bound, end - 10);
        }
        assert!(Deadline::at(end, 60, 999_999).is_err());
        assert!(Deadline::at(end, 60, end).is_err());
    }
}

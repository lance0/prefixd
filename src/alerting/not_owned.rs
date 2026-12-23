use super::{Alert, AlertEventType, AlertSeverity, AlertingService, AttackEvent};
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

const CAPACITY: usize = 4096;
const QUIET: Duration = Duration::from_secs(3600);
type Key = [u8; 32];

/// Fixed windows expire in admission order. A repeat never moves the deadline.
#[derive(Default)]
pub(super) struct WarningWindow {
    active: HashSet<Key>,
    expiry: VecDeque<(Instant, Key)>,
}

impl WarningWindow {
    fn admit(&mut self, key: Key) -> bool {
        let now = Instant::now();
        while self.expiry.front().is_some_and(|(until, _)| *until <= now) {
            self.remove_oldest();
        }
        if !self.active.insert(key) {
            return false;
        }
        if self.expiry.len() == CAPACITY {
            self.remove_oldest();
        }
        self.expiry.push_back((now + QUIET, key));
        true
    }

    fn remove_oldest(&mut self) {
        let (_, key) = self.expiry.pop_front().unwrap();
        self.active.remove(&key);
    }
}

impl AlertingService {
    pub(crate) fn notify_not_owned(self: &Arc<Self>, event: &AttackEvent) {
        if !self.has_any_recipient(&AlertEventType::NotOwned) {
            return;
        }
        // Admission validates the destination and rejects unowned prefixes
        // before storage. Historical retries can still spell a host as a CIDR.
        let Ok(destination) = crate::domain::parse_flowspec_destination(&event.victim_ip) else {
            tracing::warn!(event_id = %event.event_id, "skipping not_owned alert for invalid destination");
            return;
        };
        let address = destination.addr().to_canonical();
        let network = IpNet::new(address, if address.is_ipv4() { 24 } else { 48 })
            .unwrap()
            .trunc();
        let mut hash = Sha256::new();
        match network.addr() {
            std::net::IpAddr::V4(ip) => hash.update(ip.octets()),
            std::net::IpAddr::V6(ip) => hash.update(ip.octets()),
        }
        let key = hash
            .chain_update([0])
            .chain_update(&event.source)
            .finalize()
            .into();
        if self
            .not_owned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admit(key)
        {
            self.notify(warning(event, network, key));
        }
    }
}

fn warning(event: &AttackEvent, network: IpNet, key: Key) -> Alert {
    let mut message = format!(
        "No customer covers {} in {network}. Report from {}: ",
        event.victim_ip, event.source
    );
    let start = message.len();
    let report = event
        .raw_details
        .as_ref()
        .and_then(|raw| raw.get("_prefixd"));
    for (value, unit) in [
        (event.pps, "pps"),
        (event.bps, "bps"),
        (
            report.and_then(|r| r["outgoing_pps"].as_i64()),
            "outgoing pps",
        ),
        (
            report.and_then(|r| r["outgoing_bps"].as_i64()),
            "outgoing bps",
        ),
    ] {
        if let Some(value) = value {
            if message.len() > start {
                message.push_str(", ");
            }
            write!(message, "{value} {unit}").unwrap();
        }
    }
    if message.len() == start {
        message.push_str("rates not reported");
    }
    message.push_str(". Add the address to inventory or mute it at the detector if it is not yours. Further reports for this network from this source stay silent for one hour.");
    Alert {
        event_type: AlertEventType::NotOwned,
        severity: AlertSeverity::Warning,
        title: "Uncovered Address".into(),
        message,
        victim_ip: Some(event.victim_ip.clone()),
        incident_id: Some(format!("not-owned-{}", hex::encode(key))),
        ..Alert::empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn not_owned_capacity_evicts_only_the_oldest_and_repeats_do_not_evict() {
        let mut window = WarningWindow::default();
        let key = |i: usize| -> Key { Sha256::digest(i.to_be_bytes()).into() };
        for i in 0..4096 {
            assert!(window.admit(key(i)));
        }
        assert!(!window.admit(key(0)));
        assert!(window.admit(key(4096)));
        assert!(!window.admit(key(1)));
        assert!(window.admit(key(0)));
        assert_eq!(window.active.len(), 4096);
        assert_eq!(window.expiry.len(), 4096);
    }
}

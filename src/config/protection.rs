//! Protection-loss calculation for configuration reloads and safelist writes
//! (ADR 046). Pure calculation over one inventory and safelist snapshot.

use super::Inventory;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

const SAMPLE_LIMIT: usize = 10;
const SAMPLE_CHARS: usize = 80;
const FULL_V6_DECIMAL: &str = "340282366920938463463374607431768211456";
const FULL_V6_TEN_PERCENT: u128 = 34028236692093846346337460743176821146;

/// What a reload or safelist write changes in the addresses that can still
/// receive new detector rules.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Impact {
    pub ipv4: Delta,
    pub ipv6: Delta,
    /// Bounded sample of old customers that lose protected addresses.
    pub customers: Vec<Sample>,
    /// Affected old customers beyond the sample.
    pub omitted: usize,
}

/// Added and removed eligible addresses and customers for one family. Address
/// counts are exact decimal strings; the two directions are never netted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Delta {
    pub addresses_added: String,
    pub addresses_removed: String,
    pub customers_added: usize,
    pub customers_removed: usize,
}

impl Default for Delta {
    fn default() -> Self {
        Self {
            addresses_added: "0".to_owned(),
            addresses_removed: "0".to_owned(),
            customers_added: 0,
            customers_removed: 0,
        }
    }
}

/// One affected customer named in an [`Impact`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Sample {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Interval {
    start: u128,
    end: u128,
}

impl Interval {
    fn contains(self, inner: Self) -> bool {
        self.start <= inner.start && inner.end <= self.end
    }
}

/// Exact address count, including the IPv6 `::/0` count of 2^128, which does
/// not fit in `u128`. `full` represents exactly 2^128 and is the only value
/// above `u128::MAX`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AddressCount {
    full: bool,
    value: u128,
}

impl AddressCount {
    const ZERO: Self = Self {
        full: false,
        value: 0,
    };

    const fn from_value(value: u128) -> Self {
        Self { full: false, value }
    }

    const fn complete() -> Self {
        Self {
            full: true,
            value: 0,
        }
    }

    fn is_zero(self) -> bool {
        !self.full && self.value == 0
    }

    fn plus(self, rhs: Self) -> Self {
        if self.full || rhs.full {
            return Self::complete();
        }
        match self.value.checked_add(rhs.value) {
            Some(value) => Self::from_value(value),
            None => Self::complete(),
        }
    }

    fn decimal(self) -> String {
        if self.full {
            FULL_V6_DECIMAL.to_owned()
        } else {
            self.value.to_string()
        }
    }

    fn parse_decimal(text: &str) -> Option<Self> {
        if text == FULL_V6_DECIMAL {
            return Some(Self::complete());
        }
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        text.parse::<u128>().ok().map(Self::from_value)
    }

    fn reaches_ten_percent(self, old: Self) -> bool {
        if old.is_zero() || self.is_zero() {
            return false;
        }
        if self.full {
            return true;
        }
        let threshold = if old.full {
            FULL_V6_TEN_PERCENT
        } else {
            old.value.div_ceil(10)
        };
        self.value >= threshold
    }
}

fn ten_percent_reached(old: usize, removed: usize) -> bool {
    old > 0 && removed > 0 && removed >= old.div_ceil(10)
}

fn merge(mut intervals: Vec<Interval>) -> Vec<Interval> {
    intervals.sort_unstable();
    let mut merged: Vec<Interval> = Vec::with_capacity(intervals.len());
    for interval in intervals {
        match merged.last_mut() {
            Some(last) if interval.start <= last.end.saturating_add(1) => {
                if interval.end > last.end {
                    last.end = interval.end;
                }
            }
            _ => merged.push(interval),
        }
    }
    merged
}

/// Subtract sorted, merged holes from sorted, merged outer intervals.
fn subtract(outer: &[Interval], holes: &[Interval]) -> Vec<Interval> {
    let mut result = Vec::new();
    let mut next_hole = 0usize;
    for &interval in outer {
        let mut start = interval.start;
        while next_hole < holes.len() && holes[next_hole].end < interval.start {
            next_hole += 1;
        }
        while let Some(hole) = holes
            .get(next_hole)
            .filter(|hole| hole.start <= interval.end)
        {
            if hole.start > start {
                result.push(Interval {
                    start,
                    end: hole.start - 1,
                });
            }
            if hole.end >= interval.end {
                break;
            }
            start = hole.end + 1;
            next_hole += 1;
        }
        if holes
            .get(next_hole)
            .is_none_or(|hole| hole.start > interval.end)
        {
            result.push(Interval {
                start,
                end: interval.end,
            });
        }
    }
    result
}

fn intersects_sorted(left: &[Interval], right: &[Interval]) -> bool {
    left.iter().any(|interval| {
        let index = right.partition_point(|other| other.end < interval.start);
        right
            .get(index)
            .is_some_and(|other| other.start <= interval.end)
    })
}

fn count_intervals(intervals: &[Interval]) -> AddressCount {
    let mut total = AddressCount::ZERO;
    for &interval in intervals {
        let length = if interval.start == 0 && interval.end == u128::MAX {
            AddressCount::complete()
        } else {
            AddressCount::from_value(interval.end - interval.start + 1)
        };
        total = total.plus(length);
    }
    total
}

fn net_interval(net: &IpNet) -> (Family, Interval) {
    match net {
        IpNet::V4(net) => {
            let net = net.trunc();
            (
                Family::V4,
                Interval {
                    start: u128::from(u32::from(net.network())),
                    end: u128::from(u32::from(net.broadcast())),
                },
            )
        }
        IpNet::V6(net) => {
            let net = net.trunc();
            (
                Family::V6,
                Interval {
                    start: u128::from(net.network()),
                    end: u128::from(net.broadcast()),
                },
            )
        }
    }
}

fn asset_interval(address: IpAddr) -> (Family, Interval) {
    match address {
        IpAddr::V4(address) => {
            let value = u128::from(u32::from(address));
            (
                Family::V4,
                Interval {
                    start: value,
                    end: value,
                },
            )
        }
        IpAddr::V6(address) => {
            let value = u128::from(address);
            (
                Family::V6,
                Interval {
                    start: value,
                    end: value,
                },
            )
        }
    }
}

#[derive(Default)]
struct RawCustomer {
    name: String,
    owned: Vec<Interval>,
    prefixes: Vec<Interval>,
    assets: Vec<Interval>,
}

fn raw_customer<'a>(
    map: &'a mut BTreeMap<String, RawCustomer>,
    id: &str,
    name: &str,
) -> &'a mut RawCustomer {
    map.entry(id.to_owned()).or_insert_with(|| RawCustomer {
        name: name.to_owned(),
        ..RawCustomer::default()
    })
}

#[derive(Debug, Clone)]
struct CustomerCoverage {
    name: String,
    owned: Vec<Interval>,
    active: bool,
    prefixes: Vec<Interval>,
    asset_min: Option<u128>,
    asset_max: Option<u128>,
}

impl CustomerCoverage {
    fn is_asset_only(&self) -> bool {
        self.prefixes.is_empty() && self.asset_min.is_some()
    }
}

#[derive(Debug, Clone)]
struct FamilyCoverage {
    inventory_count: AddressCount,
    protected: Vec<Interval>,
    protected_count: AddressCount,
    active_customers: usize,
    customers: BTreeMap<String, CustomerCoverage>,
}

impl FamilyCoverage {
    fn build(
        raw_customers: BTreeMap<String, RawCustomer>,
        raw_inventory: Vec<Interval>,
        safelist: &[Interval],
    ) -> Self {
        let inventory = merge(raw_inventory);
        let protected = subtract(&inventory, safelist);
        let inventory_count = count_intervals(&inventory);
        let protected_count = count_intervals(&protected);
        let mut customers = BTreeMap::new();
        let mut active_customers = 0usize;
        for (id, raw) in raw_customers {
            let owned = merge(raw.owned);
            let active = intersects_sorted(&owned, &protected);
            if active {
                active_customers += 1;
            }
            let (asset_min, asset_max) = if raw.assets.is_empty() {
                (None, None)
            } else {
                let min = raw.assets.iter().map(|asset| asset.start).min();
                let max = raw.assets.iter().map(|asset| asset.end).max();
                (min, max)
            };
            customers.insert(
                id,
                CustomerCoverage {
                    name: raw.name,
                    owned,
                    active,
                    prefixes: raw.prefixes,
                    asset_min,
                    asset_max,
                },
            );
        }
        Self {
            inventory_count,
            protected,
            protected_count,
            active_customers,
            customers,
        }
    }

    fn without_overlap(&self, retained: &[Interval]) -> usize {
        self.customers
            .values()
            .filter(|customer| customer.active && !intersects_sorted(&customer.owned, retained))
            .count()
    }

    fn collect_affected<'a>(
        &'a self,
        removed: &[Interval],
        affected: &mut BTreeMap<&'a str, &'a str>,
    ) {
        if removed.is_empty() {
            return;
        }
        for (id, customer) in &self.customers {
            if intersects_sorted(&customer.owned, removed) {
                affected.entry(id).or_insert(&customer.name);
            }
        }
    }
}

/// The inventory minus the safelist, separately for IPv4 and IPv6. Built on
/// demand from one snapshot; it caches no global state.
#[derive(Debug, Clone)]
pub struct Coverage {
    v4: FamilyCoverage,
    v6: FamilyCoverage,
}

impl Coverage {
    pub fn new(inventory: &Inventory, safelist: &[IpNet]) -> Self {
        let mut raw_v4 = BTreeMap::new();
        let mut raw_v6 = BTreeMap::new();
        let mut inventory_v4 = Vec::new();
        let mut inventory_v6 = Vec::new();

        for customer in &inventory.customers {
            for prefix in &customer.prefixes {
                let Ok(net) = prefix.parse::<IpNet>() else {
                    continue;
                };
                let (family, interval) = net_interval(&net);
                match family {
                    Family::V4 => {
                        let raw = raw_customer(&mut raw_v4, &customer.customer_id, &customer.name);
                        raw.owned.push(interval);
                        raw.prefixes.push(interval);
                        inventory_v4.push(interval);
                    }
                    Family::V6 => {
                        let raw = raw_customer(&mut raw_v6, &customer.customer_id, &customer.name);
                        raw.owned.push(interval);
                        raw.prefixes.push(interval);
                        inventory_v6.push(interval);
                    }
                }
            }
            for service in &customer.services {
                for asset in &service.assets {
                    let Ok(address) = asset.ip.parse::<IpAddr>() else {
                        continue;
                    };
                    let (family, interval) = asset_interval(address);
                    match family {
                        Family::V4 => {
                            let raw =
                                raw_customer(&mut raw_v4, &customer.customer_id, &customer.name);
                            raw.owned.push(interval);
                            raw.assets.push(interval);
                            inventory_v4.push(interval);
                        }
                        Family::V6 => {
                            let raw =
                                raw_customer(&mut raw_v6, &customer.customer_id, &customer.name);
                            raw.owned.push(interval);
                            raw.assets.push(interval);
                            inventory_v6.push(interval);
                        }
                    }
                }
            }
        }

        let mut safelist_v4 = Vec::new();
        let mut safelist_v6 = Vec::new();
        for entry in safelist {
            let (family, interval) = net_interval(entry);
            match family {
                Family::V4 => safelist_v4.push(interval),
                Family::V6 => safelist_v6.push(interval),
            }
        }
        let safelist_v4 = merge(safelist_v4);
        let safelist_v6 = merge(safelist_v6);

        Self {
            v4: FamilyCoverage::build(raw_v4, inventory_v4, &safelist_v4),
            v6: FamilyCoverage::build(raw_v6, inventory_v6, &safelist_v6),
        }
    }

    /// No inventory addresses remain in either family, even when customer
    /// entries with empty prefix and asset lists are still present.
    pub fn empty(&self) -> bool {
        self.v4.inventory_count.is_zero() && self.v6.inventory_count.is_zero()
    }

    /// Distinct customers with inventory addresses in at least one family and
    /// all of those addresses exempt in that family.
    pub fn fully_exempt(&self) -> usize {
        let mut count = 0usize;
        for (id, customer) in &self.v4.customers {
            let v4_exempt = !customer.active;
            let v6_exempt = self.v6.customers.get(id).is_some_and(|other| !other.active);
            if v4_exempt || v6_exempt {
                count += 1;
            }
        }
        for (id, customer) in &self.v6.customers {
            if !self.v4.customers.contains_key(id) && !customer.active {
                count += 1;
            }
        }
        count
    }

    /// Ask before a non-host safelist entry contains a whole declared customer
    /// prefix, or all addresses of a customer with no declared prefix in that
    /// family. A default route always asks, even with an empty inventory.
    pub fn risky_add(&self, prefix: IpNet) -> bool {
        let (family, added) = net_interval(&prefix);
        let max_end = match family {
            Family::V4 => u128::from(u32::MAX),
            Family::V6 => u128::MAX,
        };
        if added.start == 0 && added.end == max_end {
            return true;
        }
        // Individual host exemptions stay exempt, including a host matching a
        // declared /32 or /128 prefix.
        if added.start == added.end {
            return false;
        }
        let coverage = match family {
            Family::V4 => &self.v4,
            Family::V6 => &self.v6,
        };
        for customer in coverage.customers.values() {
            if customer
                .prefixes
                .iter()
                .any(|declared| added.contains(*declared))
            {
                return true;
            }
        }
        for customer in coverage.customers.values() {
            if !customer.is_asset_only() {
                continue;
            }
            let covers_assets = customer
                .asset_min
                .zip(customer.asset_max)
                .is_some_and(|(min, max)| added.start <= min && max <= added.end);
            if covers_assets {
                return true;
            }
        }
        false
    }

    pub fn delta(&self, new: &Self) -> Impact {
        let added_v4 = subtract(&new.v4.protected, &self.v4.protected);
        let removed_v4 = subtract(&self.v4.protected, &new.v4.protected);
        let added_v6 = subtract(&new.v6.protected, &self.v6.protected);
        let removed_v6 = subtract(&self.v6.protected, &new.v6.protected);

        // Intersect once per family. Expanding the exempt holes separately
        // inside each overlapping customer's range can take quadratic space.
        let retained_v4 = subtract(&self.v4.protected, &removed_v4);
        let retained_v6 = subtract(&self.v6.protected, &removed_v6);
        let ipv4 = Delta {
            addresses_added: count_intervals(&added_v4).decimal(),
            addresses_removed: count_intervals(&removed_v4).decimal(),
            customers_added: new.v4.without_overlap(&retained_v4),
            customers_removed: self.v4.without_overlap(&retained_v4),
        };
        let ipv6 = Delta {
            addresses_added: count_intervals(&added_v6).decimal(),
            addresses_removed: count_intervals(&removed_v6).decimal(),
            customers_added: new.v6.without_overlap(&retained_v6),
            customers_removed: self.v6.without_overlap(&retained_v6),
        };

        let mut affected = BTreeMap::new();
        self.v4.collect_affected(&removed_v4, &mut affected);
        self.v6.collect_affected(&removed_v6, &mut affected);
        let omitted = affected.len().saturating_sub(SAMPLE_LIMIT);
        let customers = affected
            .into_iter()
            .take(SAMPLE_LIMIT)
            .map(|(id, name)| Sample {
                id: bounded_escape(id),
                name: bounded_escape(name),
            })
            .collect();

        Impact {
            ipv4,
            ipv6,
            customers,
            omitted,
        }
    }

    /// A reload asks when a nonempty inventory becomes empty, when removed
    /// eligible addresses reach 10% of either nonempty family, or when all
    /// coverage of at least 10% of that family's eligible customers is gone.
    pub fn risky_reload(&self, new: &Self, impact: &Impact) -> bool {
        if !self.empty() && new.empty() {
            return true;
        }
        let Some(v4_removed) = AddressCount::parse_decimal(&impact.ipv4.addresses_removed) else {
            return true;
        };
        let Some(v6_removed) = AddressCount::parse_decimal(&impact.ipv6.addresses_removed) else {
            return true;
        };
        if v4_removed.reaches_ten_percent(self.v4.protected_count)
            || v6_removed.reaches_ten_percent(self.v6.protected_count)
        {
            return true;
        }
        ten_percent_reached(self.v4.active_customers, impact.ipv4.customers_removed)
            || ten_percent_reached(self.v6.active_customers, impact.ipv6.customers_removed)
    }
}

fn bounded_escape(text: &str) -> String {
    let mut bounded = String::new();
    let mut used = 0usize;
    for character in text.chars() {
        if used >= SAMPLE_CHARS {
            break;
        }
        if crate::observability::is_unsafe_display_char(character) {
            let escaped = character.escape_default().to_string();
            let width = escaped.chars().count();
            if used + width > SAMPLE_CHARS {
                break;
            }
            bounded.push_str(&escaped);
            used += width;
        } else {
            bounded.push(character);
            used += 1;
        }
    }
    bounded
}

#[cfg(test)]
mod tests {
    use super::{Coverage, Delta, Impact, Sample, bounded_escape};
    use crate::config::{AllowedPorts, Asset, Customer, Inventory, PolicyProfile, Service};
    use ipnet::IpNet;
    use std::time::{Duration, Instant};

    fn customer(id: &str, prefixes: &[&str]) -> Customer {
        Customer {
            customer_id: id.to_owned(),
            name: format!("{id} name"),
            prefixes: prefixes.iter().map(|prefix| (*prefix).to_owned()).collect(),
            policy_profile: PolicyProfile::Normal,
            services: Vec::new(),
        }
    }

    fn named_customer(id: &str, name: &str, prefixes: &[&str]) -> Customer {
        Customer {
            customer_id: id.to_owned(),
            name: name.to_owned(),
            prefixes: prefixes.iter().map(|prefix| (*prefix).to_owned()).collect(),
            policy_profile: PolicyProfile::Normal,
            services: Vec::new(),
        }
    }

    fn asset_customer(id: &str, ips: &[&str]) -> Customer {
        Customer {
            customer_id: id.to_owned(),
            name: format!("{id} name"),
            prefixes: Vec::new(),
            policy_profile: PolicyProfile::Normal,
            services: vec![Service {
                service_id: "service".to_owned(),
                name: "Service".to_owned(),
                assets: ips
                    .iter()
                    .map(|ip| Asset {
                        ip: (*ip).to_owned(),
                        role: None,
                        interface: None,
                    })
                    .collect(),
                allowed_ports: AllowedPorts::default(),
            }],
        }
    }

    fn nets(values: &[&str]) -> Vec<IpNet> {
        values
            .iter()
            .map(|value| value.parse::<IpNet>().expect("valid prefix"))
            .collect()
    }

    fn empty_inventory() -> Inventory {
        Inventory::new(Vec::new())
    }

    #[test]
    fn overlapping_prefixes_assets_and_safelist_count_once_per_family() {
        let mut owner = customer("owner", &["203.0.112.0/23", "203.0.113.0/24"]);
        owner.services.push(Service {
            service_id: "service".to_owned(),
            name: "Service".to_owned(),
            assets: vec![
                Asset {
                    ip: "198.51.100.7".to_owned(),
                    role: None,
                    interface: None,
                },
                Asset {
                    ip: "2001:db8:1::1".to_owned(),
                    role: None,
                    interface: None,
                },
            ],
            allowed_ports: AllowedPorts::default(),
        });
        owner.prefixes.push("2001:db8::/126".to_owned());
        let inventory = Inventory::new(vec![owner]);

        let without_safelist = Coverage::new(&inventory, &[]);
        assert_eq!(without_safelist.v4.inventory_count.decimal(), "513");
        assert_eq!(without_safelist.v4.protected_count.decimal(), "513");
        assert_eq!(without_safelist.v6.inventory_count.decimal(), "5");
        assert_eq!(without_safelist.v6.protected_count.decimal(), "5");
        assert!(!without_safelist.empty());

        let with_safelist = Coverage::new(&inventory, &nets(&["203.0.113.0/25"]));
        assert_eq!(with_safelist.v4.protected_count.decimal(), "385");
        assert_eq!(with_safelist.v6.protected_count.decimal(), "5");

        let impact = without_safelist.delta(&with_safelist);
        assert_eq!(impact.ipv4.addresses_added, "0");
        assert_eq!(impact.ipv4.addresses_removed, "128");
        assert_eq!(impact.ipv4.customers_added, 0);
        assert_eq!(impact.ipv4.customers_removed, 0);
        assert_eq!(impact.ipv6.addresses_removed, "0");
        assert_eq!(impact.customers.len(), 1);
        assert_eq!(impact.customers[0].id, "owner");
        assert_eq!(impact.omitted, 0);
    }

    #[test]
    fn delta_never_nets_added_against_removed() {
        let inventory = Inventory::new(vec![customer("keep", &["198.51.100.0/24"])]);
        let old = Coverage::new(
            &Inventory::new(vec![
                customer("old", &["203.0.113.0/24"]),
                customer("keep", &["198.51.100.0/24"]),
            ]),
            &[],
        );
        let new = Coverage::new(&inventory, &[]);
        let impact = old.delta(&new);
        assert_eq!(impact.ipv4.addresses_added, "0");
        assert_eq!(impact.ipv4.addresses_removed, "256");
        assert_eq!(impact.ipv4.customers_added, 0);
        assert_eq!(impact.ipv4.customers_removed, 1);
        assert_eq!(impact.customers.len(), 1);
        assert_eq!(impact.customers[0].id, "old");

        let new_with_extra = Coverage::new(
            &Inventory::new(vec![
                customer("keep", &["198.51.100.0/24"]),
                customer("added", &["192.0.2.0/24"]),
            ]),
            &[],
        );
        let impact = old.delta(&new_with_extra);
        assert_eq!(impact.ipv4.addresses_added, "256");
        assert_eq!(impact.ipv4.addresses_removed, "256");
        assert_eq!(impact.ipv4.customers_added, 1);
        assert_eq!(impact.ipv4.customers_removed, 1);
        assert_eq!(impact.customers.len(), 1);
        assert_eq!(impact.customers[0].id, "old");

        let reverse = new_with_extra.delta(&old);
        assert_eq!(reverse.ipv4.addresses_added, "256");
        assert_eq!(reverse.ipv4.addresses_removed, "256");
        assert_eq!(reverse.ipv4.customers_added, 1);
        assert_eq!(reverse.ipv4.customers_removed, 1);
        assert_eq!(reverse.customers[0].id, "added");
    }

    #[test]
    fn renamed_customer_id_keeps_coverage() {
        let old = Coverage::new(
            &Inventory::new(vec![customer("before", &["203.0.113.0/24"])]),
            &[],
        );
        let new = Coverage::new(
            &Inventory::new(vec![named_customer("after", "After", &["203.0.113.0/24"])]),
            &[],
        );
        let impact = old.delta(&new);
        assert_eq!(impact.ipv4, Delta::default());
        assert_eq!(impact.ipv6, Delta::default());
        assert!(impact.customers.is_empty());
        assert_eq!(impact.omitted, 0);
        assert!(!old.risky_reload(&new, &impact));
    }

    #[test]
    fn partial_loss_names_customer_without_counting_it_removed() {
        let old = Coverage::new(
            &Inventory::new(vec![customer("owner", &["203.0.113.0/24"])]),
            &[],
        );
        let new = Coverage::new(
            &Inventory::new(vec![customer("owner", &["203.0.113.0/25"])]),
            &[],
        );
        let impact = old.delta(&new);
        assert_eq!(impact.ipv4.addresses_added, "0");
        assert_eq!(impact.ipv4.addresses_removed, "128");
        assert_eq!(impact.ipv4.customers_added, 0);
        assert_eq!(impact.ipv4.customers_removed, 0);
        assert_eq!(impact.customers.len(), 1);
        assert_eq!(impact.customers[0].id, "owner");
        assert!(old.risky_reload(&new, &impact));
    }

    #[test]
    fn ten_percent_uses_ceiling_and_separate_families() {
        let inventory = Inventory::new(vec![
            customer("v4", &["203.0.113.0/28"]),
            customer("v6", &["2001:db8::/64"]),
        ]);
        let old = Coverage::new(&inventory, &[]);

        let one_removed = Coverage::new(&inventory, &nets(&["203.0.113.1/32"]));
        let impact = old.delta(&one_removed);
        assert_eq!(impact.ipv4.addresses_removed, "1");
        assert!(!old.risky_reload(&one_removed, &impact));

        let two_removed = Coverage::new(&inventory, &nets(&["203.0.113.0/31"]));
        let impact = old.delta(&two_removed);
        assert_eq!(impact.ipv4.addresses_removed, "2");
        assert!(old.risky_reload(&two_removed, &impact));

        let v4_only = Coverage::new(
            &Inventory::new(vec![customer("v4", &["203.0.113.0/28"])]),
            &[],
        );
        let v6_only = Coverage::new(
            &Inventory::new(vec![customer("v6", &["2001:db8::/64"])]),
            &[],
        );
        let impact = v4_only.delta(&v6_only);
        assert_eq!(impact.ipv4.addresses_removed, "16");
        assert_eq!(impact.ipv6.addresses_added, "18446744073709551616");
        assert!(v4_only.risky_reload(&v6_only, &impact));
        let impact = v6_only.delta(&v4_only);
        assert_eq!(impact.ipv6.addresses_removed, "18446744073709551616");
        assert!(v6_only.risky_reload(&v4_only, &impact));
    }

    #[test]
    fn ipv6_zero_prefix_and_safelist_are_exact() {
        let inventory = Inventory::new(vec![customer("all", &["::/0"])]);
        let old = Coverage::new(&inventory, &[]);
        assert_eq!(
            old.v6.inventory_count.decimal(),
            "340282366920938463463374607431768211456"
        );
        assert_eq!(
            old.v6.protected_count.decimal(),
            "340282366920938463463374607431768211456"
        );
        assert!(!old.empty());

        let blank = Coverage::new(&empty_inventory(), &[]);
        let impact = old.delta(&blank);
        assert_eq!(impact.ipv6.addresses_added, "0");
        assert_eq!(
            impact.ipv6.addresses_removed,
            "340282366920938463463374607431768211456"
        );
        assert_eq!(impact.ipv6.customers_removed, 1);
        assert!(old.risky_reload(&blank, &impact));

        let exempt = Coverage::new(&inventory, &nets(&["::/0"]));
        assert_eq!(exempt.v6.protected_count.decimal(), "0");
        assert_eq!(exempt.fully_exempt(), 1);
        let impact = old.delta(&exempt);
        assert_eq!(
            impact.ipv6.addresses_removed,
            "340282366920938463463374607431768211456"
        );
        assert!(old.risky_reload(&exempt, &impact));

        let shrunk = Coverage::new(&Inventory::new(vec![customer("all", &["::/1"])]), &[]);
        let impact = old.delta(&shrunk);
        assert_eq!(
            impact.ipv6.addresses_removed,
            "170141183460469231731687303715884105728"
        );
        assert!(old.risky_reload(&shrunk, &impact));
    }

    #[test]
    fn empty_inventory_trigger_ignores_retained_customer_ids() {
        let old_inventory = Inventory::new(vec![customer("owner", &["203.0.113.0/24"])]);
        let old = Coverage::new(&old_inventory, &[]);
        let blank = Coverage::new(&empty_inventory(), &[]);
        let impact = old.delta(&blank);
        assert_eq!(impact.ipv4.addresses_removed, "256");
        assert!(old.risky_reload(&blank, &impact));

        let retained = Inventory::new(vec![customer("owner", &[])]);
        let retained_coverage = Coverage::new(&retained, &[]);
        assert!(retained_coverage.empty());
        let impact = old.delta(&retained_coverage);
        assert_eq!(impact.ipv4.addresses_removed, "256");
        assert!(old.risky_reload(&retained_coverage, &impact));

        // Even when no addresses were protected before, an empty candidate
        // inventory is its own trigger.
        let fully_exempt = Coverage::new(&old_inventory, &nets(&["0.0.0.0/0"]));
        let impact = fully_exempt.delta(&retained_coverage);
        assert_eq!(fully_exempt.v4.protected_count.decimal(), "0");
        assert_eq!(impact.ipv4.addresses_removed, "0");
        assert_eq!(impact.ipv4.customers_removed, 0);
        assert!(fully_exempt.risky_reload(&retained_coverage, &impact));

        assert!(blank.empty());
        assert_eq!(blank.fully_exempt(), 0);
        let same = blank.delta(&blank);
        assert_eq!(same, Impact::default());
        assert!(!blank.risky_reload(&blank, &same));
        assert!(!blank.risky_reload(&Coverage::new(&old_inventory, &[]), &same));
    }

    #[test]
    fn customer_tripwire_asks_before_a_large_allocation_hides_many_small_customers() {
        let mut all = vec![customer("huge", &["10.0.0.0/16"])];
        for index in 0..10 {
            all.push(customer(
                &format!("tiny-{index}"),
                &[&format!("203.0.113.{index}/32")],
            ));
        }
        let old = Coverage::new(&Inventory::new(all.clone()), &[]);

        let one_gone = Inventory::new(all[..10].to_vec());
        let one = Coverage::new(&one_gone, &[]);
        let impact = old.delta(&one);
        assert_eq!(impact.ipv4.addresses_removed, "1");
        assert_eq!(impact.ipv4.customers_removed, 1);
        assert!(!old.risky_reload(&one, &impact));

        let two_gone = Inventory::new(all[..9].to_vec());
        let two = Coverage::new(&two_gone, &[]);
        let impact = old.delta(&two);
        assert_eq!(impact.ipv4.addresses_removed, "2");
        assert_eq!(impact.ipv4.customers_removed, 2);
        assert!(old.risky_reload(&two, &impact));

        let huge_gone = Inventory::new(all[1..].to_vec());
        let huge = Coverage::new(&huge_gone, &[]);
        let impact = old.delta(&huge);
        assert_eq!(impact.ipv4.addresses_removed, "65536");
        assert_eq!(impact.ipv4.customers_removed, 1);
        assert!(old.risky_reload(&huge, &impact));
    }

    #[test]
    fn risky_add_covers_default_routes_whole_prefixes_and_asset_only_customers() {
        let mut mixed = customer("mixed", &["10.0.0.0/24"]);
        mixed.services.push(Service {
            service_id: "service".to_owned(),
            name: "Service".to_owned(),
            assets: vec![Asset {
                ip: "10.0.1.1".to_owned(),
                role: None,
                interface: None,
            }],
            allowed_ports: AllowedPorts::default(),
        });
        let inventory = Inventory::new(vec![
            customer("multi", &["203.0.113.0/24", "198.51.100.0/24"]),
            asset_customer("assets", &["192.0.2.1", "192.0.2.9"]),
            asset_customer("assets6", &["2001:db8:1::1", "2001:db8:1::2"]),
            customer("host-prefix", &["203.0.114.1/32"]),
            customer("v6", &["2001:db8::/48"]),
            mixed,
        ]);
        let coverage = Coverage::new(&inventory, &[]);
        let add = |value: &str| coverage.risky_add(value.parse::<IpNet>().expect("valid prefix"));

        assert!(add("0.0.0.0/0"));
        assert!(add("::/0"));
        assert!(!add("203.0.113.10/32"));
        assert!(!add("203.0.114.1/32"));
        assert!(!add("203.0.113.0/25"));
        assert!(add("203.0.113.0/24"));
        assert!(add("203.0.112.0/23"));
        assert!(add("198.51.100.0/24"));
        assert!(add("203.0.113.10/24"));
        assert!(add("192.0.2.0/28"));
        assert!(!add("192.0.2.0/30"));
        assert!(!add("192.0.2.9/32"));
        assert!(add("2001:db8:1::/126"));
        assert!(!add("2001:db8:1::/127"));
        assert!(add("2001:db8::/48"));
        assert!(!add("10.0.1.0/24"));
        assert!(add("2001:db8::/47"));
        assert!(!add("2001:db8::/49"));

        let blank = Coverage::new(&empty_inventory(), &[]);
        assert!(blank.risky_add("0.0.0.0/0".parse().unwrap()));
        assert!(blank.risky_add("::/0".parse().unwrap()));
        assert!(!blank.risky_add("203.0.113.0/24".parse().unwrap()));
    }

    #[test]
    fn safelist_and_added_prefixes_normalize_host_bits() {
        let inventory = Inventory::new(vec![customer("owner", &["203.0.113.0/24"])]);
        let coverage = Coverage::new(&inventory, &nets(&["203.0.113.10/25"]));
        assert_eq!(coverage.v4.protected_count.decimal(), "128");
        assert!(coverage.risky_add("203.0.113.10/24".parse().unwrap()));
        assert!(!coverage.risky_add("203.0.113.10/26".parse().unwrap()));
    }

    #[test]
    fn fully_exempt_counts_each_customer_once_across_families() {
        let mut both = customer("both", &["203.0.113.0/24", "2001:db8::/64"]);
        both.services.push(Service {
            service_id: "service".to_owned(),
            name: "Service".to_owned(),
            assets: vec![Asset {
                ip: "198.51.100.1".to_owned(),
                role: None,
                interface: None,
            }],
            allowed_ports: AllowedPorts::default(),
        });
        let inventory = Inventory::new(vec![
            both,
            customer("partial", &["198.18.0.0/24"]),
            asset_customer("asset", &["192.0.2.5"]),
            customer("protected", &["203.0.114.0/24"]),
        ]);
        assert_eq!(Coverage::new(&inventory, &[]).fully_exempt(), 0);

        let coverage = Coverage::new(
            &inventory,
            &nets(&[
                "203.0.113.0/24",
                "198.51.100.1/32",
                "198.18.0.0/25",
                "192.0.2.5/32",
            ]),
        );
        assert_eq!(coverage.fully_exempt(), 2);
    }

    #[test]
    fn samples_are_sorted_bounded_and_escaped() {
        assert_eq!(bounded_escape("a\nb\0c"), "a\\nb\\u{0}c");
        assert_eq!(bounded_escape(&"x".repeat(200)).chars().count(), 80);
        assert_eq!(
            bounded_escape(&format!("a{}", "y".repeat(100)))
                .chars()
                .count(),
            80
        );

        let mut old_customers = Vec::new();
        for index in 0..12 {
            let name = if index == 0 {
                format!("line\nbreak\0end{}", "z".repeat(100))
            } else {
                format!("Customer {index}")
            };
            old_customers.push(named_customer(
                &format!("cust-{index:02}"),
                &name,
                &[&format!("203.0.113.{index}/32")],
            ));
        }
        let old = Coverage::new(&Inventory::new(old_customers), &[]);
        let new = Coverage::new(&empty_inventory(), &[]);
        let impact = old.delta(&new);
        assert_eq!(impact.ipv4.customers_removed, 12);
        assert_eq!(impact.customers.len(), 10);
        assert_eq!(impact.omitted, 2);
        assert_eq!(impact.customers[0].id, "cust-00");
        assert_eq!(impact.customers[9].id, "cust-09");
        assert!(impact.customers[0].name.contains("\\n"));
        assert!(impact.customers[0].name.contains("\\u{0}"));
        for sample in &impact.customers {
            assert!(sample.id.chars().count() <= 80);
            assert!(sample.name.chars().count() <= 80);
            assert!(!sample.id.chars().any(char::is_control));
            assert!(!sample.name.chars().any(char::is_control));
        }
    }

    #[test]
    fn impact_serializes_contract_fields_and_decimal_defaults() {
        let value = serde_json::to_value(Impact::default()).expect("serializes");
        assert_eq!(value["ipv4"]["addresses_added"], serde_json::json!("0"));
        assert_eq!(value["ipv4"]["addresses_removed"], serde_json::json!("0"));
        assert_eq!(value["ipv4"]["customers_added"], serde_json::json!(0));
        assert_eq!(value["ipv4"]["customers_removed"], serde_json::json!(0));
        assert_eq!(value["ipv6"]["addresses_added"], serde_json::json!("0"));
        assert_eq!(value["ipv6"]["addresses_removed"], serde_json::json!("0"));
        assert_eq!(value["customers"], serde_json::json!([]));
        assert_eq!(value["omitted"], serde_json::json!(0));

        let sample = serde_json::to_value(Sample {
            id: "id".to_owned(),
            name: "name".to_owned(),
        })
        .expect("serializes");
        assert_eq!(sample, serde_json::json!({"id": "id", "name": "name"}));
    }

    #[test]
    #[ignore = "microbenchmark: 5000 customers and 1000 safelist rows under 50 ms"]
    fn microbench_5000_customers_1000_safelist_rows() {
        const CUSTOMERS: usize = 5_000;
        const SAFELIST_ROWS: usize = 1_000;
        const ITERATIONS: usize = 5;
        const BUDGET_MS: f64 = 50.0;

        let customers: Vec<Customer> = (0..CUSTOMERS)
            .map(|index| {
                let high = index >> 8;
                let low = index & 0xff;
                customer(
                    &format!("cust-{index:05}"),
                    &[&format!("10.{high}.{low}.0/24")],
                )
            })
            .collect();
        let inventory = Inventory::new(customers.clone());
        let safelist: Vec<IpNet> = (0..SAFELIST_ROWS)
            .map(|row| {
                let index = row * 5;
                let high = index >> 8;
                let low = index & 0xff;
                format!("10.{high}.{low}.0/28")
                    .parse::<IpNet>()
                    .expect("valid safelist prefix")
            })
            .collect();
        let safe_customers: Vec<Customer> = customers
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != 1)
            .map(|(_, entry)| entry.clone())
            .collect();
        let safe_inventory = Inventory::new(safe_customers);

        // Negative controls: the exact protected total proves the safelist was
        // subtracted, and the safe and wiped candidates exercise both outcomes.
        let old = Coverage::new(&inventory, &safelist);
        assert_eq!(old.v4.inventory_count.decimal(), "1280000");
        assert_eq!(old.v4.protected_count.decimal(), "1264000");
        let wiped = Coverage::new(&inventory, &nets(&["0.0.0.0/0"]));
        let wiped_impact = old.delta(&wiped);
        assert_eq!(wiped_impact.ipv4.addresses_removed, "1264000");
        assert_eq!(wiped_impact.ipv4.customers_removed, 5000);
        assert!(old.risky_reload(&wiped, &wiped_impact));
        let safe = Coverage::new(&safe_inventory, &safelist);
        let safe_impact = old.delta(&safe);
        assert_eq!(safe_impact.ipv4.addresses_removed, "256");
        assert_eq!(safe_impact.ipv4.customers_removed, 1);
        assert!(!old.risky_reload(&safe, &safe_impact));

        let mut total = Duration::default();
        for _ in 0..ITERATIONS {
            let start = Instant::now();
            let before = Coverage::new(&inventory, &safelist);
            let after = Coverage::new(&safe_inventory, &safelist);
            let impact = before.delta(&after);
            let risky = before.risky_reload(&after, &impact);
            total += start.elapsed();
            assert_eq!(impact.ipv4.addresses_removed, "256");
            assert!(!risky);
        }
        let average_ms = total.as_secs_f64() * 1000.0 / ITERATIONS as f64;
        eprintln!("protection coverage build+delta+risky average: {average_ms:.3} ms");
        assert!(
            average_ms < BUDGET_MS,
            "average {average_ms:.3} ms exceeded {BUDGET_MS} ms"
        );
    }
}

use super::{Customer, IpAddr, IpNet, Snapshot, Value};
use prefixd::config::{AllowedPorts, Asset, Service};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};

#[cfg(test)]
#[path = "map/tests.rs"]
mod tests;

#[derive(Deserialize)]
struct Tag {
    slug: String,
}
#[derive(Deserialize)]
struct Ref {
    id: std::num::NonZeroU64,
}
#[derive(Deserialize)]
struct Status {
    value: String,
}
#[derive(Deserialize)]
struct Binding {
    ipaddresses: Vec<Ref>,
    port_mappings: Vec<String>,
}

// Use the wire fields only after checking their types. A missing tenant or VRF
// field is a schema error, distinct from an explicit null.
struct Row<'a> {
    raw: &'a Value,
    id: u64,
    name: &'a str,
    label: String,
    selected: bool,
}
impl<'a> Row<'a> {
    fn new(raw: &'a Value, kind: &str, key: &str) -> Result<Self, String> {
        let id = raw["id"]
            .as_u64()
            .filter(|id| *id > 0)
            .ok_or_else(|| format!("NetBox {kind}: supply a positive ID"))?;
        let name = raw[key]
            .as_str()
            .filter(|s| !s.is_empty() && !s.contains('\0'))
            .ok_or_else(|| format!("NetBox {kind} ID {id}: supply a valid {key}"))?;
        let label = format!("NetBox {kind} {name:?} (ID {id})");
        let tags = Vec::<Tag>::deserialize(&raw["tags"])
            .map_err(|_| format!("{label}: restore tag slugs"))?;
        Ok(Self {
            raw,
            id,
            name,
            label,
            selected: tags.iter().any(|t| t.slug == "prefixd-protect"),
        })
    }
    fn relation(&self, key: &str) -> Result<Option<u64>, String> {
        self.raw
            .get(key)
            .and_then(|r| Option::<Ref>::deserialize(r).ok())
            .map(|r| r.map(|v| v.id.get()))
            .ok_or_else(|| format!("{}: restore {key} as an ID reference or null", self.label))
    }
    fn ownership(&self) -> Result<(bool, Option<u64>), String> {
        let global = self.relation("vrf")?.is_none();
        let tenant = self.relation("tenant")?;
        let status = Status::deserialize(&self.raw["status"])
            .map_err(|_| format!("{}: restore status.value", self.label))?;
        if self.selected && (!global || status.value != "active") {
            return Err(format!(
                "{}: clear the VRF and set active or remove the tag",
                self.label
            ));
        }
        Ok((global, tenant))
    }
    fn network(&self, value: &str) -> Result<IpNet, String> {
        let net = value
            .parse::<IpNet>()
            .map_err(|_| format!("{}: supply a valid CIDR for {value:?}", self.label))?;
        prefixd::domain::refuse_ipv4_mapped(&net)
            .map_err(|_| format!("{}: use native IPv4 instead of mapped IPv6", self.label))?;
        Ok(net)
    }
}

struct Block {
    net: IpNet,
    tenant: u64,
    id: u64,
}

// Finish independent records, but don't validate dependent rows against a partial index.
fn each<T>(
    rows: impl IntoIterator<Item = T>,
    mut visit: impl FnMut(T) -> Result<(), String>,
) -> Result<(), String> {
    let mut count = 0;
    let mut messages = String::new();
    for row in rows {
        if let Err(error) = visit(row) {
            count += 1;
            if count <= 20 {
                messages.push('\n');
                messages.push_str(&super::human_text(&error));
            }
        }
    }
    if count == 0 {
        Ok(())
    } else {
        Err(format!("NetBox mapping refusals: {count}{messages}"))
    }
}

#[derive(Default, Debug, PartialEq)]
pub(super) struct Inherited {
    addresses: usize,
    prefixes: usize,
    ranges: usize,
}

impl Inherited {
    pub(super) fn report(&self) {
        if *self != Self::default() {
            eprintln!(
                "No tenant below tagged prefixes: addresses={}, prefixes={}, ranges={}; treated as the parent's",
                self.addresses, self.prefixes, self.ranges
            );
        }
    }
}

pub(super) fn customers(
    data: Snapshot,
    source: &str,
) -> Result<(Vec<Customer>, Inherited), String> {
    let mut inherited = Inherited::default();
    let mut customers = BTreeMap::new();
    each(&data.tenants, |raw| {
        let t = Row::new(raw, "tenant", "name")?;
        if t.selected {
            customers.insert(
                t.id,
                Customer {
                    customer_id: format!("nb-{source}-t{}", t.id),
                    name: t.name.into(),
                    prefixes: vec![],
                    services: vec![],
                },
            );
        }
        Ok(())
    })?;
    let mut blocks = Vec::new();
    let mut children = Vec::new();
    each(&data.prefixes, |raw| {
        let row = Row::new(raw, "prefix", "prefix")?;
        let (global, tenant) = row.ownership()?;
        let net = row.network(row.name)?;
        if net != net.trunc() || row.name != net.to_string() {
            return Err(format!(
                "{}: set the canonical network {}",
                row.label,
                net.trunc()
            ));
        }
        if row.selected {
            let tenant = tenant.ok_or_else(|| {
                format!("{}: assign a tagged tenant or remove the tag", row.label)
            })?;
            let c = customers.get_mut(&tenant).ok_or_else(|| {
                format!(
                    "{}: tag tenant ID {tenant} and grant view access",
                    row.label
                )
            })?;
            c.prefixes.push(net.to_string());
            blocks.push(Block {
                net,
                tenant,
                id: row.id,
            });
        } else if global {
            children.push((row.label, net, tenant));
        }
        Ok(())
    })?;
    blocks.sort_by_key(|b| b.net.network());
    each(blocks.windows(2), |pair| {
        let (a, b) = (&pair[0], &pair[1]);
        if a.net.broadcast() >= b.net.network() {
            return Err(format!(
                "NetBox prefixes {} (ID {}) and {} (ID {}) intersect; untag one",
                a.net, a.id, b.net, b.id
            ));
        }
        Ok(())
    })?;
    // Disjoint blocks have increasing ends, so each lookup skips all earlier blocks.
    let overlaps = |start: IpAddr, end: IpAddr| {
        blocks[blocks.partition_point(|b| b.net.broadcast() < start)..]
            .iter()
            .take_while(move |b| b.net.network() <= end)
    };
    let check = |label: &str, tenant: Option<u64>, b: &Block| {
        if tenant.is_some_and(|t| t != b.tenant) {
            return Err(format!(
                "{label}: assign tenant ID {} or untag prefix {} (ID {})",
                b.tenant, b.net, b.id
            ));
        }
        Ok(())
    };
    each(children, |(label, net, tenant)| {
        if let Some(b) = overlaps(net.network(), net.network())
            .next()
            .filter(|b| b.net.contains(&net))
        {
            check(&label, tenant, b)?;
            inherited.prefixes += usize::from(tenant.is_none());
        }
        Ok(())
    })?;
    each(&data.ranges, |raw| {
        let row = Row::new(raw, "range", "start_address")?;
        let (global, tenant) = row.ownership()?;
        let start = row.network(row.name)?.addr();
        let end = row
            .network(raw["end_address"].as_str().unwrap_or_default())?
            .addr();
        if start.is_ipv4() != end.is_ipv4() || start > end {
            return Err(format!(
                "{}: put both endpoints in order in one address family",
                row.label
            ));
        }
        if global {
            let mut covered = false;
            for b in overlaps(start, end) {
                check(&row.label, tenant, b)?;
                covered = true;
            }
            inherited.ranges += usize::from(covered && tenant.is_none());
        }
        Ok(())
    })?;
    let mut addresses = BTreeMap::new();
    each(&data.addresses, |raw| {
        let row = Row::new(raw, "address", "address")?;
        let (global, tenant) = row.ownership()?;
        let ip = row.network(row.name)?.addr();
        if global && let Some(b) = overlaps(ip, ip).next() {
            check(&row.label, tenant, b)?;
            inherited.addresses += usize::from(tenant.is_none());
            if row.selected {
                addresses.insert(row.id, (ip, b.tenant, row.label));
            }
        } else if row.selected {
            return Err(format!(
                "{}: select a covering prefix for this tenant",
                row.label
            ));
        }
        Ok(())
    })?;
    let mut used = HashSet::new();
    each(&data.services, |raw| {
        let row = Row::new(raw, "service", "name")?;
        let l = &row.label;
        let binding = Binding::deserialize(raw)
            .map_err(|_| format!("{l}: restore ipaddresses and port_mappings"))?;
        if !row.selected {
            return Ok(());
        }
        let mut ports = AllowedPorts::default();
        for mapping in binding.port_mappings {
            let invalid =
                || format!("{l}: replace {mapping:?} with tcp/port or udp/port from 1 to 65535");
            let (proto, number) = mapping.split_once('/').ok_or_else(invalid)?;
            let port = number
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0 && !number.starts_with('+'))
                .ok_or_else(invalid)?;
            match proto {
                "tcp" => ports.tcp.push(port),
                "udp" => ports.udp.push(port),
                _ => return Err(invalid()),
            }
        }
        if ports.tcp.is_empty() && ports.udp.is_empty() {
            return Err(format!("{l}: add a TCP or UDP port mapping"));
        }
        let mut owner = None;
        let mut assets = Vec::new();
        for reference in binding.ipaddresses {
            let id = reference.id.get();
            let (ip, tenant, label) = addresses.remove(&id).ok_or_else(|| {
                format!("{l}: bind tagged address ID {id} exactly once and grant view access")
            })?;
            if !used.insert(ip) {
                return Err(format!("{l}: remove duplicate asset {label}"));
            }
            if owner.replace(tenant).is_some_and(|t| t != tenant) {
                return Err(format!("{l}: split bindings by tenant at {label}"));
            }
            assets.push(Asset {
                ip: ip.to_string(),
                role: None,
                interface: None,
            });
        }
        let tid = owner.ok_or_else(|| format!("{l}: bind at least one explicit address"))?;
        customers.get_mut(&tid).unwrap().services.push(Service {
            service_id: format!("nb-{source}-s{}", row.id),
            name: row.name.into(),
            assets,
            allowed_ports: ports,
        });
        Ok(())
    })?;
    each(addresses.into_values(), |(_, _, label)| {
        Err(format!(
            "{label}: bind to a tagged service or remove the tag"
        ))
    })?;
    Ok((
        customers
            .into_values()
            .filter(|c| !c.prefixes.is_empty())
            .collect(),
        inherited,
    ))
}

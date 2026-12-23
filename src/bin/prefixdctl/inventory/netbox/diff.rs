use super::{Customer, IpNet};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Changes {
    pub lines: Vec<String>,
    pub loss: bool,
    pub edit: bool,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key<'a> {
    Customer,
    Prefix(IpNet),
    Service(&'a str),
    Ports(&'a str, &'static str),
    Asset(&'a str, &'a str),
}

impl Key<'_> {
    fn label(&self) -> String {
        match self {
            Self::Customer => "name".into(),
            Self::Prefix(p) => format!("prefix {p}"),
            Self::Service(id) => format!("service {id:?}"),
            Self::Ports(id, proto) => format!("service {id:?} {proto}"),
            Self::Asset(id, ip) => format!("service {id:?} asset {ip}"),
        }
    }
}

#[derive(PartialEq)]
enum Field<'a> {
    Name(&'a str),
    Network,
    Ports(&'a [u16]),
    Asset(&'a Option<String>, &'a Option<String>),
}
impl Field<'_> {
    fn show(&self) -> String {
        match self {
            Self::Name(n) => format!(" {n:?}"),
            Self::Network => String::new(),
            Self::Ports([]) => " all ports (unrestricted)".into(),
            Self::Ports(p) => format!(" {p:?}"),
            Self::Asset(None, None) => String::new(),
            Self::Asset(role, interface) => format!(" role={role:?} interface={interface:?}"),
        }
    }
}

fn fields(c: Option<&Customer>) -> BTreeMap<Key<'_>, Field<'_>> {
    let mut m = BTreeMap::new();
    if let Some(c) = c {
        m.insert(Key::Customer, Field::Name(&c.name));
        for p in &c.prefixes {
            m.insert(Key::Prefix(p.parse().unwrap()), Field::Network);
        }
        for s in &c.services {
            let id = s.service_id.as_str();
            m.insert(Key::Service(id), Field::Name(&s.name));
            m.insert(Key::Ports(id, "TCP"), Field::Ports(&s.allowed_ports.tcp));
            m.insert(Key::Ports(id, "UDP"), Field::Ports(&s.allowed_ports.udp));
            for a in &s.assets {
                m.insert(Key::Asset(id, &a.ip), Field::Asset(&a.role, &a.interface));
            }
        }
    }
    m
}

fn networks(c: Option<&Customer>) -> Vec<IpNet> {
    IpNet::aggregate(
        &c.into_iter()
            .flat_map(|c| &c.prefixes)
            .map(|p| p.parse().unwrap())
            .collect(),
    )
}

fn restricts_all(ports: &[u16]) -> bool {
    !ports.is_empty() && ports.len() - usize::from(ports.contains(&0)) < 65535
}

pub(super) fn compare(before: &[Customer], after: &[Customer], reserved: &str) -> Changes {
    let mut changes = Changes::default();
    let mut pairs = BTreeMap::new();
    for c in before {
        pairs.entry(&c.customer_id).or_insert((None, None)).0 = Some(c);
    }
    for c in after {
        pairs.entry(&c.customer_id).or_insert((None, None)).1 = Some(c);
    }
    for (id, (old, new)) in pairs {
        let reason = if id.starts_with(reserved) {
            "no longer in NetBox (possibly hidden)"
        } else {
            "manual loss"
        };
        let mut next = fields(new);
        for (key, was) in fields(old) {
            let now = next.remove(&key);
            if now.as_ref() == Some(&was) {
                continue;
            }
            changes.edit = true;
            let loss = match (&was, &now) {
                (Field::Network, _) => false, // compare coverage below, not CIDR spelling
                (_, None) => true,
                (Field::Ports(a), Some(Field::Ports(b))) if !b.is_empty() => {
                    if a.is_empty() {
                        restricts_all(b)
                    } else {
                        a.iter().any(|p| b.binary_search(p).is_err())
                    }
                }
                (Field::Asset(r, i), Some(Field::Asset(nr, ni))) => {
                    (r.is_some() && r != nr) || (i.is_some() && i != ni)
                }
                _ => false,
            };
            changes.loss |= loss;
            let action = if loss {
                reason
            } else if now.is_none() {
                "-"
            } else {
                "~"
            };
            let to = now.map(|v| format!(" ->{}", v.show())).unwrap_or_default();
            changes
                .lines
                .push(format!("{action} {id:?} {}{}{to}", key.label(), was.show()));
        }
        // A first binding overrides prefix lookup, and the service can select a
        // different playbook even when its ports are unrestricted. Hold any
        // binding for an address the previous inventory already covered; an
        // address newly covered by a prefix added in this run is an addition.
        // Port restrictions remain a loss.
        let previous = networks(old);
        if let (Some(old), Some(new)) = (old, new) {
            let old_assets: std::collections::HashSet<_> = old
                .services
                .iter()
                .flat_map(|s| {
                    s.assets
                        .iter()
                        .map(|a| a.ip.parse::<std::net::IpAddr>().unwrap())
                })
                .collect();
            for key in next.keys() {
                if let Key::Asset(_, ip) = key {
                    let ip = ip.parse::<std::net::IpAddr>().unwrap();
                    let index = previous.partition_point(|p| p.broadcast() < ip);
                    if previous.get(index).is_some_and(|p| p.contains(&ip))
                        || old_assets.contains(&ip)
                    {
                        changes.edit = true;
                    }
                }
            }
            if !previous.is_empty() && next.keys().any(|key| matches!(key, Key::Asset(..))) {
                let bound: std::collections::HashSet<_> = old
                    .services
                    .iter()
                    .flat_map(|s| s.assets.iter().map(|a| a.ip.as_str()))
                    .collect();
                for s in &new.services {
                    let ports = &s.allowed_ports;
                    if !restricts_all(&ports.tcp) && !restricts_all(&ports.udp) {
                        continue;
                    }
                    for asset in &s.assets {
                        if bound.contains(asset.ip.as_str()) {
                            continue;
                        }
                        let ip = asset.ip.parse::<std::net::IpAddr>().unwrap();
                        let index = previous.partition_point(|p| p.broadcast() < ip);
                        if previous.get(index).is_some_and(|p| p.contains(&ip)) {
                            changes.loss = true;
                            changes.lines.push(format!(
                                "port loss {id:?} asset {ip}: unrestricted prefix -> service {:?} TCP{} UDP{}",
                                s.service_id, Field::Ports(&ports.tcp).show(), Field::Ports(&ports.udp).show()
                            ));
                        }
                    }
                }
            }
        }
        for (key, value) in next {
            changes
                .lines
                .push(format!("+ {id:?} {}{}", key.label(), value.show()));
        }
        let owned = networks(new);
        let mut gaps = Vec::new();
        for net in previous {
            super::super::subtract(net, &owned, &mut gaps);
        }
        for gap in gaps {
            changes.loss = true;
            changes
                .lines
                .push(format!("{reason} {id:?} coverage {gap}"));
        }
    }
    changes
}

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use roxmltree::Node;

use super::netconf::{BASE, JUNOS, Reply, Session, reply, reply_in};
use super::{Check, Config, Fault, State};

const ROUTING: &str = "http://xml.juniper.net/junos/25.4R0/junos-routing";
const FILTER: &str = "http://xml.juniper.net/junos/25.4R0/junos-filter";
const BAD: &str = "incomplete_evidence";
pub(super) const RIGHTS: &str = "<get-authorization-information/>";
pub(super) const SOFTWARE: &str = "<get-software-information/>";
pub(super) const TABLES: [&str; 2] = ["inetflow.0", "inet6flow.0"];
pub(super) const FILTERS: [&str; 2] = ["__flowspec_default_inet__", "__flowspec_default_inet6__"];
const READS: [&str; 8] = [
    "<get-instance-information><extensive/></get-instance-information>",
    "<get-firewall-information/>",
    "<get-route-information><all/><extensive/><table>inetflow.0</table></get-route-information>",
    "<get-route-information><hidden/><extensive/><table>inetflow.0</table></get-route-information>",
    "<get-firewall-filter-information><filtername>__flowspec_default_inet__</filtername></get-firewall-filter-information>",
    "<get-route-information><all/><extensive/><table>inet6flow.0</table></get-route-information>",
    "<get-route-information><hidden/><extensive/><table>inet6flow.0</table></get-route-information>",
    "<get-firewall-filter-information><filtername>__flowspec_default_inet6__</filtername></get-firewall-filter-information>",
];

pub(super) type Tag<'a> = Node<'a, 'a>;
pub(super) fn require(ok: bool) -> Check<()> {
    ok.then_some(()).ok_or(BAD.into())
}
// Name the element behind a failure, unless a deeper one is already named.
fn at<T>(element: &'static str, result: Check<T>) -> Check<T> {
    result.map_err(|fault| match fault.element {
        "" => Fault { element, ..fault },
        _ => fault,
    })
}
pub(super) fn one<T>(mut items: impl Iterator<Item = T>) -> Check<T> {
    let item = items.next().ok_or(BAD)?;
    require(items.next().is_none())?;
    Ok(item)
}
pub(super) fn child<'a>(n: Tag<'a>, name: &'static str) -> Check<Tag<'a>> {
    at(name, one(n.children().filter(|c| c.has_tag_name(name))))
}
pub(super) fn text<'a>(n: Tag<'a>, name: &'static str) -> Check<&'a str> {
    let value = at(name, one(child(n, name)?.children()))?;
    let trimmed = value
        .text()
        .map(str::trim)
        .filter(|s| value.is_text() && !s.is_empty());
    at(name, trimmed.ok_or(BAD.into()))
}
pub(super) fn number(n: Tag<'_>, name: &'static str) -> Check<usize> {
    at(name, text(n, name)?.parse().map_err(|_| BAD.into()))
}
pub(super) fn named<'a>(
    n: Tag<'a>,
    tag: &'static str,
    field: &'static str,
    value: &str,
) -> Check<Tag<'a>> {
    at(
        tag,
        one(n
            .children()
            .filter(|c| c.has_tag_name(tag) && text(*c, field) == Ok(value))),
    )
}

pub(super) fn authorize(info: &Reply, junos: &str) -> Check<()> {
    reply_in(info, [junos, BASE], "authorization-information", |root| {
        let entry = child(
            child(root, "user-permission-list")?,
            "user-permission-entry",
        )?;
        let commands = child(root, "command-authorization")?;
        require(
            text(entry, "permission-type")? == "view"
                && text(commands, "allow-command")? == "^show firewall$"
                && text(commands, "deny-command")?
                    == "^(request|show configuration|clear|configure|start shell|restart)( .*)?$"
                && text(commands, "allow-config")? == "none"
                && text(commands, "deny-config")? == ".*"
                && commands.children().filter(Node::is_element).count() == 4,
        )
    })
}

pub(super) fn version(info: &Reply) -> Check<()> {
    reply(info, BASE, "software-information", |n| {
        if text(n, "product-model")? != "vmx" || text(n, "junos-version")? != "25.4R1.12" {
            return Err("unqualified_build".into());
        }
        Ok(())
    })
}

#[derive(PartialEq, Debug)]
pub(super) struct Epoch {
    boot: [u64; 3],
    peer: Peer,
    counts: [[usize; 2]; 2],
}

/// The router's session with the speaker. Two equal ones around a read show
/// that the session stayed up and that its counts did not move.
#[derive(PartialEq, Debug)]
pub(super) struct Peer {
    endpoints: [String; 2],
    pub id: Ipv4Addr,
    flaps: usize,
    /// Received and active routes of each family.
    pub counts: [Check<[usize; 2]>; 2],
}

pub(super) fn epoch(clock: &Reply, bgp: &Reply, cfg: &Config) -> Check<Epoch> {
    let boot = reply(clock, JUNOS, "system-uptime-information", |n| {
        let stamp = |k| {
            let time = child(child(n, k)?, "date-time")?;
            let seconds = time.attribute((JUNOS, "seconds")).ok_or(BAD)?;
            Check::Ok(seconds.parse().map_err(|_| BAD)?)
        };
        Ok([
            stamp("system-booted-time")?,
            stamp("protocols-started-time")?,
            stamp("last-configured-time")?,
        ])
    })?;
    let peer = peer(bgp, [JUNOS, ROUTING], cfg).map_err(|fault| match fault.code {
        "session_down" | "not_covered" => "peer_unavailable".into(),
        _ => fault,
    })?;
    let count = |i: usize| peer.counts[i].map_err(|_| Fault::from(BAD));
    let counts = [count(0)?, count(1)?];
    Ok(Epoch { boot, peer, counts })
}

pub(super) fn peer(bgp: &Reply, spaces: [&str; 2], cfg: &Config) -> Check<Peer> {
    reply_in(bgp, spaces, "bgp-information", |root| {
        let address = |s: &str| {
            let (host, port) = s.split_once('+')?;
            port.parse::<std::num::NonZeroU16>().ok()?;
            host.parse::<IpAddr>().ok()
        };
        let p = one(root.children().filter(|n| {
            n.has_tag_name("bgp-peer")
                && text(*n, "peer-address").ok().and_then(address) == Some(cfg.peer)
        }))
        .map_err(|_| "session_down")?;
        if text(p, "peer-state")? != "Established" {
            return Err("session_down".into());
        }
        if address(text(p, "local-address")?) != Some(cfg.local)
            || text(p, "peer-cfg-rti")? != "master"
            || text(p, "peer-fwd-rti")? != "master"
            || text(p, "peer-type")? != "External"
        {
            return Err("not_covered".into());
        }
        let counts = |i: usize, family: &str| {
            for (field, missing) in [
                ("nlri-type-session", "not_negotiated"),
                ("peer-end-of-rib-received", "loading"),
            ] {
                let named = text(p, field).is_ok_and(|t| t.split_whitespace().any(|s| s == family));
                at(field, named.then_some(()).ok_or(missing.into()))?;
            }
            let rib = named(p, "bgp-rib", "name", TABLES[i])?;
            if text(rib, "bgp-rib-state")? != "BGP restart is complete" {
                return Err("loading".into());
            }
            Ok([
                number(rib, "received-prefix-count")?,
                number(rib, "active-prefix-count")?,
            ])
        };
        Ok(Peer {
            endpoints: [
                text(p, "peer-address")?.into(),
                text(p, "local-address")?.into(),
            ],
            id: text(p, "peer-id")?.parse().map_err(|_| BAD)?,
            flaps: number(p, "flap-count")?,
            counts: [counts(0, "inet-flow"), counts(1, "inet6-flow")],
        })
    })
}

#[derive(Debug, PartialEq)]
pub(super) enum Programming {
    Settled,
    QueuedAdd,
    QueuedChange,
    Refused,
}

#[derive(Debug, PartialEq)]
struct Route {
    state: Programming,
    term: String,
    police_mbps: Option<u8>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Selector {
    pub host: IpAddr,
    pub protocol: Option<u8>,
    pub port: Option<u16>,
}

impl Selector {
    pub fn family(self) -> usize {
        usize::from(self.host.is_ipv6())
    }

    // The request always has a protocol and a single destination port.
    fn covers(self, request: Self) -> bool {
        self.host == request.host
            && (self.protocol.is_none() || self.protocol == request.protocol)
            && (self.port.is_none() || self.port == request.port)
    }
}

type Routes = BTreeMap<Selector, Route>;

// Only the exact spelling qualified on this build is meaningful. An unfamiliar
// selector could conceal the expected path, so it cannot prove a gap.
fn selector(s: &str, family: usize) -> Check<Selector> {
    let (host, rest) = s.split_once(",*").ok_or(BAD)?;
    let addr = if family == 1 {
        host.strip_suffix("/128").ok_or(BAD)?
    } else {
        host
    };
    let ip: IpAddr = addr.parse().map_err(|_| BAD)?;
    require(ip.is_ipv6() == (family == 1) && ip.to_string() == addr)?;
    let (protocol, port) = terms(rest, family)?;
    Ok(Selector {
        host: ip,
        protocol,
        port,
    })
}

// The part of a match after the source, in the spellings that were captured.
pub(super) fn terms(rest: &str, family: usize) -> Check<(Option<u8>, Option<u16>)> {
    let (proto, port) = match rest.split_once(",dstport=") {
        Some((proto, raw)) => {
            let port = raw.parse::<u16>().map_err(|_| BAD)?;
            require(port > 0 && raw == port.to_string())?;
            (proto, Some(port))
        }
        None => (rest, None),
    };
    let protocol = match proto {
        "" if port.is_none() => None,
        ",proto=1" if family == 0 && port.is_none() => Some(1),
        ",proto=58" if family == 1 && port.is_none() => Some(58),
        ",proto=6" => Some(6),
        ",proto=17" => Some(17),
        _ => return Err(BAD.into()),
    };
    Ok((protocol, port))
}

/// Whether one path is from the speaker. The gateway identifies the transport
/// peer. Its BGP identifier can be a different address, including on an IPv6
/// FlowSpec path.
pub(super) fn from_peer(path: Tag<'_>, peer: IpAddr, id: Ipv4Addr) -> Check<bool> {
    Ok(text(path, "gateway")?.parse() == Ok(peer) && text(path, "peer-id")?.parse() == Ok(id))
}

fn route(rt: Tag<'_>, peer: IpAddr, peer_id: Ipv4Addr) -> Check<Route> {
    let path = child(rt, "rt-entry")?;
    require(number(rt, "rt-entry-count")? == 1 && text(path, "protocol-name")? == "BGP")?;
    if !from_peer(path, peer, peer_id)? {
        return Err("ambiguous_origin".into());
    }
    let communities = child(path, "communities")?;
    require(communities.children().filter(Node::is_element).count() == 1)?;
    // These are the captured shipped rates, not a general Junos rounding rule.
    let (police_mbps, action) = match text(communities, "extended-community")? {
        "traffic-rate:0:0" => (None, "discard,count"),
        "traffic-rate:0:125000" => (Some(1), "rate-limit 1000kbps,count"),
        "traffic-rate:0:625000" => (Some(5), "rate-limit 5000kbps,count"),
        "traffic-rate:0:1250000" => (Some(10), "rate-limit 10000kbps,count"),
        _ => return Err(BAD.into()),
    };
    Ok(Route {
        state: programming(rt, path, kernel_line(rt)?, action)?,
        term: text(rt, "rt-prefix-length")?.into(),
        police_mbps,
    })
}

/// What the kernel table holds for a route.
pub(super) fn kernel_line<'a>(rt: Tag<'a>) -> Check<Option<&'a str>> {
    let tsi = rt.children().filter(|n| n.has_tag_name("tsi"));
    require(
        tsi.clone()
            .all(|n| n.children().count() <= 1 && n.children().all(|c| c.is_text())),
    )?;
    // A route that is advertised again carries another block about that. Only
    // the block about the kernel table says what is programmed.
    let mut lines = tsi
        .filter_map(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with("Page "));
    let line = lines.next();
    at("tsi", require(lines.next().is_none()))?;
    Ok(line)
}

pub(super) fn programming(
    rt: Tag<'_>,
    path: Tag<'_>,
    krt: Option<&str>,
    action: &str,
) -> Check<Programming> {
    let term = text(rt, "rt-prefix-length")?;
    let active = path
        .children()
        .filter(|n| n.has_tag_name("current-active"))
        .count();
    if text(path, "rt-entry-state")?.starts_with("Hidden ") {
        require(
            active == 0
                && krt.is_none()
                && text(path, "hidden-reason")? == "Rejected by import policy",
        )?;
        Ok(Programming::Refused)
    } else {
        require(
            active == 1
                && text(path, "rt-entry-state")? == "Active Ext SendNhToPFE"
                && text(path, "bgp-rt-flag")? == "Accepted"
                && !path.children().any(|n| n.has_tag_name("hidden-reason")),
        )?;
        match krt {
            Some("KRT queued (pending) add") => Ok(Programming::QueuedAdd),
            Some("KRT queued (pending) change") => Ok(Programming::QueuedChange),
            Some(line)
                if line.strip_prefix("KRT in dfwd;\nAction(s): ") == Some(action)
                    && term
                        .strip_prefix("term:")
                        .is_some_and(|t| t.parse::<u32>().is_ok()) =>
            {
                Ok(Programming::Settled)
            }
            _ => Err("inconsistent_programming".into()),
        }
    }
}

fn routes(
    wire: &Reply,
    family: usize,
    [total, active]: [usize; 2],
    hidden: bool,
    peer: IpAddr,
    peer_id: Ipv4Addr,
) -> Check<Routes> {
    reply(wire, ROUTING, "route-information", |n| {
        let mut result = Routes::new();
        if total == 0
            && n.children().all(|c| {
                c.is_comment() || c.is_text() && c.text().unwrap_or_default().trim().is_empty()
            })
        {
            return Ok(result);
        }
        let t = one(n.children().filter(Node::is_element))?;
        require(
            t.has_tag_name("route-table")
                && text(t, "table-name")? == TABLES[family]
                && number(t, "destination-count")? == total
                && number(t, "total-route-count")? == total
                && number(t, "active-route-count")? == active
                && number(t, "holddown-route-count")? == 0
                && number(t, "hidden-route-count")? == total - active,
        )?;
        for rt in t.children().filter(|c| c.has_tag_name("rt")) {
            let key = selector(text(rt, "rt-destination")?, family)?;
            require(result.insert(key, route(rt, peer, peer_id)?).is_none())?;
        }
        require(result.len() == if hidden { total - active } else { total })?;
        Ok(result)
    })
}

#[derive(Debug, Default, PartialEq)]
struct Filter {
    counters: BTreeSet<Selector>,
    policers: BTreeMap<Selector, u8>,
}
type Entries = Option<Filter>;
fn filter(wire: &Reply, family: usize, targeted: bool) -> Check<Entries> {
    reply(wire, FILTER, "firewall-information", |n| {
        let mut result = None;
        for item in n.children().filter(Node::is_element) {
            require(item.has_tag_name("filter-information"))?;
            if text(item, "filter-name")? != FILTERS[family] {
                require(!targeted)?;
                continue;
            }
            require(result.is_none())?;
            let mut entries = Filter::default();
            for c in item
                .children()
                .filter(|n| n.is_element() && !n.has_tag_name("filter-name"))
            {
                if c.has_tag_name("counter") {
                    require(
                        entries
                            .counters
                            .insert(selector(text(c, "counter-name")?, family)?),
                    )?;
                } else {
                    require(c.has_tag_name("policer"))?;
                    let (rate, name) = text(c, "policer-name")?.split_once('_').ok_or(BAD)?;
                    let mbps = match rate {
                        "1M" => 1,
                        "5M" => 5,
                        "10M" => 10,
                        _ => return Err(BAD.into()),
                    };
                    require(
                        entries
                            .policers
                            .insert(selector(name, family)?, mbps)
                            .is_none(),
                    )?;
                }
            }
            result = Some(entries);
        }
        Ok(result)
    })
}

#[derive(Debug, PartialEq)]
struct Family {
    paths: Routes,
    entries: Entries,
}
#[derive(Debug, PartialEq)]
pub struct Snapshot([Check<Family>; 2]);

pub(super) fn sample(data: &[Reply], guard: &Epoch, cfg: &Config) -> Snapshot {
    Snapshot(std::array::from_fn(|i| {
        let counts = guard.counts[i];
        reply(&data[0], ROUTING, "instance-information", |root| {
            let master = named(root, "instance-core", "instance-name", "master")?;
            let rib = named(master, "instance-rib", "irib-name", TABLES[i])?;
            let [total, active] = counts;
            require(
                total <= 4096
                    && active <= total
                    && number(rib, "irib-route-count")? == total
                    && number(rib, "irib-active-count")? == active
                    && number(rib, "irib-holddown-count")? == 0
                    && number(rib, "irib-hidden-count")? == total - active,
            )
        })?;
        let start = 2 + 3 * i;
        let paths = routes(&data[start], i, counts, false, cfg.peer, guard.peer.id)?;
        let hidden = routes(&data[start + 1], i, counts, true, cfg.peer, guard.peer.id)?;
        require(
            paths
                .iter()
                .filter(|(_, p)| p.state == Programming::Refused)
                .eq(hidden.iter()),
        )?;
        let entries = filter(&data[1], i, false)?;
        require(entries == filter(&data[start + 2], i, true)?)?;
        // Reconcile the entire table before excluding even one unrelated key.
        if let Some(filter) = &entries {
            require(
                filter.counters.iter().all(|k| paths.contains_key(k))
                    && filter.policers.keys().all(|k| filter.counters.contains(k)),
            )?;
        }
        for (key, route) in &paths {
            let present = entries.as_ref().is_some_and(|f| f.counters.contains(key));
            let policer = entries.as_ref().and_then(|f| f.policers.get(key)).copied();
            // The shipped ICMP playbook only qualified protocol-only discard.
            if matches!(key.protocol, Some(1 | 58)) {
                require(route.police_mbps.is_none() && policer.is_none())?;
            }
            match route.state {
                Programming::Settled => require(present && policer == route.police_mbps)?,
                Programming::Refused => require(!present)?,
                // The filter can still hold the old action at this same key.
                Programming::QueuedAdd | Programming::QueuedChange => (),
            }
        }
        Ok(Family { paths, entries })
    }))
}

impl Snapshot {
    pub(super) fn lookup(&self, key: Selector) -> (State, &'static str) {
        let f = match &self.0[key.family()] {
            Ok(f) => f,
            Err(fault) => return (State::Unknown, fault.code),
        };
        // Only two less-specific forms are admitted. Neither term numbers nor
        // counter order establish which action a packet would encounter first.
        for protocol in [None, key.protocol] {
            let wider = Selector {
                protocol,
                port: None,
                ..key
            };
            if f.paths
                .get(&wider)
                .is_some_and(|r| r.state != Programming::Refused)
            {
                return (State::Unknown, "possibly_shadowed");
            }
        }
        match f.paths.get(&key) {
            None => (State::Missing, "absent_from_rib"),
            Some(r) if r.police_mbps.is_some() => (State::Unknown, "different_action"),
            Some(r) => match r.state {
                Programming::Settled => (State::Installed, "dfwd_and_filter"),
                Programming::QueuedAdd | Programming::QueuedChange => (State::Pending, "queued"),
                Programming::Refused => (State::Refused, "import_policy"),
            },
        }
    }

    pub(super) fn skipped(
        &self,
        family: usize,
        requests: &[Option<Selector>],
    ) -> Check<[usize; 2]> {
        let table = self.0[family].as_ref().map_err(|e| *e)?;
        let mut counts = [0, 0];
        for (key, route) in &table.paths {
            if !requests
                .iter()
                .flatten()
                .any(|request| key.covers(*request))
            {
                counts[usize::from(route.police_mbps.is_some())] += 1;
            }
        }
        Ok(counts)
    }
}

async fn guard(s: &mut Session, cfg: &Config) -> Check<Epoch> {
    let clock = s.read("<get-system-uptime-information/>").await?;
    let peer = s.read("<get-bgp-neighbor-information/>").await?;
    epoch(&clock, &peer, cfg)
}

pub async fn observe(s: &mut Session, cfg: &Config) -> Check<Snapshot> {
    if authorize(&s.read(RIGHTS).await?, JUNOS).is_err() {
        eprintln!(
            "Warning: login may have more than read access or lacks the qualified restrictions."
        );
        return Err("unverified_permissions".into());
    }
    version(&s.read(SOFTWARE).await?)?;
    let initial = guard(s, cfg).await?;
    let mut previous = None;
    for _ in 0..2 {
        let mut data = Vec::with_capacity(READS.len());
        for op in READS {
            data.push(s.read(op).await?);
        }
        let current = sample(&data, &initial, cfg);
        if guard(s, cfg).await? != initial || previous.as_ref().is_some_and(|p| p != &current) {
            return Err("observation_changed".into());
        }
        previous = Some(current);
    }
    previous.ok_or(BAD.into())
}

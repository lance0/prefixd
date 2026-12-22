use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use roxmltree::Node;

use super::netconf::{BASE, JUNOS, Reply, Session, reply};
use super::{Check, Config, State};

const ROUTING: &str = "http://xml.juniper.net/junos/25.4R0/junos-routing";
const FILTER: &str = "http://xml.juniper.net/junos/25.4R0/junos-filter";
const BAD: &str = "incomplete_evidence";
const TABLES: [&str; 2] = ["inetflow.0", "inet6flow.0"];
const FILTERS: [&str; 2] = ["__flowspec_default_inet__", "__flowspec_default_inet6__"];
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

type Tag<'a> = Node<'a, 'a>;
fn require(ok: bool) -> Check<()> {
    ok.then_some(()).ok_or(BAD)
}
fn one<T>(mut items: impl Iterator<Item = T>) -> Check<T> {
    let item = items.next().ok_or(BAD)?;
    require(items.next().is_none())?;
    Ok(item)
}
fn child<'a>(n: Tag<'a>, name: &str) -> Check<Tag<'a>> {
    one(n.children().filter(|c| c.has_tag_name(name)))
}
fn text<'a>(n: Tag<'a>, name: &str) -> Check<&'a str> {
    let value = one(child(n, name)?.children())?;
    value
        .text()
        .map(str::trim)
        .filter(|s| value.is_text() && !s.is_empty())
        .ok_or(BAD)
}
fn number(n: Tag<'_>, name: &str) -> Check<usize> {
    text(n, name)?.parse().map_err(|_| BAD)
}
fn named<'a>(n: Tag<'a>, tag: &str, field: &str, value: &str) -> Check<Tag<'a>> {
    one(n
        .children()
        .filter(|c| c.has_tag_name(tag) && text(*c, field) == Ok(value)))
}

pub(super) fn authorize(info: &Reply) -> Check<()> {
    reply(info, BASE, "authorization-information", |root| {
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
            return Err("unqualified_build");
        }
        Ok(())
    })
}

#[derive(PartialEq, Debug)]
pub(super) struct Epoch {
    boot: [u64; 3],
    endpoints: [String; 2],
    peer_id: Ipv4Addr,
    flaps: usize,
    counts: [[usize; 2]; 2],
}

pub(super) fn epoch(clock: &Reply, bgp: &Reply, cfg: &Config) -> Check<Epoch> {
    let boot = reply(clock, JUNOS, "system-uptime-information", |n| {
        let stamp = |k| {
            child(child(n, k)?, "date-time")?
                .attribute((JUNOS, "seconds"))
                .ok_or(BAD)?
                .parse()
                .map_err(|_| BAD)
        };
        Ok([
            stamp("system-booted-time")?,
            stamp("protocols-started-time")?,
            stamp("last-configured-time")?,
        ])
    })?;
    reply(bgp, ROUTING, "bgp-information", |root| {
        let address = |s: &str| {
            let (host, port) = s.split_once('+')?;
            port.parse::<std::num::NonZeroU16>().ok()?;
            host.parse::<IpAddr>().ok()
        };
        let p = one(root.children().filter(|n| {
            n.has_tag_name("bgp-peer")
                && text(*n, "peer-address").ok().and_then(address) == Some(cfg.peer)
        }))
        .map_err(|_| "peer_unavailable")?;
        if text(p, "peer-state")? != "Established"
            || address(text(p, "local-address")?) != Some(cfg.local)
            || text(p, "peer-cfg-rti")? != "master"
            || text(p, "peer-fwd-rti")? != "master"
            || text(p, "peer-type")? != "External"
        {
            return Err("peer_unavailable");
        }
        let mut counts = [[0; 2]; 2];
        for (i, family) in ["inet-flow", "inet6-flow"].iter().enumerate() {
            for field in ["nlri-type-session", "peer-end-of-rib-received"] {
                require(text(p, field)?.split_whitespace().any(|s| s == *family))?;
            }
            let rib = named(p, "bgp-rib", "name", TABLES[i])?;
            require(text(rib, "bgp-rib-state")? == "BGP restart is complete")?;
            counts[i] = [
                number(rib, "received-prefix-count")?,
                number(rib, "active-prefix-count")?,
            ];
        }
        Ok(Epoch {
            boot,
            endpoints: [
                text(p, "peer-address")?.into(),
                text(p, "local-address")?.into(),
            ],
            peer_id: text(p, "peer-id")?.parse().map_err(|_| BAD)?,
            flaps: number(p, "flap-count")?,
            counts,
        })
    })
}

#[derive(Debug, PartialEq)]
struct Route {
    state: State,
    term: String,
}
type Routes = BTreeMap<String, Route>;

// Only the exact spelling qualified on this build is meaningful. An unfamiliar
// selector could conceal the expected path, so it cannot prove a gap.
fn selector(s: &str, family: usize) -> Check<String> {
    let (host, port) = s.split_once(",*,proto=17,dstport=").ok_or(BAD)?;
    let ip: IpAddr = host
        .strip_suffix("/128")
        .unwrap_or(host)
        .parse()
        .map_err(|_| BAD)?;
    let port = port.parse::<u16>().map_err(|_| BAD)?;
    let suffix = if family == 1 { "/128" } else { "" };
    require(
        port > 0
            && ip.is_ipv6() == (family == 1)
            && s == format!("{ip}{suffix},*,proto=17,dstport={port}"),
    )?;
    Ok(s.to_owned())
}

fn route(rt: Tag<'_>, peer: IpAddr, peer_id: Ipv4Addr) -> Check<Route> {
    let path = child(rt, "rt-entry")?;
    require(number(rt, "rt-entry-count")? == 1 && text(path, "protocol-name")? == "BGP")?;
    // The gateway identifies the transport peer. Its BGP identifier can
    // be a different address, including on an IPv6 FlowSpec path.
    if text(path, "gateway")?.parse() != Ok(peer) || text(path, "peer-id")?.parse() != Ok(peer_id) {
        return Err("ambiguous_origin");
    }
    let communities = child(path, "communities")?;
    require(
        communities.children().filter(Node::is_element).count() == 1
            && text(communities, "extended-community")? == "traffic-rate:0:0",
    )?;
    let term = text(rt, "rt-prefix-length")?;
    let tsi = rt.children().filter(|n| n.has_tag_name("tsi"));
    require(
        tsi.clone()
            .all(|n| n.children().count() <= 1 && n.children().all(|c| c.is_text())),
    )?;
    let mut programming = tsi
        .filter_map(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let krt = programming.next();
    require(programming.next().is_none())?;
    let active = path
        .children()
        .filter(|n| n.has_tag_name("current-active"))
        .count();
    let state = if text(path, "rt-entry-state")?.starts_with("Hidden ") {
        require(
            active == 0
                && krt.is_none()
                && text(path, "hidden-reason")? == "Rejected by import policy",
        )?;
        State::Refused
    } else {
        require(
            active == 1
                && text(path, "rt-entry-state")? == "Active Ext SendNhToPFE"
                && text(path, "bgp-rt-flag")? == "Accepted"
                && !path.children().any(|n| n.has_tag_name("hidden-reason")),
        )?;
        match krt {
            Some("KRT queued (pending) add" | "KRT queued (pending) change") => State::Pending,
            Some("KRT in dfwd;\nAction(s): discard,count")
                if term
                    .strip_prefix("term:")
                    .is_some_and(|t| t.parse::<u32>().is_ok()) =>
            {
                State::Installed
            }
            _ => State::Unknown,
        }
    };
    Ok(Route {
        state,
        term: term.into(),
    })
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

type Entries = Option<BTreeSet<String>>;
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
            let mut names = BTreeSet::new();
            for c in item
                .children()
                .filter(|n| n.is_element() && !n.has_tag_name("filter-name"))
            {
                require(
                    c.has_tag_name("counter")
                        && names.insert(selector(text(c, "counter-name")?, family)?),
                )?;
            }
            result = Some(names);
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
        let paths = routes(&data[start], i, counts, false, cfg.peer, guard.peer_id)?;
        let hidden = routes(&data[start + 1], i, counts, true, cfg.peer, guard.peer_id)?;
        require(
            paths
                .iter()
                .filter(|(_, p)| p.state == State::Refused)
                .eq(hidden.iter()),
        )?;
        let entries = filter(&data[1], i, false)?;
        require(entries == filter(&data[start + 2], i, true)?)?;
        Ok(Family { paths, entries })
    }))
}

impl Snapshot {
    pub fn lookup(&self, family: usize, key: &str) -> (State, &'static str) {
        let f = match &self.0[family] {
            Ok(f) => f,
            Err(reason) => return (State::Unknown, reason),
        };
        let present = f.entries.as_ref().is_some_and(|set| set.contains(key));
        match f.paths.get(key).map(|r| r.state) {
            Some(State::Installed) if present => (State::Installed, "dfwd_and_filter"),
            Some(State::Pending) => (State::Pending, "queued"),
            Some(State::Refused) if !present => (State::Refused, "import_policy"),
            None if !present => (State::Missing, "absent_from_rib"),
            _ => (State::Unknown, "inconsistent_programming"),
        }
    }
}

async fn guard(s: &mut Session, cfg: &Config) -> Check<Epoch> {
    let clock = s.read("<get-system-uptime-information/>").await?;
    let peer = s.read("<get-bgp-neighbor-information/>").await?;
    epoch(&clock, &peer, cfg)
}

pub async fn observe(s: &mut Session, cfg: &Config) -> Check<Snapshot> {
    if authorize(&s.read("<get-authorization-information/>").await?).is_err() {
        eprintln!(
            "Warning: login may have more than read access or lacks the qualified restrictions."
        );
        return Err("unverified_permissions");
    }
    version(&s.read("<get-software-information/>").await?)?;
    let initial = guard(s, cfg).await?;
    let mut previous = None;
    for _ in 0..2 {
        let mut data = Vec::with_capacity(READS.len());
        for op in READS {
            data.push(s.read(op).await?);
        }
        let current = sample(&data, &initial, cfg);
        if guard(s, cfg).await? != initial || previous.as_ref().is_some_and(|p| p != &current) {
            return Err("observation_changed");
        }
        previous = Some(current);
    }
    previous.ok_or(BAD)
}

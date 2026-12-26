//! What one read says about every FlowSpec entry of a router, for the report.
//! The one-shot check rejects a whole table over one unfamiliar entry; here
//! only the entries that such an entry can hide become unknown.
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;
use prefixd::domain::router_report::{
    JunosVersion, ReadError, ReportRow, RowMatch, RowState, UnclearReason,
};
use roxmltree::Node;

use super::netconf::{ANY_JUNOS, BASE, Reply, reply_in};
use super::observation::{
    FILTERS, Peer, Programming, TABLES, Tag, child, from_peer, kernel_line, named, number, one,
    peer, programming, require, terms, text,
};
use super::{Check, Config, Fault};

const ROUTING: &str = "http://xml.juniper.net/junos/*/junos-routing";
const FILTER: &str = "http://xml.juniper.net/junos/*/junos-filter";

/// Why a read, or one family of it, gave no answer: which request and which
/// element, never a value the router sent.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Failed {
    pub error: ReadError,
    pub request: &'static str,
    pub element: &'static str,
}

impl Failed {
    pub fn new(error: ReadError, request: &'static str) -> Self {
        Self {
            error,
            request,
            element: "",
        }
    }

    pub fn of(request: &'static str) -> impl Fn(Fault) -> Self {
        move |fault| Self {
            error: match (fault.code, fault.element) {
                (_, "route-table-error") => ReadError::TableMissing,
                ("incomplete_read", _) => ReadError::Connect,
                ("size_limit" | "xml_limit", _) => ReadError::Size,
                ("session_down", _) => ReadError::SessionDown,
                ("not_covered", _) => ReadError::NotCovered,
                ("not_negotiated", _) => ReadError::NotNegotiated,
                ("loading", _) => ReadError::Loading,
                ("counts_differ", _) => ReadError::CountsDiffer,
                ("table_missing", _) => ReadError::TableMissing,
                _ => ReadError::Reply,
            },
            request,
            element: fault.element,
        }
    }
}

/// The requests of one read. Each names what it wants: without a name a router
/// returns every neighbor, instance or filter it has.
pub fn requests(peer: IpAddr) -> [String; 7] {
    let neighbor = format!(
        "<get-bgp-neighbor-information><neighbor-address>{peer}</neighbor-address></get-bgp-neighbor-information>"
    );
    let routes = |table: &str| {
        format!(
            "<get-route-information><all/><extensive/><table>{table}</table></get-route-information>"
        )
    };
    let filter = |name: &str| {
        format!(
            "<get-firewall-filter-information><filtername>{name}</filtername></get-firewall-filter-information>"
        )
    };
    [
        neighbor.clone(),
        "<get-instance-information><instance-name>master</instance-name><extensive/></get-instance-information>".into(),
        routes(TABLES[0]),
        filter(FILTERS[0]),
        routes(TABLES[1]),
        filter(FILTERS[1]),
        neighbor,
    ]
}

/// Names of `requests`, for failures.
pub const NAMES: [&str; 7] = [
    "get-bgp-neighbor-information",
    "get-instance-information",
    "get-route-information inetflow.0",
    "get-firewall-filter-information inet",
    "get-route-information inet6flow.0",
    "get-firewall-filter-information inet6",
    "second get-bgp-neighbor-information",
];

pub fn junos_version(info: &Reply) -> Check<JunosVersion> {
    reply_in(info, [ANY_JUNOS, BASE], "software-information", |n| {
        let version = JunosVersion::try_from(text(n, "junos-version")?.to_owned());
        version.map_err(|_| Fault {
            code: "unusable_version",
            element: "junos-version",
        })
    })
}

pub type Rows = Result<Vec<ReportRow>, Failed>;

/// Both families, each judged alone.
pub fn families(replies: &[Reply], cfg: &Config) -> Result<[Rows; 2], Failed> {
    let session =
        |i: usize| peer(&replies[i], [ANY_JUNOS, ROUTING], cfg).map_err(Failed::of(NAMES[i]));
    let before = session(0)?;
    if session(6)? != before {
        return Err(Failed::new(ReadError::Changed, NAMES[6]));
    }
    Ok([0, 1].map(|family| rows(family, &before, replies, cfg.peer)))
}

struct Counts {
    total: usize,
    active: usize,
    hidden: usize,
}

fn rows(family: usize, session: &Peer, replies: &[Reply], speaker: IpAddr) -> Rows {
    let from_speaker = session.counts[family].map_err(Failed::of(NAMES[0]))?;
    let counts = instance(&replies[1], family).map_err(Failed::of(NAMES[1]))?;
    let (routes, filter) = (2 + 2 * family, 3 + 2 * family);
    let entries = entries(&replies[filter], family).map_err(Failed::of(NAMES[filter]))?;
    let origin = (speaker, session.id);
    let (rows, names) = table(
        &replies[routes],
        family,
        &counts,
        from_speaker,
        origin,
        &entries,
    )
    .map_err(Failed::of(NAMES[routes]))?;
    // An entry without its route still acts on traffic, so the rule that it
    // belonged to must not be called absent.
    if !entries.counters.is_subset(&names) {
        return Err(Failed::new(ReadError::CountsDiffer, NAMES[filter]));
    }
    Ok(rows)
}

fn same(ok: bool) -> Check<()> {
    ok.then_some(()).ok_or("counts_differ".into())
}

fn instance(wire: &Reply, family: usize) -> Check<Counts> {
    reply_in(wire, [ANY_JUNOS, ROUTING], "instance-information", |root| {
        let master = named(root, "instance-core", "instance-name", "master")?;
        let rib = named(master, "instance-rib", "irib-name", TABLES[family])
            .map_err(|_| "table_missing")?;
        same(number(rib, "irib-holddown-count")? == 0)?;
        Ok(Counts {
            total: number(rib, "irib-route-count")?,
            active: number(rib, "irib-active-count")?,
            hidden: number(rib, "irib-hidden-count")?,
        })
    })
}

/// Entries of the dynamic filter, under the names that the routes also have.
struct Entries {
    counters: BTreeSet<String>,
    limits: BTreeMap<String, String>,
}

fn entries(wire: &Reply, family: usize) -> Check<Entries> {
    reply_in(wire, [ANY_JUNOS, FILTER], "firewall-information", |root| {
        let mut entries = Entries {
            counters: BTreeSet::new(),
            limits: BTreeMap::new(),
        };
        let mut filters = root.children().filter(Node::is_element);
        let Some(filter) = filters.next() else {
            return Ok(entries);
        };
        require(
            filters.next().is_none()
                && filter.tag_name().name() == "filter-information"
                && text(filter, "filter-name")? == FILTERS[family],
        )?;
        for entry in filter.children().filter(Node::is_element) {
            match entry.tag_name().name() {
                "filter-name" => {}
                "counter" => {
                    let name = text(entry, "counter-name")?;
                    require(entries.counters.insert(name.into()))?;
                }
                "policer" => {
                    let (limit, name) = text(entry, "policer-name")?
                        .split_once('_')
                        .ok_or("incomplete_evidence")?;
                    require(entries.limits.insert(name.into(), limit.into()).is_none())?;
                }
                _ => require(false)?,
            }
        }
        require(
            entries
                .limits
                .keys()
                .all(|name| entries.counters.contains(name)),
        )?;
        Ok(entries)
    })
}

fn table(
    wire: &Reply,
    family: usize,
    counts: &Counts,
    from_speaker: [usize; 2],
    (speaker, id): (IpAddr, Ipv4Addr),
    entries: &Entries,
) -> Check<(Vec<ReportRow>, BTreeSet<String>)> {
    reply_in(wire, [ANY_JUNOS, ROUTING], "route-information", |root| {
        let (mut rows, mut names) = (Vec::new(), BTreeSet::new());
        if !root.children().any(|n| n.is_element()) {
            same(counts.total == 0 && from_speaker == [0, 0])?;
            return Ok((rows, names));
        }
        let table = one(root.children().filter(Node::is_element))?;
        require(
            table.tag_name().name() == "route-table"
                && text(table, "table-name")? == TABLES[family],
        )?;
        let (mut paths, mut active, mut hidden) = (0, 0, 0);
        let mut seen = [0, 0];
        for rt in table.children().filter(|n| n.has_tag_name("rt")) {
            for path in rt.children().filter(|n| n.has_tag_name("rt-entry")) {
                let is_active = path.children().any(|n| n.has_tag_name("current-active"));
                let is_hidden = text(path, "rt-entry-state")?.starts_with("Hidden ");
                let ours = from_peer(path, speaker, id) == Ok(true);
                paths += 1;
                active += usize::from(is_active);
                hidden += usize::from(is_hidden);
                seen[0] += usize::from(ours);
                seen[1] += usize::from(ours && is_active);
            }
            let name = text(rt, "rt-destination")?;
            same(names.insert(name.to_owned()))?;
            let (dst, matches) = entry(name, family)?;
            let mut rate = None;
            let judged = match &matches {
                Some(_) => judge(rt, name, (speaker, id), entries, &mut rate),
                None => Err(UnclearReason::Match),
            };
            rows.push(ReportRow {
                dst,
                matches,
                rate,
                state: judged.unwrap_or(RowState::Unclear),
                reason: judged.err(),
            });
        }
        // Every count must agree with what was read, or a part is missing.
        same(
            [paths, active, hidden] == [counts.total, counts.active, counts.hidden]
                && seen == from_speaker
                && number(table, "destination-count")? == rows.len()
                && number(table, "total-route-count")? == paths
                && number(table, "active-route-count")? == active
                && number(table, "hidden-route-count")? == hidden
                && number(table, "holddown-route-count")? == 0,
        )?;
        Ok((rows, names))
    })
}

// A destination that cannot be read could be any, so it fails the family. The
// rest of a match may be unreadable: that hides only what the destination covers.
fn entry(name: &str, family: usize) -> Check<(IpNet, Option<RowMatch>)> {
    const BAD: Fault = Fault {
        code: "incomplete_evidence",
        element: "rt-destination",
    };
    let (dst, rest) = name.split_once(',').ok_or(BAD)?;
    let (address, length) = match dst.split_once('/') {
        Some((address, length)) => (address, length.parse().map_err(|_| BAD)?),
        None if family == 0 => (dst, 32),
        None => return Err(BAD),
    };
    // Junos can leave out the last zero octets of an IPv4 network.
    let missing = 4_usize.saturating_sub(address.split('.').count());
    let address = match family {
        0 if dst.contains('/') => address.to_owned() + &".0".repeat(missing),
        _ => address.to_owned(),
    };
    let net = IpNet::new(address.parse().map_err(|_| BAD)?, length).map_err(|_| BAD)?;
    if net.addr().is_ipv6() != (family == 1) || net != net.trunc() {
        return Err(BAD);
    }
    let matches = rest
        .strip_prefix('*')
        .and_then(|rest| terms(rest, family).ok())
        .map(|(protocol, port)| RowMatch {
            protocol,
            dst_ports: port.into_iter().collect(),
        });
    Ok((net, matches))
}

/// Rates whose programming text and filter limit were captured.
fn programmed(rate: u64) -> Option<(&'static str, Option<&'static str>)> {
    Some(match rate {
        0 => ("discard", None),
        125_000 => ("rate-limit 1000kbps", Some("1M")),
        625_000 => ("rate-limit 5000kbps", Some("5M")),
        1_250_000 => ("rate-limit 10000kbps", Some("10M")),
        _ => return None,
    })
}

fn judge(
    rt: Tag<'_>,
    name: &str,
    (speaker, id): (IpAddr, Ipv4Addr),
    entries: &Entries,
    rate: &mut Option<u64>,
) -> Result<RowState, UnclearReason> {
    let path = child(rt, "rt-entry").map_err(|_| UnclearReason::SecondPath)?;
    if number(rt, "rt-entry-count") != Ok(1) {
        return Err(UnclearReason::SecondPath);
    }
    if from_peer(path, speaker, id) != Ok(true) {
        return Err(UnclearReason::OtherPeer);
    }
    let read = only_rate(path).ok_or(UnclearReason::Action)?;
    *rate = Some(read);
    let (action, limit) = programmed(read).ok_or(UnclearReason::Action)?;
    let line = kernel_line(rt).map_err(|_| UnclearReason::Route)?;
    // Junos Evolved leaves out the counter.
    let line = line.map(|l| l.strip_suffix(",count").unwrap_or(l));
    let state = programming(rt, path, line, action).map_err(|_| UnclearReason::Route)?;
    let listed = entries.counters.contains(name);
    let limited = entries.limits.get(name).map(String::as_str);
    match state {
        Programming::QueuedAdd | Programming::QueuedChange => Ok(RowState::Adding),
        Programming::Refused if !listed => Ok(RowState::Refused),
        Programming::Settled if !listed => Err(UnclearReason::NoFilterEntry),
        Programming::Settled if limited == limit => Ok(RowState::Installed),
        _ => Err(UnclearReason::FilterDiffers),
    }
}

// Bytes per second of the only community. The AS number in it is informative
// (RFC 8955, section 7.1).
fn only_rate(path: Tag<'_>) -> Option<u64> {
    let communities = child(path, "communities").ok()?;
    let community = one(communities.children().filter(Node::is_element)).ok()?;
    let (asn, rate) = text(communities, "extended-community")
        .ok()
        .filter(|_| community.has_tag_name("extended-community"))?
        .strip_prefix("traffic-rate:")?
        .split_once(':')?;
    asn.parse::<u32>().ok()?;
    rate.parse().ok()
}

#[cfg(test)]
#[path = "table_tests.rs"]
pub mod tests;

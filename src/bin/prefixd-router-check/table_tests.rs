use prefixd::domain::router_report::{
    ReadError::{self, *},
    RowState::{self, *},
    UnclearReason::{self, *},
};

use super::super::netconf::Reply;
use super::super::tests::{config, fixture};
use super::*;

/// One accepted and one refused rule in each family, in request order.
pub fn read() -> [Reply; 7] {
    [
        "peer", "rib", "routes4", "filter4", "routes6", "filter6", "peer",
    ]
    .map(fixture)
}

fn mixed() -> [Reply; 7] {
    [
        "mixed-peer",
        "mixed-rib",
        "mixed-routes4",
        "mixed-filter4",
        "mixed-routes6",
        "mixed-filter6",
        "mixed-peer",
    ]
    .map(fixture)
}

fn edit(replies: &mut [Reply], index: usize, from: &str, to: &str) {
    let xml = &mut replies[index].bytes;
    assert!(xml.contains(from), "{index}: {from}");
    *xml = xml.replacen(from, to, 1);
}

fn both(replies: &[Reply]) -> [Rows; 2] {
    families(replies, &config()).unwrap()
}

type Short = (String, Option<u8>, Vec<u16>, Option<u64>, RowState);

fn short(rows: &Rows) -> Vec<Short> {
    let row = |r: &ReportRow| {
        let m = r.matches.clone().unwrap();
        (r.dst.to_string(), m.protocol, m.dst_ports, r.rate, r.state)
    };
    rows.as_ref().unwrap().iter().map(row).collect()
}

const HIT: &str = "203.0.113.31/32";

/// State and reason of the accepted IPv4 rule, after proving that IPv6 is as
/// before.
fn hit(replies: &[Reply]) -> (RowState, Option<UnclearReason>) {
    let [ipv4, ipv6] = both(replies);
    assert_eq!(short(&ipv6)[0].4, Installed);
    let rows = ipv4.unwrap();
    let row = rows.iter().find(|r| r.dst.to_string() == HIT).unwrap();
    (row.state, row.reason)
}

fn family_error(replies: &[Reply]) -> ReadError {
    let [ipv4, ipv6] = both(replies);
    assert_eq!(short(&ipv6)[0].4, Installed);
    ipv4.unwrap_err().error
}

#[test]
fn accepted_and_refused_rules_in_both_families() {
    let rule = |dst: &str, state| (dst.to_owned(), Some(17), vec![9001], Some(0), state);
    let [ipv4, ipv6] = both(&read());
    assert_eq!(
        short(&ipv4),
        [rule("192.0.2.77/32", Refused), rule(HIT, Installed)]
    );
    assert_eq!(
        short(&ipv6),
        [
            rule("2001:db8:113::31/128", Installed),
            rule("2001:db8:bad::77/128", Refused)
        ]
    );
}

#[test]
fn every_compared_kind_beside_overlapping_ones() {
    let [ipv4, ipv6] = both(&mixed());
    let kinds = |rows: &Rows| {
        let mut kinds: Vec<_> = short(rows)
            .into_iter()
            .map(|(_, protocol, ports, rate, state)| {
                assert_eq!(state, Installed);
                (protocol, ports.len(), rate.unwrap())
            })
            .collect();
        kinds.sort_unstable();
        kinds
    };
    for (rows, icmp) in [(ipv4, 1), (ipv6, 58)] {
        let mut expected = [
            (None, 0, 125_000),
            (Some(icmp), 0, 0),
            (Some(6), 0, 1_250_000),
            (Some(6), 1, 1_250_000),
            (Some(17), 0, 625_000),
            (Some(17), 1, 0),
            (Some(17), 1, 625_000),
        ];
        expected.sort_unstable();
        assert_eq!(kinds(&rows), expected);
    }
}

const NO_ADVERTISEMENT: &str = "count</tsi>\n        <tsi/>";
const ADVERTISED: &str = "count</tsi>\n        <tsi>Page 0 idx 1, (group EXAMPLE type External) Type 1 val 0x1 (adv_entry)\n   Advertised metrics:</tsi>";

#[test]
fn a_rule_that_is_advertised_again_stays_readable() {
    let mut replies = read();
    edit(&mut replies, 2, NO_ADVERTISEMENT, ADVERTISED);
    assert_eq!(hit(&replies), (Installed, None));
}

#[test]
fn accepted_variants_of_one_entry() {
    for (from, to) in [
        // Junos Evolved leaves out the counter.
        ("discard,count", "discard"),
        // The AS number in the community is informative.
        ("traffic-rate:0:0", "traffic-rate:64500:0"),
    ] {
        let mut replies = read();
        replies[2].bytes = replies[2].bytes.replace(from, to);
        assert_eq!(hit(&replies), (Installed, None), "{to}");
    }
    for queued in ["add", "change"] {
        let mut replies = read();
        let line = format!("KRT queued (pending) {queued}");
        edit(
            &mut replies,
            2,
            "KRT in dfwd;\nAction(s): discard,count",
            &line,
        );
        assert_eq!(hit(&replies), (Adding, None));
    }
}

#[test]
fn an_entry_that_does_not_fully_agree_is_unclear() {
    let community = "<extended-community>traffic-rate:0:0</extended-community>";
    let active = "Active Ext SendNhToPFE";
    let accepted = "<current-active/>";
    for (from, to, reason) in [
        (
            NO_ADVERTISEMENT,
            "count</tsi><tsi>KRT in dfwd;\nAction(s): discard,count</tsi>",
            Route,
        ),
        (
            NO_ADVERTISEMENT,
            "count</tsi><tsi>Something else</tsi>",
            Route,
        ),
        ("discard,count", "accept,count", Route),
        ("term:2", "term:N/A", Route),
        (active, "Active Ext Changed", Route),
        ("<bgp-rt-flag>Accepted", "<bgp-rt-flag>Stale", Route),
        ("<rt-entry-count>1", "<rt-entry-count>2", SecondPath),
    ] {
        let mut replies = read();
        // The refused rule comes first and has some of the same elements.
        let at = replies[2].bytes.find("<rt-destination>203").unwrap();
        let mut tail = replies[2].bytes.split_off(at);
        assert!(tail.contains(from), "{from}");
        tail = tail.replacen(from, to, 1);
        replies[2].bytes += &tail;
        assert_eq!(hit(&replies), (Unclear, Some(reason)), "{to}");
    }
    for to in [
        format!("{community}<extended-community>redirect:64500:1</extended-community>"),
        format!("{community}<community>64500:1</community>"),
        "<extended-community>traffic-rate:0:625001</extended-community>".into(),
        "<extended-community>traffic-rate:0:x</extended-community>".into(),
        "<extended-community>redirect:64500:1</extended-community>".into(),
        String::new(),
    ] {
        let mut replies = read();
        let at = replies[2].bytes.find(accepted).unwrap();
        let mut tail = replies[2].bytes.split_off(at);
        tail = tail.replacen(community, &to, 1);
        replies[2].bytes += &tail;
        assert_eq!(hit(&replies), (Unclear, Some(Action)), "{to}");
    }
}

#[test]
fn a_rule_missing_from_the_filter_is_not_installed() {
    let mut replies = read();
    replies[3] = fixture("empty-filter4");
    assert_eq!(hit(&replies), (Unclear, Some(NoFilterEntry)));
    // The same as Junos Evolved answers, with its own namespaces.
    for reply in &mut replies {
        reply.bytes = reply
            .bytes
            .replace("25.4R1.12", "25.2R1.8-EVO")
            .replace("25.4R0/junos-filter", "25.2R1.8-EVO/junos-filter")
            .replace("25.4R0", "25.2R0");
    }
    assert_eq!(hit(&replies), (Unclear, Some(NoFilterEntry)));
}

#[test]
fn a_filter_limit_must_match_the_community() {
    let limited = |rows: Rows| {
        let rows = rows.unwrap();
        let row = rows.iter().find(|r| {
            r.dst.to_string() == HIT && r.matches.as_ref().is_some_and(|m| m.dst_ports == [9002])
        });
        let row = row.unwrap();
        (row.state, row.reason)
    };
    let policer = "5M_203.0.113.31,*,proto=17,dstport=9002";
    let mut replies = mixed();
    assert_eq!(limited(both(&replies)[0].clone()), (Installed, None));
    edit(&mut replies, 3, policer, &policer.replace("5M", "1M"));
    assert_eq!(
        limited(both(&replies)[0].clone()),
        (Unclear, Some(FilterDiffers))
    );
    let xml = &mut replies[3].bytes;
    let name = xml.find("1M_203.0.113.31,").unwrap();
    let start = xml[..name].rfind("<policer>").unwrap();
    let end = name + xml[name..].find("</policer>").unwrap() + "</policer>".len();
    xml.replace_range(start..end, "");
    assert_eq!(
        limited(both(&replies)[0].clone()),
        (Unclear, Some(FilterDiffers))
    );
}

#[test]
fn another_source_of_the_same_entry_is_unclear() {
    // A second path from another neighbor.
    let mut replies = read();
    let xml = &replies[2].bytes;
    let start = xml.rfind("<rt-entry>").unwrap();
    let end = xml.rfind("</rt-entry>").unwrap() + "</rt-entry>".len();
    let second = xml[start..end]
        .replace("198.51.100.10", "198.51.100.11")
        .replace("<current-active/>", "");
    replies[2].bytes.insert_str(end, &second);
    edit(
        &mut replies,
        2,
        "<total-route-count>2",
        "<total-route-count>3",
    );
    edit(
        &mut replies,
        1,
        "<irib-route-count>2",
        "<irib-route-count>3",
    );
    assert_eq!(hit(&replies), (Unclear, Some(SecondPath)));

    // The only path is from another neighbor.
    let mut replies = read();
    let at = replies[2].bytes.find("<current-active/>").unwrap();
    let other = replies[2].bytes.split_off(at);
    replies[2].bytes += &other.replace("198.51.100.10", "198.51.100.11");
    for index in [0, 6] {
        edit(
            &mut replies,
            index,
            "<received-prefix-count>2",
            "<received-prefix-count>1",
        );
        edit(
            &mut replies,
            index,
            "<active-prefix-count>1",
            "<active-prefix-count>0",
        );
    }
    assert_eq!(hit(&replies), (Unclear, Some(OtherPeer)));
}

#[test]
fn only_a_bgp_route_can_be_from_the_speaker() {
    let bgp = "<protocol-name>BGP</protocol-name>";
    for other in ["", "<protocol-name>Static</protocol-name>"] {
        let mut replies = read();
        let at = replies[2].bytes.find("<current-active/>").unwrap();
        let mut path = replies[2].bytes.split_off(at);
        assert!(path.contains(bgp));
        path = path.replacen(bgp, other, 1);
        replies[2].bytes += &path;
        assert_eq!(hit(&replies), (Unclear, Some(OtherPeer)), "{other}");
    }
}

#[test]
fn an_unreadable_match_keeps_its_destination() {
    for rest in [
        "*,proto=17,dstport>=9001",
        "*,proto=17,dstport=9001,=9002",
        "*,proto=17,srcport=53",
        "192.0.2.0/24,proto=17",
        "*,proto=47",
    ] {
        let mut replies = read();
        for index in [2, 3] {
            let name = "203.0.113.31,*,proto=17,dstport=9001";
            let new = format!("203.0.113.31,{}", rest.replace('>', "&gt;"));
            edit(&mut replies, index, name, &new);
        }
        let rows = both(&replies)[0].clone().unwrap();
        let row = rows.iter().find(|r| r.dst.to_string() == HIT).unwrap();
        assert_eq!((&row.matches, row.rate), (&None, None), "{rest}");
        assert_eq!((row.state, row.reason), (Unclear, Some(Match)));
    }
}

#[test]
fn an_unreadable_destination_fails_the_family() {
    for name in [
        "*,*,proto=17",
        "203.0.113.31",
        "203.0.113.31/33,*",
        "203.0.113.31/24,*",
        "203.0.113,*",
        "2001:db8::1/128,*",
        "host,*",
    ] {
        let mut replies = read();
        for index in [2, 3] {
            edit(
                &mut replies,
                index,
                "203.0.113.31,*,proto=17,dstport=9001",
                name,
            );
        }
        assert_eq!(family_error(&replies), ReadError::Reply, "{name}");
    }
    let read = |name: &str| entry(name, 0).unwrap().0.to_string();
    assert_eq!(read("203.0.113/24,*"), "203.0.113.0/24");
    assert_eq!(read("203.0.113.0/24,*"), "203.0.113.0/24");
    assert_eq!(read("10/8,*,proto=6"), "10.0.0.0/8");
}

#[test]
fn a_family_whose_counts_differ_is_unknown() {
    for (index, from, to) in [
        (1, "<irib-route-count>2", "<irib-route-count>3"),
        (1, "<irib-active-count>1", "<irib-active-count>0"),
        (1, "<irib-hidden-count>1", "<irib-hidden-count>0"),
        (1, "<irib-holddown-count>0", "<irib-holddown-count>1"),
        (2, "<destination-count>2", "<destination-count>3"),
        (2, "<total-route-count>2", "<total-route-count>3"),
        (2, "<active-route-count>1", "<active-route-count>2"),
        (2, "<hidden-route-count>1", "<hidden-route-count>0"),
        (2, "<holddown-route-count>0", "<holddown-route-count>1"),
        // A filter entry without its route.
        (3, "203.0.113.31,", "203.0.113.99,"),
    ] {
        let mut replies = read();
        edit(&mut replies, index, from, to);
        assert_eq!(family_error(&replies), CountsDiffer, "{to}");
    }
    let mut replies = read();
    for index in [0, 6] {
        edit(
            &mut replies,
            index,
            "<received-prefix-count>2",
            "<received-prefix-count>3",
        );
    }
    assert_eq!(family_error(&replies), CountsDiffer);
    // An empty table is no answer while the counts name routes.
    let mut replies = read();
    replies[2] = fixture("empty-routes4");
    assert_eq!(family_error(&replies), CountsDiffer);
}

#[test]
fn no_rules_is_an_answer_only_with_zero_counts() {
    let empty = || {
        [
            "empty-peer",
            "empty-rib",
            "empty-routes4",
            "empty-filter4",
            "empty-routes4",
            "empty-filter4",
            "empty-peer",
        ]
        .map(fixture)
    };
    assert_eq!(both(&empty()), [Ok(vec![]), Ok(vec![])]);
    for count in ["irib-route-count", "irib-active-count", "irib-hidden-count"] {
        let mut replies = empty();
        edit(
            &mut replies,
            1,
            &format!("<{count}>0"),
            &format!("<{count}>1"),
        );
        let [ipv4, ipv6] = both(&replies);
        assert_eq!(ipv4.unwrap_err().error, CountsDiffer, "{count}");
        assert_eq!(ipv6, Ok(vec![]));
    }
}

#[test]
fn only_the_exact_main_instance_counts() {
    let mut replies = read();
    let other = "<instance-core><instance-name>master2</instance-name></instance-core>";
    edit(
        &mut replies,
        1,
        "<instance-core>",
        &format!("{other}<instance-core>"),
    );
    assert_eq!(hit(&replies), (Installed, None));
    edit(
        &mut replies,
        1,
        "<instance-name>master<",
        "<instance-name>master3<",
    );
    for family in both(&replies) {
        assert_eq!(family.unwrap_err().error, ReadError::Reply);
    }
}

#[test]
fn failures_of_one_family() {
    let mut replies = read();
    edit(&mut replies, 1, "inetflow.0", "other.0");
    assert_eq!(family_error(&replies), TableMissing);
    let mut replies = read();
    let error = "<route-table-error><message>no such table</message></route-table-error>";
    let start = replies[2].bytes.find("<route-table>").unwrap();
    let end = replies[2].bytes.find("</route-information>").unwrap();
    replies[2].bytes.replace_range(start..end, error);
    assert_eq!(family_error(&replies), TableMissing);
    let mut replies = read();
    replies[2] = fixture("denied");
    let failed = both(&replies)[0].clone().unwrap_err();
    assert_eq!(failed.error, ReadError::Reply);
    assert_eq!((failed.request, failed.element), (NAMES[2], "rpc-error"));
    for (element, error) in [
        ("nlri-type-session", NotNegotiated),
        ("peer-end-of-rib-received", Loading),
    ] {
        let mut replies = read();
        for index in [0, 6] {
            let list = format!("<{element}>inet-unicast inet6-unicast inet-flow ");
            let without = format!("<{element}>inet-unicast inet6-unicast ");
            edit(&mut replies, index, &list, &without);
        }
        assert_eq!(family_error(&replies), error);
    }
}

#[test]
fn failures_of_the_whole_read() {
    let error = |replies: &[Reply]| families(replies, &config()).unwrap_err().error;
    let mut replies = read();
    replies[0] = fixture("down");
    replies[6] = fixture("down");
    assert_eq!(error(&replies), SessionDown);
    for (from, to) in [
        ("<flap-count>0", "<flap-count>1"),
        ("198.51.100.10+179", "198.51.100.10+180"),
        ("<active-prefix-count>1", "<active-prefix-count>2"),
    ] {
        let mut replies = read();
        edit(&mut replies, 6, from, to);
        assert_eq!(error(&replies), Changed, "{to}");
    }
    for (from, to) in [
        ("<peer-type>External", "<peer-type>Internal"),
        ("<peer-cfg-rti>master", "<peer-cfg-rti>other"),
        (
            "<local-address>198.51.100.9+",
            "<local-address>198.51.100.8+",
        ),
    ] {
        let mut replies = read();
        edit(&mut replies, 0, from, to);
        assert_eq!(error(&replies), NotCovered, "{to}");
    }
}

#[test]
fn only_a_plain_version_is_taken() {
    let read = |version: &str| {
        let mut info = fixture("software");
        info.bytes = info.bytes.replace(
            "<junos-version>25.4R1.12",
            &format!("<junos-version>{version}"),
        );
        junos_version(&info)
    };
    assert_eq!(read("25.2R1.8-EVO").unwrap().to_string(), "25.2R1.8-EVO");
    let long = "1".repeat(49);
    for bad in ["25.4&lt;b&gt;", "25.4\n1", "25.4 1", &long] {
        let fault = read(bad).unwrap_err();
        assert_eq!(fault.element, "junos-version", "{bad}");
    }
    // The version inside a namespace follows the same pattern.
    let mut replies = super::tests::read();
    replies[2].bytes = replies[2].bytes.replace("25.4R0", "25.4/R0");
    assert_eq!(family_error(&replies), ReadError::Reply);
}

#[test]
fn each_request_names_what_it_wants() {
    let requests = requests("198.51.100.10".parse().unwrap());
    let names = [
        "<neighbor-address>198.51.100.10<",
        "<instance-name>master<",
        "<table>inetflow.0<",
        "<filtername>__flowspec_default_inet__<",
        "<table>inet6flow.0<",
        "<filtername>__flowspec_default_inet6__<",
        "<neighbor-address>198.51.100.10<",
    ];
    for (request, name) in requests.iter().zip(names) {
        assert!(request.contains(name), "{request}");
    }
}

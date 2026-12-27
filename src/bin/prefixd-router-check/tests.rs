use super::netconf::{JUNOS, Reply, frame};
use super::observation::{authorize, epoch, sample, version};
use super::*;

// Trimmed NETCONF replies from the Junos qualification runs. Standalone
// replays use message-id 1. No credentials or unrelated filter data.
pub fn fixture(name: &str) -> Reply {
    let bytes = std::fs::read_to_string(format!("tests/fixtures/junos/{name}.xml")).unwrap();
    Reply { bytes, id: 1 }
}

/// The check stops at the key: the address in the settings is never tried.
#[tokio::test]
async fn one_check_refuses_a_key_that_others_can_open() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, content: String| {
        let path = dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        path
    };
    let key = write("key", String::new());
    let config = serde_json::json!({
        "router": "192.0.2.1", "peer": "198.51.100.10", "local": "198.51.100.9",
        "user": "observer", "key": key, "known_hosts": "/pins",
        "profile": "vjunos-router-25.4R1.12",
    });
    let rules = r#"[{"dst_prefix":"203.0.113.31/32","protocol":17,"dst_ports":[9001],"action_type":"discard"}]"#;
    let config = write("router.json", config.to_string());
    let rules = write("rules.json", rules.into());
    for mode in [0o644, 0o640] {
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
        let args = Args {
            config: Some(config.clone()),
            rules: Some(rules.clone()),
            json: false,
            watch: false,
            config_dir: None,
            out_dir: None,
        };
        assert_eq!(check(args).await.unwrap_err().code, netconf::OPEN_KEY);
    }
}

pub fn config() -> Config {
    serde_json::from_str(r#"{"router":"192.0.2.1","peer":"198.51.100.10","local":"198.51.100.9","user":"observer","key":"/key","known_hosts":"/pins","profile":"vjunos-router-25.4R1.12"}"#).unwrap()
}

#[test]
fn live_deadlines_apply_at_read_and_completion() {
    let start = "2026-12-22T10:00:00Z".parse::<jiff::Timestamp>().unwrap();
    let list = LiveRules {
        schema: router_rules::Schema::V1,
        pop: "iad1".into(),
        listed_at: start,
        rules: vec![router_rules::LiveRule {
            mitigation_id: uuid::Uuid::from_u128(1),
            expires_at: start + Duration::from_secs(3),
            expected: Expected::Unsupported,
        }],
    };
    assert!(list.validate(start - Duration::from_secs(1)).is_err());
    assert!(list.check_time(start + Duration::from_secs(3)).is_ok());
    assert!(list.check_time(start + Duration::from_secs(29)).is_ok());
    assert!(list.check_time(start + Duration::from_secs(30)).is_err());
}

#[test]
fn expiry_masks_only_its_own_verdict_including_a_missing_path() {
    let start = "2026-12-22T10:00:00Z".parse::<Timestamp>().unwrap();
    let keys = [udp("203.0.113.31", 9100), hit(), udp("192.0.2.77", 9001)];
    let list = LiveRules {
        schema: router_rules::Schema::V1,
        pop: "iad1".into(),
        listed_at: start,
        rules: keys
            .iter()
            .enumerate()
            .map(|(i, k)| router_rules::LiveRule {
                mitigation_id: uuid::Uuid::from_u128(i as u128 + 1),
                expires_at: start + Duration::from_secs(3 + i as u64),
                expected: Expected::UdpDiscard {
                    host: k.host,
                    port: k.port.unwrap().try_into().unwrap(),
                },
            })
            .collect(),
    };
    let result = Ok(get("peer", &pair()));
    let requests = keys.map(Some);
    let at = |seconds| {
        verdicts(
            &requests,
            Some(&list),
            &result,
            start + Duration::from_secs(seconds),
        )
    };
    assert_eq!(at(0).0[0].state, State::Missing);
    let mut rows = Vec::new();
    let code = exit_code(report(
        &requests,
        Some(&list),
        &result,
        [start, start + Duration::from_secs(3)],
        |r| rows = r,
    ));
    assert_eq!(code, ExitCode::from(2));
    assert_eq!((rows[0].state, rows[0].reason), (State::Unknown, "expired"));
    assert_eq!(rows[1].state, State::Installed);
    assert_eq!(rows[2].state, State::Refused);
    let (rows, code) = at(5);
    assert_eq!(code, ExitCode::from(2));
    assert_eq!(rows.len(), 3);
    for (row, rule) in rows.iter().zip(&list.rules) {
        assert_eq!(row.mitigation_id, Some(rule.mitigation_id));
        assert_eq!((row.state, row.reason), (State::Unknown, "expired"));
    }
}

#[test]
fn a_list_that_goes_stale_during_observation_emits_nothing() {
    let start = "2026-12-22T10:00:00Z".parse::<Timestamp>().unwrap();
    let list = LiveRules {
        schema: router_rules::Schema::V1,
        pop: "iad1".into(),
        listed_at: start,
        rules: vec![router_rules::LiveRule {
            mitigation_id: uuid::Uuid::from_u128(1),
            expires_at: start + Duration::from_secs(60),
            expected: Expected::UdpDiscard {
                host: hit().host,
                port: 9001.try_into().unwrap(),
            },
        }],
    };
    let before = start + Duration::from_secs(29);
    list.validate(before).unwrap();
    let mut output = Vec::new();
    let snapshot = get("peer", &pair());
    assert_eq!(snapshot.lookup(hit()).0, State::Installed);
    let code = exit_code(report(
        &[Some(hit())],
        Some(&list),
        &Ok(snapshot),
        [before, start + Duration::from_secs(30)],
        |rows| serde_json::to_writer(&mut output, &rows).unwrap(),
    ));
    assert_eq!(code, ExitCode::from(3));
    assert!(output.is_empty());
}

fn pair() -> [Reply; 8] {
    [
        "rib", "firewall", "routes4", "hidden4", "filter4", "routes6", "hidden6", "filter6",
    ]
    .map(fixture)
}

fn get(peer: &str, data: &[Reply]) -> observation::Snapshot {
    let cfg = config();
    let guard = epoch(&fixture("uptime"), &fixture(peer), &cfg).unwrap();
    sample(data, &guard, &cfg)
}

fn udp(host: &str, port: u16) -> observation::Selector {
    observation::Selector {
        host: host.parse().unwrap(),
        protocol: Some(17),
        port: Some(port),
    }
}

fn hit() -> observation::Selector {
    udp("203.0.113.31", 9001)
}

fn change_id(reply: &mut Reply) {
    reply.bytes = reply.bytes.replace(
        "<peer-id>198.51.100.10</peer-id>",
        "<peer-id>192.0.2.42</peer-id>",
    );
}

#[test]
fn distinct_router_id_identifies_active_and_hidden_paths() {
    let mut peer = fixture("peer");
    let mut data = pair();
    change_id(&mut peer);
    for index in [2, 3, 5, 6] {
        change_id(&mut data[index]);
    }
    let guard = epoch(&fixture("uptime"), &peer, &config()).unwrap();
    let s = sample(&data, &guard, &config());
    assert_eq!(s.lookup(hit()).0, State::Installed);
    assert_eq!(s.lookup(udp("2001:db8:bad::77", 9001)).0, State::Refused);
    assert_ne!(
        guard,
        epoch(&fixture("uptime"), &fixture("peer"), &config()).unwrap()
    );
}

#[test]
fn matching_router_id_does_not_excuse_another_gateway() {
    let mut data = pair();
    data[2].bytes = data[2]
        .bytes
        .replace("<gateway>198.51.100.10", "<gateway>198.51.100.11");
    assert_eq!(get("peer", &data).lookup(hit()).0, State::Unknown);
}

#[test]
fn matching_gateway_does_not_excuse_another_router_id() {
    let mut data = pair();
    change_id(&mut data[2]);
    assert_eq!(get("peer", &data).lookup(hit()).0, State::Unknown);
}

#[test]
fn both_families_distinguish_install_from_import_refusal() {
    let s = get("peer", &pair());
    for (host, refused) in [
        ("203.0.113.31", "192.0.2.77"),
        ("2001:db8:113::31", "2001:db8:bad::77"),
    ] {
        assert_eq!(s.lookup(udp(host, 9001)).0, State::Installed);
        assert_eq!(s.lookup(udp(refused, 9001)).0, State::Refused);
    }
}

#[test]
fn same_destination_other_port_is_not_a_match() {
    let s = get("peer", &pair());
    assert_eq!(s.lookup(udp("203.0.113.31", 9100)).0, State::Missing);
}

fn mixed() -> [Reply; 8] {
    [
        "rib", "firewall", "routes4", "hidden4", "filter4", "routes6", "hidden6", "filter6",
    ]
    .map(|name| fixture(&format!("mixed-{name}")))
}

fn change(data: &mut [Reply], indices: &[usize], from: &str, to: &str) {
    for &i in indices {
        assert!(data[i].bytes.contains(from), "{i}: {from}");
        // The instance and full firewall replies also contain IPv6. Only
        // mutate the IPv4 portion, so each case checks family isolation.
        let end = match i {
            0 => data[i]
                .bytes
                .find("inet6flow.0")
                .unwrap_or(data[i].bytes.len()),
            1 => data[i]
                .bytes
                .find("__flowspec_default_inet6__")
                .unwrap_or(data[i].bytes.len()),
            _ => data[i].bytes.len(),
        };
        let edited = data[i].bytes[..end].replace(from, to);
        data[i].bytes.replace_range(..end, &edited);
    }
}

#[test]
fn mixed_disjoint_rules_and_skip_counts() {
    let snapshot = get("mixed-peer", &mixed());
    for host in ["203.0.113.31", "2001:db8:113::31"] {
        let key = udp(host, 9001);
        let other = udp(host, 9002);
        assert_eq!(snapshot.lookup(key).0, State::Installed);
        assert_eq!(snapshot.lookup(other), (State::Unknown, "different_action"));
        assert_eq!(snapshot.lookup(udp(host, 9100)).0, State::Missing);
        assert_eq!(
            snapshot.skipped(key.family(), &[Some(key), Some(key)]),
            Ok([1, 5])
        );
        assert_eq!(
            snapshot.skipped(key.family(), &[Some(key), Some(other)]),
            Ok([1, 4])
        );
    }
    // A TCP-only rule does not cover UDP. A portless UDP or host rule does.
    for host in ["203.0.113.35", "2001:db8:113::35"] {
        assert_eq!(snapshot.lookup(udp(host, 9001)).0, State::Missing);
    }
    for host in [
        "203.0.113.32",
        "203.0.113.33",
        "2001:db8:113::32",
        "2001:db8:113::33",
    ] {
        assert_eq!(snapshot.lookup(udp(host, 9001)).0, State::Unknown);
    }
}

#[test]
fn mixed_overlap_blocks_even_an_exact_hit_in_either_order() {
    for from in ["203.0.113.32,*", "203.0.113.33,*"] {
        for order in ["term:1", "term:9"] {
            let mut ordered = mixed();
            change(&mut ordered, &[1, 2, 4], from, "203.0.113.31,*");
            change(
                &mut ordered,
                &[2],
                if from.contains(".32") {
                    "term:5"
                } else {
                    "term:6"
                },
                order,
            );
            let s = get("mixed-peer", &ordered);
            assert_eq!(s.lookup(hit()), (State::Unknown, "possibly_shadowed"));
            assert_eq!(s.skipped(0, &[Some(hit())]), Ok([1, 4]));
            assert_eq!(s.lookup(udp("203.0.113.99", 9001)).0, State::Missing);
        }
    }
}

#[test]
fn unqualified_icmp_neighbors_make_udp_unknown() {
    for (host, proto, wrong, routes, filter) in [
        ("203.0.113.31", 1, 58, 2, 4),
        ("2001:db8:113::31", 58, 1, 5, 7),
    ] {
        let request = udp(host, 9001);
        let from = format!(",proto={proto}<");
        // Change every view together: disagreement between RPCs must not
        // be the reason these unqualified selectors are rejected.
        for replacement in [
            format!("proto={wrong}"),
            format!("proto={proto},dstport=9001"),
            format!("proto={proto},type=8"),
            format!("proto={proto},code=0"),
        ] {
            let mut data = mixed();
            for index in [1, routes, filter] {
                assert!(data[index].bytes.contains(&from));
                data[index].bytes = data[index]
                    .bytes
                    .replace(&from, &format!(",{replacement}<"));
            }
            assert_eq!(
                get("mixed-peer", &data).lookup(request).0,
                State::Unknown,
                "{replacement}"
            );
        }
        // A matching counter and policer for another host still don't
        // qualify ICMP policing. Start with the portless TCP police path.
        let mut data = mixed();
        for index in [1, routes, filter] {
            data[index].bytes = data[index]
                .bytes
                .replace(",proto=6<", &format!(",proto={proto}<"));
        }
        assert_eq!(get("mixed-peer", &data).lookup(request).0, State::Unknown);
    }
}

#[test]
fn mixed_inventory_must_reconcile_before_skipping() {
    for (indices, from, to) in [
        (&[0][..], "irib-route-count>7", "irib-route-count>6"),
        (&[2], "total-route-count>7", "total-route-count>6"),
        (&[3], "active-route-count>7", "active-route-count>6"),
        (&[2], "9002", "9001"),
        (&[1, 2, 4], "203.0.113.32,*", "203.0.113.0/24,*"),
        (&[1, 2, 4], "dstport=9002", "srcport=9002"),
        (&[1, 2, 4], "dstport=9002", "dstport=9002,..."),
        (&[1, 2, 4], "203.0.113.33,*", "unreadable"),
        (&[1, 4], "5M_203.0.113.31", "1M_203.0.113.31"),
        (
            &[1, 4],
            "5M_203.0.113.31,*,proto=17,dstport=9002",
            "5M_203.0.113.31,*,proto=17,dstport=9001",
        ),
        (&[1, 4], "5M_203.0.113.32,*", "5M_203.0.113.99,*"),
        (&[4], "10M_", "1M_"),
        (&[2], "rate-limit 5000kbps,count", "accept,count"),
        (
            &[2],
            "rate-limit 10000kbps,count",
            "rate-limit 1000kbps,count",
        ),
        (&[2], "traffic-rate:0:625000", "traffic-rate:0:625001"),
        (&[2], "192.0.2.42", "192.0.2.43"),
    ] {
        let mut data = mixed();
        change(&mut data, indices, from, to);
        let s = get("mixed-peer", &data);
        assert_eq!(s.lookup(hit()).0, State::Unknown, "{from} → {to}");
        assert_eq!(s.lookup(udp("203.0.113.99", 9001)).0, State::Unknown);
        assert!(s.skipped(0, &[Some(hit())]).is_err());
        assert_eq!(s.lookup(udp("2001:db8:113::31", 9001)).0, State::Installed);
    }
}

#[test]
fn mixed_missing_or_duplicate_policer_is_not_disjoint_evidence() {
    for copies in [0, 2] {
        let mut data = mixed();
        for index in [1, 4] {
            let xml = &mut data[index].bytes;
            let start = xml.find("<policer>").unwrap();
            let end = xml.find("</policer>").unwrap() + "</policer>".len();
            let replacement = xml[start..end].repeat(copies);
            xml.replace_range(start..end, &replacement);
        }
        assert_eq!(get("mixed-peer", &data).lookup(hit()).0, State::Unknown);
    }
}

#[test]
fn mixed_skipped_keys_actions_and_queues_still_participate_in_stability() {
    let mut data = mixed();
    let first = get("mixed-peer", &data);
    change(&mut data, &[1, 2, 4], "9002", "9003");
    let moved = get("mixed-peer", &data);
    assert_eq!(moved.lookup(hit()).0, State::Installed);
    assert_ne!(first, moved);
    change(
        &mut data,
        &[2],
        "KRT in dfwd;\nAction(s): rate-limit 5000kbps,count",
        "KRT queued (pending) change",
    );
    let pending = get("mixed-peer", &data);
    assert_eq!(pending.lookup(hit()).0, State::Installed);
    assert_ne!(moved, pending);
    change(
        &mut data,
        &[2],
        "traffic-rate:0:625000",
        "traffic-rate:0:125000",
    );
    let replaced = get("mixed-peer", &data);
    assert_eq!(replaced.lookup(hit()).0, State::Installed);
    assert_ne!(pending, replaced);
    change(
        &mut data,
        &[2],
        "queued (pending) change",
        "queued (pending) add",
    );
    assert_ne!(replaced, get("mixed-peer", &data));
}

#[test]
fn mixed_import_refusal_requires_complete_hidden_subset() {
    let mut data = pair();
    let active = data[2].bytes.find("KRT in dfwd").unwrap();
    let rate = data[2].bytes[active..].find("traffic-rate:0:0").unwrap() + active;
    data[2].bytes.replace_range(
        rate..rate + "traffic-rate:0:0".len(),
        "traffic-rate:0:125000",
    );
    change(
        &mut data,
        &[2],
        "discard,count",
        "rate-limit 1000kbps,count",
    );
    for index in [1, 4] {
        let xml = &mut data[index].bytes;
        let end = xml.find("</filter-information>").unwrap();
        xml.insert_str(end,"<policer><policer-name>1M_203.0.113.31,*,proto=17,dstport=9001</policer-name></policer>");
    }
    let refused = udp("192.0.2.77", 9001);
    assert_eq!(get("peer", &data).lookup(refused).0, State::Refused);
    data[3] = fixture("empty-routes4");
    assert_eq!(get("peer", &data).lookup(refused).0, State::Unknown);
}

fn empty() -> [Reply; 8] {
    [
        "empty-rib",
        "empty-filter4",
        "empty-routes4",
        "empty-routes4",
        "empty-filter4",
        "empty-routes4",
        "empty-routes4",
        "empty-filter4",
    ]
    .map(fixture)
}

#[test]
fn named_zero_requires_successful_reads() {
    let mut data = empty();
    assert_eq!(get("empty-peer", &data).lookup(hit()).0, State::Missing);
    for i in 0..5 {
        data[i] = fixture("denied");
        assert_eq!(
            get("empty-peer", &data).lookup(hit()).0,
            State::Unknown,
            "denied index {i}"
        );
        data = empty();
    }
    data[0].bytes = data[0].bytes.replace("inetflow.0", "other.0");
    assert_eq!(get("empty-peer", &data).lookup(hit()).0, State::Unknown);
}

fn limit() -> [Reply; 8] {
    let mut data = empty();
    // The first run predates the independent instance RPC. Supply its three
    // known active entries using the later named-count reply shape.
    for field in ["route", "active"] {
        data[0].bytes = data[0].bytes.replacen(
            &format!("irib-{field}-count>0"),
            &format!("irib-{field}-count>3"),
            1,
        );
    }
    data[1] = fixture("limit-filter");
    data[2] = fixture("limit");
    data[3] = fixture("limit-hidden");
    data[4] = fixture("limit-filter");
    data
}

#[test]
fn three_of_five_and_queued_active_paths() {
    let mut data = limit();
    let s = get("limit-peer", &data);
    for last in 61..=65 {
        assert_eq!(
            s.lookup(udp(&format!("203.0.113.{last}"), 9001)).0,
            if last <= 63 {
                State::Installed
            } else {
                State::Missing
            }
        );
    }
    data[2] = fixture("queued");
    let key = udp("203.0.113.61", 9001);
    // Even a matching term from an older installation cannot overrule KRT.
    assert_eq!(get("limit-peer", &data).lookup(key).0, State::Pending);
    // An old term without a corresponding route cannot be attributed.
    data[1] = fixture("queued-filter");
    data[4] = fixture("queued-filter");
    assert_eq!(get("limit-peer", &data).lookup(key).0, State::Unknown);
}

#[test]
fn reject_partial_foreign_and_mismatched_evidence() {
    for (index, from, to) in [
        (0, "irib-active-count>1", "irib-active-count>0"),
        (2, "198.51.100.10", "198.51.100.11"),
        (2, "traffic-rate:0:0", "traffic-rate:0:100"),
        (2, "discard,count", "police,count"),
        (2, "term:2", "term:N/A"),
        (2, "rt-entry-count>1", "rt-entry-count>2"),
        (3, "hidden-route-count>1", "hidden-route-count>0"),
        (4, "9001", "9002"),
        (1, "9001", "9002"),
    ] {
        let mut data = pair();
        data[index].bytes = data[index].bytes.replace(from, to);
        assert_eq!(get("peer", &data).lookup(hit()).0, State::Unknown, "{from}");
    }
}

#[test]
fn a_second_programming_block_is_only_about_advertising() {
    let first = "Action(s): discard,count</tsi>\n        <tsi/>";
    for (block, state) in [
        (
            "Page 0 idx 1, (group EXAMPLE type External)",
            State::Installed,
        ),
        ("KRT in dfwd;\nAction(s): discard,count", State::Unknown),
        ("Something else", State::Unknown),
    ] {
        let mut data = pair();
        let both = format!("Action(s): discard,count</tsi>\n        <tsi>{block}</tsi>");
        assert!(data[2].bytes.contains(first));
        data[2].bytes = data[2].bytes.replace(first, &both);
        assert_eq!(get("peer", &data).lookup(hit()).0, state, "{block}");
    }
}

#[test]
fn session_build_and_grant_are_required() {
    assert!(epoch(&fixture("uptime"), &fixture("down"), &config()).is_err());
    let mut peer = fixture("peer");
    peer.bytes = peer
        .bytes
        .replace("peer-end-of-rib-received", "peer-end-of-rib-sent");
    assert!(epoch(&fixture("uptime"), &peer, &config()).is_err());
    let mut info = fixture("software");
    version(&info).unwrap();
    info.bytes = info
        .bytes
        .replace("<junos-version>25.4R1.12", "<junos-version>26.1");
    assert!(version(&info).is_err());
    let mut auth = fixture("auth");
    authorize(&auth, JUNOS).unwrap();
    auth.bytes = auth.bytes.replace(">view<", ">all<");
    assert!(authorize(&auth, JUNOS).is_err());
}

#[tokio::test]
async fn cutoff_and_resource_limits() {
    let frames = b"<a/>]]>]]>\n<!-- keepalive --><b/>\n]]>]]>";
    let mut reader = tokio::io::BufReader::with_capacity(1, &frames[..]);
    assert_eq!(frame(&mut reader).await.unwrap(), "<a/>");
    assert_eq!(
        frame(&mut reader).await.unwrap(),
        "\n<!-- keepalive --><b/>\n"
    );
    for name in ["cutoff", "mid-cutoff"] {
        let b = std::fs::read(format!("tests/fixtures/junos/{name}.txt")).unwrap();
        assert_eq!(
            frame(&mut b.as_slice()).await,
            Err("incomplete_read".into())
        );
    }
    assert_eq!(
        frame(&mut vec![b'x'; 4 * 1024 * 1024 + 1].as_slice()).await,
        Err("size_limit".into())
    );
    for (tag, n) in [("x", 35), ("rt", 4097), ("policer", 4097)] {
        let body = if tag == "x" {
            format!("{}{}", "<x>".repeat(n), "</x>".repeat(n))
        } else {
            format!("<{tag}/>").repeat(n)
        };
        let mut info = fixture("software");
        info.bytes = info.bytes.replace(
            "</software-information>",
            &format!("{body}</software-information>"),
        );
        // Fail at the offending opening tag even if the server never
        // sends the frame terminator.
        assert_eq!(
            frame(&mut info.bytes.as_bytes()).await,
            Err("xml_limit".into())
        );
    }
    // One XML declaration may come first, after the line break of the last reply.
    let declared = format!(
        "\n<?xml version=\"1.0\"?>{}]]>]]>",
        fixture("software").bytes
    );
    let bytes = frame(&mut declared.as_bytes()).await.unwrap();
    version(&Reply { bytes, id: 1 }).unwrap();
    for bad in ["<a/><?xml version=\"1.0\"?>]]>]]>", "<?other?><a/>]]>]]>"] {
        assert_eq!(
            frame(&mut bad.as_bytes()).await,
            Err("invalid_reply".into())
        );
    }
    let mut info = fixture("software");
    info.bytes
        .insert_str(0, "<!DOCTYPE rpc-reply [<!ENTITY test 'x'>]>");
    assert!(version(&info).is_err());
}

#[test]
fn reject_extra_predicates_and_ssh_expansions() {
    let mut rule:Rule=serde_json::from_str(r#"{"dst_prefix":"203.0.113.31/32","protocol":17,"dst_ports":[9001],"action_type":"discard"}"#).unwrap();
    assert_eq!(rule.selector(), Some(hit()));
    rule.action_type = Some("police".into());
    assert!(rule.selector().is_none());
    rule.action_type = Some("discard".into());
    rule.extra
        .insert("src_ports".into(), serde_json::json!([53]));
    assert!(rule.selector().is_none());
    let mut c = config();
    assert!(c.valid());
    for bad in ["/test/%h", "/known other", "/keys/${HOME}", "-oOther"] {
        c.known_hosts = bad.into();
        assert!(!c.valid());
    }
}

use serde_json::{Value, json};

use super::*;

/// The times of a test: minutes and seconds after 20:00.
fn at(text: &str) -> Timestamp {
    format!("2026-12-26T20:{text}Z").parse().unwrap()
}

fn row(dst: &str, protocol: Option<u8>, port: Option<u16>, rate: u64, state: &str) -> Value {
    json!({
        "dst": dst, "rate": rate, "state": state,
        "match": {"protocol": protocol, "dst_ports": Vec::from_iter(port)},
    })
}

fn hit() -> Value {
    row("203.0.113.31/32", Some(17), Some(9001), 0, "installed")
}

fn report(ipv4: Value) -> Value {
    json!({
        "schema": "prefixd-router-report-v1", "router": "edge-1",
        "local": "198.51.100.9", "peer": "198.51.100.10", "version": "25.4R1.12",
        "started_at": at("10:00"), "finished_at": at("10:02"), "interval_seconds": 32,
        "families": {"ipv4": {"rows": ipv4}, "ipv6": {"error": "counts_differ"}},
    })
}

fn parse(report: &Value) -> Result<RouterReport, &'static str> {
    RouterReport::parse(report.to_string().as_bytes())
}

/// A controller with both of its clocks. It started before every report.
struct Page {
    reports: RouterReports,
    wall: Timestamp,
    mono: Instant,
}

impl Page {
    fn new(wall: Timestamp) -> Self {
        let mono = Instant::now();
        let reports = RouterReports::default().next(Some(vec![]), wall, mono);
        Self {
            reports,
            wall,
            mono,
        }
    }

    fn of(report: &Value) -> Self {
        let mut page = Self::new(at("10:05"));
        page.load(&[("edge-1", report)]);
        page
    }

    fn pass(&mut self, seconds: u64) {
        self.wall += Duration::from_secs(seconds);
        self.mono += Duration::from_secs(seconds);
    }

    fn load(&mut self, files: &[(&str, &Value)]) {
        let file = |(name, report): &(&str, &Value)| {
            ((*name).to_owned(), Some(report.to_string().into_bytes()))
        };
        self.next(Some(files.iter().map(file).collect()));
    }

    fn next(&mut self, files: Option<Vec<(String, Option<Vec<u8>>)>>) {
        self.reports = self.reports.next(files, self.wall, self.mono);
    }

    fn ask(&self, rule: &Rule) -> RouterVerdict {
        let rule = ExportedRule {
            criteria: &rule.criteria,
            action_type: rule.action,
            rate_bps: rule.bps,
            created_at: rule.created,
            first_exported: self.mono - Duration::from_secs(rule.export_age),
            peer: "198.51.100.9".parse().unwrap(),
            session_started: rule.session_age.map(|age| {
                let whole = Duration::from_secs(age.unsigned_abs());
                if age < 0 {
                    self.mono + whole
                } else {
                    self.mono - whole
                }
            }),
        };
        verdict(self.reports.of_peer(rule.peer), &rule, self.wall, self.mono)
    }
}

#[derive(Clone)]
struct Rule {
    criteria: MatchCriteria,
    action: ActionType,
    bps: Option<u64>,
    created: Timestamp,
    export_age: u64,
    session_age: Option<i64>,
}

fn rule(changes: Value) -> Rule {
    let mut criteria = json!({
        "dst_prefix": "203.0.113.31/32", "protocol": 17, "dst_ports": [9001],
    });
    for (field, value) in changes.as_object().unwrap() {
        criteria[field] = value.clone();
    }
    Rule {
        criteria: serde_json::from_value(criteria).unwrap(),
        action: ActionType::Discard,
        bps: None,
        created: at("05:00"),
        export_age: 3600,
        session_age: Some(3600),
    }
}

fn plain() -> Rule {
    rule(json!({}))
}

fn matching() -> RouterVerdict {
    RouterVerdict::Matching
}

use RouterVerdict::{NotChecked, NotSeen, Unknown};
use UnknownReason::*;

#[test]
fn an_entry_speaks_for_its_rule() {
    let ask = |row: Value| Page::of(&report(json!([row]))).ask(&plain());
    let state = |state| row("203.0.113.31/32", Some(17), Some(9001), 0, state);
    assert_eq!(ask(state("installed")), matching());
    assert_eq!(ask(state("adding")), RouterVerdict::Adding);
    assert_eq!(ask(state("refused")), RouterVerdict::Refused);
    let mut unclear = state("unclear");
    assert_eq!(ask(unclear.clone()), Unknown(Entry(UnclearReason::Route)));
    unclear["reason"] = json!("second_path");
    unclear["rate"] = json!(null);
    assert_eq!(ask(unclear), Unknown(Entry(UnclearReason::SecondPath)));
    // The current rate counts, not the one the rule had when it was added.
    for state in ["installed", "adding", "refused"] {
        let old = row("203.0.113.31/32", Some(17), Some(9001), 625_000, state);
        assert_eq!(ask(old), Unknown(OtherRate));
    }
    assert_eq!(
        ask(row("203.0.113.31/32", Some(17), Some(9002), 0, "installed")),
        NotSeen
    );
    let twice = Page::of(&report(json!([hit(), hit()]))).ask(&plain());
    assert_eq!(twice, Unknown(Entry(UnclearReason::SecondPath)));
}

#[test]
fn an_overlap_matters_only_when_it_cannot_be_read() {
    let wide = |state| row("203.0.113.0/24", None, None, 625_000, state);
    let page = Page::of(&report(json!([hit(), wide("installed"), wide("adding")])));
    assert_eq!(page.ask(&plain()), matching());
    let page = Page::of(&report(json!([wide("installed")])));
    assert_eq!(page.ask(&plain()), NotSeen);

    let unread = |dst: &str| json!({"dst": dst, "match": null, "rate": null, "state": "unclear", "reason": "match"});
    for (dst, hides) in [
        ("203.0.113.31/32", true),
        ("203.0.113.0/24", true),
        ("0.0.0.0/0", true),
        ("203.0.113.32/32", false),
        ("198.51.100.0/24", false),
    ] {
        for rows in [json!([unread(dst)]), json!([hit(), unread(dst)])] {
            let verdict = Page::of(&report(rows)).ask(&plain());
            assert_eq!(verdict == Unknown(UnreadEntry), hides, "{dst}: {verdict:?}");
        }
    }
}

/// Such an entry can be about the same packets, whether the rule has its own or not.
#[test]
fn an_overlapping_entry_that_cannot_be_judged_hides_the_rule() {
    let udp = plain();
    let all = rule(json!({"protocol": null, "dst_ports": []}));
    let all_hit = || row("203.0.113.31/32", None, None, 0, "installed");
    let host = "203.0.113.31/32";
    for (rule, own, dst, protocol, port, hides) in [
        (&udp, hit(), "203.0.113.0/24", None, None, true),
        (&udp, hit(), "203.0.113.0/24", Some(17), Some(9001), true),
        (&udp, hit(), host, None, None, true),
        (&udp, hit(), host, Some(17), None, true),
        (&all, all_hit(), host, Some(17), Some(9001), true),
        (&all, all_hit(), host, Some(1), None, true),
        (&udp, hit(), host, Some(17), Some(9002), false),
        (&udp, hit(), host, Some(6), Some(9001), false),
        (&udp, hit(), host, Some(6), None, false),
        (&udp, hit(), "203.0.113.32/32", None, None, false),
    ] {
        let mut other = row(dst, protocol, port, 0, "unclear");
        other["reason"] = json!("action");
        other["rate"] = json!(null);
        for (rows, otherwise) in [(json!([own, other]), matching()), (json!([other]), NotSeen)] {
            let expected = if hides {
                Unknown(UnreadEntry)
            } else {
                otherwise
            };
            let verdict = Page::of(&report(rows)).ask(rule);
            assert_eq!(verdict, expected, "{other}");
        }
    }
}

#[test]
fn a_failed_read_or_family_says_nothing_about_absence() {
    let mut failed = report(json!([]));
    failed["families"] = json!(null);
    failed["error"] = json!("session_down");
    failed["version"] = json!(null);
    failed["interval_seconds"] = json!(330);
    assert_eq!(
        Page::of(&failed).ask(&plain()),
        Unknown(Read(ReadError::SessionDown))
    );
    let ipv6 = rule(json!({"dst_prefix": "2001:db8:113::31/128"}));
    let page = Page::of(&report(json!([hit()])));
    assert_eq!(page.ask(&ipv6), Unknown(Read(ReadError::CountsDiffer)));
    assert_eq!(page.ask(&plain()), matching());
}

#[test]
fn only_the_report_of_this_session_counts() {
    let mut other = report(json!([hit()]));
    other["local"] = json!("198.51.100.8");
    assert_eq!(
        Page::of(&other).ask(&plain()),
        NotChecked(NotCheckedReason::NoReport)
    );
    let mut page = Page::of(&report(json!([hit()])));
    let mut second = report(json!([hit()]));
    second["router"] = json!("edge-2");
    page.load(&[("edge-1", &report(json!([hit()]))), ("edge-2", &second)]);
    assert_eq!(page.ask(&plain()), Unknown(TwoReports));
    // The name inside a report is the name of its file.
    page.load(&[("edge-3", &second)]);
    assert_eq!(page.ask(&plain()), Unknown(UnusableReport));
}

#[test]
fn a_read_counts_only_from_after_the_rule_the_export_and_the_session() {
    let page = Page::of(&report(json!([hit()])));
    let created = |time| Rule {
        created: at(time),
        ..plain()
    };
    assert_eq!(page.ask(&created("09:59")), matching());
    assert_eq!(page.ask(&created("10:00")), Unknown(WaitingForRead));
    // Seen after the export is not enough. The answer can be about a rule that was
    // withdrawn, when the same one is made again.
    let export = |export_age| Rule {
        export_age,
        ..plain()
    };
    let refused = row("203.0.113.31/32", Some(17), Some(9001), 0, "refused");
    let refused = Page::of(&report(json!([refused])));
    assert_eq!(page.ask(&export(6)), matching());
    assert_eq!(refused.ask(&export(6)), RouterVerdict::Refused);
    for age in [5, 1] {
        assert_eq!(page.ask(&export(age)), Unknown(WaitingForRead));
        assert_eq!(refused.ask(&export(age)), Unknown(WaitingForRead));
    }
    let session = |age| Rule {
        session_age: age,
        ..plain()
    };
    assert_eq!(page.ask(&session(Some(6))), matching());
    assert_eq!(page.ask(&session(Some(5))), Unknown(WaitingForRead));
    for unusable in [None, Some(-1)] {
        assert_eq!(page.ask(&session(unusable)), Unknown(SessionAge));
    }
}

#[test]
fn absence_needs_time_for_the_router() {
    let page = Page::of(&report(json!([])));
    assert_eq!(page.ask(&plain()), NotSeen);
    let base = plain();
    for (early, enough) in [
        (
            Rule {
                export_age: 19,
                ..base.clone()
            },
            Rule {
                export_age: 20,
                ..base.clone()
            },
        ),
        (
            Rule {
                session_age: Some(19),
                ..base.clone()
            },
            Rule {
                session_age: Some(20),
                ..base.clone()
            },
        ),
    ] {
        assert_eq!(page.ask(&early), Unknown(WaitingForRead));
        assert_eq!(page.ask(&enough), NotSeen);
    }
}

#[test]
fn a_report_from_the_future_stays_refused() {
    let early = report(json!([hit()]));
    let mut page = Page::new(at("10:01"));
    page.load(&[("edge-1", &early)]);
    assert_eq!(page.ask(&plain()), Unknown(Clock));
    page.pass(10);
    page.load(&[("edge-1", &early)]);
    assert_eq!(page.ask(&plain()), Unknown(Clock));
    let mut next = report(json!([hit()]));
    next["finished_at"] = json!(at("10:03"));
    page.load(&[("edge-1", &next)]);
    assert_eq!(page.ask(&plain()), matching());
}

#[test]
fn a_report_from_before_the_start_does_not_count() {
    let old = report(json!([hit()]));
    let mut page = Page::new(at("10:05"));
    page.reports = RouterReports::default();
    page.load(&[("edge-1", &old)]);
    assert_eq!(page.ask(&plain()), Unknown(WaitingForRead));
    page.pass(5);
    page.load(&[("edge-1", &old)]);
    assert_eq!(page.ask(&plain()), Unknown(WaitingForRead));
    let mut next = report(json!([hit()]));
    next["finished_at"] = json!(at("10:03"));
    page.load(&[("edge-1", &next)]);
    assert_eq!(page.ask(&plain()), matching());
}

#[test]
fn a_report_expires() {
    // Twice the interval of 32 s and 30 s more, from 10:02.
    let mut page = Page::of(&report(json!([hit()])));
    page.pass(91);
    assert_eq!(page.ask(&plain()), matching());
    page.pass(1);
    assert_eq!(page.ask(&plain()), Unknown(Expired));
    // The monotonic clock says so when the other one went back a little.
    let mut late = report(json!([hit()]));
    late["finished_at"] = json!(at("10:05"));
    let mut page = Page::of(&late);
    page.pass(95);
    page.wall -= Duration::from_secs(2);
    assert_eq!(page.ask(&plain()), Unknown(Expired));
    page.mono -= Duration::from_secs(1);
    assert_eq!(page.ask(&plain()), matching());
}

#[test]
fn a_clock_that_was_set_makes_the_report_unknown() {
    let old = report(json!([hit()]));
    let mut next = old.clone();
    next["started_at"] = json!(at("11:12"));
    next["finished_at"] = json!(at("11:14"));
    for seconds in [-60, -3, 3, 60] {
        let mut page = Page::of(&old);
        page.pass(10);
        assert_eq!(page.ask(&plain()), matching());
        let before = page.wall;
        page.wall += SignedDuration::from_secs(seconds);
        assert_eq!(page.ask(&plain()), Unknown(Clock), "{seconds}");
        // Setting it right again does not date the report, whoever noticed the step.
        page.wall = before;
        assert_eq!(page.ask(&plain()), Unknown(Clock), "{seconds}");
        let mut page = Page::of(&old);
        page.wall += SignedDuration::from_secs(seconds);
        page.load(&[("edge-1", &old)]);
        page.wall -= SignedDuration::from_secs(seconds);
        page.load(&[("edge-1", &old)]);
        assert_eq!(page.ask(&plain()), Unknown(Clock), "{seconds}");
        page.pass(70);
        page.load(&[("edge-1", &next)]);
        assert_eq!(page.ask(&plain()), matching(), "{seconds}");
    }
    let mut page = Page::of(&old);
    page.wall += Duration::from_secs(2);
    page.load(&[("edge-1", &old)]);
    assert_eq!(page.ask(&plain()), matching());
}

#[test]
fn a_clock_set_back_before_a_new_report_does_not_date_its_read_later() {
    for (set_back, noticed) in [(3, false), (3, true), (60, true)] {
        let mut page = Page::new(at("10:00"));
        page.pass(6);
        // The read ran from 10:00 to 10:02 and the export was seen at 10:02.
        page.wall -= Duration::from_secs(set_back);
        if noticed {
            page.load(&[]);
            page.pass(set_back);
        }
        page.load(&[("edge-1", &report(json!([hit()])))]);
        let export_age = if noticed { 4 + set_back } else { 4 };
        let new = Rule {
            export_age,
            ..plain()
        };
        assert_eq!(page.ask(&new), Unknown(Clock), "{set_back} {noticed}");
        // A read from after it counts.
        page.pass(set_back + 10);
        let mut later = report(json!([hit()]));
        later["started_at"] = json!(page.wall - Duration::from_secs(4));
        later["finished_at"] = json!(page.wall - Duration::from_secs(2));
        page.load(&[("edge-1", &later)]);
        let new = Rule {
            export_age: export_age + set_back + 10,
            ..plain()
        };
        assert_eq!(page.ask(&new), matching(), "{set_back} {noticed}");
    }
}

#[test]
fn a_small_step_back_does_not_put_a_rule_or_session_before_the_read() {
    let mut quick = report(json!([hit()]));
    quick["started_at"] = json!(at("10:04"));
    quick["finished_at"] = json!(at("10:04"));
    let mut page = Page::of(&quick);
    page.wall -= Duration::from_secs(2);
    let new = Rule {
        created: page.wall,
        export_age: 3,
        ..plain()
    };
    page.pass(3);
    assert_eq!(page.ask(&plain()), matching());
    assert_eq!(page.ask(&new), Unknown(WaitingForRead));
    let session = Rule {
        session_age: Some(3),
        ..plain()
    };
    assert_eq!(page.ask(&session), Unknown(WaitingForRead));
}

#[test]
fn a_clock_set_before_the_report_does_not_make_it_newer() {
    // The clock goes 20 s forward between the export and the read.
    let mut page = Page::new(at("10:00"));
    let new = |created, export_age| Rule {
        created,
        export_age,
        ..plain()
    };
    page.pass(1);
    page.wall += Duration::from_secs(20);
    page.pass(1);
    let mut read = report(json!([]));
    read["started_at"] = json!(at("10:21"));
    read["finished_at"] = json!(at("10:22"));
    page.load(&[("edge-1", &read)]);
    assert_eq!(page.ask(&new(at("10:00"), 2)), Unknown(WaitingForRead));
    page.pass(15);
    read["started_at"] = json!(at("10:36"));
    read["finished_at"] = json!(at("10:37"));
    page.load(&[("edge-1", &read)]);
    assert_eq!(page.ask(&new(at("10:00"), 17)), NotSeen);

    // It goes back and forward again before the next load, with a new rule in between.
    for rows in [json!([hit()]), json!([])] {
        let old = report(rows);
        let mut page = Page::of(&old);
        page.wall -= Duration::from_secs(30);
        page.pass(2);
        let created = page.wall;
        page.wall += Duration::from_secs(30);
        page.pass(3);
        page.load(&[("edge-1", &old)]);
        assert_eq!(page.ask(&new(created, 3)), Unknown(WaitingForRead));
    }
}

/// The session came up after the report was seen, and then the clock went back.
#[test]
fn a_new_session_does_not_inherit_a_report() {
    for rows in [json!([hit()]), json!([])] {
        let mut page = Page::of(&report(rows));
        page.pass(25);
        page.wall = at("10:05");
        let new = Rule {
            session_age: Some(20),
            ..plain()
        };
        assert_eq!(page.ask(&new), Unknown(Clock));
    }
}

#[test]
fn rules_are_compared_by_meaning() {
    let shuffled = Page::of(&report(json!([
        row("203.0.113.31/32", Some(6), Some(443), 625_000, "installed"),
        row("203.0.113.31/32", Some(1), None, 0, "installed"),
        row("203.0.113.31/32", None, None, 1_250_000, "installed"),
    ])));
    let mut tcp = rule(json!({"protocol": 6, "dst_ports": [443, 443]}));
    tcp.action = ActionType::Police;
    tcp.bps = Some(5_000_000);
    assert_eq!(shuffled.ask(&tcp), matching());
    tcp.bps = Some(10_000_000);
    assert_eq!(shuffled.ask(&tcp), Unknown(OtherRate));
    let icmp = rule(json!({"protocol": 1, "dst_ports": []}));
    assert_eq!(shuffled.ask(&icmp), matching());
    let mut all = rule(json!({"protocol": null, "dst_ports": []}));
    all.action = ActionType::Police;
    all.bps = Some(10_000_000);
    assert_eq!(shuffled.ask(&all), matching());
}

#[test]
fn other_kinds_of_rules_are_not_checked() {
    let page = Page::of(&report(json!([hit()])));
    let mut rules: Vec<_> = [
        json!({"dst_prefix": "203.0.113.0/24"}),
        json!({"dst_ports": [9001, 9002]}),
        json!({"dst_ports": [0]}),
        json!({"protocol": 47, "dst_ports": []}),
        json!({"protocol": 58, "dst_ports": []}),
        json!({"protocol": null}),
        json!({"protocol": 1}),
        json!({"src_prefix": "192.0.2.0/24"}),
        json!({"src_ports": [53]}),
        json!({"fragment": "non_first"}),
        json!({"packet_length": {"min": 104, "max": 1500}}),
        json!({"tcp_flags": {"set": ["syn"]}, "protocol": 6}),
    ]
    .map(rule)
    .into();
    rules.push(Rule {
        action: ActionType::Police,
        bps: Some(2_000_000),
        ..plain()
    });
    rules.push(Rule {
        action: ActionType::Blackhole,
        ..plain()
    });
    for rule in rules {
        let verdict = page.ask(&rule);
        assert_eq!(
            verdict,
            NotChecked(NotCheckedReason::RuleKind),
            "{:?}",
            rule.criteria
        );
    }
}

#[test]
fn the_format_takes_nothing_else() {
    let good = report(json!([hit()]));
    let read = parse(&good).unwrap();
    let again = RouterReport::parse(&serde_json::to_vec(&read).unwrap()).unwrap();
    assert_eq!(read, again);
    let long = "1".repeat(49);
    for (field, value) in [
        ("schema", json!("prefixd-router-report-v2")),
        ("extra", json!(1)),
        ("router", json!("Edge")),
        ("router", json!("../edge")),
        ("version", json!("25.4<b>")),
        ("version", json!("25.4\n1")),
        ("version", json!("")),
        ("version", json!(long)),
        ("version", json!(null)),
        ("error", json!("timeout")),
        ("families", json!(null)),
        ("interval_seconds", json!(0)),
        ("interval_seconds", json!(141)),
        ("started_at", json!(at("10:03"))),
        ("local", json!("edge")),
    ] {
        let mut bad = good.clone();
        bad[field] = value.clone();
        assert!(parse(&bad).is_err(), "{field}: {value}");
    }
    // Two failed families are a failed read, which may wait longer.
    let mut failed = good.clone();
    failed["interval_seconds"] = json!(330);
    failed["families"]["ipv4"] = json!({"error": "reply"});
    assert!(parse(&failed).unwrap().failed());
    failed["interval_seconds"] = json!(331);
    assert!(parse(&failed).is_err());
    for bad in [
        row("203.0.113.31/24", None, None, 0, "installed"),
        row("2001:db8::1/128", None, None, 0, "installed"),
        row("203.0.113.31/32", Some(17), Some(0), 0, "installed"),
        row("203.0.113.31/32", Some(17), Some(9001), 0, "active"),
        json!({"dst": "203.0.113.31/32", "match": {"protocol": 17, "dst_ports": [2, 1]}, "rate": 0, "state": "installed"}),
        json!({"dst": "203.0.113.31/32", "match": {"protocol": 17, "dst_ports": [1, 1]}, "rate": 0, "state": "installed"}),
    ] {
        assert!(parse(&report(json!([bad]))).is_err(), "{bad}");
    }
    let mut bytes = good.to_string().into_bytes();
    bytes.resize(MAX_REPORT_BYTES, b' ');
    RouterReport::parse(&bytes).unwrap();
    bytes.push(b' ');
    assert_eq!(RouterReport::parse(&bytes), Err("report too large"));
}

#[test]
fn only_the_measured_version_has_no_label() {
    let tested = |v: &str| JunosVersion::try_from(v.to_owned()).unwrap().is_tested();
    assert!(tested("25.4R1.12"));
    assert!(!tested("25.4R1.1"));
}

#[test]
fn an_unusable_file_is_not_a_missing_reader() {
    let mut page = Page::new(at("10:05"));
    let good = report(json!([hit()])).to_string().into_bytes();
    let mut second = report(json!([hit()]));
    second["router"] = json!("edge-2");
    second["local"] = json!("198.51.100.8");
    let second = second.to_string().into_bytes();
    let half = second[..90].to_vec();
    let file = |name: &str, content: Option<&Vec<u8>>| (name.to_owned(), content.cloned());
    // Two routers, one good report and one that is cut off or cannot be opened.
    for broken in [Some(&half), None] {
        page.next(Some(vec![
            file("edge-1", Some(&good)),
            file("edge-2", broken),
        ]));
        assert!(page.reports.has_unusable_file());
        assert_eq!(page.ask(&plain()), matching());
        page.next(Some(vec![
            file("edge-1", broken),
            file("edge-2", Some(&second)),
        ]));
        assert_eq!(page.ask(&plain()), Unknown(UnusableReport));
    }
    page.next(Some(vec![]));
    assert!(!page.reports.has_unusable_file());
    assert_eq!(page.ask(&plain()), NotChecked(NotCheckedReason::NoReport));
}

/// The same file is back after one pass or two that could not read it.
#[test]
fn an_unusable_pass_does_not_make_a_report_new() {
    let old = report(json!([hit()]));
    let mut next = old.clone();
    next["finished_at"] = json!(at("10:03"));
    let half = old.to_string().into_bytes()[..90].to_vec();
    let edge_1 = |content| Some(vec![("edge-1".to_owned(), content)]);
    for broken in [edge_1(None), edge_1(Some(half)), None] {
        let unusable = |page: &mut Page| {
            page.next(broken.clone());
            assert!(page.reports.has_unusable_file());
            assert_eq!(page.ask(&plain()), Unknown(UnusableReport));
        };
        let mut page = Page::of(&old);
        unusable(&mut page);
        unusable(&mut page);
        page.load(&[("edge-1", &old)]);
        assert_eq!(page.ask(&plain()), matching(), "{broken:?}");

        // There at the start, whether the first pass could read it or not.
        for first_pass_reads in [true, false] {
            let mut page = Page::new(at("10:05"));
            page.reports = RouterReports::default();
            if first_pass_reads {
                page.load(&[("edge-1", &old)]);
            }
            unusable(&mut page);
            page.load(&[("edge-1", &old)]);
            assert_eq!(page.ask(&plain()), Unknown(WaitingForRead), "{broken:?}");
            page.load(&[("edge-1", &next)]);
            assert_eq!(page.ask(&plain()), matching());
        }

        // The clock is wrong during the first unusable pass only.
        let mut page = Page::of(&old);
        page.wall += Duration::from_secs(60);
        unusable(&mut page);
        page.wall -= Duration::from_secs(60);
        unusable(&mut page);
        page.load(&[("edge-1", &old)]);
        assert_eq!(page.ask(&plain()), Unknown(Clock), "{broken:?}");

        // A file that is gone is forgotten.
        let mut page = Page::of(&old);
        unusable(&mut page);
        page.next(Some(vec![]));
        assert_eq!(page.ask(&plain()), NotChecked(NotCheckedReason::NoReport));
        page.load(&[("edge-1", &old)]);
        assert_eq!(page.ask(&plain()), matching());
    }
}

#[test]
fn every_reason_has_its_own_code() {
    use ReadError::*;
    use UnclearReason::*;
    let reads = [
        Key,
        Connect,
        Rights,
        Version,
        SessionDown,
        NotCovered,
        Timeout,
        Size,
        Reply,
        Changed,
        NotNegotiated,
        Loading,
        CountsDiffer,
        TableMissing,
        ClockSetBack,
    ];
    let entries = [
        Match,
        SecondPath,
        OtherPeer,
        Action,
        NoFilterEntry,
        FilterDiffers,
        Route,
    ];
    let own = [
        UnusableReport,
        TwoReports,
        WaitingForRead,
        Clock,
        Expired,
        SessionAge,
        UnreadEntry,
        OtherRate,
    ];
    let unchecked = [NotCheckedReason::NoReport, NotCheckedReason::RuleKind];
    let codes: std::collections::BTreeSet<_> = (own.into_iter())
        .chain(reads.map(Read))
        .chain(entries.map(Entry))
        .map(RouterReason::Unknown)
        .chain(unchecked.map(RouterReason::NotChecked))
        .map(|reason| serde_json::from_value::<String>(json!(reason)).unwrap())
        .collect();
    let words = include_str!("../../frontend/lib/router-words.ts");
    for code in codes.iter().filter(|code| *code != "no_report") {
        assert!(
            words.contains(&format!("\n  {code}: ")),
            "{code} has no words"
        );
    }
    assert_eq!(
        codes.len(),
        own.len() + reads.len() + entries.len() + unchecked.len()
    );
}

use std::{future::Future, os::unix::fs::symlink};

use prefixd::domain::router_report::ReportRow;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::oneshot,
    time::{advance, pause, resume},
};

use super::super::netconf::{BASE, frame};
use super::super::table::tests as replies;
use super::super::tests::fixture;
use super::*;

const FAKE_SSH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/junos/fake-ssh.py"
);

/// The router's side of one test. A stand-in for ssh joins the reader to it, so
/// the test decides each byte and each end, and no test waits for real time.
struct Lab {
    dir: tempfile::TempDir,
    socket: UnixListener,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = UnixListener::bind(dir.path().join("router")).unwrap();
        let lab = Self { dir, socket };
        fs::write(lab.key(), "").unwrap();
        lab.set_key_mode(0o600);
        lab
    }

    fn key(&self) -> PathBuf {
        self.dir.path().join("key")
    }

    fn set_key_mode(&self, mode: u32) {
        fs::set_permissions(self.key(), fs::Permissions::from_mode(mode)).unwrap();
    }

    fn cfg(&self) -> Config {
        settings_with(serde_json::json!({
            "key": self.key(), "known_hosts": self.dir.path().join("pins"),
        }))
    }

    /// The next connection, before the router says anything.
    async fn connection(&self) -> Line {
        let mut stream = BufReader::new(self.socket.accept().await.unwrap().0);
        let mut start = String::new();
        stream.read_line(&mut start).await.unwrap();
        let start: serde_json::Value = serde_json::from_str(&start).unwrap();
        Line {
            stream,
            pid: start["pid"].as_u64().unwrap(),
            args: serde_json::from_value(start["args"].clone()).unwrap(),
        }
    }

    /// The next connection, up to a session that is ready for requests.
    async fn session(&self) -> Line {
        let mut line = self.connection().await;
        assert!(line.next().await.unwrap().contains("<hello "));
        line.send(&format!(
            "<hello xmlns=\"{BASE}\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>7</session-id></hello>]]>]]>\n"
        ))
        .await;
        line
    }
}

fn settings_with(changes: serde_json::Value) -> Config {
    let mut all = serde_json::json!({
        "router": "192.0.2.1", "peer": "198.51.100.10", "local": "198.51.100.9",
        "user": "observer", "key": "/key", "known_hosts": "/pins",
    });
    for (field, value) in changes.as_object().unwrap() {
        all[field] = value.clone();
    }
    serde_json::from_value(all).unwrap()
}

struct Line {
    stream: BufReader<UnixStream>,
    pid: u64,
    args: Vec<String>,
}

impl Line {
    async fn next(&mut self) -> Option<String> {
        frame(&mut self.stream).await.ok()
    }

    // The reader may be gone already. What it did is then the test's subject.
    async fn send(&mut self, text: &str) {
        let _ = self.stream.write_all(text.as_bytes()).await;
    }

    /// Answer one request and return its content.
    async fn answer(&mut self) -> Option<String> {
        self.answer_with(|name| fixture(name).bytes).await
    }

    async fn answer_with(&mut self, reply: impl Fn(&'static str) -> String) -> Option<String> {
        let request = self.next().await?;
        let (_, id) = request.split_once("message-id=\"").unwrap();
        let (id, content) = id.split_once("\">").unwrap();
        let name = [
            ("authorization", "auth"),
            ("software", "software"),
            ("neighbor", "peer"),
            ("instance", "rib"),
            (">inetflow.0<", "routes4"),
            ("_inet__<", "filter4"),
            (">inet6flow.0<", "routes6"),
            ("_inet6__<", "filter6"),
        ]
        .into_iter()
        .find_map(|(part, name)| content.contains(part).then_some(name))
        .unwrap();
        let reply = reply(name).replace("message-id=\"1\"", &format!("message-id=\"{id}\""));
        self.send(&format!("{reply}]]>]]>\n")).await;
        Some(content.to_owned())
    }

    async fn answers(&mut self, count: usize) -> Vec<String> {
        let mut requests = Vec::new();
        for _ in 0..count {
            requests.push(self.answer().await.unwrap());
        }
        requests
    }

    fn running(&self) -> bool {
        Path::new(&format!("/proc/{}", self.pid)).exists()
    }
}

/// Rights, version and the seven requests of a first read.
const FIRST: usize = 9;

/// Let every other task run until something is true.
async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    let begun = std::time::Instant::now();
    while !ready() {
        assert!(begun.elapsed().as_secs() < 60, "never happened: {what}");
        tokio::task::yield_now().await;
    }
}

/// Move the clock of the reader on, while it only waits.
async fn skip(seconds: u64) {
    pause();
    advance(Duration::from_secs(seconds)).await;
    resume();
}

async fn once(cfg: &Config, link: &mut Option<Link>) -> Result<[Vec<ReportRow>; 2], Failed> {
    let answer = read(cfg, FAKE_SSH, link, &mut Start::now()).await?;
    Ok(answer.1.map(Result::unwrap))
}

fn expected() -> [Vec<ReportRow>; 2] {
    let replies = replies::read();
    table::families(&replies, &settings_with(serde_json::json!({})))
        .unwrap()
        .map(Result::unwrap)
}

/// One read against a router that does `router` and then stays silent.
async fn against<F: Future<Output = ()>>(
    lab: &Lab,
    link: &mut Option<Link>,
    router: F,
) -> Result<[Vec<ReportRow>; 2], Failed> {
    let cfg = lab.cfg();
    let silent = async {
        router.await;
        std::future::pending::<()>().await;
    };
    tokio::select! {
        result = once(&cfg, link) => result,
        () = silent => unreachable!(),
    }
}

#[tokio::test]
async fn one_session_serves_many_reads() {
    let lab = Lab::new();
    let mut link = None;
    let cfg = lab.cfg();
    let router = async {
        let mut line = lab.session().await;
        let first = line.answers(FIRST).await;
        assert!(first[0].contains("authorization") && first[1].contains("software"));
        let second = line.answers(7).await;
        assert_eq!(first[2..], second);
        line
    };
    let reads = async {
        assert_eq!(once(&cfg, &mut link).await.unwrap(), expected());
        assert_eq!(once(&cfg, &mut link).await.unwrap(), expected());
    };
    let (line, ()) = tokio::join!(router, reads);
    for option in [
        "-oBatchMode=yes",
        "-oPreferredAuthentications=publickey",
        "-oStrictHostKeyChecking=yes",
        "-oConnectTimeout=10",
        "-oServerAliveInterval=15",
        "-oServerAliveCountMax=3",
    ] {
        assert!(line.args.iter().any(|a| a == option), "{option}");
    }
    assert!(line.running());
    close(&mut link).await;
    assert!(!line.running());
}

#[tokio::test]
async fn a_session_that_ended_while_idle_is_opened_again() {
    for goodbye in ["", "<!-- session end at 2026-12-26 20:00:00 UTC -->\n"] {
        let lab = Lab::new();
        let mut link = None;
        let first = against(&lab, &mut link, async {
            let mut line = lab.session().await;
            line.answers(FIRST).await;
            line.send(goodbye).await;
        });
        first.await.unwrap();
        let second = against(&lab, &mut link, async {
            let requests = lab.session().await.answers(FIRST).await;
            assert!(
                requests[0].contains("authorization"),
                "rights not checked again"
            );
        });
        // The second session also ended by now, but only after a full answer.
        assert_eq!(second.await.unwrap(), expected());
    }
}

#[tokio::test]
async fn a_session_lost_during_a_read_fails_it() {
    let mut requests = vec!["get-authorization-information", "get-software-information"];
    requests.extend(NAMES);
    for (answered, request) in requests.into_iter().enumerate() {
        let lab = Lab::new();
        let mut link = None;
        let failed = against(&lab, &mut link, async {
            let mut line = lab.session().await;
            line.answers(answered).await;
            line.next().await.unwrap();
            line.send("<rpc-reply><cut-off>").await;
        });
        let failed = failed.await.unwrap_err();
        assert_eq!(failed.error, ReadError::Connect);
        // Nothing was asked again: the failure is about this request.
        assert_eq!(failed.request, request);
        assert!(link.is_none());
    }
    // Also in a later read of a session, once it has answered.
    let lab = Lab::new();
    let mut link = None;
    let mut line = None;
    let first = against(&lab, &mut link, async {
        let mut open = lab.session().await;
        open.answers(FIRST).await;
        line = Some(open);
    });
    first.await.unwrap();
    let mut line = line.unwrap();
    let failed = against(&lab, &mut link, async {
        line.answers(6).await;
        line.next().await.unwrap();
        drop(line);
    });
    let failed = failed.await.unwrap_err();
    assert_eq!(
        (failed.error, failed.request),
        (ReadError::Connect, NAMES[6])
    );
}

#[tokio::test]
async fn a_silent_router_ends_the_read_and_its_process() {
    for answered in 0..FIRST {
        let lab = Lab::new();
        let mut link = None;
        let mut line = None;
        let failed = against(&lab, &mut link, async {
            let mut open = lab.session().await;
            open.answers(answered).await;
            open.next().await.unwrap();
            // Some bytes do not extend the time.
            open.send("<rpc-reply>").await;
            line = Some(open);
            // With nothing left to do, a paused clock moves to the next limit.
            pause();
        });
        assert_eq!(failed.await.unwrap_err().error, ReadError::Timeout);
        assert!(!line.unwrap().running());
        resume();
    }
    // The same before the session is up.
    let lab = Lab::new();
    let mut link = None;
    let mut line = None;
    let failed = against(&lab, &mut link, async {
        line = Some(lab.connection().await);
        pause();
    });
    assert_eq!(failed.await.unwrap_err().error, ReadError::Connect);
    assert!(!line.unwrap().running());
}

#[tokio::test]
async fn an_endless_reply_ends_the_read() {
    let lab = Lab::new();
    let mut link = None;
    let failed = against(&lab, &mut link, async {
        let mut line = lab.session().await;
        line.answers(4).await;
        line.next().await.unwrap();
        let part = "x".repeat(64 * 1024);
        for _ in 0..80 {
            line.send(&part).await;
        }
    });
    let failed = failed.await.unwrap_err();
    assert_eq!((failed.error, failed.request), (ReadError::Size, NAMES[2]));
}

#[tokio::test]
async fn rights_and_version_are_checked_before_any_route() {
    for (index, name, from, to, error) in [
        (0, "auth", ">view<", ">all<", ReadError::Rights),
        (0, "auth", "^show firewall$", ".*", ReadError::Rights),
        (
            1,
            "software",
            ">25.4R1.12<",
            ">25.4&lt;<",
            ReadError::Version,
        ),
    ] {
        let lab = Lab::new();
        let mut link = None;
        let failed = against(&lab, &mut link, async {
            let mut line = lab.session().await;
            line.answers(index).await;
            line.answer_with(|n| {
                assert_eq!(n, name);
                fixture(n).bytes.replace(from, to)
            })
            .await;
            assert_eq!(line.next().await, None, "the reader asked for more");
        });
        assert_eq!(failed.await.unwrap_err().error, error);
        assert!(link.is_none());
    }
}

#[tokio::test]
async fn an_answer_that_does_not_fit_keeps_the_session() {
    let lab = Lab::new();
    let mut link = None;
    let failed = against(&lab, &mut link, async {
        let mut line = lab.session().await;
        line.answers(2).await;
        for _ in 0..7 {
            let down = |n| fixture(if n == "peer" { "down" } else { n }).bytes;
            line.answer_with(down).await;
        }
    });
    assert_eq!(failed.await.unwrap_err().error, ReadError::SessionDown);
    assert!(link.is_some());
}

#[tokio::test]
async fn a_key_that_others_can_open_never_reaches_ssh() {
    let lab = Lab::new();
    let refused = async || {
        // Nobody answers here: a connection would end with another error.
        pause();
        let failed = against(&lab, &mut None, async {}).await;
        resume();
        failed.unwrap_err().error == ReadError::Key
    };
    for mode in [0o640, 0o620, 0o610, 0o604, 0o602, 0o601] {
        lab.set_key_mode(mode);
        assert!(refused().await, "{mode:o}");
    }
    for mode in [0o600, 0o400] {
        lab.set_key_mode(mode);
        assert!(!refused().await, "{mode:o}");
    }
    fs::remove_file(lab.key()).unwrap();
    assert!(refused().await, "missing");
    fs::create_dir(lab.key()).unwrap();
    lab.set_key_mode(0o700);
    assert!(refused().await, "a folder");
}

#[tokio::test]
async fn a_router_that_asks_for_a_password_gets_none() {
    let lab = Lab::new();
    fs::write(lab.dir.path().join("password"), "").unwrap();
    // This router would answer everything after a password.
    let mut link = None;
    let failed = against(&lab, &mut link, async {
        lab.session().await.answers(FIRST).await;
    });
    assert_eq!(failed.await.unwrap_err().error, ReadError::Connect);
}

#[tokio::test]
async fn failed_connections_leave_no_process() {
    let lab = Lab::new();
    for _ in 0..100 {
        let (mut pid, mut link) = (None, None);
        let failed = against(&lab, &mut link, async {
            let line = lab.connection().await;
            pid = Some(line.pid);
        });
        assert_eq!(failed.await.unwrap_err().error, ReadError::Connect);
        let pid = pid.unwrap();
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "{pid} is left"
        );
    }
}

fn names(out: &Path) -> Vec<String> {
    let name = |f: io::Result<fs::DirEntry>| f.unwrap().file_name().into_string().unwrap();
    let mut names: Vec<_> = fs::read_dir(out).unwrap().map(name).collect();
    names.sort();
    names
}

fn load(out: &Path) -> Option<RouterReport> {
    let bytes = fs::read(out.join("edge-1.json")).ok()?;
    Some(RouterReport::parse(&bytes).unwrap())
}

/// Reads go on through an idle end, a failure and a recovery, and stopping
/// takes the report away.
#[tokio::test]
async fn the_report_follows_the_router_until_the_reader_stops() {
    let lab = Lab::new();
    let out = tempfile::tempdir().unwrap();
    let out = out.path();
    let (stop, stopped) = oneshot::channel::<()>();
    let router = Router {
        name: RouterName::try_from("edge-1".to_owned()).unwrap(),
        cfg: lab.cfg(),
    };
    let reader = run(vec![router], out, FAKE_SSH, async {
        let _ = stopped.await;
    });
    let test = async {
        let mut line = lab.session().await;
        line.answers(FIRST).await;
        until("first report", || load(out).is_some()).await;
        let first = load(out).unwrap();
        let families = first.families.clone().unwrap();
        let [ipv4, ipv6] = expected().map(ReportFamily::Rows);
        assert_eq!((families.ipv4, families.ipv6), (ipv4, ipv6));
        assert_eq!(first.version.as_ref().unwrap().to_string(), "25.4R1.12");
        assert!((30..=140).contains(&first.interval_seconds));

        // The reader notices the end at once, not at the next read.
        line.send("<!-- session end at 2026-12-26 20:00:00 UTC -->\n")
            .await;
        until("idle session closed", || !line.running()).await;
        assert_eq!(load(out).as_ref(), Some(&first));

        skip(120).await;
        let mut line = lab.session().await;
        line.answers(FIRST).await;
        until("second report", || load(out).as_ref() != Some(&first)).await;
        let second = load(out).unwrap();
        assert_eq!((second.error, &second.families), (None, &first.families));
        assert!(second.started_at > first.finished_at);

        drop(line);
        skip(120).await;
        // The next session fails: its error replaces the good answer.
        drop(lab.connection().await);
        until("failed report", || load(out).as_ref() != Some(&second)).await;
        let third = load(out).unwrap();
        assert_eq!(
            (third.error, third.families),
            (Some(ReadError::Connect), None)
        );
        assert_eq!(names(out), ["edge-1.json"]);

        skip(30).await;
        let mut line = lab.session().await;
        line.answers(FIRST).await;
        until("recovery", || load(out).is_some_and(|r| r.error.is_none())).await;
        stop.send(()).unwrap();
        line
    };
    let (result, _line) = tokio::join!(reader, test);
    result.unwrap();
    assert_eq!(names(out), [""; 0]);
}

fn report() -> RouterReport {
    let now = Timestamp::now();
    let [ipv4, ipv6] = expected().map(ReportFamily::Rows);
    RouterReport {
        schema: ReportSchema::V1,
        router: RouterName::try_from("edge-1".to_owned()).unwrap(),
        local: "198.51.100.9".parse().unwrap(),
        peer: "198.51.100.10".parse().unwrap(),
        version: Some(JunosVersion::try_from("25.4R1.12".to_owned()).unwrap()),
        started_at: now,
        finished_at: now,
        interval_seconds: 32,
        error: None,
        families: Some(ReportFamilies { ipv4, ipv6 }),
    }
}

#[test]
fn a_report_that_cannot_be_written_leaves_none() {
    let out = tempfile::tempdir().unwrap();
    let out = out.path();
    let good = report();
    publish(out, &good).unwrap();
    assert_eq!(load(out).as_ref(), Some(&good));
    let mode = fs::metadata(out.join("edge-1.json")).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o640);

    let temporary = out.join(".prefixd-router-report.edge-1");
    fs::create_dir(&temporary).unwrap();
    publish(out, &good).unwrap_err();
    assert_eq!(load(out), None);
    fs::remove_dir(temporary).unwrap();

    // The new file is gone too when it cannot take its place.
    fs::create_dir(out.join("edge-1.json")).unwrap();
    publish(out, &good).unwrap_err();
    assert_eq!(names(out), ["edge-1.json"]);
}

#[test]
fn a_report_is_never_written_through_a_link() {
    let out = tempfile::tempdir().unwrap();
    let out = out.path();
    let elsewhere = tempfile::NamedTempFile::new().unwrap();
    fs::write(elsewhere.path(), "keep").unwrap();
    let temporary = out.join(".prefixd-router-report.edge-1");
    symlink(elsewhere.path(), &temporary).unwrap();
    publish(out, &report()).unwrap();
    assert_eq!(fs::read_to_string(elsewhere.path()).unwrap(), "keep");
    assert!(
        out.join("edge-1.json")
            .symlink_metadata()
            .unwrap()
            .is_file()
    );
    // What an earlier read left does not stop the next one.
    fs::write(&temporary, "cut o").unwrap();
    publish(out, &report()).unwrap();
    assert!(load(out).is_some());
    assert_eq!(names(out), ["edge-1.json"]);
}

#[test]
fn a_report_that_is_too_large_becomes_an_error() {
    let out = tempfile::tempdir().unwrap();
    let mut large = report();
    let [rows, _] = expected();
    let rows = rows.iter().cycle().take(MAX_REPORT_BYTES / 50);
    large.families.as_mut().unwrap().ipv4 = ReportFamily::Rows(rows.cloned().collect());
    let took = Duration::from_secs(2);
    for (failures, wait) in [(1, 30), (2, 60)] {
        let mut report = large.clone();
        let mut counted = failures - 1;
        let (next, error) = complete(&mut report, took, 30, &mut counted);
        assert_eq!((next, counted), (Duration::from_secs(wait), failures));
        assert_eq!(error, Some(ReadError::Size));
        publish(out.path(), &report).unwrap();
        let written = load(out.path()).unwrap();
        assert_eq!(
            (written.error, written.families),
            (Some(ReadError::Size), None)
        );
    }
}

#[test]
fn a_clock_set_back_during_a_read_gives_an_error_report() {
    let out = tempfile::tempdir().unwrap();
    for earlier in [None, Some(ReadError::Timeout)] {
        let mut report = report();
        report.started_at += Duration::from_secs(60);
        if earlier.is_some() {
            (report.error, report.families) = (earlier, None);
        }
        complete(&mut report, Duration::from_secs(2), 30, &mut 0);
        publish(out.path(), &report).unwrap();
        // The parser of the controller takes it.
        let written = load(out.path()).unwrap();
        let error = earlier.unwrap_or(ReadError::ClockSetBack);
        assert_eq!((written.error, written.families), (Some(error), None));
    }
}

#[test]
fn a_read_without_any_answer_waits_like_a_failure() {
    let out = tempfile::tempdir().unwrap();
    let mut failures = 0;
    let mut ask = |errors: usize| {
        let mut report = report();
        let families = report.families.as_mut().unwrap();
        for family in [&mut families.ipv4, &mut families.ipv6]
            .into_iter()
            .take(errors)
        {
            *family = ReportFamily::Error(ReadError::TableMissing);
        }
        let took = Duration::from_secs(20);
        let (wait, error) = complete(&mut report, took, 30, &mut failures);
        assert_eq!(error, None);
        publish(out.path(), &report).unwrap();
        assert_eq!(load(out.path()).unwrap(), report);
        assert_eq!(u64::from(report.interval_seconds), 20 + wait.as_secs());
        wait.as_secs()
    };
    assert_eq!([2, 2, 2, 2, 2].map(&mut ask), [30, 60, 120, 240, 300]);
    // One family is an answer.
    assert_eq!([1, 2, 0].map(ask), [120, 30, 120]);
}

#[test]
fn a_failure_that_stays_is_logged_once() {
    let mut last = vec![];
    let mut say = |lines: &[&str]| news(&mut last, lines.iter().map(ToString::to_string).collect());
    assert_eq!(say(&["size"]), ["size"]);
    assert_eq!(say(&["size"]), [""; 0]);
    assert_eq!(say(&["size", "IPv6"]), ["IPv6"]);
    assert_eq!(say(&[]), [""; 0]);
    assert_eq!(say(&["size"]), ["size"]);
}

#[test]
fn a_start_removes_old_reports_and_nothing_else() {
    let out = tempfile::tempdir().unwrap();
    let out = out.path();
    let newer = r#"{"schema":"prefixd-router-report-v9","new":[1]}"#;
    fs::write(out.join("edge-1.json"), newer).unwrap();
    let temporary = ".prefixd-router-report.edge-2";
    fs::write(out.join(temporary), r#"{"schema":"pre"#).unwrap();
    publish(
        out,
        &RouterReport {
            router: RouterName::try_from("edge-3".to_owned()).unwrap(),
            ..report()
        },
    )
    .unwrap();
    empty(out).unwrap();
    assert_eq!(names(out), [""; 0]);

    let settings = r#"{"router":"192.0.2.1","user":"observer"}"#;
    for (other, content) in [
        ("edge-1.json", settings),
        ("package.json", r#"{"name":"x"}"#),
        ("config.json", r#"{"schema":"other"}"#),
        ("cut-off.json", r#"{"schema":"prefixd-router-report-v1""#),
        ("notes.txt", newer),
        (".bashrc", newer),
        (".edge-1.json", newer),
        (".package.json", r#"{"name":"x"}"#),
        (".prefixd-router-report.x.y", newer),
        ("Edge.json", newer),
        (".x.y.json", newer),
    ] {
        fs::write(out.join("old.json"), newer).unwrap();
        fs::write(out.join(other), content).unwrap();
        empty(out).unwrap_err();
        assert_eq!(fs::read_to_string(out.join(other)).unwrap(), content);
        assert_eq!(names(out).len(), 2, "{other}");
        fs::remove_file(out.join(other)).unwrap();
    }
    // A link could lead out of the folder, whatever it is called.
    let elsewhere = tempfile::NamedTempFile::new().unwrap();
    fs::write(elsewhere.path(), newer).unwrap();
    for link in ["edge-1.json", temporary] {
        symlink(elsewhere.path(), out.join(link)).unwrap();
        empty(out).unwrap_err();
        assert_eq!(names(out), [link, "old.json"]);
        fs::remove_file(out.join(link)).unwrap();
    }
}

#[tokio::test]
async fn settings_that_cannot_be_watched_stop_the_start() {
    let write = |files: &[(&str, serde_json::Value)]| {
        let dir = tempfile::tempdir().unwrap();
        for (name, changes) in files {
            let mut all = serde_json::json!({
                "router": "192.0.2.1", "peer": "198.51.100.10", "local": "198.51.100.9",
                "user": "observer", "key": "/key", "known_hosts": "/pins",
            });
            for (field, value) in changes.as_object().unwrap() {
                all[field] = value.clone();
            }
            fs::write(dir.path().join(name), all.to_string()).unwrap();
        }
        dir
    };
    let none = serde_json::json!({});
    let second = serde_json::json!({"router": "192.0.2.2", "local": "198.51.100.8"});
    let good = write(&[
        ("edge-1.json", none.clone()),
        ("edge-2.json", second.clone()),
        ("README", none.clone()),
    ]);
    assert_eq!(settings(good.path()).unwrap().len(), 2);
    // A settings folder has the names of a report folder and would be emptied.
    let error = watch(good.path(), good.path()).await.unwrap_err();
    assert!(error.ends_with("in it is not a report"), "{error}");
    assert_eq!(names(good.path()).len(), 3);

    let many: Vec<_> = (1..=17)
        .map(|n| {
            let addresses = serde_json::json!({
                "router": format!("192.0.2.{n}"), "local": format!("198.51.100.{}", n + 100),
            });
            (format!("edge-{n}.json"), addresses)
        })
        .collect();
    let many: Vec<_> = many.iter().map(|(n, v)| (n.as_str(), v.clone())).collect();
    assert_eq!(settings(write(&many[..16]).path()).unwrap().len(), 16);
    let long = format!("{}.json", "a".repeat(33));
    for (bad, problem) in [
        (write(&[]), "0 routers"),
        (write(&many), "17 routers"),
        (write(&[("Edge.json", none.clone())]), "lowercase"),
        (write(&[(&long, none.clone())]), "lowercase"),
        (
            write(&[
                ("a.json", none.clone()),
                ("b.json", serde_json::json!({"local": "198.51.100.8"})),
            ]),
            "same router",
        ),
        (
            write(&[
                ("a.json", none.clone()),
                ("b.json", serde_json::json!({"router": "192.0.2.2"})),
            ]),
            "same router",
        ),
        (
            write(&[(
                "a.json",
                serde_json::json!({"profile": "vjunos-router-25.4R1.12"}),
            )]),
            "invalid",
        ),
        (
            write(&[("a.json", serde_json::json!({"min_wait_seconds": 29}))]),
            "invalid",
        ),
        (
            write(&[("a.json", serde_json::json!({"min_wait_seconds": 121}))]),
            "invalid",
        ),
        (
            write(&[("a.json", serde_json::json!({"password": "x"}))]),
            "invalid",
        ),
        (
            write(&[("a.json", serde_json::json!({"user": "-oOther"}))]),
            "invalid",
        ),
    ] {
        let error = settings(bad.path()).err().expect(problem);
        assert!(error.contains(problem), "{error}");
    }
}

#[test]
fn the_wait_keeps_reading_to_a_tenth_of_the_time() {
    let wait = |took: f64, failures, shortest| {
        wait_after(Duration::from_secs_f64(took), failures, shortest).as_secs_f64()
    };
    assert_eq!(wait(0.2, 0, 30), 30.0);
    assert_eq!(wait(5.0, 0, 30), 45.0);
    assert_eq!(wait(20.0, 0, 30), 120.0);
    assert_eq!(wait(5.0, 0, 60), 60.0);
    let failed: Vec<_> = [1, 2, 3, 4, 5, 90].map(|n| wait(20.0, n, 30)).into();
    assert_eq!(failed, [30.0, 60.0, 120.0, 240.0, 300.0, 300.0]);
}

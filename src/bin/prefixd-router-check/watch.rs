//! `--watch`: read every router again and again, and keep one report file for
//! each. The files are the only output; the controller loads them (ADR 043).
use std::{
    fs,
    io::{self, Write},
    ops::RangeInclusive,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use jiff::Timestamp;
use prefixd::domain::router_report::{
    JunosVersion, MAX_REPORT_BYTES, ReadError, ReportFamilies, ReportFamily, ReportSchema,
    RouterName, RouterReport,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    task::JoinSet,
    time::{Instant, sleep_until, timeout, timeout_at},
};

use super::netconf::{ANY_JUNOS, Reply, SSH, Session};
use super::observation::{RIGHTS, SOFTWARE, authorize};
use super::table::{self, Failed, NAMES, Rows};
use super::{CONNECT, Config, Fault, READ};

/// Seconds between two reads. The settings can raise the shortest.
pub const WAIT: RangeInclusive<u64> = 30..=120;
const LONGEST_WAIT_AFTER_FAILURE: u64 = 300;
const MOST_ROUTERS: usize = 16;

pub struct Router {
    pub name: RouterName,
    pub cfg: Config,
}

pub async fn watch(config_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let routers = settings(config_dir)?;
    empty(out_dir).map_err(|e| format!("Cannot use --out-dir: {e}"))?;
    let stop = |kind| signal(kind).map_err(|e| format!("Cannot wait for signals: {e}"));
    let mut terminate = stop(SignalKind::terminate())?;
    let mut interrupt = stop(SignalKind::interrupt())?;
    run(routers, out_dir, SSH, async {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
    .await
}

pub fn settings(dir: &Path) -> Result<Vec<Router>, String> {
    let unreadable = |e: io::Error| format!("Cannot read --config-dir: {e}");
    let mut routers: Vec<Router> = Vec::new();
    for file in fs::read_dir(dir).map_err(unreadable)? {
        let path = file.map_err(unreadable)?.path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let stem = path.file_stem().unwrap_or_default().to_string_lossy();
        let name = RouterName::try_from(stem.to_string()).map_err(|e| format!("{stem:?}: {e}"))?;
        let cfg = super::input::<Config>(path)
            .filter(Config::valid_to_watch)
            .ok_or_else(|| format!("{name}: invalid configuration"))?;
        // One router read twice would give two reports for one session.
        if let Some(other) = routers
            .iter()
            .find(|r| r.cfg.router == cfg.router || r.cfg.local == cfg.local)
        {
            return Err(format!("{name} and {} name the same router", other.name));
        }
        routers.push(Router { name, cfg });
    }
    match routers.len() {
        1..=MOST_ROUTERS => Ok(routers),
        n => Err(format!(
            "--config-dir has settings for {n} routers; 1 to {MOST_ROUTERS} are possible"
        )),
    }
}

/// Remove what an earlier reader left. Any other file, such as the settings, means
/// that this is not a report folder, and then nothing is removed.
pub fn empty(dir: &Path) -> io::Result<()> {
    let mut old = Vec::new();
    for file in fs::read_dir(dir)? {
        let file = file?;
        if !file.file_type()?.is_file() || !left_by_a_reader(&file.path()) {
            return Err(io::Error::other(format!(
                "{:?} in it is not a report",
                file.file_name()
            )));
        }
        old.push(file.path());
    }
    old.iter().try_for_each(fs::remove_file)
}

/// Settings and many other files are also called NAME.json, so a finished report
/// must say what it is, in this version or another. A temporary file may be cut
/// off, so its name says it.
fn left_by_a_reader(path: &Path) -> bool {
    #[derive(serde::Deserialize)]
    struct Head {
        schema: String,
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let temporary = name.strip_prefix(TEMPORARY);
    let router = temporary.or(name.strip_suffix(".json")).unwrap_or("");
    if RouterName::try_from(router.to_owned()).is_err() {
        return false;
    }
    temporary.is_some()
        || super::input::<Head>(path.to_owned())
            .is_some_and(|head| head.schema.starts_with("prefixd-router-report-"))
}

/// Read until `stop` completes, then remove every report.
pub async fn run(
    routers: Vec<Router>,
    out: &Path,
    ssh: &'static str,
    stop: impl Future<Output = ()>,
) -> Result<(), String> {
    let names: Vec<_> = routers.iter().map(|r| r.name.clone()).collect();
    let mut readers = JoinSet::new();
    for router in routers {
        readers.spawn(keep_reading(router, out.to_owned(), ssh));
    }
    let result = tokio::select! {
        () = stop => Ok(()),
        _ = readers.join_next() => Err("A reader ended unexpectedly".into()),
    };
    // No reader may write once the reports are gone.
    readers.shutdown().await;
    for name in &names {
        remove(out, name);
    }
    result
}

/// No other program uses this name. The controller skips a name with a dot in front.
const TEMPORARY: &str = ".prefixd-router-report.";

fn paths(out: &Path, name: &RouterName) -> [PathBuf; 2] {
    [
        out.join(format!("{TEMPORARY}{name}")),
        out.join(format!("{name}.json")),
    ]
}

fn remove(out: &Path, name: &RouterName) {
    for path in paths(out, name) {
        let _ = fs::remove_file(path);
    }
}

/// Replace the report in one step. After an error no report is left: an old one
/// would look like the latest answer.
pub fn publish(out: &Path, report: &RouterReport) -> io::Result<()> {
    let bytes = serde_json::to_vec(report)?;
    let [temporary, path] = paths(out, &report.router);
    let written = (|| {
        // What stands there is from a read that was cut off. A new file never
        // follows a link that somebody put there.
        match fs::remove_file(&temporary) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        // The controller reads through the group, whatever the umask is.
        file.set_permissions(fs::Permissions::from_mode(0o640))?;
        fs::rename(&temporary, path)
    })();
    if written.is_err() {
        remove(out, &report.router);
    }
    written
}

/// One open session. The version is known once its rights were checked.
pub struct Link {
    session: Session,
    version: Option<JunosVersion>,
}

async fn close(link: &mut Option<Link>) {
    if let Some(link) = link.take() {
        link.session.close().await;
    }
}

/// Turn a report that the controller would refuse into an error report, count the
/// failures in a row and set the time of the next read. Returns the wait and the
/// error it put in.
pub fn complete(
    report: &mut RouterReport,
    took: Duration,
    shortest: u64,
    failures: &mut u32,
) -> (Duration, Option<ReadError>) {
    let too_large = || serde_json::to_vec(report).is_ok_and(|b| b.len() > MAX_REPORT_BYTES);
    let refused = if report.started_at > report.finished_at {
        Some(ReadError::ClockSetBack)
    } else {
        too_large().then_some(ReadError::Size)
    };
    if let Some(error) = refused {
        report.started_at = report.started_at.min(report.finished_at);
        report.error.get_or_insert(error);
        report.families = None;
    }
    *failures = if report.failed() { *failures + 1 } else { 0 };
    let wait = wait_after(took, *failures, shortest);
    let longest = if report.failed() {
        CONNECT + READ
    } else {
        READ
    };
    report.interval_seconds = (took.min(longest) + wait).as_secs_f64().ceil() as u32;
    (wait, refused)
}

/// The lines that the read before did not have. A failure that stays is logged once.
pub fn news(last: &mut Vec<String>, lines: Vec<String>) -> Vec<String> {
    let new = lines.iter().filter(|line| !last.contains(line)).cloned();
    let new = new.collect();
    *last = lines;
    new
}

async fn keep_reading(router: Router, out: PathBuf, ssh: &'static str) {
    let Router { name, cfg } = router;
    let shortest = cfg.min_wait_seconds.unwrap_or(*WAIT.start());
    let mut link = None;
    let mut failures = 0;
    let mut logged = Vec::new();
    loop {
        let mut started = Start::now();
        let outcome = read(&cfg, ssh, &mut link, &mut started).await;
        let finished_at = Timestamp::now();
        let took = started.clock.elapsed();
        let mut lines = Vec::new();
        let mut say = |what: &str, f: &Failed| {
            lines.push(format!(
                "{what}: {} (request {}, element {})",
                f.error,
                f.request,
                if f.element.is_empty() { "-" } else { f.element }
            ));
        };
        let (version, error, families) = match outcome {
            Ok((version, rows)) => {
                let mut family = |what, rows: Rows| match rows {
                    Ok(rows) => ReportFamily::Rows(rows),
                    Err(failed) => {
                        say(what, &failed);
                        ReportFamily::Error(failed.error)
                    }
                };
                let [ipv4, ipv6] = rows;
                let families = ReportFamilies {
                    ipv4: family("IPv4 is unknown", ipv4),
                    ipv6: family("IPv6 is unknown", ipv6),
                };
                (Some(version), None, Some(families))
            }
            Err(failed) => {
                say("read failed", &failed);
                let version = link.as_ref().and_then(|l| l.version.clone());
                (version, Some(failed.error), None)
            }
        };
        let mut report = RouterReport {
            schema: ReportSchema::V1,
            router: name.clone(),
            local: cfg.local,
            peer: cfg.peer,
            version,
            started_at: started.wall,
            finished_at,
            // As many digits as any, for the size.
            interval_seconds: 999,
            error,
            families,
        };
        let (wait, refused) = complete(&mut report, took, shortest, &mut failures);
        if let Some(error) = refused {
            lines.push(format!("report has no answer: {error}"));
        }
        if let Err(e) = publish(&out, &report) {
            lines.push(format!("cannot write the report: {e}"));
        }
        for line in news(&mut logged, lines) {
            eprintln!("{name}: {line}");
        }
        let next = Instant::now() + wait;
        // A router may end an idle session. The next read then opens another.
        if let Some(open) = &mut link
            && timeout_at(next, open.session.ended()).await.is_ok()
        {
            close(&mut link).await;
        }
        sleep_until(next).await;
    }
}

/// Nine times as long as a good read took, so that reading stays a tenth of the
/// router's time. After failures the shortest wait, doubled each time.
pub fn wait_after(took: Duration, failures: u32, shortest: u64) -> Duration {
    if failures == 0 {
        return (took * 9).clamp(
            Duration::from_secs(shortest),
            Duration::from_secs(*WAIT.end()),
        );
    }
    let doubled = shortest << (failures - 1).min(4);
    Duration::from_secs(doubled.min(LONGEST_WAIT_AFTER_FAILURE))
}

/// When a read began, by both clocks.
pub struct Start {
    wall: Timestamp,
    clock: Instant,
}

impl Start {
    pub fn now() -> Self {
        Self {
            wall: Timestamp::now(),
            clock: Instant::now(),
        }
    }
}

type Answer = (JunosVersion, [Rows; 2]);

/// One read. It leaves the session open for the next one, unless the session
/// itself failed. `started` moves to the first request about routes.
pub async fn read(
    cfg: &Config,
    ssh: &str,
    link: &mut Option<Link>,
    started: &mut Start,
) -> Result<Answer, Failed> {
    let reused = link.is_some();
    let mut replies = exchange(cfg, ssh, link, started).await;
    // The router can end the session just as the next read begins.
    if reused && replies.as_ref().is_err_and(|f| *f == LOST_WHILE_IDLE) {
        replies = exchange(cfg, ssh, link, started).await;
    }
    let (version, replies) = replies?;
    Ok((version, table::families(&replies, cfg)?))
}

const LOST_WHILE_IDLE: Failed = Failed {
    error: ReadError::Connect,
    request: NAMES[0],
    element: "",
};

/// Ask everything within the time limits. Every failure here ends the session,
/// in this one place, so that no ssh process outlives its use.
async fn exchange(
    cfg: &Config,
    ssh: &str,
    link: &mut Option<Link>,
    started: &mut Start,
) -> Result<(JunosVersion, Vec<Reply>), Failed> {
    let result = async {
        let open = match link {
            Some(open) => open,
            None => {
                let session = Session::start(ssh, cfg).map_err(Failed::of("ssh"))?;
                let open = link.insert(Link {
                    session,
                    version: None,
                });
                match timeout(CONNECT, open.session.hello()).await {
                    Ok(hello) => hello.map_err(Failed::of("hello"))?,
                    Err(_) => return Err(Failed::new(ReadError::Connect, "hello")),
                }
                open
            }
        };
        timeout(READ, ask(cfg, open, started))
            .await
            .unwrap_or(Err(Failed::new(ReadError::Timeout, "any")))
    }
    .await;
    if result.is_err() {
        close(link).await;
    }
    result
}

async fn ask(
    cfg: &Config,
    link: &mut Link,
    started: &mut Start,
) -> Result<(JunosVersion, Vec<Reply>), Failed> {
    let version = match &link.version {
        Some(version) => version.clone(),
        None => {
            let as_error = |error, request| {
                move |f: Fault| Failed {
                    error,
                    request,
                    element: f.element,
                }
            };
            let request = "get-authorization-information";
            let rights = link.session.read(RIGHTS).await;
            authorize(&rights.map_err(Failed::of(request))?, ANY_JUNOS)
                .map_err(as_error(ReadError::Rights, request))?;
            let request = "get-software-information";
            let software = link.session.read(SOFTWARE).await;
            let version = table::junos_version(&software.map_err(Failed::of(request))?)
                .map_err(as_error(ReadError::Version, request))?;
            link.version.insert(version).clone()
        }
    };
    *started = Start::now();
    let mut replies = Vec::with_capacity(NAMES.len());
    for (request, name) in table::requests(cfg.peer).iter().zip(NAMES) {
        replies.push(link.session.read(request).await.map_err(Failed::of(name))?);
    }
    Ok((version, replies))
}

#[cfg(test)]
#[path = "watch_tests.rs"]
mod tests;

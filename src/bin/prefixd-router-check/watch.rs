//! `--watch`: read every router again and again, and keep one report file for
//! each. The files are the only output. Nothing shows them yet (ADR 043).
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
    let same = fs::canonicalize(config_dir).ok() == fs::canonicalize(out_dir).ok();
    if same {
        return Err("--out-dir must not be the settings folder".into());
    }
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

/// Remove what an earlier reader left. Any other file means that this is not a
/// report folder, and then nothing is removed.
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
/// off, so for that one the name must do.
fn left_by_a_reader(path: &Path) -> bool {
    #[derive(serde::Deserialize)]
    struct Head {
        schema: String,
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let stem = name.strip_suffix(".json").unwrap_or("");
    let temporary = stem.strip_prefix('.');
    if RouterName::try_from(temporary.unwrap_or(stem).to_owned()).is_err() {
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

fn paths(out: &Path, name: &RouterName) -> [PathBuf; 2] {
    [
        out.join(format!(".{name}.json")),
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
pub fn publish(out: &Path, report: &mut RouterReport) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(report)?;
    if bytes.len() > MAX_REPORT_BYTES {
        report.error = Some(ReadError::Size);
        report.families = None;
        bytes = serde_json::to_vec(report)?;
    }
    let [temporary, path] = paths(out, &report.router);
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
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

async fn keep_reading(router: Router, out: PathBuf, ssh: &'static str) {
    let Router { name, cfg } = router;
    let shortest = cfg.min_wait_seconds.unwrap_or(*WAIT.start());
    let mut link = None;
    let mut failures = 0;
    loop {
        let mut started = Start::now();
        let outcome = read(&cfg, ssh, &mut link, &mut started).await;
        let say = |what: &str, f: &Failed| {
            eprintln!(
                "{name}: {what}: {} (request {}, element {})",
                f.error,
                f.request,
                if f.element.is_empty() { "-" } else { f.element }
            );
        };
        let (version, error, families) = match outcome {
            Ok((version, rows)) => {
                failures = 0;
                let family = |what, rows: Rows| match rows {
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
                failures += 1;
                say("read failed", &failed);
                let version = link.as_ref().and_then(|l| l.version.clone());
                (version, Some(failed.error), None)
            }
        };
        let took = started.clock.elapsed();
        let wait = wait_after(took, failures, shortest);
        let longest = if failures == 0 { READ } else { CONNECT + READ };
        let interval = took.min(longest) + wait;
        let mut report = RouterReport {
            schema: ReportSchema::V1,
            router: name.clone(),
            local: cfg.local,
            peer: cfg.peer,
            version,
            started_at: started.wall,
            finished_at: Timestamp::now(),
            interval_seconds: interval.as_secs_f64().ceil() as u32,
            error,
            families,
        };
        if let Err(e) = publish(&out, &mut report) {
            eprintln!("{name}: cannot write the report: {e}");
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
                if !private(Path::new(&cfg.key)) {
                    return Err(Failed::new(ReadError::Key, "ssh"));
                }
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

/// OpenSSH refuses an open key file only if the file belongs to the user that
/// runs it, so this also covers a mounted file of another user.
fn private(key: &Path) -> bool {
    fs::metadata(key).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o077 == 0)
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

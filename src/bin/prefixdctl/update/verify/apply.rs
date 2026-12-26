//! Host-only Compose upgrade. The journal precedes every irreversible handoff.
use super::{
    OutputFormat,
    bridge::{self, HelperRequest, Hold, HoldEvent, LeaseSpec},
    compose, configuration, database, host,
    journal::{self, Pins},
    plan::{self, Plan},
    rollback::{self, Status},
    runtime::{Role, Runtime},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};
use tokio::time::{Instant, sleep, timeout};
use uuid::Uuid;

type Result<T, E = &'static str> = std::result::Result<T, E>;
const READ: Duration = Duration::from_secs(6);
const UNKNOWN: &str = "Cannot confirm the upgrade state. Keep both databases.";
const CHANGED: &str = "The deployment changed after the checks. Restore the checked files.";
const GUIDE: &str = "https://github.com/lance0/prefixd/blob/main/docs/how-to/upgrading.md";
const NOT_READY: &str = "The controller stopped making progress.";

// A lost terminal must not turn reporting into a panic while the controller is down.
macro_rules! say { ($($arg:tt)*) => {{ let _ = writeln!(io::stdout().lock(), $($arg)*); }} }

#[path = "recovery.rs"]
mod recovery;
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Stopping,
    Final,
    Returning,
    Restored,
    Ready,
}

#[derive(PartialEq)]
enum Handoff {
    BeforeCopy,
    Uncertain,
    Copied,
    Pinned,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    from: String,
    target: String,
    build: Option<String>,
    runtime: Runtime,
    pins: Pins,
    phase: Phase,
    cluster: String,
    live_oid: u32,
    copy_oid: Option<u32>,
    copy: String,
    failed: String,
    schema: u32,
    backup: PathBuf,
    request: HelperRequest,
    latest: Option<Timestamp>,
}

fn boot_id() -> Result<Uuid> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .ok_or("Cannot read the Linux boot ID.")
}

fn barrier(_step: &str) -> Result<()> {
    #[cfg(all(debug_assertions, feature = "test-utils"))]
    if let Some(dir) = std::env::var_os("PREFIXD_UPDATE_LAB")
        && std::env::var("PREFIXD_UPDATE_BARRIER")
            .is_ok_and(|s| s.split(',').any(|step| step == _step))
    {
        let path = PathBuf::from(dir).join("reached");
        fs::write(&path, _step).map_err(|_| UNKNOWN)?;
        let until = Instant::now() + Duration::from_secs(120);
        while path.exists() {
            if Instant::now() >= until {
                return Err("Test barrier timed out.");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn protect() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    for kind in [SignalKind::interrupt(), SignalKind::hangup()] {
        // Tokio keeps its process-wide handler installed after the stream drops.
        drop(signal(kind).map_err(|_| "Cannot protect the upgrade from terminal signals.")?);
    }
    Ok(())
}
#[cfg(not(unix))]
fn protect() -> Result<()> {
    Err("Run this command on the Linux Compose host.")
}

fn automated(plan: &Plan, confirmation: Option<&str>) -> bool {
    confirmation.is_none_or(|value| {
        value == plan::target_version()
            && plan.leased == Some(0)
            && plan.unleased == Some(0)
            && plan.points("before").next().is_none()
    })
}

fn confirm(plan: &Plan, confirmation: Option<&str>, request: &HelperRequest) -> bool {
    let target = plan::target_version();
    say!(
        "Active rules: {} with a lease, {} without.",
        plan.leased.unwrap_or_default(),
        plan.unleased.unwrap_or_default()
    );
    say!(
        "For about a minute nobody can withdraw a rule or protect a new attack. Allow up to four minutes for both starts."
    );
    if let Some(lease) = &request.lease {
        say!(
            "If neither version starts, leased rules end between 240 and {} seconds after the stop. A slow stop or late renewal can delay that planned latest end.",
            240 + lease.seconds
        );
        say!(
            "If this command is killed and the new version keeps failing, the limit is not enforced. Run the command again."
        );
    }
    say!(
        "If {target} never becomes ready, prefixd goes back by itself only if the old configuration passes and no accepted work would be lost."
    );
    for (text, link) in plan.points("before") {
        say!("Before you continue: {text}  {link}");
    }
    if confirmation.is_some() {
        return automated(plan, confirmation);
    }
    let mut line = String::new();
    write!(
        io::stdout(),
        "Type {target} to start, or press Enter to stop: "
    )
    .and_then(|()| io::stdout().flush())
    .is_ok()
        && io::stdin().read_line(&mut line).is_ok()
        && line.trim() == target
}

fn retry(back: bool) {
    if back {
        say!("Next: prefixdctl update back");
    } else {
        say!("Next: prefixdctl update apply {}", plan::target_version());
    }
}

pub(crate) async fn run(
    target: Option<String>,
    confirm: Option<String>,
    client: Option<crate::Client>,
    format: OutputFormat,
) -> ExitCode {
    let back = target.is_none();
    if target
        .as_deref()
        .is_some_and(|s| s != plan::target_version())
        || matches!(format, OutputFormat::Json)
    {
        say!("Refused. Use the target release's prefixdctl and text output. {GUIDE}");
        retry(back);
        return ExitCode::from(7);
    }
    let _lock = match journal::lock() {
        Ok(lock) => lock,
        Err(msg) => {
            say!("Refused. {msg}");
            retry(back);
            return ExitCode::from(7);
        }
    };
    let result = async {
        if let Some(mut state) = journal::load::<Attempt>()? {
            if confirm.is_some() {
                return Err("Do not pass --confirm when recovering an interrupted upgrade.");
            }
            if let Some(code) = state.resume(back).await? {
                return Ok(code);
            }
            if let Some(client) = &client {
                host::wait_for_restart(client).await?;
            }
        }
        if back {
            return Err("There is no interrupted upgrade to take back. Follow the rollback guide.");
        }
        start(
            client
                .as_ref()
                .ok_or("Cannot initialize the controller client.")?,
            confirm.as_deref(),
        )
        .await
    }
    .await;
    match result {
        Ok(code) => code,
        Err(reason) => {
            say!("{reason}");
            if let Ok(Some(state)) = journal::load::<Attempt>() {
                return state.failure().await;
            }
            say!("Upgrade not started. {GUIDE}#rollback");
            retry(false);
            ExitCode::from(7)
        }
    }
}

async fn start(client: &crate::Client, confirmation: Option<&str>) -> Result<ExitCode> {
    let parent = bridge::backup_parent()?;
    // An interrupted scratch database would itself fail the inventory check.
    let mut probe = Plan::default();
    host::preview(client, &mut probe).await;
    if let Some(from) = probe.from.clone()
        && let Ok(platform) = compose::platform().await
        && let Some(d) = compose::preview(&from, platform, &mut probe).await
    {
        bridge::cleanup_rehearsal(&d.postgres_id, &parent).await?;
    }
    let target = plan::target_version();
    let (plan, admission) = plan::assess(target.into(), Some(client)).await;
    let Some(admission) = admission else {
        let code = plan.print(OutputFormat::Table, false);
        say!("Upgrade not started. {GUIDE}#docker-compose-upgrade");
        retry(false);
        return Ok(code);
    };
    if !automated(&plan, confirmation) {
        return Err("--confirm requires the exact target and no active rules or manual steps.");
    }
    let from = plan.from.as_deref().ok_or(UNKNOWN)?;
    say!(
        "Upgrade prefixd {from} to {target}\nRelease verified. Both versions accept the configuration."
    );
    let deployment = admission.deployment;
    let rt = Runtime::derive(
        &deployment,
        plan.config_digest.as_deref().ok_or(UNKNOWN)?,
        admission.old,
        admission.new,
    )?;
    let pins = Pins::capture(&rt.old, &rt.new)?;
    rt.verify_layout().await?;
    rt.ensure_images().await?;
    rt.cleanup_helpers().await?;
    let helper = rt.launch_helper().await?;
    let result = async {
        let pg = &deployment.postgres_id;
        barrier("rehearsal")?;
        let rehearsal = bridge::rehearse(pg, &parent, &helper.id).await?;
        let backup = parent.join(rehearsal.backup);
        say!("Backup tested: {}", backup.display());
        let schema = plan.schema.ok_or(UNKNOWN)?;
        say!(
            "Database change: {schema} to {}, {} ms on the copy.",
            plan.schema_after.ok_or(UNKNOWN)?,
            rehearsal.migrate_ms
        );
        let mut request = HelperRequest {
            owner: plan.database_owner.clone().ok_or(UNKNOWN)?,
            lease: None,
            copy_ms: rehearsal.copy_ms,
            migration_ms: rehearsal.migrate_ms,
        };
        if plan.leased.ok_or(UNKNOWN)? > 0 {
            let seconds = u32::try_from(plan.lease_seconds.ok_or(UNKNOWN)?).map_err(|_| UNKNOWN)?;
            let measured = request.copy_ms.max(5000) * 2 + request.migration_ms.max(5000) * 3;
            if measured > 80_000 {
                say!("Copy and migration need {measured} ms of the 80000 ms available.");
                return Err("The database is too slow for a leased upgrade.");
            }
            request.lease = Some(LeaseSpec {
                seconds,
                incarnation: None,
                sequence: None,
                boot_id: None,
                latest_boot_ms: None,
            });
        }
        if !confirm(&plan, confirmation, &request) {
            return Err("Confirmation not received.");
        }
        let mut fresh = Plan::default();
        host::preview(client, &mut fresh).await;
        let current = compose::preview(from, compose::platform().await?, &mut fresh)
            .await
            .ok_or(CHANGED)?;
        database::inspect(&current, &mut fresh).await;
        configuration::inspect(&current, &mut fresh).await;
        if !fresh.refusals.is_empty() || !fresh.unverified.is_empty() {
            for reason in fresh.refusals.iter().chain(&fresh.unverified) {
                say!("{reason}");
            }
            retry(false);
            return Ok(ExitCode::from(if fresh.refusals.is_empty() {
                8
            } else {
                7
            }));
        }
        if current.postgres_id != *pg
            || current.controller_id != deployment.controller_id
            || fresh.from != plan.from
            || fresh.schema != plan.schema
            || fresh.database_owner != plan.database_owner
            || fresh.config_digest != plan.config_digest
            || fresh.leased != plan.leased
            || fresh.unleased != plan.unleased
            || fresh.speaker_version != plan.speaker_version
            || fresh.running_schema != plan.running_schema
            || fresh.running_owner != plan.running_owner
            || fresh.lease_seconds != plan.lease_seconds
            || !automated(&fresh, confirmation)
            || pins.new_active()?
        {
            return Err(CHANGED);
        }
        let copy = bridge::copy_name()?;
        let failed = format!(
            "prefixd_failed_{}",
            Timestamp::now().strftime("%Y%m%d_%H%M%S")
        );
        let status = rollback::status(pg, &copy, &failed).await?;
        if status.schema != schema
            || status.copy.is_some()
            || status.failed.is_some()
            || status.ready
        {
            return Err(UNKNOWN);
        }
        let mut state = Attempt {
            from: from.to_owned(),
            target: target.into(),
            build: option_env!("PREFIXD_BUILD_SHA").map(str::to_owned),
            runtime: rt.clone(),
            pins,
            phase: Phase::Stopping,
            cluster: status.cluster,
            live_oid: status.live,
            copy_oid: None,
            copy,
            failed,
            schema,
            backup,
            request,
            latest: None,
        };
        state
            .forward(
                pg,
                &helper.id,
                plan.postgres_major.ok_or(UNKNOWN)?,
                &current.controller_id,
            )
            .await
    }
    .await;
    rt.remove_helper(&helper).await?;
    result
}

impl Attempt {
    async fn status(&self, pg: &str) -> Result<Status> {
        let status = rollback::status(pg, &self.copy, &self.failed).await?;
        if status.cluster != self.cluster {
            return Err("The PostgreSQL cluster changed. Check the data volume.");
        }
        Ok(status)
    }

    async fn failure(&self) -> ExitCode {
        let running = self
            .runtime
            .container(Role::Controller)
            .await
            .is_ok_and(|c| c.is_some_and(|c| c.running && !c.restarting));
        if running {
            say!("Controller running. Upgrade incomplete.");
        } else {
            say!("PREFIXD IS NOT RUNNING OR COULD NOT BE REACHED. New attacks may get no rule.");
        }
        say!(
            "Tested backup: {}\n{GUIDE}#one-way-restore-drill",
            self.backup.display()
        );
        retry(self.phase == Phase::Restored);
        ExitCode::from(if running { 1 } else { 14 })
    }

    async fn forward(
        &mut self,
        pg: &str,
        helper: &str,
        major: u64,
        old_id: &str,
    ) -> Result<ExitCode> {
        let seconds = self.request.lease.as_ref().map_or(0, |l| l.seconds);
        let prepared = bridge::prepare(
            helper,
            &self.request,
            Duration::from_secs(u64::from(seconds) + 10),
        )
        .await?;
        if let Some(lease) = &mut self.request.lease {
            let generation = prepared.lease.ok_or(UNKNOWN)?;
            lease.incarnation = Some(generation.incarnation);
            lease.sequence = Some(generation.sequence);
            lease.boot_id = Some(boot_id()?);
            let window = 240 + u64::from(seconds);
            lease.latest_boot_ms = Some(bridge::boot_ms()? + 1000 * window);
            self.latest = Some(Timestamp::now() + Duration::from_secs(window));
        }
        protect()?;
        journal::save(self)?;
        let mut hold = Hold::start(helper, &self.request).await?;
        if hold.next(READ).await? != HoldEvent::Waiting {
            return Err(UNKNOWN);
        }
        barrier("waiting")?;
        say!("Stopping {} at {}.", self.from, Timestamp::now());
        if let Some(end) = self.latest {
            say!("Planned latest lease end: {end}.");
        }
        self.runtime.stop_controller().await?;
        barrier("stopped")?;
        let mut handoff = Handoff::BeforeCopy;
        if let Err(reason) = self
            .copy_and_pin(pg, helper, major, &mut hold, &mut handoff)
            .await
        {
            let _ = hold.close(READ).await;
            if matches!(handoff, Handoff::Uncertain | Handoff::Pinned)
                || matches!(self.pins.new_active(), Ok(true))
            {
                return Err(reason);
            }
            say!("Upgrade stopped before handoff: {reason}");
            return self
                .restart_original(pg, helper, old_id, handoff == Handoff::Copied)
                .await;
        }
        let mut watch = if seconds == 0 {
            hold.wait_exit(READ).await?;
            None
        } else {
            Some(hold)
        };
        self.start_new(pg, helper, &mut watch).await
    }

    async fn copy_and_pin(
        &mut self,
        pg: &str,
        helper: &str,
        major: u64,
        hold: &mut Hold,
        handoff: &mut Handoff,
    ) -> Result<()> {
        if hold.next(READ).await? != HoldEvent::Fenced
            || (self.request.lease.is_some() && hold.next(READ).await? != HoldEvent::Held)
        {
            return Err(UNKNOWN);
        }
        let dir = bridge::data_directory(major).ok_or(UNKNOWN)?;
        let mut event = hold.next(READ).await?;
        for attempt in 0..2 {
            let HoldEvent::Space { required } = event else {
                return Err(UNKNOWN);
            };
            // The helper waits five seconds for a space reply. A slow Docker
            // exec before dispatch must not turn into an ambiguous copy.
            let free = timeout(Duration::from_secs(4), bridge::container_free(pg, dir))
                .await
                .map_err(|_| "Docker timed out measuring database space.")?
                .ok_or("Cannot measure free space on the database volume.")?;
            if free < required || attempt > 0 {
                say!("Database volume: {free} bytes free, {required} required.");
            }
            if attempt == 0 && free < required {
                return Err("Insufficient space for the database copy.");
            }
            if hold.try_wait()? {
                return Err("The helper stopped before the space check completed.");
            }
            *handoff = Handoff::Uncertain;
            hold.space(free).await?;
            event = hold
                .next(Duration::from_millis(
                    2 * self.request.copy_ms.max(5000) + 6000,
                ))
                .await?;
            if event == HoldEvent::NotCopied {
                *handoff = Handoff::BeforeCopy;
                return Err("PostgreSQL did not make the copy.");
            }
            if event == HoldEvent::Copied {
                break;
            }
        }
        if event != HoldEvent::Copied {
            return Err(UNKNOWN);
        }
        *handoff = Handoff::Copied;
        barrier("copied")?;
        let db = self.status(pg).await?;
        if db.live != self.live_oid || db.ready || db.schema != self.schema || db.failed.is_some() {
            return Err(UNKNOWN);
        }
        self.copy_oid = Some(db.copy.ok_or(UNKNOWN)?);
        self.runtime.verify_config_in(helper).await?;
        self.runtime.verify_layout().await?;
        self.phase = Phase::Final;
        journal::save(self)?;
        say!("Database copied.");
        barrier("final")?;
        self.pins.set(&self.runtime.new, true)?;
        *handoff = Handoff::Pinned;
        hold.release(READ).await?;
        barrier("pinned")
    }
}

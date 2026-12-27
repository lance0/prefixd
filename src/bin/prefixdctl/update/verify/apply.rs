//! Host-only Compose upgrade. The journal precedes every irreversible handoff.
use super::{
    OutputFormat,
    bridge::{self, HelperRequest, Hold, HoldEvent, LeaseSpec},
    compose, configuration, database,
    helper::MEASURED_BUDGET_MS,
    host,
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
const HANDSHAKE: Duration = Duration::from_secs(25);
const REPORT: Duration = Duration::from_secs(30);
const NO_REPORT: &str = "Speaker rules and lease end: unknown.";
const PRE_STOP: &str = "Upgrade not started. Correct the problem before trying again.";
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
    ForwardOnly,
    Ready,
}

#[derive(PartialEq)]
enum Handoff {
    BeforeCopy,
    Uncertain,
    Copied,
    Pinned,
}

impl Handoff {
    fn restart_original(&self, new_pins: bool) -> bool {
        !new_pins && matches!(self, Self::BeforeCopy | Self::Copied)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    // Use this invocation's endpoint and token path, never the journal's.
    #[serde(skip)]
    retry_prefix: String,
    from: String,
    target: String,
    build: Option<String>,
    runtime: Runtime,
    ingress: bool,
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

pub(super) fn barrier(_step: &str) -> Result<()> {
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

fn check_rules(plan: &Plan, leased: u64, unleased: u64) -> Result<()> {
    if (plan.leased.ok_or(UNKNOWN)? == 0) != (leased == 0)
        || (plan.unleased.ok_or(UNKNOWN)? == 0) != (unleased == 0)
    {
        return Err("The mix of leased and unleased rules changed. Run the upgrade check again.");
    }
    Ok(())
}

fn confirm(plan: &Plan, confirmation: Option<&str>, request: &HelperRequest) -> bool {
    let target = plan::target_version();
    say!("For about a minute nobody can withdraw a rule or protect a new attack.");
    if let Some(lease) = &request.lease {
        say!(
            "With leased rules, allow up to four minutes for both starts under normal conditions."
        );
        say!(
            "A failed start can shorten protection to one lease ({} seconds). The planned latest end is {} seconds after the stop. A slow stop or late renewal can delay it.",
            lease.seconds,
            240 + lease.seconds
        );
        say!(
            "If this command is killed and the new version keeps failing, the limit is not enforced. Run the command again."
        );
    } else {
        say!(
            "Without leased rules, allow up to ten minutes per start plus three times the measured migration time. A minute without progress ends a start."
        );
    }
    say!(
        "If {target} never becomes ready, prefixd goes back by itself only if the old configuration passes and the database checks find no conflicting work."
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

pub(crate) fn retry_prefix(api: &str, token_file: Option<&std::path::Path>) -> String {
    let mut command = String::from("prefixdctl");
    if api != crate::DEFAULT_API {
        command.push_str(" --api ");
        command.push_str(&crate::shell_quote(&crate::endpoint_without_credentials(
            api,
        )));
    }
    if let Some(path) = token_file {
        command.push_str(" --token-file ");
        match path.to_str().filter(|s| !s.chars().any(char::is_control)) {
            Some(s) => command.push_str(&crate::shell_quote(s)),
            None => command.push_str("\"${TOKEN_FILE:?Set TOKEN_FILE to the original path}\""),
        }
    }
    command
}

async fn nothing_to_restore(client: Option<&crate::Client>) -> ExitCode {
    // Public liveness needs no credentials. Never forward a token or cookie.
    let running = async {
        let client = client?;
        let url = format!("{}/v1/health", client.base_url.trim_end_matches('/'));
        let bytes = crate::update::get(&client.http, &url).await.ok()?;
        let health: crate::update::Health = serde_json::from_slice(&bytes).ok()?;
        super::super::version(&health.version)
    };
    if let Ok(Some([major, minor, patch])) = timeout(READ, running).await {
        say!("Nothing to take back. prefixd {major}.{minor}.{patch} is running.");
        ExitCode::SUCCESS
    } else {
        say!("Nothing to take back. Could not confirm the running version.");
        ExitCode::from(14)
    }
}

pub(crate) async fn run(
    target: Option<String>,
    confirm: Option<String>,
    mut retry_prefix: String,
    client: Option<crate::Client>,
    format: OutputFormat,
) -> ExitCode {
    let back = target.is_none();
    if target
        .as_deref()
        .is_some_and(|s| s != plan::target_version())
        || matches!(format, OutputFormat::Json)
    {
        say!(
            "Refused. Use the target release's prefixdctl and text output. {GUIDE}#upgrade-the-bundled-compose-installation"
        );
        return ExitCode::from(7);
    }
    let _lock = match journal::lock() {
        Ok(lock) => lock,
        Err(msg) => {
            say!("Refused. {msg} {GUIDE}#upgrade-the-bundled-compose-installation");
            return ExitCode::from(7);
        }
    };
    let result = async {
        if let Some(mut state) = journal::load::<Attempt>()? {
            if confirm.is_some() {
                return Err("Do not pass --confirm when recovering an interrupted upgrade.");
            }
            state.retry_prefix = std::mem::take(&mut retry_prefix);
            let resumed = state.resume(back).await;
            retry_prefix = state.retry_prefix;
            if let Some(code) = resumed? {
                return Ok(code);
            }
            if let Some(client) = &client {
                host::wait_for_restart(client).await?;
            }
        }
        if back {
            return Ok(nothing_to_restore(client.as_ref()).await);
        }
        start(
            client
                .as_ref()
                .ok_or("Cannot initialize the controller client.")?,
            confirm.as_deref(),
            &retry_prefix,
        )
        .await
    }
    .await;
    match result {
        Ok(code) => code,
        Err(reason) => {
            say!("{reason}");
            match journal::load::<Attempt>() {
                Ok(Some(mut state)) => {
                    state.retry_prefix = retry_prefix;
                    state.failure(None).await
                }
                Err(_) => {
                    say!(
                        "Cannot establish upgrade state. Keep both databases. Check .prefixd/update.json and its permissions. {GUIDE}#one-way-restore-drill"
                    );
                    say!("{NO_REPORT}");
                    ExitCode::from(14)
                }
                Ok(None) => {
                    say!("{PRE_STOP} {GUIDE}#upgrade-the-bundled-compose-installation");
                    ExitCode::from(7)
                }
            }
        }
    }
}

async fn start(
    client: &crate::Client,
    confirmation: Option<&str>,
    retry_prefix: &str,
) -> Result<ExitCode> {
    // A stale scratch database itself fails inventory. Check the speaker before
    // cleaning it up, then assess the deployment again with a fresh inventory.
    if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty())
        && bridge::has_rehearsal(&PathBuf::from(home).join("prefixd-backup"))?
    {
        let mut probe = Plan::default();
        host::preview(client, &mut probe).await;
        if let Some(from) = probe.from.clone()
            && let Ok(platform) = compose::platform().await
            && let Some(d) = compose::preview(&from, platform, &mut probe).await
        {
            database::inspect(&d, &mut probe).await;
            let inventory_refusals = probe.refusals.len();
            configuration::inspect(&d, &mut probe).await;
            if probe.bound_speaker.is_some()
                && probe.unverified.is_empty()
                && probe.refusals.len() == inventory_refusals
            {
                bridge::cleanup_rehearsal(&d.postgres_id, &bridge::backup_parent()?).await?;
            }
        }
    }
    let target = plan::target_version();
    let (plan, admission) = plan::assess(target.into(), Some(client)).await;
    let Some(admission) = admission else {
        let intermediate = match plan.from.as_deref() {
            Some("0.31.0") => Some("v0310--0311"),
            Some("0.31.1") if target != "0.32.0" => Some("v0311--0320"),
            _ => None,
        };
        let code = plan.print(OutputFormat::Table, false);
        if let Some(section) = intermediate {
            say!("Upgrade to 0.32.0 first. Follow the upgrade guide: {GUIDE}#{section}");
        }
        say!("{PRE_STOP} {GUIDE}#upgrade-the-bundled-compose-installation");
        return Ok(code);
    };
    if !automated(&plan, confirmation) {
        return Err("--confirm requires the exact target and no active rules or manual steps.");
    }
    let parent = bridge::backup_parent()?;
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
        let owner = plan.database_owner.as_deref().ok_or(UNKNOWN)?;
        bridge::report(&helper.id, owner, true, REPORT).await?;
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
            if measured > MEASURED_BUDGET_MS {
                say!("Copy and migration need {measured} ms of the {MEASURED_BUDGET_MS} ms available.");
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
        let (leased, unleased) = database::current_rules(pg).await?;
        say!("Active rules: {leased} with a lease, {unleased} without.");
        check_rules(&plan, leased, unleased)?;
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
            say!("{PRE_STOP} {GUIDE}#upgrade-the-bundled-compose-installation");
            return Ok(ExitCode::from(if fresh.refusals.is_empty() {
                8
            } else {
                7
            }));
        }
        check_rules(
            &plan,
            fresh.leased.ok_or(UNKNOWN)?,
            fresh.unleased.ok_or(UNKNOWN)?,
        )?;
        if current.postgres_id != *pg
            || current.controller_id != deployment.controller_id
            || fresh.from != plan.from
            || fresh.schema != plan.schema
            || fresh.database_owner != plan.database_owner
            || fresh.config_digest != plan.config_digest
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
            retry_prefix: retry_prefix.to_owned(),
            from: from.to_owned(),
            target: target.into(),
            build: option_env!("PREFIXD_BUILD_SHA").map(str::to_owned),
            runtime: rt.clone(),
            ingress: rt
                .container(Role::Ingress)
                .await?
                .is_some_and(|c| c.running),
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
        let result = state
            .forward(
                pg,
                &helper.id,
                plan.postgres_major.ok_or(UNKNOWN)?,
                &current.controller_id,
            )
            .await;
        state.outcome(result, &helper.id).await
    }
    .await;
    cleanup(&rt, &helper).await;
    result
}

async fn cleanup(rt: &Runtime, helper: &super::runtime::Helper) {
    if let Err(reason) = rt.remove_helper(helper).await {
        say!("Helper cleanup failed: {reason} The upgrade result is unchanged.");
    }
}

impl Attempt {
    fn retry(&self, back: bool) {
        if back {
            say!("Next: {} update back", self.retry_prefix);
        } else {
            say!(
                "Next: {} update apply {}",
                self.retry_prefix,
                plan::target_version()
            );
        }
    }

    async fn status(&self, pg: &str) -> Result<Status> {
        let status = rollback::status(pg, &self.copy, &self.failed).await?;
        if status.cluster != self.cluster {
            return Err("The PostgreSQL cluster changed. Check the data volume.");
        }
        Ok(status)
    }

    async fn outcome(&self, result: Result<ExitCode>, helper: &str) -> Result<ExitCode> {
        match result {
            Err(reason) if matches!(journal::load::<Attempt>(), Ok(Some(_))) => {
                say!("{reason}");
                Ok(self.failure(Some(helper)).await)
            }
            other => other,
        }
    }

    async fn failure(&self, helper: Option<&str>) -> ExitCode {
        let running = self.runtime.controller_ready().await;
        if running {
            say!("Controller running. Upgrade incomplete.");
        } else {
            say!("PREFIXD IS NOT RUNNING OR COULD NOT BE REACHED. New attacks may get no rule.");
            if let Some(id) = helper {
                self.report(id).await;
            } else {
                say!("{NO_REPORT}");
            }
        }
        say!(
            "Tested backup: {}\n{GUIDE}#one-way-restore-drill",
            self.backup.display()
        );
        self.retry(matches!(self.phase, Phase::Returning | Phase::Restored));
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
            Duration::from_secs(u64::from(seconds)) + HANDSHAKE,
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
        if hold.next(HANDSHAKE).await? != HoldEvent::Waiting {
            return Err(UNKNOWN);
        }
        barrier("waiting")?;
        say!("Stopping {} at {}.", self.from, Timestamp::now());
        if let Some(end) = self.latest {
            say!("Planned latest lease end: {end}.");
        }
        let mut handoff = Handoff::BeforeCopy;
        let stop = self.runtime.stop_controller().await;
        let result = async {
            stop?;
            barrier("stopped")?;
            self.copy_and_pin(pg, helper, major, &mut hold, &mut handoff)
                .await
        }
        .await;
        if let Err(reason) = result {
            let _ = hold.close(READ).await;
            // A hand edit can make the file unrecognizable. Before publication
            // start the admitted ID directly, never recreate it from that file.
            if !handoff.restart_original(matches!(self.pins.new_active(), Ok(true))) {
                return Err(reason);
            }
            say!("Upgrade stopped before handoff: {reason}");
            if stop.is_err() {
                self.runtime.wait_for_stop(old_id).await?;
            }
            return self
                .restart_original(pg, helper, old_id, handoff == Handoff::Copied)
                .await;
        }
        let mut watch = if seconds == 0 {
            // Positive release, not docker exec teardown, ends this handoff.
            drop(hold);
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
        if hold.next(Duration::from_secs(85)).await? != HoldEvent::Fenced
            || (self.request.lease.is_some() && hold.next(READ).await? != HoldEvent::Held)
        {
            return Err(UNKNOWN);
        }
        let dir = bridge::data_directory(major).ok_or(UNKNOWN)?;
        let HoldEvent::Space { required } = hold.next(READ).await? else {
            return Err(UNKNOWN);
        };
        let free = timeout(Duration::from_secs(4), bridge::container_free(pg, dir))
            .await
            .map_err(|_| "Docker timed out measuring database space.")?
            .ok_or("Cannot measure free space on the database volume.")?;
        if free < required {
            say!("Database volume: {free} bytes free, {required} required.");
            return Err("Insufficient space for the database copy.");
        }
        barrier("space-checked")?;
        hold.space(free).await?;
        let mut event = hold.next(READ).await?;
        if event == HoldEvent::CopyReady {
            // A failed write may still have delivered permission.
            *handoff = Handoff::Uncertain;
            hold.copy().await?;
            event = hold
                .next(Duration::from_millis(
                    2 * self.request.copy_ms.max(5000) + 15_000,
                ))
                .await?;
        }
        match event {
            HoldEvent::NotCopied => {
                *handoff = Handoff::BeforeCopy;
                if let Ok(Some(free)) =
                    timeout(Duration::from_secs(4), bridge::container_free(pg, dir)).await
                {
                    say!("Database volume: {free} bytes free, {required} required.");
                }
                return Err("PostgreSQL did not make the copy.");
            }
            HoldEvent::UnfencedCopy if *handoff == Handoff::Uncertain => {
                *handoff = Handoff::Copied;
                return Err(
                    "The database copy was confirmed only after the controller fence was lost.",
                );
            }
            HoldEvent::Copied if *handoff == Handoff::Uncertain => *handoff = Handoff::Copied,
            _ => return Err(UNKNOWN),
        }
        // The helper accepts release for ten seconds. Leave time for the
        // write, and recheck the deadline after the synchronous file sync.
        let until = Instant::now() + Duration::from_secs(8);
        tokio::time::timeout_at(until, async {
            barrier("copied")?;
            let db = self.status(pg).await?;
            if db.live != self.live_oid
                || db.ready
                || db.schema != self.schema
                || db.failed.is_some()
            {
                return Err(UNKNOWN);
            }
            self.copy_oid = Some(db.copy.ok_or(UNKNOWN)?);
            self.runtime.verify_config_in(helper).await?;
            self.runtime.verify_layout().await?;
            self.phase = Phase::Final;
            journal::save(self)?;
            say!("Database copied.");
            barrier("final")?;
            if self
                .runtime
                .container(Role::Controller)
                .await?
                .is_some_and(|c| c.running || c.restarting)
            {
                return Err("A controller started during the copy. Keeping the old version.");
            }
            if hold.try_wait()? {
                return Err("The helper stopped before handoff.");
            }
            self.pins.set_before(&self.runtime.new, until)
        })
        .await
        .map_err(|_| journal::TOO_LATE)??;
        *handoff = Handoff::Pinned;
        hold.release(READ).await?;
        barrier("pinned")
    }
}

#[test]
fn retry_preserves_the_token_file_as_one_shell_argument() {
    use std::path::Path;
    assert_eq!(retry_prefix(crate::DEFAULT_API, None), "prefixdctl");
    assert_eq!(
        retry_prefix(crate::DEFAULT_API, Some(Path::new("operator's key/$file"))),
        r"prefixdctl --token-file 'operator'\''s key/$file'"
    );
    assert!(
        !retry_prefix(crate::DEFAULT_API, Some(Path::new("path\ninjected"))).contains("injected")
    );
}

#[test]
fn retry_quotes_the_invoked_endpoint_without_userinfo() {
    assert_eq!(
        retry_prefix("https://prefixd.example.net/operator's/$api", None),
        r"prefixdctl --api 'https://prefixd.example.net/operator'\''s/$api'"
    );
    assert_eq!(
        retry_prefix(
            "https://operator:private@prefixd.example.net:8443",
            Some(std::path::Path::new("token file"))
        ),
        "prefixdctl --api 'https://prefixd.example.net:8443' --token-file 'token file'"
    );
}

#[test]
fn a_lost_stop_reply_or_definite_rejection_can_restart_but_a_lost_copy_reply_cannot() {
    assert!(Handoff::BeforeCopy.restart_original(false));
    assert!(!Handoff::Uncertain.restart_original(false));
    assert!(Handoff::Copied.restart_original(false));
    assert!(!Handoff::Copied.restart_original(true));
    assert!(!Handoff::Pinned.restart_original(false));
}

#[test]
fn changing_rule_counts_only_invalidates_a_change_of_class() {
    let mut plan = Plan::default();
    plan.leased = Some(2);
    plan.unleased = Some(1);
    assert!(check_rules(&plan, 1, 3).is_ok());
    assert!(check_rules(&plan, 0, 1).is_err());
    assert!(check_rules(&plan, 2, 0).is_err());
    plan.leased = Some(0);
    plan.unleased = Some(0);
    assert!(check_rules(&plan, 1, 0).is_err());
    assert!(check_rules(&plan, 0, 1).is_err());
    assert!(check_rules(&plan, 0, 0).is_ok());
}

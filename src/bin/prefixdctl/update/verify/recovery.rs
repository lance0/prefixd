//! Recovery uses durable evidence. Neither a Docker exit nor a port failure proves
//! that the new controller did not accept a request.
use super::*;

const RETURNING: &str =
    "Going back could discard work. Keep the new images and follow the rollback guide.";
const FAILED: &str = "Neither version started. Fix the cause before retrying.";
const ORIGINAL_NOT_READY: &str = "The original controller is not ready. Docker keeps retrying if it exits. Check `docker logs --tail 50 prefixd`, fix the cause and wait for readiness before continuing.";

fn promoted(state: &Attempt, db: &Status) -> bool {
    Some(db.live) == state.copy_oid && db.failed == Some(state.live_oid) && db.copy.is_none()
}

fn remigrated(phase: Phase, swapped: bool, original: u32, current: u32) -> bool {
    current > original && (swapped || phase == Phase::Restored)
}

#[test]
fn only_a_retired_copy_forces_forward_after_another_migration() {
    assert!(remigrated(Phase::Restored, false, 46, 47));
    assert!(remigrated(Phase::Returning, true, 46, 47));
    assert!(!remigrated(Phase::Restored, false, 46, 46));
    assert!(!remigrated(Phase::Returning, false, 46, 47));
    assert!(!remigrated(Phase::Final, false, 46, 47));
}

async fn stop_watch(watch: &mut Option<Hold>) {
    if let Some(mut hold) = watch.take()
        && !hold.try_wait().unwrap_or(true)
    {
        let _ = hold.ready(READ).await;
    }
}

impl Attempt {
    pub(super) async fn report(&self, helper: &str) {
        match bridge::report(helper, &self.request.owner, false, REPORT).await {
            Ok(report) => {
                say!(
                    "Speaker: {} leased rules, {} unleased, {} expired blackholes.",
                    report.leased_rules,
                    report.unleased_rules,
                    report.expired_rules
                );
                if let Some(lease) = report.lease
                    && let Ok(now) = bridge::boot_ms()
                {
                    let left = (lease.remaining_ms as u64)
                        .saturating_sub(now.saturating_sub(report.boot_ms));
                    say!(
                        "Observed lease end: {}.",
                        Timestamp::now() + Duration::from_millis(left)
                    );
                } else if self.request.lease.is_some() {
                    say!("No live lease observed.");
                }
            }
            Err(_) => say!("{NO_REPORT}"),
        }
    }

    pub(super) async fn watch(&self, helper: &str) -> Option<Hold> {
        let lease = self.request.lease.as_ref()?;
        if lease.boot_id != boot_id().ok()
            || lease.latest_boot_ms?
                <= bridge::boot_ms().ok()? + (u64::from(lease.seconds) + 5) * 1000
        {
            say!("The original hold cannot be extended. Starting a controller without it.");
            return None;
        }
        match Hold::resume(helper, &self.request, HANDSHAKE).await {
            Ok(watch) => Some(watch),
            Err(_) => {
                say!(
                    "Cannot resume the original lease. Starting a controller without extending it."
                );
                None
            }
        }
    }

    pub(super) async fn resume(&mut self, back: bool) -> Result<Option<ExitCode>> {
        if self.target != plan::target_version()
            || self.build.as_deref() != option_env!("PREFIXD_BUILD_SHA")
            || self.copy != bridge::copy_name()?
        {
            return Err("Use the same target release's prefixdctl that started the upgrade.");
        }
        protect()?;
        let new = self.pins.new_active()?;
        self.runtime.verify_layout().await?;
        self.runtime.cleanup_helpers().await?;
        if !self
            .runtime
            .container(Role::Postgres)
            .await?
            .is_some_and(|c| c.running)
            || !self
                .runtime
                .container(Role::Speaker)
                .await?
                .is_some_and(|c| c.running)
        {
            self.runtime.start_support().await?;
            barrier("support")?;
            timeout(Duration::from_secs(60), async {
                loop {
                    if let Some(pg) = self.runtime.container(Role::Postgres).await?
                        && pg.running
                        && self.status(&pg.id).await.is_ok()
                    {
                        return Ok::<(), &'static str>(());
                    }
                    sleep(Duration::from_millis(500)).await;
                }
            })
            .await
            .map_err(|_| "PostgreSQL did not become available after startup.")??;
        }
        let pg = self
            .runtime
            .container(Role::Postgres)
            .await?
            .ok_or(UNKNOWN)?
            .id;
        let helper = self.runtime.launch_helper().await?;
        let result = self.recover(&pg, &helper.id, new, back).await;
        let result = match result {
            Err(reason) => self.outcome(Err(reason), &helper.id).await.map(Some),
            ok => ok,
        };
        cleanup(&self.runtime, &helper).await;
        result
    }

    async fn recover(
        &mut self,
        pg: &str,
        helper: &str,
        new: bool,
        back: bool,
    ) -> Result<Option<ExitCode>> {
        self.runtime.verify_config_in(helper).await?;
        let db = self.status(pg).await?;
        let swapped = promoted(self, &db);
        if !swapped
            && (db.live != self.live_oid
                || db.failed.is_some()
                || (self.copy_oid.is_some()
                    && db.copy != self.copy_oid
                    && !matches!(
                        self.phase,
                        Phase::Ready | Phase::Restored | Phase::ForwardOnly
                    )))
        {
            return Err(UNKNOWN);
        }
        // Once a return retired the copy, it can no longer prove that it is
        // safe to swap, even if the archive rename never ran.
        if remigrated(self.phase, swapped, self.schema, db.schema) {
            say!("The restored database was migrated again.");
            match db.copy {
                Some(oid) if Some(oid) == self.copy_oid => {
                    say!("Unused copy kept as {}.", self.copy)
                }
                Some(_) => return Err(UNKNOWN),
                None => say!("No unused copy remains."),
            }
            self.phase = Phase::ForwardOnly;
        }
        if db.ready || matches!(self.phase, Phase::Ready | Phase::ForwardOnly) {
            if back {
                say!("No automatic rollback is possible. Continue with the new version.");
            }
            self.pins.set(&self.runtime.new, true)?;
            if db.ready {
                self.phase = Phase::Ready;
            }
            journal::save(self)?;
            let mut watch = if db.ready {
                None
            } else {
                self.watch(helper).await
            };
            return self.start_new(pg, helper, &mut watch).await.map(Some);
        }
        if swapped || self.phase == Phase::Restored {
            if db.schema != self.schema {
                return Err(RETURNING);
            }
            if !swapped && db.copy.is_some() {
                if db.copy != self.copy_oid {
                    return Err(UNKNOWN);
                }
                self.archive(pg, &db).await?;
            }
            let mut watch = self.watch(helper).await;
            return self.restore(pg, helper, &mut watch).await.map(Some);
        }
        if !new && db.schema == self.schema && matches!(self.phase, Phase::Stopping | Phase::Final)
        {
            // With old pins even a final copy can be stale. Never consume it.
            if let Some(old) = self.runtime.container(Role::Controller).await?
                && (old.running || old.restarting)
            {
                if !self
                    .runtime
                    .container_matches(Role::Controller, &self.runtime.old[0])
                    .await?
                {
                    return Err(CHANGED);
                }
                // A premature retry must not turn the old container's prior
                // exits into a failed two-version return and stop it.
                if old.restarting || !self.runtime.controller_ready().await {
                    return Err(ORIGINAL_NOT_READY);
                }
            }
            self.copy_oid = db.copy;
            self.phase = Phase::Restored;
            journal::save(self)?;
            self.archive(pg, &db).await?;
            let mut watch = self.watch(helper).await;
            let code = self.restore(pg, helper, &mut watch).await?;
            if back {
                return Ok(Some(code));
            }
            say!("The previous attempt ended before handoff. Checking the installation again.");
            return Ok(None);
        }
        if self.copy_oid.is_none() || db.copy != self.copy_oid {
            return Err(UNKNOWN);
        }
        let mut watch = self.watch(helper).await;
        if back || self.phase == Phase::Returning {
            return self.go_back(pg, helper, &mut watch).await.map(Some);
        }
        configuration::check_new(&self.runtime).await?;
        self.pins.set(&self.runtime.new, true)?;
        self.phase = Phase::Final;
        journal::save(self)?;
        self.start_new(pg, helper, &mut watch).await.map(Some)
    }

    async fn archive(&self, pg: &str, db: &Status) -> Result<()> {
        if db.copy.is_none() {
            return Ok(());
        }
        let name = format!(
            "{}_{}_{:.8}",
            self.copy,
            Timestamp::now().strftime("%Y%m%d_%H%M%S"),
            Uuid::new_v4().simple().to_string()
        );
        rollback::archive(pg, &self.copy, &name, db).await?;
        say!("Earlier copy kept as {name}.");
        Ok(())
    }

    async fn wait_controller(&self, pg: &str, new: bool, watch: &mut Option<Hold>) -> Result<()> {
        let leased = self.request.lease.is_some();
        let idle = Duration::from_secs(if leased { 30 } else { 60 });
        let migration = if new {
            Duration::from_millis(self.request.migration_ms.max(5000).saturating_mul(3))
        } else {
            Duration::ZERO
        };
        let absolute = Duration::from_secs(if leased { 30 } else { 600 }) + migration;
        let image = if new {
            &self.runtime.new[0]
        } else {
            &self.runtime.old[0]
        };
        timeout(absolute, async {
            let mut progress = Instant::now();
            let mut schema = self.schema;
            let mut restart_base = Some(0);
            loop {
                let ready = matches!(self.runtime.ready(Role::Controller, image).await, Ok(true));
                if ready && !new {
                    return Ok(());
                }
                if let Some(hold) = watch {
                    match hold.try_wait() {
                        Ok(false) => (),
                        Ok(true) => *watch = None,
                        Err(_) => {
                            say!("Lease watch stopped. Speaker protection is unknown; continuing controller startup.");
                            *watch = None;
                        }
                    }
                }
                // A probe failure is neither progress nor evidence that a
                // controller failed. Require the ready record in the same wait.
                let readable = if new {
                    match self.status(pg).await {
                        Ok(db) => {
                            if ready && db.ready {
                                return Ok(());
                            }
                            if db.migrating || db.schema > schema {
                                progress = Instant::now();
                                schema = db.schema;
                            }
                            true
                        }
                        Err(_) => {
                            // Docker may have restarted the controller repeatedly
                            // while PostgreSQL was down. Count fresh exits after
                            // recovery without moving either deadline.
                            restart_base = None;
                            barrier("unavailable")?;
                            false
                        }
                    }
                } else {
                    true
                };
                if readable && let Ok(Some(c)) = self.runtime.container(Role::Controller).await {
                    let restarts = c.restart_count.saturating_sub(*restart_base.get_or_insert(c.restart_count));
                    if restarts >= 2 || (restarts == 1 && c.status == "exited") {
                        return Err("The controller exited twice.");
                    }
                }
                if progress.elapsed() >= idle {
                    return Err(NOT_READY);
                }
                sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .map_err(|_| NOT_READY)?
    }

    async fn launch(&self, new: bool) -> Result<()> {
        if self.pins.new_active()? != new {
            return Err(CHANGED);
        }
        self.runtime.verify_layout().await?;
        let image = if new {
            &self.runtime.new[0]
        } else {
            &self.runtime.old[0]
        };
        if self
            .runtime
            .container(Role::Controller)
            .await?
            .is_some_and(|c| c.running || c.restarting)
            && self
                .runtime
                .container_matches(Role::Controller, image)
                .await?
        {
            return Ok(());
        }
        self.runtime.up_controller().await
    }

    pub(super) async fn start_new(
        &mut self,
        pg: &str,
        helper: &str,
        watch: &mut Option<Hold>,
    ) -> Result<ExitCode> {
        if !self.pins.new_active()? {
            return Err(CHANGED);
        }
        let startup = async {
            self.launch(true).await?;
            barrier("starting")?;
            self.wait_controller(pg, true, watch).await
        }
        .await;
        if let Err(reason) = startup {
            say!("{} failed: {reason}", self.target);
            let db = match self.status(pg).await {
                Ok(db) => db,
                Err(reason) => {
                    // Do not leave an unconfirmed launch in a restart loop or
                    // infer permission to swap from an unavailable database.
                    if self.phase != Phase::Ready || !self.runtime.controller_ready().await {
                        self.runtime.stop_controller_quick().await?;
                    }
                    return Err(reason);
                }
            };
            if db.ready
                || matches!(self.phase, Phase::Ready | Phase::ForwardOnly)
                || promoted(self, &db)
            {
                if !db.ready && (self.phase == Phase::ForwardOnly || promoted(self, &db)) {
                    let sessions = self.stop_target(pg).await?;
                    if !promoted(self, &db) && db.live != self.live_oid {
                        return Err(UNKNOWN);
                    }
                    self.drain_target(pg, db.live, sessions.as_ref()).await?;
                }
                stop_watch(watch).await;
                return Err(RETURNING);
            }
            return self.go_back(pg, helper, watch).await;
        }
        self.finish(pg, helper, watch).await
    }

    async fn finish(
        &mut self,
        pg: &str,
        helper: &str,
        watch: &mut Option<Hold>,
    ) -> Result<ExitCode> {
        stop_watch(watch).await;
        self.phase = Phase::Ready;
        journal::save(self)?;
        say!("{} ready at {}.", self.target, Timestamp::now());
        self.report(helper).await;
        barrier("dashboard")?;
        self.runtime.verify_config_in(helper).await?;
        self.runtime.verify_layout().await?;
        if !self.pins.new_active()? {
            return Err(CHANGED);
        }
        self.runtime.up_dashboard().await?;
        timeout(Duration::from_secs(60), async {
            while !self
                .runtime
                .ready(Role::Dashboard, &self.runtime.new[1])
                .await?
            {
                sleep(Duration::from_millis(300)).await;
            }
            Ok::<(), &'static str>(())
        })
        .await
        .map_err(|_| "Dashboard not ready. The controller upgrade is complete.")??;
        if !self
            .runtime
            .ready(Role::Controller, &self.runtime.new[0])
            .await?
        {
            return Err(
                "The new version became ready but is no longer answering. Nothing was rolled back.",
            );
        }
        self.complete().await?;
        say!("Dashboard ready. Done. prefixd {} is running.", self.target);
        for (text, link) in plan::points(&self.from).points("after") {
            say!("- {text}  {link}");
        }
        if self.copy_oid.is_some()
            && self
                .status(pg)
                .await
                .is_ok_and(|db| db.copy == self.copy_oid)
        {
            say!(
                "After checking the upgrade, remove the old copy: docker compose exec postgres dropdb -U prefixd {}",
                self.copy
            );
        }
        Ok(ExitCode::SUCCESS)
    }

    async fn stop_target(&self, pg: &str) -> Result<Option<rollback::ControllerSessions>> {
        let capture = async {
            let ip = self.runtime.controller_ip().await?;
            rollback::controller_sessions(pg, &ip).await
        };
        // Never hold up the stop for a failed probe. Without identities we
        // cannot terminate anything; the migration and swap guards still apply.
        let sessions = timeout(READ, capture).await.ok().and_then(Result::ok);
        self.runtime.stop_controller_quick().await?;
        if self
            .runtime
            .container(Role::Controller)
            .await?
            .is_some_and(|c| c.running || c.restarting)
        {
            return Err(CHANGED);
        }
        Ok(sessions)
    }

    async fn drain_target(
        &self,
        pg: &str,
        live: u32,
        sessions: Option<&rollback::ControllerSessions>,
    ) -> Result<()> {
        if sessions.is_some_and(|s| s.cluster != self.cluster || s.live != live) {
            return Err(UNKNOWN);
        }
        rollback::drain_controller(pg, sessions).await
    }

    async fn go_back(
        &mut self,
        pg: &str,
        helper: &str,
        watch: &mut Option<Hold>,
    ) -> Result<ExitCode> {
        let sessions = self.stop_target(pg).await?;
        self.phase = Phase::Returning;
        journal::save(self).map_err(|_| "prefixd is stopped. Cannot save the return to the old version. Check free space and permissions before running back.")?;
        self.drain_target(pg, self.live_oid, sessions.as_ref())
            .await?;
        barrier("rollback")?;
        // A scheduled Compose up may have restarted the failed image while
        // the return was being recorded. The swap guard still checks for writers.
        if self
            .runtime
            .container(Role::Controller)
            .await?
            .is_some_and(|c| c.running || c.restarting)
        {
            let sessions = self.stop_target(pg).await?;
            self.drain_target(pg, self.live_oid, sessions.as_ref())
                .await?;
        }
        let db = self.status(pg).await?;
        if db.ready {
            self.pins.set(&self.runtime.new, true)?;
            self.phase = Phase::Ready;
            journal::save(self)?;
            self.launch(true).await?;
            self.wait_controller(pg, true, watch).await?;
            return self.finish(pg, helper, watch).await;
        }
        if db.migrating {
            return Err("A migration is still running. Wait for it to finish before continuing.");
        }
        if db.live != self.live_oid
            || db.failed.is_some()
            || db.copy != self.copy_oid
            || db.copy.is_none()
        {
            return Err(UNKNOWN);
        }
        self.runtime.verify_config_in(helper).await?;
        self.runtime.verify_layout().await?;
        timeout(
            Duration::from_secs(60),
            configuration::check_old(&self.runtime),
        )
        .await
        .map_err(|_| "The old configuration check timed out.")??;
        if db.schema > self.schema {
            if !self.pins.new_active()? {
                return Err(CHANGED);
            }
            if let Err(reason) = rollback::swap(pg, &self.copy, &self.failed, &db).await {
                if rollback::newer_work(reason) {
                    // The copy is stale. An explicit apply must continue forward.
                    self.phase = Phase::Final;
                    journal::save(self)?;
                }
                return Err(reason);
            }
            barrier("swapped")?;
            let after = self.status(pg).await?;
            if !promoted(self, &after) || after.schema != self.schema {
                return Err(UNKNOWN);
            }
            say!("The failed database is kept: {}", self.failed);
        } else if db.schema == self.schema {
            // Save the no-swap decision before retiring the old copy.
            self.phase = Phase::Restored;
            journal::save(self)?;
            barrier("restored")?;
            self.archive(pg, &db).await?;
            barrier("archived")?;
        } else {
            return Err(UNKNOWN);
        }
        self.restore(pg, helper, watch).await
    }

    pub(super) async fn restart_original(
        &mut self,
        pg: &str,
        helper: &str,
        id: &str,
        copied: bool,
    ) -> Result<ExitCode> {
        // No migration or pin change was dispatched. Neither a fresh catalog
        // read nor space for another journal write is needed to start this ID.
        say!("Going back to {}.", self.from);
        if let Err(reason) = self.runtime.restart_original(id).await {
            say!(
                "The original start is unconfirmed. Check `docker ps -a` and `docker logs --tail 50 prefixd` before continuing."
            );
            return Err(reason);
        }
        if let Err(reason) = self.wait_controller(pg, false, &mut None).await {
            say!("Docker started prefixd {} again. {reason}", self.from);
            return Err(ORIGINAL_NOT_READY);
        }
        self.report(helper).await;
        if copied {
            let db = self.status(pg).await?;
            if db.live != self.live_oid
                || db.copy.is_none()
                || (self.copy_oid.is_some() && db.copy != self.copy_oid)
                || db.schema != self.schema
                || db.ready
            {
                return Err(UNKNOWN);
            }
            self.copy_oid = db.copy;
            self.phase = Phase::Restored;
            journal::save(self)?;
            self.archive(pg, &db).await?;
        }
        self.restored(Ok(())).await
    }

    async fn complete(&self) -> Result<()> {
        journal::clear()?;
        if self.ingress
            && let Err(reason) = self.runtime.ensure_ingress().await
        {
            say!("Warning: {reason}");
            say!("Check docker compose ps nginx and verify /v1/ready at your public address.");
        }
        Ok(())
    }

    async fn restored(&self, dashboard: Result<()>) -> Result<ExitCode> {
        self.complete().await?;
        say!(
            "prefixd {} is running again with your data. The upgrade was not done.",
            self.from
        );
        match dashboard {
            Ok(()) => self.retry(false),
            Err(reason) => {
                say!("The dashboard could not be restored: {reason}");
                say!("Next: docker compose up -d --no-deps dashboard");
            }
        }
        Ok(ExitCode::FAILURE)
    }

    pub(super) async fn restore(
        &mut self,
        pg: &str,
        helper: &str,
        watch: &mut Option<Hold>,
    ) -> Result<ExitCode> {
        self.phase = Phase::Restored;
        journal::save(self)?;
        self.pins.set(&self.runtime.old, false)?;
        barrier("oldpins")?;
        say!("Going back to {}.", self.from);
        let startup = async {
            self.launch(false).await?;
            self.wait_controller(pg, false, watch).await
        }
        .await;
        if let Err(reason) = startup {
            say!("{} failed: {reason}", self.from);
            self.runtime.stop_controller_quick().await?;
            if let Some(hold) = watch.take() {
                let _ = hold.close(READ).await;
            }
            return Err(FAILED);
        }
        stop_watch(watch).await;
        self.report(helper).await;
        self.restored(self.runtime.up_dashboard().await).await
    }
}

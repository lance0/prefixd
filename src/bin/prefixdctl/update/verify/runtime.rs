//! Host-side Docker runtime for apply and back. Every observation and command
//! is bounded and every error is a fixed string. Secrets stay in child process
//! environments and never in arguments, state or diagnostics.
use super::{
    CommandError, capture, capture_with,
    compose::{self, Deployment, Layout, Mount},
    configuration,
    policy::valid_digest,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::process::Command;
use uuid::Uuid;

const IMAGE_MISSING: &str =
    "A signed controller image is missing locally; retry after the image is available.";
const IMAGE_INSPECT: &str = "A local image could not be inspected; check Docker and retry.";
const IMAGE_PULL: &str =
    "A signed image could not be pulled; check registry access and Docker, then retry.";
const CONTAINER_INSPECT: &str =
    "The running containers could not be inspected; check Docker and retry.";
const CONTAINER_DUPLICATE: &str =
    "More than one container exists for a Compose service; remove duplicates and retry.";
const PROBE: &str = "The readiness probe did not answer; check Docker and retry.";
const HELPER_START: &str =
    "The temporary upgrade helper could not be started; check Docker and retry.";
const HELPER_REMOVE: &str =
    "The temporary upgrade helper could not be removed; check Docker and retry.";
const LAYOUT_CHANGED: &str = "The deployment files changed after the upgrade state was recorded; restore the original .env and Compose files and retry.";
const IDENTITY: &str = "The deployment identity is invalid; run update verify and retry.";
const INVALID_IMAGE: &str = "The signed image reference is invalid; run update verify and retry.";

const PULL_LIMIT: Duration = Duration::from_secs(900);
const HELPER_LIMIT: Duration = Duration::from_secs(60);
const HELPER_REMOVE_LIMIT: Duration = Duration::from_secs(30);
pub(super) const STOP_LIMIT: Duration = Duration::from_secs(75);
const QUICK_STOP_LIMIT: Duration = Duration::from_secs(25);
const UP_LIMIT: Duration = Duration::from_secs(90);
const SUPPORT_LIMIT: Duration = Duration::from_secs(120);
const PROBE_LIMIT: Duration = Duration::from_secs(10);

const HELPER_LABEL: &str = "prefixd.upgrade.helper=1";
const PROJECT_LABEL: &str = "prefixd.upgrade.project=";
const HELPER_PREFIX: &str = "prefixd-upgrade-helper-";

const INSPECT_FORMAT: &str = r#"{"id":{{json .Id}},"image_id":{{json .Image}},"running":{{json .State.Running}},"restarting":{{json .State.Restarting}},"status":{{json .State.Status}},"restart_count":{{json .RestartCount}}}"#;
const CONTROLLER_PROBE: &str = "timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080; printf \"GET /v1/ready HTTP/1.0\\r\\n\\r\\n\" >&3; read -r _ code _ <&3; [ \"$code\" = 200 ]'";
const DASHBOARD_PROBE: &str = "const c=new AbortController();setTimeout(()=>{c.abort();process.exit(1)},5000);fetch('http://127.0.0.1:3000/',{signal:c.signal}).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    Controller,
    Dashboard,
    Ingress,
    Postgres,
    Speaker,
}

#[derive(Deserialize)]
pub(super) struct ContainerInfo {
    pub(super) id: String,
    image_id: String,
    pub(super) running: bool,
    pub(super) restarting: bool,
    pub(super) status: String,
    pub(super) restart_count: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Runtime {
    pub(super) profile: String,
    pub(super) platform: String,
    pub(super) project: String,
    pub(super) overlays: Vec<String>,
    pub(super) network: String,
    pub(super) controller_user: String,
    pub(super) controller_mounts: Vec<Mount>,
    pub(super) old: [String; 2],
    pub(super) new: [String; 2],
    pub(super) config_digest: String,
    pub(super) env_digest: String,
    pub(super) layout_digest: String,
}

#[derive(Debug)]
pub(super) struct Helper {
    pub(super) id: String,
    pub(super) name: String,
}

fn valid_container_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_image_id(id: &str) -> bool {
    valid_digest(id)
}

fn valid_reference(reference: &str) -> bool {
    let Some((repository, digest)) = reference.split_once('@') else {
        return false;
    };
    !repository.is_empty()
        && !repository.contains('@')
        && !repository.contains(char::is_whitespace)
        && valid_digest(digest)
}

fn ingress_status(output: &[u8]) -> Option<u16> {
    std::str::from_utf8(output)
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn controller_network_ip(output: &[u8], network: &str) -> Option<String> {
    let networks: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(output).ok()?;
    if networks.len() != 1 {
        return None;
    }
    let (name, settings) = networks.iter().next()?;
    if name != network {
        return None;
    }
    let ip = settings["IPAddress"].as_str()?.trim();
    ip.parse::<std::net::IpAddr>().ok()?;
    Some(ip.to_owned())
}

impl Runtime {
    pub(super) fn derive(
        deployment: &Deployment,
        config_digest: &str,
        old: [String; 2],
        new: [String; 2],
    ) -> Result<Self, &'static str> {
        if deployment.profile != "rustbgpd"
            || deployment.project.is_empty()
            || deployment.network.is_empty()
            || deployment.controller_mounts.is_empty()
            || deployment.controller_user != "999:999"
            || !valid_digest(config_digest)
            || !valid_digest(&deployment.env_digest)
            || !valid_digest(&deployment.layout_digest)
            || !old
                .iter()
                .chain(new.iter())
                .all(|reference| valid_reference(reference))
        {
            return Err(IDENTITY);
        }
        Ok(Self {
            profile: deployment.profile.clone(),
            platform: deployment.platform.clone(),
            project: deployment.project.clone(),
            overlays: deployment.overlays.clone(),
            network: deployment.network.clone(),
            controller_user: deployment.controller_user.clone(),
            controller_mounts: deployment.controller_mounts.clone(),
            old,
            new,
            config_digest: config_digest.to_owned(),
            env_digest: deployment.env_digest.clone(),
            layout_digest: deployment.layout_digest.clone(),
        })
    }

    fn controller_service(&self) -> String {
        format!("prefixd-{}", self.profile)
    }

    async fn checked_layout(&self) -> Result<Layout, &'static str> {
        let layout = compose::read_layout().await?;
        if layout.profile != self.profile
            || layout.overlays != self.overlays
            || layout.project != self.project
            || layout.layout_digest != self.layout_digest
            || layout.env_digest != self.env_digest
        {
            return Err(LAYOUT_CHANGED);
        }
        Ok(layout)
    }

    pub(super) async fn verify_layout(&self) -> Result<(), &'static str> {
        self.checked_layout().await.map(|_| ())
    }

    pub(super) async fn controller_env(&self) -> Result<Vec<String>, &'static str> {
        let layout = self.checked_layout().await?;
        let environment = compose::controller_environment(&layout.config, &self.profile)?;
        Ok(environment
            .into_iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect())
    }

    pub(super) async fn verify_config_in(&self, container_id: &str) -> Result<(), &'static str> {
        configuration::verify_digest(container_id, &self.config_digest).await
    }

    pub(super) async fn image_id(&self, reference: &str) -> Result<Option<String>, &'static str> {
        if !valid_reference(reference) && !valid_image_id(reference) {
            return Err(INVALID_IMAGE);
        }
        let mut cmd = compose::docker();
        cmd.args(["image", "inspect", "--format", "{{.Id}}", reference]);
        match capture(cmd).await {
            Ok(output) => {
                let id = std::str::from_utf8(&output)
                    .map_err(|_| IMAGE_INSPECT)?
                    .trim();
                if !valid_image_id(id) {
                    return Err(IMAGE_INSPECT);
                }
                Ok(Some(id.to_owned()))
            }
            Err(CommandError::Exited(_)) => Ok(None),
            Err(_) => Err(IMAGE_INSPECT),
        }
    }

    pub(super) async fn local_image_id(&self, reference: &str) -> Result<String, &'static str> {
        self.image_id(reference).await?.ok_or(IMAGE_MISSING)
    }

    /// Pull only the signed image digests that are not present in the local store.
    pub(super) async fn ensure_images(&self) -> Result<(), &'static str> {
        for reference in self.old.iter().chain(self.new.iter()) {
            if !valid_reference(reference) {
                return Err(INVALID_IMAGE);
            }
            if self.image_id(reference).await?.is_some() {
                continue;
            }
            let mut cmd = compose::docker();
            cmd.args(["pull", "--platform", &self.platform, reference]);
            capture_with(cmd, PULL_LIMIT, None)
                .await
                .map_err(|_| IMAGE_PULL)?;
        }
        Ok(())
    }

    fn role_service(&self, role: Role) -> String {
        match role {
            Role::Controller => self.controller_service(),
            Role::Dashboard => "dashboard".to_owned(),
            Role::Ingress => "nginx".to_owned(),
            Role::Postgres => "postgres".to_owned(),
            Role::Speaker => self.profile.clone(),
        }
    }

    pub(super) async fn container(
        &self,
        role: Role,
    ) -> Result<Option<ContainerInfo>, &'static str> {
        let service = self.role_service(role);
        let project_filter = format!("label=com.docker.compose.project={}", self.project);
        let service_filter = format!("label=com.docker.compose.service={service}");
        let mut ps = compose::docker();
        ps.args([
            "ps",
            "-a",
            "--no-trunc",
            "--filter",
            &project_filter,
            "--filter",
            &service_filter,
            "--format",
            "{{.ID}}",
        ]);
        let ids = capture(ps).await.map_err(|_| CONTAINER_INSPECT)?;
        let ids = std::str::from_utf8(&ids).map_err(|_| CONTAINER_INSPECT)?;
        let mut lines = ids.lines().filter(|line| !line.is_empty());
        let Some(id) = lines.next() else {
            return Ok(None);
        };
        if lines.next().is_some() {
            return Err(CONTAINER_DUPLICATE);
        }
        if !valid_container_id(id) {
            return Err(CONTAINER_INSPECT);
        }
        let mut inspect = compose::docker();
        inspect.args([
            "inspect",
            "--type",
            "container",
            "--format",
            INSPECT_FORMAT,
            id,
        ]);
        let output = capture(inspect).await.map_err(|_| CONTAINER_INSPECT)?;
        let info: ContainerInfo = serde_json::from_slice(&output).map_err(|_| CONTAINER_INSPECT)?;
        if info.id != id || !valid_image_id(&info.image_id) {
            return Err(CONTAINER_INSPECT);
        }
        Ok(Some(info))
    }

    pub(super) async fn controller_ip(&self) -> Result<String, &'static str> {
        const UNAVAILABLE: &str =
            "The controller container address could not be read; check Docker and retry.";
        let Some(container) = self.container(Role::Controller).await? else {
            return Err(UNAVAILABLE);
        };
        if !container.running || container.image_id != self.local_image_id(&self.new[0]).await? {
            return Err(UNAVAILABLE);
        }
        let mut inspect = compose::docker();
        inspect.args([
            "inspect",
            "--type",
            "container",
            "--format",
            "{{json .NetworkSettings.Networks}}",
            &container.id,
        ]);
        let output = capture(inspect).await.map_err(|_| UNAVAILABLE)?;
        controller_network_ip(&output, &self.network).ok_or(UNAVAILABLE)
    }

    pub(super) async fn container_matches(
        &self,
        role: Role,
        reference: &str,
    ) -> Result<bool, &'static str> {
        let Some(container) = self.container(role).await? else {
            return Ok(false);
        };
        let expected = self.local_image_id(reference).await?;
        Ok(container.image_id == expected)
    }

    pub(super) async fn controller_ready(&self) -> bool {
        if let Ok(Some(c)) = self.container(Role::Controller).await
            && c.running
            && !c.restarting
        {
            return matches!(self.probe_controller(&c.id).await, Ok(true));
        }
        false
    }

    async fn probe_controller(&self, id: &str) -> Result<bool, &'static str> {
        let mut cmd = compose::docker();
        cmd.args(["exec", id, "bash", "-c", CONTROLLER_PROBE]);
        match capture_with(cmd, PROBE_LIMIT, None).await {
            Ok(_) => Ok(true),
            Err(CommandError::Exited(_)) => Ok(false),
            Err(_) => Err(PROBE),
        }
    }

    async fn probe_dashboard(&self, id: &str) -> Result<bool, &'static str> {
        for tool in ["bun", "node"] {
            let mut cmd = compose::docker();
            cmd.args(["exec", id, tool, "-e", DASHBOARD_PROBE]);
            match capture_with(cmd, PROBE_LIMIT, None).await {
                Ok(_) => return Ok(true),
                Err(CommandError::Exited(126 | 127)) => continue,
                Err(CommandError::Exited(_)) => return Ok(false),
                Err(_) => return Err(PROBE),
            }
        }
        Ok(false)
    }

    pub(super) async fn ready(&self, role: Role, reference: &str) -> Result<bool, &'static str> {
        let Some(container) = self.container(role).await? else {
            return Ok(false);
        };
        let expected = self.local_image_id(reference).await?;
        if !container.running || container.image_id != expected {
            return Ok(false);
        }
        match role {
            Role::Controller => self.probe_controller(&container.id).await,
            Role::Dashboard => self.probe_dashboard(&container.id).await,
            Role::Ingress | Role::Postgres | Role::Speaker => Err(PROBE),
        }
    }

    fn compose_command(&self, args: &[&str]) -> Result<Command, &'static str> {
        let cwd = std::env::current_dir().map_err(|_| LAYOUT_CHANGED)?;
        let mut cmd = compose::docker();
        cmd.current_dir(cwd);
        cmd.args([
            "compose",
            "--project-directory",
            ".",
            "--env-file",
            ".env",
            "--project-name",
            &self.project,
            "--profile",
            &self.profile,
            "-f",
            "docker-compose.yml",
        ]);
        for overlay in &self.overlays {
            cmd.args(["-f", overlay]);
        }
        cmd.args(args);
        Ok(cmd)
    }

    async fn compose_call(&self, args: &[&str], limit: Duration) -> Result<(), CommandError> {
        let cmd = self
            .compose_command(args)
            .map_err(|_| CommandError::Unavailable)?;
        capture_with(cmd, limit, None).await.map(|_| ())
    }

    pub(super) async fn stop_controller(&self) -> Result<(), &'static str> {
        let service = self.controller_service();
        self.compose_call(&["stop", "-t", "65", &service], STOP_LIMIT)
            .await
            .map_err(|error| match error {
                CommandError::TimedOut => {
                    "Docker did not finish stopping the controller in time; check the controller and Docker before continuing."
                }
                _ => "Docker could not stop the controller; check Docker and the controller container before continuing.",
            })
    }

    // A lost Compose reply can leave shutdown in progress. Docker accepts
    // `start` during that interval without scheduling a restart.
    pub(super) async fn wait_for_stop(&self, id: &str) -> Result<(), &'static str> {
        if !valid_container_id(id) {
            return Err(CONTAINER_INSPECT);
        }
        let mut cmd = compose::docker();
        cmd.args(["wait", id]);
        capture_with(cmd, STOP_LIMIT, None)
            .await
            .map(|_| ())
            .map_err(|_| "Cannot confirm that the original controller stopped. Check Docker before retrying.")
    }

    // Start exactly the container that passed admission. Do not let a changed
    // Compose file or a full deployment filesystem force a recreation.
    pub(super) async fn restart_original(&self, id: &str) -> Result<(), &'static str> {
        if !valid_container_id(id) {
            return Err(CONTAINER_INSPECT);
        }
        let mut cmd = compose::docker();
        cmd.args(["start", id]);
        capture_with(cmd, UP_LIMIT, None)
            .await
            .map(|_| ())
            .map_err(|_| "Docker could not restart the original controller.")
    }

    pub(super) async fn stop_controller_quick(&self) -> Result<(), &'static str> {
        let service = self.controller_service();
        self.compose_call(&["stop", "-t", "10", &service], QUICK_STOP_LIMIT)
            .await
            .map_err(|error| match error {
                CommandError::TimedOut => {
                    "Docker did not finish stopping the controller in time; check the controller and Docker before continuing."
                }
                _ => "Docker could not stop the controller; check Docker and the controller container before continuing.",
            })
    }

    async fn up(&self, service: &str) -> Result<(), CommandError> {
        self.compose_call(
            &[
                "up",
                "-d",
                "--no-deps",
                "--no-build",
                "--pull=never",
                service,
            ],
            UP_LIMIT,
        )
        .await
    }

    pub(super) async fn up_controller(&self) -> Result<(), &'static str> {
        self.up(&self.controller_service()).await
        .map_err(|error| match error {
            CommandError::TimedOut => {
                "Docker did not finish starting the controller in time; check the controller container and Docker."
            }
            _ => {
                "Docker could not start the controller; check the controller container, images and Docker."
            }
        })
    }

    pub(super) async fn up_dashboard(&self) -> Result<(), &'static str> {
        self.up("dashboard").await
        .map_err(|error| match error {
            CommandError::TimedOut => {
                "Docker did not finish replacing the dashboard in time; check the dashboard container and Docker."
            }
            _ => "Docker could not replace the dashboard; check the dashboard image, container and Docker.",
        })
    }

    pub(super) async fn ensure_ingress(&self) -> Result<(), &'static str> {
        const UNAVAILABLE: &str = "The API through nginx did not answer within 30 seconds.";
        const UNVERIFIED: &str = "The HTTPS proxy answered, but the API through nginx could not be verified with certificate validation.";
        let id = match self.container(Role::Ingress).await? {
            Some(c) if c.running => c.id,
            _ => {
                self.start_existing_or_create(&["nginx"])
                    .await
                    .map_err(|_| UNAVAILABLE)?;
                self.container(Role::Ingress).await?.ok_or(UNAVAILABLE)?.id
            }
        };
        // The bundled proxy caches the old controller address for ten seconds.
        // Ask the HTTP listener; without following redirects, an HTTPS nginx
        // answers 301 rather than failing on its certificate. Only a verified
        // HTTPS response counts as API ready.
        let mut redirected = false;
        let mut verified = false;
        let result = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let mut cmd = compose::docker();
                cmd.args([
                    "exec",
                    &id,
                    "curl",
                    "--silent",
                    "--max-time",
                    "3",
                    "--output",
                    "/dev/null",
                    "--write-out",
                    "%{http_code}",
                    "http://127.0.0.1/v1/ready",
                ]);
                let output = capture_with(cmd, PROBE_LIMIT, None).await.ok();
                if let Some(output) = output.as_deref() {
                    if ingress_status(output) == Some(200) {
                        return Ok(());
                    }
                    if ingress_status(output) == Some(301) {
                        redirected = true;
                        match self.https_ingress(&id).await {
                            Ok(Some(true)) => return Ok(()),
                            Ok(Some(false)) => verified = true,
                            Ok(None) => return Err(UNVERIFIED),
                            Err(()) => (),
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
        .await;
        match result {
            Ok(out) => out,
            Err(_) if redirected && !verified => Err(UNVERIFIED),
            Err(_) => Err(UNAVAILABLE),
        }
    }

    // Validate the HTTPS listener against the certificate nginx mounts. Only a
    // loopback name matching that certificate can be checked; an unrelated
    // public hostname cannot be inferred safely, so that case is unverified.
    async fn https_ingress(&self, id: &str) -> Result<Option<bool>, ()> {
        let mut cmd = compose::docker();
        cmd.args([
            "exec",
            id,
            "curl",
            "--silent",
            "--max-time",
            "3",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--cacert",
            "/etc/nginx/ssl/server.crt",
            "--resolve",
            "localhost:443:127.0.0.1",
            "https://localhost/v1/ready",
        ]);
        match capture_with(cmd, PROBE_LIMIT, None).await {
            Ok(output) => match ingress_status(&output) {
                Some(200) => Ok(Some(true)),
                Some(_) => Ok(Some(false)),
                None => Err(()),
            },
            Err(CommandError::Exited(51 | 58 | 59 | 60 | 66 | 77 | 80 | 90 | 91 | 127)) => Ok(None),
            Err(_) => Err(()),
        }
    }

    async fn start_existing_or_create(&self, services: &[&str]) -> Result<(), CommandError> {
        let mut cmd = self
            .compose_command(&[
                "up",
                "-d",
                "--no-deps",
                "--no-recreate",
                "--no-build",
                "--pull=never",
            ])
            .map_err(|_| CommandError::Unavailable)?;
        cmd.args(services);
        capture_with(cmd, SUPPORT_LIMIT, None).await.map(|_| ())
    }

    /// Start PostgreSQL and the speaker without recreating existing containers.
    pub(super) async fn start_support(&self) -> Result<(), &'static str> {
        let postgres = self.role_service(Role::Postgres);
        let speaker = self.role_service(Role::Speaker);
        self.start_existing_or_create(&[&postgres, &speaker]).await
        .map_err(|error| match error {
            CommandError::TimedOut => {
                "Docker did not finish starting PostgreSQL and the speaker in time; check their containers and Docker."
            }
            _ => {
                "Docker could not start PostgreSQL and the speaker; check their containers, images and Docker."
            }
        })
    }

    fn helper_read_only(mount: &Mount) -> bool {
        let target = mount.target.trim_end_matches('/');
        mount.read_only || target == "/etc/prefixd" || target.starts_with("/etc/prefixd/")
    }

    pub(super) async fn launch_helper(&self) -> Result<Helper, &'static str> {
        let environment = self.controller_env().await?;
        let mut mounts = Vec::with_capacity(self.controller_mounts.len());
        for mount in &self.controller_mounts {
            let spec =
                compose::mount_spec(mount, Self::helper_read_only(mount)).ok_or(HELPER_START)?;
            mounts.push(spec);
        }
        let name = format!("{HELPER_PREFIX}{}", Uuid::new_v4().simple());
        let project_label = format!("{PROJECT_LABEL}{}", self.project);
        let mut cmd = compose::docker();
        cmd.args([
            "run",
            "-d",
            "--pull=never",
            "--name",
            &name,
            "--label",
            HELPER_LABEL,
            "--label",
            &project_label,
            "--log-driver=none",
            "--network",
            &self.network,
            "--user",
            &self.controller_user,
            "--entrypoint",
            "/bin/sleep",
        ]);
        for mount in &mounts {
            cmd.args(["--mount", mount]);
        }
        configuration::apply_controller_env(&mut cmd, &environment).ok_or(HELPER_START)?;
        cmd.arg(&self.new[0]).arg("infinity");
        let output = capture_with(cmd, HELPER_LIMIT, None)
            .await
            .map_err(|_| HELPER_START)?;
        let id = std::str::from_utf8(&output)
            .map_err(|_| HELPER_START)?
            .trim()
            .to_owned();
        if !valid_container_id(&id) {
            return Err(HELPER_START);
        }
        Ok(Helper { id, name })
    }

    pub(super) async fn remove_helper(&self, helper: &Helper) -> Result<(), &'static str> {
        if !valid_container_id(&helper.id) || !helper.name.starts_with(HELPER_PREFIX) {
            return Err(HELPER_REMOVE);
        }
        let mut cmd = compose::docker();
        cmd.args(["rm", "-f", &helper.id]);
        capture_with(cmd, HELPER_REMOVE_LIMIT, None)
            .await
            .map(|_| ())
            .map_err(|_| HELPER_REMOVE)
    }

    /// Remove only helper containers created for this Compose project.
    pub(super) async fn cleanup_helpers(&self) -> Result<(), &'static str> {
        let project_filter = format!("label={PROJECT_LABEL}{}", self.project);
        let label_filter = format!("label={HELPER_LABEL}");
        let mut ps = compose::docker();
        ps.args([
            "ps",
            "-a",
            "--no-trunc",
            "--filter",
            &project_filter,
            "--filter",
            &label_filter,
            "--format",
            "{{.ID}}",
        ]);
        let output = capture(ps).await.map_err(|_| HELPER_REMOVE)?;
        let text = std::str::from_utf8(&output).map_err(|_| HELPER_REMOVE)?;
        let ids: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
        if ids.is_empty() {
            return Ok(());
        }
        if ids.iter().any(|id| !valid_container_id(id)) {
            return Err(HELPER_REMOVE);
        }
        let mut remove = compose::docker();
        remove.arg("rm").arg("-f").args(ids);
        capture_with(remove, HELPER_REMOVE_LIMIT, None)
            .await
            .map(|_| ())
            .map_err(|_| HELPER_REMOVE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployment() -> Deployment {
        Deployment {
            profile: "rustbgpd".into(),
            platform: "linux/amd64".into(),
            controller: "sha256:old".into(),
            dashboard: "sha256:old-dashboard".into(),
            postgres_id: String::new(),
            postgres_volume_major: None,
            controller_id: String::new(),
            controller_user: "999:999".into(),
            controller_env: None,
            controller_ip: String::new(),
            project: "prefixd".into(),
            overlays: Vec::new(),
            network: "prefixd_default".into(),
            controller_mounts: vec![Mount {
                kind: compose::MountKind::Volume,
                source: "prefixd_prefixd-config".into(),
                target: "/etc/prefixd".into(),
                read_only: false,
            }],
            env_digest: format!("sha256:{}", "a".repeat(64)),
            layout_digest: format!("sha256:{}", "b".repeat(64)),
        }
    }

    fn refs(n: u8) -> String {
        format!(
            "ghcr.io/lance0/prefixd@sha256:{}",
            format!("{n:02x}").repeat(32)
        )
    }

    #[test]
    fn derive_rejects_invalid_identity_and_accepts_signed_refs() {
        let digest = format!("sha256:{}", "c".repeat(64));
        let runtime = Runtime::derive(
            &deployment(),
            &digest,
            [refs(1), refs(2)],
            [refs(3), refs(4)],
        )
        .unwrap();
        assert_eq!(runtime.old[0], refs(1));
        assert_eq!(runtime.config_digest, digest);
        let mut wrong = deployment();
        wrong.controller_user = "0:0".into();
        assert!(Runtime::derive(&wrong, &digest, [refs(1), refs(2)], [refs(3), refs(4)]).is_err());
        assert!(
            Runtime::derive(
                &deployment(),
                &digest,
                ["evil:latest".into(), refs(2)],
                [refs(3), refs(4)]
            )
            .is_err()
        );
        assert!(
            Runtime::derive(
                &deployment(),
                "sha256:bad",
                [refs(1), refs(2)],
                [refs(3), refs(4)]
            )
            .is_err()
        );
        assert!(!runtime_json_has_secret(&runtime));
    }

    fn runtime_json_has_secret(runtime: &Runtime) -> bool {
        let text = serde_json::to_string(runtime).unwrap();
        text.contains("PREFIXD_OIDC_SECRET")
    }

    #[test]
    fn ingress_probe_reads_only_http_status() {
        assert_eq!(ingress_status(b"200\n"), Some(200));
        assert_eq!(ingress_status(b"301"), Some(301));
        assert_eq!(ingress_status(b"502 Bad Gateway\n"), Some(502));
        assert_eq!(ingress_status(b""), None);
        assert_eq!(ingress_status(b"not-http"), None);
    }

    #[test]
    fn controller_network_ip_requires_one_matching_valid_address() {
        let one = br#"{"prefixd_default":{"IPAddress":"172.18.0.9"}}"#;
        assert_eq!(
            controller_network_ip(one, "prefixd_default").as_deref(),
            Some("172.18.0.9")
        );
        assert_eq!(controller_network_ip(one, "other"), None);
        let many =
            br#"{"prefixd_default":{"IPAddress":"172.18.0.9"},"extra":{"IPAddress":"172.19.0.9"}}"#;
        assert_eq!(controller_network_ip(many, "prefixd_default"), None);
        let bad = br#"{"prefixd_default":{"IPAddress":"not-an-ip"}}"#;
        assert_eq!(controller_network_ip(bad, "prefixd_default"), None);
    }

    #[test]
    fn helper_mounts_config_read_only() {
        let config = Mount {
            kind: compose::MountKind::Volume,
            source: "config".into(),
            target: "/etc/prefixd/".into(),
            read_only: false,
        };
        let data = Mount {
            kind: compose::MountKind::Volume,
            source: "data".into(),
            target: "/data".into(),
            read_only: false,
        };
        let bind = Mount {
            kind: compose::MountKind::Bind,
            source: "/tmp/prefixd.yaml".into(),
            target: "/etc/prefixd/prefixd.yaml".into(),
            read_only: true,
        };
        assert!(Runtime::helper_read_only(&config));
        assert!(!Runtime::helper_read_only(&data));
        assert!(Runtime::helper_read_only(&bind));
    }

    #[test]
    fn compose_arguments_keep_saved_layout_and_never_include_env() {
        let runtime = Runtime::derive(
            &deployment(),
            &format!("sha256:{}", "c".repeat(64)),
            [refs(1), refs(2)],
            [refs(3), refs(4)],
        )
        .unwrap();
        let command = runtime
            .compose_command(&["stop", "-t", "10", "prefixd-rustbgpd"])
            .unwrap();
        let args: Vec<String> = command
            .as_std()
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(args.windows(2).any(|a| a == ["--project-name", "prefixd"]));
        assert!(args.windows(2).any(|a| a == ["--profile", "rustbgpd"]));
        assert!(!args.iter().any(|arg| arg.contains("SECRET")));
        let envs = command.as_std().get_envs().count();
        assert!(envs <= 2);
    }

    #[test]
    fn layout_digest_ignores_application_pins_but_not_other_images_or_env() {
        let base = serde_json::json!({
            "name": "prefixd",
            "x-controller": {"image": "old-controller", "environment": {"A": "1"}},
            "services": {
                "prefixd-rustbgpd": {"image": "old-controller", "environment": {"A": "1"}},
                "init": {"image": "old-controller"},
                "router-check": {"image": "old-controller", "read_only": true},
                "dashboard": {"image": "old-dashboard"},
                "rustbgpd": {"image": "speaker"},
                "postgres": {"image": "postgres"}
            }
        });
        let mut repinned = base.clone();
        for path in [
            "/x-controller/image",
            "/services/prefixd-rustbgpd/image",
            "/services/init/image",
            "/services/router-check/image",
            "/services/dashboard/image",
        ] {
            *repinned.pointer_mut(path).unwrap() = serde_json::json!("new");
        }
        assert_eq!(
            compose::layout_digest(&base),
            compose::layout_digest(&repinned)
        );
        let mut reader = repinned.clone();
        reader["services"]["router-check"]["image"] = serde_json::json!("unrelated");
        assert_ne!(
            compose::layout_digest(&base),
            compose::layout_digest(&reader)
        );
        repinned["services"]["router-check"]["read_only"] = serde_json::json!(false);
        assert_ne!(
            compose::layout_digest(&base),
            compose::layout_digest(&repinned)
        );
        let mut speaker = base.clone();
        speaker["services"]["rustbgpd"]["image"] = serde_json::json!("other-speaker");
        assert_ne!(
            compose::layout_digest(&base),
            compose::layout_digest(&speaker)
        );
        let mut env = base.clone();
        env["services"]["prefixd-rustbgpd"]["environment"]["A"] = serde_json::json!("2");
        assert_ne!(
            compose::env_digest(&base, "rustbgpd"),
            compose::env_digest(&env, "rustbgpd")
        );
    }

    #[test]
    fn mount_spec_marks_read_only_and_rejects_csv_delimiters() {
        let mount = Mount {
            kind: compose::MountKind::Bind,
            source: "/tmp/a,b".into(),
            target: "/etc/prefixd/prefixd.yaml".into(),
            read_only: false,
        };
        assert!(compose::mount_spec(&mount, true).is_none());
        let clean = Mount {
            source: "/tmp/a".into(),
            ..mount
        };
        assert_eq!(
            compose::mount_spec(&clean, true).as_deref(),
            Some("type=bind,source=/tmp/a,target=/etc/prefixd/prefixd.yaml,readonly")
        );
    }
}

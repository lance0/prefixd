//! Plan preflight for Compose files, rendered services and running containers.
use super::super::{capture, plan::Plan, policy::valid_digest};
use super::{
    BASE, Deployment, INVENTORY, Project, ProjectError, RUNNING, UNKNOWN, any_shadows, docker,
    expected_mounts, expected_network, observed_mounts, parse_project, source_ref,
};
use serde_json::Value;
use std::{collections::BTreeMap, env};

const CURRENT_BASE: &str = include_str!("../../../../../../docker-compose.yml");
const CURRENT_POSTGRES: &str = include_str!("../../../../../../docker-compose.postgres.yml");
const CURRENT_INVENTORY: &str = include_str!("../../../../../../docker-compose.inventory.yml");
const CURRENT_ROUTER: &str = include_str!("../../../../../../docker-compose.router.yml");
const CURRENT_HTTPS: &str = include_str!("../../../../../../docker-compose.https.yml");
const CURRENT_LAB: &str = include_str!("../../../../../../docker-compose.lab.yml");
const CURRENT_FASTNETMON: &str = include_str!("../../../../../../docker-compose.fastnetmon.yml");
// sha256sum of the unmodified files in the two published source tags.
const OLD_BASE_0310: &str = "f96e297d720ddfc59498ae13a9823d5e50a1b442c8c00399bf0feede5144454f";
const OLD_BASE_0311: &str = "bfd23f7b88de944c6ee637a60faafd6c8776f18f6540abc7df0dd4255b96e4ba";
const OLD_LAB_0311: &str = "dbfc24b401750ec021634555f5e456a2e5d6adab33691b1c1631a6bfd1c13050";
fn digest_of(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

const POSTGRES: &str = "docker-compose.postgres.yml";
const ROUTER: &str = "docker-compose.router.yml";
const HTTPS: &str = "docker-compose.https.yml";
const LAB: &str = "docker-compose.lab.yml";
const FASTNETMON: &str = "docker-compose.fastnetmon.yml";

const FORBIDDEN_FILES: &[&str] = &[
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "compose.override.yaml",
    "compose.override.yml",
    "docker-compose.override.yaml",
    "docker-compose.override.yml",
];

use super::OVERRIDES;

const GOBGP: &str = "GoBGP installs cannot be upgraded with this command yet; follow the Compose upgrade guide instead.";
const SHELL_OVERRIDE: &str = "Shell environment variables override Compose or Docker settings; unset them and run the command again.";
const EXTRA_COMPOSE_FILE: &str = "An additional Compose file is present in the project directory; move it away and keep only the shipped Compose files.";
const ENV_FORMAT: &str = "The .env file uses a format the command cannot read; restore the .env file written by the deployment bootstrap.";
const ENV_PROFILE: &str =
    "The .env file must select exactly one speaker profile; set COMPOSE_PROFILES to rustbgpd.";
const ENV_FILES: &str = "The .env file selects an unsupported Compose file; use docker-compose.yml with the shipped overlay files only.";
const BASE_LAYOUT: &str = "The docker-compose.yml file does not match a known release layout; restore the shipped docker-compose.yml.";
const POSTGRES_FILE_LAYOUT: &str = "The PostgreSQL Compose template does not match a known release layout; restore the shipped docker-compose.postgres.yml.";
const OVERLAY_LAYOUT: &str = "A selected Compose overlay does not match a known release layout; restore the shipped overlay file.";
const PROJECT_NAME: &str = "The Compose project name is missing or invalid; set COMPOSE_PROJECT_NAME to lowercase letters, digits, dashes, or underscores.";
const DATABASE_ADDRESS: &str = "The controller points at a database address other than the bundled PostgreSQL service; restore the shipped DATABASE_URL.";
const DATABASE_PASSWORD: &str = "The controller database URL does not match the PostgreSQL service password; restore the shipped Compose files.";
const POSTGRES_PORT: &str = "The PostgreSQL service publishes a host port; remove the port mapping so the database stays private to the Compose network.";
const POSTGRES_LAYOUT: &str =
    "The PostgreSQL service does not match a shipped layout; restore the shipped Compose files.";
const POSTGRES_MOUNTS: &str = "The PostgreSQL service mounts differ from the shipped layout; restore the shipped Compose files.";
const CONTROLLER_USER: &str = "The controller service user differs from the shipped layout; restore the shipped Compose files.";
const CONTROLLER_ENTRYPOINT: &str = "The controller service entrypoint differs from the shipped layout; restore the shipped Compose files.";
const CONTROLLER_GRACE: &str = "The controller stop grace period differs from the shipped layout; restore the shipped Compose files.";
const CONTROLLER_HEALTH: &str = "The controller readiness healthcheck differs from the shipped layout; restore the shipped Compose files.";
const CONTROLLER_ENV: &str = "The controller API environment differs from the shipped layout; restore the shipped Compose files.";
const CONTROLLER_NETWORK: &str =
    "The controller network differs from the shipped layout; restore the shipped Compose files.";
const CONTROLLER_MOUNTS: &str = "The controller service mounts differ from the shipped layout; restore the shipped Compose files.";
const INIT_LAYOUT: &str =
    "The init service does not match the shipped layout; restore the shipped Compose files.";
const INIT_MOUNTS: &str =
    "The init service mounts differ from the shipped layout; restore the shipped Compose files.";
const DASHBOARD_LAYOUT: &str =
    "The dashboard service does not match the shipped layout; restore the shipped Compose files.";
const IMAGE_SELECTION: &str = "Compose selects an image other than the source release; restore the shipped image settings in .env and the Compose files.";
const SPEAKER_LAYOUT: &str =
    "The speaker service does not match a shipped layout; restore the shipped Compose files.";
const SPEAKER_MOUNTS: &str =
    "The speaker service mounts differ from the shipped layout; restore the shipped Compose files.";
const EXTRA_SERVICE: &str = "The Compose project includes a service that no shipped file defines; remove custom services and use only the shipped Compose files.";
const UNSAFE_SERVICE: &str = "A Compose service requests privileged access or mounts the Docker socket; remove it and use the shipped Compose files.";
const OVERLAY_CONFLICT: &str = "The selected Compose overlays conflict with each other; use the shipped overlay files as documented.";
const DUPLICATE_SERVICE: &str =
    "A Compose service has more than one running container; remove duplicate containers and retry.";
const UNEXPECTED_SERVICE: &str = "A running container belongs to a service outside the rendered Compose project; remove it and retry.";
const CONTROLLER_MULTI_NETWORK: &str = "The running controller is attached to more than one Docker network; disconnect the extra networks before upgrading.";
const CONTROLLER_NETWORK_DIFFERS: &str = "The running controller network differs from the Compose configuration; reconnect it to the Compose network before upgrading.";

const ENV_UNREADABLE: &str = "The deployment .env file could not be read; run the command from the Compose project directory.";
const DIR_UNREADABLE: &str = "The current project directory could not be read; run the command from the Compose project directory.";
const COMPOSE_READ_FAILED: &str =
    "A shipped Compose file could not be read; restore the shipped Compose files for this release.";
const COMPOSE_RENDER_FAILED: &str = "The Compose configuration could not be rendered; check that Docker Compose is installed and the shipped files are unchanged.";
const RUNNING_UNKNOWN: &str = "The running Compose containers could not be inspected; check that Docker is available and retry.";
const NO_PROJECT: &str = "No running Compose project was found; start the stack from the current Compose files before upgrading.";
const UNREADABLE_CONTAINER: &str =
    "A running container description could not be read; check Docker and retry.";
const MOUNT_UNKNOWN: &str =
    "A running container mount could not be inspected; check Docker and retry.";
const NETWORK_UNKNOWN: &str =
    "A running container network could not be inspected; check Docker and retry.";
const CONTROLLER_IP_UNKNOWN: &str = "The running controller network address could not be determined; check the Compose network and retry.";
const IDENTITY_UNKNOWN: &str = "A running container identity could not be verified; restart the stack from the current Compose files and retry.";

#[derive(Clone, Copy)]
enum DriftField {
    Image,
    User,
    Mounts,
    Network,
    Stopped,
}

fn drift_reason(service: &str, field: DriftField) -> &'static str {
    use DriftField::*;
    // Only static names are safe to display, never the service name from Docker.
    macro_rules! reason {
        ($name:literal) => {
            match field {
                Image => concat!(
                    "The ",
                    $name,
                    " image differs from Compose; restore the shipped image."
                ),
                User => concat!(
                    "The ",
                    $name,
                    " user differs from Compose; restore the shipped user."
                ),
                Mounts => concat!(
                    "The ",
                    $name,
                    " mounts differ from Compose; restore the shipped mounts."
                ),
                Network => concat!(
                    "The ",
                    $name,
                    " network differs from Compose; restore the shipped network."
                ),
                Stopped => concat!(
                    "The ",
                    $name,
                    " container stopped; check its logs and restart it."
                ),
            }
        };
    }
    match service {
        "prefixd-rustbgpd" => reason!("controller"),
        "rustbgpd" => reason!("speaker"),
        "postgres" => reason!("PostgreSQL"),
        "dashboard" => reason!("dashboard"),
        _ => reason!("auxiliary service"),
    }
}

fn service_reason(service: &str, running: bool) -> &'static str {
    match (service, running) {
        ("prefixd-rustbgpd", true) => {
            "The running Compose project is missing the controller container; start the stack from the current Compose files before upgrading."
        }
        ("rustbgpd", true) => {
            "The running Compose project is missing the speaker container; start the stack from the current Compose files before upgrading."
        }
        ("postgres", true) => {
            "The running Compose project is missing the PostgreSQL container; start the stack from the current Compose files before upgrading."
        }
        ("dashboard", true) => {
            "The running Compose project is missing the dashboard container; start the stack from the current Compose files before upgrading."
        }
        (_, true) => {
            "The running Compose project is missing a container for a rendered service; start the stack from the current Compose files before upgrading."
        }
        ("prefixd-rustbgpd", false) => {
            "The Compose project is missing the controller service; restore the shipped Compose files."
        }
        ("rustbgpd", false) => {
            "The Compose project is missing the speaker service; restore the shipped Compose files."
        }
        ("postgres", false) => {
            "The Compose project is missing the PostgreSQL service; restore the shipped Compose files."
        }
        ("dashboard", false) => {
            "The Compose project is missing the dashboard service; restore the shipped Compose files."
        }
        ("init", false) => {
            "The Compose project is missing the init service; restore the shipped Compose files."
        }
        ("nginx", false) => {
            "The Compose project is missing the nginx service; restore the shipped Compose files."
        }
        ("prometheus", false) => {
            "The Compose project is missing the Prometheus service; restore the shipped Compose files."
        }
        ("grafana", false) => {
            "The Compose project is missing the Grafana service; restore the shipped Compose files."
        }
        ("frr", false) => {
            "The Compose project is missing the lab router service; restore the shipped Compose files."
        }
        ("fastnetmon", false) => {
            "The Compose project is missing the FastNetMon service; restore the shipped Compose files."
        }
        (_, false) => "A required Compose service is missing; restore the shipped Compose files.",
    }
}

// Reuse the same static sentences for both missing checks and test controls.
fn missing_service_reason(service: &str) -> &'static str {
    service_reason(service, false)
}

fn missing_running_reason(service: &str) -> &'static str {
    service_reason(service, true)
}

pub(super) struct RunningIdentity {
    pub(super) controller_image: String,
    pub(super) dashboard_image: String,
    pub(super) postgres_id: String,
    pub(super) controller_id: String,
    pub(super) controller_ip: String,
}

pub(super) async fn run(from: &str, platform: &str, plan: &mut Plan) -> Option<Deployment> {
    let mut identity_safe = true;
    if OVERRIDES.iter().any(|key| env::var_os(key).is_some()) {
        plan.refuse(SHELL_OVERRIDE);
        identity_safe = false;
    }
    let cwd = match env::current_dir() {
        Ok(cwd) => cwd,
        Err(_) => {
            plan.unknown(DIR_UNREADABLE);
            return None;
        }
    };
    let mut extra_file = false;
    for name in FORBIDDEN_FILES {
        if !matches!(
            cwd.join(name).symlink_metadata(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        ) {
            extra_file = true;
        }
    }
    if extra_file {
        plan.refuse(EXTRA_COMPOSE_FILE);
    }
    let env_bytes = match super::local(&cwd.join(".env")) {
        Some(bytes) => bytes,
        None => {
            plan.unknown(ENV_UNREADABLE);
            return None;
        }
    };
    let env_text = match std::str::from_utf8(&env_bytes) {
        Ok(text) => text,
        Err(_) => {
            plan.refuse(ENV_FORMAT);
            return None;
        }
    };
    let project = match preview_project(env_text) {
        Ok(project) => project,
        Err(reason) => {
            plan.refuse(reason);
            return None;
        }
    };
    if refuse_unsupported(project.profile, plan) {
        identity_safe = false;
    }
    for file in [BASE, POSTGRES]
        .into_iter()
        .chain(project.overlays.iter().copied())
    {
        let Some(bytes) = super::local(&cwd.join(file)) else {
            plan.unknown(COMPOSE_READ_FAILED);
            continue;
        };
        match file {
            BASE if !known_base_file(&bytes) => plan.refuse(BASE_LAYOUT),
            POSTGRES if !known_postgres_file(&bytes) => plan.refuse(POSTGRES_FILE_LAYOUT),
            BASE | POSTGRES => (),
            name if !known_overlay_file(name, &bytes) => plan.refuse(OVERLAY_LAYOUT),
            _ => (),
        }
    }
    let Ok(config) = super::render(&cwd, &project).await else {
        plan.unknown(COMPOSE_RENDER_FAILED);
        return None;
    };
    if super::project_name(&config).is_err() {
        plan.refuse(PROJECT_NAME);
        return None;
    }
    if project.profile == "rustbgpd" {
        review_layout(&config, &project, from, plan);
    } else {
        review_common(&config, plan);
        return None;
    }
    let (data, expected) = match running_data(&config, &project).await {
        Ok(running) => running,
        Err(LookupError::NoProject) => {
            plan.unknown(NO_PROJECT);
            return None;
        }
        Err(LookupError::Other) => {
            plan.unknown(RUNNING_UNKNOWN);
            return None;
        }
    };
    let identity = review_running(&config, &project, &data, expected, plan)?;
    if !identity_safe {
        return None;
    }
    Some(Deployment {
        profile: project.profile.to_owned(),
        platform: platform.to_owned(),
        controller: identity.controller_image,
        dashboard: identity.dashboard_image,
        postgres_id: identity.postgres_id,
        controller_id: identity.controller_id,
        controller_ip: identity.controller_ip,
    })
}

fn preview_project(text: &str) -> Result<Project<'_>, &'static str> {
    parse_project(text).map_err(|error| match error {
        ProjectError::Profile => ENV_PROFILE,
        ProjectError::Files => ENV_FILES,
        ProjectError::Format => ENV_FORMAT,
    })
}

fn refuse_unsupported(profile: &str, plan: &mut Plan) -> bool {
    if profile == "gobgp" {
        plan.refuse(GOBGP);
        true
    } else {
        false
    }
}

fn known_base_file(bytes: &[u8]) -> bool {
    CURRENT_BASE.as_bytes() == bytes
        || matches!(digest_of(bytes).as_str(), OLD_BASE_0310 | OLD_BASE_0311)
}

fn known_postgres_file(bytes: &[u8]) -> bool {
    CURRENT_POSTGRES.as_bytes() == bytes
}

fn known_overlay_file(name: &str, bytes: &[u8]) -> bool {
    match name {
        INVENTORY => CURRENT_INVENTORY.as_bytes() == bytes,
        ROUTER => CURRENT_ROUTER.as_bytes() == bytes,
        HTTPS => CURRENT_HTTPS.as_bytes() == bytes,
        LAB => CURRENT_LAB.as_bytes() == bytes || digest_of(bytes) == OLD_LAB_0311,
        FASTNETMON => CURRENT_FASTNETMON.as_bytes() == bytes,
        _ => false,
    }
}

fn known_postgres_images() -> [&'static str; 2] {
    let mut images = [None, None];
    for line in CURRENT_POSTGRES.lines() {
        let Some(image) = line.trim().strip_prefix("image: ") else {
            continue;
        };
        let image = image.trim();
        if image.starts_with("postgres:16.") {
            images[0] = Some(image);
        } else if image.starts_with("postgres:18.") {
            images[1] = Some(image);
        }
    }
    [images[0].unwrap_or(""), images[1].unwrap_or("")]
}

fn volume_mount(entry: &Value, target: &str, source: &str, read_only: bool, nocopy: bool) -> bool {
    entry["type"] == "volume"
        && entry["source"].as_str() == Some(source)
        && entry["target"].as_str() == Some(target)
        && entry["read_only"].as_bool().unwrap_or(false) == read_only
        && entry["volume"]["nocopy"].as_bool().unwrap_or(false) == nocopy
}

fn bind_mount(entry: &Value, target: &str, suffix: &str, read_only: bool) -> bool {
    entry["type"] == "bind"
        && entry["target"].as_str() == Some(target)
        && entry["read_only"].as_bool().unwrap_or(false) == read_only
        && entry["source"].as_str().is_some_and(|source| {
            let source = super::normalize_path(source);
            source == suffix || source.ends_with(&format!("/{suffix}"))
        })
}

fn postgres_mounts_ok(postgres: &Value, major: u16) -> bool {
    let Some(entries) = postgres["volumes"].as_array() else {
        return false;
    };
    if entries.len() != 4 || any_shadows(entries, "target") {
        return false;
    }
    let data = if major == 16 {
        entries.iter().any(|entry| {
            volume_mount(
                entry,
                "/var/lib/postgresql/data",
                "postgres-data",
                false,
                true,
            )
        })
    } else {
        entries
            .iter()
            .any(|entry| volume_mount(entry, "/var/lib/postgresql", "postgres18-data", false, true))
    };
    data && entries.iter().any(|entry| {
        bind_mount(
            entry,
            "/postgres-guard.sh",
            "scripts/postgres-guard.sh",
            true,
        )
    }) && entries
        .iter()
        .any(|entry| volume_mount(entry, "/pg16", "postgres-data", true, true))
        && entries
            .iter()
            .any(|entry| volume_mount(entry, "/pg18", "postgres18-data", true, true))
}

fn review_postgres(postgres: &Value, plan: &mut Plan) {
    let published_port = match &postgres["ports"] {
        Value::Null => false,
        Value::Array(ports) => !ports.is_empty(),
        _ => true,
    };
    if published_port {
        plan.refuse(POSTGRES_PORT);
    }
    let environment = &postgres["environment"];
    let env_ok = environment["POSTGRES_USER"].as_str() == Some("prefixd")
        && environment["POSTGRES_DB"].as_str() == Some("prefixd")
        && environment["POSTGRES_PASSWORD"]
            .as_str()
            .is_some_and(|password| !password.is_empty());
    let entrypoint_ok =
        postgres["entrypoint"] == serde_json::json!(["/bin/bash", "/postgres-guard.sh"]);
    let health_ok = postgres["healthcheck"]["test"]
        .as_array()
        .is_some_and(|test| {
            test.first().and_then(Value::as_str) == Some("CMD-SHELL")
                && test
                    .get(1)
                    .and_then(Value::as_str)
                    .is_some_and(|command| command.contains("pg_isready"))
        });
    let networks_ok = postgres["network_mode"].is_null()
        && match postgres["networks"].as_object() {
            Some(networks) => {
                networks.is_empty() || (networks.len() == 1 && networks.contains_key("default"))
            }
            None => postgres["networks"].is_null(),
        }
        && postgres["user"].is_null();
    if !env_ok || !entrypoint_ok || !health_ok || !networks_ok {
        plan.refuse(POSTGRES_LAYOUT);
    }
    let [pg16, pg18] = known_postgres_images();
    let major = match postgres["image"].as_str() {
        Some(image) if image == pg16 => Some(16),
        Some(image) if image == pg18 => Some(18),
        _ => None,
    };
    match major {
        Some(major) => {
            if !postgres_mounts_ok(postgres, major) {
                plan.refuse(POSTGRES_MOUNTS);
            }
        }
        None => plan.refuse(POSTGRES_LAYOUT),
    }
}

fn review_database(controller: &Value, postgres: Option<&Value>, plan: &mut Plan) {
    let url = controller["environment"]["DATABASE_URL"].as_str();
    let Some(url) = url else {
        plan.refuse(DATABASE_ADDRESS);
        return;
    };
    let Some(rest) = url.strip_prefix("postgres://prefixd:") else {
        plan.refuse(DATABASE_ADDRESS);
        return;
    };
    let Some((password, host)) = rest.rsplit_once('@') else {
        plan.refuse(DATABASE_ADDRESS);
        return;
    };
    if password.is_empty() || host != "postgres:5432/prefixd" {
        plan.refuse(DATABASE_ADDRESS);
        return;
    }
    if let Some(expected) = postgres
        .map(|service| &service["environment"]["POSTGRES_PASSWORD"])
        .and_then(Value::as_str)
        && expected != password
    {
        plan.refuse(DATABASE_PASSWORD);
    }
}

fn review_common(config: &Value, plan: &mut Plan) {
    let Some(services) = config["services"].as_object() else {
        plan.refuse(BASE_LAYOUT);
        return;
    };
    let postgres = services.get("postgres");
    if let Some(postgres) = postgres {
        review_postgres(postgres, plan);
    }
    let controller_name = if services.contains_key("prefixd-gobgp") {
        "prefixd-gobgp"
    } else {
        "prefixd-rustbgpd"
    };
    if let Some(controller) = services.get(controller_name) {
        review_database(controller, postgres, plan);
    }
}

fn controller_mounts_ok(controller: &Value, overlays: &[&str]) -> bool {
    let Some(entries) = controller["volumes"].as_array() else {
        return false;
    };
    if any_shadows(entries, "target") {
        return false;
    }
    let fastnetmon = overlays.contains(&FASTNETMON);
    let inventory = overlays.contains(&INVENTORY);
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        let Some(target) = entry["target"].as_str() else {
            return false;
        };
        if !seen.insert(target) {
            return false;
        }
        let ok = match target {
            "/etc/prefixd" => volume_mount(entry, target, "prefixd-config", false, true),
            "/data" => volume_mount(entry, target, "prefixd-data", false, true),
            "/run/rustbgpd" => volume_mount(entry, target, "rustbgpd-runtime", false, true),
            "/etc/prefixd/prefixd.yaml" => bind_mount(
                entry,
                target,
                if fastnetmon {
                    "lab/compose/prefixd-dry-run.yaml"
                } else {
                    "configs/prefixd.yaml"
                },
                true,
            ),
            "/etc/prefixd/inventory.yaml" => {
                inventory && bind_mount(entry, target, "configs/inventory.yaml", true)
            }
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    [
        "/etc/prefixd",
        "/etc/prefixd/prefixd.yaml",
        "/data",
        "/run/rustbgpd",
    ]
    .iter()
    .all(|target| seen.contains(target))
        && (!inventory || seen.contains("/etc/prefixd/inventory.yaml"))
}

fn controller_review(controller: &Value, project: &Project<'_>, from: &str, plan: &mut Plan) {
    if controller["user"] != "999:999" {
        plan.refuse(CONTROLLER_USER);
    }
    let entrypoint_ok = controller["entrypoint"].is_null()
        || controller["entrypoint"] == serde_json::json!(["prefixd"]);
    if !entrypoint_ok {
        plan.refuse(CONTROLLER_ENTRYPOINT);
    }
    if !matches!(
        controller["stop_grace_period"].as_str(),
        Some("1m5s" | "65s")
    ) {
        plan.refuse(CONTROLLER_GRACE);
    }
    if from != "0.29.1"
        && !controller["healthcheck"]["test"][1]
            .as_str()
            .is_some_and(|value| value.contains("GET /v1/ready "))
    {
        plan.refuse(CONTROLLER_HEALTH);
    }
    if controller["environment"]["PREFIXD_API"].as_str() != Some("http://127.0.0.1:8080") {
        plan.refuse(CONTROLLER_ENV);
    }
    let network_ok = controller["network_mode"].is_null()
        && controller["networks"].as_object().is_some_and(|networks| {
            networks.len() == 1
                && networks
                    .get("default")
                    .is_some_and(|default| default["aliases"][0] == "prefixd")
        });
    if !network_ok {
        plan.refuse(CONTROLLER_NETWORK);
    }
    if !from.is_empty()
        && !controller["image"]
            .as_str()
            .is_some_and(|image| source_ref(image, "ghcr.io/lance0/prefixd", from))
    {
        plan.refuse(IMAGE_SELECTION);
    }
    if !controller_mounts_ok(controller, &project.overlays) {
        plan.refuse(CONTROLLER_MOUNTS);
    }
}

fn init_mounts_ok(init: &Value) -> bool {
    let Some(entries) = init["volumes"].as_array() else {
        return false;
    };
    if entries.len() != 3 || any_shadows(entries, "target") {
        return false;
    }
    entries
        .iter()
        .any(|entry| volume_mount(entry, "/etc/prefixd", "prefixd-config", false, true))
        && entries
            .iter()
            .any(|entry| volume_mount(entry, "/data", "prefixd-data", false, true))
        && entries
            .iter()
            .any(|entry| volume_mount(entry, "/run/rustbgpd", "rustbgpd-runtime", false, true))
}

fn init_review(init: &Value, controller: Option<&Value>, plan: &mut Plan) {
    let shape_ok = init["user"] == "0:0"
        && init["entrypoint"] == serde_json::json!(["/usr/local/bin/prefixd-init"])
        && init["command"] == serde_json::json!([])
        && controller.is_none_or(|controller| init["image"] == controller["image"]);
    if !shape_ok {
        plan.refuse(INIT_LAYOUT);
    }
    if !init_mounts_ok(init) {
        plan.refuse(INIT_MOUNTS);
    }
}

fn dashboard_review(dashboard: &Value, from: &str, plan: &mut Plan) {
    if !from.is_empty()
        && !dashboard["image"]
            .as_str()
            .is_some_and(|image| source_ref(image, "ghcr.io/lance0/prefixd-dashboard", from))
    {
        plan.refuse(IMAGE_SELECTION);
    }
    let shape_ok = dashboard["entrypoint"].is_null()
        && dashboard["command"].is_null()
        && dashboard["user"].is_null()
        && dashboard["volumes"]
            .as_array()
            .map_or(dashboard["volumes"].is_null(), |volumes| volumes.is_empty())
        && dashboard["environment"]["PREFIXD_API"].as_str() == Some("http://prefixd:8080")
        && dashboard["network_mode"].is_null();
    if !shape_ok {
        plan.refuse(DASHBOARD_LAYOUT);
    }
}

fn valid_image_ref(image: &str, repo: &str) -> bool {
    let Some(rest) = image.strip_prefix(repo) else {
        return false;
    };
    if let Some((tag, digest)) = rest.split_once('@') {
        valid_digest(digest)
            && (tag.is_empty() || tag.strip_prefix(':').is_some_and(|tag| !tag.is_empty()))
    } else {
        rest.strip_prefix(':').is_some_and(|tag| !tag.is_empty())
    }
}

fn speaker_ports_ok(ports: &Value, cleared: bool) -> bool {
    if cleared {
        return ports.is_null() || ports.as_array().is_some_and(Vec::is_empty);
    }
    ports.as_array().is_some_and(|ports| {
        ports.len() == 1
            && ports[0]["target"].as_u64() == Some(179)
            && (ports[0]["published"].as_str() == Some("179")
                || ports[0]["published"].as_u64() == Some(179))
    })
}

fn speaker_mounts_ok(speaker: &Value) -> bool {
    let Some(entries) = speaker["volumes"].as_array() else {
        return false;
    };
    entries.len() == 2
        && !any_shadows(entries, "target")
        && entries.iter().any(|entry| {
            bind_mount(
                entry,
                "/etc/rustbgpd/config.toml",
                "configs/rustbgpd.toml",
                true,
            )
        })
        && entries
            .iter()
            .any(|entry| volume_mount(entry, "/run/rustbgpd", "rustbgpd-runtime", false, true))
}

fn speaker_review(speaker: &Value, project: &Project<'_>, plan: &mut Plan) {
    if !speaker["image"]
        .as_str()
        .is_some_and(|image| valid_image_ref(image, "ghcr.io/lance0/rustbgpd"))
    {
        plan.refuse(SPEAKER_LAYOUT);
    }
    let router = project.overlays.contains(&ROUTER);
    let lab = project.overlays.contains(&LAB);
    let fastnetmon = project.overlays.contains(&FASTNETMON);
    let command_ok =
        speaker["command"] == serde_json::json!(["rustbgpd", "/etc/rustbgpd/config.toml"]);
    let health_ok = speaker["healthcheck"]["test"]
        .as_array()
        .is_some_and(|test| {
            test.first().and_then(Value::as_str) == Some("CMD")
                && test.get(1).and_then(Value::as_str) == Some("rbgp")
                && test
                    .iter()
                    .any(|value| value.as_str() == Some("unix:///run/rustbgpd/grpc.sock"))
        });
    let empty_ports =
        |ports: &Value| ports.is_null() || ports.as_array().is_some_and(Vec::is_empty);
    let shape_ok = if router && lab {
        false
    } else if router {
        speaker["network_mode"] == "host"
            && speaker["networks"].is_null()
            && empty_ports(&speaker["ports"])
            && speaker["user"] == "0:0"
            && speaker["entrypoint"]
                == serde_json::json!([
                    "setpriv",
                    "--reuid=999",
                    "--regid=999",
                    "--clear-groups",
                    "--inh-caps=-all,+net_bind_service",
                    "--ambient-caps=-all,+net_bind_service",
                    "--bounding-set=-all,+net_bind_service",
                    "--no-new-privs",
                    "--"
                ])
            && speaker["cap_drop"] == serde_json::json!(["ALL"])
            && speaker["cap_add"]
                == serde_json::json!([
                    "NET_BIND_SERVICE",
                    "SETUID",
                    "SETGID",
                    "SETPCAP",
                    "DAC_OVERRIDE"
                ])
            && command_ok
            && health_ok
    } else if lab {
        speaker["network_mode"].is_null()
            && speaker["networks"] == serde_json::json!({"lab": {"ipv4_address": "192.0.2.2"}})
            && empty_ports(&speaker["ports"])
            && speaker["user"] == "999:999"
            && speaker["entrypoint"].is_null()
            && command_ok
            && health_ok
    } else {
        speaker["network_mode"].is_null()
            && match speaker["networks"].as_object() {
                Some(networks) => {
                    networks.is_empty() || (networks.len() == 1 && networks.contains_key("default"))
                }
                None => speaker["networks"].is_null(),
            }
            && speaker_ports_ok(&speaker["ports"], fastnetmon)
            && speaker["user"] == "999:999"
            && speaker["entrypoint"].is_null()
            && command_ok
            && health_ok
    };
    if !shape_ok {
        plan.refuse(SPEAKER_LAYOUT);
    }
    if !speaker_mounts_ok(speaker) {
        plan.refuse(SPEAKER_MOUNTS);
    }
}

fn review_layout(config: &Value, project: &Project<'_>, from: &str, plan: &mut Plan) {
    review_common(config, plan);
    let Some(services) = config["services"].as_object() else {
        plan.refuse(BASE_LAYOUT);
        return;
    };
    if project.overlays.contains(&ROUTER) && project.overlays.contains(&LAB) {
        plan.refuse(OVERLAY_CONFLICT);
    }
    let base = [
        "prefixd-rustbgpd",
        "rustbgpd",
        "init",
        "dashboard",
        "nginx",
        "postgres",
        "prometheus",
        "grafana",
    ];
    for service in base {
        if !services.contains_key(service) {
            plan.refuse(missing_service_reason(service));
        }
    }
    if project.overlays.contains(&LAB) && !services.contains_key("frr") {
        plan.refuse(missing_service_reason("frr"));
    }
    if project.overlays.contains(&FASTNETMON) && !services.contains_key("fastnetmon") {
        plan.refuse(missing_service_reason("fastnetmon"));
    }
    let mut extra = false;
    for service in services.keys() {
        let allowed_extra = (project.overlays.contains(&LAB) && service == "frr")
            || (project.overlays.contains(&FASTNETMON) && service == "fastnetmon");
        if !base.contains(&service.as_str()) && !allowed_extra {
            extra = true;
        }
    }
    if extra {
        plan.refuse(EXTRA_SERVICE);
    }
    let mut unsafe_service = false;
    for (service, value) in services {
        let socket = value["volumes"].as_array().is_some_and(|volumes| {
            volumes.iter().any(|volume| {
                ["source", "target"].iter().any(|key| {
                    volume[*key]
                        .as_str()
                        .is_some_and(|path| path.contains("docker.sock"))
                })
            })
        });
        let host_unmanaged = value["network_mode"] == "host"
            && !matches!(
                service.as_str(),
                "prefixd-rustbgpd" | "postgres" | "dashboard" | "rustbgpd"
            );
        if value["privileged"] == true || socket || host_unmanaged {
            unsafe_service = true;
        }
    }
    if unsafe_service {
        plan.refuse(UNSAFE_SERVICE);
    }
    if let Some(controller) = services.get("prefixd-rustbgpd") {
        controller_review(controller, project, from, plan);
    }
    if let Some(init) = services.get("init") {
        init_review(init, services.get("prefixd-rustbgpd"), plan);
    }
    if let Some(dashboard) = services.get("dashboard") {
        dashboard_review(dashboard, from, plan);
    }
    if let Some(speaker) = services.get("rustbgpd") {
        speaker_review(speaker, project, plan);
    }
}

struct Container {
    image_ref: String,
    container: String,
    image_id: String,
    running: bool,
    user: String,
    network_mode: Option<String>,
    mounts: Value,
    networks: Value,
    environment: Option<Vec<String>>,
    published: bool,
}

#[derive(Default)]
struct Examined {
    lines: BTreeMap<String, Container>,
    images: BTreeMap<String, String>,
    image_ids: BTreeMap<String, String>,
    container_ids: BTreeMap<String, String>,
    usable: BTreeMap<String, String>,
    drift: Vec<&'static str>,
    unknown: Vec<&'static str>,
    old_drift: bool,
    unreadable: usize,
    identity_unsafe: bool,
}

fn parse_container_line(line: &[u8]) -> Option<(String, Container)> {
    let parts: Vec<Value> = serde_json::from_slice(line).ok()?;
    if !matches!(parts.len(), 8 | 9 | 11) {
        return None;
    }
    let service = parts[0].as_str()?.to_owned();
    let image_ref = parts[1].as_str()?.to_owned();
    let container = parts[2].as_str()?.to_owned();
    let image_id = parts[3].as_str()?.to_owned();
    let running = parts[4].as_bool()?;
    let user = parts[5].as_str()?.to_owned();
    let network_mode = match &parts[6] {
        Value::Null => None,
        Value::String(mode) => Some(mode.clone()),
        _ => return None,
    };
    Some((
        service,
        Container {
            image_ref,
            container,
            image_id,
            running,
            user,
            network_mode,
            mounts: parts[7].clone(),
            networks: parts.get(8).cloned().unwrap_or(Value::Null),
            environment: match parts.get(9) {
                Some(entries) => Some(serde_json::from_value(entries.clone()).ok()?),
                None => None,
            },
            published: parts
                .get(10)
                .and_then(Value::as_object)
                .is_some_and(|ports| !ports.is_empty()),
        },
    ))
}

fn examine_running(config: &Value, data: &[u8], allow_named_network: bool) -> Examined {
    let mut examined = Examined::default();
    let Some(services) = config["services"].as_object() else {
        examined.identity_unsafe = true;
        return examined;
    };
    for raw in data
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let Some((service, line)) = parse_container_line(raw) else {
            examined.unreadable += 1;
            continue;
        };
        let Some(wanted) = services.get(&service) else {
            examined.old_drift = true;
            examined.identity_unsafe = true;
            examined.drift.push(UNEXPECTED_SERVICE);
            continue;
        };
        if examined.lines.contains_key(&service) {
            examined.old_drift = true;
            examined.identity_unsafe = true;
            examined.drift.push(DUPLICATE_SERVICE);
            continue;
        }
        let valid_container = line.container.len() == 64
            && line.container.bytes().all(|byte| byte.is_ascii_hexdigit());
        let valid_image = valid_digest(&line.image_id);
        if !valid_container || !valid_image {
            examined.old_drift = true;
            examined.identity_unsafe = true;
            examined.unknown.push(IDENTITY_UNKNOWN);
        }
        if !line.running {
            examined.old_drift = true;
            examined
                .drift
                .push(drift_reason(&service, DriftField::Stopped));
            if matches!(
                service.as_str(),
                "prefixd-rustbgpd" | "rustbgpd" | "postgres" | "dashboard"
            ) {
                examined.identity_unsafe = true;
            }
        }
        if wanted["image"] != line.image_ref {
            examined.old_drift = true;
            examined
                .drift
                .push(drift_reason(&service, DriftField::Image));
        }
        if wanted["user"]
            .as_str()
            .is_some_and(|user| user != line.user)
        {
            examined.old_drift = true;
            examined
                .drift
                .push(drift_reason(&service, DriftField::User));
        }
        let local_ok = line.running
            && valid_container
            && valid_image
            && wanted["image"] == line.image_ref
            && !wanted["user"]
                .as_str()
                .is_some_and(|user| user != line.user);
        if local_ok {
            examined
                .images
                .insert(service.clone(), line.image_id.clone());
        }
        if valid_image {
            examined
                .image_ids
                .entry(service.clone())
                .or_insert_with(|| line.image_id.clone());
        }
        if valid_container {
            examined
                .container_ids
                .insert(service.clone(), line.container.clone());
        }
        if line.running && valid_container && valid_image {
            examined
                .usable
                .insert(service.clone(), line.container.clone());
        }
        examined.lines.insert(service, line);
    }
    let mut drift = Vec::new();
    let mut unknown = Vec::new();
    for (service, line) in &examined.lines {
        let wanted = &config["services"][service];
        match (
            expected_mounts(config, wanted),
            observed_mounts(&line.mounts),
        ) {
            (Ok(expected), Ok(observed)) if expected == observed => {}
            (Ok(_), Ok(_)) => drift.push(drift_reason(service, DriftField::Mounts)),
            (Err(RUNNING), _) | (_, Err(RUNNING)) => {
                drift.push(drift_reason(service, DriftField::Mounts))
            }
            (Err(_), _) | (_, Err(_)) => unknown.push(MOUNT_UNKNOWN),
        }
        let network = match &line.network_mode {
            None => Err(None),
            Some(mode) => {
                match expected_network(config, wanted, &examined.container_ids, allow_named_network)
                {
                    Ok(expected) if expected == *mode => Ok(()),
                    Ok(_) => Err(Some(true)),
                    Err(_) => Err(None),
                }
            }
        };
        match network {
            Ok(()) => {}
            Err(Some(_)) => drift.push(drift_reason(service, DriftField::Network)),
            Err(None) => unknown.push(NETWORK_UNKNOWN),
        }
    }
    examined.drift.extend(drift);
    examined.unknown.extend(unknown);
    examined
}

fn old_missing_required(
    config: &Value,
    project: &Project<'_>,
    images: &BTreeMap<String, String>,
) -> bool {
    let network_owner = config["services"]
        .get("gobgp-net")
        .map_or(project.profile, |_| "gobgp-net");
    [project.profile, network_owner, "postgres"]
        .iter()
        .any(|service| !images.contains_key(*service))
}

fn old_outcome(
    config: &Value,
    project: &Project<'_>,
    examined: &Examined,
    expected: usize,
) -> Result<(String, String), &'static str> {
    if examined.old_drift {
        return Err(RUNNING);
    }
    if examined.images.len() + examined.unreadable != expected {
        return Err(RUNNING);
    }
    if examined.unreadable == 0 && old_missing_required(config, project, &examined.images) {
        return Err(RUNNING);
    }
    if !examined.drift.is_empty() {
        return Err(RUNNING);
    }
    if examined.unreadable > 0 || !examined.unknown.is_empty() {
        return Err(UNKNOWN);
    }
    let controller = format!("prefixd-{}", project.profile);
    Ok((
        examined.images.get(&controller).cloned().ok_or(RUNNING)?,
        examined.images.get("dashboard").cloned().ok_or(RUNNING)?,
    ))
}

enum AddressError {
    Refuse(&'static str),
    Unknown(&'static str),
}

fn controller_address(
    config: &Value,
    line: &Container,
    containers: &BTreeMap<String, String>,
) -> Result<String, AddressError> {
    let wanted = &config["services"]["prefixd-rustbgpd"];
    let expected = expected_network(config, wanted, containers, true)
        .map_err(|_| AddressError::Unknown(CONTROLLER_IP_UNKNOWN))?;
    let Some(networks) = line.networks.as_object() else {
        return Err(AddressError::Unknown(CONTROLLER_IP_UNKNOWN));
    };
    if networks.is_empty() {
        return Err(AddressError::Unknown(CONTROLLER_IP_UNKNOWN));
    }
    if networks.len() != 1 {
        return Err(AddressError::Refuse(CONTROLLER_MULTI_NETWORK));
    }
    let (name, settings) = networks
        .iter()
        .next()
        .ok_or(AddressError::Unknown(CONTROLLER_IP_UNKNOWN))?;
    if name != &expected {
        return Err(AddressError::Refuse(CONTROLLER_NETWORK_DIFFERS));
    }
    let Some(ip) = settings["IPAddress"].as_str().map(str::trim) else {
        return Err(AddressError::Unknown(CONTROLLER_IP_UNKNOWN));
    };
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err(AddressError::Unknown(CONTROLLER_IP_UNKNOWN));
    }
    Ok(ip.to_owned())
}

fn review_running(
    config: &Value,
    _project: &Project<'_>,
    data: &[u8],
    expected: usize,
    plan: &mut Plan,
) -> Option<RunningIdentity> {
    let examined = examine_running(config, data, true);
    if examined.lines.len() + examined.unreadable < expected && !examined.identity_unsafe {
        plan.unknown(UNREADABLE_CONTAINER);
        return None;
    }
    for reason in &examined.drift {
        plan.refuse(reason);
    }
    for reason in &examined.unknown {
        plan.unknown(reason);
    }
    if examined.unreadable > 0 {
        plan.unknown(UNREADABLE_CONTAINER);
    }
    // init exits successfully; monitoring and proxy services are not upgrade targets.
    let mut identity_ok = !examined.identity_unsafe && examined.unreadable == 0;
    for required in ["prefixd-rustbgpd", "rustbgpd", "postgres", "dashboard"] {
        if !examined.lines.contains_key(required) && examined.unreadable == 0 {
            plan.refuse(missing_running_reason(required));
        }
        if !examined.usable.contains_key(required) {
            identity_ok = false;
        }
        if let Some(line) = examined.lines.get(required) {
            if required == "postgres" && line.published {
                plan.refuse(POSTGRES_PORT);
            }
            if let Some(expected) = config["services"][required]["environment"].as_object() {
                let Some(env) = &line.environment else {
                    plan.unknown(UNREADABLE_CONTAINER);
                    continue;
                };
                for (key, value) in expected {
                    let found = env
                        .iter()
                        .filter_map(|s| s.split_once('='))
                        .find(|(k, _)| *k == key)
                        .map(|(_, v)| v);
                    if found != value.as_str() {
                        plan.refuse(match key.as_str(){
                            "DATABASE_URL" => DATABASE_ADDRESS,
                            "POSTGRES_PASSWORD" => DATABASE_PASSWORD,
                            _ => "The running service environment differs from Compose; reconcile the deployment settings before upgrading.",
                        });
                    }
                }
            }
        }
    }
    let mut controller_ip = String::new();
    if let Some(line) = examined.lines.get("prefixd-rustbgpd") {
        match controller_address(config, line, &examined.container_ids) {
            Ok(ip) => controller_ip = ip,
            Err(AddressError::Refuse(reason)) => {
                plan.refuse(reason);
                identity_ok = false;
            }
            Err(AddressError::Unknown(reason)) => {
                plan.unknown(reason);
                identity_ok = false;
            }
        }
    } else {
        identity_ok = false;
    }
    let controller_image = examined.image_ids.get("prefixd-rustbgpd")?.clone();
    let dashboard_image = examined.image_ids.get("dashboard")?.clone();
    if !identity_ok {
        return None;
    }
    let require = |service: &str| examined.usable.get(service).cloned();
    let controller_id = require("prefixd-rustbgpd")?;
    let postgres_id = require("postgres")?;
    require("rustbgpd")?;
    require("dashboard")?;
    Some(RunningIdentity {
        controller_image,
        dashboard_image,
        postgres_id,
        controller_id,
        controller_ip,
    })
}

enum LookupError {
    NoProject,
    Other,
}

async fn running_data(
    config: &Value,
    _project: &Project<'_>,
) -> Result<(Vec<u8>, usize), LookupError> {
    let project_name = super::project_name(config).map_err(|_| LookupError::Other)?;
    let mut ps = docker();
    let filter = format!("label=com.docker.compose.project={project_name}");
    ps.args([
        "ps",
        "--no-trunc",
        "--filter",
        &filter,
        "--format",
        "{{.ID}}",
    ]);
    let ids = capture(ps).await.map_err(|_| LookupError::Other)?;
    let ids = std::str::from_utf8(&ids).map_err(|_| LookupError::Other)?;
    if ids.is_empty() {
        return Err(LookupError::NoProject);
    }
    let mut inspect = docker();
    inspect.args([
        "inspect",
        "--type",
        "container",
        "--format",
        r#"[{{json (index .Config.Labels "com.docker.compose.service")}},{{json .Config.Image}},{{json .Id}},{{json .Image}},{{json .State.Running}},{{json .Config.User}},{{json .HostConfig.NetworkMode}},{{json .Mounts}},{{json .NetworkSettings.Networks}},{{json .Config.Env}},{{json .HostConfig.PortBindings}}]"#,
    ]);
    let mut expected = 0;
    for id in ids.lines() {
        if id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(LookupError::Other);
        }
        inspect.arg(id);
        expected += 1;
    }
    let data = capture(inspect).await.map_err(|_| LookupError::Other)?;
    Ok((data, expected))
}

pub(super) async fn inspect_running(
    config: &Value,
    project: &Project<'_>,
) -> Result<(String, String), &'static str> {
    let (data, expected) = match running_data(config, project).await {
        Ok(running) => running,
        Err(LookupError::NoProject) => {
            return Err("unknown: no running Compose project found");
        }
        Err(LookupError::Other) => return Err(UNKNOWN),
    };
    observed(config, project, &data, expected)
}

pub(super) fn observed(
    config: &Value,
    project: &Project<'_>,
    data: &[u8],
    expected: usize,
) -> Result<(String, String), &'static str> {
    old_outcome(
        config,
        project,
        &examine_running(config, data, false),
        expected,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "canary-secret-that-must-not-appear";

    fn digest(n: u8) -> String {
        format!("sha256:{}", format!("{n:02x}").repeat(32))
    }

    fn container_id(n: u8) -> String {
        format!("{:02x}", 0xc0 + n).repeat(32)
    }

    fn preview_config() -> Value {
        let [pg16, _] = known_postgres_images();
        serde_json::json!({
            "name": "prefixd",
            "networks": {"default": {"name": "prefixd_default"}},
            "volumes": {
                "prefixd-config": {"name": "prefixd_prefixd-config"},
                "prefixd-data": {"name": "prefixd_prefixd-data"},
                "rustbgpd-runtime": {"name": "prefixd_rustbgpd-runtime"},
                "postgres-data": {"name": "prefixd_postgres-data"},
                "postgres18-data": {"name": "prefixd_postgres18-data"}
            },
            "services": {
                "prefixd-rustbgpd": {
                    "image": "ghcr.io/lance0/prefixd:0.31.1",
                    "user": "999:999",
                    "stop_grace_period": "1m5s",
                    "entrypoint": null,
                    "environment": {
                        "PREFIXD_API": "http://127.0.0.1:8080",
                        "DATABASE_URL": format!("postgres://prefixd:{SECRET}@postgres:5432/prefixd")
                    },
                    "healthcheck": {"test": ["CMD-SHELL", "GET /v1/ready HTTP/1.0"]},
                    "networks": {"default": {"aliases": ["prefixd"]}},
                    "volumes": [
                        {"type": "volume", "source": "prefixd-config", "target": "/etc/prefixd", "volume": {"nocopy": true}},
                        {"type": "bind", "source": "/checkout/configs/prefixd.yaml", "target": "/etc/prefixd/prefixd.yaml", "read_only": true},
                        {"type": "volume", "source": "prefixd-data", "target": "/data", "volume": {"nocopy": true}},
                        {"type": "volume", "source": "rustbgpd-runtime", "target": "/run/rustbgpd", "volume": {"nocopy": true}}
                    ]
                },
                "init": {
                    "image": "ghcr.io/lance0/prefixd:0.31.1",
                    "user": "0:0",
                    "entrypoint": ["/usr/local/bin/prefixd-init"],
                    "command": [],
                    "volumes": [
                        {"type": "volume", "source": "prefixd-config", "target": "/etc/prefixd", "volume": {"nocopy": true}},
                        {"type": "volume", "source": "prefixd-data", "target": "/data", "volume": {"nocopy": true}},
                        {"type": "volume", "source": "rustbgpd-runtime", "target": "/run/rustbgpd", "volume": {"nocopy": true}}
                    ]
                },
                "dashboard": {
                    "image": "ghcr.io/lance0/prefixd-dashboard:0.31.1",
                    "environment": {"PREFIXD_API": "http://prefixd:8080"}
                },
                "postgres": {
                    "image": pg16,
                    "entrypoint": ["/bin/bash", "/postgres-guard.sh"],
                    "environment": {
                        "POSTGRES_USER": "prefixd",
                        "POSTGRES_DB": "prefixd",
                        "POSTGRES_PASSWORD": SECRET
                    },
                    "healthcheck": {"test": ["CMD-SHELL", "pg_isready -h postgres -U prefixd"]},
                    "networks": {"default": null},
                    "volumes": [
                        {"type": "volume", "source": "postgres-data", "target": "/var/lib/postgresql/data", "volume": {"nocopy": true}},
                        {"type": "bind", "source": "/checkout/scripts/postgres-guard.sh", "target": "/postgres-guard.sh", "read_only": true},
                        {"type": "volume", "source": "postgres-data", "target": "/pg16", "read_only": true, "volume": {"nocopy": true}},
                        {"type": "volume", "source": "postgres18-data", "target": "/pg18", "read_only": true, "volume": {"nocopy": true}}
                    ]
                },
                "rustbgpd": {
                    "image": "ghcr.io/lance0/rustbgpd:0.90.1@sha256:5fff63a20efb780676b459e63b7e5fafc465aa10e0acb07dafe2f0263e597074",
                    "user": "999:999",
                    "command": ["rustbgpd", "/etc/rustbgpd/config.toml"],
                    "healthcheck": {"test": ["CMD", "rbgp", "--addr", "unix:///run/rustbgpd/grpc.sock", "health", "--liveness"]},
                    "networks": {"default": null},
                    "ports": [{"target": 179, "published": "179", "protocol": "tcp"}],
                    "volumes": [
                        {"type": "bind", "source": "/checkout/configs/rustbgpd.toml", "target": "/etc/rustbgpd/config.toml", "read_only": true},
                        {"type": "volume", "source": "rustbgpd-runtime", "target": "/run/rustbgpd", "volume": {"nocopy": true}}
                    ]
                },
                "nginx": {"image": "nginx"},
                "prometheus": {"image": "prometheus"},
                "grafana": {"image": "grafana"}
            }
        })
    }

    fn project() -> Project<'static> {
        Project {
            profile: "rustbgpd",
            overlays: Vec::new(),
        }
    }

    fn service_index(config: &Value, service: &str) -> u8 {
        config["services"]
            .as_object()
            .unwrap()
            .keys()
            .position(|name| name == service)
            .unwrap() as u8
    }

    fn running_data(
        config: &Value,
        mut customize: impl FnMut(&str, &mut Vec<Value>, &mut Value),
    ) -> String {
        let mut lines = String::new();
        for (index, service) in config["services"].as_object().unwrap().keys().enumerate() {
            let mut networks = serde_json::json!({
                "prefixd_default": {"IPAddress": format!("172.18.0.{}", index + 2)}
            });
            let mut mounts = config["services"][service]["volumes"]
                .as_array()
                .map(|volumes| {
                    volumes
                        .iter()
                        .map(|volume| {
                            if volume["type"] == "volume" {
                                serde_json::json!({
                                    "Type": "volume",
                                    "Name": config["volumes"][volume["source"].as_str().unwrap()]["name"],
                                    "Destination": volume["target"],
                                    "RW": volume["read_only"] != true
                                })
                            } else {
                                serde_json::json!({
                                    "Type": "bind",
                                    "Source": volume["source"],
                                    "Destination": volume["target"],
                                    "RW": volume["read_only"] != true
                                })
                            }
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            customize(service, &mut mounts, &mut networks);
            let user = config["services"][service]["user"].as_str().unwrap_or("");
            lines.push_str(
                &serde_json::json!([
                    service,
                    config["services"][service]["image"],
                    container_id(index as u8),
                    digest(index as u8),
                    true,
                    user,
                    "prefixd_default",
                    mounts,
                    networks,
                    config["services"][service]["environment"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(k, v)| format!("{k}={}", v.as_str().unwrap()))
                        .collect::<Vec<_>>(),
                    {}
                ])
                .to_string(),
            );
            lines.push('\n');
        }
        lines
    }

    #[test]
    fn preview_accepts_shipped_overlays_and_refuses_gobgp() {
        let project = preview_project(
            "COMPOSE_PROFILES=rustbgpd\nCOMPOSE_FILE=docker-compose.yml:docker-compose.inventory.yml:docker-compose.https.yml\n",
        )
        .unwrap();
        assert_eq!(project.overlays.len(), 2);
        for text in [
            "COMPOSE_PROFILES=rustbgpd\nCOMPOSE_FILE=compose.override.yml\n",
            "COMPOSE_PROFILES=rustbgpd\nCOMPOSE_FILE=docker-compose.yml:custom.yml\n",
            "COMPOSE_PROFILES=rustbgpd\nCOMPOSE_FILE=docker-compose.inventory.yml\n",
            "COMPOSE_PROFILES=both\n",
        ] {
            assert!(preview_project(text).is_err(), "{text}");
        }
        let mut plan = Plan::default();
        assert!(refuse_unsupported("gobgp", &mut plan));
        assert!(plan.refusals.contains(&GOBGP));
        let mut plan = Plan::default();
        assert!(!refuse_unsupported("rustbgpd", &mut plan));
        assert!(plan.refusals.is_empty());
    }

    #[test]
    fn preview_accepts_known_compose_files_only() {
        assert!(known_base_file(CURRENT_BASE.as_bytes()));
        let edited = CURRENT_BASE.replacen("179:179", "1179:1179", 1);
        assert!(!known_base_file(edited.as_bytes()));
        let edited = CURRENT_BASE.replace("postgres:5432/prefixd", "db.example:5432/prefixd");
        assert!(!known_base_file(edited.as_bytes()));
        assert!(known_postgres_file(CURRENT_POSTGRES.as_bytes()));
        assert!(known_overlay_file(INVENTORY, CURRENT_INVENTORY.as_bytes()));
        assert!(known_overlay_file(LAB, CURRENT_LAB.as_bytes()));
        assert!(!known_overlay_file(INVENTORY, CURRENT_LAB.as_bytes()));
        assert!(!known_overlay_file(ROUTER, b"services: {}"));
        let [pg16, pg18] = known_postgres_images();
        assert!(pg16.starts_with("postgres:16."));
        assert!(pg18.starts_with("postgres:18."));
    }

    #[test]
    fn preview_layout_names_each_refusal_without_values() {
        let baseline = preview_config();
        let mut plan = Plan::default();
        review_layout(&baseline, &project(), "0.31.1", &mut plan);
        assert!(
            plan.refusals.is_empty() && plan.unverified.is_empty(),
            "{:?}",
            plan.refusals
        );

        let cases: [(&str, &str); 9] = [
            ("published PostgreSQL port", POSTGRES_PORT),
            ("another database address", DATABASE_ADDRESS),
            ("database password mismatch", DATABASE_PASSWORD),
            ("controller mount", CONTROLLER_MOUNTS),
            ("controller user", CONTROLLER_USER),
            ("controller image", IMAGE_SELECTION),
            ("dashboard image", IMAGE_SELECTION),
            (
                "missing init service",
                "The Compose project is missing the init service; restore the shipped Compose files.",
            ),
            ("extra service", EXTRA_SERVICE),
        ];
        let mutate = |name: &str, config: &mut Value| match name {
            "published PostgreSQL port" => {
                config["services"]["postgres"]["ports"] =
                    serde_json::json!([{"target": 5432, "published": "5432"}]);
            }
            "another database address" => {
                config["services"]["prefixd-rustbgpd"]["environment"]["DATABASE_URL"] =
                    format!("postgres://prefixd:{SECRET}@db.example:5432/prefixd").into();
            }
            "database password mismatch" => {
                config["services"]["prefixd-rustbgpd"]["environment"]["DATABASE_URL"] =
                    "postgres://prefixd:other-secret@postgres:5432/prefixd".into();
            }
            "controller mount" => {
                config["services"]["prefixd-rustbgpd"]["volumes"][0]["target"] =
                    "/etc/other".into();
            }
            "controller user" => {
                config["services"]["prefixd-rustbgpd"]["user"] = "0:0".into();
            }
            "controller image" => {
                config["services"]["prefixd-rustbgpd"]["image"] =
                    "ghcr.io/lance0/prefixd:latest".into();
            }
            "dashboard image" => {
                config["services"]["dashboard"]["image"] =
                    "example.invalid/dashboard:0.31.1".into();
            }
            "missing init service" => {
                config["services"].as_object_mut().unwrap().remove("init");
            }
            "extra service" => {
                config["services"]["custom"] = serde_json::json!({"image": "custom"});
            }
            _ => unreachable!(),
        };
        for (name, expected) in cases {
            let mut config = baseline.clone();
            mutate(name, &mut config);
            let mut plan = Plan::default();
            review_layout(&config, &project(), "0.31.1", &mut plan);
            assert!(
                plan.refusals.contains(&expected),
                "{name}: {:?}",
                plan.refusals
            );
            assert!(
                plan.refusals.iter().all(|reason| !reason.contains(SECRET)),
                "{name}"
            );
        }
    }

    #[test]
    fn preview_layout_accepts_shipped_overlay_shapes() {
        let mut inventory = preview_config();
        inventory["services"]["prefixd-rustbgpd"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "type": "bind",
                "source": "/checkout/configs/inventory.yaml",
                "target": "/etc/prefixd/inventory.yaml",
                "read_only": true
            }));
        let overlays = vec![INVENTORY];
        let mut plan = Plan::default();
        review_layout(
            &inventory,
            &Project {
                profile: "rustbgpd",
                overlays: overlays.clone(),
            },
            "0.31.1",
            &mut plan,
        );
        assert!(plan.refusals.is_empty(), "{:?}", plan.refusals);
        let mut plan = Plan::default();
        review_layout(&inventory, &project(), "0.31.1", &mut plan);
        assert!(plan.refusals.contains(&CONTROLLER_MOUNTS));

        let mut router = preview_config();
        let speaker = &mut router["services"]["rustbgpd"];
        speaker["network_mode"] = "host".into();
        speaker["networks"] = Value::Null;
        speaker["ports"] = Value::Null;
        speaker["user"] = "0:0".into();
        speaker["cap_drop"] = serde_json::json!(["ALL"]);
        speaker["cap_add"] = serde_json::json!([
            "NET_BIND_SERVICE",
            "SETUID",
            "SETGID",
            "SETPCAP",
            "DAC_OVERRIDE"
        ]);
        speaker["entrypoint"] = serde_json::json!([
            "setpriv",
            "--reuid=999",
            "--regid=999",
            "--clear-groups",
            "--inh-caps=-all,+net_bind_service",
            "--ambient-caps=-all,+net_bind_service",
            "--bounding-set=-all,+net_bind_service",
            "--no-new-privs",
            "--"
        ]);
        let mut plan = Plan::default();
        review_layout(
            &router,
            &Project {
                profile: "rustbgpd",
                overlays: vec![ROUTER],
            },
            "0.31.1",
            &mut plan,
        );
        assert!(plan.refusals.is_empty(), "{:?}", plan.refusals);
        let mut plan = Plan::default();
        review_layout(&router, &project(), "0.31.1", &mut plan);
        assert!(plan.refusals.contains(&SPEAKER_LAYOUT));

        let mut lab = preview_config();
        lab["services"].as_object_mut().unwrap().insert(
            "frr".into(),
            serde_json::json!({"image": "quay.io/frrouting/frr:10.7.1"}),
        );
        lab["networks"]["lab"] = serde_json::json!({"name": "prefixd_lab"});
        let speaker = &mut lab["services"]["rustbgpd"];
        speaker["networks"] = serde_json::json!({"lab": {"ipv4_address": "192.0.2.2"}});
        speaker["ports"] = Value::Null;
        let mut plan = Plan::default();
        review_layout(
            &lab,
            &Project {
                profile: "rustbgpd",
                overlays: vec![LAB],
            },
            "0.31.1",
            &mut plan,
        );
        assert!(plan.refusals.is_empty(), "{:?}", plan.refusals);
        let mut plan = Plan::default();
        review_layout(
            &lab,
            &Project {
                profile: "rustbgpd",
                overlays: vec![ROUTER, LAB],
            },
            "0.31.1",
            &mut plan,
        );
        assert!(plan.refusals.contains(&OVERLAY_CONFLICT));
    }

    #[test]
    fn preview_running_names_all_differences_without_values() {
        let config = preview_config();
        let clean = running_data(&config, |_, _, _| {});
        let mut plan = Plan::default();
        let identity = review_running(&config, &project(), clean.as_bytes(), 8, &mut plan)
            .expect("clean identity");
        assert!(plan.refusals.is_empty() && plan.unverified.is_empty());
        let controller = service_index(&config, "prefixd-rustbgpd");
        let postgres = service_index(&config, "postgres");
        let dashboard = service_index(&config, "dashboard");
        assert_eq!(
            identity.controller_ip,
            format!("172.18.0.{}", controller + 2)
        );
        assert_eq!(identity.postgres_id, container_id(postgres));
        assert_eq!(identity.controller_id, container_id(controller));
        assert_eq!(identity.controller_image, digest(controller));
        assert_eq!(identity.dashboard_image, digest(dashboard));

        let wrong = running_data(&config, |service, mounts, networks| match service {
            "prefixd-rustbgpd" => {
                mounts[0]["Name"] = "prefixd_wrong".into();
                *networks = serde_json::json!({
                    "prefixd_default": {"IPAddress": "172.18.0.9"},
                    "extra": {"IPAddress": "172.19.0.9"}
                });
            }
            "postgres" => mounts.push(serde_json::json!({
                "Type": "bind", "Source": "/tmp/extra", "Destination": "/srv/extra", "RW": true
            })),
            "rustbgpd" => {}
            _ => {}
        });
        let mut plan = Plan::default();
        assert!(review_running(&config, &project(), wrong.as_bytes(), 8, &mut plan).is_none());
        assert!(
            plan.refusals
                .contains(&drift_reason("prefixd-rustbgpd", DriftField::Mounts))
        );
        assert!(
            plan.refusals
                .contains(&drift_reason("postgres", DriftField::Mounts))
        );
        assert!(plan.refusals.contains(&CONTROLLER_MULTI_NETWORK));

        let user = running_data(&config, |_, _, _| {});
        let mut lines: Vec<Value> = user
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let controller_line = lines
            .iter()
            .position(|line| line[0] == "prefixd-rustbgpd")
            .unwrap();
        lines[controller_line][5] = "0:0".into();
        lines[controller_line][9] = serde_json::json!([format!("DATABASE_URL={SECRET}")]);
        let db = lines.iter_mut().find(|row| row[0] == "postgres").unwrap();
        db[10] = serde_json::json!({"5432/tcp":[{}]});
        let data = lines
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>();
        let mut plan = Plan::default();
        assert!(review_running(&config, &project(), data.as_bytes(), 8, &mut plan).is_some());
        assert!(plan.refusals.contains(&DATABASE_ADDRESS));
        assert!(plan.refusals.contains(&POSTGRES_PORT));
        assert!(!serde_json::to_string(&plan).unwrap().contains(SECRET));
        assert!(
            plan.refusals
                .contains(&drift_reason("prefixd-rustbgpd", DriftField::User))
        );

        let unreadable = format!("not-json\n{clean}");
        let mut plan = Plan::default();
        assert!(review_running(&config, &project(), unreadable.as_bytes(), 8, &mut plan).is_none());
        assert!(plan.unverified.contains(&UNREADABLE_CONTAINER));

        let missing = running_data(&config, |_, _, _| {})
            .lines()
            .filter(|line| !line.contains("\"dashboard\""))
            .map(|line| format!("{line}\n"))
            .collect::<String>();
        let mut plan = Plan::default();
        assert!(review_running(&config, &project(), missing.as_bytes(), 7, &mut plan).is_none());
        assert!(plan.refusals.contains(&missing_running_reason("dashboard")));

        let duplicate = format!("{clean}{}\n", clean.lines().next().unwrap());
        let mut plan = Plan::default();
        assert!(review_running(&config, &project(), duplicate.as_bytes(), 9, &mut plan).is_none());
        assert!(plan.refusals.contains(&DUPLICATE_SERVICE));

        // The extra line is a valid typed line for an unknown service only when
        // it has all eight fields; build one explicitly.
        let unknown_line = serde_json::json!([
            "custom",
            "custom",
            container_id(19),
            digest(99),
            true,
            "",
            "prefixd_default",
            [],
            {"prefixd_default": {"IPAddress": "172.18.0.99"}}
        ])
        .to_string();
        let with_extra = format!("{clean}{unknown_line}\n");
        let mut plan = Plan::default();
        assert!(review_running(&config, &project(), with_extra.as_bytes(), 9, &mut plan).is_none());
        assert!(plan.refusals.contains(&UNEXPECTED_SERVICE));
    }

    #[test]
    fn preview_running_controller_ip_must_be_unambiguous() {
        let config = preview_config();
        let data = running_data(&config, |service, _, networks| {
            if service == "prefixd-rustbgpd" {
                *networks = serde_json::json!({
                    "prefixd_default": {"IPAddress": "not-an-ip"}
                });
            }
        });
        let mut plan = Plan::default();
        assert!(review_running(&config, &project(), data.as_bytes(), 8, &mut plan).is_none());
        assert!(plan.unverified.contains(&CONTROLLER_IP_UNKNOWN));
    }
}

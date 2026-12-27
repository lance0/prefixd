//! Plan preflight for Compose files, rendered services and running containers.
use super::super::{capture, plan::Plan, policy::valid_digest};
use super::{
    BASE, Deployment, INVENTORY, OVERRIDES, Project, ProjectError, RUNNING, UNKNOWN, docker,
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
const CURRENT_ROUTER_CHECK: &str =
    include_str!("../../../../../../docker-compose.router-check.yml");
// sha256sum of the unmodified files in the two published source tags.
// v0.31.0 and v0.31.1 shipped the same template. v0.30.0 had none.
const POSTGRES_031: &str = "e53c5e5a2f7b5a6b71d82e210803c567d0b8c8b27deb9161b1d2027238dcbe9e";
fn digest_of(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

const POSTGRES: &str = "docker-compose.postgres.yml";
const ROUTER: &str = "docker-compose.router.yml";
const HTTPS: &str = "docker-compose.https.yml";
const LAB: &str = "docker-compose.lab.yml";
const FASTNETMON: &str = "docker-compose.fastnetmon.yml";
const ROUTER_CHECK: &str = "docker-compose.router-check.yml";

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
const POSTGRES_PORT: &str = "The PostgreSQL service publishes a host port; remove the port mapping so the database stays private to the Compose network.";
const POSTGRES_MOUNTS: &str = "PostgreSQL is not using the expected named data volume; restore the volume for the running server major.";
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
const SOCKET: &str = "The speaker and controller do not share the rustbgpd socket volume; restore the shared runtime mount.";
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
    Missing,
    NotRunning,
}

fn drift_reason(service: &str, field: DriftField) -> &'static str {
    use DriftField::*;
    // Only static names are safe to display, never the service name from Docker.
    macro_rules! reason {
        ($name:literal) => {
            match field {
                Image => concat!(
                    $name,
                    " image differs from Compose; restore the shipped image."
                ),
                User => concat!(
                    $name,
                    " user differs from Compose; restore the shipped user."
                ),
                Mounts => concat!(
                    $name,
                    " mounts differ from Compose; restore the shipped mounts."
                ),
                Network => concat!(
                    $name,
                    " network differs from Compose; restore the shipped network."
                ),
                Stopped => concat!($name, " container stopped; check its logs and restart it."),
                Missing => concat!(
                    "The Compose project is missing the ",
                    $name,
                    " service; restore the shipped Compose files."
                ),
                NotRunning => concat!(
                    "The running Compose project is missing the ",
                    $name,
                    " container; start the stack from the current Compose files before upgrading."
                ),
            }
        };
    }
    match service {
        "prefixd-rustbgpd" => reason!("controller"),
        "rustbgpd" => reason!("speaker"),
        "postgres" => reason!("PostgreSQL"),
        "dashboard" => reason!("dashboard"),
        "init" => reason!("init"),
        _ => reason!("auxiliary service"),
    }
}

pub(super) async fn run(from: &str, platform: &str, plan: &mut Plan) -> Option<Deployment> {
    let overridden = OVERRIDES.iter().any(|key| env::var_os(key).is_some());
    if overridden {
        plan.refuse(SHELL_OVERRIDE);
    }
    let cwd = match env::current_dir() {
        Ok(cwd) => cwd,
        Err(_) => {
            plan.unknown(DIR_UNREADABLE);
            return None;
        }
    };
    if super::extra_compose_file(&cwd) {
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
    let unsupported = refuse_unsupported(project.profile, plan);
    for file in [BASE, POSTGRES]
        .into_iter()
        .chain(project.overlays.iter().copied())
    {
        let Some(bytes) = super::local(&cwd.join(file)) else {
            plan.unknown(COMPOSE_READ_FAILED);
            continue;
        };
        match file {
            BASE if !known_applications(&bytes, CURRENT_BASE) => plan.refuse(BASE_LAYOUT),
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
    if unsupported {
        review_common(&config, plan);
        return None;
    }
    review_layout(&config, &project, from, plan);
    let (data, expected) = match running_data(&config).await {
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
    let mut deployment = review_running(&config, &data, expected, platform, plan)?;
    if let Err(reason) = super::complete_deployment(&mut deployment, &config, &project) {
        plan.unknown(reason);
        return None;
    }
    (!overridden).then_some(deployment)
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

// Compare only the definitions used to create the replacement containers.
// The rendered image is checked against the signed source separately.
fn known_applications(bytes: &[u8], template: &str) -> bool {
    if bytes == template.as_bytes() {
        return true;
    }
    let Some(mut actual) = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| serde_saphyr::from_str::<Value>(text).ok())
    else {
        return false;
    };
    let Ok(shipped) = serde_saphyr::from_str::<Value>(template) else {
        return false;
    };
    for path in [
        "/x-controller",
        "/services/prefixd-rustbgpd",
        "/services/init",
        "/services/dashboard",
    ] {
        let expected = shipped.pointer(path);
        // Older application templates differ only in the default release tag.
        if let Some(service) = actual.pointer_mut(path)
            && let Some(image) = service.get_mut("image")
            && let Some(default) = expected.and_then(|e| e.get("image"))
            && let Some((repo, _)) = default.as_str().and_then(|s| s.rsplit_once(':'))
            && matches!(
                image.as_str().and_then(|s| s.strip_prefix(repo)),
                Some(":0.31.0}" | ":0.31.1}" | ":0.32.0}")
            )
        {
            *image = default.clone();
        }
        if actual.pointer(path) != expected {
            return false;
        }
    }
    true
}

fn known_postgres_file(bytes: &[u8]) -> bool {
    CURRENT_POSTGRES.as_bytes() == bytes || digest_of(bytes) == POSTGRES_031
}

fn known_overlay_file(name: &str, bytes: &[u8]) -> bool {
    let template = match name {
        INVENTORY => CURRENT_INVENTORY,
        ROUTER => CURRENT_ROUTER,
        HTTPS => CURRENT_HTTPS,
        LAB => CURRENT_LAB,
        FASTNETMON => CURRENT_FASTNETMON,
        ROUTER_CHECK => CURRENT_ROUTER_CHECK,
        _ => return false,
    };
    known_applications(bytes, template)
}

fn bind_mount(entries: &[Value], target: &str, suffix: &str) -> bool {
    entries.iter().any(|entry| {
        entry["type"] == "bind"
            && entry["target"] == target
            && entry["read_only"] == true
            && entry["source"].as_str().is_some_and(|source| {
                std::path::Path::new(super::normalize_path(source)).ends_with(suffix)
            })
    })
}

fn review_common(config: &Value, plan: &mut Plan) {
    let services = &config["services"];
    let ports = &services["postgres"]["ports"];
    if !ports.is_null() && !ports.as_array().is_some_and(Vec::is_empty) {
        plan.refuse(POSTGRES_PORT);
    }
    for name in ["prefixd-rustbgpd", "prefixd-gobgp"] {
        if let Some(controller) = services.get(name) {
            let url = controller["environment"]["DATABASE_URL"]
                .as_str()
                .and_then(|s| reqwest::Url::parse(s).ok());
            if !url.is_some_and(|url| {
                url.scheme() == "postgres"
                    && url.username() == "prefixd"
                    && url.host_str() == Some("postgres")
                    && url.port() == Some(5432)
                    && url.path() == "/prefixd"
                    && url.query().is_none()
                    && url.fragment().is_none()
            }) {
                plan.refuse(DATABASE_ADDRESS);
            }
        }
    }
}

// Exact counts plus distinct required targets exclude duplicate and shadow mounts.
fn controller_mounts_ok(controller: &Value, overlays: &[&str]) -> bool {
    let Some(entries) = controller["volumes"].as_array() else {
        return false;
    };
    // Router reports are the one volume that the controller must not write to.
    let (reports, entries): (Vec<_>, Vec<_>) =
        (entries.iter().cloned()).partition(|entry| entry["target"] == "/run/prefixd-router");
    if reports.len() != usize::from(overlays.contains(&ROUTER_CHECK))
        || (reports.iter()).any(|entry| {
            entry["type"] != "volume"
                || entry["source"] != "router-reports"
                || entry["read_only"] != true
        })
    {
        return false;
    }
    let entries = &entries[..];
    let inventory = overlays.contains(&INVENTORY);
    let config = if overlays.contains(&FASTNETMON) {
        "lab/compose/prefixd-dry-run.yaml"
    } else {
        "configs/prefixd.yaml"
    };
    entries.len() == 4 + usize::from(inventory)
        && writable_mounts(controller, entries)
        && bind_mount(entries, "/etc/prefixd/prefixd.yaml", config)
        && (!inventory
            || bind_mount(
                entries,
                "/etc/prefixd/inventory.yaml",
                "configs/inventory.yaml",
            ))
}

pub(super) fn controller_checks(controller: &Value, from: &str) -> [(bool, &'static str); 4] {
    [
        (controller["user"] == "999:999", CONTROLLER_USER),
        (
            controller["entrypoint"].is_null()
                || controller["entrypoint"] == serde_json::json!(["prefixd"]),
            CONTROLLER_ENTRYPOINT,
        ),
        (
            matches!(
                controller["stop_grace_period"].as_str(),
                Some("1m5s" | "65s")
            ) || controller["stop_grace_period"].as_u64() == Some(65_000_000_000),
            CONTROLLER_GRACE,
        ),
        (
            from == "0.29.1"
                || controller["healthcheck"]["test"][1]
                    .as_str()
                    .is_some_and(|value| value.contains("GET /v1/ready ")),
            CONTROLLER_HEALTH,
        ),
    ]
}

fn controller_review(controller: &Value, project: &Project<'_>, from: &str, plan: &mut Plan) {
    for (valid, reason) in controller_checks(controller, from) {
        if !valid {
            plan.refuse(reason);
        }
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

fn writable_mounts(service: &Value, entries: &[Value]) -> bool {
    super::application_mounts(service)
        && super::runtime_mount(service)
        && entries
            .iter()
            .all(|entry| entry["type"] != "volume" || entry["read_only"] != true)
}

fn init_review(init: &Value, controller: Option<&Value>, plan: &mut Plan) {
    let shape_ok = init["user"] == "0:0"
        && init["entrypoint"] == serde_json::json!(["/usr/local/bin/prefixd-init"])
        && (init["command"].is_null() || init["command"].as_array().is_some_and(Vec::is_empty))
        && controller.is_none_or(|controller| init["image"] == controller["image"]);
    if !shape_ok {
        plan.refuse(INIT_LAYOUT);
    }
    if !init["volumes"]
        .as_array()
        .is_some_and(|entries| entries.len() == 3 && writable_mounts(init, entries))
    {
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

fn review_layout(config: &Value, project: &Project<'_>, from: &str, plan: &mut Plan) {
    review_common(config, plan);
    let Some(services) = config["services"].as_object() else {
        plan.refuse(BASE_LAYOUT);
        return;
    };
    if project.overlays.contains(&ROUTER) && project.overlays.contains(&LAB) {
        plan.refuse(OVERLAY_CONFLICT);
    }
    for service in [
        "prefixd-rustbgpd",
        "init",
        "dashboard",
        "postgres",
        "rustbgpd",
    ] {
        match services.get(service) {
            None => plan.refuse(drift_reason(service, DriftField::Missing)),
            Some(_) if matches!(service, "postgres" | "rustbgpd") => (),
            Some(value) if super::unsafe_service(value) || value["network_mode"] == "host" => {
                plan.refuse(UNSAFE_SERVICE)
            }
            Some(_) => (),
        }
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
}

// Field order matches the docker inspect projection in running_data.
#[derive(serde::Deserialize)]
pub(super) struct Container {
    service: String,
    image_ref: String,
    pub(super) container: String,
    image_id: String,
    running: bool,
    user: String,
    network_mode: Option<String>,
    mounts: Value,
    networks: Value,
    environment: Option<Vec<String>>,
    ports: Option<BTreeMap<String, Value>>,
}

#[derive(Default)]
struct Examined {
    lines: BTreeMap<String, Container>,
    drift: Vec<&'static str>,
    unknown: Vec<&'static str>,
    unreadable: usize,
    ignored: usize,
    identity_unsafe: bool,
}

fn examine_running(config: &Value, data: &[u8], preview: bool) -> Examined {
    let mut examined = Examined::default();
    let Some(services) = config["services"].as_object() else {
        examined.identity_unsafe = true;
        return examined;
    };
    for raw in data
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let Ok(mut line) = serde_json::from_slice::<Container>(raw) else {
            examined.unreadable += 1;
            continue;
        };
        let service = std::mem::take(&mut line.service);
        if preview
            && matches!(
                service.as_str(),
                "nginx"
                    | "prometheus"
                    | "grafana"
                    | "frr"
                    | "fastnetmon"
                    | "fastnetmon-heartbeat"
                    | "router-check"
            )
        {
            examined.ignored += 1;
            continue;
        }
        let Some(wanted) = services.get(&service) else {
            examined.identity_unsafe = true;
            examined.drift.push(UNEXPECTED_SERVICE);
            continue;
        };
        if examined.lines.contains_key(&service) {
            examined.identity_unsafe = true;
            examined.drift.push(DUPLICATE_SERVICE);
            continue;
        }
        let valid_container = line.container.len() == 64
            && line.container.bytes().all(|byte| byte.is_ascii_hexdigit());
        let valid_image = valid_digest(&line.image_id);
        if !valid_container || !valid_image {
            examined.identity_unsafe = true;
            examined.unknown.push(IDENTITY_UNKNOWN);
        }
        if !line.running {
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
        // A staged application upgrade leaves the database and speaker running.
        if preview && matches!(service.as_str(), "postgres" | "rustbgpd") {
            examined.lines.insert(service, line);
            continue;
        }
        if wanted["image"] != line.image_ref {
            examined
                .drift
                .push(drift_reason(&service, DriftField::Image));
        }
        if wanted["user"]
            .as_str()
            .is_some_and(|user| user != line.user)
        {
            examined
                .drift
                .push(drift_reason(&service, DriftField::User));
        }
        examined.lines.insert(service, line);
    }
    let drift = &mut examined.drift;
    let unknown = &mut examined.unknown;
    for (service, line) in &examined.lines {
        if preview && matches!(service.as_str(), "postgres" | "rustbgpd") {
            continue;
        }
        let wanted = &config["services"][service];
        match (
            expected_mounts(config, wanted),
            observed_mounts(&line.mounts),
        ) {
            (Ok(expected), Ok(observed)) if expected == observed => {}
            (Ok(_), Ok(_)) => drift.push(drift_reason(service, DriftField::Mounts)),
            // A mount hides prefixd itself: run no check with these mounts.
            (Err(RUNNING), _) | (_, Err(RUNNING)) => {
                drift.push(drift_reason(service, DriftField::Mounts));
                examined.identity_unsafe = true;
            }
            (Err(_), _) | (_, Err(_)) => unknown.push(MOUNT_UNKNOWN),
        }
        match (
            line.network_mode.as_deref(),
            expected_network(config, wanted, &examined.lines, preview),
        ) {
            (Some(actual), Ok(expected)) if actual == expected => {}
            (Some(_), Ok(_)) => drift.push(drift_reason(service, DriftField::Network)),
            _ => unknown.push(NETWORK_UNKNOWN),
        }
    }
    examined
}

enum AddressError {
    Refuse(&'static str),
    Unknown(&'static str),
}

fn controller_address(
    config: &Value,
    line: &Container,
    containers: &BTreeMap<String, Container>,
) -> Result<String, AddressError> {
    let wanted = &config["services"]["prefixd-rustbgpd"];
    let expected = expected_network(config, wanted, containers, true)
        .map_err(|_| AddressError::Unknown(CONTROLLER_IP_UNKNOWN))?;
    let Some(networks) = line.networks.as_object() else {
        return Err(AddressError::Unknown(CONTROLLER_IP_UNKNOWN));
    };
    if networks.len() > 1 {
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

// Only the volume covering the live data or socket path matters. A deeper
// mount can hide that directory even when the expected volume is present.
fn running_volume(
    config: &Value,
    line: &Container,
    source: &str,
    target: &str,
    path: &str,
) -> bool {
    let Some(name) = config["volumes"][source]["name"]
        .as_str()
        .filter(|name| !name.is_empty())
    else {
        return false;
    };
    let Some(mounts) = line.mounts.as_array() else {
        return false;
    };
    mounts
        .iter()
        .filter(|mount| {
            mount["Destination"]
                .as_str()
                .is_some_and(|dest| std::path::Path::new(path).starts_with(dest))
        })
        .max_by_key(|mount| mount["Destination"].as_str().map(str::len))
        .is_some_and(|mount| {
            mount["Type"] == "volume"
                && mount["Name"] == name
                && mount["Destination"] == target
                && mount["RW"] == true
        })
}

fn review_running(
    config: &Value,
    data: &[u8],
    expected: usize,
    platform: &str,
    plan: &mut Plan,
) -> Option<Deployment> {
    let mut examined = examine_running(config, data, true);
    let incomplete = examined.unreadable > 0
        || (!examined.identity_unsafe && examined.lines.len() + examined.ignored != expected);
    for reason in &examined.drift {
        plan.refuse(reason);
    }
    for reason in &examined.unknown {
        plan.unknown(reason);
    }
    if incomplete {
        plan.unknown(UNREADABLE_CONTAINER);
    }
    // init exits successfully; monitoring and proxy services are not upgrade targets.
    let mut identity_ok = !examined.identity_unsafe && !incomplete;
    let mut postgres_volume_major = None;
    for required in ["prefixd-rustbgpd", "rustbgpd", "postgres", "dashboard"] {
        let Some(line) = examined.lines.get(required) else {
            if !incomplete {
                plan.refuse(drift_reason(required, DriftField::NotRunning));
            }
            identity_ok = false;
            continue;
        };
        if required == "postgres" {
            if line.ports.as_ref().is_some_and(|ports| !ports.is_empty())
                || line.network_mode.as_deref() == Some("host")
            {
                plan.refuse(POSTGRES_PORT);
            }
            let network = config["networks"]["default"]["name"].as_str();
            if !network.is_some_and(|name| line.networks.get(name).is_some()) {
                plan.refuse(DATABASE_ADDRESS);
            }
            let pg16 = running_volume(
                config,
                line,
                "postgres-data",
                "/var/lib/postgresql/data",
                "/var/lib/postgresql/data",
            );
            let pg18 = running_volume(
                config,
                line,
                "postgres18-data",
                "/var/lib/postgresql",
                "/var/lib/postgresql/18/docker",
            );
            postgres_volume_major = match (pg16, pg18) {
                (true, false) => Some(16),
                (false, true) => Some(18),
                _ => {
                    plan.refuse(POSTGRES_MOUNTS);
                    None
                }
            };
            continue;
        }
        if required == "rustbgpd" {
            if !running_volume(
                config,
                line,
                "rustbgpd-runtime",
                "/run/rustbgpd",
                "/run/rustbgpd/grpc.sock",
            ) {
                plan.refuse(SOCKET);
            }
            continue;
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
                            _ => "The running service environment differs from Compose; reconcile the deployment settings before upgrading.",
                        });
                }
            }
        }
    }
    let controller = examined.lines.get("prefixd-rustbgpd")?;
    let controller_ip = match controller_address(config, controller, &examined.lines) {
        Ok(ip) => ip,
        Err(AddressError::Refuse(reason)) => {
            plan.refuse(reason);
            return None;
        }
        Err(AddressError::Unknown(reason)) => {
            plan.unknown(reason);
            return None;
        }
    };
    if !identity_ok {
        return None;
    }
    let controller = examined.lines.remove("prefixd-rustbgpd")?;
    Some(Deployment {
        profile: "rustbgpd".to_owned(),
        platform: platform.to_owned(),
        controller: controller.image_id,
        dashboard: examined.lines.remove("dashboard")?.image_id,
        postgres_id: examined.lines.remove("postgres")?.container,
        postgres_volume_major,
        controller_id: controller.container,
        controller_user: controller.user,
        controller_env: controller.environment,
        controller_ip,
        project: String::new(),
        overlays: Vec::new(),
        network: String::new(),
        controller_mounts: Vec::new(),
        env_digest: String::new(),
        layout_digest: String::new(),
    })
}

enum LookupError {
    NoProject,
    Other,
}

async fn running_data(config: &Value) -> Result<(Vec<u8>, usize), LookupError> {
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
    let (data, expected) = match running_data(config).await {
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
    let examined = examine_running(config, data, false);
    let mut lines = examined.lines;
    if examined.identity_unsafe
        || !examined.drift.is_empty()
        || lines.len() + examined.unreadable != expected
    {
        return Err(RUNNING);
    }
    if examined.unreadable == 0
        && (!lines.contains_key(project.profile)
            || !lines.contains_key("postgres")
            || (config["services"].get("gobgp-net").is_some() && !lines.contains_key("gobgp-net")))
    {
        return Err(RUNNING);
    }
    if examined.unreadable > 0 || !examined.unknown.is_empty() {
        return Err(UNKNOWN);
    }
    let ctrl = format!("prefixd-{}", project.profile);
    Ok((
        lines.remove(&ctrl).ok_or(RUNNING)?.image_id,
        lines.remove("dashboard").ok_or(RUNNING)?.image_id,
    ))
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
                    "image": "postgres:16.16-alpine",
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
        assert!(known_applications(CURRENT_BASE.as_bytes(), CURRENT_BASE));
        let edited = CURRENT_BASE.replace(
            "container_name: prefixd-grafana",
            "container_name: custom-grafana",
        );
        assert_ne!(edited, CURRENT_BASE);
        assert!(known_applications(edited.as_bytes(), CURRENT_BASE));
        let edited = CURRENT_BASE.replace("postgres:5432/prefixd", "db.example:5432/prefixd");
        assert!(!known_applications(edited.as_bytes(), CURRENT_BASE));
        assert!(known_postgres_file(CURRENT_POSTGRES.as_bytes()));
        assert!(known_overlay_file(INVENTORY, CURRENT_INVENTORY.as_bytes()));
        assert!(known_overlay_file(LAB, CURRENT_LAB.as_bytes()));
        assert!(known_overlay_file(
            ROUTER_CHECK,
            CURRENT_ROUTER_CHECK.as_bytes()
        ));
        assert!(!known_overlay_file(INVENTORY, CURRENT_LAB.as_bytes()));
        assert!(!known_overlay_file(
            ROUTER,
            b"services: {dashboard: {user: root}}"
        ));
        assert!(!known_postgres_file(b"services: {}"));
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

        let cases = [
            ("published PostgreSQL port", POSTGRES_PORT),
            ("another database address", DATABASE_ADDRESS),
            ("controller mount", CONTROLLER_MOUNTS),
            ("controller user", CONTROLLER_USER),
            ("controller image", IMAGE_SELECTION),
            ("dashboard image", IMAGE_SELECTION),
            (
                "missing init service",
                "The Compose project is missing the init service; restore the shipped Compose files.",
            ),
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
    fn compose_command_and_duration_encodings_preserve_the_same_limits() {
        use serde_json::json;
        let mut config = preview_config();
        for (command, grace, accepted) in [
            (Value::Null, json!("65s"), true),
            (json!([]), json!(65_000_000_000_u64), true),
            (json!(["other"]), json!("1m5s"), false),
            (Value::Null, json!(65), false),
        ] {
            config["services"]["init"]["command"] = command;
            config["services"]["prefixd-rustbgpd"]["stop_grace_period"] = grace;
            let mut plan = Plan::default();
            review_layout(&config, &project(), "0.31.1", &mut plan);
            assert_eq!(plan.refusals.is_empty(), accepted, "{:?}", plan.refusals);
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

        for (source, read_only, overlays, accepted) in [
            ("router-reports", true, vec![ROUTER_CHECK], true),
            ("router-reports", false, vec![ROUTER_CHECK], false),
            ("other", true, vec![ROUTER_CHECK], false),
            ("router-reports", true, vec![], false),
        ] {
            let mut reader = preview_config();
            let volumes = &mut reader["services"]["prefixd-rustbgpd"]["volumes"];
            volumes.as_array_mut().unwrap().push(serde_json::json!({
                "type": "volume", "source": source, "target": "/run/prefixd-router",
                "read_only": read_only, "volume": {"nocopy": true}
            }));
            let mut plan = Plan::default();
            let project = Project {
                profile: "rustbgpd",
                overlays,
            };
            review_layout(&reader, &project, "0.31.1", &mut plan);
            assert_eq!(plan.refusals.is_empty(), accepted, "{:?}", plan.refusals);
        }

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
    fn staged_upgrade_leaves_old_database_and_speaker_running() {
        let mut staged = preview_config();
        let mut running = staged.clone();
        let db = &mut running["services"]["postgres"];
        db["volumes"].as_array_mut().unwrap().truncate(1);
        db["environment"]["POSTGRES_PASSWORD"] = "initial-password".into();
        running["services"]["rustbgpd"]["image"] = "ghcr.io/lance0/rustbgpd:0.88.0".into();
        staged["services"]["grafana"]["environment"]["GF_AUTH_ANONYMOUS_ENABLED"] = "false".into();
        staged["services"]["grafana"]["image"] = "grafana:custom".into();
        let data = running_data(&running, |_, _, _| {});
        let mut plan = Plan::default();
        review_layout(&staged, &project(), "0.31.1", &mut plan);
        let deployment =
            review_running(&staged, data.as_bytes(), 8, "linux/amd64", &mut plan).unwrap();
        assert_eq!(deployment.postgres_volume_major, Some(16));
        assert!(
            plan.refusals.is_empty() && plan.unverified.is_empty(),
            "{plan:?}"
        );
    }
    #[test]
    fn preview_running_names_all_differences_without_values() {
        let config = preview_config();
        let clean = running_data(&config, |_, _, _| {});
        let mut plan = Plan::default();
        let identity = review_running(&config, clean.as_bytes(), 8, "linux/amd64", &mut plan)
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
        assert_eq!(identity.controller, digest(controller));
        assert_eq!(identity.dashboard, digest(dashboard));

        let wrong = running_data(&config, |service, mounts, networks| match service {
            "prefixd-rustbgpd" => {
                mounts[0]["Name"] = "prefixd_wrong".into();
                *networks = serde_json::json!({
                    "prefixd_default": {"IPAddress": "172.18.0.9"},
                    "extra": {"IPAddress": "172.19.0.9"}
                });
            }
            "postgres" => mounts[0]["Name"] = "wrong-volume".into(),
            "rustbgpd" => mounts.clear(),
            _ => {}
        });
        let mut plan = Plan::default();
        assert!(review_running(&config, wrong.as_bytes(), 8, "linux/amd64", &mut plan).is_none());
        assert!(
            plan.refusals
                .contains(&drift_reason("prefixd-rustbgpd", DriftField::Mounts))
        );
        assert!(plan.refusals.contains(&POSTGRES_MOUNTS));
        assert!(plan.refusals.contains(&SOCKET));
        assert!(plan.refusals.contains(&CONTROLLER_MULTI_NETWORK));

        let hidden = running_data(&config, |service, mounts, _| {
            if service == "prefixd-rustbgpd" {
                mounts.push(serde_json::json!({
                    "Type": "bind", "Source": "/tmp/other", "Destination": "/usr/local/bin", "RW": true
                }));
            }
        });
        let mut plan = Plan::default();
        assert!(review_running(&config, hidden.as_bytes(), 8, "linux/amd64", &mut plan).is_none());
        assert!(
            plan.refusals
                .contains(&drift_reason("prefixd-rustbgpd", DriftField::Mounts))
        );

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
        assert!(review_running(&config, data.as_bytes(), 8, "linux/amd64", &mut plan).is_some());
        assert!(plan.refusals.contains(&DATABASE_ADDRESS));
        assert!(plan.refusals.contains(&POSTGRES_PORT));
        assert!(!serde_json::to_string(&plan).unwrap().contains(SECRET));
        assert!(
            plan.refusals
                .contains(&drift_reason("prefixd-rustbgpd", DriftField::User))
        );

        // A partial inspect must not mask independent drift on a readable line.
        let mut partial = Plan::default();
        assert!(review_running(&config, data.as_bytes(), 9, "linux/amd64", &mut partial).is_none());
        assert!(partial.unverified.contains(&UNREADABLE_CONTAINER));
        assert!(partial.refusals.contains(&POSTGRES_PORT));

        let unreadable = format!("not-json\n{clean}");
        let mut plan = Plan::default();
        assert!(
            review_running(&config, unreadable.as_bytes(), 8, "linux/amd64", &mut plan).is_none()
        );
        assert!(plan.unverified.contains(&UNREADABLE_CONTAINER));

        let missing = running_data(&config, |_, _, _| {})
            .lines()
            .filter(|line| !line.contains("\"dashboard\""))
            .map(|line| format!("{line}\n"))
            .collect::<String>();
        let mut plan = Plan::default();
        assert!(review_running(&config, missing.as_bytes(), 7, "linux/amd64", &mut plan).is_none());
        assert!(
            plan.refusals
                .contains(&drift_reason("dashboard", DriftField::NotRunning))
        );

        let duplicate = format!("{clean}{}\n", clean.lines().next().unwrap());
        let mut plan = Plan::default();
        assert!(
            review_running(&config, duplicate.as_bytes(), 9, "linux/amd64", &mut plan).is_none()
        );
        assert!(plan.refusals.contains(&DUPLICATE_SERVICE));

        let unknown_line = serde_json::json!([
            "custom",
            "custom",
            container_id(19),
            digest(99),
            true,
            "",
            "prefixd_default",
            [],
            {"prefixd_default": {"IPAddress": "172.18.0.99"}}, [], {}
        ])
        .to_string();
        let with_extra = format!("{clean}{unknown_line}\n");
        let mut plan = Plan::default();
        assert!(
            review_running(&config, with_extra.as_bytes(), 9, "linux/amd64", &mut plan).is_none()
        );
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
        assert!(review_running(&config, data.as_bytes(), 8, "linux/amd64", &mut plan).is_none());
        assert!(plan.unverified.contains(&CONTROLLER_IP_UNKNOWN));
    }
}

//! Only the selected profile and fixed diagnostics leave the Compose reader.
use super::{capture, local, policy::valid_digest};
use serde_json::Value;
use std::{env, path::Path};
use tokio::process::Command;

const BASE: &str = "docker-compose.yml";
const INVENTORY: &str = "docker-compose.inventory.yml";
const LAYOUT: &str = "drift: unsupported Compose layout or override";
const PROFILE: &str = "drift: expected exactly one rustbgpd or gobgp profile in .env";
const RUNNING: &str = "drift: running project, profile, image, user, mounts, mount mode or network mode differs from Compose";
const UNKNOWN: &str = "unknown: cannot inspect local containers";
const OVERRIDES: &[&str] = &[
    "COMPOSE_PROJECT_NAME",
    "COMPOSE_FILE",
    "COMPOSE_PROFILES",
    "COMPOSE_ENV_FILES",
    "COMPOSE_DISABLE_ENV_FILE",
    "COMPOSE_PATH_SEPARATOR",
    "PREFIXD_IMAGE",
    "PREFIXD_DASHBOARD_IMAGE",
    "PREFIXD_RUSTBGPD_IMAGE",
    "PREFIXD_POSTGRES_MAJOR",
    "POSTGRES_PASSWORD",
    "DOCKER_CONTEXT",
    "DOCKER_HOST",
    "DOCKER_DEFAULT_PLATFORM",
];

pub(super) struct Deployment {
    pub(super) profile: String,
    pub(super) platform: String,
    pub(super) controller: String,
    pub(super) dashboard: String,
}

fn docker() -> Command {
    let mut cmd = Command::new("docker");
    cmd.env_clear().args(["--context", "default"]);
    for key in ["PATH", "HOME"] {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

pub(super) async fn platform() -> Result<&'static str, &'static str> {
    let mut cmd = docker();
    cmd.args(["info", "--format", "{{.OSType}}/{{.Architecture}}"]);
    let output = capture(cmd)
        .await
        .map_err(|_| "unknown: local Docker unavailable")?;
    match std::str::from_utf8(&output).map(str::trim) {
        Ok("linux/x86_64" | "linux/amd64") => Ok("linux/amd64"),
        Ok("linux/aarch64" | "linux/arm64") => Ok("linux/arm64"),
        _ => Err("unsupported Docker platform"),
    }
}

struct Project<'a> {
    profile: &'a str,
    inventory: bool,
}

// Accept the bootstrap's single-line .env form only. Leave interpolation and
// credentials to Compose; do not extract a password or parse a database URL.
// Compose itself resolves the project name (.env, the file's `name` or the
// normalized directory name); read it back from the rendered config.
fn project(text: &str) -> Result<Project<'_>, &'static str> {
    let mut profile = None;
    let mut files = None;
    let mut name = None;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let (key, value) = line
            .strip_prefix("export ")
            .unwrap_or(line)
            .split_once('=')
            .ok_or(LAYOUT)?;
        let raw = value.trim();
        let value = match raw.chars().next() {
            Some(q @ ('\'' | '"')) => {
                let (value, rest) = raw[1..].split_once(q).ok_or(LAYOUT)?;
                let rest = rest.trim_start();
                if !rest.is_empty() && !rest.starts_with('#') {
                    return Err(LAYOUT);
                }
                value
            }
            _ => raw.split_once(" #").map_or(raw, |(v, _)| v.trim_end()),
        };
        let slot = match key.trim() {
            "COMPOSE_PROFILES" => &mut profile,
            "COMPOSE_FILE" => &mut files,
            "COMPOSE_PROJECT_NAME" => &mut name,
            key if key.starts_with("COMPOSE_") || key.starts_with("DOCKER_") => return Err(LAYOUT),
            _ => continue,
        };
        if slot.replace(value).is_some() {
            return Err(LAYOUT);
        }
    }
    let profile = profile
        .filter(|v| matches!(*v, "rustbgpd" | "gobgp"))
        .ok_or(PROFILE)?;
    let inventory = match files.unwrap_or(BASE) {
        BASE => false,
        "docker-compose.yml:docker-compose.inventory.yml" => true,
        _ => return Err(LAYOUT),
    };
    Ok(Project { profile, inventory })
}

fn project_name(config: &Value) -> Result<&str, &'static str> {
    config["name"]
        .as_str()
        .filter(|name| {
            name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                && name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
        })
        .ok_or(LAYOUT)
}

async fn render(cwd: &Path, project: &Project<'_>) -> Result<Value, &'static str> {
    let mut cmd = docker();
    cmd.current_dir(cwd).args([
        "compose",
        "--project-directory",
        ".",
        "--env-file",
        ".env",
        "--profile",
        project.profile,
        "-f",
        BASE,
    ]);
    if project.inventory {
        cmd.args(["-f", INVENTORY]);
    }
    cmd.args(["config", "--format", "json"]);
    let output = capture(cmd)
        .await
        .map_err(|_| "unknown: Compose config unavailable")?;
    serde_json::from_slice(&output).map_err(|_| "unknown: invalid Compose output")
}

fn source_ref(image: &str, repo: &str, from: &str) -> bool {
    let Some(rest) = image.strip_prefix(repo) else {
        return false;
    };
    let tag = if let Some((tag, digest)) = rest.split_once('@') {
        if !valid_digest(digest) {
            return false;
        }
        if tag.is_empty() {
            return true;
        }
        tag
    } else {
        rest
    };
    tag.strip_prefix(':') == Some(from) || (from == "0.29.1" && tag == ":main")
}

fn normalize_path(value: &str) -> &str {
    if value.len() > 1 {
        value.trim_end_matches('/')
    } else {
        value
    }
}

fn shadows_controller_binary(target: &str) -> bool {
    let target = normalize_path(target);
    let binary = "/usr/local/bin/prefixd";
    target == binary
        || target == "/"
        || binary
            .strip_prefix(target)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some()
}

/// Kind, source, target and read-write mode of one mount.
type MountSet = std::collections::BTreeSet<(String, String, String, bool)>;

/// Compare bind sources by their physical host path. `docker()` clears the
/// environment, so Compose resolves `.` physically here, while an operator's
/// `docker compose up` from a symlinked checkout can record the logical path.
/// A path that cannot be resolved is compared as written.
fn host_path(source: &str) -> String {
    std::fs::canonicalize(source)
        .ok()
        .and_then(|path| path.to_str().map(str::to_owned))
        .unwrap_or_else(|| normalize_path(source).to_owned())
}

// Check every mount for binary shadowing before any shape is rejected, so an
// unknown entry cannot hide the shadowing bind.
fn any_shadows(entries: &[Value], target: &str) -> bool {
    entries
        .iter()
        .any(|m| m[target].as_str().is_some_and(shadows_controller_binary))
}

// An image VOLUME outside the rendered mounts (an anonymous volume) shows as
// drift here, including PostgreSQL storage outside the selected named volume.
fn expected_mounts(config: &Value, wanted: &Value) -> Result<MountSet, &'static str> {
    let mut mounts = MountSet::new();
    let volumes = &wanted["volumes"];
    let Some(volumes) = volumes.as_array() else {
        if volumes.is_null() {
            return Ok(mounts);
        }
        return Err(UNKNOWN);
    };
    if any_shadows(volumes, "target") {
        return Err(RUNNING);
    }
    for volume in volumes {
        let kind = volume["type"].as_str().ok_or(UNKNOWN)?;
        let target = volume["target"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or(UNKNOWN)?;
        let rw = match &volume["read_only"] {
            Value::Null => true,
            Value::Bool(read_only) => !read_only,
            _ => return Err(UNKNOWN),
        };
        let source = volume["source"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or(UNKNOWN)?;
        match kind {
            "volume" => {
                let name = config["volumes"][source]["name"].as_str().ok_or(UNKNOWN)?;
                if name.is_empty() {
                    return Err(UNKNOWN);
                }
                mounts.insert((
                    "volume".into(),
                    name.to_string(),
                    normalize_path(target).to_string(),
                    rw,
                ));
            }
            "bind" => {
                mounts.insert((
                    "bind".into(),
                    host_path(source),
                    normalize_path(target).to_string(),
                    rw,
                ));
            }
            _ => return Err(UNKNOWN),
        }
    }
    Ok(mounts)
}

fn observed_mounts(value: &Value) -> Result<MountSet, &'static str> {
    let mut mounts = MountSet::new();
    if value.is_null() {
        return Ok(mounts);
    }
    let Some(entries) = value.as_array() else {
        return Err(UNKNOWN);
    };
    if any_shadows(entries, "Destination") {
        return Err(RUNNING);
    }
    for mount in entries {
        let kind = mount["Type"].as_str().ok_or(UNKNOWN)?;
        let target = mount["Destination"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or(UNKNOWN)?;
        let rw = mount["RW"].as_bool().ok_or(UNKNOWN)?;
        match kind {
            "volume" => {
                let name = mount["Name"]
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .ok_or(UNKNOWN)?;
                mounts.insert((
                    "volume".into(),
                    name.to_string(),
                    normalize_path(target).to_string(),
                    rw,
                ));
            }
            "bind" => {
                let source = mount["Source"]
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .ok_or(UNKNOWN)?;
                mounts.insert((
                    "bind".into(),
                    host_path(source),
                    normalize_path(target).to_string(),
                    rw,
                ));
            }
            _ => return Err(UNKNOWN),
        }
    }
    Ok(mounts)
}

fn expected_network(
    config: &Value,
    wanted: &Value,
    containers: &std::collections::BTreeMap<String, String>,
) -> Result<String, &'static str> {
    match &wanted["network_mode"] {
        Value::String(mode) if !mode.is_empty() => {
            if let Some(service) = mode.strip_prefix("service:") {
                // Compose records `service:<name>` as the target's container ID.
                let id = containers.get(service).ok_or(UNKNOWN)?;
                Ok(format!("container:{id}"))
            } else {
                Ok(mode.clone())
            }
        }
        Value::Null => {
            if let Some(networks) = wanted["networks"].as_object() {
                if !networks.is_empty()
                    && (networks.len() != 1 || !networks.contains_key("default"))
                {
                    return Err(UNKNOWN);
                }
            } else if !wanted["networks"].is_null() {
                return Err(UNKNOWN);
            }
            let name = config["networks"]["default"]["name"]
                .as_str()
                .ok_or(UNKNOWN)?;
            if name.is_empty() {
                return Err(UNKNOWN);
            }
            Ok(name.to_string())
        }
        _ => Err(UNKNOWN),
    }
}

fn mounted(service: &Value, source: &str, target: &str) -> bool {
    service["volumes"].as_array().is_some_and(|volumes| {
        volumes.iter().any(|v| {
            v["target"] == target
                && v["source"] == source
                && v["type"] == "volume"
                && v["volume"]["nocopy"] == true
        })
    })
}

fn validate(config: &Value, p: &Project<'_>, from: &str) -> Result<(), &'static str> {
    let ctrl = format!("prefixd-{}", p.profile);
    let services = config["services"].as_object().ok_or(LAYOUT)?;
    // Up to 0.31.1, GoBGP itself owned the network that it shares with the
    // controller; later releases run a service for it.
    let owner = if p.profile == "gobgp" && services.contains_key("gobgp-net") {
        "gobgp-net"
    } else {
        p.profile
    };
    let mut expected = vec![
        ctrl.as_str(),
        p.profile,
        "init",
        "dashboard",
        "nginx",
        "postgres",
        "prometheus",
        "grafana",
    ];
    if owner != p.profile {
        expected.push(owner);
    }
    project_name(config)?;
    if services.len() != expected.len() || expected.iter().any(|s| !services.contains_key(*s)) {
        return Err(LAYOUT);
    }
    let controller = &services[&ctrl];
    let init = &services["init"];
    let speaker = &services[p.profile];
    // The plan's preflight relies on `run <service> --check` reaching prefixd:
    // the image entrypoint (no override) or exactly `prefixd`.
    if controller["user"] != "999:999"
        || !(controller["entrypoint"].is_null()
            || controller["entrypoint"] == serde_json::json!(["prefixd"]))
        || !matches!(
            controller["stop_grace_period"].as_str(),
            Some("1m5s" | "65s")
        )
        || init["user"] != "0:0"
        || init["entrypoint"][0] != "/usr/local/bin/prefixd-init"
        || init["image"] != controller["image"]
    {
        return Err(LAYOUT);
    }
    if from != "0.29.1"
        && !controller["healthcheck"]["test"][1]
            .as_str()
            .is_some_and(|v| v.contains("GET /v1/ready "))
    {
        return Err(LAYOUT);
    }
    for svc in services.values() {
        if svc["privileged"] == true
            || svc["network_mode"] == "host"
            || svc["volumes"].as_array().is_some_and(|volumes| {
                volumes.iter().any(|v| {
                    ["source", "target"]
                        .iter()
                        .any(|key| v[key].as_str().is_some_and(|s| s.contains("docker.sock")))
                })
            })
        {
            return Err(LAYOUT);
        }
    }
    for svc in [controller, init] {
        if !mounted(svc, "prefixd-config", "/etc/prefixd") || !mounted(svc, "prefixd-data", "/data")
        {
            return Err(LAYOUT);
        }
    }
    if !mounted(init, "rustbgpd-runtime", "/run/rustbgpd") {
        return Err(LAYOUT);
    }
    if p.profile == "gobgp" {
        if controller["network_mode"] != format!("service:{owner}")
            || services[owner]["networks"]["default"]["aliases"][0] != "prefixd"
            || (owner != p.profile && speaker["network_mode"] != controller["network_mode"])
        {
            return Err(LAYOUT);
        }
        // GoBGP's management API answers without a password in this network.
        if owner != p.profile
            && (services[owner]["user"] != "999:999"
                || services[owner]["entrypoint"] != serde_json::json!(["sleep", "infinity"])
                || services[owner]["command"] != serde_json::json!([])
                || services[owner]["ports"]
                    .as_array()
                    .is_some_and(|ports| ports.iter().any(|port| port["target"] != 179)))
        {
            return Err(LAYOUT);
        }
    } else if !controller["network_mode"].is_null()
        || controller["networks"]["default"]["aliases"][0] != "prefixd"
        || ![controller, speaker]
            .iter()
            .all(|s| mounted(s, "rustbgpd-runtime", "/run/rustbgpd"))
    {
        return Err(LAYOUT);
    }
    for (svc, repo) in [
        (controller, "ghcr.io/lance0/prefixd"),
        (&services["dashboard"], "ghcr.io/lance0/prefixd-dashboard"),
    ] {
        if !source_ref(svc["image"].as_str().ok_or(LAYOUT)?, repo, from) {
            return Err("drift: image selection disagrees with source release");
        }
    }
    Ok(())
}

async fn running(config: &Value, p: &Project<'_>) -> Result<(String, String), &'static str> {
    let mut ps = docker();
    ps.args([
        "ps",
        "--no-trunc",
        "--filter",
        &format!("label=com.docker.compose.project={}", project_name(config)?),
        "--format",
        "{{.ID}}",
    ]);
    let ids = capture(ps).await.map_err(|_| UNKNOWN)?;
    let ids = std::str::from_utf8(&ids).map_err(|_| UNKNOWN)?;
    if ids.is_empty() {
        return Err("unknown: no running Compose project found");
    }
    let mut inspect = docker();
    inspect.args(["inspect","--type","container","--format",r#"[{{json (index .Config.Labels "com.docker.compose.service")}},{{json .Config.Image}},{{json .Id}},{{json .Image}},{{json .State.Running}},{{json .Config.User}},{{json .HostConfig.NetworkMode}},{{json .Mounts}}]"#]);
    for id in ids.lines() {
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(UNKNOWN);
        }
        inspect.arg(id);
    }
    let data = capture(inspect).await.map_err(|_| UNKNOWN)?;
    observed(config, p, &data, ids.lines().count())
}

// A container keeps the user it started with; a restored checkout does not
// change it. Compare every service user the config sets explicitly.
fn observed(
    config: &Value,
    p: &Project<'_>,
    data: &[u8],
    expected: usize,
) -> Result<(String, String), &'static str> {
    struct Running {
        network_mode: Option<String>,
        mounts: Value,
    }
    let mut images = std::collections::BTreeMap::new();
    let mut containers = std::collections::BTreeMap::new();
    let mut running = std::collections::BTreeMap::new();
    let mut count = 0;
    // A container line this reader cannot parse is unknown, not a missing
    // service. Read every other line first so it cannot hide their drift.
    let mut unreadable = 0;
    for line in data.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        let Ok((service, image, container, id, is_running, user, network_mode, mounts)) =
            serde_json::from_slice::<(
                String,
                String,
                String,
                String,
                bool,
                String,
                Option<String>,
                Value,
            )>(line)
        else {
            unreadable += 1;
            continue;
        };
        let Some(wanted) = config["services"].get(&service) else {
            return Err(RUNNING);
        };
        if !is_running
            || container.len() != 64
            || !container.bytes().all(|b| b.is_ascii_hexdigit())
            || !valid_digest(&id)
            || wanted["image"] != image
            || wanted["user"].as_str().is_some_and(|u| u != user)
            || images.insert(service.clone(), id).is_some()
        {
            return Err(RUNNING);
        }
        containers.insert(service.clone(), container);
        running.insert(
            service,
            Running {
                network_mode,
                mounts,
            },
        );
        count += 1;
    }
    if count + unreadable != expected {
        return Err(RUNNING);
    }
    // Check every readable service before reporting: drift anywhere wins over
    // a shape this reader cannot interpret, so unknown cannot hide drift.
    let mut unknown = (unreadable > 0).then_some(UNKNOWN);
    let network_owner = config["services"]
        .get("gobgp-net")
        .map_or(p.profile, |_| "gobgp-net");
    if unknown.is_none()
        && [p.profile, network_owner, "postgres"]
            .iter()
            .any(|service| !images.contains_key(*service))
    {
        return Err(RUNNING);
    }
    for (service, observed) in &running {
        let wanted = &config["services"][service];
        // Read both sides: an unsupported rendered mount must not skip the
        // running-side shadow scan.
        let mounts = match (
            expected_mounts(config, wanted),
            observed_mounts(&observed.mounts),
        ) {
            (Ok(expected), Ok(observed)) if expected == observed => Ok(()),
            (Ok(_), Ok(_)) => Err(RUNNING),
            (Err(RUNNING), _) | (_, Err(RUNNING)) => Err(RUNNING),
            (Err(error), _) | (_, Err(error)) => Err(error),
        };
        let network = observed
            .network_mode
            .as_deref()
            .ok_or(UNKNOWN)
            .and_then(|mode| {
                (expected_network(config, wanted, &containers)? == mode)
                    .then_some(())
                    .ok_or(RUNNING)
            });
        for result in [mounts, network] {
            match result {
                Err(RUNNING) => return Err(RUNNING),
                Err(error) => unknown = unknown.or(Some(error)),
                Ok(()) => {}
            }
        }
    }
    if let Some(error) = unknown {
        return Err(error);
    }
    Ok((
        images
            .remove(&format!("prefixd-{}", p.profile))
            .ok_or(RUNNING)?,
        images.remove("dashboard").ok_or(RUNNING)?,
    ))
}

pub(super) async fn inspect(from: &str, platform: &str) -> Result<Deployment, &'static str> {
    if OVERRIDES.iter().any(|key| env::var_os(key).is_some()) {
        return Err("drift: shell override affects Compose or Docker context");
    }
    let cwd = env::current_dir().map_err(|_| "unknown: project directory unavailable")?;
    for name in [
        "compose.yaml",
        "compose.yml",
        "docker-compose.yaml",
        "compose.override.yaml",
        "compose.override.yml",
        "docker-compose.override.yaml",
        "docker-compose.override.yml",
    ] {
        if !matches!(cwd.join(name).symlink_metadata(),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
        {
            return Err(LAYOUT);
        }
    }
    let bytes = local(&cwd.join(".env")).ok_or("unknown: no readable deployment .env")?;
    let p = project(std::str::from_utf8(&bytes).map_err(|_| LAYOUT)?)?;
    let config = render(&cwd, &p).await?;
    validate(&config, &p, from)?;
    let (controller, dashboard) = running(&config, &p).await?;
    Ok(Deployment {
        profile: p.profile.to_owned(),
        platform: platform.to_owned(),
        controller,
        dashboard,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ambiguous_profiles_and_override_files_are_not_deployment_evidence() {
        for text in [
            "COMPOSE_PROFILES='rustbgpd' # selected speaker",
            "COMPOSE_PROFILES=\"rustbgpd\"#comment",
            "COMPOSE_PROFILES='rustbgpd'",
        ] {
            assert_eq!(project(text).unwrap().profile, "rustbgpd");
        }
        for text in [
            "COMPOSE_PROFILES='rustbgpd' extra # not a comment",
            "COMPOSE_PROFILES=\"gobgp\"suffix",
            "COMPOSE_PROFILES=both",
            "COMPOSE_PROFILES=gobgp\nCOMPOSE_PROFILES=rustbgpd",
            "COMPOSE_PROFILES=gobgp\nCOMPOSE_FILE=other.yml",
        ] {
            assert!(project(text).is_err());
        }
        assert!(source_ref(
            "ghcr.io/lance0/prefixd:main",
            "ghcr.io/lance0/prefixd",
            "0.29.1"
        ));
        assert!(!source_ref(
            "ghcr.io/lance0/prefixd:main",
            "ghcr.io/lance0/prefixd",
            "0.30.0"
        ));
        assert!(!source_ref(
            "evil:0.29.1",
            "ghcr.io/lance0/prefixd",
            "0.29.1"
        ));
    }

    fn test_config() -> Value {
        serde_json::json!({
            "name": "prefixd",
            "networks": {"default": {"name": "prefixd_default"}},
            "volumes": {
                "prefixd-config": {"name": "prefixd_prefixd-config"},
                "rustbgpd-runtime": {"name": "prefixd_rustbgpd-runtime"},
                "postgres-data": {"name": "prefixd_postgres-data"}
            },
            "services": {
                "prefixd-rustbgpd": {
                    "image": "ctrl",
                    "user": "999:999",
                    "volumes": [
                        {"type": "volume", "source": "prefixd-config", "target": "/etc/prefixd"},
                        {"type": "bind", "source": "/checkout/configs/prefixd.yaml", "target": "/etc/prefixd/prefixd.yaml", "read_only": true}
                    ],
                    "networks": {"default": {"aliases": ["prefixd"]}}
                },
                "rustbgpd": {
                    "image": "speaker",
                    "user": "999:999",
                    "volumes": [{"type": "volume", "source": "rustbgpd-runtime", "target": "/run/rustbgpd"}]
                },
                "postgres": {
                    "image": "db",
                    "volumes": [{"type": "volume", "source": "postgres-data", "target": "/var/lib/postgresql/data"}]
                },
                "dashboard": {"image": "ui"}
            }
        })
    }

    fn digest(n: u8) -> String {
        format!("sha256:{}", format!("{n:02x}").repeat(32))
    }

    // Container IDs come from a different series than image IDs, so mixing
    // the two up cannot pass by accident.
    fn container_id(n: u8) -> String {
        format!("{:02x}", 0xc0 + n).repeat(32)
    }

    fn inspect_mounts(config: &Value, service: &str) -> Vec<Value> {
        config["services"][service]["volumes"]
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
                    .collect()
            })
            .unwrap_or_default()
    }

    fn running_lines(
        config: &Value,
        profile: &str,
        controller_user: &str,
        mut customize: impl FnMut(&str, &mut Vec<Value>, &mut String),
    ) -> String {
        let ctrl = format!("prefixd-{profile}");
        let mut lines = String::new();
        for (index, (service, image)) in [
            (ctrl.as_str(), "ctrl"),
            (profile, "speaker"),
            ("postgres", "db"),
            ("dashboard", "ui"),
        ]
        .iter()
        .enumerate()
        {
            let mut mounts = inspect_mounts(config, service);
            let mut network = "prefixd_default".to_string();
            customize(service, &mut mounts, &mut network);
            let user = if *service == ctrl {
                controller_user
            } else {
                config["services"][*service]["user"].as_str().unwrap_or("")
            };
            lines.push_str(
                &serde_json::json!([
                    service,
                    image,
                    container_id(index as u8),
                    digest(index as u8),
                    true,
                    user,
                    network,
                    mounts
                ])
                .to_string(),
            );
            lines.push('\n');
        }
        lines
    }

    #[test]
    fn running_container_user_must_match_the_config() {
        let p = Project {
            profile: "rustbgpd",
            inventory: false,
        };
        let config = test_config();
        let lines = |controller_user: &str| {
            running_lines(&config, "rustbgpd", controller_user, |_, _, _| {})
        };
        let (controller, dashboard) =
            observed(&config, &p, lines("999:999").as_bytes(), 4).unwrap();
        assert_eq!((controller, dashboard), (digest(0), digest(3)));
        for user in ["0:0", "", "999"] {
            assert_eq!(
                observed(&config, &p, lines(user).as_bytes(), 4),
                Err(RUNNING),
                "{user}"
            );
        }
    }

    #[test]
    fn running_mounts_network_and_binary_shadowing_are_compared() {
        let p = Project {
            profile: "rustbgpd",
            inventory: false,
        };
        let config = test_config();
        let baseline = || running_lines(&config, "rustbgpd", "999:999", |_, _, _| {});
        assert!(observed(&config, &p, baseline().as_bytes(), 4).is_ok());

        let wrong_volume = running_lines(&config, "rustbgpd", "999:999", |service, mounts, _| {
            if service == "prefixd-rustbgpd" {
                mounts[0]["Name"] = "prefixd_prefixd-data".into();
            }
        });
        assert_eq!(
            observed(&config, &p, wrong_volume.as_bytes(), 4),
            Err(RUNNING)
        );
        let extra_mount = running_lines(&config, "rustbgpd", "999:999", |service, mounts, _| {
            if service == "dashboard" {
                mounts.push(serde_json::json!({
                    "Type": "bind", "Source": "/tmp/extra", "Destination": "/srv/extra", "RW": true
                }));
            }
        });
        assert_eq!(
            observed(&config, &p, extra_mount.as_bytes(), 4),
            Err(RUNNING)
        );
        let shadow_mount = running_lines(&config, "rustbgpd", "999:999", |service, mounts, _| {
            if service == "dashboard" {
                mounts.push(serde_json::json!({
                    "Type": "bind", "Source": "/tmp/extra", "Destination": "/usr/local/bin/prefixd", "RW": false
                }));
            }
        });
        assert_eq!(
            observed(&config, &p, shadow_mount.as_bytes(), 4),
            Err(RUNNING)
        );
        let read_write = running_lines(&config, "rustbgpd", "999:999", |service, mounts, _| {
            if service == "prefixd-rustbgpd" {
                mounts[1]["RW"] = true.into();
            }
        });
        assert_eq!(
            observed(&config, &p, read_write.as_bytes(), 4),
            Err(RUNNING)
        );
        let wrong_network = running_lines(&config, "rustbgpd", "999:999", |service, _, network| {
            if service == "dashboard" {
                *network = "host".into();
            }
        });
        assert_eq!(
            observed(&config, &p, wrong_network.as_bytes(), 4),
            Err(RUNNING)
        );
        let mut shadowed = config.clone();
        shadowed["services"]["prefixd-rustbgpd"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "type": "bind", "source": "/tmp/fake-prefixd", "target": "/usr/local/bin/prefixd"
            }));
        let shadow_lines = running_lines(&shadowed, "rustbgpd", "999:999", |_, _, _| {});
        assert_eq!(
            observed(&shadowed, &p, shadow_lines.as_bytes(), 4),
            Err(RUNNING)
        );
        let unknown_type = running_lines(&config, "rustbgpd", "999:999", |service, mounts, _| {
            if service == "dashboard" {
                mounts.push(serde_json::json!({"Type": "tmpfs", "Destination": "/tmp"}));
            }
        });
        assert_eq!(
            observed(&config, &p, unknown_type.as_bytes(), 4),
            Err(UNKNOWN)
        );
        let missing_network =
            running_lines(&config, "rustbgpd", "999:999", |service, _, network| {
                if service == "dashboard" {
                    network.clear();
                }
            });
        assert_eq!(
            observed(&config, &p, missing_network.as_bytes(), 4),
            Err(RUNNING)
        );
    }

    #[test]
    fn an_unknown_mount_does_not_hide_drift_in_another_service() {
        let p = Project {
            profile: "rustbgpd",
            inventory: false,
        };
        let config = test_config();
        // `dashboard` sorts before `prefixd-rustbgpd`, so its unknown mount is
        // read first.
        for drift in [
            serde_json::json!({"Type": "bind", "Source": "/tmp/x", "Destination": "/srv/x", "RW": true}),
            serde_json::json!({"Type": "bind", "Source": "/tmp/x", "Destination": "/usr/local/bin", "RW": true}),
        ] {
            let lines =
                running_lines(
                    &config,
                    "rustbgpd",
                    "999:999",
                    |service, mounts, _| match service {
                        "dashboard" => {
                            mounts.push(serde_json::json!({"Type": "tmpfs", "Destination": "/tmp"}))
                        }
                        "prefixd-rustbgpd" => mounts.push(drift.clone()),
                        _ => {}
                    },
                );
            assert_eq!(observed(&config, &p, lines.as_bytes(), 4), Err(RUNNING));
        }
    }

    #[test]
    fn an_unreadable_container_does_not_hide_drift_on_a_later_line() {
        let p = Project {
            profile: "rustbgpd",
            inventory: false,
        };
        let config = test_config();
        let with = |wrong_volume: bool| {
            let lines = running_lines(&config, "rustbgpd", "999:999", |service, mounts, _| {
                if wrong_volume && service == "prefixd-rustbgpd" {
                    mounts[0]["Name"] = "prefixd_prefixd-data".into();
                }
            });
            let mut lines: Vec<Value> = lines
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            // The dashboard's network mode is not a string; read it first.
            let mut unreadable = lines.pop().unwrap();
            unreadable[6] = 5.into();
            lines.insert(0, unreadable);
            lines
                .iter()
                .map(|line| format!("{line}\n"))
                .collect::<String>()
        };
        assert_eq!(
            observed(&config, &p, with(true).as_bytes(), 4),
            Err(RUNNING)
        );
        // Unreadable alone is unknown, not a missing dashboard.
        assert_eq!(
            observed(&config, &p, with(false).as_bytes(), 4),
            Err(UNKNOWN)
        );
    }

    #[test]
    fn an_unsupported_rendered_mount_does_not_hide_running_shadowing() {
        let p = Project {
            profile: "rustbgpd",
            inventory: false,
        };
        let mut config = test_config();
        config["services"]["prefixd-rustbgpd"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"type": "tmpfs", "target": "/tmp"}));
        let with = |shadow: bool| {
            running_lines(&config, "rustbgpd", "999:999", |service, mounts, _| {
                if service == "prefixd-rustbgpd" {
                    mounts[2] =
                        serde_json::json!({"Type": "tmpfs", "Destination": "/tmp", "RW": true});
                    if shadow {
                        mounts.push(serde_json::json!({
                            "Type": "bind", "Source": "/tmp/x",
                            "Destination": "/usr/local/bin/prefixd", "RW": false
                        }));
                    }
                }
            })
        };
        assert_eq!(
            observed(&config, &p, with(true).as_bytes(), 4),
            Err(RUNNING)
        );
        assert_eq!(
            observed(&config, &p, with(false).as_bytes(), 4),
            Err(UNKNOWN)
        );
    }

    #[test]
    fn bind_sources_compare_by_physical_path() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("prefixd.yaml"), "").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let logical = link.join("prefixd.yaml");
        let physical = real.join("prefixd.yaml");
        assert_ne!(logical, physical);
        assert_eq!(
            host_path(logical.to_str().unwrap()),
            host_path(physical.to_str().unwrap())
        );
        assert_ne!(
            host_path(logical.to_str().unwrap()),
            host_path(real.to_str().unwrap())
        );
        assert_eq!(host_path("/no/such/path/"), "/no/such/path");
    }

    #[test]
    fn gobgp_service_network_mode_matches_its_container_id() {
        let p = Project {
            profile: "gobgp",
            inventory: false,
        };
        let mut config = test_config();
        config["services"]["prefixd-gobgp"] = config["services"]["prefixd-rustbgpd"].clone();
        config["services"]["prefixd-gobgp"]["network_mode"] = "service:gobgp".into();
        config["services"]["gobgp"] = config["services"]["rustbgpd"].clone();
        // Compose records `service:gobgp` as `container:<container ID>`.
        let with = |mode: String| {
            running_lines(&config, "gobgp", "999:999", |service, _, network| {
                if service == "prefixd-gobgp" {
                    *network = mode.clone();
                }
            })
        };
        let lines = with(format!("container:{}", container_id(1)));
        assert!(observed(&config, &p, lines.as_bytes(), 4).is_ok());
        // The speaker's image ID is not its container ID.
        for wrong in [
            format!("container:{}", digest(1)),
            format!("container:{}", container_id(0)),
            "prefixd_default".into(),
        ] {
            let lines = with(wrong.clone());
            assert_eq!(
                observed(&config, &p, lines.as_bytes(), 4),
                Err(RUNNING),
                "{wrong}"
            );
        }
    }

    #[test]
    fn gobgp_and_its_controller_must_share_the_running_gobgp_net() {
        let p = Project {
            profile: "gobgp",
            inventory: false,
        };
        let mut config = test_config();
        let services = &mut config["services"];
        services["gobgp"] = services["rustbgpd"].take();
        services["prefixd-gobgp"] = services["prefixd-rustbgpd"].take();
        for service in ["gobgp", "prefixd-gobgp"] {
            services[service]["network_mode"] = "service:gobgp-net".into();
        }
        services["gobgp-net"] = serde_json::json!({"image": "net", "user": "999:999"});
        let owner = format!("container:{}", container_id(4));
        let peers = |stray: Option<&str>| {
            running_lines(&config, "gobgp", "999:999", |service, _, network| {
                if config["services"][service]["network_mode"].is_string() {
                    *network = if stray == Some(service) {
                        format!("container:{}", container_id(1))
                    } else {
                        owner.clone()
                    };
                }
            })
        };
        let net = |image: &str, user: &str, network: &str| {
            serde_json::json!([
                "gobgp-net",
                image,
                container_id(4),
                digest(4),
                true,
                user,
                network,
                []
            ])
            .to_string()
        };
        let good = net("net", "999:999", "prefixd_default");
        let lines = peers(None) + &good;
        assert!(observed(&config, &p, lines.as_bytes(), 5).is_ok());
        // `docker ps` leaves a stopped container out: that is drift, not unknown.
        assert_eq!(
            observed(&config, &p, peers(None).as_bytes(), 4),
            Err(RUNNING)
        );
        for wrong in [
            net("other", "999:999", "prefixd_default"),
            net("net", "", "prefixd_default"),
            net("net", "999:999", "host"),
        ] {
            let lines = peers(None) + &wrong;
            assert_eq!(
                observed(&config, &p, lines.as_bytes(), 5),
                Err(RUNNING),
                "{wrong}"
            );
        }
        for stray in ["gobgp", "prefixd-gobgp"] {
            let lines = peers(Some(stray)) + &good;
            assert_eq!(
                observed(&config, &p, lines.as_bytes(), 5),
                Err(RUNNING),
                "{stray}"
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires Docker Compose"]
    async fn rendered_secret_stays_private_on_both_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let secret = "private-compose-canary";
        let cwd = dir.path();
        let copy_model = |to: &Path| {
            for file in [BASE, "docker-compose.postgres.yml"] {
                std::fs::copy(
                    Path::new(env!("CARGO_MANIFEST_DIR")).join(file),
                    to.join(file),
                )
                .unwrap();
            }
        };
        copy_model(cwd);
        for (profile, major) in [
            ("rustbgpd", 16),
            ("gobgp", 16),
            ("rustbgpd", 18),
            ("gobgp", 18),
        ] {
            let env = format!(
                "POSTGRES_PASSWORD={secret}\nCOMPOSE_PROJECT_NAME=prefixd\nCOMPOSE_PROFILES={profile}\nPREFIXD_POSTGRES_MAJOR={major}\n"
            );
            std::fs::write(cwd.join(".env"), &env).unwrap();
            let p = project(&env).unwrap();
            let mut config = render(cwd, &p).await.unwrap();
            assert_eq!(project_name(&config), Ok("prefixd"));
            assert!(config["services"]["postgres"]["environment"]["POSTGRES_PASSWORD"] == secret);
            let db = &config["services"]["postgres"];
            let (source, target) = if major == 16 {
                ("postgres-data", "/var/lib/postgresql/data")
            } else {
                ("postgres18-data", "/var/lib/postgresql")
            };
            assert!(mounted(db, source, target));
            assert_eq!(
                expected_mounts(&config, db).unwrap(),
                observed_mounts(&Value::Array(inspect_mounts(&config, "postgres"))).unwrap()
            );
            validate(&config, &p, env!("CARGO_PKG_VERSION")).unwrap();
            let ctrl = format!("prefixd-{profile}");
            if profile == "gobgp" {
                let refused = |change: &dyn Fn(&mut Value)| {
                    let mut config = config.clone();
                    change(&mut config["services"]);
                    assert_eq!(
                        validate(&config, &p, env!("CARGO_PKG_VERSION")),
                        Err(LAYOUT)
                    );
                };
                refused(&|services| services["gobgp"]["network_mode"] = Value::Null);
                refused(&|services| services[&ctrl]["network_mode"] = "service:gobgp".into());
                refused(&|services| services["gobgp-net"]["networks"] = Value::Null);
                refused(&|services| services["gobgp-net"]["user"] = Value::Null);
                refused(&|services| services["gobgp-net"]["entrypoint"] = Value::Null);
                refused(&|services| services["gobgp-net"]["command"] = serde_json::json!(["x"]));
                refused(&|services| services["gobgp-net"]["ports"][0]["target"] = 50051.into());
                // Another host port, or none, is the operator's choice.
                let mut own = config.clone();
                own["services"]["gobgp-net"]["ports"][0]["published"] = "1179".into();
                validate(&own, &p, env!("CARGO_PKG_VERSION")).unwrap();
                own["services"]["gobgp-net"]["ports"] = Value::Null;
                validate(&own, &p, env!("CARGO_PKG_VERSION")).unwrap();
                // The layout up to 0.31.1: GoBGP owns the network itself.
                let mut old = config.clone();
                let services = old["services"].as_object_mut().unwrap();
                let owner = services.remove("gobgp-net").unwrap();
                services["gobgp"]["networks"] = owner["networks"].clone();
                services["gobgp"]["network_mode"] = Value::Null;
                services[&ctrl]["network_mode"] = "service:gobgp".into();
                validate(&old, &p, env!("CARGO_PKG_VERSION")).unwrap();
            }
            config["services"][&ctrl]["entrypoint"] = serde_json::json!(["prefixd"]);
            validate(&config, &p, env!("CARGO_PKG_VERSION")).unwrap();
            for entrypoint in [
                serde_json::json!(["/bin/sh", "-c", "prefixd"]),
                serde_json::json!(["prefixd", "--config", "/etc/prefixd"]),
                serde_json::json!([]),
            ] {
                config["services"][&ctrl]["entrypoint"] = entrypoint;
                assert_eq!(
                    validate(&config, &p, env!("CARGO_PKG_VERSION")),
                    Err(LAYOUT)
                );
            }
            config["services"][&ctrl]["entrypoint"] = Value::Null;
            config["services"]["init"]["image"] = secret.into();
            let error = validate(&config, &p, env!("CARGO_PKG_VERSION")).unwrap_err();
            assert_eq!(error, LAYOUT);
            assert!(!error.contains(secret));
        }
        // Without COMPOSE_PROJECT_NAME, Compose normalizes the directory name.
        let checkout = dir.path().join("PrefixD-0.29.1");
        std::fs::create_dir(&checkout).unwrap();
        copy_model(&checkout);
        let env = format!("POSTGRES_PASSWORD={secret}\nCOMPOSE_PROFILES=rustbgpd\n");
        std::fs::write(checkout.join(".env"), &env).unwrap();
        let p = project(&env).unwrap();
        let config = render(&checkout, &p).await.unwrap();
        assert_eq!(project_name(&config), Ok("prefixd-0291"));
        validate(&config, &p, env!("CARGO_PKG_VERSION")).unwrap();
        for name in ["PrefixD", "prefixd-0.29.1", "", "-prefixd"] {
            assert_eq!(
                project_name(&serde_json::json!({ "name": name })),
                Err(LAYOUT)
            );
        }
    }
}

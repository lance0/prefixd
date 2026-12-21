//! Only the selected profile and fixed diagnostics leave the Compose reader.
use super::{capture, local, policy::valid_digest};
use serde_json::Value;
use std::{env, path::Path};
use tokio::process::Command;

const BASE: &str = "docker-compose.yml";
const INVENTORY: &str = "docker-compose.inventory.yml";
const LAYOUT: &str = "drift: unsupported Compose layout or override";
const PROFILE: &str = "drift: expected exactly one rustbgpd or gobgp profile in .env";
const RUNNING: &str = "drift: running project, profile, image or user differs from Compose";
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
    let expected = [
        ctrl.as_str(),
        p.profile,
        "init",
        "dashboard",
        "nginx",
        "postgres",
        "prometheus",
        "grafana",
    ];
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
        if controller["network_mode"] != "service:gobgp"
            || speaker["networks"]["default"]["aliases"][0] != "prefixd"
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
    inspect.args(["inspect","--type","container","--format",r#"[{{json (index .Config.Labels "com.docker.compose.service")}},{{json .Config.Image}},{{json .Image}},{{json .State.Running}},{{json .Config.User}}]"#]);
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
    let mut images = std::collections::BTreeMap::new();
    let mut count = 0;
    for line in data.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        let (service, image, id, running, user): (String, String, String, bool, String) =
            serde_json::from_slice(line).map_err(|_| UNKNOWN)?;
        let wanted = &config["services"][&service];
        if !running
            || !valid_digest(&id)
            || wanted["image"] != image
            || wanted["user"].as_str().is_some_and(|u| u != user)
            || images.insert(service, id).is_some()
        {
            return Err(RUNNING);
        }
        count += 1;
    }
    if count != expected || !images.contains_key(p.profile) || !images.contains_key("postgres") {
        return Err(RUNNING);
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

    #[test]
    fn running_container_user_must_match_the_config() {
        let p = Project {
            profile: "rustbgpd",
            inventory: false,
        };
        let config = serde_json::json!({"services": {
            "prefixd-rustbgpd": {"image": "ctrl", "user": "999:999"},
            "rustbgpd": {"image": "speaker", "user": "999:999"},
            "postgres": {"image": "db"},
            "dashboard": {"image": "ui"},
        }});
        let digest = |n: u8| format!("sha256:{}", format!("{n:02x}").repeat(32));
        let lines = |controller_user: &str| {
            [
                ("prefixd-rustbgpd", "ctrl", controller_user),
                ("rustbgpd", "speaker", "999:999"),
                ("postgres", "db", "postgres"),
                ("dashboard", "ui", ""),
            ]
            .iter()
            .enumerate()
            .map(|(n, (svc, image, user))| {
                serde_json::json!([svc, image, digest(n as u8), true, user]).to_string() + "\n"
            })
            .collect::<String>()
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

    #[tokio::test]
    #[ignore = "requires Docker Compose"]
    async fn rendered_secret_stays_private_on_both_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let secret = "private-compose-canary";
        let cwd = dir.path();
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(BASE),
            cwd.join(BASE),
        )
        .unwrap();
        for profile in ["rustbgpd", "gobgp"] {
            let env = format!(
                "POSTGRES_PASSWORD={secret}\nCOMPOSE_PROJECT_NAME=prefixd\nCOMPOSE_PROFILES={profile}\n"
            );
            std::fs::write(cwd.join(".env"), &env).unwrap();
            let p = project(&env).unwrap();
            let mut config = render(cwd, &p).await.unwrap();
            assert_eq!(project_name(&config), Ok("prefixd"));
            assert!(config["services"]["postgres"]["environment"]["POSTGRES_PASSWORD"] == secret);
            validate(&config, &p, "0.30.0").unwrap();
            let ctrl = format!("prefixd-{profile}");
            config["services"][&ctrl]["entrypoint"] = serde_json::json!(["prefixd"]);
            validate(&config, &p, "0.30.0").unwrap();
            for entrypoint in [
                serde_json::json!(["/bin/sh", "-c", "prefixd"]),
                serde_json::json!(["prefixd", "--config", "/etc/prefixd"]),
                serde_json::json!([]),
            ] {
                config["services"][&ctrl]["entrypoint"] = entrypoint;
                assert_eq!(validate(&config, &p, "0.30.0"), Err(LAYOUT));
            }
            config["services"][&ctrl]["entrypoint"] = Value::Null;
            config["services"]["init"]["image"] = secret.into();
            let error = validate(&config, &p, "0.30.0").unwrap_err();
            assert_eq!(error, LAYOUT);
            assert!(!error.contains(secret));
        }
        // Without COMPOSE_PROJECT_NAME, Compose normalizes the directory name.
        let checkout = dir.path().join("PrefixD-0.29.1");
        std::fs::create_dir(&checkout).unwrap();
        std::fs::copy(cwd.join(BASE), checkout.join(BASE)).unwrap();
        let env = format!("POSTGRES_PASSWORD={secret}\nCOMPOSE_PROFILES=rustbgpd\n");
        std::fs::write(checkout.join(".env"), &env).unwrap();
        let p = project(&env).unwrap();
        let config = render(&checkout, &p).await.unwrap();
        assert_eq!(project_name(&config), Ok("prefixd-0291"));
        validate(&config, &p, "0.30.0").unwrap();
        for name in ["PrefixD", "prefixd-0.29.1", "", "-prefixd"] {
            assert_eq!(
                project_name(&serde_json::json!({ "name": name })),
                Err(LAYOUT)
            );
        }
    }
}

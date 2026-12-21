use super::{
    Args, Report, compose, images,
    policy::{Manifest, Upgrade},
    version,
};
use crate::{Client, SchemaHealth};
use serde::Deserialize;
use std::{cmp::Ordering, time::Duration};

#[derive(Deserialize)]
struct Detail {
    version: String,
    speaker: Speaker,
    gobgp: Component,
    /// Absent from controllers that predate schema reporting.
    #[serde(default)]
    schema: Option<SchemaHealth>,
}
#[derive(Deserialize)]
struct Component {
    status: String,
}
#[derive(Deserialize)]
struct Speaker {
    backend: String,
    daemon: Daemon,
}
#[derive(Deserialize)]
struct Daemon {
    status: String,
    version: Option<String>,
    ready: Option<bool>,
}

async fn detail(client: &Client, offline: bool) -> Result<Detail, &'static str> {
    const UNKNOWN: &str = "health detail unavailable";
    let url = reqwest::Url::parse(&client.base_url).map_err(|_| UNKNOWN)?;
    if offline && !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) {
        return Err(UNKNOWN);
    }
    let request = client
        .request(reqwest::Method::GET, "/v1/health/detail")
        .timeout(Duration::from_secs(5));
    let mut response = request.send().await.map_err(|_| UNKNOWN)?;
    if matches!(response.status().as_u16(), 401 | 403) {
        return Err("health detail refused credentials");
    }
    if !response.status().is_success() {
        return Err(UNKNOWN);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| UNKNOWN)? {
        if chunk.len() > super::LIMIT - body.len() {
            return Err(UNKNOWN);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| UNKNOWN)
}

fn speaker(detail: &Detail, profile: Option<&str>, minimum: &str) -> String {
    let backend = detail.speaker.backend.as_str();
    let daemon = &detail.speaker.daemon;
    if profile.is_some_and(|p| p != backend) {
        return "drift: speaker and Compose profile disagree".into();
    }
    match backend {
        "gobgp" if detail.gobgp.status == "connected" => {
            "GoBGP connected; daemon version unsupported, rustbgpd minimum not applicable".into()
        }
        "gobgp" => "GoBGP connection not confirmed".into(),
        "rustbgpd" if daemon.status == "observed" => {
            let Some(text) = daemon.version.as_deref() else {
                return "rustbgpd version unknown".into();
            };
            let Some(actual) = version(text.strip_prefix('v').unwrap_or(text)) else {
                return "rustbgpd version unknown".into();
            };
            let status = if Some(actual) < version(minimum) {
                "below minimum"
            } else if daemon.ready != Some(true) {
                "readiness not confirmed"
            } else {
                "ready; meets minimum"
            };
            format!("rustbgpd {text}: {status}")
        }
        "rustbgpd" => "rustbgpd observation unavailable".into(),
        _ => "unknown speaker backend".into(),
    }
}

// Compare the live schema with the serving controller and the signed start
// of the hop only; the target schema and this binary say nothing about it.
fn schema(observed: Option<&SchemaHealth>, before: u32) -> String {
    let Some((applied, expected)) = observed.and_then(|s| Some((s.applied?, s.expected))) else {
        return "observed unknown".into();
    };
    if applied == expected && i64::from(applied) == i64::from(before) {
        return format!("observed {applied}; matches controller and signed path");
    }
    let path = match i64::from(applied).cmp(&i64::from(before)) {
        Ordering::Less => "older than",
        Ordering::Equal => "matches",
        Ordering::Greater => "newer than",
    };
    format!(
        "mismatch: observed {applied}, controller expects {expected}; {path} signed start {before}"
    )
}

pub(super) async fn observe(
    args: &Args,
    controller: &Client,
    manifest: &Manifest,
    upgrade: &Upgrade,
    report: &mut Report,
) {
    let (health, platform) = tokio::join!(
        detail(controller, args.bundle_dir.is_some()),
        compose::platform()
    );
    let deployment = match platform {
        Ok(p) if manifest.platforms.iter().any(|v| v == p) => {
            report.platform = format!("{p} listed by target");
            compose::inspect(&args.from_version, p).await
        }
        other => {
            report.platform = other.err().unwrap_or("unsupported platform").into();
            Err("unknown: no supported Docker platform")
        }
    };
    let minimum = &manifest.speaker.rustbgpd.minimum_version;
    let profile = deployment.as_ref().ok().map(|d| d.profile.as_str());
    let observed = health.as_ref().ok().and_then(|d| d.schema.as_ref());
    report.schema = format!(
        "{}; {}",
        report.schema,
        schema(observed, upgrade.migration.schema_before)
    );
    let (running, observation) = match health {
        Ok(detail) => {
            let state = if detail.version == args.from_version {
                "controller version matches"
            } else {
                "drift: controller version differs"
            };
            (state, speaker(&detail, profile, minimum))
        }
        Err(reason) => ("controller version unknown", reason.into()),
    };
    report.speaker = format!("rustbgpd minimum {minimum}; {observation}");
    let layout = match &deployment {
        Ok(d) => format!(
            "Compose {}: rendered config, running images and users checked; {}",
            d.profile,
            images::source(args, d).await
        ),
        Err(error) if version(&args.from_version) < Some([0, 30, 0]) => {
            format!("{error}; unverified source: release predates signed manifests")
        }
        Err(error) => (*error).into(),
    };
    report.host = format!(
        "{running}; {layout}; mounts, network and database identity not checked; image-only compatibility not established"
    );
}

// Name each step and link to the guide section that gives its command. A
// printed preflight or backup command cannot know the deployment's command,
// mounts or database, and a wrong one can migrate without a backup.
pub(super) fn plan(manifest: &Manifest, upgrade: &Upgrade) -> Vec<String> {
    let guide = &upgrade.guide;
    let mut steps = vec![
        format!("Manual guide: {guide}"),
        "Freeze writes, drain diversions and check pending withdrawals. Leases can lapse during restart; unleased rules can outlive TTL.".into(),
    ];
    // Steps 2 and 3 of this section give the preflight and backup commands.
    let mut section = guide.clone();
    if upgrade.from == "0.29.1" && manifest.release.tag == "v0.30.0" {
        let base = guide
            .split_once('#')
            .map_or(guide.as_str(), |(base, _)| base);
        section = format!("{base}#upgrade-prefixd");
        steps.extend([
            "Upgrade rustbgpd to 0.88.0 first if selected. Migration 028 runs before the speaker version check. Leave GoBGP and its shared network namespace running.".into(),
            format!("Preserve local edits, check out v0.30.0 and save .env privately as step 1 of {section} describes. Remove timers.quiet_period_after_withdraw_seconds."),
        ]);
    }
    for (key, image) in [
        ("PREFIXD_IMAGE", &manifest.images.controller),
        ("PREFIXD_DASHBOARD_IMAGE", &manifest.images.dashboard),
    ] {
        steps.push(format!(
            "Pin in .env, not the shell: {key}={}@{}",
            image.repository, image.index_digest
        ));
    }
    steps.extend([
        format!("Pull the pinned images and run the configuration preflight with the new controller image while the old controller still runs, using the command in {section}. Do not recreate or start containers during preflight. If preflight fails, stop here."),
        format!("Stop every controller sharing the database, standbys first. Take and verify a private final backup of the database the controller actually uses, using the command in {section}. Do not start the new controller unless that backup is verified."),
        format!("Start the new controller only as {section} describes. Check readiness, version, schema (prefixdctl migrations), running image IDs, health detail, reconciliation and pending withdrawals before restarting standbys."),
        "prefixdctl status".into(),
    ]);
    if upgrade.migration.kind == "one_way" {
        steps.push("One-way migration: no rolling upgrade. Never start the old controller against the migrated database. Keep the verified backup and use the guide's recovery procedure.".into());
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn refused_health_credentials_are_not_an_unavailable_controller() {
        use axum::{Router, http::StatusCode, routing::get};
        for (status, expected) in [
            (
                StatusCode::UNAUTHORIZED,
                "health detail refused credentials",
            ),
            (StatusCode::FORBIDDEN, "health detail refused credentials"),
            (StatusCode::SERVICE_UNAVAILABLE, "health detail unavailable"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let app = Router::new().route(
                "/v1/health/detail",
                get(move || async move { (status, "private response") }),
            );
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = Client::new(url, None).unwrap();
            assert_eq!(detail(&client, true).await.err(), Some(expected));
            server.abort();
        }
    }

    #[test]
    fn plan_links_to_the_guide_instead_of_printing_migrating_commands() {
        let manifest = super::super::policy::parse(
            &std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/update/prefixd-release-manifest.json"
            ))
            .unwrap(),
            "v0.30.0",
        )
        .unwrap();
        let steps = plan(&manifest, &manifest.upgrades[0]);
        for step in &steps {
            for text in ["docker", "--check", "pg_dump", " up "] {
                assert!(!step.contains(text), "{step}");
            }
        }
        let section = "https://github.com/lance0/prefixd/blob/v0.30.0/docs/how-to/upgrading.md#upgrade-prefixd";
        for step in ["configuration preflight", "final backup"] {
            assert!(
                steps
                    .iter()
                    .any(|s| s.contains(step) && s.contains(section)),
                "{step}"
            );
        }
    }

    #[test]
    fn schema_is_compared_with_controller_and_signed_start_only() {
        let at = |applied: Option<i32>, expected: i32| SchemaHealth { applied, expected };
        assert_eq!(
            schema(Some(&at(Some(27), 27)), 27),
            "observed 27; matches controller and signed path"
        );
        for (applied, expected, path) in [
            (26, 26, "older than"),
            (26, 27, "older than"),
            (28, 28, "newer than"),
            (28, 27, "newer than"),
            (27, 28, "matches"),
        ] {
            let text = schema(Some(&at(Some(applied), expected)), 27);
            assert!(text.starts_with("mismatch:"), "{text}");
            assert!(text.contains(&format!("{path} signed start 27")), "{text}");
        }
        assert_eq!(schema(Some(&at(None, 27)), 27), "observed unknown");
        assert_eq!(schema(None, 27), "observed unknown");
        let old: Detail = serde_json::from_str(
            r#"{"version":"0.29.1","gobgp":{"status":"connected"},
                "speaker":{"backend":"gobgp","daemon":{"status":"observed"}}}"#,
        )
        .unwrap();
        assert!(old.schema.is_none());
    }

    #[test]
    fn version_checks_require_matching_backend_observation_and_readiness() {
        let mut detail = Detail {
            schema: None,
            version: "0.29.1".into(),
            gobgp: Component {
                status: "connected".into(),
            },
            speaker: Speaker {
                backend: "rustbgpd".into(),
                daemon: Daemon {
                    status: "observed".into(),
                    version: Some("0.88.0".into()),
                    ready: Some(true),
                },
            },
        };
        let check = |d: &Detail| speaker(d, Some("rustbgpd"), "0.88.0");
        assert!(check(&detail).contains("meets minimum"));
        detail.speaker.daemon.ready = None;
        assert!(check(&detail).contains("not confirmed"));
        detail.speaker.daemon.version = Some("0.83.0".into());
        assert!(check(&detail).contains("below minimum"));
        detail.speaker.daemon.version = Some("private-canary".into());
        assert_eq!(check(&detail), "rustbgpd version unknown");
        detail.speaker.daemon.status = "error".into();
        assert!(check(&detail).contains("unavailable"));
        detail.speaker.backend = "gobgp".into();
        assert!(check(&detail).contains("drift"));
        assert!(speaker(&detail, Some("gobgp"), "0.88.0").contains("connected"));
        detail.gobgp.status = "error".into();
        assert!(speaker(&detail, Some("gobgp"), "0.88.0").contains("not confirmed"));
    }
}

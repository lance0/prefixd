use super::{
    Args, Report, compose, images,
    policy::{Manifest, Upgrade},
    version,
};
use crate::{Client, ComponentHealth, DaemonHealthObservation, HttpFailure, SchemaHealth};
use serde::Deserialize;
use std::{cmp::Ordering, time::Duration};

#[derive(Deserialize)]
struct Detail {
    pop: Option<String>,
    status: Option<String>,
    version: String,
    speaker: Speaker,
    gobgp: ComponentHealth,
    /// Absent from controllers that predate schema reporting.
    #[serde(default)]
    schema: Option<SchemaHealth>,
}
#[derive(Deserialize)]
struct Speaker {
    lease: Option<Lease>,
    backend: String,
    daemon: DaemonHealthObservation,
}
#[derive(Deserialize)]
struct Lease {
    owner: String,
    lease_seconds: u32,
    state: String,
    remaining_seconds: Option<u64>,
    renewal_overdue: bool,
    has_leased_intent: Option<bool>,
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
    let status = response.status();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| UNKNOWN)? {
        if chunk.len() > super::LIMIT - body.len() {
            return Err(UNKNOWN);
        }
        body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let body = serde_json::from_slice(&body).unwrap_or_default();
        return Err(if HttpFailure::new(status, &body).auth_refusal() {
            "health detail refused credentials"
        } else {
            UNKNOWN
        });
    }
    serde_json::from_slice(&body).map_err(|_| UNKNOWN)
}

// Container readiness can precede the first reconciliation and the bundled
// proxy's next DNS lookup. Never bypass health admission on a resumed apply.
pub(super) async fn wait_for_restart(client: &Client) -> Result<(), &'static str> {
    tokio::time::timeout(std::time::Duration::from_secs(45), async {
        loop {
            match detail(client, false).await {
                Ok(d) if d.status.as_deref() == Some("healthy") => return Ok(()),
                Err("health detail refused credentials") => {
                    return Err("Check the health credentials.");
                }
                _ => tokio::time::sleep(std::time::Duration::from_secs(1)).await,
            }
        }
    })
    .await
    .map_err(|_| "The old controller is running. Check its health and the API address.")?
}

pub(super) async fn preview(client: &Client, plan: &mut super::plan::Plan) {
    let Ok(detail) = detail(client, false).await else {
        plan.unknown(
            "Health detail is unavailable; check the controller address and Viewer credentials.",
        );
        return;
    };
    plan.running_pop = detail.pop.filter(|pop| !pop.is_empty());
    if detail.status.as_deref() != Some("healthy") {
        plan.refuse("The controller is not healthy and active; restore health before upgrading.");
    }
    if version(&detail.version).is_some() {
        plan.from = Some(detail.version);
    } else {
        plan.unknown("The controller version is unknown; check the running release.");
    }
    if let Some(schema) = detail.schema
        && schema.applied == Some(schema.expected)
    {
        plan.running_schema = u32::try_from(schema.expected).ok();
    }
    if plan.running_schema.is_none() {
        plan.refuse(
            "The controller cannot confirm its expected schema; check migrations before upgrading.",
        );
    }
    let daemon = detail.speaker.daemon;
    if detail.speaker.backend != "rustbgpd" {
        plan.refuse("The controller is not using rustbgpd; follow the manual upgrade guide.");
    } else if daemon.status != "observed" || daemon.ready != Some(true) {
        plan.unknown("Speaker readiness is not confirmed; check rustbgpd health.");
    }
    plan.speaker_version = daemon
        .version
        .as_deref()
        .and_then(|s| version(s.strip_prefix('v').unwrap_or(s)));
    if plan.speaker_version.is_none() {
        plan.unknown(
            "The speaker version is unavailable; check the controller connection to rustbgpd.",
        );
    }
    if let Some(lease) = detail.speaker.lease {
        plan.running_owner = Some(lease.owner);
        plan.lease_seconds = Some(lease.lease_seconds.into());
        plan.remaining_seconds = lease.remaining_seconds;
        plan.lease_state = Some(lease.state);
        plan.has_leased_intent = lease.has_leased_intent;
        plan.renewal_overdue = Some(lease.renewal_overdue);
    }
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
            "Compose {}: rendered config, running images, users, mounts and network mode checked; {}",
            d.profile,
            images::source(args, d).await
        ),
        Err(error) if version(&args.from_version) < Some([0, 30, 0]) => {
            format!("{error}; unverified source: release predates signed manifests")
        }
        Err(error) => (*error).into(),
    };
    report.host = format!(
        "{running}; {layout}; database identity not checked; image-only compatibility not established"
    );
}

// Name each step and link to the guide section for that step. A printed
// preflight or backup command cannot know the deployment's command, mounts or
// database, and a wrong one can migrate without a backup.
pub(super) fn plan(manifest: &Manifest, upgrade: &Upgrade) -> Vec<String> {
    let guide = &upgrade.guide;
    // The manifest pins the guide to this repository, tag and file.
    let base = guide
        .split_once('#')
        .map_or(guide.as_str(), |(base, _)| base);
    let compose = format!("{base}#docker-compose-upgrade");
    let mut steps = vec![
        format!("Manual guide: {guide}"),
        "Freeze writes, drain diversions and check pending withdrawals. Leases can lapse during restart; unleased rules can outlive TTL.".into(),
    ];
    let special = upgrade.from == "0.29.1" && manifest.release.tag == "v0.30.0";
    let section = if special {
        format!("{base}#upgrade-prefixd")
    } else {
        guide.clone()
    };
    // The signed v0.30.0 section numbers config, stop, backup and start 1-4.
    let at = |n: u8| {
        if special {
            format!("step {n} of {section}")
        } else {
            format!("the guide section for that step, {section}")
        }
    };
    let mut config =
        "Pull the pinned images and run the new binary's configuration check".to_string();
    if special {
        steps.extend([
            "Upgrade rustbgpd to 0.88.0 first if selected. Migration 028 runs before the speaker version check. Leave GoBGP and its shared network namespace running.".into(),
            format!("Keep your existing configuration and image references before pulling code, then check out v0.30.0 as {compose} describes."),
        ]);
        let validation = base.replace(
            "docs/how-to/upgrading.md",
            "docs/reference/configuration.md#validation",
        );
        config = format!(
            "Pull the pinned images. Remove timers.quiet_period_after_withdraw_seconds and run the new binary's configuration check (see {validation})"
        );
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
        format!("{config} ({}). Do not recreate or start containers. If it fails, stop.", at(1)),
        format!("Stop every controller sharing the database, standbys first ({}).", at(2)),
        format!("Back up the database your controller actually uses ({}). {compose} shows the default Compose database dump; confirm its database and user match yours, keep the file private, and verify it before going on.", at(3)),
        format!("Start the new controller only as {} describes. Check readiness, version, schema (prefixdctl migrations), running image IDs, health detail, reconciliation and pending withdrawals before restarting standbys.", at(4)),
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

    #[tokio::test]
    async fn typed_error_verification_distinguishes_auth_from_generic_refusal() {
        for (code, expected) in [
            ("forbidden", "health detail refused credentials"),
            ("validation_failed", "health detail unavailable"),
            ("invalid_token", "health detail unavailable"),
        ] {
            let (url, _, server) = crate::tests::one_response_server(
                reqwest::StatusCode::FORBIDDEN,
                serde_json::json!({"code": code, "error": "same message"}),
            )
            .await;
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
            // Anchors such as #docker-compose-upgrade are links, not commands.
            for text in ["docker ", "--check", "pg_dump", "compose up"] {
                assert!(!step.contains(text), "{step}");
            }
        }
        // Each anchor exists once in the signed v0.30.0 documents.
        let doc = "https://github.com/lance0/prefixd/blob/v0.30.0/docs";
        let section = format!("{doc}/how-to/upgrading.md#upgrade-prefixd");
        let compose = format!("{doc}/how-to/upgrading.md#docker-compose-upgrade");
        let validation = format!("{doc}/reference/configuration.md#validation");
        for (step, links) in [
            ("check out v0.30.0", vec![&compose]),
            ("configuration check", vec![&section, &validation]),
            ("Stop every controller", vec![&section]),
            ("Back up the database", vec![&section, &compose]),
            ("Start the new controller", vec![&section]),
        ] {
            let text = steps.iter().find(|s| s.contains(step)).expect(step);
            for link in links {
                assert!(text.contains(link.as_str()), "{text}");
            }
        }
        let backup = steps.iter().find(|s| s.contains("Back up")).unwrap();
        assert!(backup.contains(&format!("step 3 of {section}")), "{backup}");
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
            pop: None,
            status: None,
            schema: None,
            version: "0.29.1".into(),
            gobgp: ComponentHealth {
                status: "connected".into(),
                error: None,
            },
            speaker: Speaker {
                lease: None,
                backend: "rustbgpd".into(),
                daemon: DaemonHealthObservation {
                    observed_at: None,
                    uptime_seconds: None,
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

//! Advisory checks and read-only signed release verification.
#[path = "update/verify.rs"]
pub(super) mod verify;
use super::{CliError, OutputFormat};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::{cmp::Ordering, collections::BTreeSet, time::Duration};

const RELEASE: &str = "https://api.github.com/repos/lance0/prefixd/releases/latest";
const MARKDOWN: &str =
    "https://raw.githubusercontent.com/lance0/prefixd/main/docs/how-to/upgrading.md";
const GUIDE: &str = "https://github.com/lance0/prefixd/blob/main/docs/how-to/upgrading.md";
const LIMIT: usize = 1024 * 1024;

type Version = [u32; 3];

pub(super) fn version(text: &str) -> Option<Version> {
    let mut parts = text.split('.');
    let mut numbers = [0; 3];
    for n in &mut numbers {
        let part = parts.next()?;
        if part.starts_with('+') || (part.len() > 1 && part.starts_with('0')) {
            return None;
        }
        *n = part.parse().ok()?;
    }
    parts.next().is_none().then_some(numbers)
}

/// Use version headings and the guide's "Skip " marker for retained anchors.
/// Never render or execute the downloaded prose.
fn first_step(guide: &str, current: Version, latest: Version) -> Option<Version> {
    let mut fence = None;
    let mut edges = Vec::new();
    let mut lines = guide
        .lines()
        .filter(|line| !line.trim().is_empty())
        .peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_start();
        if let Some((marker, width)) = fence {
            if trimmed.trim_end().len() >= width
                && trimmed.trim_start_matches(marker).trim().is_empty()
            {
                fence = None;
            }
            continue;
        }
        if let Some(marker @ ('`' | '~')) = trimmed.chars().next() {
            let width = trimmed.len() - trimmed.trim_start_matches(marker).len();
            if width >= 3 {
                fence = Some((marker, width));
            }
            continue;
        }
        let Some((from, to)) = line.strip_prefix("### v").and_then(|s| s.split_once(" → "))
        else {
            continue;
        };
        if lines
            .peek()
            .is_some_and(|next| next.trim_start().starts_with("Skip "))
        {
            continue;
        }
        if let (Some(from), Some(to)) = (version(from), version(to))
            && current <= from
            && from < to
            && to <= latest
        {
            if from == current && to == latest {
                return Some(to);
            }
            edges.push((from, to));
        }
    }
    // Descending (source, target) order visits onward steps first. The first
    // reachable target from `current` is the largest documented first hop.
    edges.sort_unstable();
    let mut reachable = BTreeSet::from([latest]);
    for (from, to) in edges.into_iter().rev() {
        if reachable.contains(&to) {
            if from == current {
                return Some(to);
            }
            reachable.insert(from);
        }
    }
    None
}

#[derive(Deserialize)]
struct Health {
    version: String,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

#[derive(Serialize)]
struct Report {
    status: &'static str,
    current_version: String,
    latest_version: String,
    release_notes_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    upgrade: Option<Upgrade>,
}

#[derive(Serialize)]
struct Upgrade {
    guide_url: String,
    manual_review: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    step: Option<Step>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

#[derive(Serialize)]
struct Step {
    from: String,
    to: String,
    more_steps: bool,
}

async fn get(http: &Client, url: &str) -> Result<Vec<u8>, CliError> {
    let mut response = http.get(url).send().await.map_err(|e| {
        if e.is_timeout() {
            "request timed out"
        } else {
            "connection failed"
        }
    })?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("unexpected HTTP {}", response.status()).into());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "incomplete response")? {
        if chunk.len() > LIMIT - bytes.len() {
            return Err("response exceeds 1 MiB".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn compare(api: &str, release: &str, guide: &str) -> Result<Report, CliError> {
    let http = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("prefixdctl")
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| "cannot initialize the release check; check CA certificates")?;
    let health = get(&http, &format!("{}/v1/health", api.trim_end_matches('/')))
        .await
        .map_err(|e| format!("controller health unavailable: {e}"))?;
    let Health { version: running } =
        serde_json::from_slice(&health).map_err(|_| "missing controller version")?;
    let current = version(&running).ok_or("invalid controller version")?;
    let metadata = get(&http, release)
        .await
        .map_err(|e| format!("GitHub release unavailable: {e}"))?;
    let release: Release =
        serde_json::from_slice(&metadata).map_err(|_| "invalid GitHub release metadata")?;
    let stable = release
        .tag_name
        .strip_prefix('v')
        .filter(|_| !release.draft && !release.prerelease)
        .ok_or("expected a published stable release")?;
    let latest = version(stable).ok_or("invalid stable release version")?;
    let mut report = Report {
        status: match current.cmp(&latest) {
            Ordering::Less => "update_available",
            Ordering::Equal => "same_version",
            Ordering::Greater => "ahead",
        },
        current_version: running,
        latest_version: stable.into(),
        release_notes_url: format!("https://github.com/lance0/prefixd/releases/tag/v{stable}"),
        upgrade: None,
    };
    if current < latest {
        let body = get(&http, guide)
            .await
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok());
        let target = body
            .as_deref()
            .and_then(|text| first_step(text, current, latest));
        report.upgrade = Some(if let Some([a, b, c]) = target {
            let from = report.current_version.clone();
            let to = format!("{a}.{b}.{c}");
            Upgrade {
                guide_url: format!("{GUIDE}#v{}--{a}{b}{c}", from.replace('.', "")),
                manual_review: false,
                step: Some(Step {
                    from,
                    to,
                    more_steps: [a, b, c] != latest,
                }),
                reason: None,
            }
        } else {
            Upgrade {
                guide_url: GUIDE.into(),
                manual_review: true,
                step: None,
                reason: Some(if body.is_some() {
                    "no documented path found"
                } else {
                    "upgrade guide unavailable"
                }),
            }
        });
    }
    Ok(report)
}

pub(super) async fn check(api: &str, format: OutputFormat) -> Result<(), CliError> {
    let report = compare(api, RELEASE, MARKDOWN).await?;
    if matches!(format, OutputFormat::Json) {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!("Controller: {}", report.current_version);
    println!("Latest stable release: {}", report.latest_version);
    println!("Release notes: {}", report.release_notes_url);
    if let Some(upgrade) = report.upgrade {
        println!("Update available");
        if let Some(step) = upgrade.step {
            println!("Upgrade step: {} → {}", step.from, step.to);
            if step.more_steps {
                println!("More steps follow. Verify each before continuing.");
            }
        } else if let Some(reason) = upgrade.reason {
            println!("Manual review required: {reason}.");
        }
        println!("Upgrade guide: {}", upgrade.guide_url);
        println!("Restarting ends active diversions and can let leased rules lapse.");
    } else if report.status == "same_version" {
        println!("Same version. Matching numbers do not identify a release build.");
    } else {
        println!("Ahead of the latest release. Do not downgrade based on this check.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        http::{HeaderMap, StatusCode},
        response::Redirect,
        routing::get,
    };
    use serde_json::json;

    #[test]
    fn documented_paths_distinguish_maintenance_from_patch_upgrades() {
        let guide = include_str!("../../../docs/how-to/upgrading.md");
        assert_eq!(first_step(guide, [0, 28, 0], [0, 29, 0]), None);
        for (running, next) in [
            ([0, 29, 0], [0, 29, 1]),
            ([0, 28, 0], [0, 29, 1]),
            ([0, 27, 0], [0, 28, 0]),
        ] {
            assert_eq!(first_step(guide, running, [0, 29, 1]), Some(next));
        }
        let example = "  ````md\n```\n### v0.9.0 → 0.12.0\n  ````\n### v0.9.0 → 0.11.0\n### v0.9.0 → 0.10.0\n### v0.10.0 → 0.12.0";
        assert_eq!(first_step(example, [0, 9, 0], [0, 12, 0]), Some([0, 10, 0]));
    }

    #[tokio::test]
    async fn release_checks_reject_invalid_public_data_and_never_follow_redirects() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/v1/health", get(|| async { Json(json!({"version":"0.28.0"})) }))
            .route("/bad/v1/health", get(|| async { Json(json!({"version":"dev"})) }))
            .route("/latest", get(|headers: HeaderMap| async move {
                for name in ["authorization", "cookie", "proxy-authorization"] {
                    assert!(!headers.contains_key(name));
                }
                Json(json!({"tag_name":"v0.29.1", "draft":false, "prerelease":false, "html_url":"https://example.invalid"}))
            }))
            .route("/guide", get(|| async { "### v0.28.0 → 0.29.1" }))
            .route("/redirect", get(|| async { Redirect::temporary("/latest") }))
            .route("/limit", get(|| async { StatusCode::TOO_MANY_REQUESTS }))
            .route("/large", get(|| async { format!("{}{}", r#"{"tag_name":"v0.29.1","draft":false,"prerelease":false}"#, " ".repeat(LIMIT)) }))
            .route("/missing", get(|| async { Json(json!({"tag_name":"v0.29.1"})) }))
            .route("/draft", get(|| async { Json(json!({"tag_name":"v0.29.1","draft":true,"prerelease":false})) }))
            .route("/pre", get(|| async { Json(json!({"tag_name":"v0.29.1","draft":false,"prerelease":true})) }))
            .route("/tag/{tag}", get(|axum::extract::Path(tag): axum::extract::Path<String>| async move {
                Json(json!({"tag_name": tag, "draft":false, "prerelease":false}))
            }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let latest = format!("{base}/latest");
        let authenticated = base.replace("http://", "http://example:seed-userinfo@");
        let guide = format!("{base}/guide");
        let result = compare(&authenticated, &latest, &guide).await.unwrap();
        assert_eq!(
            result.release_notes_url,
            "https://github.com/lance0/prefixd/releases/tag/v0.29.1"
        );
        assert_eq!(
            result.upgrade.unwrap().guide_url,
            format!("{GUIDE}#v0280--0291")
        );
        for path in [
            "redirect",
            "large",
            "limit",
            "guide",
            "missing",
            "draft",
            "pre",
            "tag/1.2.3",
            "tag/v1.2.3-rc",
            "tag/v00.1.2",
            "tag/v4294967296.0.0",
            "tag/v1.0.+1",
        ] {
            let error = compare(&base, &format!("{base}/{path}"), &guide)
                .await
                .err()
                .unwrap_or_else(|| panic!("{path} did not fail"));
            assert_eq!(error.code(), 1, "{path}: {error}");
        }
        let error = compare(&format!("{base}/bad"), &latest, &guide)
            .await
            .err()
            .expect("invalid controller version did not fail");
        assert_eq!(error.code(), 1, "{error}");
        for (tag, status) in [("v0.9.0", "ahead"), ("v0.28.0", "same_version")] {
            let result = compare(&base, &format!("{base}/tag/{tag}"), &guide)
                .await
                .unwrap();
            assert_eq!(result.status, status);
            assert!(result.upgrade.is_none());
        }
        for path in ["limit", "latest"] {
            let upgrade = compare(&base, &latest, &format!("{base}/{path}"))
                .await
                .unwrap()
                .upgrade
                .unwrap();
            assert!(upgrade.manual_review && upgrade.step.is_none());
            assert_eq!(upgrade.guide_url, GUIDE);
        }
        server.abort();
    }
}

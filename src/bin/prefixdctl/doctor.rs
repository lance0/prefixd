use super::{
    CliError, Client, ExitCategory, HttpFailure, OutputFormat, format_http_error, human_text,
};
use prefixd::doctor::{
    DoctorCheck, DoctorReport,
    DoctorState::{self, *},
    FAMILIES,
};
use std::time::Duration;

const ROUTER_GUIDE: &str =
    "https://github.com/lance0/prefixd/blob/main/docs/how-to/deployment.md#router-configuration";

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct ExpectedPeer {
    peer: String,
    family: &'static str,
}

pub(super) fn parse_expect_peer(value: &str) -> Result<ExpectedPeer, &'static str> {
    let (peer, family) = value.rsplit_once('=').ok_or("expected ADDR=FAMILY")?;
    let family = FAMILIES
        .into_iter()
        .find(|&f| f == family)
        .ok_or("expected a canonical FlowSpec family")?;
    let peer =
        prefixd::doctor::peer_identity(peer).ok_or("expected a peer address or interface:NAME")?;
    Ok(ExpectedPeer { peer, family })
}

fn expectation(report: &DoctorReport, expected: ExpectedPeer) -> DoctorCheck {
    let matches = |row: &DoctorCheck| row.peer.as_deref() == Some(&expected.peer);
    let scope = report
        .checks
        .iter()
        .find(|r| r.check == "scope" && matches(r) && r.family.as_deref() == Some(expected.family));
    let (state, reason, at) = if let Some(row) = scope {
        let state = match (row.state, row.reason.as_str()) {
            (Pass, "intended") => Pass,
            (Unobserved, _) => Unobserved,
            _ => Fail,
        };
        (state, row.reason.as_str(), row.observed_at)
    } else if report
        .checks
        .iter()
        .any(|r| matches(r) && r.check == "peer" && r.reason == "admin_disabled")
    {
        (Fail, "admin_disabled", None)
    } else if let Some(roster) = report
        .checks
        .iter()
        .find(|r| r.check == "roster" && r.count.is_none() && r.state != Pass)
    {
        (Unobserved, roster.reason.as_str(), None)
    } else {
        (Fail, "missing", None)
    };
    let mut row = DoctorCheck::new("expected_peer", state, reason, at);
    row.peer = Some(expected.peer);
    row.family = Some(expected.family.into());
    row
}

async fn fetch(client: &Client) -> Result<DoctorReport, CliError> {
    // The timeout includes the body. Never print a URL, transport error,
    // response body or parse error that may contain a credential.
    let response = client
        .request(reqwest::Method::GET, "/v1/doctor")
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|error| {
            let category = if error.is_builder() {
                ExitCategory::Failure
            } else {
                ExitCategory::Connection
            };
            CliError::new(category, "doctor request failed")
        })?;
    if !response.status().is_success() {
        let status = response.status();
        // Parse only to classify by `code`; the body text is never printed.
        // An unreadable or non-JSON body stays a bare HTTP response.
        let body = response.bytes().await.unwrap_or_default();
        let body = serde_json::from_slice(&body).unwrap_or_default();
        return Err(format_http_error(
            HttpFailure::new(status, &body),
            None,
            client.credential(),
        ));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| CliError::new(ExitCategory::Connection, "could not read doctor report"))?;
    let invalid = || CliError::failure("invalid doctor report");
    let report: DoctorReport = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let code = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let triplet =
        |s: &str| s.split('.').count() == 3 && s.split('.').all(|part| part.parse::<u64>().is_ok());
    if report.schema_version != 1
        || report.pop.is_empty()
        || report.backend.is_empty()
        || report.mode.is_empty()
        || report.checks.iter().map(|r| r.state).max() != Some(report.result)
        || report.checks.iter().any(|row| {
            !code(&row.check)
                || !code(&row.reason)
                || row
                    .family
                    .as_ref()
                    .is_some_and(|f| !FAMILIES.contains(&f.as_str()))
                || row.version.as_ref().is_some_and(|s| !triplet(s))
                || row.minimum.as_ref().is_some_and(|s| !triplet(s))
                || row
                    .peer
                    .as_deref()
                    .is_some_and(|p| prefixd::doctor::peer_identity(p).is_none())
                || row
                    .admin_state
                    .as_deref()
                    .is_some_and(|state| row.check != "peer" || !code(state))
                || (row.source.is_some() != (row.check == "detector_heartbeat"))
        })
    {
        return Err(invalid());
    }
    let mut detector_rows = report
        .checks
        .iter()
        .filter(|row| row.check == "detector_heartbeat");
    let mut previous = None;
    for watch in report.detector_watches.as_deref().unwrap_or_default() {
        let row = detector_rows.next().ok_or_else(invalid)?;
        let (state, reason) = watch.doctor_verdict();
        if !prefixd::domain::is_valid_token_source(&watch.source)
            || previous.is_some_and(|name: &str| name >= watch.source.as_str())
            || row.source.as_ref() != Some(&watch.source)
            || reason == "detector_unavailable"
            || row.state != state
            || row.reason != reason
        {
            return Err(invalid());
        }
        previous = Some(watch.source.as_str());
    }
    if detector_rows.next().is_some() {
        return Err(invalid());
    }
    Ok(report)
}

fn label(state: DoctorState) -> &'static str {
    match state {
        Pass => "pass",
        Fail => "fail",
        Unobserved => "unobserved",
    }
}

fn table(report: &DoctorReport) {
    print!("{}", table_text(report));
}

fn table_text(report: &DoctorReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    writeln!(
        out,
        "POP: {}  Backend: {}  Mode: {}  Checked at: {}",
        human_text(&report.pop),
        human_text(&report.backend),
        human_text(&report.mode),
        prefixd::time::rfc3339(report.checked_at)
    )
    .unwrap();
    writeln!(
        out,
        "Controller uptime: {}",
        report
            .uptime_seconds
            .map(|seconds| format!("{seconds}s"))
            .unwrap_or_else(|| "unavailable".into())
    )
    .unwrap();
    writeln!(
        out,
        "Leased FlowSpec: {}  Result: {}",
        report.leased_flowspec,
        label(report.result)
    )
    .unwrap();
    match report.detector_watches.as_deref() {
        None => writeln!(out, "Detector watches: not available").unwrap(),
        Some([]) => writeln!(out, "Detector watches: off").unwrap(),
        Some(watches) => {
            writeln!(out, "Detector watches:").unwrap();
            for watch in watches {
                writeln!(out, "{}", super::detector_watch_line(watch)).unwrap();
            }
        }
    }
    writeln!(out, "STATE CHECK SUBJECT REASON").unwrap();
    for row in &report.checks {
        write!(out, "{} {}", label(row.state), human_text(&row.check)).unwrap();
        if let Some(peer) = &row.peer {
            write!(out, " {}", human_text(peer)).unwrap();
        }
        if let Some(source) = &row.source {
            write!(out, " {}", human_text(source)).unwrap();
        }
        for s in [&row.family, &row.version].into_iter().flatten() {
            write!(out, " {}", human_text(s)).unwrap();
        }
        if let Some(id) = row.mitigation_id {
            write!(out, " {id}").unwrap();
        }
        if let Some(minimum) = &row.minimum {
            write!(out, " minimum={}", human_text(minimum)).unwrap();
        }
        if let Some(count) = row.count {
            write!(out, " count={count}").unwrap();
        }
        if let Some(admin_state) = &row.admin_state {
            write!(out, " admin_state={}", human_text(admin_state)).unwrap();
        }
        if row.peer.is_none()
            && row.source.is_none()
            && row.family.is_none()
            && row.mitigation_id.is_none()
            && row.version.is_none()
            && row.minimum.is_none()
            && row.count.is_none()
            && row.admin_state.is_none()
        {
            write!(out, " -").unwrap();
        }
        write!(out, " {}", human_text(&row.reason)).unwrap();
        if row.check == "export"
            && matches!(
                row.reason.as_str(),
                "read_failed" | "export_budget_exhausted"
            )
        {
            match row.observed_at {
                Some(at) => write!(out, " last_complete_read={at}").unwrap(),
                None => out.push_str(" last_complete_read=none"),
            }
        }
        out.push('\n');
    }
    if report
        .checks
        .iter()
        .any(|row| row.check == "roster" && row.state == Fail && row.reason == "empty")
    {
        writeln!(
            out,
            "No router is configured: the speaker has no BGP neighbor. Add one to the speaker configuration; see {ROUTER_GUIDE}"
        )
        .unwrap();
    }
    out
}

pub(super) async fn cmd_doctor(
    client: &Client,
    mut expected: Vec<ExpectedPeer>,
    format: OutputFormat,
) -> Result<(), CliError> {
    let mut report = fetch(client).await?;
    if report.detector_watches.is_none() {
        report.checks.push(DoctorCheck::new(
            "detector_heartbeat",
            Unobserved,
            "detector_unavailable",
            None,
        ));
    }
    expected.sort_unstable();
    expected.dedup();
    for peer in expected {
        report.checks.push(expectation(&report, peer));
    }
    report.finish();
    match format {
        OutputFormat::Table => table(&report),
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|_| CliError::failure("cannot serialize doctor report"))?
        ),
    }
    match report.result {
        Pass => Ok(()),
        Fail => Err(CliError::new(
            ExitCategory::DoctorFail,
            "doctor: one or more checks failed",
        )),
        Unobserved => Err(CliError::new(
            ExitCategory::DoctorUnobserved,
            "doctor: one or more checks unobserved",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_escapes_controls_and_format_characters_in_every_text_field() {
        let peer = "interface:a\u{202e}b\u{200b}\u{1b}[31m";
        let mut check = DoctorCheck::new("peer\u{2066}", Pass, "establ\u{feff}ished\n", None);
        check.peer = Some(peer.into());
        check.family = Some("ipv4\u{200b}".into());
        check.version = Some("0.88.0\u{202e}".into());
        check.minimum = Some("0.88.0\u{1b}".into());
        let report = DoctorReport {
            schema_version: 1,
            pop: "pop-a".into(),
            backend: "rustbgpd".into(),
            mode: "enforced".into(),
            checked_at: jiff::Timestamp::now(),
            leased_flowspec: true,
            result: Pass,
            checks: vec![check],
            detector_watches: Some(vec![]),
            uptime_seconds: Some(43200),
        };
        let text = table_text(&report);
        assert!(
            text.contains(
                "pass peer\\u{2066} interface:a\\u{202e}b\\u{200b}\\u{1b}[31m \
                 ipv4\\u{200b} 0.88.0\\u{202e} minimum=0.88.0\\u{1b} \
                 establ\\u{feff}ished\\n\n"
            ),
            "{text}"
        );
        for raw in ['\u{1b}', '\u{202e}', '\u{200b}', '\u{2066}', '\u{feff}'] {
            assert!(!text.contains(raw), "{raw:?} in {text:?}");
        }
    }

    #[test]
    fn table_shows_source_and_controller_uptime_and_escapes_source() {
        let mut check = DoctorCheck::new("detector_heartbeat", Fail, "detector_silent", None);
        check.source = Some("fast\u{202e}mon\u{1b}\n".into());
        let report = DoctorReport {
            schema_version: 1,
            pop: "pop-a".into(),
            backend: "rustbgpd".into(),
            mode: "enforced".into(),
            checked_at: jiff::Timestamp::now(),
            leased_flowspec: true,
            result: Fail,
            checks: vec![
                check,
                DoctorCheck::new(
                    "export",
                    Fail,
                    "read_failed",
                    Some(jiff::Timestamp::UNIX_EPOCH),
                ),
                DoctorCheck::new("export", Unobserved, "export_budget_exhausted", None),
            ],
            detector_watches: Some(vec![]),
            uptime_seconds: Some(90),
        };
        let text = table_text(&report);
        assert!(text.contains("Controller uptime: 90s"), "{text}");
        assert!(text.contains("read_failed last_complete_read=1970-01-01T00:00:00Z"));
        assert!(text.contains("export_budget_exhausted last_complete_read=none"));
        assert!(
            text.contains("fail detector_heartbeat fast\\u{202e}mon\\u{1b}\\n detector_silent"),
            "{text}"
        );
        for raw in ['\u{1b}', '\u{202e}'] {
            assert!(!text.contains(raw), "{raw:?} in {text:?}");
        }
        let legacy = DoctorReport {
            uptime_seconds: None,
            ..report
        };
        assert!(
            table_text(&legacy).contains("Controller uptime: unavailable"),
            "{text}"
        );
    }

    #[test]
    fn table_points_an_empty_roster_at_the_router_guide() {
        let mut check =
            DoctorCheck::new("roster", Fail, "empty", Some(jiff::Timestamp::UNIX_EPOCH));
        check.count = Some(0);
        let report = DoctorReport {
            schema_version: 1,
            pop: "pop-a".into(),
            backend: "rustbgpd".into(),
            mode: "enforced".into(),
            checked_at: jiff::Timestamp::UNIX_EPOCH,
            leased_flowspec: true,
            result: Fail,
            checks: vec![check],
            detector_watches: Some(vec![]),
            uptime_seconds: Some(1),
        };
        let text = table_text(&report);
        assert!(text.contains("fail roster count=0 empty"), "{text}");
        assert!(
            text.contains(
                "No router is configured: the speaker has no BGP neighbor. Add one to the speaker configuration; see https://github.com/lance0/prefixd/blob/main/docs/how-to/deployment.md#router-configuration"
            ),
            "{text}"
        );
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("router-configuration"), "{json}");
    }
}

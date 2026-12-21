use super::{CliError, Client, ExitCategory, OutputFormat, format_http_error, human_text};
use prefixd::doctor::{
    DoctorCheck, DoctorReport,
    DoctorState::{self, *},
    FAMILIES,
};
use std::time::Duration;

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
        return Err(format_http_error(
            response.status(),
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
        })
    {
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
    println!(
        "POP: {}  Backend: {}  Mode: {}  Checked at: {}",
        human_text(&report.pop),
        human_text(&report.backend),
        human_text(&report.mode),
        report.checked_at.to_rfc3339()
    );
    println!(
        "Leased FlowSpec: {}  Result: {}",
        report.leased_flowspec,
        label(report.result)
    );
    println!("STATE CHECK SUBJECT REASON");
    for row in &report.checks {
        print!("{} {}", label(row.state), row.check);
        for s in [&row.peer, &row.family, &row.version].into_iter().flatten() {
            print!(" {}", human_text(s));
        }
        if let Some(id) = row.mitigation_id {
            print!(" {id}");
        }
        if let Some(minimum) = &row.minimum {
            print!(" minimum={}", human_text(minimum));
        }
        if let Some(count) = row.count {
            print!(" count={count}");
        }
        if let Some(admin_state) = &row.admin_state {
            print!(" admin_state={}", human_text(admin_state));
        }
        if row.peer.is_none()
            && row.family.is_none()
            && row.mitigation_id.is_none()
            && row.version.is_none()
            && row.minimum.is_none()
            && row.count.is_none()
            && row.admin_state.is_none()
        {
            print!(" -");
        }
        println!(" {}", human_text(&row.reason));
    }
}

pub(super) async fn cmd_doctor(
    client: &Client,
    mut expected: Vec<ExpectedPeer>,
    format: OutputFormat,
) -> Result<(), CliError> {
    let mut report = fetch(client).await?;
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

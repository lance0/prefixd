//! Regression tests for scripts/prefixd-fastnetmon.sh: vectors, confidence,
//! delivery, unban by victim and token handling.
//!
//! The script maps FastNetMon's stdin details to a prefixd vector. Idle protocol
//! lines ("outgoing udp traffic: 0 mbps") must not select a vector: they were
//! previously matched first and mislabelled SYN floods as udp_flood.
//!
//! The script is driven with a stub `curl` that records each call's argv and
//! the config it reads on stdin, so no network or prefixd instance is
//! required; one test instead runs it with real curl against a served
//! controller. PATH holds only the commands the script may use, including real
//! `jq`; a `python3` stub records forbidden calls.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/prefixd-fastnetmon.sh");
const MITIGATION_ID: &str = "6f5e6f5e-0000-4000-8000-000000000001";
/// A recognizable token: the seeded secret every argv check looks for.
const TOKEN: &str = "prefixd_SEEDEDsecretSEEDEDsecretSEEDEDsecret12345";

/// One curl invocation: its arguments and the config it read on stdin.
struct Call {
    args: Vec<String>,
    config: String,
    body: String,
}

impl Call {
    /// The JSON body passed with `--data-binary`.
    fn payload(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).expect("payload is valid JSON")
    }

    fn flag(&self, name: &str) -> Option<&str> {
        let at = self.args.iter().position(|arg| arg == name)?;
        self.args.get(at + 1).map(String::as_str)
    }
}

struct Run {
    ok: bool,
    calls: Vec<Call>,
    log: String,
    /// Arguments each retry passed to the sleep stub, in order.
    sleeps: Vec<String>,
    /// Anything the python3 stub recorded.
    forbidden: String,
}

fn link_command(bin_dir: &Path, command: &str) {
    let output = Command::new("bash")
        .args(["-c", "command -v \"$1\"", "--", command])
        .output()
        .expect("locate command");
    assert!(
        output.status.success(),
        "missing test prerequisite: {command}"
    );
    let target = String::from_utf8(output.stdout).expect("command path");
    std::os::unix::fs::symlink(target.trim(), bin_dir.join(command)).expect("link command");
}

/// Link real commands, and make any unexpected Python dependency observable.
fn link_commands(bin_dir: &Path, forbidden: &Path, without_jq: bool) {
    for command in [
        "bash",
        "cat",
        "cut",
        "date",
        "tr",
        "grep",
        "awk",
        "sort",
        "head",
        "tail",
        "sed",
        "wc",
        "od",
        "ls",
        "mkdir",
        "jq",
        "stat",
        "rm",
        "flock",
        "sha256sum",
    ] {
        if command == "jq" && without_jq {
            continue;
        }
        link_command(bin_dir, command);
    }
    let stub = format!(
        "#!/bin/bash\nprintf '%s\\n' 'python3' >> '{}'\nexit 1\n",
        forbidden.display()
    );
    let path = bin_dir.join("python3");
    fs::write(&path, stub).expect("write stub");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod stub");
}

/// Run the script for `action` on `ip` with `input` on stdin, against a curl stub that
/// answers each call from `outcomes`: `refused`, an HTTP status (`503`), or
/// `status|body`. Calls past the end get the last outcome.
fn run_script(
    action: &str,
    ip: &str,
    input: &str,
    outcomes: &[&str],
    envs: &[(&str, &str)],
) -> Run {
    run_script_args(action, ip, "incoming", "250000", input, outcomes, envs)
}

fn run_script_args(
    action: &str,
    ip: &str,
    direction: &str,
    pps: &str,
    input: &str,
    outcomes: &[&str],
    envs: &[(&str, &str)],
) -> Run {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).expect("mkdir bin");
    let calls = dir.path().join("calls");
    fs::create_dir(&calls).expect("mkdir calls");
    let outcomes_file = dir.path().join("outcomes");
    fs::write(&outcomes_file, outcomes.join("\n") + "\n").expect("write outcomes");
    let forbidden = dir.path().join("forbidden");
    let stub = format!(
        r#"#!/bin/bash
n=$(ls '{calls}' | wc -l)
mkdir '{calls}'/"$n"
printf '%s\0' "$@" > '{calls}'/"$n"/args
cat > '{calls}'/"$n"/config
while [[ $# -gt 0 && $1 != --data-binary ]]; do shift; done
[[ $1 == --data-binary ]] || exit 2
cat "${{2#@}}" > '{calls}'/"$n"/body || exit 2
total=$(wc -l < '{outcomes}')
line=$((n + 1))
if [[ "$line" -gt "$total" ]]; then line=$total; fi
outcome=$(sed -n "${{line}}p" '{outcomes}')
if [[ "$outcome" == refused ]]; then printf '\n000'; exit 7; fi
code=${{outcome%%|*}}
curl_status=0
if [[ "$code" == *:* ]]; then curl_status=${{code#*:}}; code=${{code%%:*}}; fi
body=${{outcome#*|}}
if [[ "$body" == "$outcome" ]]; then body='{{"status":"x"}}'; fi
# EVENTID in a scripted body stands for the event_id this call sent.
eid=$(jq -r .event_id '{calls}'/"$n"/body)
body=${{body//EVENTID/$eid}}
printf '%s\n%s' "$body" "$code"
exit "$curl_status"
"#,
        calls = calls.display(),
        outcomes = outcomes_file.display()
    );
    let curl_path = bin_dir.join("curl");
    if envs.contains(&("TEST_REAL_CURL", "1")) {
        link_command(&bin_dir, "curl");
    } else {
        fs::write(&curl_path, stub).expect("write curl stub");
        fs::set_permissions(&curl_path, fs::Permissions::from_mode(0o755))
            .expect("chmod curl stub");
    }
    link_commands(
        &bin_dir,
        &forbidden,
        envs.contains(&("TEST_WITHOUT_JQ", "1")),
    );

    let logger = bin_dir.join("logger");
    fs::write(
        &logger,
        "#!/bin/bash\n[[ $1 == --version ]] || echo \"$*\" >> \"$XDG_RUNTIME_DIR/errors\"\n",
    )
    .unwrap();
    fs::set_permissions(&logger, fs::Permissions::from_mode(0o755)).unwrap();
    for &(key, tool) in envs {
        if key == "TEST_MISSING" {
            fs::remove_file(bin_dir.join(tool)).unwrap();
        }
        if key == "TEST_BROKEN" {
            let path = bin_dir.join(tool);
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink("/bin/false", path).unwrap();
        }
    }
    let sleeps_path = dir.path().join("sleeps");
    let sleep_stub = format!(
        "#!/bin/bash\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
        sleeps_path.display()
    );
    fs::write(bin_dir.join("sleep"), sleep_stub).expect("write sleep stub");
    fs::set_permissions(bin_dir.join("sleep"), fs::Permissions::from_mode(0o755))
        .expect("chmod sleep stub");

    let log_path = dir.path().join("script.log");
    let mut child = Command::new("bash")
        .arg(SCRIPT)
        .args([ip, direction, pps, action])
        .env_clear()
        .env("PATH", &bin_dir)
        .env("PREFIXD_API", "http://127.0.0.1:1")
        .env("XDG_RUNTIME_DIR", dir.path())
        .env("EVENT_POST_ATTEMPTS", "3")
        .env("PREFIXD_TOKEN", TOKEN)
        .env("PREFIXD_LOG", &log_path)
        .env("EVENT_POST_DELAY_SECONDS", "0")
        .env("PREFIXD_DEFAULTS_FILE", dir.path().join("no-defaults"))
        .envs(envs.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn script");
    {
        use std::io::Write;
        // An unban never reads stdin, so a write may meet a closed pipe.
        let _ = child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.as_bytes());
    }
    let output = child.wait_with_output().expect("script output");
    let mut recorded: Vec<_> = fs::read_dir(&calls)
        .expect("calls")
        .map(|entry| entry.unwrap().path())
        .collect();
    recorded.sort_by_key(|path| {
        path.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<u32>()
            .unwrap()
    });
    let calls = recorded
        .iter()
        .map(|path| Call {
            args: fs::read_to_string(path.join("args"))
                .unwrap()
                .split('\0')
                .filter(|arg| !arg.is_empty())
                .map(String::from)
                .collect(),
            config: fs::read_to_string(path.join("config")).unwrap(),
            body: fs::read_to_string(path.join("body")).unwrap(),
        })
        .collect();
    Run {
        ok: output.status.success(),
        calls,
        log: fs::read_to_string(log_path).unwrap_or_default(),
        sleeps: fs::read_to_string(sleeps_path)
            .unwrap_or_default()
            .lines()
            .map(String::from)
            .collect(),
        forbidden: fs::read_to_string(forbidden).unwrap_or_default(),
    }
}

/// The payload of a successful incoming `ban` with `details` on stdin.
fn ban_payload(details: &str, envs: &[(&str, &str)]) -> serde_json::Value {
    ban_payload_for("198.51.100.7", "incoming", details, envs)
}

fn ban_payload_for(
    ip: &str,
    direction: &str,
    details: &str,
    envs: &[(&str, &str)],
) -> serde_json::Value {
    let run = run_script_args(
        "ban",
        ip,
        direction,
        "250000",
        details,
        &[&format!(
            r#"202|{{"status":"accepted","mitigation_id":"{MITIGATION_ID}"}}"#
        )],
        envs,
    );
    assert!(run.ok, "script failed: {}", run.log);
    assert!(run.forbidden.is_empty(), "the script ran {}", run.forbidden);
    run.calls[0].payload()
}

/// Run a `ban` with `details` on stdin, returning the vector it sends.
fn detected_vector(details: &str) -> String {
    ban_payload(details, &[])["vector"]
        .as_str()
        .expect("vector is a string")
        .to_string()
}

#[tokio::test]
async fn ban_confidence_creates_a_mitigation_with_shipped_correlation() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use prefixd::AppState;
    use prefixd::bgp::MockAnnouncer;
    use prefixd::config::{
        AuthMode, BgpMode, Customer, Inventory, OperationMode, Playbooks, Settings,
    };
    use prefixd::correlation::CorrelationConfig;
    use prefixd::db::{MockRepository, RepositoryTrait};
    use std::sync::Arc;
    use tower::ServiceExt;

    let configs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("configs");
    {
        let payload = ban_payload("Attack protocol: udp", &[]);
        assert_eq!(payload["confidence"], serde_json::json!(0.9));
        assert_eq!(payload["source"], "fastnetmon");
        assert_eq!(payload["action"], "ban");

        for with_confidence in [true, false] {
            let mut event = payload.clone();
            if !with_confidence {
                // Preserve the generic API contract: missing confidence is
                // not implicitly trusted just because source is fastnetmon.
                event.as_object_mut().unwrap().remove("confidence");
            }
            let mut settings = Settings::load(configs.join("prefixd.yaml")).unwrap();
            settings.mode = OperationMode::DryRun;
            settings.bgp.mode = BgpMode::Mock;
            settings.http.auth.mode = AuthMode::None;
            settings.correlation =
                CorrelationConfig::load(configs.join("correlation.yaml")).unwrap();
            assert!(settings.correlation.enabled);
            assert_eq!(settings.correlation.min_sources, 1);
            assert_eq!(settings.correlation.confidence_threshold, 0.5);
            let inventory = Inventory::new(vec![Customer {
                customer_id: "test".into(),
                name: "Test customer".into(),
                prefixes: vec!["198.51.100.0/24".into()],
                services: vec![],
            }]);
            let repo = Arc::new(MockRepository::new());
            let state = AppState::new(
                settings,
                inventory,
                Playbooks::load(configs.join("playbooks.yaml")).unwrap(),
                repo.clone(),
                Arc::new(MockAnnouncer::new()),
                ".".into(),
            )
            .unwrap();
            let response = prefixd::api::create_test_router(state)
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/events")
                        .header("content-type", "application/json")
                        .body(Body::from(event.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED);
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            if with_confidence {
                assert_eq!(body["status"], "accepted", "{body}");
                assert!(body.get("reason").is_none(), "{body}");
            } else {
                assert_eq!(body["status"], "awaiting_corroboration", "{body}");
                assert_eq!(
                    body["reason"],
                    "No mitigation: confidence not sent, counts as 0.0; group confidence 0.0 is below the minimum 0.5.",
                    "{body}"
                );
                assert!(body["mitigation_id"].is_null(), "{body}");
                assert_eq!(body["mitigation_ids"], serde_json::json!([]), "{body}");
            }
            assert_eq!(body["mitigation_id"].is_string(), with_confidence, "{body}");
            assert_eq!(
                repo.count_active_global().await.unwrap(),
                u32::from(with_confidence)
            );
        }
    }
}

/// FastNetMon runs the script once per ban, so a ban that fails on the database
/// must get an answer that the script retries.
#[tokio::test]
async fn ban_that_fails_on_the_database_is_retried_by_the_script() {
    let ctx = common::TestContext::new().await;
    // The first admission hits a lock timeout. The sequence survives its rollback.
    sqlx::raw_sql(
        "CREATE SEQUENCE admissions;
         CREATE FUNCTION fail_first() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN IF nextval('admissions') = 1 THEN
             RAISE EXCEPTION 'seeded lock timeout' USING ERRCODE = '55P03';
           END IF; RETURN NEW; END $$;
         CREATE TRIGGER fail_first BEFORE INSERT ON mitigations
           FOR EACH ROW EXECUTE FUNCTION fail_first();",
    )
    .execute(&ctx.pool)
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let app = prefixd::api::create_test_router(ctx.state.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let run = tokio::task::spawn_blocking(move || {
        run_script(
            "ban",
            "203.0.113.10",
            "Attack protocol: udp",
            &[],
            &[("TEST_REAL_CURL", "1"), ("PREFIXD_API", &api)],
        )
    })
    .await
    .unwrap();
    server.abort();
    assert!(run.ok, "{}", run.log);
    assert!(
        run.log
            .contains("http=503, code=storage_unavailable), attempt 1; retrying"),
        "{}",
        run.log
    );
    assert!(run.log.contains("SUCCESS (202"), "{}", run.log);
    let rows: (i64, i64) =
        sqlx::query_as("SELECT (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM mitigations)")
            .fetch_one(&ctx.pool)
            .await
            .unwrap();
    assert_eq!(rows, (1, 1), "one event and one rule: {}", run.log);
}

#[test]
fn syn_flood_wins_over_idle_udp_line() {
    let details = "Incoming traffic: 152.4 mbps\n\
                   Outgoing traffic: 0 mbps\n\
                   Incoming udp traffic: 0.0 mbps\n\
                   Outgoing udp traffic: 0 mbps\n\
                   Incoming pps: 380000\n\
                   Attack type: syn_flood";
    assert_eq!(detected_vector(details), "syn_flood");
}

#[test]
fn udp_flood_from_nonzero_udp_line() {
    let details = "Incoming traffic: 0 mbps\n\
                   Outgoing udp traffic: 900 mbps\n\
                   Incoming tcp syn: 0 mbps";
    assert_eq!(detected_vector(details), "udp_flood");
}

#[test]
fn ack_flood_not_confused_by_packets_word() {
    let details = "Incoming traffic: 420 mbps\n\
                   Incoming pps: 900000 packets per second\n\
                   Attack type: tcp_ack";
    assert_eq!(detected_vector(details), "ack_flood");
}

#[test]
fn all_zero_metrics_yield_unknown() {
    let details = "Incoming traffic: 0 mbps\n\
                   Outgoing traffic: 0 mbps\n\
                   Incoming udp traffic: 0 mbps\n\
                   Incoming tcp syn: 0 mbps";
    assert_eq!(detected_vector(details), "unknown");
}

#[test]
fn udp_flood_wins_over_idle_syn_packet_rate() {
    let details = "Incoming tcp syn pps: 0 packets per second\n\
                   Incoming udp traffic: 900 mbps";
    assert_eq!(detected_vector(details), "udp_flood");
}

#[test]
fn all_zero_syn_packet_rates_yield_unknown() {
    for rate in ["0", "0.0", "00.00"] {
        let details = format!("Incoming tcp syn pps: {rate} packets per second");
        assert_eq!(detected_vector(&details), "unknown", "rate: {rate}");
    }
}

#[test]
fn underscore_attack_type_does_not_match_ack() {
    assert_eq!(detected_vector("Attack_type: udp_flood"), "udp_flood");
}

#[test]
fn nonzero_packet_rates_keep_protocol_signal() {
    for rate in ["10", "0.1", "100.0"] {
        let details = format!("Incoming tcp syn pps: {rate} packets per second");
        assert_eq!(detected_vector(&details), "syn_flood", "rate: {rate}");
    }
}

#[test]
fn protocol_tokens_do_not_match_inside_words() {
    for details in [
        "asyn_flood",
        "attack_type: idle",
        "aicmp_flood",
        "audp_flood",
    ] {
        assert_eq!(detected_vector(details), "unknown", "details: {details}");
    }
}

/// FastNetMon Community notify-script stdin, as FastNetMon v1.2.9 writes it:
/// `get_attack_description`, then "Attack traffic dump" with one
/// `print_simple_packet` line per sample (fast_library.cpp), then "Flow dump"
/// (`call_blackhole_actions_per_host`, fastnetmon_logic.cpp).
fn community_fixture(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/fastnetmon/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// The vector and `top_src_ports` the script sends for `details` on an incoming
/// attack on 203.0.113.10, the victim in the IPv4 fixtures.
fn amplification(details: &str, envs: &[(&str, &str)]) -> (String, Option<Vec<u64>>) {
    amplification_for("203.0.113.10", "incoming", details, envs)
}

fn amplification_for(
    ip: &str,
    direction: &str,
    details: &str,
    envs: &[(&str, &str)],
) -> (String, Option<Vec<u64>>) {
    let payload = ban_payload_for(ip, direction, details, envs);
    let ports = payload.get("top_src_ports").map(|ports| {
        ports
            .as_array()
            .expect("top_src_ports is an array")
            .iter()
            .map(|port| port.as_u64().expect("port is a number"))
            .collect()
    });
    (payload["vector"].as_str().unwrap().to_string(), ports)
}

#[test]
fn large_dumps_send_bounded_details_and_classify_all_samples() {
    for count in [1_000, 10_000] {
        let mut details = String::from("Attack protocol: udp\nAttack traffic dump\n");
        for port in [123, 11211] {
            let sample = format!(
                "2026-10-19 12:00:00.000000 192.0.2.1:{port} > 198.51.100.7:40000 protocol: udp frag: 0  packets: 1 size: 468 bytes ttl: 54 sample ratio: 1\n"
            );
            details.push_str(&sample.repeat(count / 2));
        }
        assert!(details.len() > 128 * 1024);
        let run = run_script("ban", "198.51.100.7", &details, &["502", "202"], &[]);
        assert!(run.ok, "{}", run.log);
        assert_eq!(run.calls.len(), 2);
        assert_eq!(run.calls[0].body, run.calls[1].body);
        for call in &run.calls {
            assert!(
                call.args
                    .iter()
                    .all(|arg| !arg.contains("Attack traffic dump"))
            );
            assert!(call.body.len() < 1024 * 1024);
            let payload = call.payload();
            assert_eq!(payload["top_src_ports"], serde_json::json!([123, 11211]));
            let raw = payload["raw_details"]["raw"].as_str().unwrap();
            assert!(!raw.contains(":11211 "));
            assert!(raw.ends_with("[truncated by prefixd-fastnetmon]"));
        }
    }
}

#[test]
fn local_curl_launch_failures_are_not_network_retries() {
    for status in [126, 127] {
        let run = run_script(
            "ban",
            "198.51.100.7",
            "",
            &[&format!("000:{status}"), "202"],
            &[],
        );
        assert!(
            !run.ok && run.log.contains("cannot execute curl"),
            "{}",
            run.log
        );
        assert_eq!(run.calls.len(), 1);
        assert!(run.sleeps.is_empty());
    }
}

#[test]
fn ntp_and_memcached_dump_reports_reflector_ports_by_share() {
    // 123 carries 9 of 20 sampled UDP packets and 11211 carries 6; DNS (1 of
    // 20) and the random ports stay below the default 0.2 share.
    let (vector, ports) = amplification(&community_fixture("community-ntp-memcached.txt"), &[]);
    assert_eq!(vector, "udp_amplification");
    assert_eq!(ports, Some(vec![123, 11211]));
}

#[test]
fn udp_attack_protocol_wins_over_background_syn_and_ack() {
    // Nonzero SYN counters and two TCP psh,ack samples, but FastNetMon reports
    // "Attack protocol: udp". The token heuristic alone said syn_flood.
    let (vector, ports) = amplification(&community_fixture("community-ntp-tcp-noise.txt"), &[]);
    assert_eq!(vector, "udp_amplification");
    assert_eq!(ports, Some(vec![123, 11211]));
}

#[test]
fn attack_protocol_line_selects_the_vector() {
    for (details, expected) in [
        // A genuine SYN flood still reads its flags.
        (
            "Attack protocol: tcp\nIncoming syn tcp pps: 900000 packets per second",
            "syn_flood",
        ),
        (
            "Attack protocol: tcp\nx:1 > y:2 protocol: tcp flags: psh,ack frag: 0",
            "ack_flood",
        ),
        (
            "Attack protocol: tcp\nIncoming tcp pps: 900000 packets per second",
            "unknown",
        ),
        (
            "Attack protocol: icmp\nIncoming syn tcp pps: 50 packets per second",
            "icmp_flood",
        ),
        (
            "Attack protocol: udp\nIncoming syn tcp pps: 50 packets per second",
            "udp_flood",
        ),
        // An unusable line falls back to the token heuristic.
        (
            "Attack protocol: unknown\nIncoming syn tcp pps: 50 packets per second",
            "syn_flood",
        ),
        (
            "Attack protocol:\nIncoming udp traffic: 900 mbps",
            "udp_flood",
        ),
    ] {
        assert_eq!(detected_vector(details), expected, "details: {details:?}");
    }
    let (vector, _) = amplification(&community_fixture("community-syn-flood.txt"), &[]);
    assert_eq!(vector, "syn_flood");
}

#[test]
fn share_threshold_is_configurable() {
    let details = community_fixture("community-ntp-memcached.txt");
    let (vector, ports) = amplification(&details, &[("PREFIXD_SRC_PORT_MIN_SHARE", "0.4")]);
    assert_eq!(vector, "udp_amplification");
    assert_eq!(ports, Some(vec![123]));
    let (vector, ports) = amplification(&details, &[("PREFIXD_SRC_PORT_MIN_SHARE", "0.05")]);
    assert_eq!(vector, "udp_amplification");
    assert_eq!(ports.unwrap()[..3], [123, 11211, 53]);
}

#[test]
fn random_source_port_flood_stays_udp_flood() {
    let (vector, ports) = amplification(&community_fixture("community-random-ports.txt"), &[]);
    assert_eq!(vector, "udp_flood");
    assert_eq!(ports, None);
}

#[test]
fn zero_udp_dump_is_never_amplification() {
    let (vector, ports) = amplification(&community_fixture("community-syn-flood.txt"), &[]);
    assert_eq!(vector, "syn_flood");
    assert_eq!(ports, None);
}

#[test]
fn mixed_dump_counts_only_udp_samples() {
    // Ten TCP samples from port 443 do not count; NTP is 6 of 8 UDP packets.
    let (vector, ports) = amplification(&community_fixture("community-mixed.txt"), &[]);
    assert_eq!(vector, "udp_amplification");
    assert_eq!(ports, Some(vec![123]));
}

#[test]
fn ipv6_dump_reads_the_port_after_the_last_colon() {
    // The dump writes the victim as 2001:db8:a::10: the same address, other text.
    for victim in ["2001:0db8:000a::0010", "2001:DB8:A:0:0:0:0:10"] {
        let details = community_fixture("community-ipv6.txt");
        let (vector, ports) = amplification_for(victim, "incoming", &details, &[]);
        assert_eq!(vector, "udp_amplification", "{victim}");
        assert_eq!(ports, Some(vec![11211]), "{victim}");
    }
}

/// Every call that `lab/interop/fastnetmon-probe.sh` recorded from a running
/// FastNetMon Community, replayed through the script.
#[test]
fn recorded_notify_calls_report_the_same_events_for_each_version() {
    let long_ipv6 = "2001:0db8:0113::0010";
    let expected = [
        ("ban", "203.0.113.50", "unknown", 0),
        ("ban", "203.0.113.50", "unknown", 0),
        ("unban", "203.0.113.50", "unknown", 0),
        ("ban", long_ipv6, "unknown", 0),
        ("unban", long_ipv6, "unknown", 0),
        ("ban", "203.0.113.60", "udp_flood", 3625),
        ("unban", "203.0.113.60", "unknown", 3625),
    ];
    for version in ["1.2.9", "1.2.10"] {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("lab/interop/fixtures/fastnetmon")
            .join(format!("probe-{version}/calls"));
        let mut calls: Vec<_> = fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "args"))
            .collect();
        calls.sort();
        assert_eq!(calls.len(), expected.len(), "{version}");
        for (path, (action, victim, vector, pps)) in calls.iter().zip(expected) {
            let recorded = fs::read_to_string(path).unwrap();
            let args: Vec<_> = recorded.lines().collect();
            let [ip, direction, power, called] = args[..] else {
                panic!("{version}: four arguments, not {args:?}");
            };
            let stdin = fs::read_to_string(path.with_extension("stdin")).unwrap();
            let run = run_script_args(called, ip, direction, power, &stdin, &["202"], &[]);
            let sent = run.calls[0].payload();
            let name = path.display();
            assert_eq!(sent["action"], action, "{name}");
            assert_eq!(sent["victim_ip"], victim, "{name}");
            assert_eq!(sent["vector"], vector, "{name}");
            assert_eq!(sent["pps"], pps, "{name}");
        }
    }
}

/// The `gre-flood` and `dns-server-flood` fixtures are the output of FastNetMon
/// v1.2.9's own print and JSON functions, compiled from its source.
const SOURCE_BUILT: [(&str, &str); 2] = [("203.0.113.10", ""), ("2001:0db8:0113::0010", "-ipv6")];

/// 1,000,000 pps of GRE count only in FastNetMon's total. Its "Attack protocol"
/// line names TCP for the 300 pps that remain.
#[test]
fn a_flood_outside_tcp_udp_and_icmp_is_unknown() {
    for (victim, suffix) in SOURCE_BUILT {
        let details = community_fixture(&format!("community-gre-flood{suffix}.txt"));
        assert!(details.contains("\nAttack protocol: tcp\n"));
        assert_eq!(
            amplification_for(victim, "incoming", &details, &[]),
            ("unknown".into(), None),
            "{victim}"
        );
        // Without any TCP, UDP or ICMP the line still names TCP, and the tokens
        // come from the sampled packets.
        let details = details.replace("Incoming tcp pps: 300 ", "Incoming tcp pps: 0 ");
        for protocol in ["tcp", "unknown"] {
            let details = details.replace(
                "\nAttack protocol: tcp\n",
                &format!("\nAttack protocol: {protocol}\n"),
            );
            assert_eq!(
                amplification_for(victim, "incoming", &details, &[]),
                ("unknown".into(), None),
                "{victim} {protocol}"
            );
        }
    }
}

/// The sample holds both directions: eight queries of a flood from random ports
/// and the server's eight answers from port 53.
#[test]
fn answers_of_a_flooded_dns_server_are_not_amplification() {
    for (victim, suffix) in SOURCE_BUILT {
        let details = community_fixture(&format!("community-dns-server-flood{suffix}.txt"));
        assert_eq!(
            amplification_for(victim, "incoming", &details, &[]),
            ("udp_flood".into(), None),
            "{victim}"
        );
        // Real reflection toward the same server. Its answers count neither
        // as port 53 nor in the total: 123 has 3 of 8 packets, not 3 of 16.
        let mut flood = 0;
        let details: String = details
            .lines()
            .map(|line| {
                let source = line.split_whitespace().nth(2).unwrap_or_default();
                let remote =
                    source.starts_with("198.51.100.") || source.starts_with("2001:0db8:0005:");
                flood += usize::from(remote);
                if remote && flood <= 3 {
                    let (address, _) = source.rsplit_once(':').unwrap();
                    line.replacen(source, &format!("{address}:123"), 1) + "\n"
                } else {
                    format!("{line}\n")
                }
            })
            .collect();
        assert_eq!(
            amplification_for(victim, "incoming", &details, &[]),
            ("udp_amplification".into(), Some(vec![123])),
            "{victim}"
        );
    }
}

#[test]
fn outgoing_attacks_keep_their_classification() {
    for (victim, suffix) in SOURCE_BUILT {
        let details = community_fixture(&format!("community-dns-server-flood{suffix}.txt"));
        assert_eq!(
            amplification_for(victim, "outgoing", &details, &[]),
            ("udp_amplification".into(), Some(vec![53])),
            "{victim}"
        );
        let details = community_fixture(&format!("community-gre-flood{suffix}.txt"));
        assert_eq!(
            amplification_for(victim, "outgoing", &details, &[]),
            ("ack_flood".into(), None),
            "{victim}"
        );
    }
}

/// The same rows as `native_vector_needs_its_share_of_the_traffic`: each flow is
/// a protocol, its packets per second and its packet size in bytes.
#[test]
fn vector_needs_its_share_of_the_traffic() {
    type Flows = &'static [(&'static str, u64, u64)];
    let rows: &[(&str, Flows, &str)] = &[
        (
            "half of the packets",
            &[("udp", 50_000, 500), ("gre", 50_000, 500)],
            "udp_flood",
        ),
        (
            "less than half",
            &[("udp", 49_000, 500), ("gre", 51_000, 500)],
            "unknown",
        ),
        (
            "less than half, ICMP",
            &[("icmp", 49_000, 84), ("gre", 51_000, 84)],
            "unknown",
        ),
        (
            "SYN beside QUIC",
            &[("syn", 80_000, 60), ("udp", 30_000, 1250)],
            "syn_flood",
        ),
        (
            "larger SYN beside QUIC",
            &[("syn", 200_000, 60), ("udp", 60_000, 1200)],
            "syn_flood",
        ),
        (
            "UDP beside a TCP download",
            &[("udp", 80_000, 64), ("ack", 30_000, 1300)],
            "udp_flood",
        ),
        (
            "ICMP beside a TCP download",
            &[("icmp", 60_000, 84), ("ack", 30_000, 1300)],
            "icmp_flood",
        ),
        (
            "GRE beside a little TCP",
            &[("gre", 1_000_000, 512), ("ack", 300, 60)],
            "unknown",
        ),
        (
            "ESP beside ACKs",
            &[("esp", 100_000, 1400), ("ack", 110_000, 60)],
            "unknown",
        ),
        (
            "GRE beside small UDP",
            &[("gre", 100_000, 1400), ("udp", 110_000, 80)],
            "unknown",
        ),
        (
            "large UDP beside ACKs",
            &[("udp", 45_000, 1400), ("ack", 60_000, 60)],
            "unknown",
        ),
        // SYN has 27% of all packets: its counter decides, not the vector name.
        (
            "large UDP beside ACKs and SYN",
            &[
                ("syn", 40_000, 60),
                ("ack", 60_000, 60),
                ("udp", 45_000, 1400),
            ],
            "unknown",
        ),
        (
            "ACK beside a little UDP",
            &[("ack", 100_000, 60), ("udp", 10_000, 1250)],
            "ack_flood",
        ),
        // Unclear: an ACK flood, or the ACKs beside a UDP flood.
        (
            "ACK beside large UDP",
            &[("ack", 100_000, 60), ("udp", 60_000, 1250)],
            "unknown",
        ),
    ];
    for (name, flows, expected) in rows {
        // The packets and Mbit/s of the flows that `count` takes, as FastNetMon
        // prints them: whole Mbit/s, truncated.
        let rates = |count: &[&str]| {
            let flows = flows.iter().filter(|flow| count.contains(&flow.0));
            let (pps, bits) = flows.fold((0, 0), |(pps, bits), flow| {
                (pps + flow.1, bits + flow.1 * flow.2 * 8)
            });
            (pps, bits / 1_000_000)
        };
        let total = rates(&["syn", "ack", "udp", "icmp", "gre", "esp"]);
        let (tcp, udp, icmp) = (rates(&["syn", "ack"]), rates(&["udp"]), rates(&["icmp"]));
        let max = tcp.0.max(udp.0).max(icmp.0);
        let protocol = [("tcp", tcp), ("udp", udp), ("icmp", icmp)]
            .into_iter()
            .find(|(_, rate)| rate.0 == max)
            .unwrap()
            .0;
        let mut details = format!("Attack protocol: {protocol}\n");
        for (label, (pps, mbps)) in [
            ("Total incoming", total),
            ("Incoming tcp", tcp),
            ("Incoming syn tcp", rates(&["syn"])),
            ("Incoming udp", udp),
            ("Incoming icmp", icmp),
        ] {
            details +=
                &format!("{label} traffic: {mbps} mbps\n{label} pps: {pps} packets per second\n");
        }
        details += "\nAttack traffic dump\n\nx:1 > y:2 protocol: tcp flags: ack frag: 0\n";
        assert_eq!(detected_vector(&details), *expected, "{name}");

        // Without a total nothing is compared.
        let zero = details.replace(
            &format!("Total incoming pps: {} ", total.0),
            "Total incoming pps: 0 ",
        );
        assert_ne!(detected_vector(&zero), "unknown", "{name}, zero total");
        // Without a bit total only the packets are.
        let packets_only = details.replace("Total incoming traffic:", "x:");
        assert_eq!(
            detected_vector(&packets_only) == "unknown",
            max * 2 < total.0,
            "{name}, no bit total"
        );
    }
}

#[test]
fn malformed_or_missing_dump_falls_back_to_udp_flood() {
    let header = "Attack type: udp_flood\nIncoming udp pps: 900000 packets per second\n";
    for dump in [
        // No dump section at all.
        String::new(),
        // An empty dump.
        "\n\nAttack traffic dump\n\n\n\nFlow dump\n\n".to_string(),
        // Lines that do not parse: no port, a port out of range, a bad count.
        "\n\nAttack traffic dump\n\n\
         2026-10-19 14:02:00.000000 198.51.100.1 > 203.0.113.10:4000 protocol: udp frag: 0  packets: 1 size: 486 bytes\n\
         2026-10-19 14:02:00.000000 198.51.100.1:70000 > 203.0.113.10:4000 protocol: udp frag: 0  packets: 1 size: 486 bytes\n\
         2026-10-19 14:02:00.000000 198.51.100.1:123 > 203.0.113.10:4000 protocol: udp frag: 0  packets: many size: 486 bytes\n\
         garbage\n\nFlow dump\n"
            .to_string(),
        // Sampled packets outside the dump section are ignored.
        "2026-10-19 14:02:00.000000 198.51.100.1:123 > 203.0.113.10:4000 protocol: udp frag: 0  packets: 1 size: 486 bytes\n".to_string(),
    ] {
        let (vector, ports) = amplification(&format!("{header}{dump}"), &[]);
        assert_eq!(vector, "udp_flood", "dump: {dump:?}");
        assert_eq!(ports, None, "dump: {dump:?}");
    }
    let details = community_fixture("community-ntp-memcached.txt");
    for share in ["abc", "0", "1.5", "-0.2"] {
        let (vector, ports) = amplification(&details, &[("PREFIXD_SRC_PORT_MIN_SHARE", share)]);
        assert_eq!(vector, "udp_flood", "share: {share:?}");
        assert_eq!(ports, None, "share: {share:?}");
    }
}

#[test]
fn reported_ports_are_capped_at_64() {
    let mut details = String::from("Attack type: udp_flood\n\n\nAttack traffic dump\n\n");
    for port in 1000..1100 {
        details.push_str(&format!(
            "2026-10-19 14:02:00.000000 198.51.100.1:{port} > 203.0.113.10:4000 protocol: udp frag: 0  packets: 1 size: 486 bytes ttl: 54 sample ratio: 1  \n"
        ));
    }
    let (vector, ports) = amplification(&details, &[("PREFIXD_SRC_PORT_MIN_SHARE", "0.001")]);
    assert_eq!(vector, "udp_amplification");
    let ports = ports.unwrap();
    assert_eq!(ports.len(), 64);
    assert_eq!(ports[..2], [1000, 1001], "ties rank by port");
}

fn created(status: &str) -> String {
    format!(
        r#"202|{{"status":"{status}","mitigation_id":"{MITIGATION_ID}","mitigation_ids":["{MITIGATION_ID}"]}}"#
    )
}

/// An HTTP error body carrying a stable `code` and no human-message dependency.
fn typed_error(status: u16, code: &str) -> String {
    http_response(
        status,
        &format!(r#"{{"code":"{code}","error":"seeded failure"}}"#),
    )
}

fn http_response(status: u16, body: &str) -> String {
    format!("{status}|{body}")
}

fn run_typed(
    action: &str,
    ip: &str,
    input: &str,
    outcomes: &[String],
    envs: &[(&str, &str)],
) -> Run {
    let refs: Vec<&str> = outcomes.iter().map(String::as_str).collect();
    run_script(action, ip, input, &refs, envs)
}

fn ban_attempts(outcomes: &[String]) -> (bool, Vec<String>) {
    let run = run_typed("ban", "198.51.100.7", "", outcomes, &[]);
    let ids = run
        .calls
        .iter()
        .map(|call| call.payload()["event_id"].as_str().unwrap().to_string())
        .collect();
    (run.ok, ids)
}

/// Stable codes that authorize resending the same event.
const RETRYABLE: &[(u16, &str)] = &[
    (408, "request_body_timeout"),
    (429, "rate_limited"),
    (503, "storage_unavailable"),
    (503, "unavailable"),
    (503, "lookup_unavailable"),
    (503, "standby"),
    (503, "fence_lost"),
    (503, "shutting_down"),
    (503, "ban_admission_changed"),
    (503, "automation_changed"),
    (503, "automation_state_unavailable"),
    (503, "withdrawal_incomplete"),
    (503, "withdrawal_unknown"),
];

#[test]
fn ban_retries_transport_and_retryable_codes_with_the_same_event_id() {
    for &(status, code) in RETRYABLE {
        let outcomes = vec![
            String::from("refused"),
            typed_error(status, code),
            created("accepted"),
        ];
        let run = run_typed("ban", "198.51.100.7", "", &outcomes, &[]);
        assert!(run.ok, "{code}: {}", run.log);
        assert_eq!(run.calls.len(), 3, "{code}: {}", run.log);
        let ids: Vec<_> = run
            .calls
            .iter()
            .map(|call| call.payload()["event_id"].as_str().unwrap().to_string())
            .collect();
        assert!(
            ids.iter().all(|id| id == &ids[0]),
            "{code}: retries reuse the event ID"
        );
        assert!(
            run.log.contains(&format!("code={code}")),
            "{code}: {}",
            run.log
        );
        assert!(
            run.log.contains("attempt 1; retrying in 0s"),
            "{code}: {}",
            run.log
        );
    }
}

#[test]
fn unban_retries_a_typed_408_or_503_with_the_same_event_id() {
    for &(status, code) in &[
        (408, "request_body_timeout"),
        (503, "withdrawal_incomplete"),
        (503, "withdrawal_unknown"),
        (429, "rate_limited"),
    ] {
        let outcomes = vec![typed_error(status, code), created("withdrawn")];
        let run = run_typed("unban", "203.0.113.10", "", &outcomes, &[]);
        assert!(run.ok, "{code}: {}", run.log);
        assert_eq!(run.calls.len(), 2, "{code}: {}", run.log);
        assert_eq!(
            run.calls[0].payload()["event_id"],
            run.calls[1].payload()["event_id"],
            "{code}: a retry resends the same event"
        );
    }
}

#[test]
fn ban_gives_up_after_the_configured_attempts() {
    for &(status, code) in &[
        (408, "request_body_timeout"),
        (503, "storage_unavailable"),
        (429, "rate_limited"),
    ] {
        let outcomes = vec![
            typed_error(status, code),
            typed_error(status, code),
            typed_error(status, code),
            created("accepted"),
        ];
        let (ok, ids) = ban_attempts(&outcomes);
        assert!(!ok, "{code}");
        assert_eq!(ids.len(), 3, "{code}");
    }
}

#[test]
fn ban_does_not_retry_final_codes() {
    for (status, code) in [
        (400, "validation_failed"),
        (400, "malformed_json"),
        (401, "authentication_required"),
        (401, "invalid_token"),
        (403, "forbidden"),
        (403, "source_not_bound"),
        (403, "token_pop_mismatch"),
        (409, "conflict_wrong_pop"),
        (409, "conflict_ownership_changed"),
        (409, "conflict_ban_admission_unknown"),
        (413, "payload_too_large"),
        (415, "unsupported_media_type"),
        (422, "invalid_body"),
        (422, "safelisted"),
        (422, "quota_exceeded"),
        (500, "internal_error"),
        (500, "mutation_outcome_unknown"),
    ] {
        let outcomes = vec![typed_error(status, code), created("accepted")];
        let run = run_typed("ban", "198.51.100.7", "", &outcomes, &[]);
        assert!(!run.ok, "{code}: {}", run.log);
        assert_eq!(run.calls.len(), 1, "{code} was retried: {}", run.log);
        assert!(
            run.log.contains(&format!("ERROR ({status}, code={code}")),
            "{code}: {}",
            run.log
        );
    }
}

#[test]
fn overlapping_calls_and_expiry() {
    run_concurrent_calls("overlap", "30");
}

#[test]
fn burst_of_distinct_bans_does_not_wait_for_one_stalled_address() {
    run_concurrent_calls("burst", "10");
}

fn run_concurrent_calls(case: &str, timeout: &str) {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let status = Command::new("timeout")
        .args([timeout, "bash", "tests/fastnetmon_retry.sh", SCRIPT])
        .arg(dir.path())
        .arg(case)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
}

#[test]
fn gateway_retries_outlast_three_attempts_and_keep_one_payload() {
    for action in ["ban", "unban"] {
        let run = run_script(
            action,
            "203.0.113.10",
            "",
            &[
                "502|<html>bad gateway</html>",
                "504|",
                "503|{}",
                "503|unavailable",
                &created("accepted"),
            ],
            &[
                ("EVENT_POST_ATTEMPTS", ""),
                ("EVENT_POST_DELAY_SECONDS", "1"),
            ],
        );
        assert!(run.ok, "{}", run.log);
        assert_eq!(run.calls.len(), 5);
        assert!(
            run.calls
                .iter()
                .all(|call| call.payload() == run.calls[0].payload())
        );
        for (delay, base) in run.sleeps.iter().zip([1, 2, 4, 8]) {
            assert!((base..=base + 2).contains(&delay.parse::<u32>().unwrap()));
        }
        assert_eq!(run.sleeps.len(), 4);
    }
}

#[test]
fn bookkeeping_failures_send_one_ban_but_never_an_unban() {
    for fault in [
        ("TEST_MISSING", "flock"),
        ("TEST_BROKEN", "flock"),
        ("TEST_MISSING", "sha256sum"),
        ("XDG_RUNTIME_DIR", "/nonexistent/prefixd-test-runtime"),
        ("TEST_BROKEN", "stat"),
    ] {
        let run = run_script(
            "ban",
            "203.0.113.10",
            "",
            &["refused", "refused", "refused", "202"],
            &[fault, ("EVENT_POST_ATTEMPTS", "")],
        );
        assert!(
            !run.ok && run.log.contains("sending one unordered ban"),
            "{fault:?}: {}",
            run.log
        );
        assert_eq!(run.calls.len(), 1);
        let unban = run_script("unban", "203.0.113.10", "", &["202"], &[fault]);
        assert!(!unban.ok && unban.calls.is_empty(), "{fault:?}");
        assert!(unban.log.contains("retry state or lock unavailable"));
    }
}

#[test]
fn logging_does_not_limit_delivery() {
    for fault in [("TEST_MISSING", "logger"), ("TEST_BROKEN", "logger")] {
        let run = run_script(
            "ban",
            "203.0.113.10",
            "",
            &["refused", "refused", "refused", "202"],
            &[fault, ("EVENT_POST_ATTEMPTS", "")],
        );
        assert!(run.ok && run.calls.len() == 4, "{}", run.log);
    }
}

#[test]
fn refusal_detail_is_bounded_sanitized_and_redacted_before_truncation() {
    for field in ["error", "message"] {
        let body = serde_json::json!({field: format!("quota\n\u{1b}refused{}{}tail", "x".repeat(280), TOKEN)});
        let run = run_script(
            "ban",
            "203.0.113.10",
            "",
            &[&http_response(422, &body.to_string())],
            &[],
        );
        assert!(!run.ok);
        assert!(run.log.contains("quotarefused"), "{}", run.log);
        assert!(!run.log.contains("prefixd_SEEDED") && !run.log.contains("tail"));
        assert_eq!(run.log.lines().count(), 2);
    }
}

#[test]
fn an_echoed_token_is_not_logged() {
    for status in [202, 401] {
        let response = format!("{status}|{{\"status\":\"accepted\",\"reason\":\"{TOKEN}\"}}");
        let run = run_script("ban", "203.0.113.10", "", &[&response], &[]);
        assert_eq!(run.ok, status == 202);
        assert!(!run.log.contains(TOKEN));
    }
}

/// A missing 408/429 code or an invalid or inconsistent 503 code is final.
#[test]
fn retry_requires_a_retryable_code_not_just_the_status() {
    for (name, status, body) in [
        ("503 null code", 503, r#"{"code":null}"#),
        (
            "408 missing code",
            408,
            r#"{"error":"request body timed out"}"#,
        ),
        (
            "429 missing code",
            429,
            r#"{"error":"rate_limited","retry_after_seconds":0}"#,
        ),
        (
            "503 wrong code",
            503,
            r#"{"code":"internal_error","error":"seeded"}"#,
        ),
        (
            "503 conflict code",
            503,
            r#"{"code":"conflict_wrong_pop","error":"seeded"}"#,
        ),
        (
            "429 conflict code",
            429,
            r#"{"code":"conflict","error":"seeded","retry_after_seconds":0}"#,
        ),
        (
            "503 with another retryable status's code",
            503,
            r#"{"code":"rate_limited"}"#,
        ),
        ("503 with trailing newline", 503, r#"{"code":"standby\n"}"#),
        (
            "503 upper-case code",
            503,
            r#"{"code":"STANDBY","error":"seeded"}"#,
        ),
        (
            "503 code with newline",
            503,
            r#"{"code":"stand\nby","error":"seeded"}"#,
        ),
        (
            "503 multiple documents",
            503,
            r#"{"code":"standby"} {"code":"standby"}"#,
        ),
    ] {
        let outcomes = vec![http_response(status, body), created("accepted")];
        let run = run_typed("ban", "198.51.100.7", "", &outcomes, &[]);
        assert!(!run.ok, "{name}: {}", run.log);
        assert_eq!(run.calls.len(), 1, "{name} was retried: {}", run.log);
        assert!(run.log.contains("ERROR ("), "{name}: {}", run.log);
    }
}

#[test]
fn rate_limited_waits_bounded_retry_after_seconds() {
    // A valid whole number is used as sent.
    let outcomes = vec![
        http_response(
            429,
            r#"{"code":"rate_limited","error":"rate_limited","retry_after_seconds":7}"#,
        ),
        created("accepted"),
    ];
    let run = run_typed(
        "ban",
        "198.51.100.7",
        "",
        &outcomes,
        &[("EVENT_RETRY_AFTER_MAX_SECONDS", "60")],
    );
    assert!(run.ok, "{}", run.log);
    assert_eq!(run.calls.len(), 2, "{}", run.log);
    assert_eq!(run.sleeps, vec!["7"], "{}", run.log);
    assert!(run.log.contains("retrying in 7s"), "{}", run.log);

    // A larger value is clamped to the configured bound.
    let outcomes = vec![
        http_response(
            429,
            r#"{"code":"rate_limited","error":"rate_limited","retry_after_seconds":999}"#,
        ),
        created("accepted"),
    ];
    let run = run_typed(
        "ban",
        "198.51.100.7",
        "",
        &outcomes,
        &[("EVENT_RETRY_AFTER_MAX_SECONDS", "5")],
    );
    assert!(run.ok, "{}", run.log);
    assert_eq!(run.sleeps, vec!["5"], "{}", run.log);
    assert!(run.log.contains("retrying in 5s"), "{}", run.log);

    // Neither a zero cap nor a zero hint may spin for the whole budget.
    for (cap, hint) in [("0", 7), ("15", 0)] {
        let limited = http_response(
            429,
            &format!(r#"{{"code":"rate_limited","retry_after_seconds":{hint}}}"#),
        );
        let run = run_typed(
            "ban",
            "198.51.100.7",
            "",
            &[limited.clone(), limited, created("accepted")],
            &[("EVENT_RETRY_AFTER_MAX_SECONDS", cap)],
        );
        assert!(run.ok, "{}", run.log);
        assert_eq!(run.sleeps, vec!["1", "1"], "{}", run.log);
    }

    // Without a configured bound the wait stops at 15 seconds.
    let outcomes = vec![
        http_response(
            429,
            r#"{"code":"rate_limited","error":"rate_limited","retry_after_seconds":999}"#,
        ),
        created("accepted"),
    ];
    let run = run_typed("ban", "198.51.100.7", "", &outcomes, &[]);
    assert!(run.ok, "{}", run.log);
    assert_eq!(run.sleeps, vec!["15"], "{}", run.log);
}

#[test]
fn rate_limited_rejects_invalid_retry_after_seconds_and_falls_back() {
    for (name, body) in [
        (
            "missing",
            r#"{"code":"rate_limited","error":"rate_limited"}"#,
        ),
        (
            "null",
            r#"{"code":"rate_limited","error":"rate_limited","retry_after_seconds":null}"#,
        ),
        (
            "string",
            r#"{"code":"rate_limited","error":"rate_limited","retry_after_seconds":"30"}"#,
        ),
        (
            "fraction",
            r#"{"code":"rate_limited","error":"rate_limited","retry_after_seconds":1.5}"#,
        ),
        (
            "negative",
            r#"{"code":"rate_limited","error":"rate_limited","retry_after_seconds":-3}"#,
        ),
        (
            "boolean",
            r#"{"code":"rate_limited","error":"rate_limited","retry_after_seconds":true}"#,
        ),
        (
            "object",
            r#"{"code":"rate_limited","error":"rate_limited","retry_after_seconds":{"seconds":3}}"#,
        ),
    ] {
        let outcomes = vec![http_response(429, body), created("accepted")];
        let run = run_typed(
            "ban",
            "198.51.100.7",
            "",
            &outcomes,
            &[
                ("EVENT_POST_DELAY_SECONDS", "3"),
                ("EVENT_RETRY_AFTER_MAX_SECONDS", "60"),
            ],
        );
        assert!(run.ok, "{name}: {}", run.log);
        assert_eq!(run.calls.len(), 2, "{name}: {}", run.log);
        assert_eq!(run.sleeps, vec!["3"], "{name}: {}", run.log);
        assert!(run.log.contains("retrying in 3s"), "{name}: {}", run.log);
    }
}

#[test]
fn retry_after_max_must_be_a_whole_number() {
    let run = run_script(
        "ban",
        "198.51.100.7",
        "",
        &["202"],
        &[("EVENT_RETRY_AFTER_MAX_SECONDS", "soon")],
    );
    assert!(!run.ok);
    assert!(run.calls.is_empty());
    assert!(
        run.log
            .contains("ERROR: EVENT_RETRY_AFTER_MAX_SECONDS must be a whole number"),
        "{}",
        run.log
    );
}

#[test]
fn ban_logs_no_mitigation_for_a_202_without_an_id() {
    for status in [
        "accepted",
        "accepted_no_mitigation",
        "accepted_no_playbook",
        "awaiting_corroboration",
    ] {
        let body = serde_json::json!({
            "status": status,
            "mitigation_id": serde_json::Value::Null,
            "mitigation_ids": [],
        })
        .to_string();
        let outcome = format!("202|{body}");
        let run = run_script("ban", "198.51.100.7", "", &[outcome.as_str()], &[]);
        assert!(run.ok, "{status}: {}", run.log);
        assert!(run.log.contains("NO_MITIGATION"), "{status}: {}", run.log);
        assert!(
            run.log.contains(&format!("status={status}")),
            "{status}: {}",
            run.log
        );
    }
}

/// A ban awaiting corroboration is a recorded non-mitigation: the script
/// succeeds, sends once, and logs the reason without claiming SUCCESS.
#[test]
fn ban_awaiting_corroboration_logs_the_reason_without_mitigation() {
    let reason = "No mitigation: confidence not sent, counts as 0.0; group confidence 0.0 is below the minimum 0.5.";
    let body = serde_json::json!({
        "event_id": "00000000-0000-4000-8000-000000000000",
        "status": "awaiting_corroboration",
        "reason": reason,
        "mitigation_id": serde_json::Value::Null,
        "mitigation_ids": [],
    })
    .to_string();
    let outcome = format!("202|{body}");
    let run = run_script("ban", "198.51.100.7", "", &[outcome.as_str()], &[]);
    assert!(run.ok, "{}", run.log);
    assert_eq!(run.calls.len(), 1, "{}", run.log);
    assert!(
        run.log
            .contains("NO_MITIGATION (202, status=awaiting_corroboration)"),
        "{}",
        run.log
    );
    assert!(run.log.contains(reason), "{}", run.log);
    assert!(!run.log.contains("SUCCESS"), "{}", run.log);
}

#[test]
fn ban_logs_success_only_when_a_mitigation_was_created_or_extended() {
    for status in ["accepted", "extended"] {
        let run = run_script("ban", "198.51.100.7", "", &[&created(status)], &[]);
        assert!(run.ok, "{status}: {}", run.log);
        assert!(run.log.contains("SUCCESS"), "{status}: {}", run.log);
        assert!(!run.log.contains("NO_MITIGATION"), "{status}: {}", run.log);
    }
}

#[test]
fn ban_requires_curl() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).expect("mkdir bin");
    for command in ["bash", "date"] {
        let output = Command::new("bash")
            .args(["-c", "command -v \"$1\"", "--", command])
            .output()
            .expect("locate command");
        assert!(output.status.success(), "missing {command}");
        let target = String::from_utf8(output.stdout).expect("command path");
        std::os::unix::fs::symlink(target.trim(), bin_dir.join(command)).expect("link command");
    }
    let log_path = dir.path().join("script.log");
    let status = Command::new("bash")
        .arg(SCRIPT)
        .args(["198.51.100.7", "incoming", "250000", "ban"])
        .env("PATH", &bin_dir)
        .env("PREFIXD_LOG", &log_path)
        .env("PREFIXD_DEFAULTS_FILE", dir.path().join("no-defaults"))
        .stdin(Stdio::null())
        .status()
        .expect("run script");
    assert!(!status.success(), "a host without curl must fail");
    let log = fs::read_to_string(&log_path).expect("script log");
    assert!(log.contains("ERROR: curl is required"), "{log}");
}

/// An unban is an event too: it names the victim from `$1`, reads no stdin,
/// and pairs with nothing, since prefixd withdraws what the bound source
/// created for that victim. It retries the same event on a transport failure,
/// a retryable code or rate_limited, and treats `no_active_mitigation` as
/// definitive.
#[test]
fn unban_posts_an_unban_event_for_the_victim() {
    let run = run_script(
        "unban",
        "2001:0db8:0113::0010",
        "",
        &["refused", &created("withdrawn")],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    assert_eq!(run.calls.len(), 2, "{}", run.log);
    let payload = run.calls[1].payload();
    assert_eq!(payload["action"], "unban");
    assert_eq!(payload["source"], "fastnetmon");
    assert_eq!(payload["victim_ip"], "2001:0db8:0113::0010");
    assert_eq!(payload["vector"], "unknown");
    assert_eq!(payload["raw_details"]["direction"], "incoming");
    assert_eq!(
        run.calls[0].payload()["event_id"],
        payload["event_id"],
        "a retry resends the same event"
    );
    assert!(run.log.contains("Sending unban for 2001:0db8:0113::0010 "));
    assert!(
        run.log.contains("SUCCESS (202, status=withdrawn)"),
        "{}",
        run.log
    );

    let nothing =
        r#"202|{"status":"no_active_mitigation","mitigation_id":null,"mitigation_ids":[]}"#;
    let run = run_script("unban", "203.0.113.10", "", &[nothing], &[]);
    assert!(run.ok, "{}", run.log);
    assert_eq!(run.calls.len(), 1);
    assert!(
        run.log
            .contains("NO_MITIGATION (202, status=no_active_mitigation)"),
        "{}",
        run.log
    );
    for (status, code) in [(403, "forbidden"), (422, "safelisted")] {
        let outcomes = vec![typed_error(status, code), created("withdrawn")];
        let run = run_typed("unban", "203.0.113.10", "", &outcomes, &[]);
        assert!(!run.ok, "{code}");
        assert_eq!(run.calls.len(), 1, "{code} was retried");
    }
}

/// The victim always comes from `$1`. A manual IPv6 ban's stdin says
/// `IP: 0.0.0.0`; nothing from stdin may replace the address.
#[test]
fn the_victim_comes_from_the_argument_never_stdin() {
    let details = "IP: 0.0.0.0\nAttack type: unknown\nAttack protocol: unknown\n";
    let run = run_script(
        "ban",
        "2001:0db8:0113::0010",
        details,
        &[&created("accepted")],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    let payload = run.calls[0].payload();
    assert_eq!(payload["victim_ip"], "2001:0db8:0113::0010");
    assert_eq!(payload["raw_details"]["raw"], details.trim_end());
    for bad in ["203.0.113.10\"}", "203.0.113.10 x", "$(id)"] {
        let run = run_script("ban", bad, "", &["202"], &[]);
        assert!(!run.ok, "{bad}");
        assert!(run.calls.is_empty(), "{bad} reached curl");
    }
}

/// The token reaches curl only through the config on its stdin, never its
/// argv (where `ps` and `/proc/*/cmdline` show it) or the log, on every
/// attempt of a ban and an unban. Each attempt is bounded. Negative control:
/// passing the header with `-H` puts the seeded token in argv, which fails.
#[test]
fn the_token_never_reaches_argv_and_every_attempt_is_bounded() {
    for action in ["ban", "unban"] {
        let outcomes = vec![
            String::from("refused"),
            typed_error(503, "storage_unavailable"),
            created("accepted"),
        ];
        let run = run_typed(
            action,
            "203.0.113.10",
            "",
            &outcomes,
            &[
                ("EVENT_CONNECT_TIMEOUT_SECONDS", "4"),
                ("EVENT_MAX_TIME_SECONDS", "9"),
            ],
        );
        assert!(run.ok, "{action}: {}", run.log);
        assert_eq!(run.calls.len(), 3, "{action}");
        for call in &run.calls {
            assert!(
                call.args.iter().all(|arg| !arg.contains(TOKEN)),
                "{action}: the token reached argv: {:?}",
                call.args
            );
            assert_eq!(
                call.config,
                format!("header = \"Authorization: Bearer {TOKEN}\"\n"),
                "{action}"
            );
            assert!(call.args.iter().any(|arg| arg == "-K"), "{action}");
            assert_eq!(call.flag("--connect-timeout"), Some("4"), "{action}");
            assert_eq!(call.flag("--max-time"), Some("9"), "{action}");
        }
        assert!(
            !run.log.contains(TOKEN),
            "{action}: the token reached the log"
        );
        assert!(run.forbidden.is_empty(), "{action} ran {}", run.forbidden);
    }
}

/// `PREFIXD_TOKEN_FILE` wins over `PREFIXD_TOKEN`, from the environment or
/// `/etc/default/prefixd`. A malformed or unreadable token stops the script
/// before any request, without logging the value.
#[test]
fn the_token_file_wins_and_a_bad_token_sends_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file_token = "prefixd_FROMFILEfromfileFROMFILE";
    let token_file = dir.path().join("token");
    fs::write(&token_file, format!("{file_token}\n")).expect("write token");
    let defaults = dir.path().join("defaults");
    fs::write(
        &defaults,
        format!("PREFIXD_TOKEN_FILE={}\n", token_file.display()),
    )
    .expect("write defaults");
    let run = run_script(
        "ban",
        "203.0.113.10",
        "",
        &[&created("accepted")],
        &[("PREFIXD_DEFAULTS_FILE", defaults.to_str().unwrap())],
    );
    assert!(run.ok, "{}", run.log);
    assert_eq!(
        run.calls[0].config,
        format!("header = \"Authorization: Bearer {file_token}\"\n")
    );

    let malformed = "prefixd_bad\"\nurl = \"http://elsewhere";
    for (name, envs) in [
        ("malformed", vec![("PREFIXD_TOKEN", malformed)]),
        (
            "unreadable",
            vec![("PREFIXD_TOKEN_FILE", "/nonexistent/token")],
        ),
    ] {
        let run = run_script("ban", "203.0.113.10", "", &["202"], &envs);
        assert!(!run.ok, "{name}");
        assert!(run.calls.is_empty(), "{name} sent a request");
        assert!(run.log.contains("ERROR: "), "{name}: {}", run.log);
        assert!(!run.log.contains("elsewhere"), "{name}: {}", run.log);
    }

    // No token at all stops the script before FastNetMon's one call is
    // spent on a 401, unless the controller is explicitly in auth mode none,
    // which sends no header.
    let run = run_script(
        "ban",
        "203.0.113.10",
        "",
        &["202"],
        &[("PREFIXD_TOKEN", "")],
    );
    assert!(!run.ok);
    assert!(run.calls.is_empty(), "sent a request without a token");
    assert!(run.log.contains("ERROR: no token"), "{}", run.log);
    let run = run_script(
        "ban",
        "203.0.113.10",
        "",
        &[&created("accepted")],
        &[("PREFIXD_TOKEN", ""), ("PREFIXD_AUTH_MODE", "none")],
    );
    assert!(run.ok, "{}", run.log);
    assert_eq!(run.calls[0].config, "");
}

fn duplicate_event_body(outcome: &str, ids: &str) -> String {
    format!(
        r#"{{"code":"duplicate_event","error":"wording changed","event_outcome":{{"outcome":"{outcome}","outcome_mitigation_ids":{ids}}}}}"#
    )
}

/// A retried duplicate only confirms local intent when the response carries
/// `code: duplicate_event` and its recorded result includes admitted
/// mitigation IDs. Refused, incomplete or wrongly coded outcomes fail.
#[test]
fn a_retried_ban_requires_a_recorded_admission_outcome() {
    let ids = format!(r#"["{MITIGATION_ID}"]"#);
    for outcome in ["mitigated", "extended", "covered", "dry_run"] {
        let own = http_response(409, &duplicate_event_body(outcome, &ids));
        let outcomes = vec![String::from("refused"), own.clone()];
        let run = run_typed("ban", "203.0.113.10", "", &outcomes, &[]);
        assert!(run.ok, "{outcome}: {}", run.log);
        assert_eq!(run.calls.len(), 2, "{outcome}");
        assert!(
            run.log.contains("INTENT_RECORDED (409, outcome="),
            "{outcome}: {}",
            run.log
        );
        assert!(!run.log.contains("SUCCESS"), "{outcome}");

        // A first-attempt duplicate is not a retry.
        let run = run_typed("ban", "203.0.113.10", "", std::slice::from_ref(&own), &[]);
        assert!(!run.ok, "{outcome}: a first-attempt 409 is not a retry");

        // Negative control: without the explicit duplicate_event code, a 409
        // with the same recorded outcome is not intent.
        let no_code = own.replace(r#""code":"duplicate_event","#, "");
        let outcomes = vec![String::from("refused"), no_code];
        let run = run_typed("ban", "203.0.113.10", "", &outcomes, &[]);
        assert!(
            !run.ok && !run.log.contains("INTENT_RECORDED"),
            "{outcome}: duplicate without code counted: {}",
            run.log
        );
        let wrong_code = own.replace(
            r#""code":"duplicate_event""#,
            r#""code":"conflict_ownership_changed""#,
        );
        let outcomes = vec![String::from("refused"), wrong_code];
        let run = run_typed("ban", "203.0.113.10", "", &outcomes, &[]);
        assert!(
            !run.ok && !run.log.contains("INTENT_RECORDED"),
            "{outcome}: wrong code counted: {}",
            run.log
        );
    }
    for outcome in [
        "not_recorded",
        "failed",
        "safelisted",
        "conflict",
        "no_playbook",
        "not_owned",
        "awaiting_corroboration",
        "guardrail_rejected",
    ] {
        let own = http_response(409, &duplicate_event_body(outcome, &ids));
        let outcomes = vec![String::from("refused"), own];
        let run = run_typed("ban", "203.0.113.10", "", &outcomes, &[]);
        assert!(!run.ok, "{outcome}: {}", run.log);
        assert!(
            run.log.contains("ERROR (409, code=duplicate_event"),
            "{outcome}: {}",
            run.log
        );
        assert!(
            !run.log.contains("INTENT_RECORDED"),
            "{outcome}: {}",
            run.log
        );
    }

    // A pause recorded the first attempt: final, with nothing to confirm.
    let paused = http_response(409, &duplicate_event_body("paused", "[]"));
    let outcomes = vec![String::from("refused"), paused.clone()];
    let run = run_typed("ban", "203.0.113.10", "", &outcomes, &[]);
    assert!(run.ok, "{}", run.log);
    assert!(run.log.contains("PAUSED (409)"), "{}", run.log);
    let run = run_typed(
        "ban",
        "203.0.113.10",
        "",
        std::slice::from_ref(&paused),
        &[],
    );
    assert!(!run.ok, "a first-attempt 409 is not a retry");

    // Negative control: paused requires code duplicate_event and no IDs.
    for (name, body) in [
        (
            "missing code",
            duplicate_event_body("paused", "[]").replace(r#""code":"duplicate_event","#, ""),
        ),
        (
            "wrong code",
            duplicate_event_body("paused", "[]").replace(
                r#""code":"duplicate_event""#,
                r#""code":"conflict_ownership_changed""#,
            ),
        ),
        ("non-empty IDs", duplicate_event_body("paused", &ids)),
    ] {
        let outcomes = vec![String::from("refused"), http_response(409, &body)];
        let run = run_typed("ban", "203.0.113.10", "", &outcomes, &[]);
        assert!(
            !run.ok && !run.log.contains("PAUSED"),
            "{name}: {}",
            run.log
        );
    }

    for body in [
        String::from(
            r#"{"code":"duplicate_event","error":"duplicate event from fastnetmon: EVENTID"}"#,
        ),
        duplicate_event_body("mitigated", "[]"),
    ] {
        let outcomes = vec![String::from("refused"), http_response(409, &body)];
        let run = run_typed("ban", "203.0.113.10", "", &outcomes, &[]);
        assert!(
            !run.ok,
            "an absent outcome or missing IDs do not prove intent: {}",
            run.log
        );
    }

    // Only a retried ban interprets duplicate_event; an unban's resend uses
    // its stored targets, so this response is a final error.
    let unban_outcomes = vec![
        String::from("refused"),
        http_response(409, &duplicate_event_body("mitigated", &ids)),
    ];
    let run = run_typed("unban", "203.0.113.10", "", &unban_outcomes, &[]);
    assert!(!run.ok, "{}", run.log);
    assert_eq!(run.calls.len(), 2, "{}", run.log);
    assert!(!run.log.contains("INTENT_RECORDED"), "{}", run.log);
}

#[test]
fn a_retried_ban_rejects_incomplete_or_failed_duplicate_responses() {
    let complete = format!(
        r#"{{"code":"duplicate_event","error":"duplicate event from fastnetmon: EVENTID","event_outcome":{{"outcome":"mitigated","outcome_mitigation_ids":["{MITIGATION_ID}"]}}}}"#
    );
    for (name, code, body) in [
        (
            "timed out before ID",
            "409:28",
            r#"{"code":"duplicate_event","error":"duplicate event from fastnetmon: EVENTID","event_outcome":{"outcome":"mitigated","outcome_mitigation_ids":[""#.to_string(),
        ),
        ("complete body but failed transport", "409:28", complete.clone()),
        ("wrong status", "503", complete.clone()),
        (
            "truncated JSON",
            "409",
            complete.trim_end_matches('}').to_string(),
        ),
        (
            "invalid UUID",
            "409",
            complete.replace(MITIGATION_ID, "not-a-uuid"),
        ),
        ("multiple documents", "409", format!("{complete} {complete}")),
        (
            "UUID with trailing newline",
            "409",
            complete.replace(MITIGATION_ID, &format!("{MITIGATION_ID}\\n")),
        ),
        ("null response", "409", "null".into()),
        ("array response", "409", format!("[{complete}]")),
        (
            "null outcome",
            "409",
            r#"{"code":"duplicate_event","error":"duplicate event from fastnetmon: EVENTID","event_outcome":null}"#.into(),
        ),
        (
            "string outcome",
            "409",
            r#"{"code":"duplicate_event","error":"duplicate event from fastnetmon: EVENTID","event_outcome":"mitigated"}"#.into(),
        ),
        (
            "null IDs",
            "409",
            complete.replace(&format!(r#"["{MITIGATION_ID}"]"#), "null"),
        ),
        (
            "string IDs",
            "409",
            complete.replace(&format!(r#"["{MITIGATION_ID}"]"#), &format!(r#""{MITIGATION_ID}""#)),
        ),
        (
            "numeric ID",
            "409",
            complete.replace(&format!(r#"["{MITIGATION_ID}"]"#), "[7]"),
        ),
        (
            "object IDs",
            "409",
            complete.replace(&format!(r#"["{MITIGATION_ID}"]"#), "{}"),
        ),
    ] {
        let response = format!("{code}|{body}");
        let outcomes = vec![String::from("refused"), response];
        let run = run_typed("ban", "203.0.113.10", "", &outcomes, &[]);
        assert!(!run.ok, "{name}: {}", run.log);
        assert!(!run.log.contains("INTENT_RECORDED"), "{name}: {}", run.log);
    }
}

#[test]
fn missing_jq_refuses_before_spending_the_detector_call() {
    let run = run_script(
        "ban",
        "203.0.113.10",
        "",
        &["202"],
        &[("TEST_WITHOUT_JQ", "1")],
    );
    assert!(!run.ok);
    assert!(run.calls.is_empty());
    assert!(run.log.contains("ERROR: jq is required"), "{}", run.log);
}

#[test]
fn outgoing_ban_maps_direction_and_both_rate_pairs() {
    let details = community_fixture("community-outgoing.txt");
    let run = run_script_args(
        "ban",
        "203.0.113.10",
        "outgoing",
        "200000",
        &details,
        &[&created("accepted")],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    let payload = run.calls[0].payload();
    assert_eq!(payload["direction"], "outgoing");
    assert_eq!(payload["pps"], 300, "{payload}");
    assert_eq!(payload["bps"], 999_999, "{payload}");
    assert_eq!(payload["outgoing_pps"], 200_000, "{payload}");
    assert_eq!(payload["outgoing_bps"], 100_000_000, "{payload}");
    assert_eq!(payload["vector"], "udp_flood");
}

#[test]
fn outgoing_ban_never_uses_dollar3_as_incoming_pps() {
    let details = "Attack protocol: udp\n\
                   Total outgoing traffic: 100 mbps\n\
                   Total outgoing pps: 200000 packets per second\n";
    let run = run_script_args(
        "ban",
        "203.0.113.10",
        "outgoing",
        "200000",
        details,
        &[&created("accepted")],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    let payload = run.calls[0].payload();
    assert!(payload.get("pps").is_none(), "{payload}");
    assert!(payload.get("bps").is_none(), "{payload}");
    assert_eq!(payload["outgoing_pps"], 200_000, "{payload}");
    assert_eq!(payload["outgoing_bps"], 100_000_000, "{payload}");
}

#[test]
fn zero_incoming_rates_send_zero_bps_only_when_both_are_zero() {
    let details = community_fixture("community-outgoing-zero-incoming.txt");
    let run = run_script_args(
        "ban",
        "203.0.113.10",
        "outgoing",
        "200000",
        &details,
        &[&created("accepted")],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    let payload = run.calls[0].payload();
    assert_eq!(payload["pps"], 0, "{payload}");
    assert_eq!(payload["bps"], 0, "{payload}");
    assert_eq!(payload["outgoing_pps"], 200_000, "{payload}");
    assert_eq!(payload["outgoing_bps"], 100_000_000, "{payload}");

    // A zero Mbit/s line with nonzero traffic stays the truncated upper bound.
    let details = "Attack protocol: udp\n\
                   Total incoming traffic: 2 mbps\n\
                   Total outgoing traffic: 100 mbps\n\
                   Total incoming pps: 0 packets per second\n\
                   Total outgoing pps: 200000 packets per second\n";
    let run = run_script_args(
        "ban",
        "203.0.113.10",
        "outgoing",
        "200000",
        details,
        &[&created("accepted")],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    let payload = run.calls[0].payload();
    assert_eq!(payload["pps"], 0, "{payload}");
    assert_eq!(payload["bps"], 2_999_999, "{payload}");
}

#[test]
fn incoming_ban_prefers_total_rates_and_falls_back_to_dollar3() {
    let details = community_fixture("community-syn-flood.txt");
    let run = run_script_args(
        "ban",
        "203.0.113.10",
        "incoming",
        "250000",
        &details,
        &[&created("accepted")],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    let payload = run.calls[0].payload();
    assert_eq!(payload["direction"], "incoming");
    assert_eq!(payload["pps"], 900_000, "{payload}");
    assert_eq!(payload["bps"], 460_999_999, "{payload}");
    assert_eq!(payload["outgoing_pps"], 0, "{payload}");
    assert_eq!(payload["outgoing_bps"], 0, "{payload}");

    let minimal = "Attack protocol: udp\nTotal incoming traffic: 2 mbps\n";
    let run = run_script_args(
        "ban",
        "203.0.113.10",
        "incoming",
        "250000",
        minimal,
        &[&created("accepted")],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    let payload = run.calls[0].payload();
    assert_eq!(payload["pps"], 250_000, "{payload}");
    assert_eq!(payload["bps"], 2_999_999, "{payload}");
    assert!(payload.get("outgoing_pps").is_none(), "{payload}");
    assert!(payload.get("outgoing_bps").is_none(), "{payload}");
}

#[test]
fn outgoing_reply_flood_keeps_both_rates_high() {
    let details = community_fixture("community-outgoing-mixed.txt");
    let run = run_script_args(
        "ban",
        "203.0.113.10",
        "outgoing",
        "200000",
        &details,
        &[&created("accepted")],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    let payload = run.calls[0].payload();
    assert_eq!(payload["direction"], "outgoing");
    assert_eq!(payload["vector"], "syn_flood");
    assert_eq!(payload["pps"], 200_000, "{payload}");
    assert_eq!(payload["outgoing_pps"], 200_000, "{payload}");
    assert_eq!(payload["bps"], 460_999_999, "{payload}");
    assert_eq!(payload["outgoing_bps"], 461_000_000, "{payload}");
}

#[test]
fn unban_sends_direction_and_outgoing_never_sends_dollar3_as_pps() {
    let run = run_script_args(
        "unban",
        "203.0.113.10",
        "outgoing",
        "200000",
        "",
        &[&created("withdrawn")],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    let payload = run.calls[0].payload();
    assert_eq!(payload["direction"], "outgoing");
    assert!(payload.get("pps").is_none(), "{payload}");

    let run = run_script_args(
        "unban",
        "203.0.113.10",
        "incoming",
        "250000",
        "",
        &[&created("withdrawn")],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    let payload = run.calls[0].payload();
    assert_eq!(payload["direction"], "incoming");
    assert_eq!(payload["pps"], 250_000, "{payload}");
}

#[test]
fn outgoing_only_202_is_recorded_without_retry() {
    let details = community_fixture("community-outgoing.txt");
    let body = r#"{"status":"outgoing_only","mitigation_id":null,"mitigation_ids":[],"reason":"incoming 300 pps, 999999 bps; outgoing 200000 pps, 100000000 bps"}"#;
    let outcome = format!("202|{body}");
    let run = run_script_args(
        "ban",
        "203.0.113.10",
        "outgoing",
        "200000",
        &details,
        &[&outcome],
        &[],
    );
    assert!(run.ok, "{}", run.log);
    assert_eq!(run.calls.len(), 1, "{}", run.log);
    assert!(
        run.log
            .contains("NO_MITIGATION (202, status=outgoing_only)"),
        "{}",
        run.log
    );
    assert!(!run.log.contains("SUCCESS"), "{}", run.log);
}

/// The script's outgoing reports are stored as outgoing_only on the controller
/// with no rule, including an all-zero incoming report and a resend, while a
/// separate outgoing report whose incoming pps answers the outgoing flood still
/// creates a mitigation.
#[tokio::test]
async fn script_outgoing_report_skips_building_while_reply_flood_keeps_rule() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use prefixd::AppState;
    use prefixd::bgp::MockAnnouncer;
    use prefixd::config::{Customer, Inventory, OperationMode, Playbooks, Settings};
    use prefixd::db::{MockRepository, RepositoryTrait};
    use std::sync::Arc;
    use tower::ServiceExt;

    let configs = Path::new(env!("CARGO_MANIFEST_DIR")).join("configs");
    let mut settings = Settings::load(configs.join("prefixd.yaml")).unwrap();
    settings.mode = OperationMode::DryRun;
    settings.bgp.mode = prefixd::config::BgpMode::Mock;
    settings.http.auth.mode = prefixd::config::AuthMode::Credentials;
    let repo = Arc::new(MockRepository::new());
    let token = repo.mint_token_for_test(
        "fnm",
        prefixd::domain::TokenScope::Ingest,
        Some("fastnetmon"),
    );
    let state = AppState::new(
        settings,
        Inventory::new(vec![Customer {
            customer_id: "test".into(),
            name: "Test customer".into(),
            prefixes: vec!["203.0.113.0/24".into()],
            services: vec![],
        }]),
        Playbooks::load(configs.join("playbooks.yaml")).unwrap(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = prefixd::api::create_test_router(state);
    let post = |payload: serde_json::Value| {
        let app = app.clone();
        let token = token.clone();
        async move {
            let response = app
                .oneshot(
                    Request::post("/v1/events")
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            )
        }
    };
    let outgoing = community_fixture("community-outgoing.txt");
    let report = run_script_args(
        "ban",
        "203.0.113.10",
        "outgoing",
        "200000",
        &outgoing,
        &["202"],
        &[],
    );
    let payload = report.calls[0].payload();
    let counter = &prefixd::observability::metrics::OUTGOING_ONLY;
    let before = counter.get();
    for attempt in ["first", "resend"] {
        let (status, body) = post(payload.clone()).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{attempt}: {body}");
        assert_eq!(body["status"], "outgoing_only", "{attempt}: {body}");
        assert!(body["mitigation_id"].is_null(), "{attempt}: {body}");
        assert_eq!(
            body["mitigation_ids"],
            serde_json::json!([]),
            "{attempt}: {body}"
        );
    }
    assert_eq!(repo.count_active_global().await.unwrap(), 0);

    assert_eq!(counter.get(), before + 1.0);
    let zero = run_script_args(
        "ban",
        "203.0.113.10",
        "outgoing",
        "200000",
        &community_fixture("community-outgoing-zero-incoming.txt"),
        &["202"],
        &[],
    );
    let zero_payload = zero.calls[0].payload();
    assert_eq!(zero_payload["pps"], 0, "{zero_payload}");
    assert_eq!(zero_payload["bps"], 0, "{zero_payload}");
    for attempt in ["first", "resend"] {
        let (status, body) = post(zero_payload.clone()).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{attempt}: {body}");
        assert_eq!(body["status"], "outgoing_only", "{attempt}: {body}");
        assert_eq!(
            body["reason"], "incoming 0 pps, 0 bps; outgoing 200000 pps, 100000000 bps",
            "{attempt}: {body}"
        );
        assert!(body["mitigation_id"].is_null(), "{attempt}: {body}");
        assert_eq!(
            body["mitigation_ids"],
            serde_json::json!([]),
            "{attempt}: {body}"
        );
    }
    assert_eq!(repo.count_active_global().await.unwrap(), 0);
    assert_eq!(counter.get(), before + 2.0);
    let mixed = community_fixture("community-outgoing-mixed.txt");
    let reply = run_script_args(
        "ban",
        "203.0.113.10",
        "outgoing",
        "200000",
        &mixed,
        &["202"],
        &[],
    );
    let (status, body) = post(reply.calls[0].payload()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert!(body["mitigation_id"].is_string(), "{body}");
    assert_eq!(repo.count_active_global().await.unwrap(), 1);

    // What FastNetMon Community 1.2.10 itself said about a flood that a customer
    // address sent: `fastnetmon-probe.sh OUT_DIR outgoing`. The other outgoing
    // files here are made by hand.
    let calls = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("lab/interop/fixtures/fastnetmon/probe-1.2.10-outgoing/calls");
    let recorded = |name: &str| fs::read_to_string(calls.join(name)).unwrap();
    let args = recorded("01-203.0.113.70-ban.args");
    let stdin = recorded("01-203.0.113.70-ban.stdin");
    let sent = |bps, pps| (Some(bps), Some(pps));
    for (direction, rates) in [
        ("outgoing", sent(14_000_000, 3625)),
        ("incoming", (None, None)),
    ] {
        let args = args.replace("outgoing", direction);
        let args: Vec<_> = args.lines().collect();
        let [ip, given, power, action] = args[..] else {
            panic!("four arguments, not {args:?}");
        };
        assert_eq!((given, action), (direction, "ban"));
        let stdin = stdin.replace("direction: outgoing", &format!("direction: {direction}"));
        let run = run_script_args(action, ip, given, power, &stdin, &["202"], &[]);
        let payload = run.calls[0].payload();
        let (_, body) = post(payload.clone()).await;
        let row = repo
            .find_ban_event_by_external_id("fastnetmon", payload["event_id"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((row.sent_bps, row.sent_pps), rates, "{direction}: {body}");
        assert_eq!(row.vector, "udp_flood", "{direction}");
        assert_eq!(row.customer_id.as_deref(), Some("test"), "{direction}");
        let skipped = body["status"] == "outgoing_only";
        assert_eq!(skipped, direction == "outgoing", "{body}");
    }
}

/// The script's ban and unban payloads pair on a controller: the unban, sent
/// with FastNetMon's zero-padded spelling, withdraws what the ban created.
#[tokio::test]
async fn script_ban_and_unban_pair_on_the_controller() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use prefixd::AppState;
    use prefixd::bgp::MockAnnouncer;
    use prefixd::config::{Customer, Inventory, OperationMode, Playbooks, Settings};
    use prefixd::db::{MockRepository, RepositoryTrait};
    use std::sync::Arc;
    use tower::ServiceExt;

    let configs = Path::new(env!("CARGO_MANIFEST_DIR")).join("configs");
    let mut settings = Settings::load(configs.join("prefixd.yaml")).unwrap();
    settings.mode = OperationMode::DryRun;
    settings.bgp.mode = prefixd::config::BgpMode::Mock;
    settings.http.auth.mode = prefixd::config::AuthMode::Credentials;
    let repo = Arc::new(MockRepository::new());
    let token = repo.mint_token_for_test(
        "fnm",
        prefixd::domain::TokenScope::Ingest,
        Some("fastnetmon"),
    );
    let state = AppState::new(
        settings,
        Inventory::new(vec![Customer {
            customer_id: "test".into(),
            name: "Test customer".into(),
            prefixes: vec!["2001:db8::/32".into()],
            services: vec![],
        }]),
        Playbooks::load(configs.join("playbooks.yaml")).unwrap(),
        repo.clone(),
        Arc::new(MockAnnouncer::new()),
        ".".into(),
    )
    .unwrap();
    let app = prefixd::api::create_test_router(state);
    let victim = "2001:0db8:0113::0010";
    let post = |payload: serde_json::Value| {
        let app = app.clone();
        let token = token.clone();
        async move {
            let response = app
                .oneshot(
                    Request::post("/v1/events")
                        .header("content-type", "application/json")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            )
        }
    };
    let ban = run_script("ban", victim, "Attack protocol: udp", &["202"], &[]);
    let (status, banned) = post(ban.calls[0].payload()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{banned}");
    assert!(banned["mitigation_id"].is_string(), "{banned}");
    // Lose the first answer *after* withdrawal. A resend should get the
    // stored targets back, not a duplicate ban or an empty victim lookup.
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = attempts.clone();
    let app = app.layer(axum::middleware::map_response(
        move |mut response: axum::response::Response| {
            let first = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            async move {
                assert_eq!(response.status(), StatusCode::ACCEPTED);
                if first {
                    *response.status_mut() = StatusCode::GATEWAY_TIMEOUT;
                    *response.body_mut() = Body::empty();
                    response.headers_mut().remove("content-length");
                }
                response
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let run = tokio::task::spawn_blocking(move || {
        run_script(
            "unban",
            victim,
            "",
            &[],
            &[
                ("TEST_REAL_CURL", "1"),
                ("PREFIXD_API", &api),
                ("PREFIXD_TOKEN", &token),
            ],
        )
    })
    .await
    .unwrap();
    server.abort();
    assert!(run.ok && run.log.contains("http=504"), "{}", run.log);
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(
        run.log.contains("SUCCESS (202, status=withdrawn)"),
        "{}",
        run.log
    );
    let (_, body) = run.log.lines().last().unwrap().split_once("): ").unwrap();
    let withdrawn: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(
        withdrawn["mitigation_ids"],
        serde_json::json!([banned["mitigation_id"]])
    );
    assert_eq!(repo.count_active_global().await.unwrap(), 0);
}

/// curl reads a zero timeout as no limit, so a zero connect or total timeout
/// is refused before any request; a zero retry delay is fine.
#[test]
fn a_zero_timeout_is_refused_but_a_zero_delay_is_not() {
    for setting in ["EVENT_CONNECT_TIMEOUT_SECONDS", "EVENT_MAX_TIME_SECONDS"] {
        let run = run_script("ban", "203.0.113.10", "", &["202"], &[(setting, "0")]);
        assert!(!run.ok, "{setting}");
        assert!(run.calls.is_empty(), "{setting} sent a request");
        assert!(
            run.log
                .contains(&format!("ERROR: {setting} must be at least 1")),
            "{}",
            run.log
        );
    }
    let outcomes = vec![typed_error(503, "storage_unavailable"), created("accepted")];
    let run = run_typed(
        "ban",
        "203.0.113.10",
        "",
        &outcomes,
        &[("EVENT_POST_DELAY_SECONDS", "0")],
    );
    assert!(run.ok, "{}", run.log);
    assert_eq!(run.calls.len(), 2);
}

/// The script has no default endpoint: without `PREFIXD_API` it stops before
/// any request and says what to set, rather than posting to a guessed one.
#[test]
fn a_missing_endpoint_sends_nothing() {
    let run = run_script("ban", "203.0.113.10", "", &["202"], &[("PREFIXD_API", "")]);
    assert!(!run.ok);
    assert!(run.calls.is_empty(), "sent a request without an endpoint");
    assert!(
        run.log.contains("ERROR: PREFIXD_API is not set"),
        "{}",
        run.log
    );
}

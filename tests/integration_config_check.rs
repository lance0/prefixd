#![forbid(unsafe_code)]

//! `prefixd --check` runs startup's configuration validation without a
//! database or speaker. These tests run the real binary: there is no
//! PostgreSQL and no `DATABASE_URL`, so a successful run also proves the check
//! connects to nothing.

use std::path::Path;
use std::process::{Command, Output};

/// The shipped configuration this build can run: rustbgpd, or GoBGP when the
/// rustbgpd backend is compiled out.
const SHIPPED: &str = if cfg!(feature = "bgp-rustbgpd") {
    include_str!("../configs/prefixd.yaml")
} else {
    include_str!("../configs/prefixd-gobgp.yaml")
};

/// A configuration with one error in each of three sections and one unknown
/// key. Every required section is present, so parsing succeeds.
const INVALID: &str = "\
pop: iad1
mode: dry-run
http:
  listen: \"127.0.0.1:8080\"
  auth:
    mode: none
bgp:
  backend: mock
  local_asn: 65010
  router_id: 192.0.2.1
guardrails:
  max_port: 3
quotas:
  max_active_prefix_per_customer: 0
timers: {}
observability:
  log_level: info
blackhole:
  lease_seconds: 2
amplification:
  reflector_ports:
    - {port: 53, name: dns}
    - {port: 53, name: dns-again}
storage:
  connection_string: postgres://prefixd:secret@192.0.2.99:5432/prefixd
";

/// A configuration that loads and passes every cross-check, with one unknown
/// key and no database, so startup reaches its warning and database gate.
const STARTUP: &str = "\
pop: iad1
mode: dry-run
http:
  listen: \"127.0.0.1:8080\"
  auth:
    mode: none
bgp:
  backend: mock
  local_asn: 65010
  router_id: 192.0.2.1
guardrails:
  require_ttl: true
  max_port: 3
quotas:
  max_active_per_customer: 20
timers: {}
observability:
  log_format: pretty
  log_level: info
storage:
  connection_string: \"\"
";

fn write_directory(directory: &Path, prefixd: &str) {
    std::fs::write(directory.join("prefixd.yaml"), prefixd).unwrap();
    std::fs::write(
        directory.join("inventory.yaml"),
        include_str!("../configs/inventory.yaml"),
    )
    .unwrap();
    std::fs::write(
        directory.join("playbooks.yaml"),
        include_str!("../configs/playbooks.yaml"),
    )
    .unwrap();
    std::fs::write(
        directory.join("correlation.yaml"),
        include_str!("../configs/correlation.yaml"),
    )
    .unwrap();
}

fn check(directory: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_prefixd"))
        .arg("--check")
        .arg("--config")
        .arg(directory)
        .env_remove("DATABASE_URL")
        .env_remove("PREFIXD_API_TOKEN")
        .output()
        .unwrap()
}

#[test]
fn protection_warnings_are_offline_and_do_not_block_startup() {
    let dir = tempfile::tempdir().unwrap();
    write_directory(dir.path(), SHIPPED);
    for (inventory, expected) in [
        ("customers: []", "inventory is empty"),
        (
            "customers: [{customer_id: test, name: Test, prefixes: [10.0.1.0/24]}]",
            "safelist covers all addresses of 1 customer",
        ),
        (
            "customers: [{customer_id: test, name: Test, prefixes: [203.0.113.0/24]}]",
            "",
        ),
    ] {
        std::fs::write(dir.path().join("inventory.yaml"), inventory).unwrap();
        let output = check(dir.path());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        let warning = stderr.lines().find(|line| {
            line.contains("inventory is empty") || line.contains("safelist covers all")
        });
        assert_eq!(warning.is_some(), !expected.is_empty(), "{stderr}");
        assert!(stderr.contains(expected), "{stderr}");
    }
}

#[test]
fn leading_zero_ipv6_safelist_length_blocks_check_and_startup() {
    const MESSAGE: &str = "safelist.prefixes: IPv6 prefix length must not have a leading zero";
    let dir = tempfile::tempdir().unwrap();
    let bad = SHIPPED.replacen("192.168.0.0/16", "2001:db8::/032", 1);
    write_directory(dir.path(), &bad);
    let output = check(dir.path());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains(MESSAGE), "{stderr}");

    // Startup runs the same validation before it opens the database.
    let startup = tempfile::tempdir().unwrap();
    write_directory(
        startup.path(),
        &format!("{STARTUP}safelist:\n  prefixes:\n    - \"2001:db8::/032\"\n"),
    );
    let output = Command::new(env!("CARGO_BIN_EXE_prefixd"))
        .arg("--config")
        .arg(startup.path())
        .env_remove("DATABASE_URL")
        .env_remove("PREFIXD_API_TOKEN")
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains(MESSAGE), "{stderr}");
    assert!(!stderr.contains("set DATABASE_URL"), "{stderr}");

    // Spellings PostgreSQL accepts stay valid, including an IPv4 length with a
    // leading zero.
    let accepted = SHIPPED.replacen("10.0.0.0/8", "10.1.2.0/08", 1);
    write_directory(dir.path(), &accepted);
    let output = check(dir.path());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stderr}");
}

#[test]
fn flowspec_ttl_check_uses_admission_limits() {
    let dir = tempfile::tempdir().unwrap();
    let books = "playbooks:
  - name: reflectors
    mode: enforce
    match: {vector: udp_amplification}
    steps:
      - ttl_seconds: 120
        rules:
          - match: {src_ports: from_event}
            action: discard
";
    for (config, key, limit) in [
        (
            SHIPPED.replace("max_ttl_seconds: 1800", "max_ttl_seconds: 110"),
            "timers.max_ttl_seconds",
            110,
        ),
        (
            SHIPPED.replace("min_ttl_seconds: 30", "min_ttl_seconds: 150"),
            "timers.min_ttl_seconds",
            150,
        ),
        (
            SHIPPED.replace("guardrails:", "guardrails:\n  max_lifetime_seconds: 100"),
            "guardrails.max_lifetime_seconds",
            100,
        ),
    ] {
        write_directory(dir.path(), &config);
        for observe in [false, true] {
            std::fs::write(
                dir.path().join("playbooks.yaml"),
                books.replace("enforce", if observe { "observe" } else { "enforce" }),
            )
            .unwrap();
            let output = check(dir.path());
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.success(), observe, "{stderr}");
            assert!(
                stderr.lines().any(|line| line.contains("reflectors")
                    && line.contains("ttl_seconds 120 ")
                    && line.contains(key)
                    && line.contains(&limit.to_string())),
                "{stderr}"
            );
        }
    }
}

/// Only the first step runs, so files kept from older releases may hold any
/// TTL the schema allows in a later one.
#[test]
fn flowspec_ttl_check_ignores_steps_that_never_run() {
    let dir = tempfile::tempdir().unwrap();
    write_directory(dir.path(), SHIPPED);
    let write = |first: u32, second: u32| {
        std::fs::write(
            dir.path().join("playbooks.yaml"),
            format!(
                "playbooks: [{{name: escalating, match: {{vector: udp_flood}}, steps: [\
                 {{action: police, rate_bps: 5000000, ttl_seconds: {first}}}, \
                 {{action: discard, ttl_seconds: {second}}}]}}]"
            ),
        )
        .unwrap();
        let output = check(dir.path());
        (
            output.status.success(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    for second in [1, 3600] {
        let (passed, stderr) = write(120, second);
        assert!(passed, "{stderr}");
        assert!(stderr.contains("only the first step runs"), "{stderr}");
        assert!(!stderr.contains("ttl_seconds"), "{stderr}");
    }
    let (passed, stderr) = write(3600, 120);
    assert!(!passed, "{stderr}");
    assert!(stderr.contains("timers.max_ttl_seconds 1800"), "{stderr}");
}

/// The controller no longer reads the shared-token variable. When it is still
/// set, `--check` and startup warn by name, neither refuses, and neither prints
/// the value.
#[test]
fn the_removed_token_variable_warns_without_its_value() {
    const SECRET: &str = "prefixd_removedvariablecanaryAAAAAAAAAAAAAAAAAAAAAA";
    // The shipped file passes the check; the startup file has no database URL,
    // so startup stops at the database gate without connecting.
    let shipped = tempfile::tempdir().unwrap();
    write_directory(shipped.path(), SHIPPED);
    let startup = tempfile::tempdir().unwrap();
    write_directory(startup.path(), STARTUP);
    let run = |check: bool, set: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_prefixd"));
        if check {
            command.arg("--check");
        }
        command
            .arg("--config")
            .arg(if check {
                shipped.path()
            } else {
                startup.path()
            })
            .env_remove("DATABASE_URL")
            .env_remove("PREFIXD_API_TOKEN")
            .env("PREFIXD_TOKEN", SECRET);
        if set {
            command.env("PREFIXD_API_TOKEN", SECRET);
        }
        let output = command.output().unwrap();
        (
            output.status.success(),
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let (ok, stdout, stderr) = run(true, true);
    assert!(ok, "a stale variable must not fail the check: {stderr}");
    assert!(
        stderr.contains("PREFIXD_API_TOKEN is set but no longer read"),
        "{stderr}"
    );
    assert!(!stdout.contains(SECRET) && !stderr.contains(SECRET));
    // Startup warns, then stops only at the database gate.
    let (ok, stdout, stderr) = run(false, true);
    assert!(!ok);
    assert!(
        stdout.contains("the shared bearer token was removed")
            && stdout.contains("PREFIXD_API_TOKEN"),
        "{stdout}"
    );
    assert!(
        stderr.contains("set DATABASE_URL or storage.connection_string"),
        "{stderr}"
    );
    assert!(!stdout.contains(SECRET) && !stderr.contains(SECRET));
    // Control: without the variable, neither warns.
    let (ok, stdout, stderr) = run(true, false);
    assert!(ok && !stderr.contains("no longer read"), "{stdout}{stderr}");
    let (_, stdout, _) = run(false, false);
    assert!(
        !stdout.contains("shared bearer token was removed"),
        "{stdout}"
    );
}

fn stderr_lines(output: &Output) -> Vec<String> {
    String::from_utf8(output.stderr.clone())
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

/// Startup warns about an unknown key with its full path and keeps going: it
/// reaches the database gate, so the key did not stop the load.
#[test]
fn startup_warns_about_an_unknown_key_instead_of_refusing() {
    let directory = tempfile::tempdir().unwrap();
    write_directory(directory.path(), STARTUP);
    let output = Command::new(env!("CARGO_BIN_EXE_prefixd"))
        .arg("--config")
        .arg(directory.path())
        .env_remove("DATABASE_URL")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    let stderr = String::from_utf8(output.stderr.clone()).unwrap();
    assert!(!output.status.success());
    // tracing writes its layers to stdout; the warning is logged, not printed
    // as `--check` prints it.
    // The warning is structured: the file and key are fields, so log
    // pipelines can match them.
    assert!(
        stdout.contains("unknown configuration key ignored"),
        "{stdout}"
    );
    assert!(stdout.contains("guardrails.max_port"), "{stdout}");
    assert!(
        stdout.contains(&directory.path().join("prefixd.yaml").display().to_string()),
        "{stdout}"
    );
    assert!(
        stderr.contains("set DATABASE_URL or storage.connection_string"),
        "{stderr}"
    );
    assert!(!stderr.contains("failed to load"), "{stderr}");
}

#[test]
fn obsolete_profiles_warn_once_at_startup_and_check_without_echoing_values() {
    let directory = tempfile::tempdir().unwrap();
    let inventory = r#"customers:
  - {customer_id: first, name: A, prefixes: [203.0.113.0/24], policy_profile: strict}
  - {customer_id: second, name: B, prefixes: [], policy_profile: normal}
  - {customer_id: third, name: C, prefixes: [], policy_profile: relaxed}
  - {customer_id: fourth, name: D, prefixes: [], policy_profile: secret-canary}
  - {customer_id: fifth, name: E, prefixes: [], policy_profile: null}
"#;
    for checking in [true, false] {
        write_directory(directory.path(), if checking { SHIPPED } else { STARTUP });
        std::fs::write(directory.path().join("inventory.yaml"), inventory).unwrap();
        let output = if checking {
            check(directory.path())
        } else {
            Command::new(env!("CARGO_BIN_EXE_prefixd"))
                .arg("--config")
                .arg(directory.path())
                .env_remove("DATABASE_URL")
                .output()
                .unwrap()
        };
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.success(), checking, "{stdout}\n{stderr}");
        if checking {
            assert!(stdout.contains("0 unknown key(s) ignored"), "{stdout}");
        } else {
            assert!(stderr.contains("set DATABASE_URL"), "{stderr}");
        }
        let logs = format!("{stdout}\n{stderr}");
        assert_eq!(logs.matches("policy_profile").count(), 1, "{logs}");
        let warning = logs.lines().find(|l| l.contains("policy_profile")).unwrap();
        for part in ["first", "second", "third", "and 2 more", "Delete"] {
            assert!(warning.contains(part), "{warning}");
        }
        assert!(!warning.contains("fourth"));
        assert!(!logs.contains("secret-canary"));
    }
}

/// Startup warns about an unknown inventory key with its full path and keeps
/// loading, reaching the database gate instead of refusing the file.
#[test]
fn startup_warns_about_an_unknown_inventory_key_instead_of_refusing() {
    const CANARY: &str = "hunter2-inventory-canary";
    let directory = tempfile::tempdir().unwrap();
    write_directory(directory.path(), STARTUP);
    let inventory = format!(
        "customers:\n  - customer_id: acme\n    name: ACME\n    prefixes: [203.0.113.0/24]\n    services:\n      - service_id: dns\n        name: DNS\n        allowed_port: {CANARY}\n"
    );
    std::fs::write(directory.path().join("inventory.yaml"), inventory).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_prefixd"))
        .arg("--config")
        .arg(directory.path())
        .env_remove("DATABASE_URL")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    let stderr = String::from_utf8(output.stderr.clone()).unwrap();
    assert!(!output.status.success());
    assert!(
        stdout.contains("unknown configuration key ignored"),
        "{stdout}"
    );
    assert!(
        stdout.contains("customers[0].services[0].allowed_port"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            &directory
                .path()
                .join("inventory.yaml")
                .display()
                .to_string()
        ),
        "{stdout}"
    );
    assert!(!stdout.contains(CANARY) && !stderr.contains(CANARY));
    assert!(
        stderr.contains("set DATABASE_URL or storage.connection_string"),
        "{stderr}"
    );
    assert!(!stderr.contains("failed to load"), "{stderr}");
}

/// The shipped configuration is accepted, the check names what it validated
/// and what it cannot check without a speaker, and nothing is printed as an
/// error.
#[test]
fn check_accepts_the_shipped_configuration_and_names_skipped_checks() {
    let directory = tempfile::tempdir().unwrap();
    write_directory(directory.path(), SHIPPED);
    let output = check(directory.path());
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    let stderr = String::from_utf8(output.stderr.clone()).unwrap();
    assert!(output.status.success(), "{stderr}");
    assert!(stdout.contains("configuration OK"), "{stdout}");
    for file in [
        "prefixd.yaml",
        "correlation.yaml",
        "inventory.yaml",
        "playbooks.yaml",
    ] {
        assert!(stdout.contains(file), "{stdout}");
    }
    assert!(stdout.contains("skipped: playbook checks"), "{stdout}");
    assert_eq!(stderr.trim_end(), icmp_warning(directory.path()));
    let ages = "on, maximum age 21600 s for police and 3600 s for discard";
    let sources = |stdout: &str| -> Vec<String> {
        let lines = stdout
            .lines()
            .filter(|line| line.starts_with("open attacks: "));
        lines.map(Into::into).collect()
    };
    assert_eq!(
        sources(&stdout),
        [
            format!("open attacks: alertmanager: {ages}"),
            format!("open attacks: fastnetmon: {ages}"),
        ]
    );
    // An installation from before the setting: off, and named.
    let path = directory.path().join("correlation.yaml");
    let older = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, older.replace("    reports_end: true\n", "")).unwrap();
    let output = check(directory.path());
    assert!(output.status.success());
    let off = "off; it has no reports_end key, see the upgrade guide";
    assert_eq!(
        sources(&String::from_utf8(output.stdout).unwrap()),
        [
            format!("open attacks: alertmanager: {off}"),
            format!("open attacks: fastnetmon: {off}"),
        ]
    );
    // No `oidc` block, so nothing mentions single sign-on.
    assert_eq!(sso_words(&stdout), Vec::<String>::new(), "{stdout}");
}

/// The one warning the shipped playbooks give: ICMP is discarded at any size.
fn icmp_warning(directory: &Path) -> String {
    format!(
        "{}: discard playbook \"icmp_flood_discard\" matches icmp_flood events of any size from every source; set match.min_pps or match.min_bps to add a floor",
        directory.join("playbooks.yaml").display()
    )
}

/// Whole words that name single sign-on, in lowercase.
fn sso_words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .map(str::to_ascii_lowercase)
        .filter(|word| ["oidc", "sso", "openid"].contains(&word.as_str()))
        .collect()
}

/// The control for the check above: with an `oidc` block whose secret is
/// missing, the check names the block, so the word scan can see it.
#[test]
fn check_names_an_oidc_block_only_when_one_is_configured() {
    const BLOCK: &str = "    mode: credentials
    oidc:
      issuer: https://sso.example.org/realms/network
      client_id: prefixd
      client_secret_env: PREFIXD_CHECK_UNSET_OIDC_SECRET
      redirect_uri: https://prefixd.example.org/v1/auth/oidc/callback
      role_claim: groups
      role_mappings:
        admins: admin
";
    let directory = tempfile::tempdir().unwrap();
    let document = SHIPPED.replacen("    mode: credentials\n", BLOCK, 1);
    assert_ne!(document, SHIPPED, "precondition: the block was added");
    write_directory(directory.path(), &document);
    let output = check(directory.path());
    let stderr = String::from_utf8(output.stderr.clone()).unwrap();
    assert!(!output.status.success(), "{stderr}");
    assert!(!sso_words(&stderr).is_empty(), "{stderr}");
}

/// An unknown inventory key is reported by `--check` with its full path by
/// position, without the value, and does not fail the check.
#[test]
fn check_warns_about_an_unknown_inventory_key_and_exits_zero() {
    const CANARY: &str = "hunter2-inventory-canary";
    let directory = tempfile::tempdir().unwrap();
    write_directory(directory.path(), SHIPPED);
    let inventory = format!(
        "customers:\n  - customer_id: acme\n    name: ACME\n    prefixes: [203.0.113.0/24]\n    services:\n      - service_id: dns\n        name: DNS\n        allowed_port: {CANARY}\n"
    );
    std::fs::write(directory.path().join("inventory.yaml"), inventory).unwrap();
    let output = check(directory.path());
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    let stderr = String::from_utf8(output.stderr.clone()).unwrap();
    assert!(output.status.success(), "{stderr}");
    let expected = format!(
        "{}: unknown key `customers[0].services[0].allowed_port`; ignored",
        directory.path().join("inventory.yaml").display()
    );
    assert!(stderr.lines().any(|line| line == expected), "{stderr}");
    assert!(!stderr.contains(CANARY));
    assert!(stdout.contains("1 unknown key(s) ignored"), "{stdout}");
}

/// A warning about an ignored key does not fail the check.
#[test]
fn check_warns_about_an_unknown_key_and_exits_zero() {
    let directory = tempfile::tempdir().unwrap();
    let document = SHIPPED.replace("require_ttl: true", "require_ttl: true\n  max_port: 3");
    write_directory(directory.path(), &document);
    let output = check(directory.path());
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    assert!(output.status.success(), "{stdout}");
    assert_eq!(
        stderr_lines(&output),
        vec![
            format!(
                "{}: unknown key `guardrails.max_port`; ignored",
                directory.path().join("prefixd.yaml").display()
            ),
            icmp_warning(directory.path()),
        ]
    );
    assert!(stdout.contains("1 unknown key(s) ignored"), "{stdout}");
}

/// Every error is printed, one per line, each naming its file, and the exit
/// code is 1. The messages are the ones the documentation lists.
#[test]
fn check_reports_every_error_one_per_line() {
    let directory = tempfile::tempdir().unwrap();
    write_directory(directory.path(), INVALID);
    let output = check(directory.path());
    let prefix = format!(
        "failed to load {}",
        directory.path().join("prefixd.yaml").display()
    );
    assert_eq!(output.status.code(), Some(1));
    let lines = stderr_lines(&output);
    assert_eq!(lines.len(), 5, "{lines:?}");
    for reason in [
        "quotas.max_active_prefix_per_customer must be nonzero",
        "configuration error: blackhole.lease_seconds must be 5..=3600, got 2",
        "configuration error: amplification.reflector_ports: port 53 is listed twice",
    ] {
        let expected = format!("{prefix}: {reason}");
        assert!(lines.contains(&expected), "{lines:?}");
    }
    assert!(
        lines.contains(&format!(
            "{}: unknown key `guardrails.max_port`; ignored",
            directory.path().join("prefixd.yaml").display()
        )),
        "{lines:?}"
    );
    assert!(String::from_utf8_lossy(&output.stdout).is_empty());
}

#[test]
fn startup_and_check_use_only_the_effective_correlation_environment() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let document = format!(
        "{SHIPPED}
correlation:
  webhook_adapters:
    - name: unused
      enabled: true
      auth:
        type: hmac
        secret_env: PREFIXD_WEBHOOK_TEST_REMOVED
        header: X-Signature
      fields:
        victim_ip: $.ip
"
    );
    write_directory(dir, &document);
    let output = check(dir);
    assert!(output.status.success(), "{:?}", stderr_lines(&output));
    let loaded = prefixd::config::AppConfig::load(dir).unwrap();
    assert!(loaded.settings.correlation.webhook_adapters.is_empty());
    std::fs::remove_file(dir.join("correlation.yaml")).unwrap();
    let error = prefixd::config::AppConfig::load(dir)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("PREFIXD_WEBHOOK_TEST_REMOVED is not set"),
        "{error}"
    );
    let output = check(dir);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_lines(&output)
            .join("\n")
            .contains("PREFIXD_WEBHOOK_TEST_REMOVED is not set")
    );
}

#[cfg(unix)]
#[test]
fn startup_and_check_refuse_dangling_correlation() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    write_directory(dir, SHIPPED);
    let path = dir.join("correlation.yaml");
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(dir.join("unmounted"), &path).unwrap();
    let error = prefixd::config::AppConfig::load(dir)
        .unwrap_err()
        .to_string();
    assert!(error.contains("correlation.yaml"), "{error}");
    let output = check(dir);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_lines(&output)
            .join("\n")
            .contains("correlation.yaml")
    );
    std::fs::remove_file(path).unwrap();
    assert!(check(dir).status.success());
}

#[test]
fn startup_and_check_use_only_the_effective_alerting_environment() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let document = format!(
        "{SHIPPED}\nalerting:\n  destinations:\n    - type: pagerduty\n      routing_key_env: PREFIXD_TEST_UNSET_ALERT_SECRET\n"
    );
    write_directory(dir, &document);
    let path = dir.join("alerting.yaml");
    std::fs::write(&path, "destinations: []\n").unwrap();
    let loaded = prefixd::config::AppConfig::load(dir).unwrap();
    assert!(loaded.settings.alerting.destinations.is_empty());
    assert_eq!(loaded.alerting_source, "alerting.yaml");
    let output = check(dir);
    assert!(output.status.success(), "{:?}", stderr_lines(&output));

    std::fs::remove_file(&path).unwrap();
    let error = prefixd::config::AppConfig::load(dir)
        .unwrap_err()
        .to_string();
    assert!(error.contains("prefixd.yaml: alerting:") && error.contains("routing_key_env"));
    let output = check(dir);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_lines(&output).iter().any(
            |line| line.contains("prefixd.yaml: alerting:") && line.contains("routing_key_env")
        )
    );

    // An unreadable replacement must not cause fallback to inline validation.
    std::fs::create_dir(&path).unwrap();
    let output = check(dir);
    assert_eq!(output.status.code(), Some(1));
    let errors = stderr_lines(&output).join("\n");
    assert!(
        errors.contains("alerting.yaml") && !errors.contains("routing_key_env"),
        "{errors}"
    );
}

/// A `chanel:` typo in an alert destination is reported under its own file and
/// destination index; the URL beside it is never echoed.
#[test]
fn check_reports_alerting_destination_typos_without_values() {
    const CANARY: &str = "hunter2-canary";
    let directory = tempfile::tempdir().unwrap();
    write_directory(directory.path(), SHIPPED);
    std::fs::write(
        directory.path().join("alerting.yaml"),
        format!(
            "destinations:\n  - type: generic\n    url: http://example.invalid/hook?token={CANARY}\n    chanel: ops\n"
        ),
    )
    .unwrap();
    let output = check(directory.path());
    let lines = stderr_lines(&output);
    assert_eq!(output.status.code(), Some(1), "{lines:?}");
    assert!(
        lines.contains(&format!(
            "{}: unknown key `destinations[0].chanel`; ignored",
            directory.path().join("alerting.yaml").display()
        )),
        "{lines:?}"
    );
    for line in &lines {
        assert!(!line.contains(CANARY), "{line}");
    }
}

/// Startup's database gate runs without connecting: a configuration that names
/// no database is refused, and `DATABASE_URL` satisfies it.
#[test]
fn check_requires_a_database_url_like_startup() {
    let directory = tempfile::tempdir().unwrap();
    write_directory(
        directory.path(),
        &SHIPPED.replace(
            "connection_string: \"postgres://user:password@localhost:5432/prefixd\"",
            "connection_string: \"\"",
        ),
    );
    let output = check(directory.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_lines(&output).contains(&format!(
            "{}: set DATABASE_URL or storage.connection_string",
            directory.path().join("prefixd.yaml").display()
        )),
        "{:?}",
        stderr_lines(&output)
    );
    let output = Command::new(env!("CARGO_BIN_EXE_prefixd"))
        .arg("--check")
        .arg("--config")
        .arg(directory.path())
        .env(
            "DATABASE_URL",
            "postgres://prefixd:secret@192.0.2.99:5432/prefixd",
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A missing directory reports one error per required file instead of stopping
/// at the first.
#[test]
fn check_reports_a_missing_directory_file_by_file() {
    let directory = tempfile::tempdir().unwrap();
    let output = check(&directory.path().join("absent"));
    assert_eq!(output.status.code(), Some(1));
    let lines = stderr_lines(&output);
    assert_eq!(lines.len(), 3, "{lines:?}");
    for file in ["prefixd.yaml", "inventory.yaml", "playbooks.yaml"] {
        assert!(
            lines
                .iter()
                .any(|line| line.contains("failed to load ") && line.contains(file)),
            "{file}: {lines:?}"
        );
    }
}

/// The parity base: valid, with a mock speaker and a database URL that is
/// never dialed by the check.
const BASE: &str = "\
pop: iad1
mode: dry-run
http:
  listen: \"127.0.0.1:8080\"
  auth: {mode: none}
bgp:
  backend: mock
  local_asn: 65010
  router_id: 192.0.2.1
guardrails: {require_ttl: true}
quotas: {max_active_per_customer: 20}
timers: {}
observability: {log_format: pretty, log_level: info}
storage:
  connection_string: \"postgres://prefixd@127.0.0.1:1/prefixd\"
";

/// Never echoed by either path.
const CANARY: &str = "hunter2-canary";

fn variant(replacements: &[(&str, &str)]) -> String {
    let mut document = BASE.to_string();
    for (from, to) in replacements {
        assert!(document.contains(from), "{from}");
        document = document.replace(from, to);
    }
    document
}

fn run(directory: &Path, check: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_prefixd"));
    if check {
        command.arg("--check");
    }
    command
        .arg("--config")
        .arg(directory)
        .env_remove("DATABASE_URL")
        .env_remove("PREFIXD_PARITY_UNSET")
        .env_remove("PREFIXD_API_TOKEN")
        .env("PREFIXD_PARITY_TOKEN", "parity-token")
        .output()
        .unwrap()
}

#[test]
fn check_refuses_invalid_playbook_correlation_overrides() {
    let directory = tempfile::tempdir().unwrap();
    write_directory(directory.path(), BASE);
    for (field, value) in [
        ("min_sources", "0"),
        ("confidence_threshold", ".nan"),
        ("confidence_threshold", "-0.1"),
        ("confidence_threshold", "1.1"),
    ] {
        std::fs::write(
            directory.path().join("playbooks.yaml"),
            format!("playbooks: [{{name: check-edge, match: {{vector: udp_flood}}, \
                     correlation: {{{field}: {value}}}, steps: [{{action: discard, ttl_seconds: 60}}]}}]"),
        ).unwrap();
        let result = run(directory.path(), true);
        let message = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{field}: {value}: {message}");
        assert!(
            message.contains("check-edge") && message.contains(field),
            "{message}"
        );
    }
}

/// Every configuration startup refuses before it contacts PostgreSQL or the
/// speaker also fails the check, with the same reason. Each fixture changes
/// one thing in a base the check accepts (the negative control), and both
/// paths are the real binary.
#[test]
fn check_refuses_what_startup_refuses_before_any_connection() {
    let mock = "  backend: mock\n";
    let gobgp_userinfo =
        format!("  backend: gobgp\n  gobgp_grpc: \"operator:{CANARY}@127.0.0.1:50051\"\n");
    let database = format!("\"postgres://prefixd:{CANARY}@127.0.0.1:notaport/prefixd\"");
    let blackhole_playbook = "playbooks:\n  - name: bh\n    match: {vector: udp_flood}\n    \
                              steps:\n      - action: blackhole\n        ttl_seconds: 60\n";
    // Community lists at their caps, plus `extra` entries.
    let lists = |extra: [u32; 3]| {
        let entries = |count: u32, entry: &dyn Fn(u32) -> String| {
            (0..count).map(entry).collect::<Vec<_>>().join(", ")
        };
        variant(&[
            (
                "  router_id: 192.0.2.1\n",
                &format!(
                    "  router_id: 192.0.2.1\n  vpn_scopes:\n    TRANSIT:\n      family: ipv4\n      \
                     rd: '64500:40'\n      route_targets: [{}]\n",
                    entries(32 + extra[2], &|n| format!("'64500:{n}'"))
                ),
            ),
            (
                "storage:\n",
                &format!(
                    "blackhole:\n  communities: [{}]\n  large_communities: [{}]\nstorage:\n",
                    entries(64 + extra[0], &|n| format!("'64496:{n}'")),
                    entries(32 + extra[1], &|n| format!("'64496:{n}:666'")),
                ),
            ),
        ])
    };
    let mut cases: Vec<(&str, String, Option<&str>, &str)> = vec![
        (
            "blackhole communities over the cap",
            lists([1, 0, 0]),
            None,
            "configuration error: blackhole.communities has 65 entries; the maximum is 64, which leaves room in one BGP UPDATE for export policy",
        ),
        (
            "blackhole large communities over the cap",
            lists([0, 1, 0]),
            None,
            "configuration error: blackhole.large_communities has 33 entries; the maximum is 32, which leaves room in one BGP UPDATE for export policy",
        ),
        (
            "VPN route targets over the cap",
            lists([0, 0, 1]),
            None,
            "bgp.vpn_scopes.TRANSIT.route_targets has 33 entries; the maximum is 32, which leaves room in one BGP UPDATE for export policy",
        ),
        (
            "playbook settings",
            BASE.to_string(),
            Some(blackhole_playbook),
            "has a blackhole step, but blackhole.enabled is false",
        ),
        (
            "removed bearer mode",
            variant(&[(
                "auth: {mode: none}",
                "auth: {mode: bearer, bearer_token_env: PREFIXD_PARITY_UNSET}",
            )]),
            None,
            "`http.auth.mode: bearer` was removed in 0.28.0",
        ),
        (
            "speaker endpoint userinfo",
            variant(&[(mock, &gobgp_userinfo)]),
            None,
            "invalid speaker endpoint",
        ),
        (
            "empty GoBGP endpoint",
            variant(&[(mock, "  backend: gobgp\n  gobgp_grpc: \"\"\n")]),
            None,
            "bgp.gobgp_grpc is required",
        ),
        (
            "malformed database URL",
            variant(&[("\"postgres://prefixd@127.0.0.1:1/prefixd\"", &database)]),
            None,
            "is not a valid PostgreSQL URL",
        ),
        (
            "unreadable HTTP TLS files",
            variant(&[(
                "  auth: {mode: none}\n",
                "  auth: {mode: none}\n  tls: {cert_path: /nonexistent/cert.pem, key_path: \
                 /nonexistent/key.pem}\n",
            )]),
            None,
            "cannot read http.tls.cert_path /nonexistent/cert.pem",
        ),
    ];
    if cfg!(feature = "bgp-rustbgpd") {
        let rustbgpd =
            |section: &str| variant(&[(mock, &format!("  backend: rustbgpd\n{section}"))]);
        cases.extend([
            (
                "missing rustbgpd section",
                rustbgpd(""),
                None,
                "bgp.rustbgpd is required",
            ),
            (
                "plaintext rustbgpd off loopback",
                rustbgpd(
                    "  rustbgpd: {endpoint: \"http://192.0.2.1:50051\", bearer_token_env: \
                     PREFIXD_PARITY_TOKEN}\n",
                ),
                None,
                "plaintext rustbgpd requires a literal loopback address",
            ),
            (
                "unset rustbgpd token variable",
                rustbgpd(
                    "  rustbgpd: {endpoint: \"http://127.0.0.1:50051\", bearer_token_env: \
                     PREFIXD_PARITY_UNSET}\n",
                ),
                None,
                "rustbgpd bearer token environment variable is missing",
            ),
            (
                "TLS options on a Unix socket",
                rustbgpd(
                    "  rustbgpd: {endpoint: \"unix:///run/rustbgpd/grpc.sock\", ca_cert_path: \
                     /nonexistent/ca.pem}\n",
                ),
                None,
                "TLS options are not valid for rustbgpd Unix sockets",
            ),
            (
                "client certificate without key",
                rustbgpd(
                    "  rustbgpd: {endpoint: \"https://192.0.2.1:50051\", client_cert_path: \
                     /nonexistent/client.pem}\n",
                ),
                None,
                "rustbgpd client certificate and key must be configured together",
            ),
            (
                "unreadable rustbgpd TLS file",
                rustbgpd(
                    "  rustbgpd: {endpoint: \"https://192.0.2.1:50051\", bearer_token_env: \
                     PREFIXD_PARITY_TOKEN, ca_cert_path: /nonexistent/ca.pem}\n",
                ),
                None,
                "cannot read rustbgpd TLS credential file",
            ),
            (
                "empty rustbgpd CA file",
                rustbgpd(
                    "  rustbgpd: {endpoint: \"https://192.0.2.1:50051\", bearer_token_env: \
                     PREFIXD_PARITY_TOKEN, ca_cert_path: /dev/null}\n",
                ),
                None,
                "invalid rustbgpd TLS configuration",
            ),
            (
                "rustbgpd CA file without a certificate",
                rustbgpd(&format!(
                    "  rustbgpd: {{endpoint: \"https://192.0.2.1:50051\", bearer_token_env: \
                     PREFIXD_PARITY_TOKEN, ca_cert_path: {}}}\n",
                    concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/src/bgp/testdata/server-key.pem"
                    )
                )),
                None,
                "invalid rustbgpd TLS configuration",
            ),
        ]);
    }

    // Negative control: the base passes, so each refusal below is the change's.
    // So do the community lists at their caps.
    for base in [BASE.to_string(), lists([0; 3])] {
        let directory = tempfile::tempdir().unwrap();
        write_directory(directory.path(), &base);
        let output = run(directory.path(), true);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    for (name, prefixd, playbooks, reason) in cases {
        let directory = tempfile::tempdir().unwrap();
        write_directory(directory.path(), &prefixd);
        if let Some(playbooks) = playbooks {
            std::fs::write(directory.path().join("playbooks.yaml"), playbooks).unwrap();
        }
        let startup = run(directory.path(), false);
        let startup_stderr = String::from_utf8_lossy(&startup.stderr);
        assert!(!startup.status.success(), "{name}: startup accepted it");
        assert!(startup_stderr.contains(reason), "{name}: {startup_stderr}");
        let check = run(directory.path(), true);
        let lines = stderr_lines(&check);
        assert_eq!(check.status.code(), Some(1), "{name}: {lines:?}");
        assert!(
            lines.iter().any(|line| line.contains(reason)),
            "{name}: {lines:?}"
        );
        for output in [
            &startup.stdout,
            &startup.stderr,
            &check.stdout,
            &check.stderr,
        ] {
            assert!(
                !String::from_utf8_lossy(output).contains(CANARY),
                "{name}: echoed a secret"
            );
        }
    }
}

/// With `https://`, rustbgpd trusts only `ca_cert_path` when it is set, so an
/// empty system store passes the check and startup. Without it, the system
/// store is required, and a store that loads no certificate fails both, not
/// the first connection. Startup gets an invalid `DATABASE_URL` here, so with
/// `ca_cert_path` its only refusal is the database URL.
#[cfg(feature = "bgp-rustbgpd")]
#[test]
fn https_rustbgpd_needs_system_ca_certificates_only_without_ca_cert_path() {
    const REFUSED: &str = "invalid rustbgpd TLS configuration";
    const DATABASE_URL: &str = "is not a valid PostgreSQL URL";
    let ca = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/bgp/testdata/server-cert.pem"
    );
    for ca_cert_path in [format!(", ca_cert_path: {ca}"), String::new()] {
        let directory = tempfile::tempdir().unwrap();
        write_directory(
            directory.path(),
            &variant(&[(
                "  backend: mock\n",
                &format!(
                    "  backend: rustbgpd\n  rustbgpd: {{endpoint: \"https://192.0.2.1:50051\", \
                     bearer_token_env: PREFIXD_PARITY_TOKEN{ca_cert_path}}}\n"
                ),
            )]),
        );
        let empty = directory.path().join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        let run = |check: bool, bundle: Option<&Path>| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_prefixd"));
            if check {
                command.arg("--check").env_remove("DATABASE_URL");
            } else {
                command.env("DATABASE_URL", "not-a-database-url");
            }
            command
                .arg("--config")
                .arg(directory.path())
                .env_remove("PREFIXD_API_TOKEN")
                .env_remove("SSL_CERT_DIR")
                .env("PREFIXD_PARITY_TOKEN", "parity-token");
            match bundle {
                Some(bundle) => command.env("SSL_CERT_FILE", bundle),
                None => command.env_remove("SSL_CERT_FILE"),
            };
            let output = command.output().unwrap();
            let text = String::from_utf8_lossy(&output.stdout).into_owned()
                + &String::from_utf8_lossy(&output.stderr);
            (output.status.success(), text)
        };
        let configured = !ca_cert_path.is_empty();
        // Control: with the host's CAs, both configurations pass.
        let (passed, text) = run(true, None);
        assert!(passed, "configured={configured}: {text}");
        let (passed, text) = run(true, Some(&empty));
        assert_eq!(passed, configured, "{text}");
        assert_eq!(text.contains(REFUSED), !configured, "{text}");
        let (passed, text) = run(false, Some(&empty));
        assert!(!passed, "configured={configured}: {text}");
        assert_eq!(text.contains(REFUSED), !configured, "{text}");
        assert!(text.contains(DATABASE_URL), "{text}");
    }
}

/// SQLx logs two secrets while startup builds the connect options, before any
/// connection: a malformed `PGPASSFILE` line, read when the URL has no
/// password, and an unrecognized URL parameter's value. Neither appears under
/// any `log_level` or `RUST_LOG`. The controls show startup reads the file and
/// other SQLx pgpass events still log; the observability unit tests show SQLx
/// logs the parameter value when nothing drops it.
#[test]
fn sqlx_connect_option_secrets_stay_out_of_the_log_under_any_filter() {
    const PGPASS_SECRET: &str = "pgpass-canary-7f3a9c";
    const DSN_SECRET: &str = "dsn-canary-4b1e";
    let home = tempfile::tempdir().unwrap();
    let write_pgpass = |name: &str, mode: u32| {
        let path = home.path().join(name);
        // `=` instead of `:` before the password: the user field never ends.
        std::fs::write(
            &path,
            format!("127.0.0.1:1:prefixd:prefixd={PGPASS_SECRET}\n"),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .unwrap();
        path
    };
    let strict = write_pgpass("pgpass", 0o600);
    // SQLx refuses a file others can read before reading a line.
    let loose = write_pgpass("pgpass-loose", 0o644);
    let run = |level: &str, rust_log: Option<&str>, pgpass: &Path| {
        let directory = tempfile::tempdir().unwrap();
        // The empty GoBGP endpoint is refused after the database URL is
        // parsed, so startup stops there instead of dialing PostgreSQL.
        write_directory(
            directory.path(),
            &variant(&[
                ("log_level: info", &format!("log_level: \"{level}\"")),
                (
                    "  backend: mock\n",
                    "  backend: gobgp\n  gobgp_grpc: \"\"\n",
                ),
                (
                    "127.0.0.1:1/prefixd\"",
                    &format!("127.0.0.1:1/prefixd?passwd={DSN_SECRET}\""),
                ),
            ]),
        );
        let mut command = Command::new(env!("CARGO_BIN_EXE_prefixd"));
        command
            .arg("--config")
            .arg(directory.path())
            .env_remove("DATABASE_URL")
            .env_remove("PREFIXD_API_TOKEN")
            .env_remove("RUST_LOG")
            // With a password from the environment, SQLx skips pgpass. The
            // URL names host, port, user and database, so `PGHOST` and the
            // like cannot change which line matches.
            .env_remove("PGPASSWORD")
            .env("HOME", home.path())
            .env("PGPASSFILE", pgpass);
        if let Some(rust_log) = rust_log {
            command.env("RUST_LOG", rust_log);
        }
        let output = command.output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        let case = format!("log_level={level:?} RUST_LOG={rust_log:?}");
        assert!(!output.status.success(), "{case}: {text}");
        assert!(
            text.contains("bgp.gobgp_grpc is required"),
            "{case}: {text}"
        );
        for secret in [PGPASS_SECRET, DSN_SECRET] {
            assert!(!text.contains(secret), "{case}: logged {secret}\n{text}");
        }
        text
    };
    // (log_level, RUST_LOG, whether SQLx's harmless pgpass debug event shows)
    let cases = [
        ("trace", None, true),
        ("debug", None, true),
        ("info", None, false),
        ("warn", None, false),
        ("error", None, false),
        ("info,sqlx_postgres=trace", None, true),
        ("info,sqlx_postgres::options::pgpass=trace", None, true),
        (
            "info,sqlx_postgres::options::pgpass[{line}]=warn",
            None,
            false,
        ),
        (
            "info,sqlx_postgres::options::parse[{value}]=warn",
            None,
            false,
        ),
        ("info,[{line}]=trace,[{value}]=trace", None, false),
        ("info,sqlx_postgres[connect]=trace", None, false),
        ("info", Some("trace"), true),
        (
            "info",
            Some("sqlx_postgres::options::pgpass[{line}]=trace"),
            false,
        ),
        (
            "info",
            Some("sqlx_postgres::options::parse[{value}]=trace"),
            false,
        ),
        ("info", Some("[{line}]=trace,[{value}]=trace"), false),
    ];
    for (level, rust_log, debug_shown) in cases {
        let text = run(level, rust_log, &strict);
        // Control: SQLx fell through from PGPASSFILE to `$HOME/.pgpass`, so
        // it read the file without finding a password, and only the secret
        // event was dropped from its pgpass target.
        assert_eq!(
            text.contains("`.pgpass` file not found"),
            debug_shown,
            "log_level={level:?} RUST_LOG={rust_log:?}: {text}"
        );
    }
    // Control: startup opens PGPASSFILE, and SQLx's other pgpass warnings log.
    let text = run("info", None, &loose);
    assert!(
        text.contains("Ignoring path. Permissions are not strict enough")
            && text.contains(&loose.display().to_string()),
        "{text}"
    );
}

/// `--check` names what may answer the reports of an observing playbook, and
/// still accepts the file.
#[test]
fn check_warns_what_may_take_over_from_an_observing_playbook() {
    let run = |playbooks: &str| {
        let directory = tempfile::tempdir().unwrap();
        write_directory(directory.path(), SHIPPED);
        std::fs::write(directory.path().join("playbooks.yaml"), playbooks).unwrap();
        let output = check(directory.path());
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    let narrow = "playbooks:
  - name: narrow
    mode: observe
    match: {vector: udp_flood, min_bps: 1000}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 120}]
";
    let stderr = run(narrow);
    assert!(
        stderr.contains("playbook \"narrow\" only observes and installs no rules; its reports may match no enforced playbook"),
        "{stderr}"
    );
    let stderr = run(&format!(
        "{narrow}  - name: catch_all
    match: {{vector: udp_flood, min_bps: 1}}
    steps: [{{action: discard, ttl_seconds: 120}}]
"
    ));
    assert!(
        stderr.contains("its reports may go to discard playbook \"catch_all\""),
        "{stderr}"
    );
    assert!(!run(&narrow.replace("observe", "enforce")).contains("observes"));
}

/// `--check` accepts a playbook that drops all traffic on an unclassified
/// report, and warns about it once.
#[test]
fn check_warns_once_about_an_unknown_vector_playbook_that_drops_an_address() {
    let run = |step: &str| {
        let directory = tempfile::tempdir().unwrap();
        write_directory(directory.path(), SHIPPED);
        let playbooks = format!(
            "playbooks:\n  - name: fallback\n    match: {{vector: unknown}}\n    steps: [{step}]\n"
        );
        std::fs::write(directory.path().join("playbooks.yaml"), playbooks).unwrap();
        let output = check(directory.path());
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    let stderr = run("{action: discard, ttl_seconds: 60}");
    assert_eq!(stderr.matches("\"fallback\"").count(), 1, "{stderr}");
    assert!(
        stderr.contains("its discard step takes the whole address offline"),
        "{stderr}"
    );
    assert_eq!(
        run("{action: police, rate_bps: 1000000, ttl_seconds: 60}"),
        ""
    );
}

#[test]
fn check_and_startup_apply_open_attack_age_only_to_reachable_steps() {
    let dir = tempfile::tempdir().unwrap();
    let config = variant(&[(
        "timers: {}",
        "timers: {max_ttl_seconds: 10000, open_attack_max_age_seconds: {police: 7200, discard: 3600}}",
    )]);
    let books = "playbooks:
  - name: udp
    match: {vector: udp_flood}
    steps: [{action: police, rate_bps: 5000000, ttl_seconds: 7201}]
  - name: syn
    match: {vector: syn_flood}
    steps: [{action: discard, ttl_seconds: 3601}]
";
    for enabled in [true, false] {
        for check in [true, false] {
            let yaml = if check {
                config.clone()
            } else {
                config.replace("postgres://prefixd@127.0.0.1:1/prefixd", "")
            };
            write_directory(dir.path(), &yaml);
            for (on, playbooks, refuse) in [
                (true, books.to_owned(), true),
                (false, books.to_owned(), false),
                (
                    true,
                    books.replace("7201", "7200").replace("3601", "3600"),
                    false,
                ),
                (
                    true,
                    books.replace("match:", "mode: observe\n    match:"),
                    false,
                ),
                (
                    true,
                    books.replace("vector:", "source: other, vector:"),
                    false,
                ),
            ] {
                std::fs::write(
                    dir.path().join("correlation.yaml"),
                    format!("enabled: {enabled}\nsources: {{fastnetmon: {{reports_end: {on}}}}}"),
                )
                .unwrap();
                std::fs::write(dir.path().join("playbooks.yaml"), playbooks).unwrap();
                let output = run(dir.path(), check);
                let text = String::from_utf8_lossy(&output.stderr);
                if refuse {
                    assert!(!output.status.success());
                    for (name, ttl, action, limit) in [
                        ("udp", 7201, "police", 7200),
                        ("syn", 3601, "discard", 3600),
                    ] {
                        assert!(
                            text.lines().any(|line| line.contains(name)
                                && line.contains(&format!("step[0]: ttl_seconds {ttl}"))
                                && line.contains(&format!(
                                    "timers.open_attack_max_age_seconds.{action} {limit}"
                                ))),
                            "{text}"
                        );
                    }
                } else if check {
                    assert!(output.status.success(), "{text}");
                } else {
                    assert!(
                        text.contains("set DATABASE_URL or storage.connection_string"),
                        "{text}"
                    );
                }
            }
        }
    }
}

#[test]
fn rate_limit_burst_zero_is_refused_at_check_and_startup() {
    let dir = tempfile::tempdir().unwrap();
    let zero_burst = SHIPPED.replace("burst: 500", "burst: 0");
    assert_ne!(zero_burst, SHIPPED, "fixture must contain burst: 500");
    write_directory(dir.path(), &zero_burst);

    let output = check(dir.path());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "prefixd --check must refuse http.rate_limit.burst: 0: {stderr}"
    );
    assert!(
        stderr.contains("http.rate_limit.burst"),
        "stderr must name http.rate_limit.burst: {stderr}"
    );

    let load_err = prefixd::config::AppConfig::load(dir.path())
        .expect_err("startup load must refuse http.rate_limit.burst: 0")
        .to_string();
    assert!(
        load_err.contains("http.rate_limit.burst"),
        "load error must name http.rate_limit.burst: {load_err}"
    );

    // Control: burst: 1 passes validation.
    let one_burst = SHIPPED.replace("burst: 500", "burst: 1");
    write_directory(dir.path(), &one_burst);
    let ok = check(dir.path());
    assert!(
        ok.status.success(),
        "burst: 1 should pass --check: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
}

#[test]
fn reconciliation_interval_zero_is_refused_at_check_and_startup() {
    let dir = tempfile::tempdir().unwrap();
    let zero_interval = SHIPPED.replace(
        "reconciliation_interval_seconds: 30",
        "reconciliation_interval_seconds: 0",
    );
    assert_ne!(
        zero_interval, SHIPPED,
        "fixture must contain reconciliation_interval_seconds: 30"
    );
    write_directory(dir.path(), &zero_interval);

    let output = check(dir.path());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "prefixd --check must refuse timers.reconciliation_interval_seconds: 0: {stderr}"
    );
    assert!(
        stderr.contains("timers.reconciliation_interval_seconds"),
        "stderr must name timers.reconciliation_interval_seconds: {stderr}"
    );

    let load_err = prefixd::config::AppConfig::load(dir.path())
        .expect_err("startup load must refuse timers.reconciliation_interval_seconds: 0")
        .to_string();
    assert!(
        load_err.contains("timers.reconciliation_interval_seconds"),
        "load error must name timers.reconciliation_interval_seconds: {load_err}"
    );

    // Control: reconciliation_interval_seconds: 1 passes both --check and startup load.
    let one_interval = SHIPPED.replace(
        "reconciliation_interval_seconds: 30",
        "reconciliation_interval_seconds: 1",
    );
    write_directory(dir.path(), &one_interval);
    let ok = check(dir.path());
    assert!(
        ok.status.success(),
        "reconciliation_interval_seconds: 1 should pass --check: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let loaded = prefixd::config::AppConfig::load(dir.path())
        .expect("reconciliation_interval_seconds: 1 should pass startup load");
    assert_eq!(loaded.settings.timers.reconciliation_interval_seconds, 1);
}

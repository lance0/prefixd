//! Read and compare configuration, lease owner and leased rules without writes.
use super::{
    capture,
    compose::{self, Deployment},
    plan::Plan,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};
#[cfg(test)]
use uuid::Uuid;

const CONFIG_DIR: &str = "/etc/prefixd";
/// Required and optional files the controller loads from its config directory.
const FILES: [&str; 5] = [
    "prefixd.yaml",
    "inventory.yaml",
    "playbooks.yaml",
    "alerting.yaml",
    "correlation.yaml",
];

const CONFIG_FILES_UNREADABLE: &str = "The configuration files could not be read from the running controller; check Docker access to the controller and run the plan again.";
const OLD_CHECK_FAILED: &str = "The running controller rejects the configuration in its check; fix the configuration that prefixd --check reports and run the plan again.";
const OLD_CHECK_UNREADABLE: &str = "The running controller's configuration check could not be read; check Docker access to the controller and run the plan again.";
const NEW_CHECK_FAILED: &str = "The configuration fails the new controller's check; fix the configuration that the new prefixd --check reports and run the plan again.";
const NEW_CHECK_UNAVAILABLE: &str = "The configuration could not be checked against the new controller; check local file access and run the plan again.";
const TARGET_UNKNOWN: &str = "The speaker target binding could not be read from the database; check the database and run the plan again.";
const DB_OWNER_UNKNOWN: &str =
    "The database lease owner could not be read; check the database and run the plan again.";
const DB_OWNER_MISMATCH: &str = "The database lease owner does not match the configuration; restore the matching POP and speaker target before upgrading.";
const RUNNING_OWNER_MISMATCH: &str = "The running controller reports a lease owner that does not match the configuration; restart it from the matching configuration before upgrading.";
const OWNERS_DISAGREE: &str = "The running controller's lease owner does not match the database; stop the mismatched controller and run the plan again.";
const RUNNING_OWNER_UNKNOWN: &str = "The running controller did not report a lease owner while the configuration enables leases; check controller health and run the plan again.";
const UNEXPECTED_LEASE: &str = "The running controller reports a lease that the configuration does not enable; align the configuration and the running controller before upgrading.";
const LEASE_UNKNOWN: &str = "The speaker lease state is unknown while leased rules are active; restore a known lease state and run the plan again.";
const LEASE_INTENT_MISMATCH: &str = "The running controller reports no leased intent while active leased rules exist; reconcile the controller and speaker before upgrading.";

#[derive(Debug, PartialEq, Eq)]
struct SettingsView {
    pop: String,
    lease_enabled: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum CheckOutcome {
    Pass(SettingsView),
    Fail(Option<SettingsView>),
    Unavailable,
}

enum CheckFailure {
    Failed,
    Unavailable,
}

enum ReadFile {
    Present(Vec<u8>),
    Absent,
    Unreadable,
}

pub(super) async fn inspect(deployment: &Deployment, plan: &mut Plan) {
    let id = deployment.controller_id.as_str();
    let (old, files) = tokio::join!(old_check(id), read_config_files(id));
    match old {
        Ok(()) => plan.old_config_valid = Some(true),
        Err(CheckFailure::Failed) => {
            plan.old_config_valid = Some(false);
            plan.refuse(OLD_CHECK_FAILED);
        }
        Err(CheckFailure::Unavailable) => plan.unknown(OLD_CHECK_UNREADABLE),
    }
    let Some(files) = files else {
        plan.unknown(CONFIG_FILES_UNREADABLE);
        evaluate_lease(plan);
        return;
    };
    plan.config_digest = Some(config_digest(&files));
    let settings = match check_files(&files) {
        CheckOutcome::Pass(settings) => {
            plan.new_config_valid = Some(true);
            Some(settings)
        }
        CheckOutcome::Fail(settings) => {
            plan.new_config_valid = Some(false);
            plan.refuse(NEW_CHECK_FAILED);
            settings
        }
        CheckOutcome::Unavailable => {
            plan.unknown(NEW_CHECK_UNAVAILABLE);
            None
        }
    };
    if let Some(settings) = settings {
        evaluate_owner(plan, &settings.pop, settings.lease_enabled);
    }
    evaluate_lease(plan);
}

async fn old_check(id: &str) -> Result<(), CheckFailure> {
    let mut cmd = compose::docker();
    cmd.args([
        "exec",
        id,
        "sh",
        "-c",
        "command -v prefixd >/dev/null 2>&1 || exit 125; prefixd --check --config /etc/prefixd",
    ]);
    match capture(cmd).await {
        Ok(_) => Ok(()),
        Err(super::CommandError::Exited(125..=127)) => Err(CheckFailure::Unavailable),
        Err(super::CommandError::Exited(1)) => Err(CheckFailure::Failed),
        Err(_) => Err(CheckFailure::Unavailable),
    }
}

async fn read_config_file(id: &str, name: &'static str) -> ReadFile {
    let path = format!("{CONFIG_DIR}/{name}");
    let script =
        format!("if [ -e '{path}' ] || [ -L '{path}' ]; then cat '{path}'; else exit 44; fi");
    let mut cmd = compose::docker();
    cmd.args(["exec", id, "sh", "-c", &script]);
    match capture(cmd).await {
        Ok(bytes) => ReadFile::Present(bytes),
        Err(super::CommandError::Exited(44)) => ReadFile::Absent,
        Err(_) => ReadFile::Unreadable,
    }
}

async fn read_config_files(id: &str) -> Option<BTreeMap<&'static str, Vec<u8>>> {
    let mut files = BTreeMap::new();
    for name in FILES {
        match read_config_file(id, name).await {
            ReadFile::Present(bytes) => {
                files.insert(name, bytes);
            }
            ReadFile::Absent => {}
            ReadFile::Unreadable => return None,
        }
    }
    Some(files)
}

fn config_digest(files: &BTreeMap<&'static str, Vec<u8>>) -> String {
    let mut hash = Sha256::new();
    hash.update(b"prefixd.update.config.v1\0");
    for (name, bytes) in files {
        hash.update((name.len() as u64).to_be_bytes());
        hash.update(name.as_bytes());
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    format!("sha256:{}", hex::encode(hash.finalize()))
}

fn write_files(dir: &Path, files: &BTreeMap<&'static str, Vec<u8>>) -> std::io::Result<()> {
    for (name, bytes) in files {
        if !FILES.contains(name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "unexpected configuration file",
            ));
        }
        std::fs::write(dir.join(name), bytes)?;
    }
    Ok(())
}

fn settings_view(files: &BTreeMap<&'static str, Vec<u8>>) -> Option<SettingsView> {
    let main = files.get("prefixd.yaml")?;
    let text = std::str::from_utf8(main).ok()?;
    let (settings, _) = prefixd::config::Settings::from_yaml(text).ok()?;
    Some(SettingsView {
        pop: settings.pop,
        lease_enabled: (settings.blackhole.enabled && settings.blackhole.leased)
            || settings
                .bgp
                .rustbgpd
                .as_ref()
                .is_some_and(|rustbgpd| rustbgpd.leased_flowspec),
    })
}

fn check_files(files: &BTreeMap<&'static str, Vec<u8>>) -> CheckOutcome {
    let settings = settings_view(files);
    let dir = match super::signature::private_dir() {
        Ok(dir) => dir,
        Err(_) => return CheckOutcome::Unavailable,
    };
    if write_files(dir.path(), files).is_err() {
        return CheckOutcome::Unavailable;
    }
    let check = prefixd::config::AppConfig::check(dir.path());
    if check.is_ok() {
        match settings {
            Some(settings) => CheckOutcome::Pass(settings),
            None => CheckOutcome::Unavailable,
        }
    } else {
        CheckOutcome::Fail(settings)
    }
}

fn evaluate_owner(plan: &mut Plan, pop: &str, lease_enabled: bool) {
    if let (Some(database), Some(running)) = (
        plan.database_owner.as_deref(),
        plan.running_owner.as_deref(),
    ) && database != running
    {
        plan.refuse(OWNERS_DISAGREE);
    }
    let Some(expected) = plan
        .target_id
        .map(|id| prefixd::domain::controller_owner(pop, id))
    else {
        plan.unknown(TARGET_UNKNOWN);
        if lease_enabled && plan.running_owner.is_none() {
            plan.unknown(RUNNING_OWNER_UNKNOWN);
        }
        return;
    };
    match plan.database_owner.as_deref() {
        Some(owner) if owner == expected => {}
        Some(_) => plan.refuse(DB_OWNER_MISMATCH),
        None => plan.unknown(DB_OWNER_UNKNOWN),
    }
    match plan.running_owner.as_deref() {
        Some(owner) if owner == expected => {}
        Some(_) => plan.refuse(RUNNING_OWNER_MISMATCH),
        None if lease_enabled => plan.unknown(RUNNING_OWNER_UNKNOWN),
        None => {}
    }
    if !lease_enabled && plan.running_owner.is_some() {
        plan.refuse(UNEXPECTED_LEASE);
    }
}

fn evaluate_lease(plan: &mut Plan) {
    if plan.leased.unwrap_or(0) == 0 {
        return;
    }
    if plan.has_leased_intent == Some(false) {
        plan.refuse(LEASE_INTENT_MISMATCH);
    }
    if plan.lease_state.as_deref() != Some("live")
        || plan.has_leased_intent.is_none()
        || plan.remaining_seconds.unwrap_or_default() == 0
        || plan.renewal_overdue != Some(false)
    {
        plan.refuse(LEASE_UNKNOWN);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(content: &str) -> BTreeMap<&'static str, Vec<u8>> {
        BTreeMap::from([
            ("prefixd.yaml", content.as_bytes().to_vec()),
            (
                "inventory.yaml",
                std::fs::read("configs/inventory.yaml").unwrap(),
            ),
            (
                "playbooks.yaml",
                std::fs::read("configs/playbooks.yaml").unwrap(),
            ),
        ])
    }

    fn prefixd_yaml(leased_flowspec: bool) -> String {
        std::fs::read_to_string("configs/prefixd.yaml")
            .unwrap()
            .replace(
                "leased_flowspec: true",
                &format!("leased_flowspec: {leased_flowspec}"),
            )
    }

    fn target() -> Uuid {
        Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888)
    }

    fn owner_pop(pop: &str) -> String {
        prefixd::domain::controller_owner(pop, target())
    }

    #[test]
    fn digest_is_order_independent_length_framed_and_content_bound() {
        let left = BTreeMap::from([
            ("prefixd.yaml", b"a".to_vec()),
            ("playbooks.yaml", b"bc".to_vec()),
        ]);
        let right = BTreeMap::from([
            ("prefixd.yaml", b"ab".to_vec()),
            ("playbooks.yaml", b"c".to_vec()),
        ]);
        let reordered = BTreeMap::from([
            ("playbooks.yaml", b"bc".to_vec()),
            ("prefixd.yaml", b"a".to_vec()),
        ]);
        assert_ne!(config_digest(&left), config_digest(&right));
        assert_eq!(config_digest(&left), config_digest(&reordered));
        assert!(config_digest(&left).starts_with("sha256:"));
        assert_ne!(
            config_digest(&left),
            config_digest(&BTreeMap::from([("prefixd.yaml", b"a".to_vec())]))
        );
    }

    #[test]
    fn optional_absent_file_matches_absent_and_changes_when_present() {
        let base = files(&prefixd_yaml(true));
        let mut with_optional = base.clone();
        with_optional.insert("alerting.yaml", b"destinations: []\nevents: []\n".to_vec());
        assert!(config_digest(&base).starts_with("sha256:"));
        assert_ne!(config_digest(&base), config_digest(&with_optional));
    }

    #[test]
    fn valid_files_pass_and_extract_pop_and_lease() {
        let result = check_files(&files(&prefixd_yaml(true)));
        assert_eq!(
            result,
            CheckOutcome::Pass(SettingsView {
                pop: "iad1".into(),
                lease_enabled: true,
            })
        );
    }

    #[test]
    fn invalid_file_fails_without_exposing_values() {
        let secret = "seed-config-value-must-not-appear";
        let invalid = prefixd_yaml(true).replace("mode: enforced", &format!("mode: {secret}"));
        let result = check_files(&files(&invalid));
        assert!(matches!(&result, CheckOutcome::Fail(_)), "{result:?}");
        assert!(!format!("{result:?}").contains(secret));
    }

    #[test]
    fn missing_required_file_fails_new_check() {
        let mut missing = files(&prefixd_yaml(true));
        missing.remove("playbooks.yaml");
        assert!(matches!(check_files(&missing), CheckOutcome::Fail(_)));
    }

    #[test]
    fn owner_mismatches_refuse_and_accumulate() {
        let mut plan = Plan::default();
        plan.target_id = Some(target());
        plan.database_owner = Some("prefixd.wrong.0000000000000000".into());
        plan.running_owner = Some("prefixd.other.1111111111111111".into());
        evaluate_owner(&mut plan, "iad1", true);
        assert!(
            plan.refusals.contains(&DB_OWNER_MISMATCH),
            "{:?}",
            plan.refusals
        );
        assert!(
            plan.refusals.contains(&RUNNING_OWNER_MISMATCH),
            "{:?}",
            plan.refusals
        );
    }

    #[test]
    fn matching_owner_and_lease_have_no_refusal() {
        let mut plan = Plan::default();
        plan.target_id = Some(target());
        plan.database_owner = Some(owner_pop("iad1"));
        plan.running_owner = Some(owner_pop("iad1"));
        evaluate_owner(&mut plan, "iad1", true);
        evaluate_lease(&mut plan);
        assert!(plan.refusals.is_empty(), "{:?}", plan.refusals);
        assert!(plan.unverified.is_empty(), "{:?}", plan.unverified);
    }

    #[test]
    fn missing_target_is_unverified_and_disagreeing_owners_refuse() {
        let mut plan = Plan::default();
        plan.database_owner = Some(owner_pop("iad1"));
        plan.running_owner = Some("prefixd.other.1111111111111111".into());
        evaluate_owner(&mut plan, "iad1", true);
        assert!(
            plan.unverified.contains(&TARGET_UNKNOWN),
            "{:?}",
            plan.unverified
        );
        assert!(
            plan.refusals.contains(&OWNERS_DISAGREE),
            "{:?}",
            plan.refusals
        );
    }

    #[test]
    fn missing_database_and_running_owners_are_unverified() {
        let mut plan = Plan::default();
        plan.target_id = Some(target());
        evaluate_owner(&mut plan, "iad1", true);
        assert!(
            plan.unverified.contains(&DB_OWNER_UNKNOWN),
            "{:?}",
            plan.unverified
        );
        assert!(
            plan.unverified.contains(&RUNNING_OWNER_UNKNOWN),
            "{:?}",
            plan.unverified
        );
    }

    #[test]
    fn running_owner_without_lease_in_config_is_refused() {
        let mut plan = Plan::default();
        plan.target_id = Some(target());
        plan.database_owner = Some(owner_pop("iad1"));
        plan.running_owner = Some(owner_pop("iad1"));
        evaluate_owner(&mut plan, "iad1", false);
        assert!(
            plan.refusals.contains(&UNEXPECTED_LEASE),
            "{:?}",
            plan.refusals
        );
    }

    #[test]
    fn unknown_lease_with_leased_rules_is_refused() {
        for (state, intent) in [
            (None, None),
            (None, Some(true)),
            (Some("unknown"), Some(true)),
            (Some("live"), None),
        ] {
            let mut plan = Plan::default();
            plan.leased = Some(2);
            plan.lease_state = state.map(str::to_owned);
            plan.has_leased_intent = intent;
            evaluate_lease(&mut plan);
            assert!(
                plan.refusals.contains(&LEASE_UNKNOWN),
                "{state:?} {intent:?}: {:?}",
                plan.refusals
            );
        }
    }

    #[test]
    fn unknown_lease_without_leased_rules_is_allowed() {
        let mut plan = Plan::default();
        plan.leased = Some(0);
        plan.unleased = Some(3);
        plan.lease_state = Some("unknown".into());
        evaluate_lease(&mut plan);
        assert!(plan.refusals.is_empty(), "{:?}", plan.refusals);
    }

    #[test]
    fn no_leased_intent_with_leased_rules_is_refused() {
        let mut plan = Plan::default();
        plan.leased = Some(1);
        plan.lease_state = Some("live".into());
        plan.has_leased_intent = Some(false);
        evaluate_lease(&mut plan);
        assert!(
            plan.refusals.contains(&LEASE_INTENT_MISMATCH),
            "{:?}",
            plan.refusals
        );
    }
}

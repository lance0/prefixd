use prefixd::config::Settings;
use std::path::Path;

/// Complete a temporary reload directory without replacing the test's inputs.
pub fn complete(dir: &Path, settings: &Settings) {
    for (name, content) in [
        ("prefixd.yaml", serde_saphyr::to_string(settings).unwrap()),
        ("inventory.yaml", "customers:\n  - {customer_id: cust_test, name: Test, prefixes: [203.0.112.0/22, '2001:db8::/32']}\n".into()),
        (
            "playbooks.yaml",
            include_str!("../../configs/playbooks.yaml").into(),
        ),
    ] {
        let path = dir.join(name);
        if !path.try_exists().unwrap() {
            std::fs::write(path, content).unwrap();
        }
    }
}

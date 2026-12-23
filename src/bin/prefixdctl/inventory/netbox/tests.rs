use super::*;
use axum::{
    Json, Router,
    http::StatusCode,
    routing::{get, post},
};
use clap::Parser;
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn customer(id: u8, prefixes: &[&str]) -> Customer {
    Customer {
        customer_id: format!("nb-lab-t{id}"),
        name: "Example".into(),
        prefixes: prefixes.iter().map(|s| s.to_string()).collect(),
        services: vec![],
    }
}
fn args(dir: &Path) -> Args {
    Args {
        source: "lab".into(),
        file: dir.join("inventory.yaml"),
        base: None,
        output: true,
        init: false,
        accept_removals: None,
        reload: false,
        additions_only: false,
    }
}
fn offline() -> Client {
    Client::new("http://127.0.0.1:0".into(), None).unwrap()
}
fn yaml(c: &Customer) -> String {
    serde_saphyr::to_string(&Inventory::new(vec![c.clone()])).unwrap()
}
const URL: &str = "https://example.org";
const SECRET: &str = "nbt_key.secret";
const P: &str = "192.0.2.0/24";

#[tokio::test]
async fn offline_timer_preserves_only_last_backup_and_never_contacts_controller() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = args(dir.path());
    a.init = true;
    let cl = offline();
    apply(&cl, &a, URL, vec![], SECRET).await.unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            a.file.metadata().unwrap().permissions().mode() & 0o7777,
            0o644
        );
        fs::set_permissions(&a.file, fs::Permissions::from_mode(0o640)).unwrap();
    }
    a.init = false;
    a.additions_only = true;
    let backup = dir.path().join("inventory.yaml.bak");
    let mut c = customer(1, &[P]);
    for net in ["198.51.100.0/24", "2001:db8::/48"] {
        let previous = fs::read_to_string(&a.file).unwrap();
        c.prefixes.push(net.into());
        apply(&cl, &a, URL, vec![c.clone()], SECRET).await.unwrap();
        assert_eq!(fs::read_to_string(&backup).unwrap(), previous);
        assert!(fs::read_to_string(&a.file).unwrap().contains(net));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        #[cfg(unix)]
        for file in [&a.file, &backup] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                file.metadata().unwrap().permissions().mode() & 0o7777,
                0o640
            );
        }
    }
    assert_eq!(
        apply(&cl, &a, URL, vec![], SECRET)
            .await
            .unwrap_err()
            .code(),
        13
    );
}

#[tokio::test]
async fn forbidden_baseline_names_admin_credential_before_publication() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = args(dir.path());
    a.reload = true;
    let old = "customers: []\n";
    fs::write(&a.file, old).unwrap();
    let app = Router::new().route(
        "/v1/config/inventory",
        get(|| async { StatusCode::FORBIDDEN }),
    );
    let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cl = Client::new(format!("http://{}", sock.local_addr().unwrap()), None).unwrap();
    let server = tokio::spawn(async move { axum::serve(sock, app).await.unwrap() });
    let err = apply(&cl, &a, URL, vec![customer(1, &[P])], SECRET)
        .await
        .unwrap_err();
    assert_eq!(err.code(), 4);
    assert!(err.message.contains("Admin") && err.message.contains(".prefixd/cli.token"));
    assert_eq!(fs::read_to_string(&a.file).unwrap(), old);
    assert!(!dir.path().join("inventory.yaml.bak").exists());
    server.abort();
}

#[tokio::test]
async fn timer_checks_running_inventory_before_and_after_reload() {
    for stale_before in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args(dir.path());
        a.additions_only = true;
        a.reload = true;
        let old = "customers: []\n";
        fs::write(&a.file, old).unwrap();
        let posts = Arc::new(AtomicUsize::new(0));
        let calls = posts.clone();
        let app = Router::new()
            .route(
                "/v1/config/inventory",
                get(move || async move {
                    Json(Inventory::new(if stale_before {
                        vec![customer(2, &[P])]
                    } else {
                        vec![]
                    }))
                }),
            )
            .route(
                "/v1/config/reload",
                post(move || async move {
                    calls.fetch_add(1, Ordering::Relaxed);
                    Json(json!({"reloaded":["inventory"]}))
                }),
            );
        let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cl = Client::new(format!("http://{}", sock.local_addr().unwrap()), None).unwrap();
        let server = tokio::spawn(async move { axum::serve(sock, app).await.unwrap() });
        let err = apply(&cl, &a, URL, vec![customer(1, &[P])], SECRET)
            .await
            .unwrap_err();
        assert!(err.message.contains("differs from disk"));
        assert_eq!(posts.load(Ordering::Relaxed), usize::from(!stale_before));
        assert_eq!(fs::read_to_string(&a.file).unwrap() == old, stale_before);
        server.abort();
    }
}

#[tokio::test]
async fn invalid_baselines_credential_echo_and_cross_source_assets_never_publish() {
    let dir = tempfile::tempdir().unwrap();
    let a = args(dir.path());
    let cl = offline();
    for bad in ["customers: invalid", "customers: []\nunknown: ignored"] {
        fs::write(&a.file, bad).unwrap();
        assert!(
            apply(&cl, &a, URL, vec![customer(1, &[P])], SECRET)
                .await
                .is_err()
        );
        assert_eq!(fs::read_to_string(&a.file).unwrap(), bad);
    }
    fs::write(&a.file, "customers: []").unwrap();
    let mut c = customer(1, &[P]);
    c.name = SECRET.into();
    let err = apply(&cl, &a, URL, vec![c], SECRET).await.unwrap_err();
    assert!(!err.message.contains(SECRET));
    let mut manual = customer(2, &[]);
    manual.customer_id = "manual".into();
    manual.services.push(
        serde_json::from_value(
            json!({"service_id":"manual-dns","name":"DNS","assets":[{"ip":"192.0.2.53"}]}),
        )
        .unwrap(),
    );
    let mut generated = customer(1, &[P]);
    assert!(
        normalize(&mut [manual.clone(), generated.clone()])
            .unwrap_err()
            .contains("overlapping")
    );
    generated.services = manual.services.clone();
    generated.services[0].service_id = "nb-lab-s1".into();
    assert!(
        normalize(&mut [manual, generated])
            .unwrap_err()
            .contains("duplicate asset")
    );
    assert_eq!(fs::read_to_string(&a.file).unwrap(), "customers: []");
}

#[test]
fn timer_cannot_initialize_or_confirm() {
    for flag in ["--init", "--accept-removals=abc"] {
        let mut cmd = vec![
            "prefixdctl",
            "inventory",
            "import",
            "netbox",
            "--source",
            "lab",
            "--output",
            flag,
        ];
        assert!(crate::Cli::try_parse_from(&cmd).is_ok());
        cmd.push("--additions-only");
        assert!(crate::Cli::try_parse_from(cmd).is_err());
    }
}

#[tokio::test]
async fn missing_baseline_preview_init_repeat_rename_split_and_untagged_parent() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = args(dir.path());
    let client = offline();
    let mut c = customer(1, &[P]);
    let run = |a: Args, c: Customer| {
        let cl = &client;
        async move { apply(cl, &a, URL, vec![c], SECRET).await }
    };
    a.output = false;
    apply(&client, &a, URL, vec![c.clone()], SECRET)
        .await
        .unwrap();
    assert!(!a.file.exists());
    a.output = true;
    assert!(
        apply(&client, &a, URL, vec![c.clone()], SECRET)
            .await
            .unwrap_err()
            .message
            .contains("missing inventory")
    );
    a.init = true;
    apply(&client, &a, URL, vec![c.clone()], SECRET)
        .await
        .unwrap();
    assert!(
        apply(&client, &a, URL, vec![c.clone()], SECRET)
            .await
            .is_err()
    );
    a.init = false;
    apply(&client, &a, URL, vec![c.clone()], SECRET)
        .await
        .unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    c.name = "New".into();
    a.additions_only = true;
    assert_eq!(
        apply(&client, &a, URL, vec![c.clone()], SECRET)
            .await
            .unwrap_err()
            .code(),
        13
    );
    assert!(fs::read_to_string(&a.file).unwrap().contains("Example"));
    a.additions_only = false;
    c.prefixes = vec!["192.0.2.128/25".into(), "192.0.2.0/25".into()];
    apply(&client, &a, URL, vec![c.clone()], SECRET)
        .await
        .unwrap();
    let split = fs::read_to_string(&a.file).unwrap();
    assert!(split.contains("New") && split.contains("192.0.2.128/25"));
    c.prefixes.remove(0);
    let change = diff::compare(&[customer(1, &[P])], &[c.clone()], "nb-lab-");
    assert!(
        change
            .lines
            .iter()
            .any(|l| l.contains("coverage 192.0.2.128/25"))
    );
    assert_eq!(run(a, c).await.unwrap_err().code(), 13);
    assert_eq!(
        fs::read_to_string(dir.path().join("inventory.yaml")).unwrap(),
        split
    );
}

#[tokio::test]
async fn hidden_rows_and_transfer_need_exact_fresh_approval() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = args(dir.path());
    let cl = offline();
    let old = yaml(&customer(1, &[P]));
    fs::write(&a.file, &old).unwrap();
    let held = apply(&cl, &a, URL, vec![], SECRET).await.unwrap_err();
    assert_eq!(held.code(), 13);
    a.accept_removals = Some(held.message.split_whitespace().last().unwrap().into());
    let moved = vec![customer(2, &[P])];
    let held = apply(&cl, &a, URL, moved.clone(), SECRET)
        .await
        .unwrap_err();
    assert_eq!(held.code(), 13);
    a.accept_removals = Some(held.message.split_whitespace().last().unwrap().into());
    assert_eq!(
        apply(&cl, &a, "https://example.net", moved.clone(), SECRET)
            .await
            .unwrap_err()
            .code(),
        13
    );
    let base = dir.path().join("manual.yaml");
    fs::write(&base, "customers: []").unwrap();
    a.base = Some(base);
    assert_eq!(
        apply(&cl, &a, URL, moved.clone(), SECRET)
            .await
            .unwrap_err()
            .code(),
        13
    );
    a.base = None;
    assert_eq!(fs::read_to_string(&a.file).unwrap(), old);
    fs::write(&a.file, old.replace("Example", "Changed")).unwrap();
    assert_eq!(
        apply(&cl, &a, URL, moved.clone(), SECRET)
            .await
            .unwrap_err()
            .code(),
        13
    );
    fs::write(&a.file, &old).unwrap();
    apply(&cl, &a, URL, moved, SECRET).await.unwrap();
    assert_eq!(
        fs::read_to_string(&a.file).unwrap(),
        yaml(&customer(2, &[P]))
    );
}

#[tokio::test]
async fn manual_base_cannot_disappear_or_collide() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = args(dir.path());
    let cl = offline();
    let base = dir.path().join("manual");
    a.base = Some(base.clone());
    a.init = true;
    let mut manual = customer(1, &[P]);
    for (id, net, why) in [
        ("nb-lab-t8", "198.51.100.0/24", "rename"),
        ("manual", "192.0.2.0/25", "overlapping"),
        ("manual", P, "duplicate"),
    ] {
        manual.customer_id = id.into();
        manual.prefixes = vec![net.into()];
        fs::write(&base, yaml(&manual)).unwrap();
        assert!(
            apply(&cl, &a, URL, vec![customer(1, &[P])], SECRET)
                .await
                .unwrap_err()
                .message
                .contains(why)
        );
        assert!(!a.file.exists());
    }
    apply(&cl, &a, URL, vec![], SECRET).await.unwrap();
    a.init = false;
    a.base = None;
    assert_eq!(
        apply(&cl, &a, URL, vec![], SECRET)
            .await
            .unwrap_err()
            .code(),
        13
    );
    assert_eq!(fs::read_to_string(&a.file).unwrap(), yaml(&manual));
}

#[tokio::test]
async fn new_restricted_binding_overrides_unrestricted_prefix_only_inside_old_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = args(dir.path());
    a.additions_only = true;
    let old = customer(1, &[P, "2001:db8::/48"]);
    let text = yaml(&old);
    fs::write(&a.file, &text).unwrap();
    let mut next = old.clone();
    next.services.push(
        serde_json::from_value(json!({
            "service_id":"nb-lab-s1","name":"DNS","assets":[{"ip":"192.0.2.53"}],
            "allowed_ports":{"tcp":[53]}
        }))
        .unwrap(),
    );
    let cl = offline();
    let error = apply(&cl, &a, URL, vec![next.clone()], SECRET)
        .await
        .unwrap_err();
    assert_eq!(error.code(), 13);
    assert_eq!(fs::read_to_string(&a.file).unwrap(), text);
    let changes = |c: &Customer| {
        diff::compare(
            std::slice::from_ref(&old),
            std::slice::from_ref(c),
            "nb-lab-",
        )
    };
    assert!(
        changes(&next)
            .lines
            .iter()
            .any(|line| line.contains("192.0.2.53: unrestricted prefix")
                && line.contains("TCP [53]"))
    );
    next.services[0].assets[0].ip = "2001:db8::53".into();
    next.services[0].allowed_ports.tcp.clear();
    assert!(!changes(&next).loss);
    next.services[0].allowed_ports.udp.push(53);
    assert!(changes(&next).loss);
    next.prefixes.push("198.51.100.0/24".into());
    next.services[0].assets[0].ip = "198.51.100.53".into();
    apply(&cl, &a, URL, vec![next.clone()], SECRET)
        .await
        .unwrap();
    next.services[0]
        .assets
        .push(serde_json::from_value(json!({"ip":"192.0.2.53"})).unwrap());
    assert_eq!(
        apply(&cl, &a, URL, vec![next], SECRET)
            .await
            .unwrap_err()
            .code(),
        13
    );
}

#[test]
fn service_asset_and_port_losses_are_independent() {
    let mut c = customer(1, &[P]);
    c.services.push(
        serde_json::from_value(
            json!({"service_id":"dns","name":"DNS","assets":[{"ip":"192.0.2.53"}]}),
        )
        .unwrap(),
    );
    let loss = |from: &Customer, to: &Customer| {
        diff::compare(
            std::slice::from_ref(from),
            std::slice::from_ref(to),
            "nb-lab-",
        )
        .loss
    };
    let mut changed = c.clone();
    changed.services[0].allowed_ports.tcp = vec![53];
    assert!(loss(&c, &changed));
    assert!(!loss(&changed, &c));
    let mut more = changed.clone();
    more.services[0].allowed_ports.tcp.push(443);
    assert!(loss(&more, &changed));
    assert!(!loss(&changed, &more));
    changed = c.clone();
    changed.services[0].assets.clear();
    assert!(loss(&c, &changed));
    assert!(loss(&changed, &customer(1, &[P])));
}

#[tokio::test]
async fn new_binding_over_previously_covered_address_is_an_edit_but_new_prefix_binding_is_an_addition()
 {
    let old = customer(1, &[P]);
    let mut next = old.clone();
    next.services.push(
        serde_json::from_value(json!({
            "service_id": "nb-lab-s1",
            "name": "DNS",
            "assets": [{"ip": "192.0.2.53"}]
        }))
        .unwrap(),
    );
    let changes = diff::compare(
        std::slice::from_ref(&old),
        std::slice::from_ref(&next),
        "nb-lab-",
    );
    assert!(changes.edit);
    assert!(!changes.loss);

    let mut fresh = old.clone();
    fresh.prefixes.push("198.51.100.0/24".into());
    fresh.services.push(
        serde_json::from_value(json!({
            "service_id": "nb-lab-s2",
            "name": "Web",
            "assets": [{"ip": "198.51.100.53"}]
        }))
        .unwrap(),
    );
    let changes = diff::compare(
        std::slice::from_ref(&old),
        std::slice::from_ref(&fresh),
        "nb-lab-",
    );
    assert!(!changes.edit);
    assert!(!changes.loss);

    let dir = tempfile::tempdir().unwrap();
    let mut a = args(dir.path());
    a.additions_only = true;
    let old_text = yaml(&old);
    fs::write(&a.file, &old_text).unwrap();
    let err = apply(&offline(), &a, URL, vec![next], SECRET)
        .await
        .unwrap_err();
    assert_eq!(err.code(), 13);
    assert!(err.message.contains("edits held"));
    assert_eq!(fs::read_to_string(&a.file).unwrap(), old_text);
}

#[tokio::test]
async fn timer_reloads_only_additions_and_restores_on_protection_refusal() {
    for status in [
        StatusCode::OK,
        StatusCode::CONFLICT,
        StatusCode::FORBIDDEN,
        StatusCode::BAD_GATEWAY,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args(dir.path());
        a.additions_only = true;
        a.reload = true;
        let old = "customers: []\n";
        fs::write(&a.file, old).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&a.file, fs::Permissions::from_mode(0o664)).unwrap();
        }
        let p = a.file.clone();
        let posts = Arc::new(AtomicUsize::new(0));
        let calls = posts.clone();
        let app = Router::new()
            .route(
                "/v1/config/inventory",
                get(move || async move { Json(Inventory::load(p).unwrap()) }),
            )
            .route(
                "/v1/config/reload",
                post(move |Json(body): Json<Value>| async move {
                    assert_eq!(body, json!({}));
                    calls.fetch_add(1, Ordering::Relaxed);
                    let family = json!({
                        "addresses_added":"0", "addresses_removed":"256",
                        "customers_added":0, "customers_removed":1
                    });
                    (
                        status,
                        Json(json!({
                            "reloaded":["inventory"], "code":"protection_loss_unconfirmed",
                            "details":{"digest":"review","reason":"customer_loss",
                                "impact":{"ipv4":family,"ipv6":family,"customers":[],"omitted":0}}
                        })),
                    )
                }),
            );
        let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cl = Client::new(format!("http://{}", sock.local_addr().unwrap()), None).unwrap();
        let server = tokio::spawn(async move { axum::serve(sock, app).await.unwrap() });
        let out = apply(&cl, &a, URL, vec![customer(1, &[P])], SECRET).await;
        let disk = fs::read_to_string(&a.file).unwrap();
        let backup = dir.path().join("inventory.yaml.bak");
        assert_eq!(fs::read_to_string(&backup).unwrap(), old);
        #[cfg(unix)]
        for file in [&a.file, &backup] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                file.metadata().unwrap().permissions().mode() & 0o7777,
                0o664
            );
        }
        match status {
            StatusCode::FORBIDDEN => {
                let err = out.unwrap_err();
                assert_eq!(err.code(), 4);
                assert!(
                    err.message.contains("Admin") && err.message.contains(".prefixd/cli.token")
                );
                assert_eq!(disk, old);
            }
            StatusCode::OK => {
                out.unwrap();
                assert!(disk.contains(P));
            }
            StatusCode::CONFLICT => {
                let err = out.unwrap_err();
                assert_eq!(err.code(), 12);
                assert!(err.message.contains("256"));
                assert_eq!(disk, old);
            }
            _ => {
                assert!(out.unwrap_err().message.contains("uncertain"));
                assert!(disk.contains(P));
            }
        }
        assert_eq!(posts.load(Ordering::Relaxed), 1);
        server.abort();
    }
}

#[tokio::test]
async fn reload_503_known_unchanged_codes_restore_and_other_503_stays_uncertain() {
    for (code, restores) in [
        (Some("standby"), true),
        (Some("fence_lost"), true),
        (Some("storage_unavailable"), true),
        (Some("lookup_unavailable"), true),
        (Some("unavailable"), false),
        (None, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args(dir.path());
        a.additions_only = true;
        a.reload = true;
        let old_text = "customers: []\n";
        fs::write(&a.file, old_text).unwrap();
        let p = a.file.clone();
        let body = match code {
            Some(code) => json!({"code": code, "error": "nothing reloaded"}),
            None => json!({"error": "nothing reloaded"}),
        };
        let app = Router::new()
            .route(
                "/v1/config/inventory",
                get(move || async move { Json(Inventory::load(p).unwrap()) }),
            )
            .route(
                "/v1/config/reload",
                post(move || {
                    let body = body.clone();
                    async move { (StatusCode::SERVICE_UNAVAILABLE, Json(body)) }
                }),
            );
        let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cl = Client::new(format!("http://{}", sock.local_addr().unwrap()), None).unwrap();
        let server = tokio::spawn(async move { axum::serve(sock, app).await.unwrap() });
        let err = apply(&cl, &a, URL, vec![customer(1, &[P])], SECRET)
            .await
            .unwrap_err();
        let disk = fs::read_to_string(&a.file).unwrap();
        if restores {
            assert_eq!(disk, old_text, "{code:?}");
            assert!(
                err.message.contains("previous inventory restored"),
                "{code:?}: {}",
                err.message
            );
            assert!(
                !err.message.contains("uncertain"),
                "{code:?}: {}",
                err.message
            );
        } else {
            assert!(disk.contains(P), "{code:?}");
            assert!(
                err.message.contains("uncertain"),
                "{code:?}: {}",
                err.message
            );
        }
        server.abort();
    }
}

#[tokio::test]
async fn source_label_rejects_hyphen() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = args(dir.path());
    a.source = "lab-1".into();
    let err = super::run(&offline(), a, OutputFormat::Table)
        .await
        .unwrap_err();
    assert!(
        err.message.contains("lowercase letters and digits"),
        "{}",
        err.message
    );
}

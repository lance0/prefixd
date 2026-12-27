use super::*;
use tokio::io::AsyncWriteExt;

const ARGS: &[&str] = &["mitigations", "list", "--router-check"];
const POP: &str = "edge & west";

fn candidate(n: usize) -> Value {
    json!({
        "mitigation_id": id(n), "status":"active", "pop":POP,
        "origin_mode":"enforced", "withdrawal_pending":null,
        "expires_at":"2100-01-01T00:00:00Z", "dst_prefix":"203.0.113.31/32",
        "protocol":17, "dst_ports":[9001], "action_type":"discard", "rate_bps":null,
        "src_prefix":null, "src_ports":[], "fragment":null, "packet_length":null, "tcp_flags":null
    })
}

async fn controller(body: Value, mode: &str, status: &str) -> (String, Queries) {
    let (app, queries) = script("/v1/mitigations", vec![("", StatusCode::OK, body)]);
    let health = json!({"mode":mode,"pop":POP,"status":status});
    let api = serve(app.route(
        "/v1/health/detail",
        get(move || async move { Json(health) }),
    ))
    .await;
    (api, queries)
}

async fn reader(input: &str) -> (Option<i32>, String, String) {
    let config = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config.path(), r#"{"router":"192.0.2.1","peer":"198.51.100.10","local":"198.51.100.9","user":"observer","key":"/key","known_hosts":"/pins","profile":"vjunos-router-25.4R1.12"}"#).unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd-router-check"))
        .args(["--json", "--rules", "-", "--config"])
        .arg(config.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .await
        .unwrap();
    let out = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[tokio::test]
async fn watching_ends_on_a_signal_and_leaves_no_report() {
    use rustix::process::{Pid, Signal, kill_process};
    use tokio::io::{AsyncBufReadExt, BufReader};

    for signal in [Signal::TERM, Signal::INT] {
        let settings = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        // Without a key the reader reports a failure and never starts ssh.
        let router = json!({
            "router": "192.0.2.1", "peer": "198.51.100.10", "local": "198.51.100.9",
            "user": "observer", "key": settings.path().join("none"), "known_hosts": "/pins",
        });
        std::fs::write(settings.path().join("edge-1.json"), router.to_string()).unwrap();
        std::fs::write(
            out.path().join("edge-9.json"),
            r#"{"schema":"prefixd-router-report-v1"}"#,
        )
        .unwrap();
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd-router-check"))
            .arg("--watch")
            .arg("--config-dir")
            .arg(settings.path())
            .arg("--out-dir")
            .arg(out.path())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        // The reader says why before it writes, and takes a signal after it wrote.
        let mut stderr = BufReader::new(child.stderr.take().unwrap()).lines();
        let line = stderr.next_line().await.unwrap().unwrap();
        assert_eq!(line, "edge-1: read failed: key (request ssh, element -)");
        let pid = Pid::from_raw(child.id().unwrap().try_into().unwrap()).unwrap();
        kill_process(pid, signal).unwrap();
        assert_eq!(child.wait().await.unwrap().code(), Some(0));
        assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 0);
    }
}

#[tokio::test]
async fn watching_needs_its_own_options_only() {
    for args in [
        &["--watch"][..],
        &["--watch", "--config-dir", "/a"],
        &["--config-dir", "/a", "--out-dir", "/b"],
        &[
            "--watch",
            "--config-dir",
            "/a",
            "--out-dir",
            "/b",
            "--config",
            "/c",
        ],
        &["--watch", "--config-dir", "/none", "--out-dir", "/none"],
        &["--config", "/c"],
        &[],
    ] {
        let run = tokio::process::Command::new(env!("CARGO_BIN_EXE_prefixd-router-check"))
            .args(args)
            .output();
        let out = run.await.unwrap();
        assert_eq!(
            (out.status.code(), out.stdout),
            (Some(3), vec![]),
            "{args:?}"
        );
        assert!(!out.stderr.is_empty());
    }
}

#[tokio::test]
async fn only_live_local_intent_reaches_the_pipe() {
    let mut rows = vec![candidate(1)];
    for (field, value) in [
        ("pop", json!("other")),
        ("origin_mode", json!("dry-run")),
        ("origin_mode", Value::Null),
        (
            "withdrawal_pending",
            json!({"requested_at":"2026-01-01T00:00:00Z"}),
        ),
        ("status", json!("pending")),
        ("status", json!("withdrawn")),
        ("expires_at", json!("2001-01-01T00:00:00Z")),
    ] {
        let mut r = candidate(rows.len() + 1);
        r[field] = value;
        rows.push(r);
    }
    let mut v6 = candidate(9);
    v6["status"] = json!("escalated");
    v6["dst_prefix"] = json!("2001:db8::1/128");
    rows.push(v6);
    let (api, queries) = controller(page("mitigations", &rows, None), "enforced", "degraded").await;
    let (code, stdout, stderr) = run(&api, ARGS).await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        &*queries.lock().unwrap(),
        &["status=active,escalated&pop=edge%20%26%20west&limit=1000"]
    );
    let list: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(list["pop"], POP);
    assert_eq!(ids(&list["rules"].to_string()), [id(1), id(9)]);
    assert_eq!(
        list["rules"][0]["expected"],
        json!({"udp_discard":{"host":"203.0.113.31","port":9001}})
    );
    assert_eq!(
        list["rules"][1]["expected"]["udp_discard"]["host"],
        "2001:db8::1"
    );
}

#[tokio::test]
async fn reader_keeps_ids_without_widening_unsupported_intents() {
    let mut rows = vec![];
    for (field, value) in [
        ("action_type", json!("police")),
        ("dst_prefix", json!("203.0.113.0/24")),
        ("dst_ports", json!([9001, 9002])),
        ("dst_ports", json!([])),
        ("protocol", json!(6)),
        ("vpn_scope", json!({})),
        ("src_ports", json!([53])),
        ("src_prefix", json!("192.0.2.0/24")),
        ("tcp_flags", json!({})),
        ("packet_length", json!({"min":104})),
        ("fragment", json!("non_first")),
        ("dscp", json!(8)),
        ("rate_bps", json!(5000000)),
        ("blackhole", json!({})),
        ("icmp_type", json!(8)),
        ("icmp_code", json!(0)),
    ] {
        let mut r = candidate(rows.len() + 1);
        r[field] = value;
        rows.push(r);
    }
    let (api, _) = controller(page("mitigations", &rows, None), "enforced", "healthy").await;
    let (code, stdout, stderr) = run(&api, ARGS).await;
    assert_eq!(code, Some(0), "{stderr}");
    let (code, out, err) = reader(&stdout).await;
    assert_eq!(code, Some(2), "{err}");
    assert_eq!(ids(&out), (1..=rows.len()).map(id).collect::<Vec<_>>());
    assert!(
        serde_json::from_str::<Vec<Value>>(&out)
            .unwrap()
            .iter()
            .all(|r| r["state"] == "unsupported")
    );
    let mut list: Value = serde_json::from_str(&stdout).unwrap();
    for (field, value) in [
        ("listed_at", json!("2000-01-01T00:00:00Z")),
        ("schema", json!("other")),
        ("extra", json!(true)),
    ] {
        let mut invalid = list.clone();
        invalid[field] = value;
        let (code, out, _) = reader(&invalid.to_string()).await;
        assert_eq!((code, out.as_str()), (Some(3), ""));
    }
    list["rules"][0]["expires_at"] = json!("2000-01-01T00:00:00Z");
    let (code, out, _) = reader(&list.to_string()).await;
    assert_eq!(code, Some(2));
    let results: Vec<Value> = serde_json::from_str(&out).unwrap();
    assert_eq!(results[0]["reason"], "expired");
    assert_eq!(results[1]["state"], "unsupported");
    for rule in list["rules"].as_array_mut().unwrap() {
        rule["expires_at"] = json!("2000-01-01T00:00:00Z");
        rule["expected"] = json!({"udp_discard":{"host":"203.0.113.31","port":9001}});
    }
    let (code, out, _) = reader(&list.to_string()).await;
    assert_eq!(code, Some(2));
    let expired: Vec<Value> = serde_json::from_str(&out).unwrap();
    assert_eq!(expired.len(), rows.len());
    assert!(
        expired
            .iter()
            .all(|r| r["state"] == "unknown" && r["reason"] == "expired")
    );
    list["rules"][0]["mitigation_id"] = json!("bad");
    for bad in [list.to_string(), String::new(), "[]".into()] {
        let (code, out, _) = reader(&bad).await;
        assert_eq!((code, out.as_str()), (Some(3), ""));
    }
}

#[tokio::test]
async fn refuse_partial_or_ambiguous_input_before_stdout() {
    let mut legacy = candidate(1);
    legacy.as_object_mut().unwrap().remove("withdrawal_pending");
    let mut wrong_count = page("mitigations", &[candidate(1)], None);
    wrong_count["count"] = json!(0);
    let over: Vec<_> = (1..=513).map(candidate).collect();
    for body in [
        wrong_count,
        page("mitigations", &[candidate(1)], Some("next")),
        page("mitigations", &[legacy], None),
        page("mitigations", &over, None),
        page("mitigations", &[candidate(1), candidate(1)], None),
        json!({"mitigations":[]}),
    ] {
        let (api, _) = controller(body, "enforced", "healthy").await;
        let (code, out, err) = run(&api, ARGS).await;
        assert_ne!(code, Some(0));
        assert!(out.is_empty() && !err.is_empty(), "{err}");
    }
    let (api, _) = controller(
        page("mitigations", &over[..512], None),
        "enforced",
        "healthy",
    )
    .await;
    let (code, out, err) = run(&api, ARGS).await;
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap()["rules"]
            .as_array()
            .unwrap()
            .len(),
        512
    );
}

#[tokio::test]
async fn no_healthy_router_from_empty_or_inactive_controller() {
    for (mode, status) in [("dry-run", "healthy"), ("enforced", "standby")] {
        let (api, queries) = controller(page("mitigations", &[], None), mode, status).await;
        let (code, out, err) = run(&api, ARGS).await;
        assert!(
            code != Some(0)
                && out.is_empty()
                && !err.is_empty()
                && queries.lock().unwrap().is_empty()
        );
    }
    let (api, _) = controller(page("mitigations", &[], None), "enforced", "healthy").await;
    let (code, out, _) = run(&api, ARGS).await;
    assert_eq!(code, Some(0));
    let (code, out, err) = reader(&out).await;
    assert_eq!((code, out.as_str()), (Some(3), ""));
    assert!(err.contains("no live rules to check"));
    for opts in [
        &["--status", "active"][..],
        &["--customer", "x"],
        &["--all"],
        &["--limit", "2"],
        &["--cursor", ""],
        &["--format", "table"],
        &["-f", "json"],
    ] {
        let (code, out, err) = run(&api, &[ARGS, opts].concat()).await;
        assert_eq!((code, out.as_str()), (Some(2), ""), "{opts:?}: {err}");
    }
    let (code, out, err) = run(&api, &[&["-f", "json"][..], ARGS].concat()).await;
    assert_eq!((code, out.as_str()), (Some(2), ""), "{err}");
}

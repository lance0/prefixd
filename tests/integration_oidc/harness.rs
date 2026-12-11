//! The child-process fixture itself.

use std::process::Command;
use std::time::Duration;

use sqlx::PgPool;

use crate::fixture::{child, run_child};

fn container_exists(id: &str) -> bool {
    Command::new("docker")
        .args(["container", "inspect", id])
        .output()
        .unwrap()
        .status
        .success()
}

/// A child killed by its time limit must not leave its container running. This
/// child blocks its only thread, so nothing in it can clean up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_killed_child_leaves_no_container() {
    const TEST: &str = "harness::a_killed_child_leaves_no_container";
    if let Some(env) = child(TEST) {
        let pool = PgPool::connect(&env.database).await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE TABLE child AS SELECT {} AS pid",
            std::process::id()
        )))
        .execute(&pool)
        .await
        .unwrap();
        loop {
            std::thread::park();
        }
    }

    let (started, container) = tokio::sync::oneshot::channel::<(String, String)>();
    let (report, reported) = tokio::sync::oneshot::channel();
    // End the limit only once the child is connected and has reported its PID.
    let limit = async move {
        let (id, url) = container.await.unwrap();
        let wait = async {
            let pool = PgPool::connect(&url).await.unwrap();
            loop {
                let pid = sqlx::query_scalar::<_, i32>("SELECT pid FROM child")
                    .fetch_one(&pool)
                    .await;
                if let Ok(pid) = pid {
                    return pid;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let pid = tokio::time::timeout(Duration::from_secs(60), wait)
            .await
            .expect("the child never started");
        assert!(container_exists(&id), "precondition: it is running");
        report.send((id, pid)).unwrap();
    };
    let run = tokio::spawn(run_child(TEST, true, Some(started), limit));
    let panic = run.await.unwrap_err().into_panic();
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"the child test timed out")
    );

    let (id, pid) = reported.await.unwrap();
    let dead = async {
        loop {
            let state = Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .unwrap();
            let state = String::from_utf8_lossy(&state.stdout).trim().to_owned();
            if state.is_empty() || state.starts_with('Z') {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), dead)
        .await
        .expect("the child was not killed");

    let leaked = container_exists(&id);
    if leaked {
        // Never leave it behind, even when this test fails.
        let removed = Command::new("docker")
            .args(["rm", "--force", &id])
            .output()
            .unwrap();
        assert!(removed.status.success(), "could not remove {id}");
    }
    assert!(!leaked, "container {id} outlived its killed child");
}

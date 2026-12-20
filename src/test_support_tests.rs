use crate::test_support::{CapturedLogs, capture};
use std::sync::mpsc;
use std::time::Duration;

fn first_reach_marker() {
    tracing::warn!(target: "prefixd::test_support::order_control", "first reach marker");
}

fn dropped_subscriber_marker() {
    tracing::warn!(
        target: "prefixd::test_support::dropped_order_control",
        "dropped subscriber marker"
    );
}

/// While a capture is installed, a callsite first reached on another thread
/// with no subscriber stays enabled for the capture.
#[test]
fn callsite_first_reached_without_a_subscriber_is_captured() {
    let logs = CapturedLogs::default();
    let _guard = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .finish(),
    );
    let (reached, reached_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        first_reach_marker();
        reached.send(()).unwrap();
    });
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the other thread did not reach the line");
    worker.join().unwrap();
    first_reach_marker();
    assert!(
        logs.text().contains("first reach marker"),
        "capture lost the line reached first without a subscriber: {}",
        logs.text()
    );
}

/// Another subscriber that reaches the line and is then dropped mid-capture
/// does not hide the line from the active capture.
#[test]
fn capture_survives_another_subscriber_dropped_midway() {
    let logs = CapturedLogs::default();
    let _guard = capture(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .finish(),
    );
    let (dropped, dropped_rx) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let other_logs = CapturedLogs::default();
        {
            let _other = tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_writer(other_logs.clone())
                    .with_max_level(tracing::Level::ERROR)
                    .with_ansi(false)
                    .finish(),
            );
            dropped_subscriber_marker();
        }
        dropped.send(()).unwrap();
        release_rx.recv().unwrap();
    });
    dropped_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the other subscriber was not dropped");
    dropped_subscriber_marker();
    assert!(
        logs.text().contains("dropped subscriber marker"),
        "capture lost the line after another subscriber was dropped: {}",
        logs.text()
    );
    release.send(()).unwrap();
    worker.join().unwrap();
}

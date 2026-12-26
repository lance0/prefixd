//! Start the controller on port 0 and read its actual listener from the log.
use std::{
    future::Future,
    net::SocketAddr,
    process::{ExitStatus, Stdio},
    sync::{Arc, Mutex},
};

use tokio::{
    io::{AsyncBufReadExt, AsyncRead, BufReader},
    process::{Child, Command},
    sync::watch,
    task::JoinHandle,
    time::{Instant, sleep_until},
};

pub fn ephemeral(settings: &mut prefixd::config::Settings) {
    settings.http.listen = "127.0.0.1:0".into();
    settings.observability.log_format = prefixd::config::LogFormat::Json;
}

struct Log {
    text: Mutex<String>,
    version: watch::Sender<u64>,
}

async fn forward<R: AsyncRead + Unpin>(reader: R, log: Arc<Log>) {
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        {
            let mut text = log.text.lock().unwrap();
            text.push_str(&line);
            text.push('\n');
        }
        log.version
            .send_modify(|version| *version = version.wrapping_add(1));
    }
}

fn parse_listener(text: &str) -> Option<SocketAddr> {
    text.lines().rev().find_map(|line| {
        let event: serde_json::Value = serde_json::from_str(line).ok()?;
        let fields = event.get("fields")?;
        let message = fields.get("message")?.as_str()?;
        if !matches!(message, "HTTP server starting" | "HTTPS server starting") {
            return None;
        }
        fields
            .get("listen")?
            .as_str()?
            .parse::<SocketAddr>()
            .ok()
            .filter(|address| address.port() != 0)
    })
}

pub struct Controller {
    child: Child,
    log: Arc<Log>,
    readers: Vec<JoinHandle<()>>,
}

impl Controller {
    pub fn spawn(command: &mut Command) -> Self {
        command
            .env("RUST_LOG", "info")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn().expect("start controller");
        let (version, _) = watch::channel(0_u64);
        let log = Arc::new(Log {
            text: Mutex::new(String::new()),
            version,
        });
        let stdout = child.stdout.take().expect("controller stdout");
        let stderr = child.stderr.take().expect("controller stderr");
        let readers = vec![
            tokio::spawn(forward(stdout, log.clone())),
            tokio::spawn(forward(stderr, log.clone())),
        ];
        Self {
            child,
            log,
            readers,
        }
    }

    pub fn id(&self) -> Option<u32> {
        self.child.id()
    }

    pub fn output(&self) -> String {
        self.log.text.lock().unwrap().clone()
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    async fn drain(&mut self) {
        for reader in self.readers.drain(..) {
            let _ = reader.await;
        }
    }

    pub async fn wait(&mut self) -> std::io::Result<ExitStatus> {
        let status = self.child.wait().await;
        self.drain().await;
        status
    }

    pub async fn wait_until(&mut self, deadline: Instant, what: &str) -> ExitStatus {
        let outcome = tokio::select! {
            biased;
            status = self.child.wait() => ExitOutcome::Exited(status.expect("wait for controller")),
            _ = sleep_until(deadline) => ExitOutcome::TimedOut,
        };
        match outcome {
            ExitOutcome::Exited(status) => {
                self.drain().await;
                status
            }
            ExitOutcome::TimedOut => {
                panic!("controller did not exit before {what}\n{}", self.output())
            }
        }
    }

    pub async fn stop(&mut self) {
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
        self.drain().await;
    }

    pub async fn until<T>(
        &mut self,
        deadline: Instant,
        what: &str,
        work: impl Future<Output = T>,
    ) -> T {
        let outcome = tokio::select! {
            biased;
            status = self.child.wait() => UntilOutcome::Exited(status.expect("wait for controller")),
            _ = sleep_until(deadline) => UntilOutcome::TimedOut,
            result = work => UntilOutcome::Done(result),
        };
        match outcome {
            UntilOutcome::Done(result) => result,
            UntilOutcome::Exited(status) => {
                self.drain().await;
                panic!(
                    "controller exited before {what}: {status}\n{}",
                    self.output()
                )
            }
            UntilOutcome::TimedOut => {
                panic!("controller timed out before {what}\n{}", self.output())
            }
        }
    }

    pub async fn wait_for(&mut self, deadline: Instant, what: &str, needle: &str) -> String {
        let mut version = self.log.version.subscribe();
        loop {
            let found = {
                let text = self.log.text.lock().unwrap();
                text.lines()
                    .find(|line| line.contains(needle))
                    .map(str::to_owned)
            };
            if let Some(line) = found {
                return line;
            }
            let outcome = tokio::select! {
                biased;
                status = self.child.wait() => WatchOutcome::Exited(status.expect("wait for controller")),
                _ = sleep_until(deadline) => WatchOutcome::TimedOut,
                changed = version.changed() => {
                    let _ = changed;
                    WatchOutcome::Changed
                }
            };
            match outcome {
                WatchOutcome::Changed => {}
                WatchOutcome::Exited(status) => {
                    self.drain().await;
                    panic!(
                        "controller exited before {what}: {status}\n{}",
                        self.output()
                    );
                }
                WatchOutcome::TimedOut => {
                    panic!("controller timed out before {what}\n{}", self.output())
                }
            }
        }
    }

    pub async fn address(&mut self, deadline: Instant) -> SocketAddr {
        let mut version = self.log.version.subscribe();
        loop {
            let found = {
                let text = self.log.text.lock().unwrap();
                parse_listener(&text)
            };
            if let Some(address) = found {
                return address;
            }
            let outcome = tokio::select! {
                biased;
                status = self.child.wait() => WatchOutcome::Exited(status.expect("wait for controller")),
                _ = sleep_until(deadline) => WatchOutcome::TimedOut,
                changed = version.changed() => {
                    let _ = changed;
                    WatchOutcome::Changed
                }
            };
            match outcome {
                WatchOutcome::Changed => {}
                WatchOutcome::Exited(status) => {
                    self.drain().await;
                    panic!(
                        "controller exited before listener bind: {status}\n{}",
                        self.output()
                    );
                }
                WatchOutcome::TimedOut => {
                    panic!(
                        "controller timed out before listener bind\n{}",
                        self.output()
                    )
                }
            }
        }
    }
}

enum ExitOutcome {
    Exited(ExitStatus),
    TimedOut,
}

enum UntilOutcome<T> {
    Done(T),
    Exited(ExitStatus),
    TimedOut,
}

enum WatchOutcome {
    Changed,
    Exited(ExitStatus),
    TimedOut,
}

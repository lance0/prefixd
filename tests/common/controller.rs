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
    time::{Instant, sleep_until, timeout_at},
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
        match timeout_at(deadline, self.wait()).await {
            Ok(status) => status.expect("wait for controller"),
            Err(_) => panic!("controller did not exit before {what}\n{}", self.output()),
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
        tokio::select! {
            biased;
            status = self.child.wait() => {
                self.drain().await;
                panic!("controller exited before {what}: {status:?}\n{}", self.output())
            }
            _ = sleep_until(deadline) => {
                panic!("controller timed out before {what}\n{}", self.output())
            }
            result = work => result,
        }
    }

    pub async fn wait_for(&mut self, deadline: Instant, what: &str, needle: &str) -> String {
        self.wait_for_log(deadline, what, |text| {
            text.lines()
                .find(|line| line.contains(needle))
                .map(str::to_owned)
        })
        .await
    }

    pub async fn address(&mut self, deadline: Instant) -> SocketAddr {
        self.wait_for_log(deadline, "listener bind", parse_listener)
            .await
    }

    async fn wait_for_log<T>(
        &mut self,
        deadline: Instant,
        what: &str,
        find: impl Fn(&str) -> Option<T>,
    ) -> T {
        let log = self.log.clone();
        let mut version = log.version.subscribe();
        self.until(deadline, what, async {
            loop {
                let found = find(&log.text.lock().unwrap());
                if let Some(value) = found {
                    return value;
                }
                version.changed().await.expect("the log outlives the wait");
            }
        })
        .await
    }
}

use std::{fs::Metadata, os::unix::fs::PermissionsExt, process::Stdio};

use prefixd::domain::router_report::JunosVersion;
use roxmltree::{Document, Node, ParsingOptions};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdout, Command},
};

use super::{Check, Config, Fault};

pub const BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
pub const JUNOS: &str = "http://xml.juniper.net/junos/25.4R1.12/junos";
/// Any Junos version in the place of the star.
pub const ANY_JUNOS: &str = "http://xml.juniper.net/junos/*/junos";
const END: &[u8] = b"]]>]]>";
const CAP: &str = "urn:ietf:params:netconf:base:1.0";
pub const SSH: &str = "/usr/bin/ssh";
const IO: &str = "incomplete_read";
const INVALID: &str = "invalid_reply";
pub const OPEN_KEY: &str = "The private key must be a regular file that only its owner can open";

pub struct Session {
    child: Child,
    reader: BufReader<ChildStdout>,
    sequence: usize,
}

impl Session {
    pub async fn connect(cfg: &Config) -> Check<Self> {
        let mut session = Self::start(SSH, cfg)?;
        session.hello().await?;
        Ok(session)
    }

    // The caller owns the process before the first wait, so it can end ssh and
    // collect its exit whatever happens next. Tests pass a stand-in for ssh.
    pub fn start(ssh: &str, cfg: &Config) -> Check<Self> {
        // OpenSSH refuses an open key file only if the file belongs to the user that
        // runs it, so this also covers a mounted file of another user.
        let private = |m: Metadata| m.is_file() && m.permissions().mode() & 0o077 == 0;
        if !std::fs::metadata(&cfg.key).is_ok_and(private) {
            return Err(OPEN_KEY.into());
        }
        let mut child = Command::new(ssh)
            .env_clear()
            .args([
                "-F",
                "/dev/null",
                "-T",
                "-a",
                "-x",
                "-s",
                "-p",
                "830",
                "-oBatchMode=yes",
                "-oStrictHostKeyChecking=yes",
                "-oUpdateHostKeys=no",
                "-oGlobalKnownHostsFile=/dev/null",
                "-oIdentityAgent=none",
                "-oIdentitiesOnly=yes",
                "-oPreferredAuthentications=publickey",
                "-oCertificateFile=none",
                "-oConnectTimeout=10",
                "-oServerAliveInterval=15",
                "-oServerAliveCountMax=3",
                &format!("-oUserKnownHostsFile={}", cfg.known_hosts),
                &format!("-oIdentityFile={}", cfg.key),
                "-l",
                &cfg.user,
                &cfg.router.to_string(),
                "netconf",
            ])
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| IO)?;
        let reader = BufReader::new(child.stdout.take().ok_or(IO)?);
        Ok(Self {
            child,
            reader,
            sequence: 0,
        })
    }

    pub async fn hello(&mut self) -> Check<()> {
        let hello = format!(
            r#"<hello xmlns="{BASE}"><capabilities><capability>{CAP}</capability></capabilities></hello>]]>]]>"#
        );
        self.send(&hello).await?;
        let bytes = frame(&mut self.reader).await?;
        let doc = parse(&bytes)?;
        let root = doc.root_element();
        if !root.has_tag_name((BASE, "hello"))
            || !root.children().any(|n| {
                n.has_tag_name((BASE, "session-id"))
                    && n.text()
                        .is_some_and(|id| id.trim().parse::<std::num::NonZeroU32>().is_ok())
            })
            || !root
                .descendants()
                .any(|n| n.has_tag_name((BASE, "capability")) && n.text() == Some(CAP))
        {
            return Err(INVALID.into());
        }
        Ok(())
    }

    async fn send(&mut self, text: &str) -> Check<()> {
        let input = self.child.stdin.as_mut().ok_or(IO)?;
        Ok(input.write_all(text.as_bytes()).await.map_err(|_| IO)?)
    }

    /// Returns when the router ends the session or speaks without a request.
    pub async fn ended(&mut self) {
        while let Ok(bytes) = self.reader.fill_buf().await {
            if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_whitespace) {
                return;
            }
            let n = bytes.len();
            self.reader.consume(n);
        }
    }

    /// End ssh and collect its exit, so that no process is left behind.
    pub async fn close(mut self) {
        let _ = self.child.kill().await;
    }

    pub async fn read(&mut self, op: &str) -> Check<Reply> {
        self.sequence += 1;
        let request = format!(
            r#"<rpc xmlns="{BASE}" message-id="{}">{op}</rpc>]]>]]>"#,
            self.sequence
        );
        self.send(&request).await?;
        let bytes = frame(&mut self.reader).await?;
        Ok(Reply {
            bytes,
            id: self.sequence,
        })
    }
}

// Restrict the wire grammar before allocating a document. On this Junos
// build each markup token ends at the next '>'. Reject other forms rather
// than interpreting declarations or guessing at quoted delimiters. Only
// the XML parser below supplies evidence.
#[derive(Default)]
struct Budget {
    started: bool,
    depth: usize,
    rows: usize,
}

impl Budget {
    fn consume(&mut self, segment: &[u8]) -> Check<()> {
        let token = std::str::from_utf8(segment).map_err(|_| INVALID)?;
        let (_, tag) = token.split_once('<').ok_or(INVALID)?;
        if tag.contains('<') {
            return Err(INVALID.into());
        }
        if tag.starts_with("!--") && tag.ends_with("-->") {
            return Ok(());
        }
        let first = !std::mem::replace(&mut self.started, true);
        if first && tag.starts_with("?xml ") && tag.ends_with("?>") {
            return Ok(());
        }
        if tag.starts_with('!') || tag.starts_with('?') {
            return Err(INVALID.into());
        }
        if tag.starts_with('/') {
            self.depth = self.depth.checked_sub(1).ok_or(INVALID)?;
            return Ok(());
        }
        let name = tag
            .split(['/', '>', ' ', '\t', '\n', '\r'])
            .next()
            .ok_or(INVALID)?;
        if matches!(
            name.rsplit(':').next(),
            Some("rt" | "counter" | "policer" | "bgp-peer" | "instance-rib" | "filter-information")
        ) {
            self.rows += 1;
        }
        if self.rows > 4096 || self.depth >= 31 {
            return Err("xml_limit".into());
        }
        if !tag.ends_with("/>") {
            self.depth += 1;
        }
        Ok(())
    }
}

pub async fn frame(reader: &mut (impl AsyncBufRead + Unpin)) -> Check<String> {
    let mut bytes = Vec::new();
    let mut start = 0;
    let mut budget = Budget::default();
    loop {
        let buf = reader.fill_buf().await.map_err(|_| IO)?;
        if buf.is_empty() {
            return Err(IO.into());
        }
        let n = buf
            .iter()
            .position(|b| *b == b'>')
            .map_or(buf.len(), |i| i + 1);
        if bytes.len() + n > 4 * 1024 * 1024 {
            return Err("size_limit".into());
        }
        bytes.extend_from_slice(&buf[..n]);
        reader.consume(n);
        if bytes.ends_with(END) {
            bytes.truncate(bytes.len() - END.len());
            return String::from_utf8(bytes).map_err(|_| INVALID.into());
        }
        // The base 1.0 terminator itself contains two '>' bytes.
        if bytes.last() == Some(&b'>') && !bytes.ends_with(b"]]>") {
            budget.consume(&bytes[start..])?;
            start = bytes.len();
        }
    }
}

fn parse(bytes: &str) -> Check<Document<'_>> {
    let options = ParsingOptions {
        nodes_limit: 120_000,
        ..Default::default()
    };
    // An XML declaration must come first, but replies begin with a line break.
    let doc = Document::parse_with_options(bytes.trim_start(), options).map_err(|_| INVALID)?;
    for n in doc.descendants().filter(Node::is_element) {
        let element = match n.tag_name().name() {
            "rpc-error" => "rpc-error",
            "route-table-error" => "route-table-error",
            "error" => "error",
            _ => continue,
        };
        return Err(Fault {
            code: "router_error",
            element,
        });
    }
    Ok(doc)
}

pub struct Reply {
    pub bytes: String,
    pub id: usize,
}

// A star in `wanted` stands for one Junos version.
fn same_space(wanted: &str, found: Option<&str>) -> bool {
    match (wanted.split_once('*'), found) {
        (Some((before, after)), Some(found)) => found
            .strip_prefix(before)
            .and_then(|rest| rest.strip_suffix(after))
            .is_some_and(|version| JunosVersion::try_from(version.to_owned()).is_ok()),
        (_, found) => found == Some(wanted),
    }
}

pub fn reply<T>(
    wire: &Reply,
    ns: &str,
    name: &str,
    decode: impl FnOnce(Node<'_, '_>) -> Check<T>,
) -> Check<T> {
    reply_in(wire, [JUNOS, ns], name, decode)
}

/// `reply` with the wanted namespaces of the envelope and of its content.
pub fn reply_in<T>(
    wire: &Reply,
    [junos, ns]: [&str; 2],
    name: &str,
    decode: impl FnOnce(Node<'_, '_>) -> Check<T>,
) -> Check<T> {
    let doc = parse(&wire.bytes)?;
    let root = doc.root_element();
    if root.attribute("message-id") != Some(wire.id.to_string().as_str()) {
        return Err(INVALID.into());
    }
    let payload = root.first_element_child().ok_or(INVALID)?;
    if !root.has_tag_name((BASE, "rpc-reply"))
        || !same_space(junos, root.lookup_namespace_uri(Some("junos")))
    {
        return Err("unqualified_reply".into());
    }
    if payload.next_sibling_element().is_some()
        || payload.tag_name().name() != name
        || !same_space(ns, payload.tag_name().namespace())
        || payload
            .descendants()
            .any(|n| n.is_element() && n.tag_name().namespace() != payload.tag_name().namespace())
    {
        return Err(INVALID.into());
    }
    decode(payload)
}

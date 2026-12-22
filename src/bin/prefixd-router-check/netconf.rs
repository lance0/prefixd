use std::process::Stdio;

use roxmltree::{Document, Node, ParsingOptions};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdout, Command},
};

use super::{Check, Config};

pub const BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
pub const JUNOS: &str = "http://xml.juniper.net/junos/25.4R1.12/junos";
const END: &[u8] = b"]]>]]>";
const CAP: &str = "urn:ietf:params:netconf:base:1.0";
const IO: &str = "incomplete_read";
const INVALID: &str = "invalid_reply";

pub struct Session {
    child: Child,
    reader: BufReader<ChildStdout>,
    sequence: usize,
}

impl Session {
    pub async fn connect(cfg: &Config) -> Check<Self> {
        let mut child = Command::new("/usr/bin/ssh")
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
        let mut reader = BufReader::new(child.stdout.take().ok_or(IO)?);
        let hello = format!(
            r#"<hello xmlns="{BASE}"><capabilities><capability>{CAP}</capability></capabilities></hello>]]>]]>"#
        );
        child
            .stdin
            .as_mut()
            .ok_or(IO)?
            .write_all(hello.as_bytes())
            .await
            .map_err(|_| IO)?;
        let bytes = frame(&mut reader).await?;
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
            return Err(INVALID);
        }
        Ok(Self {
            child,
            reader,
            sequence: 0,
        })
    }

    pub async fn read(&mut self, op: &'static str) -> Check<Reply> {
        self.sequence += 1;
        let request = format!(
            r#"<rpc xmlns="{BASE}" message-id="{}">{op}</rpc>]]>]]>"#,
            self.sequence
        );
        self.child
            .stdin
            .as_mut()
            .ok_or(IO)?
            .write_all(request.as_bytes())
            .await
            .map_err(|_| IO)?;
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
    depth: usize,
    rows: usize,
}

impl Budget {
    fn consume(&mut self, segment: &[u8]) -> Check<()> {
        let token = std::str::from_utf8(segment).map_err(|_| INVALID)?;
        let (_, tag) = token.split_once('<').ok_or(INVALID)?;
        if tag.contains('<') {
            return Err(INVALID);
        }
        if tag.starts_with("!--") && tag.ends_with("-->") {
            return Ok(());
        }
        if tag.starts_with('!') || tag.starts_with('?') {
            return Err(INVALID);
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
            return Err("xml_limit");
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
            return Err(IO);
        }
        let n = buf
            .iter()
            .position(|b| *b == b'>')
            .map_or(buf.len(), |i| i + 1);
        if bytes.len() + n > 4 * 1024 * 1024 {
            return Err("size_limit");
        }
        bytes.extend_from_slice(&buf[..n]);
        reader.consume(n);
        if bytes.ends_with(END) {
            bytes.truncate(bytes.len() - END.len());
            return String::from_utf8(bytes).map_err(|_| INVALID);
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
    let doc = Document::parse_with_options(bytes, options).map_err(|_| INVALID)?;
    for n in doc.descendants().filter(Node::is_element) {
        if matches!(
            n.tag_name().name(),
            "rpc-error" | "route-table-error" | "error"
        ) {
            return Err("router_error");
        }
    }
    Ok(doc)
}

pub struct Reply {
    pub bytes: String,
    pub id: usize,
}

pub fn reply<T>(
    wire: &Reply,
    ns: &str,
    name: &str,
    decode: impl FnOnce(Node<'_, '_>) -> Check<T>,
) -> Check<T> {
    let doc = parse(&wire.bytes)?;
    let root = doc.root_element();
    if root.attribute("message-id") != Some(wire.id.to_string().as_str()) {
        return Err(INVALID);
    }
    let payload = root.first_element_child().ok_or(INVALID)?;
    if !root.has_tag_name((BASE, "rpc-reply"))
        || root.lookup_namespace_uri(Some("junos")) != Some(JUNOS)
    {
        return Err("unqualified_reply");
    }
    if payload.next_sibling_element().is_some()
        || !payload.has_tag_name((ns, name))
        || payload
            .descendants()
            .any(|n| n.is_element() && n.tag_name().namespace() != Some(ns))
    {
        return Err(INVALID);
    }
    decode(payload)
}

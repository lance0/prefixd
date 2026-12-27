//! Read ADR 049's five NetBox collections twice and return one stable snapshot.

use super::super::super::Client;
use super::Snapshot;
use reqwest::{Method, StatusCode, header::ACCEPT};
use serde::Deserialize;
use serde_json::Value;
use std::time::Duration;

const STATUS_PATH: &str = "/api/status/";
const TENANTS_PATH: &str = "/api/tenancy/tenants/";
const PREFIXES_PATH: &str = "/api/ipam/prefixes/";
const ADDRESSES_PATH: &str = "/api/ipam/ip-addresses/";
const RANGES_PATH: &str = "/api/ipam/ip-ranges/";
const SERVICES_PATH: &str = "/api/ipam/services/";
const API_VERSION: &str = "4.7";

#[derive(Clone, Copy)]
struct Limits {
    page_size: usize,
    max_pages: usize,
    max_rows: usize,
    max_page_bytes: usize,
    max_bytes: usize,
    timeout: Duration,
}

const LIMITS: Limits = Limits {
    page_size: 1_000,
    max_pages: 4_000,
    max_rows: 250_000,
    max_page_bytes: 1 << 24,
    max_bytes: 1 << 28,
    timeout: Duration::from_secs(30),
};

#[derive(Default)]
struct Budget {
    pages: usize,
    rows: usize,
    bytes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    count: u64,
    next: Value,
    #[serde(default, rename = "previous")]
    _previous: Option<Value>,
    results: Vec<Value>,
}

pub(super) async fn read(url: &str, token: &str) -> Result<Snapshot, String> {
    read_with(url, token, configured_builder, LIMITS).await
}

fn configured_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
}

async fn read_with(
    url: &str,
    token: &str,
    builder: impl Fn() -> reqwest::ClientBuilder,
    limits: Limits,
) -> Result<Snapshot, String> {
    let origin = parse_origin(url)?;
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err("NetBox API token contains invalid characters".into());
    }
    let client = Client::with_builder(
        origin.clone(),
        Some(token.to_owned()),
        limits.timeout,
        builder,
    )?;
    let (snapshot, version) = scan(&client, &origin, None, limits).await?;
    let (_, repeated) = scan(&client, &origin, Some(&snapshot), limits).await?;
    if repeated != version {
        return Err("NetBox version changed between reads; run the import again".into());
    }
    Ok(snapshot)
}

fn parse_origin(url: &str) -> Result<String, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "NetBox URL is not valid".to_owned())?;
    let bare = parsed.scheme() == "https"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && parsed.path() == "/"
        && parsed.host_str().is_some();
    if !bare {
        return Err("NetBox URL must be a bare https origin without credentials".into());
    }
    Ok(parsed.origin().ascii_serialization())
}

fn bad(path: &str, reason: &str) -> String {
    format!("NetBox {path}: {reason}")
}

fn check(ok: bool, path: &str, reason: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| bad(path, reason))
}

struct Reader<'a> {
    client: &'a Client,
    origin: &'a str,
    limits: Limits,
    budget: Budget,
}

impl Reader<'_> {
    async fn json(&mut self, request_path: &str) -> Result<Value, String> {
        let endpoint = request_path.split('?').next().unwrap_or(request_path);
        let request = self
            .client
            .request(Method::GET, request_path)
            .header(ACCEPT, "application/json");
        let redirects = self.client.redirect_count();
        let mut response = request
            .send()
            .await
            .map_err(|e| self.client.request_failed(e, redirects).to_string())?;
        let status = response.status();
        if status != StatusCode::OK {
            return Err(bad(endpoint, &format!("HTTP {}", status.as_u16())));
        }
        let header = response.headers().get("API-Version");
        let api_ok = header.and_then(|v| v.to_str().ok()) == Some(API_VERSION);
        if endpoint != STATUS_PATH {
            check(
                api_ok,
                endpoint,
                "API-Version must be 4.7 for port_mappings",
            )?;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| bad(endpoint, "read failed"))?
        {
            let length = body.len().saturating_add(chunk.len());
            let ok = length <= self.limits.max_page_bytes
                && self.budget.bytes.saturating_add(length) <= self.limits.max_bytes;
            check(ok, endpoint, "byte limit")?;
            body.extend_from_slice(&chunk);
        }
        self.budget.bytes += body.len();
        let value: Value =
            serde_json::from_slice(&body).map_err(|_| bad(endpoint, "malformed JSON response"))?;
        if endpoint == STATUS_PATH {
            let version = value["netbox-version"].as_str().unwrap_or_default();
            if !stable_version(version) {
                let mut parts = version.split('.');
                if (0..3).all(|_| parts.next().is_some_and(|s| s.parse::<u16>().is_ok()))
                    && parts.next().is_none()
                {
                    return Err(format!(
                        "NetBox {version} found; this import needs 4.7 for port_mappings"
                    ));
                }
                return Err(bad(
                    endpoint,
                    "expected a stable 4.7 netbox-version for port_mappings",
                ));
            }
            check(
                api_ok,
                endpoint,
                "API-Version must be 4.7 for port_mappings",
            )?;
        }
        Ok(value)
    }

    async fn collection(&mut self, path: &str) -> Result<Vec<Value>, String> {
        let (mut rows, mut offset, mut count, mut page_limit, mut last_id) =
            (Vec::new(), 0usize, None, None, None);
        loop {
            check(
                self.budget.pages < self.limits.max_pages,
                path,
                "page limit",
            )?;
            self.budget.pages += 1;
            let limit = page_limit.unwrap_or(self.limits.page_size);
            let request = format!("{path}?ordering=id&limit={limit}&offset={offset}");
            let page: Page = serde_json::from_value(self.json(&request).await?)
                .map_err(|_| bad(path, "malformed page"))?;
            let page_count = usize::try_from(page.count).map_err(|_| bad(path, "row limit"))?;
            check(count.is_none_or(|c| c == page_count), path, "count changed")?;
            count = Some(page_count);
            let next = page.next.as_str();
            check(page.next.is_null() || next.is_some(), path, "bad next link")?;
            let results = page.results;
            check(results.len() <= limit, path, "too many rows")?;
            if results.is_empty() {
                let empty = page_count == 0 && offset == 0 && next.is_none();
                check(empty, path, "empty page")?;
                return Ok(rows);
            }
            for row in &results {
                let id = row.get("id").and_then(Value::as_u64).filter(|id| *id > 0);
                let id = id.ok_or_else(|| bad(path, "malformed row"))?;
                check(last_id.is_none_or(|last| id > last), path, "bad ID order")?;
                last_id = Some(id);
            }
            let page_len = results.len();
            rows.extend(results);
            self.budget.rows += page_len;
            check(self.budget.rows <= self.limits.max_rows, path, "row limit")?;
            offset += page_len;
            if let Some(link) = next {
                check(rows.len() < page_count, path, "next after end")?;
                let limit = page_limit.unwrap_or(page_len);
                check(page_len == limit, path, "short page")?;
                page_limit = Some(limit);
                next_link(link, self.origin, path, limit, offset)?;
                continue;
            }
            check(rows.len() == page_count, path, "count mismatch")?;
            return Ok(rows);
        }
    }
}

fn next_link(link: &str, origin: &str, path: &str, lim: usize, off: usize) -> Result<(), String> {
    let url = reqwest::Url::parse(link).map_err(|_| bad(path, "invalid next link"))?;
    let query = url.query().unwrap_or("");
    let mut parts: Vec<String> = query.split('&').map(str::to_owned).collect();
    parts.sort_unstable();
    let mut expected = vec![
        format!("limit={lim}"),
        format!("offset={off}"),
        "ordering=id".to_owned(),
    ];
    expected.sort_unstable();
    let same = url.origin().ascii_serialization() == origin
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == path
        && url.fragment().is_none()
        && parts == expected;
    check(same, path, "invalid next link")
}

async fn scan(
    client: &Client,
    origin: &str,
    expected: Option<&Snapshot>,
    limits: Limits,
) -> Result<(Snapshot, String), String> {
    let mut reader = Reader {
        client,
        origin,
        limits,
        budget: Budget::default(),
    };
    let status = reader.json(STATUS_PATH).await?;
    let version = status["netbox-version"].as_str().unwrap().to_owned();
    let mut snapshot = Snapshot::default();
    macro_rules! read {
        ($path:expr, $field:ident) => {{
            let rows = reader.collection($path).await?;
            match expected {
                Some(expected) => check(expected.$field == rows, $path, "changed between reads")?,
                None => snapshot.$field = rows,
            }
        }};
    }
    read!(TENANTS_PATH, tenants);
    read!(PREFIXES_PATH, prefixes);
    read!(ADDRESSES_PATH, addresses);
    read!(RANGES_PATH, ranges);
    read!(SERVICES_PATH, services);
    Ok((snapshot, version))
}

fn stable_version(version: &str) -> bool {
    let Some(patch) = version.strip_prefix("4.7.") else {
        return false;
    };
    !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
#[path = "pages/tests.rs"]
mod tests;

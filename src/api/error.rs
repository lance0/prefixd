//! Shared JSON error boundary for extractor, body and fallback rejections.

use http_body::Body as _;

use axum::{
    Router,
    body::Body,
    extract::{
        Request,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

use super::handlers::ErrorResponse;
use crate::error::ApiErrorCode;

/// Build a standard JSON error response.
pub(crate) fn error_response(code: ApiErrorCode, message: impl Into<String>) -> Response {
    (code.status(), Json(ErrorResponse::new(code, message))).into_response()
}

const MAX_DETAIL_CHARS: usize = 200;

/// Keep a framework rejection reason that came from the client's own input.
/// Control characters are dropped and the text is bounded before it is echoed.
fn bounded_reason(text: &str) -> Option<String> {
    let reason: String = text
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_DETAIL_CHARS)
        .collect();
    let reason = reason.trim();
    (!reason.is_empty()).then(|| reason.to_owned())
}

/// Fixed refusals that prefixd's own deserializers raise. They carry no
/// submitted value, so `decode_failure` keeps them verbatim.
pub(crate) const DETECTOR_SCOPE_REFUSED: &str = "detectors cannot select routing scope";
pub(crate) const VPN_SELECTOR_REFUSED: &str = "VPN selectors require the scope-aware endpoint";

/// Describe a body that did not decode. Serde includes submitted values in
/// type and enum errors, so keep only the JSON path and the error category:
/// `missing field`, `unknown field` and `duplicate field` name the key, a
/// fixed prefixd refusal is kept, anything else is `invalid type or value`. A
/// root error has no path prefix; a path holding a non-identifier map key is
/// reported as `?`. A syntax error keeps serde_json's position-only text and
/// no path.
pub(crate) fn decode_failure(error: &serde_path_to_error::Error<serde_json::Error>) -> String {
    if !error.inner().is_data() {
        return error.inner().to_string();
    }
    data_failure(error)
}

// Both JSON and URL-encoded data use serde_path_to_error. Never pass
// through the inner deserializer's text for a type or enum error.
fn data_failure<E: std::fmt::Display>(error: &serde_path_to_error::Error<E>) -> String {
    let reason = error.inner().to_string();
    let detail = ["unknown field", "missing field", "duplicate field"]
        .into_iter()
        .find_map(|prefix| {
            let (key, _) = reason
                .strip_prefix(prefix)?
                .strip_prefix(" `")?
                .split_once('`')?;
            (key.len() <= 64 && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
                .then(|| format!("{prefix} `{key}`"))
        })
        .or_else(|| {
            [DETECTOR_SCOPE_REFUSED, VPN_SELECTOR_REFUSED]
                .into_iter()
                .find(|fixed| {
                    reason
                        .strip_prefix(fixed)
                        .is_some_and(|rest| rest.starts_with(" at line ") || rest.is_empty())
                })
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "invalid type or value".into());
    let path = error.path().to_string();
    if path == "." {
        detail
    } else if path.len() <= 128
        && path
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.[]".contains(&c))
    {
        format!("{path}: {detail}")
    } else {
        format!("?: {detail}")
    }
}

/// Decode a JSON request body from its bytes into a value that refuses a
/// duplicate object member at any depth, where `serde_json::Value` would keep
/// the last one and a typed decode of a map would too. Trailing data is a
/// syntax error. The error text comes from `decode_failure`.
pub(crate) fn unique_json(body: &[u8]) -> Result<serde_json::Value, String> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let UniqueValue(value) = serde_path_to_error::deserialize(&mut deserializer)
        .map_err(|error| decode_failure(&error))?;
    deserializer.end().map_err(|error| error.to_string())?;
    Ok(value)
}

/// Decode a typed body from its JSON text once `unique_json` finds no
/// duplicate member at any depth, including inside free-form values such as
/// `raw_details` and in unknown members the typed decode ignores. A duplicate
/// is therefore reported before any typed-field error.
pub(crate) fn decode_unique<T: serde::de::DeserializeOwned>(json: &str) -> Result<T, String> {
    unique_json(json.as_bytes())?;
    let mut deserializer = serde_json::Deserializer::from_str(json);
    serde_path_to_error::deserialize(&mut deserializer).map_err(|error| decode_failure(&error))
}

/// Decode a typed body from a value `unique_json` produced, naming the field
/// and path of a failure without its value.
pub(crate) fn decode_value<T: serde::de::DeserializeOwned>(
    value: &serde_json::Value,
) -> Result<T, String> {
    serde_path_to_error::deserialize(value).map_err(|error| decode_failure(&error))
}

/// A JSON value that refuses a duplicate object member.
struct UniqueValue(serde_json::Value);

impl<'de> serde::Deserialize<'de> for UniqueValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        use serde_json::Value;

        struct Unique;
        impl<'de> Visitor<'de> for Unique {
            type Value = Value;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a JSON value")
            }
            fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
                Ok(value.into())
            }
            fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
                Ok(value.into())
            }
            fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
                Ok(value.into())
            }
            fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
                Ok(value.into())
            }
            fn visit_str<E>(self, value: &str) -> Result<Value, E> {
                Ok(value.into())
            }
            fn visit_string<E>(self, value: String) -> Result<Value, E> {
                Ok(value.into())
            }
            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(UniqueValue(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Value::Array(items))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut members = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if members.contains_key(&key) {
                        return Err(A::Error::custom(format_args!("duplicate field `{key}`")));
                    }
                    let UniqueValue(value) = map.next_value()?;
                    members.insert(key, value);
                }
                Ok(Value::Object(members))
            }
        }
        deserializer.deserialize_any(Unique).map(Self)
    }
}

/// Keep only the safe description, not the original rejection (even in Debug).
#[derive(Debug, thiserror::Error)]
#[error("{reason}")]
pub struct ParameterRejection {
    status: StatusCode,
    reason: String,
}

impl IntoResponse for ParameterRejection {
    fn into_response(self) -> Response {
        (self.status, self.reason).into_response()
    }
}

#[derive(Debug, axum::extract::FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(ParameterRejection))]
pub struct Path<T>(pub T);

impl<T> std::ops::Deref for Path<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for Path<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl From<PathRejection> for ParameterRejection {
    fn from(error: PathRejection) -> Self {
        use axum::extract::path::ErrorKind;
        let status = error.status();
        // Only keys supplied by the route template are safe. In particular,
        // custom deserializers (including UUID) may quote the value twice.
        let reason = match error {
            PathRejection::FailedToDeserializePathParams(e) => match e.kind() {
                ErrorKind::DeserializeError { key, .. }
                | ErrorKind::ParseErrorAtKey { key, .. } => {
                    format!("Invalid URL: {key}: invalid type or value")
                }
                ErrorKind::InvalidUtf8InPathParam { key } => {
                    format!("Invalid URL: {key}: invalid UTF-8")
                }
                _ => "Invalid URL: invalid path parameter".into(),
            },
            _ => "Invalid URL: missing path parameters".into(),
        };
        Self { status, reason }
    }
}

#[derive(Debug, axum::extract::FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(ParameterRejection))]
pub struct Query<T>(pub T);

impl<T> std::ops::Deref for Query<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for Query<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl From<QueryRejection> for ParameterRejection {
    fn from(error: QueryRejection) -> Self {
        // serde_urlencoded uses serde's value error. If axum changes its
        // source chain, lose the field name rather than exposing the value.
        let detail = cause::<serde_path_to_error::Error<serde::de::value::Error>>(&error)
            .map_or_else(|| "invalid type or value".into(), data_failure);
        Self {
            status: error.status(),
            reason: format!("Failed to deserialize query string: {detail}"),
        }
    }
}

/// The JSON extractor and response for API handlers. It is `axum::Json`,
/// except that a rejected body never echoes what the client sent.
#[derive(Debug, Clone, Copy, Default)]
pub struct Json<T>(pub T);

impl<T, S> axum::extract::FromRequest<S> for Json<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = JsonBodyRejection;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        <axum::Json<T> as axum::extract::FromRequest<S>>::from_request(request, state)
            .await
            .map(|axum::Json(value)| Self(value))
            .map_err(JsonBodyRejection)
    }
}

impl<T> std::ops::Deref for Json<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: serde::Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        axum::Json(self.0).into_response()
    }
}

/// A JSON request body decoded with `decode_unique`, for detector bodies.
/// Media type and syntax rejections are `Json`'s; a duplicate member or a
/// decode error is the same 422 a `Json` data error returns.
pub struct UniqueJson<T>(pub T);

impl<T, S> axum::extract::FromRequest<S> for UniqueJson<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Response> {
        let Json(raw) = Json::<Box<serde_json::value::RawValue>>::from_request(request, state)
            .await
            .map_err(IntoResponse::into_response)?;
        decode_unique(raw.get()).map(Self).map_err(|reason| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("{DATA_ERROR_PREFIX}{reason}"),
            )
                .into_response()
        })
    }
}

const DATA_ERROR_PREFIX: &str = "Failed to deserialize the JSON body into the target type: ";

/// A rejected JSON request body. Its response keeps axum's status and leading
/// text, which the boundary maps to a code, but a decode error names only the
/// field, path and category (`decode_failure`) and a syntax error only its
/// position. The same text is its `Display`, so logging it is safe too.
#[derive(Debug)]
pub struct JsonBodyRejection(axum::extract::rejection::JsonRejection);

fn cause<E: std::error::Error + 'static>(rejection: &dyn std::error::Error) -> Option<&E> {
    let mut cause = rejection.source();
    while let Some(error) = cause {
        if let Some(found) = error.downcast_ref::<E>() {
            return Some(found);
        }
        cause = error.source();
    }
    None
}

impl JsonBodyRejection {
    /// The `decode_failure` text of a body that parsed but did not decode.
    pub(crate) fn decode_failure(&self) -> Option<String> {
        use axum::extract::rejection::JsonRejection;
        matches!(self.0, JsonRejection::JsonDataError(_)).then(|| {
            cause::<serde_path_to_error::Error<serde_json::Error>>(&self.0)
                .map_or_else(|| "invalid type or value".into(), decode_failure)
        })
    }
}

impl std::fmt::Display for JsonBodyRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use axum::extract::rejection::JsonRejection;
        match &self.0 {
            JsonRejection::JsonDataError(_) => write!(
                formatter,
                "{DATA_ERROR_PREFIX}{}",
                self.decode_failure().unwrap_or_default()
            ),
            JsonRejection::JsonSyntaxError(_) => {
                let position = cause::<serde_path_to_error::Error<serde_json::Error>>(&self.0)
                    .map(|error| error.inner())
                    .or_else(|| cause::<serde_json::Error>(&self.0));
                match position {
                    Some(error) => write!(
                        formatter,
                        "Failed to parse the request body as JSON: {error}"
                    ),
                    None => formatter.write_str("Failed to parse the request body as JSON"),
                }
            }
            other => formatter.write_str(&other.body_text()),
        }
    }
}

impl IntoResponse for JsonBodyRejection {
    fn into_response(self) -> Response {
        (self.0.status(), self.to_string()).into_response()
    }
}

/// The generic code for a status-only response. It never guesses a specific
/// cause: a typed error supplies that. Any other 5xx falls back to
/// `internal_error` and any other 4xx to `validation_failed`; the response
/// keeps its own status, which those two fallback codes may carry.
pub(crate) fn status_fallback(status: StatusCode) -> (ApiErrorCode, &'static str) {
    match status {
        StatusCode::BAD_REQUEST => (ApiErrorCode::ValidationFailed, "invalid request"),
        StatusCode::UNAUTHORIZED => (
            ApiErrorCode::AuthenticationRequired,
            "authentication required",
        ),
        StatusCode::FORBIDDEN => (ApiErrorCode::Forbidden, "forbidden"),
        StatusCode::NOT_FOUND => (ApiErrorCode::NotFound, "not found"),
        StatusCode::METHOD_NOT_ALLOWED => (ApiErrorCode::MethodNotAllowed, "method not allowed"),
        StatusCode::REQUEST_TIMEOUT => (ApiErrorCode::RequestBodyTimeout, "request body timed out"),
        StatusCode::CONFLICT => (ApiErrorCode::Conflict, "conflict"),
        StatusCode::PAYLOAD_TOO_LARGE => (ApiErrorCode::PayloadTooLarge, "request body too large"),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => (
            ApiErrorCode::UnsupportedMediaType,
            "unsupported media type; expected application/json",
        ),
        StatusCode::UNPROCESSABLE_ENTITY => (ApiErrorCode::InvalidBody, "invalid request body"),
        StatusCode::TOO_MANY_REQUESTS => (ApiErrorCode::RateLimited, "rate_limited"),
        StatusCode::SERVICE_UNAVAILABLE => (ApiErrorCode::Unavailable, "unavailable"),
        _ if status.is_server_error() => (ApiErrorCode::InternalError, "internal error"),
        _ => (ApiErrorCode::ValidationFailed, "invalid request"),
    }
}

/// Convert any empty or non-JSON error response on the API path into the
/// standard `{code, error}` shape. Status, headers and extensions are kept;
/// route-specific JSON responses and non-API paths are left untouched.
pub async fn error_boundary(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let api_path = path == "/v1" || path.starts_with("/v1/");
    let response = next.run(request).await;
    if !api_path {
        return response;
    }
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error()) {
        return response;
    }
    let is_json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/json"));
    let empty = response
        .body()
        .size_hint()
        .exact()
        .is_some_and(|len| len == 0);
    if is_json && !empty {
        return response;
    }

    let (mut parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 64 * 1024)
        .await
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    let (code, message) = if status == StatusCode::BAD_REQUEST
        && text.starts_with("Failed to parse the request body as JSON")
    {
        (ApiErrorCode::MalformedJson, "malformed JSON request body")
    } else {
        status_fallback(status)
    };
    let mut error = ErrorResponse::new(code, message);
    if matches!(
        status,
        StatusCode::BAD_REQUEST
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
            | StatusCode::UNPROCESSABLE_ENTITY
    ) && let Some(reason) = bounded_reason(&text)
    {
        error = error.with_details(serde_json::json!({ "reason": reason }));
    }
    let body = serde_json::to_vec(&error).expect("serializing a fixed error body cannot fail");
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(body))
}

async fn not_found_fallback() -> Response {
    error_response(ApiErrorCode::RouteNotFound, "route not found")
}

async fn method_not_allowed_fallback() -> Response {
    error_response(ApiErrorCode::MethodNotAllowed, "method not allowed")
}

/// Attach JSON 404/405 fallbacks to a router after state and route layers.
pub(crate) fn with_fallbacks<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router
        .fallback(not_found_fallback)
        .method_not_allowed_fallback(method_not_allowed_fallback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AppState;
    use crate::api::openapi::ApiDoc;
    use crate::config::{AuthMode, BgpMode, Inventory, Playbooks, Settings, parse_yaml};
    use crate::db::MockRepository;
    use crate::domain::TokenScope;
    use axum::body::Body;
    use axum::http::{HeaderMap, Method, StatusCode, header};
    use serde_json::Value;
    use std::sync::Arc;
    use tower::ServiceExt;
    use utoipa::OpenApi;

    fn base_app() -> (Router, Arc<MockRepository>) {
        app()
    }

    fn app() -> (Router, Arc<MockRepository>) {
        let mut settings: Settings =
            parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = AuthMode::None;
        settings.http.rate_limit.events_per_second = 1_000;
        settings.http.rate_limit.burst = 1_000;
        let repo = Arc::new(MockRepository::new());
        let state = AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            repo.clone(),
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        (crate::api::create_test_router(state), repo)
    }

    async fn send(app: &Router, method: Method, path: &str, body: Body) -> (StatusCode, Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn boundary_rejections_carry_codes() {
        let (app, _) = app();
        let (status, body) = send(
            &app,
            Method::POST,
            "/v1/events",
            Body::from(r#"{"source":"fastnetmon""#),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "malformed_json", "{body}");

        let (status, body) = send(
            &app,
            Method::GET,
            "/v1/events?limit=not-a-number",
            Body::empty(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "validation_failed", "{body}");

        let (status, body) = send(
            &app,
            Method::GET,
            "/v1/mitigations/not-a-uuid",
            Body::empty(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "validation_failed", "{body}");

        let (status, body) = send(&app, Method::GET, "/v1/does-not-exist", Body::empty()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], "route_not_found", "{body}");

        let (status, body) = send(&app, Method::POST, "/v1/health", Body::empty()).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{body}");
        assert_eq!(body["code"], "method_not_allowed", "{body}");

        let (status, body) = send(
            &app,
            Method::POST,
            "/v1/events",
            Body::from(vec![b'x'; 1024 * 1024 + 1]),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
        assert_eq!(body["code"], "payload_too_large", "{body}");
    }

    #[tokio::test]
    async fn framework_detail_is_kept_in_details_reason() {
        let (app, _) = app();
        let (status, body) = send(
            &app,
            Method::POST,
            "/v1/mitigations",
            Body::from(
                r#"{"reason":"test","victim_ip":"203.0.113.1","action":"discard","ttl_seconds":60}"#,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["code"], "invalid_body", "{body}");
        let reason = body["details"]["reason"].as_str().unwrap_or_default();
        assert!(reason.contains("missing field `protocol`"), "{body}");
    }

    /// A detector body that is JSON but does not decode names the field and
    /// the serde category on every ingest path, and never echoes the value.
    #[tokio::test]
    async fn detector_decode_errors_name_the_field_not_the_value() {
        const CANARY: &str = "canary-5e1f";
        let (app, _) = app();
        let event = serde_json::json!({"timestamp":"2026-11-08T00:00:00Z",
            "source":"fastnetmon", "victim_ip":"203.0.113.1", "vector":"udp_flood"});
        let mut missing = event.clone();
        missing.as_object_mut().unwrap().remove("victim_ip");
        let mut wrong_type = event.clone();
        wrong_type["bps"] = CANARY.into();
        let mut bad_variant = event.clone();
        bad_variant["vector"] = CANARY.into();
        let cases = [
            (missing, "missing field `victim_ip`"),
            (wrong_type, "bps: invalid type or value"),
            (bad_variant, "vector: invalid type or value"),
        ];

        for (body, expected) in &cases {
            let (status, response) = send(
                &app,
                Method::POST,
                "/v1/events",
                Body::from(body.to_string()),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{response}");
            assert_eq!(response["code"], "invalid_body", "{response}");
            let reason = response["details"]["reason"].as_str().unwrap_or_default();
            assert!(reason.contains(expected), "{expected}: {response}");
            assert!(!response.to_string().contains(CANARY), "{response}");
        }

        let batch = serde_json::json!({"events": cases.iter().map(|(b, _)| b).collect::<Vec<_>>()});
        let (_, response) = send(
            &app,
            Method::POST,
            "/v1/events/batch",
            Body::from(batch.to_string()),
        )
        .await;
        assert!(!response.to_string().contains(CANARY), "{response}");
        for (index, (_, expected)) in cases.iter().enumerate() {
            let item = &response["results"][index];
            assert_eq!(item["code"], "invalid_body", "{response}");
            assert_eq!(item["error"], *expected, "{response}");
        }

        let (status, response) = send(
            &app,
            Method::POST,
            "/v1/signals/fastnetmon",
            Body::from(
                serde_json::json!({"action":"ban","ip":"203.0.113.1",
                "attack_details":{"incoming_udp_pps":CANARY}})
                .to_string(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(
            response["error"]
                .as_str()
                .is_some_and(|error| error.ends_with("malformed FastNetMon payload: attack_details.incoming_udp_pps: invalid type or value")),
            "{response}"
        );
        assert!(!response.to_string().contains(CANARY), "{response}");

        // The failing field holds the canary, so serde's own text would echo it.
        let (status, response) = send(
            &app,
            Method::POST,
            "/v1/signals/alertmanager",
            Body::from(serde_json::json!({"version":"4","alerts":[CANARY]}).to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(
            response["error"].as_str().is_some_and(|error| error
                .ends_with("malformed Alertmanager payload: alerts[0]: invalid type or value")),
            "{response}"
        );
        assert!(!response.to_string().contains(CANARY), "{response}");
    }

    /// Every `Json<T>` body rejection goes through the one sanitizing
    /// extractor: corroborator and batch envelopes, and a non-ingest route.
    #[tokio::test]
    async fn json_body_rejections_name_the_field_not_the_value() {
        const CANARY: &str = "canary-9b3d";
        let (app, _) = app();
        let cases = [
            (
                "/v1/signals/corroborator",
                serde_json::json!({"source":"x","confidence":CANARY}),
                "confidence: invalid type or value",
            ),
            (
                "/v1/events/batch",
                serde_json::json!({"events":CANARY}),
                "events: invalid type or value",
            ),
            (
                "/v1/mitigations",
                serde_json::json!({"reason":"test","victim_ip":"203.0.113.1",
                    "action":"discard","protocol":"udp","ttl_seconds":CANARY}),
                "ttl_seconds: invalid type or value",
            ),
        ];
        let mut failures = Vec::new();
        for (path, body, expected) in cases {
            let (status, response) =
                send(&app, Method::POST, path, Body::from(body.to_string())).await;
            let reason =
                format!("Failed to deserialize the JSON body into the target type: {expected}");
            if status != StatusCode::UNPROCESSABLE_ENTITY
                || response["code"] != "invalid_body"
                || response["details"]["reason"] != reason
                || response.to_string().contains(CANARY)
            {
                failures.push(format!("{path}: {status} {response}"));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");

        // A syntax error keeps its position and nothing it read.
        let (status, response) = send(
            &app,
            Method::POST,
            "/v1/signals/corroborator",
            Body::from(format!(r#"{{"source":{CANARY}}}"#)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert_eq!(response["code"], "malformed_json", "{response}");
        assert_eq!(
            response["details"]["reason"],
            "Failed to parse the request body as JSON: expected value at line 1 column 11",
            "{response}"
        );
    }

    #[tokio::test]
    async fn parameter_rejections_name_only_the_field_and_category() {
        let (app, _) = app();
        for (uri, reason) in [
            (
                "/v1/mitigations/canaryzz",
                "Invalid URL: id: invalid type or value",
            ),
            (
                "/v1/events?limit=canaryzz",
                "Failed to deserialize query string: limit: invalid type or value",
            ),
        ] {
            let (status, response) = send(&app, Method::GET, uri, Body::empty()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {response}");
            assert_eq!(response["code"], "validation_failed", "{uri}: {response}");
            assert_eq!(response["details"]["reason"], reason, "{uri}");
        }
    }

    // Integer parsers need not echo the input. An enum's unknown-variant
    // error does, so exercise it even when the API only uses numeric filters.
    #[tokio::test]
    async fn query_enum_rejection_does_not_echo_the_variant() {
        #[derive(serde::Deserialize)]
        enum Mode {
            Live,
        }
        #[derive(serde::Deserialize)]
        struct Filter {
            mode: Mode,
        }
        let app = Router::new()
            .route(
                "/v1/filter",
                axum::routing::get(|Query(filter): Query<Filter>| async move {
                    match filter.mode {
                        Mode::Live => StatusCode::OK,
                    }
                }),
            )
            .layer(axum::middleware::from_fn(error_boundary));
        let (status, response) =
            send(&app, Method::GET, "/v1/filter?mode=canaryzz", Body::empty()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(response["code"], "validation_failed");
        assert_eq!(
            response["details"]["reason"],
            "Failed to deserialize query string: mode: invalid type or value"
        );
    }

    #[tokio::test]
    async fn no_route_echoes_a_rejected_parameter() {
        const CANARY: &str = "canary-walk-41c7";
        let (app, _, _config_dir) = walk_app(AuthMode::None);
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let mut failures = Vec::new();
        let mut paths = 0;
        let mut queries = 0;
        for (path, item) in doc["paths"].as_object().unwrap() {
            for (method, operation) in item.as_object().unwrap() {
                let Some(params) = operation["parameters"].as_array() else {
                    continue;
                };
                for param in params {
                    let name = param["name"].as_str().unwrap();
                    let uri = match param["in"].as_str().unwrap() {
                        "path" => {
                            paths += 1;
                            // Strings accept any valid UTF-8, UUIDs reject the plain canary.
                            let value = if name == "id" {
                                CANARY.to_owned()
                            } else {
                                format!("{CANARY}%FF")
                            };
                            concrete_path(&path.replace(&format!("{{{name}}}"), &value))
                        }
                        "query" => {
                            queries += 1;
                            // Even a free-form string must reject a duplicate key.
                            format!("{}?{name}={CANARY}&{name}={CANARY}", concrete_path(path))
                        }
                        _ => continue,
                    };
                    let (status, body, headers) = walk_request(&app, method, &uri, None).await;
                    let redirect =
                        path == "/v1/auth/oidc/callback" && status == StatusCode::SEE_OTHER;
                    if (!redirect
                        && (status != StatusCode::BAD_REQUEST
                            || body["code"] != "validation_failed"))
                        || body.to_string().contains(CANARY)
                        || headers
                            .values()
                            .any(|v| v.to_str().is_ok_and(|s| s.contains(CANARY)))
                    {
                        failures.push(format!("{method} {path} {name}: {status} {body}"));
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
        assert!(paths > 0 && queries > 0);
    }

    /// A JSON string where a body object belongs makes serde quote the string,
    /// so no documented write route may answer with the submitted text.
    #[tokio::test]
    async fn no_write_route_echoes_a_rejected_body() {
        const CANARY: &str = "canary-walk-41c7";
        let (app, _, _config_dir) = walk_app(AuthMode::None);
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let mut refused = 0;
        for (path, item) in doc["paths"].as_object().unwrap() {
            if !path.starts_with("/v1/") {
                continue;
            }
            for method in item.as_object().unwrap().keys() {
                let method = match method.as_str() {
                    "post" => Method::POST,
                    "put" => Method::PUT,
                    "patch" => Method::PATCH,
                    _ => continue,
                };
                let body = Body::from(format!("\"{CANARY}\""));
                let (status, response) =
                    send(&app, method.clone(), &concrete_path(path), body).await;
                assert!(
                    !response.to_string().contains(CANARY),
                    "{method} {path}: {status} {response}"
                );
                refused += usize::from(status == StatusCode::UNPROCESSABLE_ENTITY);
            }
        }
        assert!(refused > 20, "{refused}");
    }

    /// A status-only response gets the one generic code for its status, never
    /// a guessed cause and never a second code for a condition a typed code
    /// already names.
    #[test]
    fn status_fallback_uses_only_generic_codes() {
        for (status, code) in [
            (StatusCode::BAD_REQUEST, ApiErrorCode::ValidationFailed),
            (
                StatusCode::UNAUTHORIZED,
                ApiErrorCode::AuthenticationRequired,
            ),
            (StatusCode::FORBIDDEN, ApiErrorCode::Forbidden),
            (StatusCode::NOT_FOUND, ApiErrorCode::NotFound),
            (StatusCode::CONFLICT, ApiErrorCode::Conflict),
            (StatusCode::TOO_MANY_REQUESTS, ApiErrorCode::RateLimited),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                ApiErrorCode::InternalError,
            ),
            (StatusCode::NOT_IMPLEMENTED, ApiErrorCode::InternalError),
            (StatusCode::BAD_GATEWAY, ApiErrorCode::InternalError),
            (StatusCode::GATEWAY_TIMEOUT, ApiErrorCode::InternalError),
            (StatusCode::SERVICE_UNAVAILABLE, ApiErrorCode::Unavailable),
        ] {
            assert_eq!(status_fallback(status).0, code, "{status}");
        }
        // The status is never rewritten, so every fallback code must allow it.
        for status in (400..=599).filter_map(|code| StatusCode::from_u16(code).ok()) {
            let (code, _) = status_fallback(status);
            assert!(code.allows_status(status), "{status} -> {code:?}");
        }
    }

    #[test]
    fn framework_reason_drops_controls_and_is_bounded() {
        let text = format!("\u{7}{}\n{}", "x".repeat(220), "y".repeat(10));
        let reason = bounded_reason(&text).unwrap();
        assert_eq!(reason.chars().count(), MAX_DETAIL_CHARS);
        assert!(!reason.chars().any(char::is_control), "{reason:?}");
        assert_eq!(bounded_reason(" \n\t "), None);
    }

    #[derive(Clone)]
    struct Marker;

    #[tokio::test]
    async fn boundary_keeps_headers_and_extensions() {
        let app = Router::new()
            .route(
                "/v1/marker",
                axum::routing::get(|| async {
                    let mut response = StatusCode::TOO_MANY_REQUESTS.into_response();
                    response
                        .headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from_static("7"));
                    response
                        .headers_mut()
                        .insert(header::ALLOW, HeaderValue::from_static("GET"));
                    response.extensions_mut().insert(Marker);
                    response
                }),
            )
            .layer(axum::middleware::from_fn(error_boundary));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/marker")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "7");
        assert_eq!(response.headers()[header::ALLOW], "GET");
        assert!(response.extensions().get::<Marker>().is_some());
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], "rate_limited", "{body}");
    }

    /// The walk sends admin writes in `none` and `mtls`, so configuration
    /// writes land in a temporary directory that lives as long as the router.
    fn walk_app(mode: AuthMode) -> (Router, String, tempfile::TempDir) {
        let mut settings: Settings =
            parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = mode;
        if mode == AuthMode::Mtls {
            // Router requests stand for requests after native TLS verified the
            // client certificate; the paths are never opened.
            settings.http.tls = Some(crate::config::TlsConfig {
                cert_path: "cert.pem".into(),
                key_path: "key.pem".into(),
                ca_path: Some("ca.pem".into()),
            });
        }
        settings.http.rate_limit.events_per_second = 10_000;
        settings.http.rate_limit.burst = 10_000;
        let config_dir = tempfile::tempdir().unwrap();
        let repo = Arc::new(MockRepository::new());
        let operator = repo.mint_token_for_test("walk-operator", TokenScope::Operator, None);
        let state = AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            repo,
            Arc::new(crate::bgp::MockAnnouncer::new()),
            config_dir.path().into(),
        )
        .unwrap();
        (crate::api::create_test_router(state), operator, config_dir)
    }

    fn concrete_path(path: &str) -> String {
        let mut out = String::new();
        let mut rest = path;
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            let after = &rest[open + 1..];
            let Some(close) = after.find('}') else {
                out.push_str(after);
                return out;
            };
            let name = &after[..close];
            let value = if name.ends_with("id") {
                "00000000-0000-0000-0000-000000000000"
            } else if name.contains("prefix") || name.contains("ip") {
                "203.0.113.1"
            } else {
                "sample"
            };
            out.push_str(value);
            rest = &after[close + 1..];
        }
        out.push_str(rest);
        out
    }

    async fn walk_request(
        app: &Router,
        method: &str,
        path: &str,
        token: Option<&str>,
    ) -> (StatusCode, Value, HeaderMap) {
        let method = Method::from_bytes(method.to_ascii_uppercase().as_bytes()).unwrap();
        let body = if method == Method::POST || method == Method::PUT || method == Method::PATCH {
            Body::from("{}")
        } else {
            Body::empty()
        };
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let response = app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value, headers)
    }

    #[derive(Default, Debug)]
    struct Walk {
        checked: usize,
        unauthenticated: usize,
        wrong_role: usize,
        forbidden: usize,
        not_found: usize,
        session_required: usize,
    }

    /// Send every documented `/v1` method once without a credential and, when
    /// `token` is given, once with that Operator token. Every error answer must
    /// be a JSON object; every 401, 403 and 404 must carry a code.
    async fn walk(app: &Router, token: Option<&str>) -> Walk {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let mut walk = Walk::default();
        for (path, item) in doc["paths"].as_object().unwrap() {
            if !path.starts_with("/v1/") {
                continue;
            }
            let concrete = concrete_path(path);
            for method in item.as_object().unwrap().keys() {
                if !matches!(method.as_str(), "get" | "post" | "put" | "delete" | "patch") {
                    continue;
                }
                let credentials = if token.is_some() {
                    vec![None, token]
                } else {
                    vec![None]
                };
                for credential in credentials {
                    let (status, body, headers) =
                        walk_request(app, method, &concrete, credential).await;
                    if !(status.is_client_error() || status.is_server_error()) {
                        continue;
                    }
                    let label = format!(
                        "{method} {concrete} {}: {status} {body}",
                        if credential.is_some() {
                            "with operator"
                        } else {
                            "bare"
                        }
                    );
                    assert!(
                        headers
                            .get(header::CONTENT_TYPE)
                            .and_then(|value| value.to_str().ok())
                            .is_some_and(|value| value.starts_with("application/json")),
                        "{label}"
                    );
                    assert!(body.is_object(), "{label}");
                    walk.checked += 1;
                    if matches!(
                        status,
                        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                    ) {
                        assert!(body["code"].is_string(), "{label}");
                    }
                    match (status, credential) {
                        (StatusCode::UNAUTHORIZED, None) => walk.unauthenticated += 1,
                        (StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN, Some(_)) => {
                            walk.wrong_role += 1
                        }
                        _ => {}
                    }
                    if status == StatusCode::FORBIDDEN {
                        walk.forbidden += 1;
                        if body["code"] == "session_required" {
                            walk.session_required += 1;
                        }
                    }
                    if status == StatusCode::NOT_FOUND {
                        walk.not_found += 1;
                    }
                }
            }
        }
        walk
    }

    /// `credentials` walks bare and with an Operator token, every method.
    /// `none` and `mtls` resolve every request to an Admin without a session at
    /// the router (the TLS listener verifies the client before it), so their
    /// walk is the bare one, and identity management must refuse it with
    /// `session_required`.
    #[tokio::test]
    async fn every_v1_route_error_is_json_with_code() {
        for mode in [AuthMode::None, AuthMode::Mtls] {
            let (app, _, _config_dir) = walk_app(mode);
            let walk = walk(&app, None).await;
            assert!(walk.checked > 20, "{mode:?}: {walk:?}");
            assert!(walk.not_found > 0, "{mode:?}: {walk:?}");
            assert!(walk.session_required > 0, "{mode:?}: {walk:?}");
        }

        let (app, operator, _config_dir) = walk_app(AuthMode::Credentials);
        let walk = walk(&app, Some(&operator)).await;
        assert!(walk.checked > 20, "{walk:?}");
        assert!(walk.wrong_role > 0, "{walk:?}");
        assert!(walk.unauthenticated > 0, "{walk:?}");
        assert!(walk.forbidden > 0, "{walk:?}");
        assert!(walk.not_found > 0, "{walk:?}");

        let (status, body, _) = walk_request(&app, "get", "/v1/operators", Some(&operator)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "forbidden", "{body}");
        let (status, body, _) = walk_request(&app, "get", "/v1/auth/me", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["code"], "authentication_required", "{body}");
        let (status, body, _) = walk_request(
            &app,
            "get",
            "/v1/mitigations/00000000-0000-0000-0000-000000000000",
            Some(&operator),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], "not_found", "{body}");

        let (status, body) = send(
            &app,
            Method::POST,
            "/v1/auth/login",
            Body::from(r#"{"username":"nobody","password":"wrong"}"#),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["code"], "invalid_credentials", "{body}");
        let (none_app, _) = base_app();
        let (status, body) = send(
            &none_app,
            Method::POST,
            "/v1/auth/login",
            Body::from(r#"{"username":"nobody","password":"wrong"}"#),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "login_disabled", "{body}");
    }

    #[tokio::test]
    async fn rate_limit_body_carries_code() {
        let mut settings: Settings =
            parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = AuthMode::None;
        settings.http.rate_limit.events_per_second = 1;
        settings.http.rate_limit.burst = 1;
        let state = AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            Arc::new(MockRepository::new()),
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        let app = crate::api::create_test_router(state);
        let _ = send(&app, Method::GET, "/v1/mitigations", Body::empty()).await;
        let (status, body) = send(&app, Method::GET, "/v1/mitigations", Body::empty()).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(body["code"], "rate_limited", "{body}");
        assert!(body["retry_after_seconds"].is_u64(), "{body}");
        assert!(body["error"].is_string(), "{body}");
    }
}

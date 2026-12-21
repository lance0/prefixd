//! Shared JSON error boundary for extractor, body and fallback rejections.

use http_body::Body as _;

use axum::{
    Json, Router,
    body::Body,
    extract::Request,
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

fn status_fallback(status: StatusCode) -> (ApiErrorCode, &'static str) {
    match status {
        StatusCode::BAD_REQUEST => (ApiErrorCode::ValidationFailed, "invalid request"),
        StatusCode::UNAUTHORIZED => (ApiErrorCode::Unauthorized, "unauthorized"),
        StatusCode::FORBIDDEN => (ApiErrorCode::Forbidden, "forbidden"),
        StatusCode::NOT_FOUND => (ApiErrorCode::NotFound, "not found"),
        StatusCode::METHOD_NOT_ALLOWED => (ApiErrorCode::MethodNotAllowed, "method not allowed"),
        StatusCode::REQUEST_TIMEOUT => (ApiErrorCode::RequestBodyTimeout, "request body timed out"),
        StatusCode::CONFLICT => (ApiErrorCode::ConflictActiveMitigation, "conflict"),
        StatusCode::PAYLOAD_TOO_LARGE => (ApiErrorCode::PayloadTooLarge, "request body too large"),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => (
            ApiErrorCode::UnsupportedMediaType,
            "unsupported media type; expected application/json",
        ),
        StatusCode::UNPROCESSABLE_ENTITY => (ApiErrorCode::InvalidBody, "invalid request body"),
        StatusCode::TOO_MANY_REQUESTS => (ApiErrorCode::RateLimited, "rate_limited"),
        StatusCode::NOT_IMPLEMENTED => (
            ApiErrorCode::SpeakerObservationUnsupported,
            "not implemented",
        ),
        StatusCode::BAD_GATEWAY => (ApiErrorCode::SpeakerObservationFailed, "bad gateway"),
        StatusCode::SERVICE_UNAVAILABLE => (ApiErrorCode::Unavailable, "unavailable"),
        _ if status.is_server_error() => (ApiErrorCode::Internal, "internal error"),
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

    fn credentials_app() -> (Router, String) {
        let mut settings: Settings =
            parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = AuthMode::Credentials;
        settings.http.rate_limit.events_per_second = 10_000;
        settings.http.rate_limit.burst = 10_000;
        let repo = Arc::new(MockRepository::new());
        let operator = repo.mint_token_for_test("walk-operator", TokenScope::Operator, None);
        let state = AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            repo,
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        (crate::api::create_test_router(state), operator)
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

    #[tokio::test]
    async fn every_v1_route_error_is_json_with_code() {
        let (app, operator) = credentials_app();
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let mut checked = 0;
        let mut wrong_role = 0;
        let mut unauthorized = 0;
        let mut forbidden = 0;
        let mut not_found = 0;
        for (path, item) in doc["paths"].as_object().unwrap() {
            if !path.starts_with("/v1/") {
                continue;
            }
            let concrete = concrete_path(path);
            for method in item.as_object().unwrap().keys() {
                if !matches!(method.as_str(), "get" | "post" | "put" | "delete" | "patch") {
                    continue;
                }
                let (status, body, headers) = walk_request(&app, method, &concrete, None).await;
                if status.is_client_error() || status.is_server_error() {
                    assert!(
                        headers
                            .get(header::CONTENT_TYPE)
                            .and_then(|value| value.to_str().ok())
                            .is_some_and(|value| value.starts_with("application/json")),
                        "{method} {concrete}: {status} {body}"
                    );
                    assert!(body.is_object(), "{method} {concrete}: {status} {body}");
                    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                        assert!(
                            body["code"].is_string(),
                            "{method} {concrete}: {status} {body}"
                        );
                        if status == StatusCode::UNAUTHORIZED {
                            unauthorized += 1;
                        } else {
                            forbidden += 1;
                        }
                    }
                    if status == StatusCode::NOT_FOUND {
                        assert!(body["code"].is_string(), "{method} {concrete}: {body}");
                        not_found += 1;
                    }
                    checked += 1;
                }
                if matches!(method.as_str(), "get" | "delete") {
                    let (status, body, headers) =
                        walk_request(&app, method, &concrete, Some(&operator)).await;
                    if status.is_client_error() || status.is_server_error() {
                        assert!(
                            headers
                                .get(header::CONTENT_TYPE)
                                .and_then(|value| value.to_str().ok())
                                .is_some_and(|value| value.starts_with("application/json")),
                            "{method} {concrete} with operator: {status} {body}"
                        );
                        assert!(
                            body.is_object(),
                            "{method} {concrete} with operator: {status} {body}"
                        );
                        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                            assert!(
                                body["code"].is_string(),
                                "{method} {concrete} with operator: {status} {body}"
                            );
                            wrong_role += 1;
                            if status == StatusCode::FORBIDDEN {
                                forbidden += 1;
                            }
                        } else if status == StatusCode::NOT_FOUND {
                            assert!(
                                body["code"].is_string(),
                                "{method} {concrete} with operator: {body}"
                            );
                            not_found += 1;
                        }
                    }
                }
            }
        }
        assert!(
            checked > 20,
            "route walk checked only {checked} error answers"
        );
        assert!(wrong_role > 0, "route walk saw no wrong-role refusal");
        assert!(
            unauthorized > 0,
            "route walk saw no unauthenticated refusal"
        );
        assert!(forbidden > 0, "route walk saw no forbidden refusal");
        assert!(not_found > 0, "route walk saw no not-found refusal");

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

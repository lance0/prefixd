//! Shared JSON error boundary for extractor, body and fallback rejections.

use axum::{
    Json, Router,
    body::Body,
    extract::Request,
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

use super::handlers::ErrorResponse;
use crate::error::ApiErrorCode;

/// Build a standard JSON error response.
pub(crate) fn error_response(code: ApiErrorCode, message: impl Into<String>) -> Response {
    (code.status(), Json(ErrorResponse::new(code, message))).into_response()
}

/// Convert framework/plain-text rejections that cross the API boundary into
/// the standard `{code, error}` shape. Responses that are already JSON are
/// left untouched so route-specific shapes remain intact.
pub async fn error_boundary(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let status = response.status();
    if !matches!(
        status,
        StatusCode::BAD_REQUEST
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
            | StatusCode::UNPROCESSABLE_ENTITY
    ) {
        return response;
    }
    let is_json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/json"));
    if is_json {
        return response;
    }

    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 64 * 1024)
        .await
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes);
    let (code, message) = match status {
        StatusCode::PAYLOAD_TOO_LARGE => (ApiErrorCode::PayloadTooLarge, "request body too large"),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => (
            ApiErrorCode::UnsupportedMediaType,
            "unsupported media type; expected application/json",
        ),
        StatusCode::UNPROCESSABLE_ENTITY => (ApiErrorCode::InvalidBody, "invalid request body"),
        _ if text.starts_with("Failed to parse the request body as JSON") => {
            (ApiErrorCode::MalformedJson, "malformed JSON request body")
        }
        _ => (ApiErrorCode::ValidationFailed, "invalid request"),
    };
    let body = serde_json::to_vec(&ErrorResponse::new(code, message))
        .expect("serializing a fixed error body cannot fail");
    let mut replacement = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("building a fixed error response cannot fail");
    for (name, value) in parts.headers.iter() {
        if name.as_str() != header::CONTENT_TYPE.as_str()
            && name.as_str() != header::CONTENT_LENGTH.as_str()
        {
            replacement
                .headers_mut()
                .append(name.clone(), value.clone());
        }
    }
    replacement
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
    use crate::config::{AuthMode, BgpMode, Inventory, Playbooks, Settings, parse_yaml};
    use crate::db::MockRepository;
    use axum::body::Body;
    use axum::http::{Method, StatusCode};
    use serde_json::Value;
    use std::sync::Arc;
    use tower::ServiceExt;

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

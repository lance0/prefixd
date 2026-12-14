use axum::{body::Body, http::Request, middleware::Next, response::Response};
use tracing::Instrument;
use uuid::Uuid;

const REQUEST_ID_HEADER: &str = "x-request-id";

/// Middleware that assigns a correlation ID to each request.
/// If the client sends `x-request-id`, it is preserved; otherwise a UUID is generated.
/// The ID is added to the tracing span and echoed back in the response header.
const MAX_REQUEST_ID_LEN: usize = 128;

pub async fn request_id(mut req: Request<Body>, next: Next) -> Response {
    let id = req
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| {
            s.len() <= MAX_REQUEST_ID_LEN
                && s.chars()
                    .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
        })
        .map(|s| s.to_string())
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    if let Ok(val) = id.parse() {
        req.headers_mut().insert(REQUEST_ID_HEADER, val);
    }

    let span = tracing::info_span!("request", request_id = %id);
    // Not `enter()`: its guard would leave the span current on this thread
    // while the request waits.
    let mut response = next.run(req).instrument(span).await;

    if let Ok(val) = id.parse() {
        response.headers_mut().insert(REQUEST_ID_HEADER, val);
    }

    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, middleware::from_fn, routing::get};
    use std::sync::Arc;
    use tokio::sync::Notify;
    use tower::ServiceExt;
    use tracing::Span;

    /// Refusals before the router still get the ID back, and their log lines
    /// inherit the request's span.
    #[tokio::test]
    async fn early_refusals_echo_the_request_id_and_log_inside_it() {
        use crate::config::{AuthMode, BgpMode, Inventory, Playbooks, Settings, parse_yaml};
        use crate::db::MockRepository;
        use axum::http::{StatusCode, header};

        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let log = tempfile::NamedTempFile::new().unwrap();
        let _subscriber = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .json()
                .with_writer(Arc::new(log.reopen().unwrap()))
                .finish(),
        );

        let mut settings: Settings =
            parse_yaml(include_str!("../../configs/prefixd.yaml")).unwrap();
        settings.bgp.mode = BgpMode::Mock;
        settings.bgp.rustbgpd = None;
        settings.http.auth.mode = AuthMode::None;
        settings.http.rate_limit.events_per_second = 1;
        settings.http.rate_limit.burst = 1;
        let state = crate::AppState::new(
            settings,
            Inventory::new(vec![]),
            Playbooks { playbooks: vec![] },
            Arc::new(MockRepository::new()),
            Arc::new(crate::bgp::MockAnnouncer::new()),
            ".".into(),
        )
        .unwrap();
        let app = crate::api::create_test_router(state);

        let send = async |request: Request<Body>| app.clone().oneshot(request).await.unwrap();
        // One token: the first read is admitted, the second refused.
        const LIMITED: &str = "seed-early-429";
        let read = || {
            Request::get("/v1/mitigations")
                .header(REQUEST_ID_HEADER, LIMITED)
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(send(read()).await.status(), StatusCode::OK);
        let response = send(read()).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response.headers()[REQUEST_ID_HEADER].to_str().unwrap(),
            LIMITED
        );

        // The length is refused before the body is read.
        const LARGE: &str = "seed-early-413";
        let response = send(
            Request::post("/v1/events")
                .header(REQUEST_ID_HEADER, LARGE)
                .header(header::CONTENT_LENGTH, "1048577")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            response.headers()[REQUEST_ID_HEADER].to_str().unwrap(),
            LARGE
        );

        let output = std::fs::read_to_string(log.path()).unwrap();
        let warning = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|line| line["fields"]["message"] == "rate limit exceeded")
            .unwrap_or_else(|| panic!("no limiter warning in {output}"));
        assert_eq!(warning["span"]["request_id"], LIMITED, "{warning}");
    }

    /// A waiting request gives its thread back, so its span must not stay
    /// current there: the next task would log as that request.
    #[tokio::test]
    async fn a_waiting_request_leaves_no_current_span() {
        // With a single live dispatcher, tracing-core computes the interest of a
        // callsite first reached on another test's thread from that thread's
        // default, which disables it here too. A second live one makes it
        // consult every live dispatcher.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let _subscriber = tracing::subscriber::set_default(tracing_subscriber::registry());
        let gate = Arc::new(Notify::new());
        let opened = gate.clone();
        let app = Router::new()
            .route(
                "/",
                get(|| async move {
                    gate.notified().await;
                    Span::current()
                        .metadata()
                        .map_or("none", |span| span.name())
                }),
            )
            .layer(from_fn(request_id));
        let request = Request::get("/").body(Body::empty()).unwrap();
        let mut response = std::pin::pin!(app.oneshot(request));
        std::future::poll_fn(|cx| {
            assert!(response.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        let current = Span::current().metadata().map(|span| span.name());
        assert_eq!(current, None, "the waiting request's span is still current");

        opened.notify_one();
        let response = response.await.unwrap();
        assert!(response.headers().contains_key(REQUEST_ID_HEADER));
        let body = axum::body::to_bytes(response.into_body(), 64)
            .await
            .unwrap();
        assert_eq!(
            body, "request",
            "the handler runs inside the request's span"
        );
    }
}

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

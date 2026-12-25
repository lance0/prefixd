//! HTTP metrics middleware for Prometheus

use axum::{body::Body, extract::MatchedPath, http::Request, middleware::Next, response::Response};
use std::time::Instant;

use crate::observability::metrics::{HTTP_IN_FLIGHT, HTTP_REQUEST_DURATION, HTTP_REQUESTS_TOTAL};

/// Ensures `prefixd_http_in_flight_requests` is decremented even if the client
/// disconnects and cancels the request future before a response is produced.
/// Canceled requests are recorded under the closed `status_class="canceled"`
/// label so client timeouts remain visible in request totals and duration
/// histograms without polluting `5xx` error alerts.
struct InFlightGuard {
    method: String,
    route: String,
    start: Instant,
    completed: bool,
}

impl InFlightGuard {
    fn enter(method: String, route: String) -> Self {
        HTTP_IN_FLIGHT.with_label_values(&[&method, &route]).inc();
        Self {
            method,
            route,
            start: Instant::now(),
            completed: false,
        }
    }

    fn finish(mut self, status_class: &str) {
        self.completed = true;
        HTTP_REQUESTS_TOTAL
            .with_label_values(&[self.method.as_str(), self.route.as_str(), status_class])
            .inc();
        HTTP_REQUEST_DURATION
            .with_label_values(&[self.method.as_str(), self.route.as_str(), status_class])
            .observe(self.start.elapsed().as_secs_f64());
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        HTTP_IN_FLIGHT
            .with_label_values(&[&self.method, &self.route])
            .dec();
        if !self.completed {
            HTTP_REQUESTS_TOTAL
                .with_label_values(&[self.method.as_str(), self.route.as_str(), "canceled"])
                .inc();
            HTTP_REQUEST_DURATION
                .with_label_values(&[self.method.as_str(), self.route.as_str(), "canceled"])
                .observe(self.start.elapsed().as_secs_f64());
        }
    }
}

/// Middleware to collect HTTP metrics (requests, duration, in-flight)
pub async fn http_metrics(req: Request<Body>, next: Next) -> Response {
    let method = req.method().to_string();

    // Get route from extensions (set by axum's router)
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "unmatched".to_string());

    // Skip /metrics to avoid self-scrape noise
    if route == "/metrics" {
        return next.run(req).await;
    }

    let guard = InFlightGuard::enter(method, route);

    let response = next.run(req).await;

    let status_class = match response.status().as_u16() {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    };

    guard.finish(status_class);

    response
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{Router, http::StatusCode, routing::get};
    use tokio::sync::Notify;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn dropped_request_lowers_in_flight_and_records_canceled() {
        const ROUTE: &str = "/__test/http-metrics/dropped";
        let entered = Arc::new(Notify::new());
        let entered_handler = Arc::clone(&entered);

        let app = Router::new()
            .route(
                ROUTE,
                get(move || {
                    let entered = Arc::clone(&entered_handler);
                    async move {
                        entered.notify_one();
                        std::future::pending::<StatusCode>().await
                    }
                }),
            )
            .layer(axum::middleware::from_fn(http_metrics));

        let in_flight_before = HTTP_IN_FLIGHT.with_label_values(&["GET", ROUTE]).get();
        let canceled_before = HTTP_REQUESTS_TOTAL
            .with_label_values(&["GET", ROUTE, "canceled"])
            .get();
        let duration_before = HTTP_REQUEST_DURATION
            .with_label_values(&["GET", ROUTE, "canceled"])
            .get_sample_count();

        let mut request_fut = Box::pin(
            app.oneshot(
                Request::builder()
                    .method("GET")
                    .uri(ROUTE)
                    .body(Body::empty())
                    .unwrap(),
            ),
        );

        tokio::select! {
            _ = &mut request_fut => panic!("waiting handler returned unexpectedly"),
            _ = entered.notified() => {}
        }

        assert_eq!(
            HTTP_IN_FLIGHT.with_label_values(&["GET", ROUTE]).get(),
            in_flight_before + 1.0,
            "in-flight gauge must be raised while handler is waiting"
        );

        drop(request_fut);

        assert_eq!(
            HTTP_IN_FLIGHT.with_label_values(&["GET", ROUTE]).get(),
            in_flight_before,
            "dropping the waiting request must decrement prefixd_http_in_flight_requests"
        );
        assert_eq!(
            HTTP_REQUESTS_TOTAL
                .with_label_values(&["GET", ROUTE, "canceled"])
                .get(),
            canceled_before + 1.0,
            "dropped request must increment prefixd_http_requests_total with status_class=canceled"
        );
        assert_eq!(
            HTTP_REQUEST_DURATION
                .with_label_values(&["GET", ROUTE, "canceled"])
                .get_sample_count(),
            duration_before + 1,
            "dropped request must observe wait duration with status_class=canceled"
        );
    }

    #[tokio::test]
    async fn completed_request_lowers_in_flight_and_records_status_class() {
        const ROUTE: &str = "/__test/http-metrics/completed";
        let app = Router::new()
            .route(ROUTE, get(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn(http_metrics));

        let in_flight_before = HTTP_IN_FLIGHT.with_label_values(&["GET", ROUTE]).get();
        let ok_before = HTTP_REQUESTS_TOTAL
            .with_label_values(&["GET", ROUTE, "2xx"])
            .get();
        let canceled_before = HTTP_REQUESTS_TOTAL
            .with_label_values(&["GET", ROUTE, "canceled"])
            .get();
        let duration_before = HTTP_REQUEST_DURATION
            .with_label_values(&["GET", ROUTE, "2xx"])
            .get_sample_count();

        let response = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(ROUTE)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        assert_eq!(
            HTTP_IN_FLIGHT.with_label_values(&["GET", ROUTE]).get(),
            in_flight_before
        );
        assert_eq!(
            HTTP_REQUESTS_TOTAL
                .with_label_values(&["GET", ROUTE, "2xx"])
                .get(),
            ok_before + 1.0
        );
        assert_eq!(
            HTTP_REQUESTS_TOTAL
                .with_label_values(&["GET", ROUTE, "canceled"])
                .get(),
            canceled_before
        );
        assert_eq!(
            HTTP_REQUEST_DURATION
                .with_label_values(&["GET", ROUTE, "2xx"])
                .get_sample_count(),
            duration_before + 1
        );
    }
}

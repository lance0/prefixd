use axum::{
    Json, Router,
    http::{HeaderValue, Method, header},
    response::IntoResponse,
    routing::{get, post},
};
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use utoipa::OpenApi;

use super::{
    handlers,
    openapi::ApiDoc,
    ratelimit::{RateLimiter, rate_limit_middleware},
};
use crate::AppState;
use crate::auth::{AuthBackend, AuthLayer, BoundedSessionStore, oidc};
use crate::error::ApiErrorCode;
use crate::ws;

/// Public routes that never read the session. They sit outside the auth
/// layer, which loads any session cookie from PostgreSQL before the handler
/// runs and fails the request when that lookup errors.
fn sessionless_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/health", get(handlers::health))
        .route("/v1/ready", get(handlers::ready))
        .route("/metrics", get(handlers::metrics))
        .route("/openapi.json", get(openapi_json))
        // Outside the session layer, so starting or abandoning a directory
        // sign-in cannot change or end an existing session.
        .route("/v1/auth/oidc/login", get(oidc::start))
}

/// Public routes that read the session (no auth required to reach them)
fn public_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/auth/oidc/callback", get(oidc::callback))
        .route("/v1/auth/login", post(handlers::login))
}

/// Session-only routes (browser only, requires session cookie)
fn session_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/auth/logout", post(handlers::logout))
        .route("/v1/auth/me", get(handlers::get_me))
        .route("/v1/ws/feed", get(ws::ws_handler))
}

/// API routes. Each handler authorizes its principal (session, API token, mTLS
/// or `none` mode); ingest tokens reach only the ingest routes.
/// State-changing requests return 503 while the controller is in standby.
fn api_routes(state: &Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/vpn/mitigations", post(handlers::create_vpn_mitigation))
        .route(
            "/v1/vpn/mitigations/preview",
            post(handlers::preview_vpn_mitigation),
        )
        .route(
            "/v1/vpn/source-rules",
            post(handlers::create_source_only_vpn),
        )
        .route(
            "/v1/vpn/source-rules/preview",
            post(handlers::preview_source_only_vpn),
        )
        .route("/v1/speaker/routes", get(handlers::list_speaker_routes))
        .route("/v1/scrubbers", get(crate::scrubber::api::profiles))
        .route(
            "/v1/scrubbers/{profile}/arm",
            post(crate::scrubber::api::arm),
        )
        .route(
            "/v1/diversions",
            get(crate::scrubber::api::list).post(crate::scrubber::api::create),
        )
        .route(
            "/v1/diversions/preview",
            post(crate::scrubber::api::preview),
        )
        .route("/v1/vpn/diversions", post(crate::scrubber::api::create_vpn))
        .route(
            "/v1/vpn/diversions/preview",
            post(crate::scrubber::api::preview_vpn),
        )
        .route("/v1/diversions/{id}", get(crate::scrubber::api::get))
        .route(
            "/v1/diversions/{id}/withdraw",
            post(crate::scrubber::api::withdraw),
        )
        .route(
            "/v1/events",
            get(handlers::list_events).post(handlers::ingest_event),
        )
        .route("/v1/events/batch", post(handlers::ingest_events_batch))
        .route("/v1/events/rates", get(handlers::attack_rates))
        .route("/v1/events/{id}", get(handlers::get_event))
        .route(
            "/v1/mitigations",
            get(handlers::list_mitigations).post(handlers::create_mitigation),
        )
        .route(
            "/v1/mitigations/preview",
            post(handlers::preview_manual_flowspec),
        )
        .route("/v1/mitigations/{id}", get(handlers::get_mitigation))
        .route(
            "/v1/mitigations/{id}/extend",
            post(handlers::extend_mitigation),
        )
        .route(
            "/v1/mitigations/{id}/upstreams",
            post(handlers::change_upstreams),
        )
        .route(
            "/v1/mitigations/withdraw",
            post(handlers::bulk_withdraw_mitigations),
        )
        .route(
            "/v1/mitigations/acknowledge",
            post(handlers::bulk_acknowledge_mitigations),
        )
        .route(
            "/v1/mitigations/{id}/withdraw",
            post(handlers::withdraw_mitigation),
        )
        .route("/v1/automation", get(handlers::get_automation))
        .route("/v1/automation/pause", post(handlers::pause_automation))
        .route("/v1/automation/resume", post(handlers::resume_automation))
        .route("/v1/automation/review", get(handlers::review_automation))
        .route(
            "/v1/safelist",
            get(handlers::list_safelist).post(handlers::add_safelist),
        )
        // Wildcard capture: prefixes contain a slash (8.9.8.9/32). Proxies differ
        // in whether they hand over `%2F` or a raw slash, so accept both.
        .route(
            "/v1/safelist/{*prefix}",
            axum::routing::delete(handlers::remove_safelist),
        )
        .route("/v1/config/reload", post(handlers::reload_config))
        .route("/v1/config/settings", get(handlers::get_config_settings))
        .route("/v1/config/inventory", get(handlers::get_config_inventory))
        .route(
            "/v1/config/playbooks",
            get(handlers::get_config_playbooks).put(handlers::update_playbooks),
        )
        .route("/v1/playbooks/observations", get(handlers::observed_totals))
        .route(
            "/v1/playbooks/observations/rules",
            get(handlers::list_observed_rules),
        )
        .route("/v1/stats", get(handlers::get_stats))
        .route("/v1/stats/timeseries", get(handlers::get_timeseries))
        .route("/v1/ip/{ip}/history", get(handlers::get_ip_history))
        .route("/v1/pops", get(handlers::list_pops))
        .route("/v1/audit", get(handlers::list_audit))
        .route(
            "/v1/operators",
            get(handlers::list_operators).post(handlers::create_operator),
        )
        .route(
            "/v1/operators/{id}",
            axum::routing::delete(handlers::delete_operator),
        )
        .route("/v1/sso-accounts", get(handlers::list_sso_accounts))
        .route(
            "/v1/sso-accounts/{id}",
            axum::routing::delete(handlers::delete_sso_account),
        )
        .route(
            "/v1/tokens",
            get(handlers::list_tokens).post(handlers::create_token),
        )
        .route("/v1/tokens/{name}/rotate", post(handlers::rotate_token))
        .route("/v1/tokens/{name}/revoke", post(handlers::revoke_token))
        .route(
            "/v1/operators/{id}/password",
            axum::routing::put(handlers::change_password),
        )
        .route(
            "/v1/config/alerting",
            get(handlers::get_alerting_config).put(handlers::update_alerting_config),
        )
        .route("/v1/config/alerting/test", post(handlers::test_alerting))
        .route(
            "/v1/config/correlation",
            get(handlers::get_correlation_config).put(handlers::update_correlation_config),
        )
        .route(
            "/v1/preferences",
            get(handlers::get_notification_preferences)
                .put(handlers::update_notification_preferences),
        )
        .route(
            "/v1/reports/incident",
            get(handlers::generate_incident_report),
        )
        .route("/v1/reports/outgoing", get(handlers::outgoing_report))
        .route("/v1/signal-groups", get(handlers::list_signal_groups))
        .route("/v1/signal-groups/{id}", get(handlers::get_signal_group))
        .route(
            "/v1/signals/alertmanager",
            post(handlers::ingest_alertmanager),
        )
        .route("/v1/signals/fastnetmon", post(handlers::ingest_fastnetmon))
        .route("/v1/signals/webhook/{name}", post(handlers::ingest_webhook))
        .route(
            "/v1/signals/corroborator",
            post(handlers::ingest_corroborator),
        )
        .route(
            "/v1/signals/corroborator/activity",
            axum::routing::get(handlers::get_corroborator_activity),
        )
        .route(
            "/v1/signals/corroborator/cache",
            axum::routing::get(handlers::list_cached_corroborators_handler),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            handlers::require_active_controller,
        ))
}

/// Common layers applied to both production and test routers
fn common_layers(router: Router, state: &AppState) -> Router {
    let router = router
        // Inside the metrics, headers and size limit, so they cover its `408`.
        .layer(axum::middleware::from_fn(
            super::body_deadline::body_deadline,
        ))
        .layer(axum::middleware::from_fn(super::metrics::http_metrics))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(RequestBodyLimitLayer::new(1024 * 1024));

    // Apply rate limiting middleware (always configured — RateLimitConfig has defaults)
    let limiter = RateLimiter::new(state.settings.http.rate_limit.clone());
    router
        .layer(axum::middleware::from_fn_with_state(
            limiter,
            rate_limit_middleware,
        ))
        // Outside the session and rate-limit layers, whose own failures would
        // otherwise leave a browser on a blank page. It shares the controller's
        // per-reason windows with the sign-in handlers.
        .layer(axum::middleware::from_fn_with_state(
            state.sign_in_failures.clone(),
            oidc::redirect_failures,
        ))
}

/// The layers that must see every request and response: the request ID (so a
/// rate-limit, body-limit or session refusal is correlated and echoed), and
/// connection close (outside every layer that can respond before the body is
/// read). The WebSocket upgrade callback is spawned by axum after the response,
/// so it never holds the request span.
fn outermost_layer(router: Router) -> Router {
    router
        .layer(axum::middleware::from_fn(handlers::withdrawal_errors))
        .layer(axum::middleware::from_fn(super::error::error_boundary))
        .layer(axum::middleware::from_fn(super::request_id::request_id))
        .layer(axum::middleware::from_fn(
            super::connection_close::connection_close,
        ))
}

/// The session layers of every route that reads the session, from the inside
/// out: the idle refresh, the auth layer that loads the session and its user,
/// and the removal of a token request's cookie before either runs.
pub fn with_sessions<S: tower_sessions::SessionStore + Clone>(
    router: Router<Arc<AppState>>,
    state: &Arc<AppState>,
    auth_layer: AuthLayer<S>,
) -> Router<Arc<AppState>> {
    router
        .layer(axum::middleware::from_fn_with_state(
            (state.clone(), auth_layer.cookie),
            crate::auth::refresh_session,
        ))
        .layer(auth_layer.manager())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            super::auth::strip_cookie_for_bearer,
        ))
}

// Include credential and session storage in the outer limit, but never
// cancel a mutation or a streaming route on a health-check deadline.
fn health_detail_routes(
    state: &Arc<AppState>,
    auth_layer: AuthLayer<impl tower_sessions::SessionStore + Clone>,
) -> Router<Arc<AppState>> {
    let detail = Router::new()
        .route("/v1/health/detail", get(handlers::health_detail))
        .route("/v1/health/peers", get(handlers::health_peers));
    with_sessions(detail, state, auth_layer).layer(axum::middleware::from_fn(
        |request: axum::extract::Request, next: axum::middleware::Next| async move {
            tokio::time::timeout(std::time::Duration::from_secs(5), next.run(request))
                .await
                .unwrap_or_else(|_| {
                    (
                        axum::http::StatusCode::SERVICE_UNAVAILABLE,
                        Json(handlers::ErrorResponse::new(
                            ApiErrorCode::LookupUnavailable,
                            "health detail could not be read before the request deadline",
                        )),
                    )
                        .into_response()
                })
        },
    ))
}

fn doctor_routes(
    state: &Arc<AppState>,
    auth_layer: AuthLayer<impl tower_sessions::SessionStore + Clone>,
) -> Router<Arc<AppState>> {
    // Observe credentials without extending sessions or stamping tokens.
    // The deadline wraps session loading as well as principal resolution.
    Router::new()
        .route("/v1/doctor", get(handlers::doctor))
        .layer(auth_layer.read_only())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            super::auth::strip_cookie_for_bearer,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            handlers::doctor_deadline,
        ))
}

fn event_preview_routes(
    state: &Arc<AppState>,
    auth_layer: AuthLayer<impl tower_sessions::SessionStore + Clone>,
) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/v1/events/preview",
            post(handlers::event_preview::preview_event),
        )
        .layer(auth_layer.read_only())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            super::auth::strip_cookie_for_bearer,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            handlers::event_preview::deadline,
        ))
}

fn routes_with_sessions<S: tower_sessions::SessionStore + Clone>(
    state: &Arc<AppState>,
    auth_layer: AuthLayer<S>,
) -> Router<Arc<AppState>> {
    let router = public_routes()
        .merge(session_routes())
        .merge(api_routes(state));
    with_sessions(router, state, auth_layer.clone())
        .merge(health_detail_routes(state, auth_layer.clone()))
        .merge(doctor_routes(state, auth_layer.clone()))
        .merge(event_preview_routes(state, auth_layer))
        .merge(heartbeat_routes(state))
}

// Bearer only: no session lookup or idle refresh, even for cookie-only requests.
fn heartbeat_routes(state: &Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/v1/detectors/heartbeat",
            post(handlers::heartbeat::heartbeat),
        )
        .layer(axum::extract::DefaultBodyLimit::max(1024))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            handlers::require_active_controller,
        ))
}

/// Create the production router with PostgreSQL session store
pub fn create_router(state: Arc<AppState>, auth_layer: AuthLayer<BoundedSessionStore>) -> Router {
    let router = super::error::with_fallbacks(
        routes_with_sessions(&state, auth_layer)
            .merge(sessionless_routes())
            .with_state(state.clone()),
    );

    let cors = if let Some(origin) = &state.settings.http.cors_origin {
        match origin.parse::<HeaderValue>() {
            Ok(parsed) => CorsLayer::new()
                .allow_origin(parsed)
                .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
                .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION, header::COOKIE])
                .allow_credentials(true),
            Err(_) => {
                tracing::error!(origin = %origin, "invalid cors_origin, CORS disabled");
                CorsLayer::new()
            }
        }
    } else {
        CorsLayer::new()
    };
    outermost_layer(common_layers(router, &state).layer(cors))
}

async fn openapi_json() -> impl IntoResponse {
    Json(ApiDoc::openapi())
}

/// Create a router for testing with in-memory session store
pub fn create_test_router(state: Arc<AppState>) -> Router {
    use tower_sessions::MemoryStore;

    create_test_router_with_session_store(state, MemoryStore::default())
}

/// Create a test router with a shared store for session and mode-transition checks.
pub fn create_test_router_with_session_store<S: tower_sessions::SessionStore + Clone>(
    state: Arc<AppState>,
    session_store: S,
) -> Router {
    let auth_layer = AuthLayer::new(
        session_store,
        AuthBackend::new(state.repo.clone(), state.settings.http.auth.clone()),
        crate::auth::SessionCookie::new(state.settings.http.secure_cookies()),
    );

    let router = super::error::with_fallbacks(
        routes_with_sessions(&state, auth_layer)
            .merge(sessionless_routes())
            .with_state(state.clone()),
    );

    outermost_layer(common_layers(router, &state))
}

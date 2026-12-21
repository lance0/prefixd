use crate::{
    AppState,
    api::{auth::AuthPrincipal, require_auth},
    doctor::DoctorReport,
};
use axum::{
    Extension, Json,
    extract::{Request, State},
    http::{StatusCode, header::SET_COOKIE},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{sync::Arc, time::Duration};
use tokio::{sync::Notify, time::Instant};

#[derive(Clone)]
pub(crate) struct Budget {
    until: Instant,
    epoch: Option<u64>,
    authorized: Arc<Notify>,
}

pub(crate) async fn doctor_deadline(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let until = Instant::now() + Duration::from_secs(5);
    let authorized = Arc::new(Notify::new());
    request.extensions_mut().insert(Budget {
        until,
        epoch: state.fence.epoch().ok(),
        authorized: authorized.clone(),
    });
    let response = crate::auth::inspection(next.run(request));
    tokio::pin!(response);
    // Once authorized, the reads own the same deadline. An outer timeout
    // must not race their incomplete report and replace it with a 503.
    let mut response = tokio::select! {
        biased;
        answer = &mut response => answer,
        _ = authorized.notified() => response.await,
        _ = tokio::time::sleep_until(until) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    response.headers_mut().remove(SET_COOKIE);
    response
}

/// Diagnose the running POP without changing controller or speaker state.
#[utoipa::path(get, path = "/v1/doctor", tag = "health",
    responses(
        (status = 200, description = "Bring-up report, including failed and unobserved checks", body = DoctorReport),
        (status = 401, description = "Authentication required"),
        (status = 403, description = "Operator access to this POP required"),
        (status = 503, description = "Authentication unavailable or timed out")
    )
)]
pub(crate) async fn doctor(
    State(state): State<Arc<AppState>>,
    Extension(budget): Extension<Budget>,
    principal: AuthPrincipal,
) -> Result<Json<DoctorReport>, StatusCode> {
    require_auth(&principal)?;
    if Instant::now() >= budget.until {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    budget.authorized.notify_one();
    Ok(Json(
        crate::doctor::observe(&state, budget.epoch, budget.until).await,
    ))
}

use axum::{
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::StatusCode,
    response::IntoResponse,
};
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use tokio::sync::broadcast;

use super::WsMessage;
use crate::AppState;
use crate::auth::AuthSession;
use crate::config::AuthMode;

/// WebSocket endpoint handler
/// Requires authenticated session (cookie-based) unless auth_mode is none
#[utoipa::path(
    get,
    path = "/v1/ws/feed",
    tag = "websocket",
    responses(
        (
            status = 101,
            description = "Switching protocols. Each text frame is one JSON object shaped by `WsMessage`, whose `type` field selects the variant and its fields."
        ),
        (
            status = 401,
            description = "Not authenticated; a signed-in session is required unless authentication is disabled"
        ),
        (status = 503, description = "Session lookup unavailable")
    )
)]
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    auth_session: AuthSession,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, StatusCode> {
    let auth_disabled = matches!(state.settings.http.auth.mode, AuthMode::None);

    // One snapshot, so the check, the username and the deadline agree.
    let user = auth_session.user().await;
    if !auth_disabled && user.is_none() {
        tracing::debug!("WebSocket connection rejected: no authenticated session");
        return Err(StatusCode::UNAUTHORIZED);
    }

    let username = user
        .as_ref()
        .map(|user| user.operator.username.clone())
        .unwrap_or_else(|| "anonymous".to_string());

    tracing::info!(username = %username, "WebSocket connection established");

    let deadline = user.and_then(|user| user.deadline);
    Ok(ws.on_upgrade(move |socket| handle_socket(socket, state, username, deadline)))
}

/// Runs in the task axum spawns for the upgraded connection. It deliberately
/// does not carry the handshake's span: the request ends with the `101`, so a
/// long-lived socket never keeps the request span open.
async fn handle_socket(
    socket: WebSocket,
    state: Arc<AppState>,
    username: String,
    deadline: Option<tokio::time::Instant>,
) {
    let mut rx = state.ws_broadcast.subscribe();
    let (mut sender, mut receiver) = socket.split();

    // Send task: forward broadcast messages to client
    let send_task = async move {
        loop {
            match rx.recv().await {
                Ok(mut msg) => {
                    // Shared frames only invalidate the signed-in reader's list.
                    if let WsMessage::DiversionUpdated { diversion } = &mut msg {
                        diversion.redact_for_viewer();
                    }
                    let json = match serde_json::to_string(&msg) {
                        Ok(j) => j,
                        Err(e) => {
                            tracing::error!(error = %e, "failed to serialize WS message");
                            continue;
                        }
                    };
                    if sender.send(Message::Text(json.into())).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(missed = n, "WebSocket client lagged, sending resync");
                    let resync = serde_json::to_string(&WsMessage::ResyncRequired {})
                        .unwrap_or_else(|_| r#"{"type":"resync_required"}"#.to_string());
                    if sender.send(Message::Text(resync.into())).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => {
                    tracing::debug!("WebSocket broadcast channel closed");
                    break;
                }
            }
        }
    };

    // Recv task: handle client messages (ping/pong handled automatically by axum)
    let recv_task = async move {
        while let Some(msg) = receiver.next().await {
            match msg {
                Ok(Message::Close(_)) => {
                    tracing::debug!("WebSocket client sent close");
                    break;
                }
                Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {
                    // Handled automatically by axum
                }
                Ok(Message::Text(_)) | Ok(Message::Binary(_)) => {
                    // We don't expect client messages, ignore
                }
                Err(e) => {
                    tracing::debug!(error = %e, "WebSocket receive error");
                    break;
                }
            }
        }
    };

    // Only a directory session has a deadline. It is polled beside the sender,
    // so a client that stops reading cannot hold the socket open past it.
    let expired = async {
        match deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending().await,
        }
    };

    tokio::select! {
        _ = send_task => {},
        _ = recv_task => {},
        _ = expired => tracing::info!(username = %username, "WebSocket session expired"),
    }

    tracing::info!(username = %username, "WebSocket connection closed");
}

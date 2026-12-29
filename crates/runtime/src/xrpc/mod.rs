//! XRPC: the public `/xrpc/` surface.

pub mod actor;
pub mod credentials;
pub mod repo;
pub mod server;
pub mod sync;

use std::sync::Arc;

use axum::http::{HeaderMap, StatusCode};
use axum::Router;

use crate::auth::{SessionClaims, SessionError};
pub use crate::error::ApiError as XrpcError;
use crate::AppState;
pub use credentials::{CredKind, Credentials};

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .merge(actor::routes())
        .merge(server::routes())
        .merge(repo::routes())
        .merge(sync::routes())
}

pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

/// Verify a session token of `scope` from the request's bearer. A token that fails
/// its MAC may be from after another process's reset (S4): check, and if the
/// secrets changed, verify it again.
pub async fn session_auth(
    state: &AppState,
    headers: &HeaderMap,
    scope: &str,
) -> Result<SessionClaims, XrpcError> {
    match session_auth_once(state, headers, scope) {
        Err(e) if e.error == "InvalidToken" && state.check_secrets_after_failure().await => {
            session_auth_once(state, headers, scope)
        }
        r => r,
    }
}

fn session_auth_once(
    state: &AppState,
    headers: &HeaderMap,
    scope: &str,
) -> Result<SessionClaims, XrpcError> {
    let token = bearer(headers).ok_or_else(|| {
        XrpcError::new(
            StatusCode::UNAUTHORIZED,
            "AuthRequired",
            "Authentication Required",
        )
    })?;
    let now = state.clock.now_micros() / 1_000_000;
    state
        .session_key
        .verify(token, scope, &state.cfg.did, &state.service_did(), now)
        .map_err(|e| match e {
            SessionError::Expired => XrpcError::bad_request("ExpiredToken", "Token has expired"),
            SessionError::Invalid => {
                XrpcError::bad_request("InvalidToken", "Token could not be verified")
            }
        })
}

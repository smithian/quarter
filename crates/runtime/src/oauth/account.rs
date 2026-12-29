//! The account page (`/account`, behind a passkey sign-in) and the compromise
//! reset (`POST /control/v1/oauth/reset`, D4).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::pages::{self, SessionRow};
use crate::bucket::rfc3339;
use crate::control::device_auth;
use crate::error::ApiError;
use crate::AppState;

pub const RESET: &str = "/control/v1/oauth/reset";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/account", get(account))
        .route("/account/sessions/{sid}/revoke", post(revoke))
        .route(RESET, post(reset))
}

fn now_secs(state: &AppState) -> u64 {
    state.clock.now_micros() / 1_000_000
}

fn internal_page() -> Response {
    pages::error_page(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Something failed. Try again.",
    )
}

/// `GET /account`: the app sessions and passkeys, or the sign-in page.
async fn account(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let now = now_secs(&state);
    let Some(session) = state.passkeys.browser_session(&headers, now) else {
        return pages::signin_page_with(&state.cfg.hostname, "Manage your account on");
    };
    let (Ok(st), Ok(mut sessions)) = (
        state.bucket.get_account_state().await,
        state.oauth.store.sessions_list().await,
    ) else {
        return internal_page();
    };
    sessions.retain(|s| now < s.session_expires_at);
    sessions.sort_by_key(|s| s.created_at);
    let name_of = |id: &str| {
        st.passkeys
            .iter()
            .find(|p| p.id == id)
            .map_or_else(|| "a removed passkey".to_string(), |p| p.name.clone())
    };
    let rows: Vec<SessionRow> = sessions
        .iter()
        .map(|s| SessionRow {
            sid: s.sid.clone(),
            client_id: s.client_id.clone(),
            scope: s.granted_scope.clone(),
            passkey: name_of(&s.authorized_by),
            created: rfc3339(s.created_at * 1_000_000),
            refreshed: s.refreshed_at.map(|t| rfc3339(t * 1_000_000)),
        })
        .collect();
    let names: Vec<String> = st.passkeys.iter().map(|p| p.name.clone()).collect();
    pages::account_page(&state.cfg.hostname, &session.csrf, &rows, &names)
}

/// `POST /account/sessions/{sid}/revoke` (CSRF): end one app session.
async fn revoke(
    State(state): State<Arc<AppState>>,
    Path(sid): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = now_secs(&state);
    let Some(session) = state.passkeys.browser_session(&headers, now) else {
        return pages::error_page(StatusCode::UNAUTHORIZED, "Sign in with your passkey first.");
    };
    let mut csrf = None;
    for (k, v) in url::form_urlencoded::parse(&body) {
        if k == "csrf" {
            if csrf.is_some() {
                return pages::error_page(StatusCode::BAD_REQUEST, "The form was malformed.");
            }
            csrf = Some(v.into_owned());
        }
    }
    if !state
        .passkeys
        .check_csrf(&session, csrf.as_deref().unwrap_or(""))
    {
        return pages::error_page(StatusCode::FORBIDDEN, "The form has expired. Start again.");
    }
    if state.oauth.store.revoke_session(&sid).await.is_err() {
        return internal_page();
    }
    let mut resp = StatusCode::SEE_OTHER.into_response();
    resp.headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static("/account"));
    pages::no_store(&mut resp);
    resp
}

/// `POST /control/v1/oauth/reset` (D4): new session and OAuth secrets, every OAuth
/// session and browser session ended. Every access, refresh and password token
/// issued before then stops working; passkeys and the password stay.
async fn reset(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    device_auth(&state, &method, &uri, &headers)?;
    let internal = |e: crate::bucket::BucketError| ApiError::internal(e.to_string());
    state.reset_secrets().await.map_err(internal)?;
    Ok(Json(json!({})))
}

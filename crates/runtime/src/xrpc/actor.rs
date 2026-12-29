//! `app.bsky.actor.getPreferences` / `putPreferences`: served locally from
//! `account/state.json` (replicated to the device), never proxied.

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::{Credentials, XrpcError};
use crate::AppState;

/// Preferences outside this namespace are refused, as by the reference PDS.
const PREF_NAMESPACE: &str = "app.bsky.";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/xrpc/app.bsky.actor.getPreferences", get(get_preferences))
        .route("/xrpc/app.bsky.actor.putPreferences", post(put_preferences))
}

fn internal(e: crate::bucket::BucketError) -> XrpcError {
    XrpcError::internal(e.to_string())
}

/// `rpc` permission for `lxm` on the AppView the request would be proxied to (N10).
fn authorize(
    state: &AppState,
    creds: &Credentials,
    headers: &HeaderMap,
    lxm: &str,
) -> Result<(), XrpcError> {
    let (did, id) = crate::proxy::proxy_target(state, headers)?;
    creds.require(creds.permissions.assert_rpc(&format!("{did}#{id}"), lxm))
}

async fn get_preferences(
    State(state): State<Arc<AppState>>,
    creds: Credentials,
    headers: HeaderMap,
) -> Result<Json<Value>, XrpcError> {
    authorize(&state, &creds, &headers, "app.bsky.actor.getPreferences")?;
    let st = state.bucket.get_account_state().await.map_err(internal)?;
    Ok(Json(json!({"preferences": st.preferences})))
}

async fn put_preferences(
    State(state): State<Arc<AppState>>,
    creds: Credentials,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, XrpcError> {
    authorize(&state, &creds, &headers, "app.bsky.actor.putPreferences")?;
    let bad = |m: &str| XrpcError::bad_request("InvalidRequest", m);
    let prefs = body["preferences"]
        .as_array()
        .ok_or_else(|| bad("preferences must be an array"))?;
    for p in prefs {
        let ty = p["$type"]
            .as_str()
            .ok_or_else(|| bad("Preference is missing a $type"))?;
        if !ty.starts_with(PREF_NAMESPACE) {
            return Err(bad("Some preferences are not in the app.bsky namespace"));
        }
    }
    let _g = state.account_update.lock().await;
    let mut st = state.bucket.get_account_state().await.map_err(internal)?;
    st.preferences = prefs.clone();
    state
        .bucket
        .put_account_state(&st)
        .await
        .map_err(internal)?;
    Ok(Json(json!({})))
}

//! `POST /control/v1/push`: commits the device signed while it held the lease
//! (spec § The lease protocol; design review S2, S14).
//!
//! Under the writer lock, in order:
//! 1. the device lease names another holder than this process;
//! 2. this process may not sign now (else `409 LeaseStillHeld`: a valid runtime lease
//!    plus a device-signed chain would be two writers);
//! 3. the device lease verifies under the device list in force (its lease key and the
//!    length cap), every time, so a lease recorded before a list replaced its key is
//!    refused; a new one is recorded through `LeaseState::accept`, and one already
//!    recorded is a retry; a stale one is `409 StaleLease`;
//! 4. the device lease is unexpired, and every commit's rev lies in
//!    `[not_before, expires − skew)`;
//! 5. the chain verifies on top of the head with the DID's atproto key, then each commit
//!    is persisted and broadcast.
//!
//! Every response carries the head actually reached, so a device whose push failed at
//! commit k knows where to resume; resending the same push completes it.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use pdsswarm_core::crypto::PublicKey;
use pdsswarm_core::lease::Lease;
use pdsswarm_core::sync::CommitEvent;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::control::{device_auth, lease_error};
use crate::error::ApiError;
use crate::writer::PushError;
use crate::xrpc::repo::write_error;
use crate::{wire, AppState};

pub const PUSH: &str = "/control/v1/push";
/// The largest push body: the same as hydrate's, since a long offline queue can
/// approach a whole repo. Read only once the device token has verified.
pub const MAX_PUSH_BODY: usize = crate::control::MAX_HYDRATE_BODY;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route(
        PUSH,
        post(push).layer(axum::extract::DefaultBodyLimit::max(MAX_PUSH_BODY)),
    )
}

#[derive(Deserialize)]
struct PushRequest {
    device_lease: Value,
    commits: Vec<Value>,
}

fn head(state: &AppState) -> Value {
    let s = state.writer.read();
    match s.repo.as_ref() {
        Some(r) => json!({
            "commit": r.head.to_string(),
            "rev": r.commit.rev.to_string(),
            "seq": s.last_seq,
        }),
        None => Value::Null,
    }
}

fn with_head(state: &AppState, e: ApiError) -> Response {
    let body = json!({"error": e.error, "message": e.message, "head": head(state)});
    (e.status, Json(body)).into_response()
}

async fn push(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    // Authenticate before reading the body (final review F5, N-g).
    if let Err(e) = device_auth(&state, req.method(), req.uri(), &headers) {
        return with_head(&state, e);
    }
    let req: PushRequest = match ApiError::body(req, &state).await {
        Ok(Json(req)) => req,
        Err(e) => return with_head(&state, e),
    };
    match run(&state, req).await {
        Ok(()) => Json(json!({"head": head(&state)})).into_response(),
        Err(e) => with_head(&state, e),
    }
}

async fn run(state: &AppState, req: PushRequest) -> Result<(), ApiError> {
    let bad = |m: String| ApiError::bad_request("InvalidRequest", m);
    let lease: Lease =
        wire::from_json(&req.device_lease).map_err(|e| bad(format!("device_lease: {e}")))?;
    let commits = req
        .commits
        .iter()
        .map(wire::from_json::<CommitEvent>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| bad(format!("commits: {e}")))?;
    if commits.is_empty() {
        return Err(bad("no commits".into()));
    }
    let key = PublicKey::from_did_key(&state.did_data().atproto_key)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let gate = || gate(state, &lease, &commits);
    state
        .writer
        .push(&commits, &key, gate)
        .await
        .map_err(|e| match e {
            PushError::Gate(e) => e,
            PushError::Invalid { index, reason } => {
                ApiError::bad_request("InvalidChain", format!("commit {index}: {reason}"))
            }
            PushError::Write(e) => write_error(e),
        })
}

/// Steps 1–4, under the writer lock.
fn gate(state: &AppState, lease: &Lease, commits: &[CommitEvent]) -> Result<(), ApiError> {
    if lease.body.holder == state.holder_id {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "WrongHolder",
            "the device lease names this runtime",
        ));
    }
    let clock = &*state.clock;
    let head_rev = state.writer.read().repo.as_ref().map(|r| r.commit.rev);
    let mut live = state.lease.lock().unwrap_or_else(|e| e.into_inner());
    if live.may_sign(&state.holder_id, clock, head_rev.as_ref()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "LeaseStillHeld",
            "this runtime holds a valid lease",
        ));
    }
    if live.current() == Some(&lease.body) {
        live.verify_lease(lease, clock.now_micros())
            .map_err(lease_error)?;
    } else {
        let mut next = live.clone();
        next.accept(lease.clone(), clock).map_err(lease_error)?;
        *live = next;
    }

    let now = clock.now_micros();
    if now >= lease.body.expires {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "LeaseExpired",
            "the device lease has expired",
        ));
    }
    let end = lease
        .body
        .expires
        .saturating_sub(live.skew_for(&lease.body));
    if let Some(c) = commits
        .iter()
        .find(|c| c.rev.micros() < lease.body.not_before || c.rev.micros() >= end)
    {
        return Err(ApiError::bad_request(
            "RevOutsideLease",
            format!("rev {} is outside the device lease", c.rev),
        ));
    }
    Ok(())
}

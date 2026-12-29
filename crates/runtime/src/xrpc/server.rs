//! `com.atproto.server.*`: description and password sessions.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{session_auth, Credentials, XrpcError};
use crate::auth::{verify_password, REFRESH_SCOPE};
use crate::oauth::scopes::{AccountAction, AccountAttr};
use crate::AppState;

type XrpcResult = Result<Json<Value>, XrpcError>;

/// At most this many password hashes are verified at once (argon2 holds its memory
/// cost per verify); further logins wait for a permit.
pub const LOGIN_VERIFIES: usize = 4;
/// Failed logins allowed per client address, and in all, per window.
pub const LOGIN_FAILURES_PER_IP: usize = 10;
pub const LOGIN_FAILURES_GLOBAL: usize = 100;
/// The failure window, in µs.
pub const LOGIN_WINDOW: u64 = 5 * 60 * 1_000_000;

/// The address a client is counted under: IPv6 by /64, the block one host is
/// routinely given, and an IPv4-mapped address as IPv4 (A1-R1, A5-R7).
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(v6) & !((1u128 << 64) - 1)).into()),
        },
        v4 => v4,
    }
}

/// Default maximum number of distinct client keys tracked by [`FailureLimiter`].
pub const FAILURE_LIMITER_MAX_KEYS: usize = 10_000;

/// Counts failures in fixed windows, per address ([`client_key`]) and in all.
/// Tracked keys are capped at `max_keys` with O(1) amortized FIFO eviction so an
/// IP flood cannot grow memory or stall the mutex with full-table scans (MED-5).
///
/// Past `max_keys`, the oldest live window is evicted and forgiven. Limiters
/// with a global cap below `max_keys` (login, passkey, PAR) never reach eviction;
/// only `token_limit` and `revoke_limit` lack a global ceiling, by design, so a
/// flood cannot lock out revocation (A5-R7).
#[derive(Debug)]
pub struct FailureLimiter {
    per_key: usize,
    global: usize,
    window: u64,
    max_keys: usize,
    inner: Mutex<Windows>,
}

#[derive(Debug, Default)]
struct Windows {
    global: (u64, usize),
    keys: HashMap<IpAddr, (u64, usize)>,
    order: VecDeque<(IpAddr, u64)>,
}

/// The count of a window that started at `start`, or 0 once it has passed.
fn live(w: (u64, usize), now: u64, window: u64) -> usize {
    if now < w.0.saturating_add(window) {
        w.1
    } else {
        0
    }
}

impl FailureLimiter {
    pub fn new(per_key: usize, global: usize, window: u64) -> FailureLimiter {
        FailureLimiter::with_max_keys(per_key, global, window, FAILURE_LIMITER_MAX_KEYS)
    }

    pub fn with_max_keys(
        per_key: usize,
        global: usize,
        window: u64,
        max_keys: usize,
    ) -> FailureLimiter {
        FailureLimiter {
            per_key,
            global,
            window,
            max_keys,
            inner: Mutex::new(Windows::default()),
        }
    }

    /// Test introspection: number of tracked client keys in the map.
    #[doc(hidden)]
    pub fn tracked_keys(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys
            .len()
    }

    /// Test introspection: number of entries in the eviction order queue.
    #[doc(hidden)]
    pub fn queue_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .order
            .len()
    }

    pub fn allowed(&self, ip: IpAddr, now: u64) -> bool {
        let w = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mine = w
            .keys
            .get(&client_key(ip))
            .map_or(0, |k| live(*k, now, self.window));
        mine < self.per_key && live(w.global, now, self.window) < self.global
    }

    pub fn record_failure(&self, ip: IpAddr, now: u64) {
        let window = self.window;
        let mut w = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if live(w.global, now, window) == 0 {
            w.global = (now, 0);
        }
        w.global.1 += 1;
        // Evict stale and expired entries from the front in O(1) amortized time.
        while let Some(&(k, started)) = w.order.front() {
            let matches = w.keys.get(&k).is_some_and(|&(s, _)| s == started);
            if !matches {
                w.order.pop_front();
                continue;
            }
            if live((started, 1), now, window) == 0 {
                w.order.pop_front();
                w.keys.remove(&k);
                continue;
            }
            break;
        }
        if self.max_keys == 0 {
            return;
        }
        let ck = client_key(ip);
        if let Some(entry) = w.keys.get_mut(&ck) {
            if live(*entry, now, window) > 0 {
                entry.1 += 1;
                return;
            }
            *entry = (now, 1);
            w.order.push_back((ck, now));
        } else {
            while w.keys.len() >= self.max_keys {
                let Some((old_k, old_s)) = w.order.pop_front() else {
                    break;
                };
                if w.keys.get(&old_k).is_some_and(|&(s, _)| s == old_s) {
                    w.keys.remove(&old_k);
                }
            }
            w.keys.insert(ck, (now, 1));
            w.order.push_back((ck, now));
        }
        // Safety valve: if backwards clock jumps accumulate stale queue entries,
        // compact so `order` never grows past `2 * max_keys`.
        if w.order.len() > self.max_keys.saturating_mul(2) {
            let w = &mut *w;
            let mut seen = HashSet::with_capacity(w.keys.len());
            w.order.retain(|&(k, s)| {
                w.keys.get(&k).is_some_and(|&(cur, _)| cur == s) && seen.insert(k)
            });
        }
    }
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/xrpc/com.atproto.server.describeServer",
            get(describe_server),
        )
        .route(
            "/xrpc/com.atproto.server.createSession",
            post(create_session),
        )
        .route(
            "/xrpc/com.atproto.server.refreshSession",
            post(refresh_session),
        )
        .route("/xrpc/com.atproto.server.getSession", get(get_session))
        .route(
            "/xrpc/com.atproto.server.deleteSession",
            post(delete_session),
        )
}

fn internal(e: impl std::fmt::Display) -> XrpcError {
    XrpcError::internal(e.to_string())
}

async fn describe_server(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "did": state.service_did(),
        "availableUserDomains": [],
        "inviteCodeRequired": true,
    }))
}

fn handle(state: &AppState) -> String {
    state
        .did_data()
        .handle
        .unwrap_or_else(|| "handle.invalid".to_string())
}

fn session_body(state: &AppState, access: String, refresh: String) -> Json<Value> {
    Json(json!({
        "accessJwt": access,
        "refreshJwt": refresh,
        "handle": handle(state),
        "did": state.cfg.did,
        "active": true,
    }))
}

#[derive(Deserialize)]
struct CreateSession {
    identifier: String,
    password: String,
}

/// Log in with the account password. Failures are rate-limited per client address
/// and in all, and argon2 verifies are bounded (final review F6).
async fn create_session(State(state): State<Arc<AppState>>, req: Request) -> XrpcResult {
    // The client address (S5: from the trusted proxy header when configured).
    let ip = crate::oauth::passkey::peer_ip(&state, req.extensions(), req.headers());
    let now = state.clock.now_micros();
    if !state.login_failures.allowed(ip, now) {
        return Err(XrpcError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "RateLimitExceeded",
            "too many failed logins: try again later",
        ));
    }
    let Json(req): Json<CreateSession> = XrpcError::body(req, &state).await?;
    let denied = || {
        state.login_failures.record_failure(ip, now);
        XrpcError::new(
            StatusCode::UNAUTHORIZED,
            "AuthenticationRequired",
            "Invalid identifier or password",
        )
    };
    let id = req.identifier.to_ascii_lowercase();
    let known = id == state.cfg.did
        || state
            .did_data()
            .handle
            .is_some_and(|h| h.to_ascii_lowercase() == id);
    if !known {
        return Err(denied());
    }
    let account = state.bucket.get_account_state().await.map_err(internal)?;
    let hash = account.password_hash.ok_or_else(denied)?;
    // argon2 is deliberately slow: keep it off the async workers, a few at a time.
    let _permit = state.login_verifies.acquire().await.map_err(internal)?;
    let ok = tokio::task::spawn_blocking(move || verify_password(&hash, &req.password))
        .await
        .map_err(internal)?;
    if !ok {
        return Err(denied());
    }
    let now = state.clock.now_micros() / 1_000_000;
    let (access, refresh) = state
        .session_key
        .issue_pair(&state.cfg.did, &state.service_did(), now);
    Ok(session_body(&state, access, refresh))
}

/// Revoke the bearer refresh token. Serialized, so a token is consumed at most once.
async fn consume_refresh(state: &AppState, headers: &HeaderMap) -> Result<(), XrpcError> {
    let claims = session_auth(state, headers, REFRESH_SCOPE).await?;
    let jti = claims
        .jti
        .ok_or_else(|| XrpcError::bad_request("InvalidToken", "refresh token has no jti"))?;
    let _g = state.sessions_update.lock().await;
    let mut sessions = state.bucket.get_sessions().await.map_err(internal)?;
    if sessions.revoked.contains_key(&jti) {
        return Err(XrpcError::bad_request(
            "ExpiredToken",
            "Token has been revoked",
        ));
    }
    let now = state.clock.now_micros() / 1_000_000;
    sessions.revoked.retain(|_, &mut exp| exp > now);
    sessions.revoked.insert(jti, claims.exp);
    state.bucket.put_sessions(&sessions).await.map_err(internal)
}

async fn refresh_session(State(state): State<Arc<AppState>>, headers: HeaderMap) -> XrpcResult {
    consume_refresh(&state, &headers).await?;
    let now = state.clock.now_micros() / 1_000_000;
    let (access, refresh) = state
        .session_key
        .issue_pair(&state.cfg.did, &state.service_did(), now);
    Ok(session_body(&state, access, refresh))
}

/// S14: the email fields only for password sessions and OAuth sessions that may read
/// the account's email.
async fn get_session(State(state): State<Arc<AppState>>, creds: Credentials) -> XrpcResult {
    let mut out = json!({
        "handle": handle(&state),
        "did": state.cfg.did,
        "active": true,
    });
    if creds
        .permissions
        .allows_account(AccountAttr::Email, AccountAction::Read)
    {
        let st = state
            .bucket
            .get_account_state()
            .await
            .map_err(|e| XrpcError::internal(e.to_string()))?;
        if let Some(email) = st.settings.get("email").filter(|e| e.is_string()) {
            out["email"] = email.clone();
            out["emailConfirmed"] = json!(st.settings.get("emailConfirmed") == Some(&json!(true)));
        }
    }
    Ok(Json(out))
}

async fn delete_session(State(state): State<Arc<AppState>>, headers: HeaderMap) -> XrpcResult {
    consume_refresh(&state, &headers).await?;
    Ok(Json(json!({})))
}

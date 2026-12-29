//! Passkeys: enrolment through a one-time link a device requests, sign-in with any
//! enrolled passkey (`allowCredentials` = all enrolled, user verification required),
//! and the browser session a sign-in starts.
//!
//! Ceremony state stays in memory: a restart mid-ceremony fails it cleanly. Public
//! credentials are account state, replicated to the device. Sign counts are not
//! persisted (P2).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, Extensions, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid,
};
use webauthn_rs::{Webauthn, WebauthnBuilder};
use zeroize::Zeroizing;

use crate::bucket::{rfc3339, BucketError};
use crate::control::device_auth;
use crate::error::ApiError;
use crate::xrpc::server::FailureLimiter;
use crate::AppState;

/// An enrolment link lives this long.
pub const ENROL_SECS: u64 = 600;
/// A sign-in (or enrolment) ceremony must finish within this long.
pub const CEREMONY_SECS: u64 = 300;
/// A passkey sign-in lasts this long in the browser.
pub const BROWSER_SECS: u64 = 3600;
/// The most entries each in-memory map holds (S4).
pub const MAP_CAP: usize = 1000;
pub const AUTH_COOKIE: &str = "__Host-pdsswarm-auth";
/// The control path for listing and deleting passkeys (N11).
pub const PASSKEYS: &str = "/control/v1/passkeys";
pub const PASSKEYS_ENROL: &str = "/control/v1/passkeys/enrol";
pub const ENROL_WARNING: &str = "single-use 10-minute link that can add a sign-in passkey";

/// An enrolled passkey as account state. `credential` is `{v: 1, passkey: …}`, the
/// webauthn-rs serde form, which devices keep as opaque JSON (N15).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredPasskey {
    /// The credential id, base64url.
    pub id: String,
    pub name: String,
    pub created_at: String,
    pub credential: Value,
}

impl StoredPasskey {
    pub fn passkey(&self) -> Option<Passkey> {
        if self.credential["v"] != 1 {
            return None;
        }
        serde_json::from_value(self.credential["passkey"].clone()).ok()
    }

    /// Whether this is well-formed: a parsable credential whose id is `id`.
    pub fn is_valid(&self) -> bool {
        self.passkey()
            .is_some_and(|p| URL_SAFE_NO_PAD.encode(p.cred_id()) == self.id)
    }
}

struct Enrolment {
    exp: u64,
    name: String,
    reg: Option<(Uuid, PasskeyRegistration)>,
}

struct BrowserEntry {
    created_at: u64,
    exp: u64,
    cred_id: String,
}

/// A live browser session (the `__Host-pdsswarm-auth` cookie).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserSession {
    pub sid: String,
    /// The passkey that started it.
    pub cred_id: String,
    /// The CSRF token its forms must carry.
    pub csrf: String,
    /// When the passkey was used (unix seconds).
    pub created_at: u64,
}

pub struct Passkeys {
    webauthn: Webauthn,
    csrf_key: RwLock<Zeroizing<[u8; 32]>>,
    enrol: Mutex<HashMap<String, Enrolment>>,
    auth: Mutex<HashMap<String, (u64, PasskeyAuthentication)>>,
    browser: Mutex<HashMap<String, BrowserEntry>>,
    signin_limit: FailureLimiter,
    enrol_limit: FailureLimiter,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn random_token() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

/// Insert into a map capped at [`MAP_CAP`]: expired entries go first; past the cap,
/// `false`.
fn insert_capped<V>(
    map: &mut HashMap<String, V>,
    key: String,
    v: V,
    now: u64,
    exp: impl Fn(&V) -> u64,
) -> bool {
    if map.len() >= MAP_CAP {
        map.retain(|_, e| exp(e) > now);
        if map.len() >= MAP_CAP {
            return false;
        }
    }
    map.insert(key, v);
    true
}

fn too_many() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "RateLimitExceeded",
        "too many requests: try again later",
    )
}

/// A limit of `per_ip` requests per minute per address, and `global` in all.
fn per_minute(per_ip: usize, global: usize) -> FailureLimiter {
    FailureLimiter::new(per_ip, global, 60 * 1_000_000)
}

/// Count one request against `l`; `Err` if over the limit.
pub fn take(l: &FailureLimiter, ip: IpAddr, now_micros: u64) -> Result<(), ApiError> {
    if !l.allowed(ip, now_micros) {
        return Err(too_many());
    }
    l.record_failure(ip, now_micros);
    Ok(())
}

/// The client's address for rate limits: the socket peer, or with
/// `PDSSWARM_CLIENT_IP_HEADER` set, the rightmost valid IP in that header (S5),
/// falling back to the peer when there is none.
pub fn peer_ip(state: &AppState, ext: &Extensions, headers: &HeaderMap) -> IpAddr {
    let peer = ext
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip());
    let Some(name) = &state.cfg.client_ip_header else {
        return peer;
    };
    let entries: Vec<&str> = headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect();
    entries
        .into_iter()
        .rev()
        .find_map(|e| {
            let e = e.trim();
            e.parse::<IpAddr>()
                .ok()
                .or_else(|| e.parse::<SocketAddr>().ok().map(|a| a.ip()))
        })
        .unwrap_or(peer)
}

/// The value of cookie `name`.
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(name)?.strip_prefix('='))
}

impl Passkeys {
    /// For RP ID `hostname`, origin `https://{hostname}`.
    pub fn new(hostname: &str, oauth_secret: &[u8; 32]) -> Result<Passkeys, String> {
        let origin = Url::parse(&format!("https://{hostname}")).map_err(|e| e.to_string())?;
        let webauthn = WebauthnBuilder::new(hostname, &origin)
            .map_err(|e| e.to_string())?
            .rp_name(hostname)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Passkeys {
            webauthn,
            csrf_key: RwLock::new(super::subkey(oauth_secret, "csrf")),
            enrol: Mutex::default(),
            auth: Mutex::default(),
            browser: Mutex::default(),
            signin_limit: per_minute(10, 1000),
            enrol_limit: per_minute(10, 100),
        })
    }

    /// Adopt a new OAuth secret (D4): every CSRF token changes, and every browser
    /// session and ceremony ends.
    pub fn reset(&self, oauth_secret: &[u8; 32]) {
        *self.csrf_key.write().unwrap_or_else(|e| e.into_inner()) =
            super::subkey(oauth_secret, "csrf");
        lock(&self.enrol).clear();
        lock(&self.auth).clear();
        lock(&self.browser).clear();
    }

    fn csrf_for(&self, sid: &str) -> String {
        let key = self.csrf_key.read().unwrap_or_else(|e| e.into_inner());
        let mut mac = Hmac::<Sha256>::new_from_slice(&key[..]).expect("any key length");
        mac.update(sid.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    /// The live browser session the request's cookie names.
    pub fn browser_session(&self, headers: &HeaderMap, now: u64) -> Option<BrowserSession> {
        let sid = cookie(headers, AUTH_COOKIE)?;
        let (cred_id, created_at) = {
            let map = lock(&self.browser);
            let e = map.get(sid).filter(|e| e.exp > now)?;
            (e.cred_id.clone(), e.created_at)
        };
        Some(BrowserSession {
            sid: sid.to_string(),
            cred_id,
            csrf: self.csrf_for(sid),
            created_at,
        })
    }

    /// Whether `token` is `session`'s CSRF token.
    pub fn check_csrf(&self, session: &BrowserSession, token: &str) -> bool {
        super::tokens::ct_eq(session.csrf.as_bytes(), token.as_bytes())
    }

    /// End every browser session started with passkey `cred_id` (S1).
    pub fn end_sessions_for(&self, cred_id: &str) {
        lock(&self.browser).retain(|_, e| e.cred_id != cred_id);
    }

    fn start_browser_session(&self, cred_id: String, now: u64) -> Option<String> {
        let sid = random_token();
        let entry = BrowserEntry {
            created_at: now,
            exp: now + BROWSER_SECS,
            cred_id,
        };
        insert_capped(&mut lock(&self.browser), sid.clone(), entry, now, |e| e.exp).then_some(sid)
    }
}

fn now_secs(state: &AppState) -> u64 {
    state.clock.now_micros() / 1_000_000
}

fn internal(e: BucketError) -> ApiError {
    ApiError::internal(e.to_string())
}

fn denied(m: &str) -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "PasskeyDenied", m)
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/account/passkeys/enrol", get(enrol_page))
        .route("/account/passkeys/enrol/options", post(enrol_options))
        .route("/account/passkeys/enrol/finish", post(enrol_finish))
        .route("/account/signin/options", post(signin_options))
        .route("/account/signin/finish", post(signin_finish))
        .route(PASSKEYS_ENROL, post(control_enrol))
        .route(PASSKEYS, get(control_list))
        .route("/control/v1/passkeys/{id}", delete(control_delete))
}

async fn enrol_page(State(state): State<Arc<AppState>>) -> Response {
    super::pages::enrol_page(&state.cfg.hostname)
}

#[derive(Deserialize)]
struct EnrolRequest {
    name: String,
}

/// `POST /control/v1/passkeys/enrol`: a one-time enrolment link.
async fn control_enrol(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Json(req): Json<EnrolRequest>,
) -> Result<Json<Value>, ApiError> {
    device_auth(&state, &method, &uri, &headers)?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "InvalidRequest",
            "name must be 1 to 64 printable characters",
        ));
    }
    let now = now_secs(&state);
    let token = random_token();
    let exp = now + ENROL_SECS;
    let e = Enrolment {
        exp,
        name: name.to_string(),
        reg: None,
    };
    if !insert_capped(
        &mut lock(&state.passkeys.enrol),
        token.clone(),
        e,
        now,
        |e| e.exp,
    ) {
        return Err(too_many());
    }
    Ok(Json(json!({
        "url": format!("https://{}/account/passkeys/enrol#{token}", state.cfg.hostname),
        "expiresAt": rfc3339(exp * 1_000_000),
        "warning": ENROL_WARNING,
    })))
}

/// `GET /control/v1/passkeys`
async fn control_list(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    device_auth(&state, &method, &uri, &headers)?;
    let st = state.bucket.get_account_state().await.map_err(internal)?;
    let sessions = state.oauth.store.sessions_list().await.map_err(internal)?;
    // D3: the app sessions each passkey approved.
    let row = |s: &crate::oauth::store::OAuthSession| {
        json!({
            "clientId": s.client_id,
            "scope": s.granted_scope,
            "createdAt": rfc3339(s.created_at * 1_000_000),
        })
    };
    let list: Vec<Value> = st
        .passkeys
        .iter()
        .map(|p| {
            let approved: Vec<Value> = sessions
                .iter()
                .filter(|s| s.authorized_by == p.id)
                .map(row)
                .collect();
            json!({"id": p.id, "name": p.name, "createdAt": p.created_at, "oauthSessions": approved})
        })
        .collect();
    // B1: sessions approved by a passkey that is gone, so the device can revoke them.
    let orphans: Vec<Value> = sessions
        .iter()
        .filter(|s| !st.passkeys.iter().any(|p| p.id == s.authorized_by))
        .map(|s| {
            let mut r = row(s);
            r["authorizedBy"] = json!(s.authorized_by);
            r
        })
        .collect();
    Ok(Json(json!({ "passkeys": list, "orphanSessions": orphans })))
}

/// `DELETE /control/v1/passkeys/{id}?revokeSessions=`: remove the passkey and end
/// its browser sessions; with `revokeSessions=true`, also revoke every OAuth session
/// it approved (D3).
async fn control_delete(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    device_auth(&state, &method, &uri, &headers)?;
    let revoke = match q.get("revokeSessions").map(String::as_str) {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => {
            return Err(ApiError::bad_request(
                "InvalidRequest",
                "revokeSessions must be true or false",
            ))
        }
    };
    {
        let _g = state.account_update.lock().await;
        let mut st = state.bucket.get_account_state().await.map_err(internal)?;
        let before = st.passkeys.len();
        st.passkeys.retain(|p| p.id != id);
        if st.passkeys.len() < before {
            state
                .bucket
                .put_account_state(&st)
                .await
                .map_err(internal)?;
        } else if !revoke {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "NotFound",
                "no such passkey",
            ));
        }
        // B1: an absent passkey with revokeSessions=true still revokes what it
        // approved, so a revoke that failed half-way can be retried.
    }
    state.passkeys.end_sessions_for(&id);
    let mut revoked = 0;
    if revoke {
        let sessions = state.oauth.store.sessions_list().await.map_err(internal)?;
        for s in sessions.iter().filter(|s| s.authorized_by == id) {
            state
                .oauth
                .store
                .revoke_session(&s.sid)
                .await
                .map_err(internal)?;
            revoked += 1;
        }
    }
    Ok(Json(json!({ "revokedSessions": revoked })))
}

#[derive(Deserialize)]
struct TokenBody {
    token: String,
}

/// `POST /account/passkeys/enrol/options`: creation options for a live link. May be
/// called again; the latest challenge wins.
async fn enrol_options(
    State(state): State<Arc<AppState>>,
    ext: Extensions,
    headers: HeaderMap,
    Json(req): Json<TokenBody>,
) -> Result<Response, ApiError> {
    take(
        &state.passkeys.enrol_limit,
        peer_ip(&state, &ext, &headers),
        state.clock.now_micros(),
    )?;
    let now = now_secs(&state);
    let st = state.bucket.get_account_state().await.map_err(internal)?;
    let user_id = match st.passkey_user_id.as_deref() {
        Some(u) => Uuid::parse_str(u).map_err(|_| ApiError::internal("bad passkey_user_id"))?,
        None => Uuid::new_v4(),
    };
    let exclude: Vec<_> = st
        .passkeys
        .iter()
        .filter_map(|p| p.passkey().map(|k| k.cred_id().clone()))
        .collect();
    let mut map = lock(&state.passkeys.enrol);
    let e = map
        .get_mut(&req.token)
        .filter(|e| e.exp > now)
        .ok_or_else(|| denied("this enrolment link is invalid or has expired"))?;
    let user = state
        .did_data()
        .handle
        .unwrap_or_else(|| state.cfg.did.clone());
    let (options, reg) = state
        .passkeys
        .webauthn
        .start_passkey_registration(user_id, &user, &user, Some(exclude))
        .map_err(|e| ApiError::internal(e.to_string()))?;
    e.reg = Some((user_id, reg));
    let mut resp =
        Json(serde_json::to_value(options).map_err(|e| ApiError::internal(e.to_string()))?)
            .into_response();
    super::pages::no_store(&mut resp);
    Ok(resp)
}

#[derive(Deserialize)]
struct EnrolFinish {
    token: String,
    credential: RegisterPublicKeyCredential,
}

/// `POST /account/passkeys/enrol/finish`: consumes the link.
async fn enrol_finish(
    State(state): State<Arc<AppState>>,
    Json(req): Json<EnrolFinish>,
) -> Result<Json<Value>, ApiError> {
    let now = now_secs(&state);
    let e = lock(&state.passkeys.enrol)
        .remove(&req.token)
        .filter(|e| e.exp > now)
        .ok_or_else(|| denied("this enrolment link is invalid or has expired"))?;
    let (user_id, reg) = e.reg.ok_or_else(|| denied("start the enrolment first"))?;
    let passkey = state
        .passkeys
        .webauthn
        .finish_passkey_registration(&req.credential, &reg)
        .map_err(|e| denied(&format!("the passkey was not accepted: {e}")))?;
    let id = URL_SAFE_NO_PAD.encode(passkey.cred_id());
    let stored = StoredPasskey {
        id: id.clone(),
        name: e.name,
        created_at: rfc3339(state.clock.now_micros()),
        credential: json!({"v": 1, "passkey": passkey}),
    };
    let _g = state.account_update.lock().await;
    let mut st = state.bucket.get_account_state().await.map_err(internal)?;
    if st.passkeys.iter().any(|p| p.id == id) {
        return Err(denied("this passkey is already enrolled"));
    }
    let user_id = user_id.to_string();
    if st.passkey_user_id.as_ref().is_some_and(|u| *u != user_id) {
        return Err(denied("the account's passkey user changed: start again"));
    }
    st.passkey_user_id = Some(user_id);
    st.passkeys.push(stored);
    state
        .bucket
        .put_account_state(&st)
        .await
        .map_err(internal)?;
    Ok(Json(json!({ "id": id })))
}

/// `POST /account/signin/options`: request options over every enrolled passkey.
async fn signin_options(
    State(state): State<Arc<AppState>>,
    ext: Extensions,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    take(
        &state.passkeys.signin_limit,
        peer_ip(&state, &ext, &headers),
        state.clock.now_micros(),
    )?;
    let now = now_secs(&state);
    let st = state.bucket.get_account_state().await.map_err(internal)?;
    let keys: Vec<Passkey> = st
        .passkeys
        .iter()
        .filter_map(StoredPasskey::passkey)
        .collect();
    if keys.is_empty() {
        return Err(denied("no passkey is enrolled: add one from a device"));
    }
    let (options, auth) = state
        .passkeys
        .webauthn
        .start_passkey_authentication(&keys)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let id = random_token();
    if !insert_capped(
        &mut lock(&state.passkeys.auth),
        id.clone(),
        (now + CEREMONY_SECS, auth),
        now,
        |e| e.0,
    ) {
        return Err(too_many());
    }
    let mut resp = Json(json!({"id": id, "options": options})).into_response();
    super::pages::no_store(&mut resp);
    Ok(resp)
}

#[derive(Deserialize)]
struct SigninFinish {
    id: String,
    credential: PublicKeyCredential,
}

/// `POST /account/signin/finish`: verify the assertion and start a browser session.
async fn signin_finish(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SigninFinish>,
) -> Result<Response, ApiError> {
    let now = now_secs(&state);
    let (_, auth) = lock(&state.passkeys.auth)
        .remove(&req.id)
        .filter(|e| e.0 > now)
        .ok_or_else(|| denied("this sign-in has expired: try again"))?;
    let result = state
        .passkeys
        .webauthn
        .finish_passkey_authentication(&req.credential, &auth)
        .map_err(|e| denied(&format!("the passkey was not accepted: {e}")))?;
    let cred_id = URL_SAFE_NO_PAD.encode(result.cred_id());
    // Deleted since the ceremony started: refused.
    let st = state.bucket.get_account_state().await.map_err(internal)?;
    if !st.passkeys.iter().any(|p| p.id == cred_id) || !result.user_verified() {
        return Err(denied("the passkey was not accepted"));
    }
    let sid = state
        .passkeys
        .start_browser_session(cred_id, now)
        .ok_or_else(too_many)?;
    let mut resp = Json(json!({})).into_response();
    let cookie = format!(
        "{AUTH_COOKIE}={sid}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={BROWSER_SECS}"
    );
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|e| ApiError::internal(e.to_string()))?,
    );
    super::pages::no_store(&mut resp);
    Ok(resp)
}

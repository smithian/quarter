//! The authorization-server endpoints: metadata, PAR, authorize (sign-in and
//! consent pages), token and revoke, and the CORS layer for the endpoints apps call
//! from a browser.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use axum::body::Bytes;
use axum::extract::{Query, Request, State};
use axum::http::{header, Extensions, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use super::client::{
    assertion_client_id, ClientAuth, ClientError, ClientMetadata, Clients, JWT_BEARER,
};
use super::dpop::{DpopError, DpopProof, DpopVerifier, NonceSource};
use super::lexicon::{PermissionSets, TxtResolver};
use super::pages::{self, Consent, ConsentItem};
use super::passkey::{peer_ip, take};
use super::scopes::{Permission, ScopeSet, ATPROTO};
use super::store::{
    CodeError, GrantStore, OAuthSession, PendingRequest, RefreshError, ResponseMode,
};
use super::tokens::{self, AccessClaims, AccessKey, Cnf, REQUEST_URI_PREFIX};
use crate::bucket::Bucket;
use crate::identity::DidResolver;
use crate::proxy::ProxyTargets;
use crate::xrpc::server::FailureLimiter;
use crate::AppState;

pub const PAR: &str = "/oauth/par";
pub const AUTHORIZE: &str = "/oauth/authorize";
pub const TOKEN: &str = "/oauth/token";
pub const REVOKE: &str = "/oauth/revoke";
const SWEEP_SECS: u64 = 3600;
/// S2: scope values, and `include:` values, a PAR may carry.
const MAX_SCOPES: usize = 64;
const MAX_INCLUDES: usize = 16;

/// What the authorization server reaches outside itself through.
pub struct OAuthDeps {
    /// `_lexicon` TXT records.
    pub txt: Arc<dyn TxtResolver>,
    /// Lexicon authorities' DIDs (did:plc and did:web).
    pub lexicon_dids: Arc<dyn DidResolver>,
    /// Tests only: fetch client metadata from this base (see [`Clients::via_mock`]).
    pub client_mock: Option<String>,
    /// Tests only: accept `http://` lexicon PDSs.
    pub allow_http: bool,
    /// S2: how long a PAR may spend resolving permission sets ([`RESOLVE_TIMEOUT`]).
    pub resolve_timeout: std::time::Duration,
}

/// S2: the PAR handler's overall deadline for permission-set resolution.
pub const RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// The keys derived from `secrets/oauth-hmac`; replaced as a whole by a reset (D4).
pub struct Keys {
    pub access: AccessKey,
    pub dpop: DpopVerifier,
}

impl Keys {
    pub fn new(secret: &[u8; 32]) -> Keys {
        Keys {
            access: AccessKey::new(secret),
            dpop: DpopVerifier::new(NonceSource::new(secret)),
        }
    }
}

pub struct OAuth {
    pub store: GrantStore,
    pub clients: Clients,
    pub sets: PermissionSets,
    keys: RwLock<Arc<Keys>>,
    par_limit: FailureLimiter,
    token_limit: FailureLimiter,
    revoke_limit: FailureLimiter,
    revoke_fetch_limit: FailureLimiter,
    last_sweep: AtomicU64,
    resolve_timeout: std::time::Duration,
}

impl OAuth {
    pub fn new(deps: OAuthDeps, bucket: Bucket, targets: ProxyTargets, secret: &[u8; 32]) -> OAuth {
        let mut clients = Clients::new(targets);
        if let Some(base) = &deps.client_mock {
            clients = clients.via_mock(base);
        }
        let mut sets = PermissionSets::new(deps.txt, deps.lexicon_dids, bucket.clone(), targets);
        if deps.allow_http {
            sets = sets.allow_http();
        }
        let minute = 60 * 1_000_000;
        let resolve_timeout = deps.resolve_timeout;
        OAuth {
            store: GrantStore::new(bucket),
            clients,
            sets,
            keys: RwLock::new(Arc::new(Keys::new(secret))),
            par_limit: FailureLimiter::new(30, 300, minute),
            // S5: per address only; a valid DPoP proof is needed for any work.
            token_limit: FailureLimiter::new(30, usize::MAX, minute),
            // Per address for every revoke; no global ceiling, which empty revokes
            // could use up to lock out revocation (A5-R7).
            revoke_limit: FailureLimiter::new(30, usize::MAX, minute),
            // An assertion costs a metadata fetch: those revokes also share PAR's
            // global ceiling (A5-R2).
            revoke_fetch_limit: FailureLimiter::new(usize::MAX, 300, minute),
            last_sweep: AtomicU64::new(0),
            resolve_timeout,
        }
    }

    pub fn keys(&self) -> Arc<Keys> {
        self.keys.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Adopt a new OAuth secret (D4).
    pub fn reset_keys(&self, secret: &[u8; 32]) {
        *self.keys.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(Keys::new(secret));
    }

    /// Sweep old code-challenge markers, at most hourly (S4).
    pub fn maybe_sweep(&self, now: u64) {
        let last = self.last_sweep.load(Ordering::Relaxed);
        if now >= last + SWEEP_SECS
            && self
                .last_sweep
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.store.spawn_sweep(now);
        }
    }
}

// ---- Errors ----

/// An RFC 6749 error: `{error, error_description}`.
#[derive(Debug)]
pub struct OAuthError {
    pub status: StatusCode,
    pub error: &'static str,
    pub description: String,
    /// Sent with `WWW-Authenticate: DPoP …` (DPoP proof failures).
    pub www_authenticate: bool,
}

impl OAuthError {
    pub fn new(status: StatusCode, error: &'static str, description: impl Into<String>) -> Self {
        OAuthError {
            status,
            error,
            description: description.into(),
            www_authenticate: false,
        }
    }

    fn bad(error: &'static str, description: impl Into<String>) -> Self {
        OAuthError::new(StatusCode::BAD_REQUEST, error, description)
    }

    fn internal(e: impl std::fmt::Display) -> Self {
        OAuthError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            e.to_string(),
        )
    }
}

fn invalid_request(d: impl Into<String>) -> OAuthError {
    OAuthError::bad("invalid_request", d)
}

fn invalid_grant(d: impl Into<String>) -> OAuthError {
    OAuthError::bad("invalid_grant", d)
}

fn invalid_scope(d: impl Into<String>) -> OAuthError {
    OAuthError::bad("invalid_scope", d)
}

/// A header-safe rendering of `s`: printable ASCII without quotes or backslashes.
pub(crate) fn header_safe(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            ' '..='~' if c != '"' && c != '\\' => c,
            _ => '?',
        })
        .collect()
}

/// The error a DPoP failure becomes: `use_dpop_nonce` is 400 at the AS; the rest
/// are 401 `invalid_dpop_proof` with `WWW-Authenticate`.
pub fn dpop_error(e: DpopError) -> OAuthError {
    match e {
        DpopError::UseNonce => OAuthError::bad("use_dpop_nonce", "a DPoP nonce is required"),
        DpopError::Busy => OAuthError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            e.to_string(),
        ),
        e => OAuthError {
            status: StatusCode::UNAUTHORIZED,
            error: "invalid_dpop_proof",
            description: e.to_string(),
            www_authenticate: true,
        },
    }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let mut resp = (
            self.status,
            Json(json!({"error": self.error, "error_description": self.description})),
        )
            .into_response();
        if self.www_authenticate {
            let v = format!(
                "DPoP error=\"{}\", error_description=\"{}\"",
                self.error,
                header_safe(&self.description)
            );
            if let Ok(v) = HeaderValue::from_str(&v) {
                resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
            }
        }
        pages::no_store(&mut resp);
        resp
    }
}

/// Add the current `DPoP-Nonce` to an AS response.
fn with_nonce(state: &AppState, r: Result<Response, OAuthError>) -> Response {
    let mut resp = r.unwrap_or_else(IntoResponse::into_response);
    let nonce = state.oauth.keys().dpop.nonces.current(now_secs(state));
    if let Ok(v) = HeaderValue::from_str(&nonce) {
        resp.headers_mut().insert("dpop-nonce", v);
    }
    resp
}

// ---- Helpers ----

fn now_secs(state: &AppState) -> u64 {
    state.clock.now_micros() / 1_000_000
}

pub fn issuer(state: &AppState) -> String {
    format!("https://{}", state.cfg.hostname)
}

/// A form body; a repeated parameter is an error.
fn parse_form(body: &[u8]) -> Result<HashMap<String, String>, OAuthError> {
    let mut out = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(body) {
        if out.insert(k.to_string(), v.to_string()).is_some() {
            return Err(invalid_request(format!("parameter {k} is repeated")));
        }
    }
    Ok(out)
}

/// Verify the request's DPoP proof against `https://{hostname}{path}` (S5).
pub fn check_dpop(
    state: &AppState,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
    access_token: Option<&str>,
) -> Result<DpopProof, DpopError> {
    let p = check_dpop_unrecorded(state, headers, method, path, access_token)?;
    state.oauth.keys().dpop.record(&p, now_secs(state))?;
    Ok(p)
}

/// The DPoP proof on a request, checked but not yet recorded (S3).
pub fn check_dpop_unrecorded(
    state: &AppState,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
    access_token: Option<&str>,
) -> Result<DpopProof, DpopError> {
    let mut proofs = headers.get_all("dpop").iter();
    let (Some(proof), None) = (proofs.next(), proofs.next()) else {
        return Err(DpopError::Missing);
    };
    let proof = proof.to_str().map_err(|_| DpopError::Malformed)?;
    let htu = url::Url::parse(&format!("https://{}{path}", state.cfg.hostname))
        .map_err(|_| DpopError::Htu)?;
    state
        .oauth
        .keys()
        .dpop
        .check(proof, method, &htu, access_token, now_secs(state))
}

fn client_error(e: ClientError) -> OAuthError {
    match e {
        ClientError::InvalidRedirectUri(m) => invalid_request(m),
        e => OAuthError::bad("invalid_client", e.to_string()),
    }
}

/// The client and, for a confidential one, its verified assertion.
async fn authenticate_client(
    state: &AppState,
    form: &HashMap<String, String>,
    now: u64,
) -> Result<(ClientMetadata, Option<ClientAuth>), OAuthError> {
    let client_id = form
        .get("client_id")
        .ok_or_else(|| invalid_request("client_id is required"))?;
    let md = state
        .oauth
        .clients
        .get(client_id, now)
        .await
        .map_err(client_error)?;
    let ty = form.get("client_assertion_type");
    let assertion = form.get("client_assertion");
    if !md.is_confidential() {
        if ty.is_some() || assertion.is_some() {
            return Err(OAuthError::bad(
                "invalid_client",
                "this client does not authenticate",
            ));
        }
        return Ok((md, None));
    }
    let (Some(ty), Some(assertion)) = (ty, assertion) else {
        return Err(OAuthError::bad(
            "invalid_client",
            "client assertion required",
        ));
    };
    if ty != JWT_BEARER {
        return Err(OAuthError::bad(
            "invalid_client",
            "unsupported client_assertion_type",
        ));
    }
    let auth = state
        .oauth
        .clients
        .verify_assertion(&md, assertion, &issuer(state), now)
        .map_err(client_error)?;
    Ok((md, Some(auth)))
}

/// `granted` with every `include:` replaced by the permissions it expands to.
pub fn expanded_scope(granted: &ScopeSet, expanded: &[Permission]) -> String {
    let strings: Vec<String> = expanded.iter().map(Permission::to_scope_string).collect();
    ScopeSet::from_values(
        granted
            .iter()
            .filter(|v| !v.starts_with("include:"))
            .chain(strings.iter().map(String::as_str)),
    )
    .to_string()
}

fn is_code_challenge(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_code_verifier(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

// ---- Routes ----

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(PAR, post(par))
        .route(AUTHORIZE, get(authorize_page).post(authorize_decision))
        .route(TOKEN, post(token))
        .route(REVOKE, post(revoke))
}

async fn authorization_server_metadata(State(state): State<Arc<AppState>>) -> Json<Value> {
    let iss = issuer(&state);
    Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}{AUTHORIZE}"),
        "token_endpoint": format!("{iss}{TOKEN}"),
        "revocation_endpoint": format!("{iss}{REVOKE}"),
        "pushed_authorization_request_endpoint": format!("{iss}{PAR}"),
        "require_pushed_authorization_requests": true,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query", "fragment"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        "revocation_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "revocation_endpoint_auth_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["atproto", "transition:generic", "transition:chat.bsky", "transition:email"],
        "subject_types_supported": ["public"],
        "prompt_values_supported": ["none", "login", "consent"],
        "authorization_response_iss_parameter_supported": true,
        "require_request_uri_registration": true,
        "dpop_signing_alg_values_supported": ["ES256"],
        "client_id_metadata_document_supported": true,
    }))
}

async fn protected_resource_metadata(State(state): State<Arc<AppState>>) -> Json<Value> {
    let iss = issuer(&state);
    Json(json!({
        "resource": iss,
        "authorization_servers": [iss],
        "scopes_supported": [],
        "bearer_methods_supported": ["header"],
    }))
}

/// `POST /oauth/par`
async fn par(
    State(state): State<Arc<AppState>>,
    ext: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let r = par_inner(&state, &ext, &headers, &body).await;
    with_nonce(&state, r)
}

async fn par_inner(
    state: &AppState,
    ext: &Extensions,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, OAuthError> {
    take(
        &state.oauth.par_limit,
        peer_ip(state, ext, headers),
        state.clock.now_micros(),
    )
    .map_err(|_| {
        OAuthError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "slow_down",
            "too many requests",
        )
    })?;
    let now = now_secs(state);
    state.oauth.maybe_sweep(now);
    let form = parse_form(body)?;
    // 1. DPoP, with a nonce.
    let proof = check_dpop(state, headers, &Method::POST, PAR, None).map_err(dpop_error)?;
    // 2–3. The client, and its assertion if it is confidential.
    let (md, client_auth) = authenticate_client(state, &form, now).await?;
    let get = |k: &str| form.get(k).map(String::as_str);
    if get("request").is_some() || get("request_uri").is_some() {
        return Err(invalid_request("request objects are not supported"));
    }
    // 4.
    if get("response_type") != Some("code") {
        return Err(OAuthError::bad(
            "unsupported_response_type",
            "response_type must be code",
        ));
    }
    // 5. PKCE S256 (replay is recorded last, once the request is otherwise good).
    if get("code_challenge_method") != Some("S256") {
        return Err(invalid_request("code_challenge_method must be S256"));
    }
    let challenge = get("code_challenge")
        .filter(|c| is_code_challenge(c))
        .ok_or_else(|| invalid_request("code_challenge must be an S256 challenge"))?;
    // 6.
    let st = get("state")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid_request("state is required"))?;
    // 7.
    let redirect_uri = match get("redirect_uri") {
        Some(r) => {
            super::client::check_redirect_uri(&md, r).map_err(client_error)?;
            r.to_string()
        }
        None => md
            .default_redirect_uri()
            .ok_or_else(|| invalid_request("redirect_uri is required"))?
            .to_string(),
    };
    let response_mode = match get("response_mode") {
        None | Some("query") => ResponseMode::Query,
        Some("fragment") => ResponseMode::Fragment,
        Some(_) => return Err(invalid_request("response_mode must be query or fragment")),
    };
    // 8. S2: bounded, since each include costs a resolution.
    let raw_scope = get("scope").unwrap_or("");
    if raw_scope.split(' ').filter(|v| !v.is_empty()).count() > MAX_SCOPES {
        return Err(invalid_scope(format!("at most {MAX_SCOPES} scope values")));
    }
    let scope = ScopeSet::parse(raw_scope).map_err(|e| invalid_scope(e.to_string()))?;
    if scope.includes().count() > MAX_INCLUDES {
        return Err(invalid_scope(format!(
            "at most {MAX_INCLUDES} include: scopes"
        )));
    }
    if !scope.is_subset_of(&md.scope) {
        return Err(invalid_scope("scope exceeds the client's registered scope"));
    }
    // 9. S2: under one deadline; RFC 9126 § 2.3 admits RFC 6749 § 4.1.2.1's codes.
    tokio::time::timeout(
        state.oauth.resolve_timeout,
        state.oauth.sets.expand(&scope, now),
    )
    .await
    .map_err(|_| {
        OAuthError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "permission sets could not be resolved in time",
        )
    })?
    .map_err(|e| invalid_scope(format!("permission set: {e}")))?;
    // 10.
    let login_hint = get("login_hint").map(str::to_string);
    if let Some(h) = &login_hint {
        let did = state.did_data();
        let ok = *h == state.cfg.did
            || did
                .handle
                .as_deref()
                .is_some_and(|x| x.eq_ignore_ascii_case(h));
        if !ok {
            return Err(invalid_request("login_hint names another account"));
        }
    }
    let prompt = get("prompt").map(str::to_string);
    if prompt
        .as_deref()
        .is_some_and(|p| !matches!(p, "none" | "login" | "consent"))
    {
        return Err(invalid_request("prompt must be none, login or consent"));
    }
    if !state
        .oauth
        .store
        .record_challenge(challenge, now)
        .await
        .map_err(OAuthError::internal)?
    {
        return Err(invalid_request("code_challenge was already used"));
    }
    // 11.
    let rid = tokens::random_id();
    let req = PendingRequest {
        rid: rid.clone(),
        client_id: md.client_id.clone(),
        client_auth,
        jkt: proof.jkt,
        redirect_uri,
        response_mode,
        state: st.to_string(),
        scope,
        code_challenge: challenge.to_string(),
        login_hint,
        prompt,
        created_at: now,
        expires_at: now + tokens::PAR_SECS,
    };
    state.oauth.store.put_request(req, now).map_err(|_| {
        OAuthError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "slow_down",
            "too many pending requests",
        )
    })?;
    let mut resp = (
        StatusCode::CREATED,
        Json(json!({
            "request_uri": format!("{REQUEST_URI_PREFIX}{rid}"),
            "expires_in": tokens::PAR_SECS,
        })),
    )
        .into_response();
    pages::no_store(&mut resp);
    Ok(resp)
}

/// The authorization response, as a 303 to the client in its response mode.
fn redirect(state: &AppState, req: &PendingRequest, params: &[(&str, &str)]) -> Response {
    let iss = issuer(state);
    let mut pairs: Vec<(&str, &str)> = params.to_vec();
    pairs.push(("state", &req.state));
    pairs.push(("iss", &iss));
    let Ok(mut u) = url::Url::parse(&req.redirect_uri) else {
        return pages::error_page(
            StatusCode::BAD_REQUEST,
            "The app's redirect address is invalid.",
        );
    };
    match req.response_mode {
        ResponseMode::Query => {
            u.query_pairs_mut().extend_pairs(pairs);
        }
        ResponseMode::Fragment => {
            let f = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(pairs)
                .finish();
            u.set_fragment(Some(&f));
        }
    }
    let mut resp = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(u.as_str()) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
    pages::no_store(&mut resp);
    resp
}

/// The CSP `form-action` source for a redirect URI (N5).
pub fn form_action_for(redirect_uri: &str) -> Vec<String> {
    let Ok(u) = url::Url::parse(redirect_uri) else {
        return Vec::new();
    };
    match (u.scheme(), u.host_str()) {
        ("http", Some("127.0.0.1")) => vec!["http://127.0.0.1:*".into()],
        ("http", Some("[::1]")) => vec!["http://[::1]:*".into()],
        ("https", Some(_)) => vec![u.origin().ascii_serialization()],
        (scheme, _) if scheme != "http" => vec![format!("{scheme}:")],
        _ => Vec::new(),
    }
}

fn unknown_request() -> Response {
    pages::error_page(
        StatusCode::BAD_REQUEST,
        "This sign-in request is unknown, has expired or was already used. Start again from the app.",
    )
}

/// `GET /oauth/authorize?client_id&request_uri`: the sign-in page, or the consent
/// page once signed in. A bad request gets an error page, never a redirect.
async fn authorize_page(
    State(state): State<Arc<AppState>>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let now = now_secs(&state);
    let Some(rid) = q
        .get("request_uri")
        .and_then(|r| r.strip_prefix(REQUEST_URI_PREFIX))
    else {
        return unknown_request();
    };
    let Some(req) = state.oauth.store.get_request(rid, now) else {
        return unknown_request();
    };
    if q.get("client_id") != Some(&req.client_id) {
        return unknown_request();
    }
    let session = state.passkeys.browser_session(&headers, now);
    if req.prompt.as_deref() == Some("none") {
        // No silent sign-in: there is always a consent step.
        let error = if session.is_some() {
            "consent_required"
        } else {
            "login_required"
        };
        return match state.oauth.store.decide(rid, None, now) {
            Some((req, _)) => redirect(&state, &req, &[("error", error)]),
            None => unknown_request(),
        };
    }
    let session = session
        .filter(|s| req.prompt.as_deref() != Some("login") || s.created_at >= req.created_at);
    let Some(session) = session else {
        return pages::signin_page(&state.cfg.hostname);
    };
    let md = match state.oauth.clients.get(&req.client_id, now).await {
        Ok(md) => md,
        Err(_) => {
            return pages::error_page(
                StatusCode::BAD_GATEWAY,
                "The app's details could not be loaded. Try again.",
            )
        }
    };
    let mut items = Vec::new();
    for scope in req.scope.iter().filter(|s| *s != ATPROTO) {
        items.push(consent_item(&state, scope, now).await);
    }
    let account = state
        .did_data()
        .handle
        .unwrap_or_else(|| state.cfg.did.clone());
    let request_uri = format!("{REQUEST_URI_PREFIX}{rid}");
    pages::consent_page(&Consent {
        client_id: &req.client_id,
        development: md.loopback,
        account: &account,
        request_uri: &request_uri,
        csrf: &session.csrf,
        items: &items,
        form_action: &form_action_for(&req.redirect_uri),
    })
}

async fn consent_item(state: &AppState, scope: &str, now: u64) -> ConsentItem {
    let plain = |label: &str| ConsentItem {
        scope: scope.to_string(),
        label: label.to_string(),
        detail: None,
        permissions: Vec::new(),
    };
    match scope {
        "transition:generic" => {
            return plain(
                "Full access to your account, except direct messages (transition:generic)",
            )
        }
        "transition:chat.bsky" => return plain("Your direct messages (transition:chat.bsky)"),
        "transition:email" => return plain("Your email address (transition:email)"),
        _ => {}
    }
    if let Some(Permission::Include { nsid, aud }) = Permission::parse(scope) {
        if let Ok(set) = state.oauth.sets.resolve(&nsid, now).await {
            return ConsentItem {
                scope: scope.to_string(),
                label: set.title.clone().unwrap_or_else(|| scope.to_string()),
                detail: set.detail.clone(),
                permissions: set
                    .permissions(aud.as_deref())
                    .iter()
                    .map(Permission::to_scope_string)
                    .collect(),
            };
        }
    }
    plain(scope)
}

/// `POST /oauth/authorize`: the consent decision.
async fn authorize_decision(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = now_secs(&state);
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut ticked = Vec::new();
    for (k, v) in url::form_urlencoded::parse(&body) {
        if k == "scope" {
            ticked.push(v.to_string());
        } else if fields.insert(k.to_string(), v.to_string()).is_some() {
            return pages::error_page(StatusCode::BAD_REQUEST, "The form was malformed.");
        }
    }
    let Some(session) = state.passkeys.browser_session(&headers, now) else {
        return pages::error_page(StatusCode::UNAUTHORIZED, "Sign in with your passkey first.");
    };
    let csrf = fields.get("csrf").map_or("", String::as_str);
    if !state.passkeys.check_csrf(&session, csrf) {
        return pages::error_page(StatusCode::FORBIDDEN, "The form has expired. Start again.");
    }
    let Some(rid) = fields
        .get("request_uri")
        .and_then(|r| r.strip_prefix(REQUEST_URI_PREFIX))
    else {
        return unknown_request();
    };
    let Some(req) = state.oauth.store.get_request(rid, now) else {
        return unknown_request();
    };
    // N1: prompt=login needs a sign-in after the request, here as on the GET.
    if req.prompt.as_deref() == Some("login") && session.created_at < req.created_at {
        return pages::error_page(StatusCode::UNAUTHORIZED, "Sign in with your passkey first.");
    }
    // B1: a browser session can outlive its passkey (another process removed it).
    match passkey_enrolled(&state, &session.cred_id).await {
        Ok(true) => {}
        Ok(false) => {
            state.passkeys.end_sessions_for(&session.cred_id);
            return pages::error_page(StatusCode::UNAUTHORIZED, "Sign in with your passkey first.");
        }
        Err(_) => {
            return pages::error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Something failed. Try again.",
            )
        }
    }
    match fields.get("decision").map(String::as_str) {
        Some("deny") => match state.oauth.store.decide(rid, None, now) {
            Some((req, _)) => redirect(&state, &req, &[("error", "access_denied")]),
            None => unknown_request(),
        },
        Some("accept") => {
            let ticked = ScopeSet::from_values(ticked.iter().map(String::as_str));
            // S3: (ticked ∩ requested) ∪ {atproto}; anything else ticked is refused.
            if !ticked.is_subset_of(&req.scope) {
                return pages::error_page(
                    StatusCode::BAD_REQUEST,
                    "The form asked for access the app did not request.",
                );
            }
            let mut granted = ticked;
            granted.0.insert(ATPROTO.to_string());
            match state
                .oauth
                .store
                .decide(rid, Some((granted, session.cred_id)), now)
            {
                Some((req, Some(code))) => redirect(&state, &req, &[("code", &code)]),
                _ => unknown_request(),
            }
        }
        _ => pages::error_page(StatusCode::BAD_REQUEST, "The form was malformed."),
    }
}

/// `POST /oauth/token`
async fn token(
    State(state): State<Arc<AppState>>,
    ext: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let r = token_inner(&state, &ext, &headers, &body).await;
    with_nonce(&state, r)
}

async fn token_inner(
    state: &AppState,
    ext: &Extensions,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, OAuthError> {
    take(
        &state.oauth.token_limit,
        peer_ip(state, ext, headers),
        state.clock.now_micros(),
    )
    .map_err(|_| {
        OAuthError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "slow_down",
            "too many requests",
        )
    })?;
    let now = now_secs(state);
    let form = parse_form(body)?;
    let proof = check_dpop(state, headers, &Method::POST, TOKEN, None).map_err(dpop_error)?;
    let (md, auth) = authenticate_client(state, &form, now).await?;
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => code_grant(state, &form, &proof, &md, auth, now).await,
        Some("refresh_token") => refresh_grant(state, &form, &proof, &md, auth, now).await,
        _ => Err(OAuthError::bad(
            "unsupported_grant_type",
            "grant_type must be authorization_code or refresh_token",
        )),
    }
}

fn lifetimes(md: &ClientMetadata) -> (u64, u64) {
    if md.is_confidential() {
        (
            tokens::CONFIDENTIAL_REFRESH_SECS,
            tokens::CONFIDENTIAL_SESSION_SECS,
        )
    } else {
        (tokens::PUBLIC_REFRESH_SECS, tokens::PUBLIC_SESSION_SECS)
    }
}

async fn code_grant(
    state: &AppState,
    form: &HashMap<String, String>,
    proof: &DpopProof,
    md: &ClientMetadata,
    auth: Option<ClientAuth>,
    now: u64,
) -> Result<Response, OAuthError> {
    let code = form
        .get("code")
        .ok_or_else(|| invalid_request("code is required"))?;
    let sid = tokens::random_id();
    let store = &state.oauth.store;
    // S4: a reset anywhere between taking the code and storing the session ends
    // the session it would create.
    let generation = state
        .bucket
        .secrets_generation()
        .await
        .map_err(OAuthError::internal)?;
    let grant = match store.take_code(code, now, &sid) {
        Ok(g) => g,
        Err(CodeError::Invalid) => return Err(invalid_grant("invalid or expired code")),
        Err(CodeError::Reused(first)) => {
            store
                .revoke_session(&first)
                .await
                .map_err(OAuthError::internal)?;
            return Err(invalid_grant("code was already used"));
        }
    };
    let r = &grant.request;
    if r.client_id != md.client_id || r.client_auth != auth {
        return Err(invalid_grant("the code was issued to another client"));
    }
    if r.jkt != proof.jkt {
        return Err(invalid_grant("the DPoP key differs from the request's"));
    }
    if form.get("redirect_uri") != Some(&r.redirect_uri) {
        return Err(invalid_grant("redirect_uri does not match"));
    }
    let verifier = form
        .get("code_verifier")
        .filter(|v| is_code_verifier(v))
        .ok_or_else(|| invalid_grant("code_verifier is invalid"))?;
    if !tokens::ct_eq(
        tokens::pkce_s256(verifier).as_bytes(),
        r.code_challenge.as_bytes(),
    ) {
        return Err(invalid_grant("code_verifier does not match"));
    }
    let expanded = state
        .oauth
        .sets
        .expand(&grant.granted, now)
        .await
        .map_err(|e| invalid_grant(format!("permission set: {e}")))?;
    let (refresh_secs, session_secs) = lifetimes(md);
    let session_expires_at = now + session_secs;
    let (refresh, refresh_hash) = if md.allows_refresh() {
        let (t, h) = tokens::refresh_token(&sid);
        (Some(t), Some(h))
    } else {
        (None, None)
    };
    let s = OAuthSession {
        sid: sid.clone(),
        client_id: md.client_id.clone(),
        jkt: proof.jkt.clone(),
        granted_scope: grant.granted.to_string(),
        expanded_scope: expanded_scope(&grant.granted, &expanded),
        client_auth: auth,
        refresh_hash,
        authorized_by: grant.authorized_by.clone(),
        created_at: now,
        refreshed_at: None,
        refresh_expires_at: (now + refresh_secs).min(session_expires_at),
        session_expires_at,
    };
    if !store
        .create_session(&s)
        .await
        .map_err(OAuthError::internal)?
    {
        return Err(invalid_grant("code was already used"));
    }
    // B1: the passkey that approved this code may have been removed meanwhile, and
    // the removal's revoke may have run before this session existed.
    let reset = state
        .bucket
        .secrets_generation()
        .await
        .map_err(OAuthError::internal)?
        != generation;
    if reset || !passkey_enrolled(state, &s.authorized_by).await? {
        store
            .revoke_session(&sid)
            .await
            .map_err(OAuthError::internal)?;
        return Err(invalid_grant(if reset {
            "the server's secrets were reset"
        } else {
            "the approving passkey was removed"
        }));
    }
    Ok(token_response(state, &s, refresh, now))
}

async fn passkey_enrolled(state: &AppState, cred_id: &str) -> Result<bool, OAuthError> {
    let st = state
        .bucket
        .get_account_state()
        .await
        .map_err(OAuthError::internal)?;
    Ok(st.passkeys.iter().any(|p| p.id == cred_id))
}

async fn refresh_grant(
    state: &AppState,
    form: &HashMap<String, String>,
    proof: &DpopProof,
    md: &ClientMetadata,
    auth: Option<ClientAuth>,
    now: u64,
) -> Result<Response, OAuthError> {
    if !md.allows_refresh() {
        return Err(OAuthError::bad(
            "unauthorized_client",
            "this client does not use refresh tokens",
        ));
    }
    let token = form
        .get("refresh_token")
        .ok_or_else(|| invalid_request("refresh_token is required"))?;
    let store = &state.oauth.store;
    let refresh_err = |e: RefreshError| match e {
        RefreshError::Bucket(e) => OAuthError::internal(e),
        _ => invalid_grant("invalid refresh token"),
    };
    let mut s = store.load_for_refresh(token).await.map_err(refresh_err)?;
    if s.client_id != md.client_id || s.client_auth != auth {
        return Err(invalid_grant(
            "the refresh token was issued to another client",
        ));
    }
    if s.jkt != proof.jkt {
        return Err(invalid_grant("the DPoP key differs from the session's"));
    }
    if now >= s.refresh_expires_at || now >= s.session_expires_at {
        store
            .revoke_session(&s.sid)
            .await
            .map_err(OAuthError::internal)?;
        return Err(invalid_grant("the session has expired"));
    }
    // S10: an unresolvable set keeps the permissions the session already has.
    let granted = ScopeSet::from_values(s.granted_scope.split(' '));
    if let Ok(expanded) = state.oauth.sets.expand(&granted, now).await {
        s.expanded_scope = expanded_scope(&granted, &expanded);
    }
    let (refresh_secs, _) = lifetimes(md);
    let refresh_expires_at = (now + refresh_secs).min(s.session_expires_at);
    let (s, refresh) = store
        .rotate(s, token, refresh_expires_at, now)
        .await
        .map_err(refresh_err)?;
    Ok(token_response(state, &s, Some(refresh), now))
}

fn token_response(
    state: &AppState,
    s: &OAuthSession,
    refresh: Option<String>,
    now: u64,
) -> Response {
    let claims = AccessClaims {
        iss: issuer(state),
        sub: state.cfg.did.clone(),
        aud: state.service_did(),
        client_id: s.client_id.clone(),
        cnf: Cnf { jkt: s.jkt.clone() },
        jti: tokens::random_id(),
        sid: s.sid.clone(),
        iat: now,
        exp: now + tokens::ACCESS_SECS,
    };
    let mut body = json!({
        "access_token": state.oauth.keys().access.issue(&claims),
        "token_type": "DPoP",
        "expires_in": tokens::ACCESS_SECS,
        "scope": s.expanded_scope,
        "sub": state.cfg.did,
    });
    if let Some(r) = refresh {
        body["refresh_token"] = json!(r);
    }
    let mut resp = Json(body).into_response();
    pages::no_store(&mut resp);
    resp
}

/// `POST /oauth/revoke`: by refresh or access token; 200 whether or not the token was
/// live. A client that names itself is authenticated as at the token endpoint, and a
/// confidential client's session is revoked only by that client, with its assertion
/// (RFC 7009 §2.1; spec, "/oauth/revoke authenticates confidential clients", decided
/// 2026-12-26). A public client's needs no client authentication, as before.
async fn revoke(
    State(state): State<Arc<AppState>>,
    ext: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let r = async {
        // N4: each well-formed refresh token costs a bucket read.
        take(
            &state.oauth.revoke_limit,
            peer_ip(&state, &ext, &headers),
            state.clock.now_micros(),
        )
        .map_err(|_| {
            OAuthError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "slow_down",
                "too many requests",
            )
        })?;
        let form = parse_form(&body)?;
        let token = form.get("token").map_or("", String::as_str);
        let now = now_secs(&state);
        // A5-R2/R3: client authentication is decided by the request alone, and only
        // a request with an assertion costs a metadata fetch. The client is
        // `client_id`, or the assertion's `iss` (RFC 7523 §2.2).
        let client = if form.contains_key("client_assertion")
            || form.contains_key("client_assertion_type")
        {
            take(
                &state.oauth.revoke_fetch_limit,
                peer_ip(&state, &ext, &headers),
                state.clock.now_micros(),
            )
            .map_err(|_| {
                OAuthError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "slow_down",
                    "too many requests",
                )
            })?;
            let mut form = form.clone();
            if !form.contains_key("client_id") {
                let id = form
                    .get("client_assertion")
                    .and_then(|a| assertion_client_id(a))
                    .ok_or_else(|| {
                        OAuthError::bad("invalid_client", "the assertion names no client")
                    })?;
                form.insert("client_id".into(), id);
            }
            let (md, auth) = authenticate_client(&state, &form, now).await?;
            if auth.is_none() {
                return Err(OAuthError::bad(
                    "invalid_client",
                    "this client does not authenticate",
                ));
            }
            Some((md, auth))
        } else {
            None
        };
        let store = &state.oauth.store;
        let session = if let Some(sid) = tokens::token_id(tokens::REFRESH_PREFIX, token) {
            let s = store.get_session(sid).await.map_err(OAuthError::internal)?;
            s.filter(|s| {
                s.refresh_hash.as_ref().is_some_and(|h| {
                    tokens::ct_eq(h.as_bytes(), tokens::token_hash(token).as_bytes())
                })
            })
        } else {
            match state.oauth.keys().access.verify(token, now) {
                Ok(c) => store
                    .get_session(&c.sid)
                    .await
                    .map_err(OAuthError::internal)?,
                Err(_) => None,
            }
        };
        // A confidential client's token is revoked only by that client. Anyone else
        // gets the same 200 as for a dead token (RFC 7009 §2.2): no liveness oracle.
        let session = session.filter(|s| {
            s.client_auth.is_none()
                || client
                    .as_ref()
                    .is_some_and(|(md, auth)| md.client_id == s.client_id && *auth == s.client_auth)
        });
        if let Some(s) = session {
            store
                .revoke_session(&s.sid)
                .await
                .map_err(OAuthError::internal)?;
        }
        let mut resp = Json(json!({})).into_response();
        pages::no_store(&mut resp);
        Ok(resp)
    }
    .await;
    with_nonce(&state, r)
}

// ---- CORS (B3) ----

const ALLOW_HEADERS: &str =
    "Authorization, DPoP, Content-Type, atproto-proxy, atproto-accept-labelers";

fn cors_applies(path: &str) -> bool {
    path.starts_with("/xrpc/")
        || path.starts_with("/.well-known/")
        || matches!(path, PAR | TOKEN | REVOKE)
}

/// The `x-*` headers a preflight asks for.
fn requested_x_headers(headers: &HeaderMap) -> Vec<String> {
    headers
        .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(',')
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| {
                    h.starts_with("x-")
                        && h.len() <= 64
                        && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Answer CORS preflights before routing, and mark responses as readable by any
/// origin, on `/xrpc/*`, `/.well-known/*` and the OAuth endpoints apps call.
pub async fn cors(req: Request, next: Next) -> Response {
    if !cors_applies(req.uri().path()) {
        return next.run(req).await;
    }
    let preflight = req.method() == Method::OPTIONS;
    let mut resp = if preflight {
        let mut allow = ALLOW_HEADERS.to_string();
        for h in requested_x_headers(req.headers()) {
            allow.push_str(", ");
            allow.push_str(&h);
        }
        let mut r = StatusCode::NO_CONTENT.into_response();
        let h = r.headers_mut();
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST"),
        );
        if let Ok(v) = HeaderValue::from_str(&allow) {
            h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, v);
        }
        h.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("86400"),
        );
        r
    } else {
        next.run(req).await
    };
    let h = resp.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("DPoP-Nonce, WWW-Authenticate"),
    );
    resp
}

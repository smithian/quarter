//! Who a `/xrpc/` request acts as, and what it may do.
//!
//! - `Authorization: Bearer <session>`: a password session, full access. A Bearer
//!   carrying an OAuth access token is refused with 401 `invalid_token` (S17).
//! - `Authorization: DPoP <access token>` with a `DPoP` proof: an OAuth session,
//!   with the permissions of its live session (S9).

use std::sync::Arc;

use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

use super::{session_auth, XrpcError};
use crate::auth::ACCESS_SCOPE;
use crate::oauth::dpop::DpopError;
use crate::oauth::scopes::{Permissions, ScopeMissing};
use crate::oauth::server::{check_dpop_unrecorded, header_safe, issuer};
use crate::oauth::tokens::TokenError;
use crate::AppState;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredKind {
    Password,
    OAuth { sid: String, client_id: String },
}

pub struct Credentials {
    pub did: String,
    pub kind: CredKind,
    pub permissions: Arc<Permissions>,
}

impl Credentials {
    /// Turn a permission check into the response it fails with.
    pub fn require(&self, check: Result<(), ScopeMissing>) -> Result<(), XrpcError> {
        check.map_err(scope_missing)
    }
}

/// 403 `ScopeMissingError` (reference `ScopeMissingError`, status 403).
pub fn scope_missing(e: ScopeMissing) -> XrpcError {
    XrpcError::new(StatusCode::FORBIDDEN, "ScopeMissingError", e.to_string())
}

/// A 401 that tells an OAuth client what went wrong, in `WWW-Authenticate` too.
fn oauth_401(error: &'static str, description: impl Into<String>) -> XrpcError {
    let description = description.into();
    let mut e = XrpcError::new(StatusCode::UNAUTHORIZED, error, description.clone());
    e.www_authenticate = Some(format!(
        "DPoP algs=\"ES256\", error=\"{error}\", error_description=\"{}\"",
        header_safe(&description)
    ));
    e
}

fn dpop_401(e: DpopError) -> XrpcError {
    match e {
        DpopError::UseNonce => oauth_401(
            "use_dpop_nonce",
            "Resource server requires nonce in DPoP proof",
        ),
        DpopError::Busy => XrpcError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "TemporarilyUnavailable",
            e.to_string(),
        ),
        e => oauth_401("invalid_dpop_proof", e.to_string()),
    }
}

fn auth_required() -> XrpcError {
    XrpcError::new(
        StatusCode::UNAUTHORIZED,
        "AuthRequired",
        "Authentication Required",
    )
}

fn now_secs(state: &AppState) -> u64 {
    state.clock.now_micros() / 1_000_000
}

/// The credentials of a request for `method path`.
pub async fn authenticate(
    state: &AppState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<Credentials, XrpcError> {
    let mut values = headers.get_all(axum::http::header::AUTHORIZATION).iter();
    let (Some(auth), None) = (values.next(), values.next()) else {
        return Err(auth_required());
    };
    let auth = auth.to_str().map_err(|_| auth_required())?;
    if auth.starts_with("Bearer ") {
        return bearer(state, headers).await;
    }
    match auth.strip_prefix("DPoP ") {
        Some(token) => oauth(state, method, path, headers, token).await,
        None => Err(auth_required()),
    }
}

/// A password session; an OAuth token sent as a Bearer is refused (S17).
pub async fn bearer(state: &AppState, headers: &HeaderMap) -> Result<Credentials, XrpcError> {
    match session_auth(state, headers, ACCESS_SCOPE).await {
        Ok(claims) => Ok(Credentials {
            did: claims.sub,
            kind: CredKind::Password,
            permissions: Arc::new(Permissions::full()),
        }),
        Err(e) => {
            let token = super::bearer(headers).unwrap_or("");
            match state.oauth.keys().access.verify(token, now_secs(state)) {
                Ok(_) | Err(TokenError::Expired) => Err(oauth_401(
                    "invalid_token",
                    "OAuth access tokens must be sent with the DPoP scheme",
                )),
                Err(TokenError::Invalid) => Err(e),
            }
        }
    }
}

async fn oauth(
    state: &AppState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    token: &str,
) -> Result<Credentials, XrpcError> {
    // S3: the proof is recorded only once the token it carries is good.
    let proof =
        check_dpop_unrecorded(state, headers, method, path, Some(token)).map_err(dpop_401)?;
    let now = now_secs(state);
    let verify = || state.oauth.keys().access.verify(token, now);
    let claims = match verify() {
        // S4: maybe minted after another process's reset.
        Err(TokenError::Invalid) if state.check_secrets_after_failure().await => verify(),
        r => r,
    };
    let claims = claims.map_err(|e| match e {
        TokenError::Expired => oauth_401("invalid_token", "token expired"),
        TokenError::Invalid => oauth_401("invalid_token", "invalid token"),
    })?;
    if claims.aud != state.service_did()
        || claims.iss != issuer(state)
        || claims.sub != state.cfg.did
    {
        return Err(oauth_401("invalid_token", "token is not for this server"));
    }
    if claims.cnf.jkt != proof.jkt {
        return Err(oauth_401(
            "invalid_token",
            "token is bound to another DPoP key",
        ));
    }
    state
        .oauth
        .keys()
        .dpop
        .record(&proof, now)
        .map_err(dpop_401)?;
    let live = state
        .oauth
        .store
        .live_session(&claims.sid, now)
        .await
        .map_err(|e| XrpcError::internal(e.to_string()))?
        .filter(|l| l.client_id == claims.client_id)
        .ok_or_else(|| oauth_401("invalid_token", "session revoked"))?;
    Ok(Credentials {
        did: claims.sub,
        kind: CredKind::OAuth {
            sid: claims.sid,
            client_id: claims.client_id,
        },
        permissions: live.permissions,
    })
}

impl FromRequestParts<Arc<AppState>> for Credentials {
    type Rejection = XrpcError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        authenticate(state, &parts.method, parts.uri.path(), &parts.headers).await
    }
}

/// S8: every `/xrpc/` response to a request that carried a `DPoP` proof gets the
/// current nonce, proxied responses and errors included.
pub async fn dpop_nonce(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let wants = req.uri().path().starts_with("/xrpc/") && req.headers().contains_key("dpop");
    let mut resp = next.run(req).await;
    if wants {
        let nonce = state.oauth.keys().dpop.nonces.current(now_secs(&state));
        if let Ok(v) = HeaderValue::from_str(&nonce) {
            resp.headers_mut().insert("dpop-nonce", v);
        }
    }
    resp
}

//! The grant store. Sessions, refresh-rotation markers, revocation tombstones and
//! code-challenge markers live in the bucket; PAR requests and codes live in memory
//! (P1). There is no compare-and-swap: every race is settled by a create-only marker
//! (B1).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::client::ClientAuth;
use super::scopes::{Permissions, ScopeSet};
use super::tokens::{self, ct_eq, token_hash, CODE_PREFIX, REFRESH_PREFIX};
use crate::bucket::{Bucket, BucketError};

/// The most PAR requests (and codes) held at once (S4).
pub const REQUEST_CAP: usize = 1000;
/// How long a code challenge is remembered.
pub const CHALLENGE_SECS: u64 = 24 * 3600;
/// How long the resource server trusts a cached session before reading it again
/// (S9): a revocation by another process takes effect within this.
pub const LIVE_SECS: u64 = 15 * 60;

const SESSIONS: &str = "oauth/sessions";
const REFRESH: &str = "oauth/refresh";
const REVOKED: &str = "oauth/revoked";
const CHALLENGES: &str = "oauth/challenges";

/// An OAuth session: one app's grant, from consent to revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthSession {
    pub sid: String,
    pub client_id: String,
    /// The DPoP key every token of the session is bound to.
    pub jkt: String,
    /// What the user approved, `include:`s as written.
    pub granted_scope: String,
    /// `granted_scope` with every `include:` expanded: what the tokens allow (D1).
    pub expanded_scope: String,
    /// A confidential client's key binding.
    pub client_auth: Option<ClientAuth>,
    /// SHA-256 (hex) of the current refresh token; `None` if the client takes none.
    pub refresh_hash: Option<String>,
    /// The passkey (credential id) that approved it (D3).
    pub authorized_by: String,
    pub created_at: u64,
    /// The last refresh-token rotation, if any.
    #[serde(default)]
    pub refreshed_at: Option<u64>,
    pub refresh_expires_at: u64,
    pub session_expires_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResponseMode {
    Query,
    Fragment,
}

/// A pushed authorization request, waiting for the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRequest {
    pub rid: String,
    pub client_id: String,
    pub client_auth: Option<ClientAuth>,
    pub jkt: String,
    pub redirect_uri: String,
    pub response_mode: ResponseMode,
    pub state: String,
    pub scope: ScopeSet,
    pub code_challenge: String,
    pub login_hint: Option<String>,
    pub prompt: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
}

/// What the user approved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub request: PendingRequest,
    pub granted: ScopeSet,
    pub authorized_by: String,
}

enum Stage {
    Pending(PendingRequest),
    Code {
        grant: Grant,
        hash: String,
        exp: u64,
        /// `None` until first presented; then the session id the exchange reserved.
        used: Option<String>,
    },
}

impl Stage {
    fn exp(&self) -> u64 {
        match self {
            Stage::Pending(r) => r.expires_at,
            Stage::Code { exp, .. } => *exp,
        }
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CodeError {
    #[error("unknown or expired code")]
    Invalid,
    /// Presented before: the session the first exchange reserved must be revoked.
    #[error("code reused")]
    Reused(String),
}

#[derive(Debug, thiserror::Error)]
pub enum RefreshError {
    #[error("unknown refresh token")]
    Invalid,
    /// A rotated token presented again; the session has been revoked.
    #[error("refresh token replayed")]
    Replayed,
    #[error(transparent)]
    Bucket(#[from] BucketError),
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("too many pending requests")]
    Full,
    #[error(transparent)]
    Bucket(#[from] BucketError),
}

#[derive(Serialize, Deserialize)]
struct Stamp {
    at: u64,
}

/// A session as the resource server needs it.
#[derive(Clone, Debug)]
pub struct LiveSession {
    pub permissions: Arc<Permissions>,
    pub client_id: String,
    pub session_expires_at: u64,
    loaded_at: u64,
}

impl LiveSession {
    fn of(s: &OAuthSession, now: u64) -> LiveSession {
        LiveSession {
            permissions: Arc::new(Permissions::from_scope(&s.expanded_scope)),
            client_id: s.client_id.clone(),
            session_expires_at: s.session_expires_at,
            loaded_at: now,
        }
    }
}

pub struct GrantStore {
    bucket: Bucket,
    requests: Mutex<HashMap<String, Stage>>,
    live: Mutex<HashMap<String, LiveSession>>,
}

fn session_key(sid: &str) -> String {
    format!("{SESSIONS}/{sid}.json")
}

fn is_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl GrantStore {
    pub fn new(bucket: Bucket) -> GrantStore {
        GrantStore {
            bucket,
            requests: Mutex::default(),
            live: Mutex::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Stage>> {
        self.requests.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ---- Requests and codes (memory) ----

    pub fn put_request(&self, req: PendingRequest, now: u64) -> Result<(), StoreError> {
        let mut map = self.lock();
        if map.len() >= REQUEST_CAP {
            map.retain(|_, s| s.exp() > now);
            if map.len() >= REQUEST_CAP {
                return Err(StoreError::Full);
            }
        }
        map.insert(req.rid.clone(), Stage::Pending(req));
        Ok(())
    }

    /// The live, not yet decided request `rid`.
    pub fn get_request(&self, rid: &str, now: u64) -> Option<PendingRequest> {
        match self.lock().get(rid) {
            Some(Stage::Pending(r)) if r.expires_at > now => Some(r.clone()),
            _ => None,
        }
    }

    /// Decide request `rid`: it is gone afterwards. With a grant, the code for it.
    pub fn decide(
        &self,
        rid: &str,
        approval: Option<(ScopeSet, String)>,
        now: u64,
    ) -> Option<(PendingRequest, Option<String>)> {
        let mut map = self.lock();
        let request = match map.remove(rid) {
            Some(Stage::Pending(r)) if r.expires_at > now => r,
            Some(other) => {
                map.insert(rid.to_string(), other);
                return None;
            }
            None => return None,
        };
        let Some((granted, authorized_by)) = approval else {
            return Some((request, None));
        };
        let code = tokens::bound_token(CODE_PREFIX, rid);
        let stage = Stage::Code {
            grant: Grant {
                request: request.clone(),
                granted,
                authorized_by,
            },
            hash: token_hash(&code),
            exp: now + tokens::CODE_SECS,
            used: None,
        };
        map.insert(rid.to_string(), stage);
        Some((request, Some(code)))
    }

    /// Present `code`, reserving session id `sid` for it: the first presentation of
    /// a live code gets its grant; any later one is `Reused` with the first's `sid`.
    pub fn take_code(&self, code: &str, now: u64, sid: &str) -> Result<Grant, CodeError> {
        let rid = tokens::token_id(CODE_PREFIX, code).ok_or(CodeError::Invalid)?;
        let mut map = self.lock();
        let Some(Stage::Code {
            grant,
            hash,
            exp,
            used,
        }) = map.get_mut(rid)
        else {
            return Err(CodeError::Invalid);
        };
        if !ct_eq(hash.as_bytes(), token_hash(code).as_bytes()) {
            return Err(CodeError::Invalid);
        }
        if let Some(sid) = used {
            return Err(CodeError::Reused(sid.clone()));
        }
        *used = Some(sid.to_string());
        if *exp <= now {
            return Err(CodeError::Invalid);
        }
        Ok(grant.clone())
    }

    /// Forget every request and code (D4).
    pub fn clear_requests(&self) {
        self.lock().clear();
    }

    // ---- Sessions (bucket) ----

    fn live_lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, LiveSession>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Store `s`; the resource server reads it again on next use.
    pub async fn put_session(&self, s: &OAuthSession) -> Result<(), BucketError> {
        self.bucket.put_json(&session_key(&s.sid), s).await?;
        self.live_lock().remove(&s.sid);
        Ok(())
    }

    /// Fill the resource server's cache with every stored session (at boot).
    pub async fn load_live(&self, now: u64) -> Result<(), BucketError> {
        let all = self.sessions_list().await?;
        let mut live = self.live_lock();
        for s in all {
            live.insert(s.sid.clone(), LiveSession::of(&s, now));
        }
        Ok(())
    }

    /// The live session `sid` at `now`: from the cache while it is under 15 min
    /// old, else read again. `None` if it was revoked or has expired (S9).
    pub async fn live_session(
        &self,
        sid: &str,
        now: u64,
    ) -> Result<Option<LiveSession>, BucketError> {
        let cached = self.live_lock().get(sid).cloned();
        let l = match cached.filter(|l| now < l.loaded_at + LIVE_SECS) {
            Some(l) => l,
            None => match self.get_session(sid).await? {
                Some(s) => {
                    let l = LiveSession::of(&s, now);
                    self.live_lock().insert(sid.to_string(), l.clone());
                    // N3: a revoke may have run between the read and the insert.
                    if self.is_revoked(sid).await? {
                        self.live_lock().remove(sid);
                        return Ok(None);
                    }
                    l
                }
                None => {
                    self.live_lock().remove(sid);
                    return Ok(None);
                }
            },
        };
        Ok((now < l.session_expires_at).then_some(l))
    }

    /// Store a new session; `false` (and nothing stored) if it was revoked first,
    /// as a racing code reuse does.
    pub async fn create_session(&self, s: &OAuthSession) -> Result<bool, BucketError> {
        self.put_session(s).await?;
        if self.is_revoked(&s.sid).await? {
            self.bucket.delete(&session_key(&s.sid)).await?;
            return Ok(false);
        }
        Ok(true)
    }

    pub async fn get_session(&self, sid: &str) -> Result<Option<OAuthSession>, BucketError> {
        if !is_id(sid) {
            return Ok(None);
        }
        self.bucket.get_json(&session_key(sid)).await
    }

    /// Every stored session.
    pub async fn sessions_list(&self) -> Result<Vec<OAuthSession>, BucketError> {
        let mut out = Vec::new();
        for key in self.bucket.list_keys(SESSIONS).await? {
            if let Some(s) = self.bucket.get_json::<OAuthSession>(&key).await? {
                out.push(s);
            }
        }
        Ok(out)
    }

    /// Revoke `sid`: a create-only tombstone first, so a rotation racing with the
    /// revoke cannot bring the session back, then the session object.
    pub async fn revoke_session(&self, sid: &str) -> Result<(), BucketError> {
        if !is_id(sid) {
            return Ok(());
        }
        match self
            .bucket
            .create_bytes(&format!("{REVOKED}/{sid}"), b"{}".to_vec())
            .await
        {
            Ok(()) | Err(BucketError::Exists) => {}
            Err(e) => return Err(e),
        }
        self.live_lock().remove(sid);
        self.bucket.delete(&session_key(sid)).await
    }

    async fn is_revoked(&self, sid: &str) -> Result<bool, BucketError> {
        Ok(self
            .bucket
            .get_bytes(&format!("{REVOKED}/{sid}"))
            .await?
            .is_some())
    }

    /// The session refresh token `token` belongs to, if it is the current one. A
    /// token this session already rotated past (its create-only marker exists) is a
    /// replay: the session is revoked. Any other token is only invalid, so knowing
    /// a `sid` is not enough to end its session (HIGH-3).
    pub async fn load_for_refresh(&self, token: &str) -> Result<OAuthSession, RefreshError> {
        let sid = tokens::token_id(REFRESH_PREFIX, token).ok_or(RefreshError::Invalid)?;
        let s = self.get_session(sid).await?.ok_or(RefreshError::Invalid)?;
        let hash = token_hash(token);
        let current = s
            .refresh_hash
            .as_deref()
            .is_some_and(|h| ct_eq(h.as_bytes(), hash.as_bytes()));
        if current {
            return Ok(s);
        }
        // The token embeds the sid, so its marker can only be this session's.
        let marker = format!("{REFRESH}/{hash}");
        if self.bucket.get_bytes(&marker).await?.is_some() {
            self.revoke_session(sid).await?;
            return Err(RefreshError::Replayed);
        }
        Err(RefreshError::Invalid)
    }

    /// Rotate `old` (the current refresh token of `s`): exactly one presenter wins
    /// the create-only marker; a loser is a replay and revokes the session. Returns
    /// the saved session and the new token.
    pub async fn rotate(
        &self,
        mut s: OAuthSession,
        old: &str,
        refresh_expires_at: u64,
        now: u64,
    ) -> Result<(OAuthSession, String), RefreshError> {
        let marker = format!("{REFRESH}/{}", token_hash(old));
        let body =
            serde_json::to_vec(&json!({"sid": s.sid, "rotated_at": now})).expect("json serializes");
        match self.bucket.create_bytes(&marker, body).await {
            Ok(()) => {}
            Err(BucketError::Exists) => {
                self.revoke_session(&s.sid).await?;
                return Err(RefreshError::Replayed);
            }
            Err(e) => return Err(e.into()),
        }
        let (token, hash) = tokens::refresh_token(&s.sid);
        s.refresh_hash = Some(hash);
        s.refresh_expires_at = refresh_expires_at;
        s.refreshed_at = Some(now);
        if let Err(e) = self.put_session(&s).await {
            // N2: the old token is still current; let the client retry it.
            let _ = self.bucket.delete(&marker).await;
            return Err(e.into());
        }
        // A revoke that raced this write: make sure it wins.
        if self.is_revoked(&s.sid).await? {
            self.bucket.delete(&session_key(&s.sid)).await?;
            return Err(RefreshError::Replayed);
        }
        Ok((s, token))
    }

    /// Forget pending requests, codes and cached live sessions (S4: another
    /// process reset the secrets).
    pub fn forget_in_memory(&self) {
        self.clear_requests();
        self.live_lock().clear();
    }

    /// End every session (D4). Each is revoked with a tombstone, so a rotation in
    /// flight cannot bring one back; then the refresh markers go.
    pub async fn clear_all(&self) -> Result<(), BucketError> {
        self.clear_requests();
        for s in self.sessions_list().await? {
            self.revoke_session(&s.sid).await?;
        }
        for key in self.bucket.list_keys(SESSIONS).await? {
            self.bucket.delete(&key).await?;
        }
        for key in self.bucket.list_keys(REFRESH).await? {
            self.bucket.delete(&key).await?;
        }
        self.live_lock().clear();
        Ok(())
    }

    // ---- Code challenges ----

    /// Record `challenge`; `false` if it was already used within 24 h.
    pub async fn record_challenge(&self, challenge: &str, now: u64) -> Result<bool, BucketError> {
        let key = format!("{CHALLENGES}/{}", token_hash(challenge));
        let stamp = serde_json::to_vec(&Stamp { at: now }).expect("json serializes");
        match self.bucket.create_bytes(&key, stamp.clone()).await {
            Ok(()) => Ok(true),
            Err(BucketError::Exists) => {
                let seen: Option<Stamp> = self.bucket.get_json(&key).await.ok().flatten();
                if seen.is_some_and(|s| now < s.at + CHALLENGE_SECS) {
                    return Ok(false);
                }
                self.bucket.put_bytes(&key, stamp).await?;
                Ok(true)
            }
            Err(e) => Err(e),
        }
    }

    /// Delete challenge markers older than 24 h. S1: age comes from the LIST's
    /// last-modified time (a reuse after 24 h rewrites the marker, so it matches the
    /// stamp), so no marker is read; `now` is wall-clock time in production.
    pub async fn sweep_challenges(&self, now: u64) -> Result<(), BucketError> {
        sweep_challenges(&self.bucket, now).await
    }

    /// Run `sweep_challenges` in the background (S1): neither boot nor a PAR waits
    /// for it.
    pub fn spawn_sweep(&self, now: u64) {
        let bucket = self.bucket.clone();
        tokio::spawn(async move {
            let _ = sweep_challenges(&bucket, now).await;
        });
    }
}

async fn sweep_challenges(bucket: &Bucket, now: u64) -> Result<(), BucketError> {
    for (key, modified) in bucket.list_modified(CHALLENGES).await? {
        if now >= modified + CHALLENGE_SECS {
            bucket.delete(&key).await?;
        }
    }
    Ok(())
}

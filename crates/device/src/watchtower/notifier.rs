//! Zero-trust `WatchtowerNotifier` push companion (plan 6, Task 5 / G3-T5).
//!
//! ## Hosting and data minimality (`Q3`, `WT-15`)
//!
//! Who runs the notifier is the user's choice: self-hosted, a cooperative, or
//! the user's own runtime emitting wakeup hints.
//!
//! A notifier stores only:
//! - the subscription metadata (`did`, `push_target`, `last_head_cid`,
//!   `heartbeat_interval_secs`), and
//! - the public [`DeviceList`] (or its public `control_key`s) needed to verify
//!   signed subscribe, unsubscribe, and heartbeat requests.
//!
//! It **never** receives private keys, rotation keys, lease keys, repo signing
//! keys, OAuth tokens, or repository contents. Note that a third-party notifier
//! necessarily learns the link between the public DID and the device's
//! `push_target` (metadata).
//!
//! A [`WakeupHint`] sent back by a notifier is strictly advisory: it triggers a
//! direct, authenticated-free fetch and cryptographic verification against the
//! PLC directory itself, and never sets a hold or trusts `head_cid`.

use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pdsswarm_core::crypto::{sign_checked, KeyAlg, PublicKey, Signer};
use pdsswarm_core::dagcbor::to_dag_cbor;
use pdsswarm_core::devices::DeviceList;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::http::{client, Config};

/// Protocol version carried in every [`NotifierPayload`].
pub const NOTIFIER_PROTOCOL_VERSION: u8 = 1;
/// Domain tag so a notifier request can never be confused with a lease, device
/// list, `watch accept`, or PLC operation.
pub const NOTIFIER_DOMAIN_TAG: &str = "pdsswarm.watchtower-notifier.v1";
/// Currently supported signature algorithm tag (algorithm-agile for plan 5 hybrid PQ).
pub const ALG_ES256: &str = "ES256";
/// Maximum allowed clock distance between `iat` and verifier's `now_secs`.
pub const MAX_REQUEST_AGE_SECS: u64 = 60;
/// Maximum byte length of a `jti` accepted into a notifier's replay cache.
pub const MAX_JTI_BYTES: usize = 256;
/// Maximum number of live `jti` entries kept by [`verify_request`].
pub const MAX_JTI_CACHE: usize = 10_000;
/// Maximum HTTP response body accepted from a notifier endpoint.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Default multiplier on `heartbeat_interval_secs` before a notifier is marked stale.
pub const DEFAULT_STALE_MULTIPLIER: u64 = 3;
/// Overall deadline for a single notifier HTTP request (`T5-6`).
pub const NOTIFIER_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NotifierError {
    #[error("invalid notifier URL: {0}")]
    BadUrl(String),
    #[error("unsupported signature algorithm: {0}")]
    UnknownAlg(String),
    #[error("invalid notifier request: {0}")]
    InvalidRequest(String),
    #[error("device not listed or control key invalid: {0}")]
    UnknownDevice(String),
    #[error("signature verification failed")]
    BadSignature,
    #[error("request jti already seen")]
    Replayed,
    #[error("replay cache full")]
    CacheFull,
    #[error("notifier answered with redirect ({0}); refused")]
    Redirect(u16),
    #[error("notifier rejected request ({status}): {message}")]
    Rejected { status: u16, message: String },
    #[error("notifier transport error: {0}")]
    Transport(String),
    #[error("encoding error: {0}")]
    Encode(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifierAction {
    Subscribe,
    Unsubscribe,
    Heartbeat,
}

impl NotifierAction {
    /// Relative endpoint path so a base URL prefix (e.g. `/watchtower/`) is kept (`T5-5`).
    fn path(self) -> &'static str {
        match self {
            NotifierAction::Subscribe => "v1/subscribe",
            NotifierAction::Unsubscribe => "v1/unsubscribe",
            NotifierAction::Heartbeat => "v1/heartbeat",
        }
    }
}

/// Canonical audience string (origin plus normalized base path ending in `/`)
/// bound into every signed request (`T5-1`, `R-2`).
pub fn notifier_audience(base: &Url) -> String {
    let origin = base.origin().ascii_serialization();
    let path = base.path();
    if path.ends_with('/') {
        format!("{origin}{path}")
    } else {
        format!("{origin}{path}/")
    }
}

/// Signed request payload: deliberately contains zero private keys, repo data,
/// or OAuth tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifierPayload {
    #[serde(rename = "$type")]
    pub ty: String,
    pub version: u8,
    pub action: NotifierAction,
    pub aud: String,
    pub did: String,
    pub push_target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_head_cid: Option<String>,
    pub heartbeat_interval_secs: u64,
    pub device_id: String,
    pub iat: u64,
    pub jti: String,
}

/// Envelope signed by a device's `control_key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedNotifierRequest {
    pub alg: String,
    pub payload: NotifierPayload,
    /// Compact low-S ECDSA signature over DAG-CBOR(`payload`), base64url no-pad.
    pub sig: String,
    /// Signed [`DeviceList`] carried on `subscribe` (and optional device-list
    /// updates) so the relay can bootstrap and rotate keys by verifying against
    /// the DID's PLC `rotationKeys` (`T5-2`). Not covered by `sig`; it carries
    /// its own primary-rotation-key signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_list: Option<DeviceList>,
}

impl SignedNotifierRequest {
    /// Attach a signed [`DeviceList`] (required on `subscribe`, `T5-2`).
    pub fn with_device_list(mut self, list: DeviceList) -> Self {
        self.device_list = Some(list);
        self
    }
}

/// Health summary returned by the notifier on heartbeat.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifierHealth {
    pub last_polled_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_head_cid: Option<String>,
}

/// Strictly advisory wakeup hint emitted by a notifier when it observes a new
/// head on `did`'s PLC log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WakeupHint {
    pub did: String,
    pub head_cid: String,
    pub observed_at: u64,
}

/// Sign `payload` with a P-256 device `control_key`.
pub fn sign_request(
    payload: NotifierPayload,
    signer: &dyn Signer,
) -> Result<SignedNotifierRequest, NotifierError> {
    if signer.public().alg() != KeyAlg::P256 {
        return Err(NotifierError::UnknownAlg(
            "control key must be P-256 (ES256)".into(),
        ));
    }
    check_payload_fields(&payload)?;
    let bytes = to_dag_cbor(&payload).map_err(|e| NotifierError::Encode(e.to_string()))?;
    let sig = sign_checked(signer, &bytes).map_err(|e| NotifierError::Encode(e.to_string()))?;
    Ok(SignedNotifierRequest {
        alg: ALG_ES256.to_string(),
        payload,
        sig: URL_SAFE_NO_PAD.encode(sig),
        device_list: None,
    })
}

fn check_payload_fields(p: &NotifierPayload) -> Result<(), NotifierError> {
    let bad = |m: &str| NotifierError::InvalidRequest(m.to_string());
    if p.ty != NOTIFIER_DOMAIN_TAG {
        return Err(bad("wrong $type domain tag"));
    }
    if p.version != NOTIFIER_PROTOCOL_VERSION {
        return Err(bad("unsupported protocol version"));
    }
    if p.aud.is_empty() {
        return Err(bad("aud is empty"));
    }
    if !p.did.starts_with("did:plc:") || p.did.contains(['/', '?', '#']) {
        return Err(bad("did must be a did:plc"));
    }
    if p.push_target.is_empty() {
        return Err(bad("push_target is empty"));
    }
    if p.device_id.is_empty() {
        return Err(bad("device_id is empty"));
    }
    if p.heartbeat_interval_secs == 0 {
        return Err(bad("heartbeat_interval_secs must be positive"));
    }
    if p.jti.is_empty() || p.jti.len() > MAX_JTI_BYTES {
        return Err(bad("jti must be 1..=256 bytes"));
    }
    Ok(())
}

/// Verify a signed [`DeviceList`] delivered to a notifier before storing it
/// (`T5-2`, `R-1`). Mirrors `/control/v1/devices`: checks `body.did`, verifies
/// the signature against the DID's current PLC `rotationKeys` fetched directly
/// by the relay (converting `now_secs` to microseconds to match
/// `DeviceList::verify`), and requires a strictly newer `version` unless the
/// incoming list is byte-identical (`body` and `sig`) to `held`.
///
/// Callers must persist the returned/accepted list only **after**
/// [`verify_request`] succeeds against it (`R-1`).
pub fn accept_device_list(
    expected_did: &str,
    list: &DeviceList,
    plc_rotation_keys: &[String],
    held: Option<&DeviceList>,
    now_secs: u64,
) -> Result<(), NotifierError> {
    if list.body.did != expected_did {
        return Err(NotifierError::InvalidRequest(
            "device list did does not match payload did".into(),
        ));
    }
    let now_micros = now_secs.saturating_mul(1_000_000);
    list.verify(plc_rotation_keys, now_micros)
        .map_err(|e| NotifierError::InvalidRequest(format!("invalid device list: {e}")))?;
    if let Some(prev) = held {
        if list.body.version < prev.body.version {
            return Err(NotifierError::InvalidRequest(
                "device list version must not decrease".into(),
            ));
        }
        if list.body.version == prev.body.version && list != prev {
            return Err(NotifierError::InvalidRequest(
                "device list with equal version differs from held list".into(),
            ));
        }
    }
    Ok(())
}

/// Verify a [`SignedNotifierRequest`] against the trusted [`DeviceList`] for the
/// DID.
///
/// The caller **must** pass a `devices` list previously verified with
/// [`accept_device_list`] against `rotationKeys` fetched directly from the PLC
/// directory, never an unverified list supplied in a request. Multi-DID relays
/// should pass one `seen_jtis` map per DID so one tenant cannot fill another's
/// cache (`T5-4`); keys are also partitioned by `did|device_id|jti`.
///
/// Rejects unknown algorithms, mismatched `action` or `aud`, tampered payloads,
/// unlisted devices, stale or future timestamps, overlong `jti`s, and replays
/// (failing closed when the replay cache is full).
pub fn verify_request(
    req: &SignedNotifierRequest,
    expected_action: NotifierAction,
    expected_aud: &str,
    devices: &DeviceList,
    now_secs: u64,
    seen_jtis: &mut HashMap<String, u64>,
) -> Result<(), NotifierError> {
    if req.alg != ALG_ES256 {
        return Err(NotifierError::UnknownAlg(req.alg.clone()));
    }
    let p = &req.payload;
    check_payload_fields(p)?;
    if p.action != expected_action {
        return Err(NotifierError::InvalidRequest(
            "payload action does not match endpoint".into(),
        ));
    }
    if p.aud != expected_aud {
        return Err(NotifierError::InvalidRequest(
            "payload aud does not match notifier".into(),
        ));
    }
    if p.did != devices.body.did {
        return Err(NotifierError::InvalidRequest(
            "payload did does not match device list".into(),
        ));
    }
    if p.iat.abs_diff(now_secs) > MAX_REQUEST_AGE_SECS {
        return Err(NotifierError::InvalidRequest("iat out of range".into()));
    }
    let key = devices
        .control_key(&p.device_id)
        .and_then(|k| PublicKey::from_did_key(k).ok())
        .filter(|k| k.alg() == KeyAlg::P256)
        .ok_or_else(|| NotifierError::UnknownDevice(p.device_id.clone()))?;
    let bytes = to_dag_cbor(p).map_err(|e| NotifierError::Encode(e.to_string()))?;
    let sig = URL_SAFE_NO_PAD
        .decode(&req.sig)
        .map_err(|_| NotifierError::BadSignature)?;
    key.verify(&bytes, &sig)
        .map_err(|_| NotifierError::BadSignature)?;

    seen_jtis.retain(|_, &mut exp| exp >= now_secs);
    let cache_key = format!("{}|{}|{}", p.did, p.device_id, p.jti);
    if seen_jtis.contains_key(&cache_key) {
        return Err(NotifierError::Replayed);
    }
    if seen_jtis.len() >= MAX_JTI_CACHE {
        return Err(NotifierError::CacheFull);
    }
    let live_until = p
        .iat
        .saturating_add(MAX_REQUEST_AGE_SECS)
        .saturating_add(1)
        .max(now_secs.saturating_add(1));
    seen_jtis.insert(cache_key, live_until);
    Ok(())
}

/// Dead-man staleness check: true when the notifier has not reported a poll
/// within `DEFAULT_STALE_MULTIPLIER * heartbeat_interval_secs`, or claims a
/// `last_polled_at` further in the future than `MAX_REQUEST_AGE_SECS` (`T5-7`).
pub fn is_notifier_stale(
    health: &NotifierHealth,
    now_secs: u64,
    heartbeat_interval_secs: u64,
) -> bool {
    if health.last_polled_at > now_secs.saturating_add(MAX_REQUEST_AGE_SECS) {
        return true;
    }
    let threshold = heartbeat_interval_secs.saturating_mul(DEFAULT_STALE_MULTIPLIER);
    now_secs.saturating_sub(health.last_polled_at) > threshold
}

/// Handle an untrusted [`WakeupHint`]. Hints for any other DID are ignored; a
/// hint for `expected_did` triggers `check_plc_directly` without trusting
/// `hint.head_cid`.
pub async fn handle_wakeup_hint<F, Fut, T>(
    expected_did: &str,
    hint: &WakeupHint,
    check_plc_directly: F,
) -> Result<Option<T>, NotifierError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, NotifierError>>,
{
    if hint.did != expected_did {
        return Ok(None);
    }
    Ok(Some(check_plc_directly().await?))
}

#[async_trait]
pub trait WatchtowerNotifier: Send + Sync {
    async fn subscribe(&self, req: &SignedNotifierRequest) -> Result<(), NotifierError>;
    async fn unsubscribe(&self, req: &SignedNotifierRequest) -> Result<(), NotifierError>;
    async fn heartbeat(&self, req: &SignedNotifierRequest)
        -> Result<NotifierHealth, NotifierError>;
}

/// HTTP client for any compatible zero-trust [`WatchtowerNotifier`] service.
/// Refuses plain `http://` outside loopback, refuses redirects, preserves base
/// URL path prefixes, and enforces an overall request timeout.
pub struct HttpWatchtowerNotifier {
    base: Url,
    http: reqwest::Client,
}

impl HttpWatchtowerNotifier {
    pub fn new(base: Url) -> Result<HttpWatchtowerNotifier, NotifierError> {
        Self::with_timeout(base, NOTIFIER_TIMEOUT)
    }

    fn with_timeout(
        mut base: Url,
        timeout: Duration,
    ) -> Result<HttpWatchtowerNotifier, NotifierError> {
        crate::daemon::check_runtime_url(base.as_str()).map_err(NotifierError::BadUrl)?;
        if !base.path().ends_with('/') {
            let p = format!("{}/", base.path());
            base.set_path(&p);
        }
        let cfg = Config {
            timeout: Some(timeout),
            ..Config::SERVICE
        };
        let http = client(cfg).map_err(|e| NotifierError::Transport(e.to_string()))?;
        Ok(HttpWatchtowerNotifier { base, http })
    }

    /// Canonical audience (origin plus normalized base path ending in `/`)
    /// expected in requests sent to this notifier.
    pub fn audience(&self) -> String {
        notifier_audience(&self.base)
    }

    fn endpoint(&self, action: NotifierAction) -> Result<Url, NotifierError> {
        self.base
            .join(action.path())
            .map_err(|e| NotifierError::BadUrl(e.to_string()))
    }

    async fn post_json(
        &self,
        expected: NotifierAction,
        req: &SignedNotifierRequest,
    ) -> Result<Vec<u8>, NotifierError> {
        if req.payload.action != expected {
            return Err(NotifierError::InvalidRequest(
                "request action does not match endpoint".into(),
            ));
        }
        if req.payload.aud != self.audience() {
            return Err(NotifierError::InvalidRequest(
                "request aud does not match notifier".into(),
            ));
        }
        let resp = self
            .http
            .post(self.endpoint(expected)?)
            .json(req)
            .send()
            .await
            .map_err(|e| NotifierError::Transport(e.to_string()))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(NotifierError::Redirect(status.as_u16()));
        }
        let body = read_capped(resp, MAX_RESPONSE_BYTES).await?;
        if !status.is_success() {
            let message = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| {
                    v["message"]
                        .as_str()
                        .or(v["error"].as_str())
                        .map(str::to_string)
                })
                .unwrap_or_default();
            return Err(NotifierError::Rejected {
                status: status.as_u16(),
                message,
            });
        }
        Ok(body)
    }
}

async fn read_capped(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, NotifierError> {
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(NotifierError::Transport(format!(
            "notifier response larger than {max} bytes"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| NotifierError::Transport(e.to_string()))?
    {
        if out.len() + chunk.len() > max {
            return Err(NotifierError::Transport(format!(
                "notifier response larger than {max} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[async_trait]
impl WatchtowerNotifier for HttpWatchtowerNotifier {
    async fn subscribe(&self, req: &SignedNotifierRequest) -> Result<(), NotifierError> {
        if req.device_list.is_none() {
            return Err(NotifierError::InvalidRequest(
                "subscribe must include signed device_list".into(),
            ));
        }
        self.post_json(NotifierAction::Subscribe, req).await?;
        Ok(())
    }

    async fn unsubscribe(&self, req: &SignedNotifierRequest) -> Result<(), NotifierError> {
        self.post_json(NotifierAction::Unsubscribe, req).await?;
        Ok(())
    }

    async fn heartbeat(
        &self,
        req: &SignedNotifierRequest,
    ) -> Result<NotifierHealth, NotifierError> {
        let body = self.post_json(NotifierAction::Heartbeat, req).await?;
        serde_json::from_slice(&body)
            .map_err(|e| NotifierError::Transport(format!("malformed health: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;
    use axum::http::{header, StatusCode};
    use axum::routing::post;
    use axum::{Json, Router};
    use pdsswarm_core::crypto::SigningKey;
    use pdsswarm_core::devices::{Device, DeviceListBody, DEVICE_LIST_TYPE};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const DID: &str = "did:plc:watchtest0000000000000";
    const AUD: &str = "https://notifier.example/";
    const NOW: u64 = 1_750_000_000;

    type SubMap = HashMap<String, (String, Option<String>)>;

    fn make_list(rot: &SigningKey, ctrl: &SigningKey, version: u64, did: &str) -> DeviceList {
        let lease = SigningKey::from_bytes(KeyAlg::P256, &[2u8; 32]).unwrap();
        DeviceList::sign(
            DeviceListBody {
                ty: DEVICE_LIST_TYPE.to_string(),
                did: did.to_string(),
                version,
                devices: vec![Device {
                    id: "mac".to_string(),
                    control_key: ctrl.public().to_did_key(),
                }],
                lease_key: lease.public().to_did_key(),
                issuer: rot.public().to_did_key(),
            },
            rot,
        )
        .unwrap()
    }

    fn test_keys() -> (SigningKey, SigningKey, SigningKey, DeviceList) {
        let rot = SigningKey::from_bytes(KeyAlg::P256, &[1u8; 32]).unwrap();
        let lease = SigningKey::from_bytes(KeyAlg::P256, &[2u8; 32]).unwrap();
        let ctrl = SigningKey::from_bytes(KeyAlg::P256, &[3u8; 32]).unwrap();
        let list = make_list(&rot, &ctrl, NOW * 1_000_000, DID);
        (rot, lease, ctrl, list)
    }

    fn payload_for(aud: &str, action: NotifierAction, jti: &str) -> NotifierPayload {
        NotifierPayload {
            ty: NOTIFIER_DOMAIN_TAG.to_string(),
            version: NOTIFIER_PROTOCOL_VERSION,
            action,
            aud: aud.to_string(),
            did: DID.to_string(),
            push_target: "apns://opaque-device-token".to_string(),
            last_head_cid: Some("bafyreihash000000000000000000".to_string()),
            heartbeat_interval_secs: 300,
            device_id: "mac".to_string(),
            iat: NOW,
            jti: jti.to_string(),
        }
    }

    fn payload(action: NotifierAction, jti: &str) -> NotifierPayload {
        payload_for(AUD, action, jti)
    }

    #[derive(Clone, Default)]
    struct MockNotifierState {
        aud: String,
        plc_rotation_keys: Vec<String>,
        devices: Arc<Mutex<Option<DeviceList>>>,
        subs: Arc<Mutex<SubMap>>,
        seen_jtis: Arc<Mutex<HashMap<String, u64>>>,
        health: Arc<Mutex<NotifierHealth>>,
        redirect: bool,
        fixed_body: Option<String>,
        delay: Option<Duration>,
    }

    async fn mock_handle(
        State(st): State<MockNotifierState>,
        action: NotifierAction,
        Json(req): Json<SignedNotifierRequest>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        if let Some(d) = st.delay {
            tokio::time::sleep(d).await;
        }
        if st.redirect {
            return (
                StatusCode::TEMPORARY_REDIRECT,
                [(header::LOCATION, "https://evil.example/steal")],
                "",
            )
                .into_response();
        }
        if let Some(body) = st.fixed_body {
            return (StatusCode::OK, body).into_response();
        }
        let candidate_list = if action == NotifierAction::Subscribe {
            if let Some(ref incoming) = req.device_list {
                let held = st.devices.lock().unwrap().clone();
                if let Err(e) = accept_device_list(
                    &req.payload.did,
                    incoming,
                    &st.plc_rotation_keys,
                    held.as_ref(),
                    NOW,
                ) {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response();
                }
                Some(incoming.clone())
            } else {
                None
            }
        } else {
            None
        };
        let devices = match candidate_list
            .clone()
            .or_else(|| st.devices.lock().unwrap().clone())
        {
            Some(d) => d,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "no verified device list" })),
                )
                    .into_response();
            }
        };
        let verify_res = {
            let mut seen = st.seen_jtis.lock().unwrap();
            verify_request(&req, action, &st.aud, &devices, NOW, &mut seen)
        };
        if let Err(e) = verify_res {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
        // Persist incoming device list only after `verify_request` succeeds (R-1).
        if let Some(new_list) = candidate_list {
            *st.devices.lock().unwrap() = Some(new_list);
        }
        match action {
            NotifierAction::Subscribe => {
                st.subs.lock().unwrap().insert(
                    req.payload.did.clone(),
                    (req.payload.push_target, req.payload.last_head_cid),
                );
                StatusCode::OK.into_response()
            }
            NotifierAction::Unsubscribe => {
                st.subs.lock().unwrap().remove(&req.payload.did);
                StatusCode::OK.into_response()
            }
            NotifierAction::Heartbeat => {
                let h = st.health.lock().unwrap().clone();
                (StatusCode::OK, Json(h)).into_response()
            }
        }
    }

    async fn spawn_mock(
        mut st: MockNotifierState,
        prefix: &str,
    ) -> (Url, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_str = if prefix.is_empty() {
            format!("http://{addr}")
        } else {
            format!("http://{addr}{prefix}")
        };
        let base = Url::parse(&base_str).unwrap();
        if st.aud.is_empty() {
            st.aud = notifier_audience(&base);
        }
        let api = Router::new()
            .route(
                "/v1/subscribe",
                post(|s, j| mock_handle(s, NotifierAction::Subscribe, j)),
            )
            .route(
                "/v1/unsubscribe",
                post(|s, j| mock_handle(s, NotifierAction::Unsubscribe, j)),
            )
            .route(
                "/v1/heartbeat",
                post(|s, j| mock_handle(s, NotifierAction::Heartbeat, j)),
            )
            .with_state(st);
        let app = if prefix.is_empty() {
            api
        } else {
            Router::new().nest(prefix, api)
        };
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (base, handle)
    }

    async fn spawn_chunked_server(chunks: Vec<String>) -> (Url, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let mut resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
            for chunk in chunks {
                let header = format!("{:x}\r\n", chunk.len());
                resp.extend_from_slice(header.as_bytes());
                resp.extend_from_slice(chunk.as_bytes());
                resp.extend_from_slice(b"\r\n");
            }
            resp.extend_from_slice(b"0\r\n\r\n");
            let _ = sock.write_all(&resp).await;
            let _ = sock.shutdown().await;
        });
        (Url::parse(&format!("http://{addr}")).unwrap(), handle)
    }

    #[tokio::test]
    async fn notifier_subscription_roundtrip_and_no_private_key_or_repo_data() {
        let (rot, _, ctrl, list) = test_keys();
        let health = NotifierHealth {
            last_polled_at: NOW - 10,
            last_head_cid: Some("bafyreinewhead".to_string()),
        };
        // No pre-seeded DeviceList: subscribe bootstraps it via accept_device_list (T5-2).
        let st = MockNotifierState {
            plc_rotation_keys: vec![rot.public().to_did_key()],
            health: Arc::new(Mutex::new(health.clone())),
            ..Default::default()
        };
        let (url, task) = spawn_mock(st.clone(), "").await;
        let client = HttpWatchtowerNotifier::new(url).unwrap();
        let aud = client.audience();

        let sub = sign_request(payload_for(&aud, NotifierAction::Subscribe, "jti-1"), &ctrl)
            .unwrap()
            .with_device_list(list);
        let json_val = serde_json::to_value(&sub.payload).unwrap();
        let obj = json_val.as_object().unwrap();
        // Exact minimal field set: 10 fields + aud.
        assert_eq!(obj.len(), 11);

        client.subscribe(&sub).await.unwrap();
        {
            let stored = st.subs.lock().unwrap();
            assert_eq!(stored.len(), 1);
            assert_eq!(
                stored.get(DID),
                Some(&(
                    sub.payload.push_target.clone(),
                    sub.payload.last_head_cid.clone()
                ))
            );
        }

        let hb =
            sign_request(payload_for(&aud, NotifierAction::Heartbeat, "jti-2"), &ctrl).unwrap();
        assert_eq!(client.heartbeat(&hb).await.unwrap(), health);
        let unsub = sign_request(
            payload_for(&aud, NotifierAction::Unsubscribe, "jti-3"),
            &ctrl,
        )
        .unwrap();
        client.unsubscribe(&unsub).await.unwrap();
        assert!(st.subs.lock().unwrap().is_empty());
        task.abort();
    }

    #[tokio::test]
    async fn heartbeat_replayed_to_unsubscribe_endpoint_is_refused() {
        let (rot, _, ctrl, list) = test_keys();
        let st = MockNotifierState {
            plc_rotation_keys: vec![rot.public().to_did_key()],
            ..Default::default()
        };
        let (url, task) = spawn_mock(st.clone(), "").await;
        let client = HttpWatchtowerNotifier::new(url.clone()).unwrap();
        let aud = client.audience();

        let sub = sign_request(payload_for(&aud, NotifierAction::Subscribe, "s"), &ctrl)
            .unwrap()
            .with_device_list(list);
        client.subscribe(&sub).await.unwrap();

        let hb = sign_request(payload_for(&aud, NotifierAction::Heartbeat, "hb"), &ctrl).unwrap();
        let r = reqwest::Client::new()
            .post(url.join("/v1/unsubscribe").unwrap())
            .json(&hb)
            .send()
            .await
            .unwrap();
        assert!(
            !r.status().is_success(),
            "heartbeat accepted at /v1/unsubscribe"
        );
        assert_eq!(
            st.subs.lock().unwrap().len(),
            1,
            "heartbeat unsubscribed the DID"
        );
        task.abort();
    }

    #[tokio::test]
    async fn cross_audience_request_refused() {
        let (_, _, ctrl, list) = test_keys();
        let mut seen = HashMap::new();
        let req = sign_request(
            payload_for(
                "https://relay-a.example",
                NotifierAction::Heartbeat,
                "j-aud",
            ),
            &ctrl,
        )
        .unwrap();
        assert!(matches!(
            verify_request(
                &req,
                NotifierAction::Heartbeat,
                "https://relay-b.example",
                &list,
                NOW,
                &mut seen
            ),
            Err(NotifierError::InvalidRequest(_))
        ));

        // Client also refuses sending a request signed for another audience.
        let st = MockNotifierState {
            devices: Arc::new(Mutex::new(Some(list.clone()))),
            ..Default::default()
        };
        let (url, task) = spawn_mock(st, "").await;
        let client = HttpWatchtowerNotifier::new(url).unwrap();
        assert!(matches!(
            client.heartbeat(&req).await,
            Err(NotifierError::InvalidRequest(_))
        ));
        task.abort();

        // Different path prefixes on the same origin are distinct audiences (R-2).
        let path_req = sign_request(
            payload_for(
                "https://pds.example/watchtower/",
                NotifierAction::Heartbeat,
                "j-path-aud",
            ),
            &ctrl,
        )
        .unwrap();
        assert!(matches!(
            verify_request(
                &path_req,
                NotifierAction::Heartbeat,
                "https://pds.example/other-relay/",
                &list,
                NOW,
                &mut seen
            ),
            Err(NotifierError::InvalidRequest(_))
        ));
    }

    #[test]
    fn accept_device_list_verifies_plc_issuer_did_and_monotonic_version() {
        let (rot, _, ctrl, list) = test_keys();
        let other_rot = SigningKey::from_bytes(KeyAlg::P256, &[7u8; 32]).unwrap();
        let other_ctrl = SigningKey::from_bytes(KeyAlg::P256, &[8u8; 32]).unwrap();
        let plc_keys = vec![rot.public().to_did_key()];
        let v0 = NOW * 1_000_000;

        // Initial valid list accepted.
        accept_device_list(DID, &list, &plc_keys, None, NOW).unwrap();
        // Byte-identical held list is accepted as an idempotent no-op (R-1).
        accept_device_list(DID, &list, &plc_keys, Some(&list), NOW).unwrap();
        // Equal version with different content is rejected (R-1).
        let same_ver_diff_body = make_list(&rot, &other_ctrl, v0, DID);
        assert!(matches!(
            accept_device_list(DID, &same_ver_diff_body, &plc_keys, Some(&list), NOW),
            Err(NotifierError::InvalidRequest(_))
        ));
        // Strictly newer version accepted.
        let newer = make_list(&rot, &ctrl, v0 + 1_000_000, DID);
        accept_device_list(DID, &newer, &plc_keys, Some(&list), NOW + 1).unwrap();
        // Strictly older version rejected.
        assert!(matches!(
            accept_device_list(DID, &list, &plc_keys, Some(&newer), NOW + 1),
            Err(NotifierError::InvalidRequest(_))
        ));
        // Wrong DID rejected.
        let wrong_did = make_list(
            &rot,
            &ctrl,
            v0 + 2_000_000,
            "did:plc:other00000000000000000",
        );
        assert!(matches!(
            accept_device_list(DID, &wrong_did, &plc_keys, None, NOW + 2),
            Err(NotifierError::InvalidRequest(_))
        ));
        // Non-primary / attacker rotation key rejected.
        let non_primary = vec![other_rot.public().to_did_key(), rot.public().to_did_key()];
        assert!(matches!(
            accept_device_list(DID, &list, &non_primary, None, NOW),
            Err(NotifierError::InvalidRequest(_))
        ));
        let self_signed = make_list(&other_rot, &ctrl, v0, DID);
        assert!(matches!(
            accept_device_list(DID, &self_signed, &plc_keys, None, NOW),
            Err(NotifierError::InvalidRequest(_))
        ));
        // Version past MAX_FUTURE_SKEW (300 s = 300_000_000 us) rejected; exact boundary accepted.
        let edge_future = make_list(&rot, &ctrl, v0 + 300_000_000, DID);
        accept_device_list(DID, &edge_future, &plc_keys, None, NOW).unwrap();
        let future_list = make_list(&rot, &ctrl, v0 + 300_000_001, DID);
        assert!(matches!(
            accept_device_list(DID, &future_list, &plc_keys, None, NOW),
            Err(NotifierError::InvalidRequest(_))
        ));
    }

    #[test]
    fn stale_and_future_iat_refused_and_replay_after_sweep_and_cache_full() {
        let (_, _, ctrl, list) = test_keys();
        let mut seen = HashMap::new();

        for iat in [
            NOW - MAX_REQUEST_AGE_SECS - 1,
            NOW + MAX_REQUEST_AGE_SECS + 1,
        ] {
            let mut p = payload(NotifierAction::Subscribe, &format!("j{iat}"));
            p.iat = iat;
            let r = sign_request(p, &ctrl).unwrap();
            assert!(matches!(
                verify_request(&r, NotifierAction::Subscribe, AUD, &list, NOW, &mut seen),
                Err(NotifierError::InvalidRequest(_))
            ));
        }

        // Exact inclusive boundaries accepted (kills `>` -> `==` and `>` -> `>=`).
        for iat in [NOW - MAX_REQUEST_AGE_SECS, NOW + MAX_REQUEST_AGE_SECS] {
            let mut p = payload(NotifierAction::Subscribe, &format!("edge-{iat}"));
            p.iat = iat;
            let r = sign_request(p, &ctrl).unwrap();
            verify_request(&r, NotifierAction::Subscribe, AUD, &list, NOW, &mut seen).unwrap();
        }

        // Replay at iat + 61 after the cache entry is swept is refused by `iat`.
        let r_once = sign_request(payload(NotifierAction::Subscribe, "sweep"), &ctrl).unwrap();
        verify_request(
            &r_once,
            NotifierAction::Subscribe,
            AUD,
            &list,
            NOW,
            &mut seen,
        )
        .unwrap();
        let r_sweeper = sign_request(
            {
                let mut p = payload(NotifierAction::Subscribe, "sweeper");
                p.iat = NOW + 61;
                p
            },
            &ctrl,
        )
        .unwrap();
        verify_request(
            &r_sweeper,
            NotifierAction::Subscribe,
            AUD,
            &list,
            NOW + 61,
            &mut seen,
        )
        .unwrap();
        assert!(matches!(
            verify_request(
                &r_once,
                NotifierAction::Subscribe,
                AUD,
                &list,
                NOW + 61,
                &mut seen
            ),
            Err(NotifierError::InvalidRequest(_))
        ));

        // Full live replay cache fails closed with CacheFull.
        let mut full_cache: HashMap<String, u64> = (0..MAX_JTI_CACHE)
            .map(|i| (format!("did:plc:other|dev|j{i}"), NOW + 60))
            .collect();
        let r_full = sign_request(payload(NotifierAction::Subscribe, "full"), &ctrl).unwrap();
        assert!(matches!(
            verify_request(
                &r_full,
                NotifierAction::Subscribe,
                AUD,
                &list,
                NOW,
                &mut full_cache
            ),
            Err(NotifierError::CacheFull)
        ));
    }

    #[test]
    fn replay_cache_partitions_by_did() {
        let (rot, _, ctrl, list_a) = test_keys();
        let did_b = "did:plc:second0000000000000000";
        let list_b = make_list(&rot, &ctrl, NOW * 1_000_000, did_b);
        let mut seen = HashMap::new();

        let req_a = sign_request(payload(NotifierAction::Heartbeat, "same-jti"), &ctrl).unwrap();
        let mut p_b = payload(NotifierAction::Heartbeat, "same-jti");
        p_b.did = did_b.to_string();
        let req_b = sign_request(p_b, &ctrl).unwrap();

        verify_request(
            &req_a,
            NotifierAction::Heartbeat,
            AUD,
            &list_a,
            NOW,
            &mut seen,
        )
        .unwrap();
        verify_request(
            &req_b,
            NotifierAction::Heartbeat,
            AUD,
            &list_b,
            NOW,
            &mut seen,
        )
        .unwrap();
        assert!(matches!(
            verify_request(
                &req_a,
                NotifierAction::Heartbeat,
                AUD,
                &list_a,
                NOW,
                &mut seen
            ),
            Err(NotifierError::Replayed)
        ));
    }

    #[test]
    fn check_payload_fields_rejects_each_invalid_field_individually() {
        type FieldMutator = fn(&mut NotifierPayload);
        let cases: Vec<(&str, FieldMutator)> = vec![
            ("wrong type", |p| p.ty = "other".into()),
            ("wrong version", |p| p.version = 2),
            ("empty aud", |p| p.aud.clear()),
            ("did:web", |p| p.did = "did:web:example.com".into()),
            ("did with slash", |p| p.did = "did:plc:abc/evil".into()),
            ("did with query", |p| p.did = "did:plc:abc?x=1".into()),
            ("did with fragment", |p| p.did = "did:plc:abc#frag".into()),
            ("empty push_target", |p| p.push_target.clear()),
            ("empty device_id", |p| p.device_id.clear()),
            ("zero interval", |p| p.heartbeat_interval_secs = 0),
            ("empty jti", |p| p.jti.clear()),
            ("overlong jti", |p| p.jti = "x".repeat(257)),
        ];
        for (name, mutate) in cases {
            let mut p = payload(NotifierAction::Subscribe, "ok-jti");
            mutate(&mut p);
            assert!(
                matches!(
                    check_payload_fields(&p),
                    Err(NotifierError::InvalidRequest(_))
                ),
                "case {name} should be rejected"
            );
        }
    }

    #[test]
    fn notifier_rejects_unknown_alg_unlisted_key_bad_did_tamper_and_replay() {
        let (rot, _lease, ctrl, list) = test_keys();
        let mut seen = HashMap::new();

        // Unknown algorithm tag refused.
        let mut bad_alg = sign_request(payload(NotifierAction::Subscribe, "j1"), &ctrl).unwrap();
        bad_alg.alg = "ML-DSA-99-UNKNOWN".to_string();
        assert!(matches!(
            verify_request(
                &bad_alg,
                NotifierAction::Subscribe,
                AUD,
                &list,
                NOW,
                &mut seen
            ),
            Err(NotifierError::UnknownAlg(_))
        ));

        // Unlisted key (even the rotation key!) refused.
        let rot_signed = sign_request(payload(NotifierAction::Subscribe, "j2"), &rot).unwrap();
        assert!(matches!(
            verify_request(
                &rot_signed,
                NotifierAction::Subscribe,
                AUD,
                &list,
                NOW,
                &mut seen
            ),
            Err(NotifierError::BadSignature)
        ));

        // Unlisted device id refused.
        let mut bad_dev_p = payload(NotifierAction::Subscribe, "j3");
        bad_dev_p.device_id = "other".to_string();
        let bad_dev = sign_request(bad_dev_p, &ctrl).unwrap();
        assert!(matches!(
            verify_request(
                &bad_dev,
                NotifierAction::Subscribe,
                AUD,
                &list,
                NOW,
                &mut seen
            ),
            Err(NotifierError::UnknownDevice(_))
        ));

        // Wrong DID refused.
        let mut bad_did_p = payload(NotifierAction::Subscribe, "j4");
        bad_did_p.did = "did:plc:other00000000000000000".to_string();
        let bad_did = sign_request(bad_did_p, &ctrl).unwrap();
        assert!(matches!(
            verify_request(
                &bad_did,
                NotifierAction::Subscribe,
                AUD,
                &list,
                NOW,
                &mut seen
            ),
            Err(NotifierError::InvalidRequest(_))
        ));

        // Tampered payload fails signature check.
        let mut tampered = sign_request(payload(NotifierAction::Subscribe, "j5"), &ctrl).unwrap();
        tampered.payload.push_target = "apns://attacker".to_string();
        assert!(matches!(
            verify_request(
                &tampered,
                NotifierAction::Subscribe,
                AUD,
                &list,
                NOW,
                &mut seen
            ),
            Err(NotifierError::BadSignature)
        ));

        // Valid request passes once, then replay is rejected.
        let ok = sign_request(payload(NotifierAction::Subscribe, "j6"), &ctrl).unwrap();
        verify_request(&ok, NotifierAction::Subscribe, AUD, &list, NOW, &mut seen).unwrap();
        assert!(matches!(
            verify_request(
                &ok,
                NotifierAction::Subscribe,
                AUD,
                &list,
                NOW + 10,
                &mut seen
            ),
            Err(NotifierError::Replayed)
        ));

        // Exact MAX_JTI_BYTES length accepted.
        let mut max_jti_p = payload(NotifierAction::Subscribe, &"x".repeat(MAX_JTI_BYTES));
        max_jti_p.jti = "x".repeat(MAX_JTI_BYTES);
        let ok_len = sign_request(max_jti_p, &ctrl).unwrap();
        verify_request(
            &ok_len,
            NotifierAction::Subscribe,
            AUD,
            &list,
            NOW,
            &mut seen,
        )
        .unwrap();

        // K-256 signer refused (only P-256 / ES256 allowed today).
        let k256 = SigningKey::from_bytes(KeyAlg::K256, &[9u8; 32]).unwrap();
        assert!(matches!(
            sign_request(payload(NotifierAction::Subscribe, "j7"), &k256),
            Err(NotifierError::UnknownAlg(_))
        ));
    }

    #[tokio::test]
    async fn fake_wakeup_triggers_direct_plc_check_and_ignores_wrong_did() {
        let called = Arc::new(AtomicBool::new(false));
        let c1 = called.clone();
        let wrong = WakeupHint {
            did: "did:plc:someoneelse0000000000".to_string(),
            head_cid: "bafyfake".to_string(),
            observed_at: NOW,
        };
        let res = handle_wakeup_hint(DID, &wrong, || async move {
            c1.store(true, Ordering::SeqCst);
            Ok::<_, NotifierError>("ok")
        })
        .await
        .unwrap();
        assert_eq!(res, None);
        assert!(!called.load(Ordering::SeqCst));

        let c2 = called.clone();
        let right = WakeupHint {
            did: DID.to_string(),
            head_cid: "bafyfake".to_string(),
            observed_at: NOW,
        };
        // Direct PLC check returns "clean" regardless of the fake `head_cid`.
        let res = handle_wakeup_hint(DID, &right, || async move {
            c2.store(true, Ordering::SeqCst);
            Ok::<_, NotifierError>("clean")
        })
        .await
        .unwrap();
        assert_eq!(res, Some("clean"));
        assert!(called.load(Ordering::SeqCst));
    }

    #[test]
    fn stale_notifier_heartbeat_boundary_checks() {
        let interval = 300;
        let h = NotifierHealth {
            last_polled_at: NOW,
            last_head_cid: None,
        };
        assert!(!is_notifier_stale(&h, NOW + 900, interval));
        assert!(is_notifier_stale(&h, NOW + 901, interval));
        // Future timestamps within MAX_REQUEST_AGE_SECS (60 s) are allowed; beyond are stale.
        let future_ok = NotifierHealth {
            last_polled_at: NOW + 60,
            last_head_cid: None,
        };
        assert!(!is_notifier_stale(&future_ok, NOW, interval));
        let future_bad = NotifierHealth {
            last_polled_at: NOW + 61,
            last_head_cid: None,
        };
        assert!(is_notifier_stale(&future_bad, NOW, interval));
        let future_max = NotifierHealth {
            last_polled_at: u64::MAX,
            last_head_cid: None,
        };
        assert!(is_notifier_stale(&future_max, NOW, interval));
    }

    #[tokio::test]
    async fn resubscribe_with_same_list_succeeds() {
        let (rot, _, ctrl, list) = test_keys();
        let st = MockNotifierState {
            plc_rotation_keys: vec![rot.public().to_did_key()],
            ..Default::default()
        };
        let (url, task) = spawn_mock(st.clone(), "").await;
        let client = HttpWatchtowerNotifier::new(url).unwrap();
        let aud = client.audience();

        let s1 = sign_request(payload_for(&aud, NotifierAction::Subscribe, "s1"), &ctrl)
            .unwrap()
            .with_device_list(list.clone());
        client.subscribe(&s1).await.unwrap();

        let mut p2 = payload_for(&aud, NotifierAction::Subscribe, "s2");
        p2.push_target = "apns://new-token".into();
        let s2 = sign_request(p2, &ctrl).unwrap().with_device_list(list);
        client
            .subscribe(&s2)
            .await
            .expect("re-subscribe with the held list refused");
        assert_eq!(
            st.subs.lock().unwrap().get(DID).map(|(t, _)| t.as_str()),
            Some("apns://new-token")
        );
        task.abort();
    }

    #[tokio::test]
    async fn bad_signature_subscribe_does_not_store_device_list() {
        let (rot, _, ctrl, list) = test_keys();
        let st = MockNotifierState {
            plc_rotation_keys: vec![rot.public().to_did_key()],
            ..Default::default()
        };
        let (url, task) = spawn_mock(st.clone(), "").await;
        let client = HttpWatchtowerNotifier::new(url).unwrap();
        let aud = client.audience();

        let mut forged = sign_request(
            payload_for(&aud, NotifierAction::Subscribe, "forged"),
            &ctrl,
        )
        .unwrap()
        .with_device_list(list.clone());
        forged.payload.push_target = "apns://attacker".into();
        assert!(matches!(
            client.subscribe(&forged).await,
            Err(NotifierError::Rejected { status: 400, .. })
        ));
        assert!(
            st.devices.lock().unwrap().is_none(),
            "bad-signature subscribe must not persist device_list"
        );

        // Legitimate first subscribe with the same list still succeeds.
        let legit = sign_request(payload_for(&aud, NotifierAction::Subscribe, "legit"), &ctrl)
            .unwrap()
            .with_device_list(list);
        client.subscribe(&legit).await.unwrap();
        assert!(st.devices.lock().unwrap().is_some());
        task.abort();
    }

    #[tokio::test]
    async fn base_url_with_path_prefix_preserves_path() {
        let c = HttpWatchtowerNotifier::new(Url::parse("https://pds.example/watchtower").unwrap())
            .unwrap();
        assert_eq!(
            c.endpoint(NotifierAction::Subscribe).unwrap().as_str(),
            "https://pds.example/watchtower/v1/subscribe"
        );
        assert_eq!(c.audience(), "https://pds.example/watchtower/");
        assert_eq!(
            notifier_audience(&Url::parse("https://pds.example/watchtower").unwrap()),
            "https://pds.example/watchtower/"
        );
        assert_eq!(
            notifier_audience(&Url::parse("https://pds.example/watchtower/").unwrap()),
            "https://pds.example/watchtower/"
        );
        assert_ne!(
            notifier_audience(&Url::parse("https://pds.example/watchtower/").unwrap()),
            notifier_audience(&Url::parse("https://pds.example/other-relay/").unwrap())
        );

        let (rot, _, ctrl, list) = test_keys();
        let st = MockNotifierState {
            plc_rotation_keys: vec![rot.public().to_did_key()],
            ..Default::default()
        };
        let (url, task) = spawn_mock(st.clone(), "/watchtower").await;
        let client = HttpWatchtowerNotifier::new(url).unwrap();
        let sub = sign_request(
            payload_for(&client.audience(), NotifierAction::Subscribe, "j-pref"),
            &ctrl,
        )
        .unwrap()
        .with_device_list(list);
        client.subscribe(&sub).await.unwrap();
        assert_eq!(st.subs.lock().unwrap().len(), 1);
        task.abort();
    }

    #[tokio::test]
    async fn http_notifier_enforces_overall_timeout() {
        let (_, _, ctrl, list) = test_keys();
        let st = MockNotifierState {
            devices: Arc::new(Mutex::new(Some(list))),
            delay: Some(Duration::from_secs(1)),
            ..Default::default()
        };
        let (url, task) = spawn_mock(st, "").await;
        let client = HttpWatchtowerNotifier::with_timeout(url, Duration::from_millis(150)).unwrap();
        let req = sign_request(
            payload_for(&client.audience(), NotifierAction::Heartbeat, "j-to"),
            &ctrl,
        )
        .unwrap();
        assert!(matches!(
            client.heartbeat(&req).await,
            Err(NotifierError::Transport(_))
        ));
        task.abort();
    }

    #[tokio::test]
    async fn http_notifier_refuses_plain_http_non_loopback_and_redirects() {
        assert!(matches!(
            HttpWatchtowerNotifier::new(Url::parse("http://notifier.example.com").unwrap()),
            Err(NotifierError::BadUrl(_))
        ));
        assert!(
            HttpWatchtowerNotifier::new(Url::parse("https://notifier.example.com").unwrap())
                .is_ok()
        );
        let (_, _, ctrl, list) = test_keys();
        let st = MockNotifierState {
            devices: Arc::new(Mutex::new(Some(list.clone()))),
            redirect: true,
            ..Default::default()
        };
        let (url, task) = spawn_mock(st, "").await;
        let client = HttpWatchtowerNotifier::new(url).unwrap();
        let req = sign_request(
            payload_for(&client.audience(), NotifierAction::Subscribe, "j-redir"),
            &ctrl,
        )
        .unwrap()
        .with_device_list(list);
        assert!(matches!(
            client.subscribe(&req).await,
            Err(NotifierError::Redirect(307))
        ));
        task.abort();
    }

    #[tokio::test]
    async fn http_notifier_response_cap_exact_and_chunked() {
        let (_, _, ctrl, list) = test_keys();
        let base_json = format!(r#"{{"lastPolledAt":{NOW}}}"#);
        let exact_body = format!("{base_json}{}", " ".repeat(65_536 - base_json.len()));
        assert_eq!(exact_body.len(), 65_536);

        // Content-Length: exact 65_536 accepted (kills `* -> +`, `345:48 > -> == / >=`).
        let st_ok = MockNotifierState {
            devices: Arc::new(Mutex::new(Some(list.clone()))),
            fixed_body: Some(exact_body.clone()),
            ..Default::default()
        };
        let (url_ok, task_ok) = spawn_mock(st_ok, "").await;
        let client_ok = HttpWatchtowerNotifier::new(url_ok).unwrap();
        let req_ok = sign_request(
            payload_for(&client_ok.audience(), NotifierAction::Heartbeat, "j-exact"),
            &ctrl,
        )
        .unwrap();
        assert_eq!(
            client_ok.heartbeat(&req_ok).await.unwrap().last_polled_at,
            NOW
        );
        task_ok.abort();

        // Content-Length: 65_537 rejected.
        let st_big = MockNotifierState {
            devices: Arc::new(Mutex::new(Some(list))),
            fixed_body: Some("x".repeat(65_537)),
            ..Default::default()
        };
        let (url_big, task_big) = spawn_mock(st_big, "").await;
        let client_big = HttpWatchtowerNotifier::new(url_big).unwrap();
        let req_big = sign_request(
            payload_for(&client_big.audience(), NotifierAction::Heartbeat, "j-big"),
            &ctrl,
        )
        .unwrap();
        assert!(matches!(
            client_big.heartbeat(&req_big).await,
            Err(NotifierError::Transport(m)) if m.contains("larger than")
        ));
        task_big.abort();

        // Chunked (no Content-Length): 32_768 + 32_768 = 65_536 accepted
        // (kills `356:36 > -> == / >=` and `356:22 + -> *`).
        let (url_ch_ok, task_ch_ok) = spawn_chunked_server(vec![
            exact_body[..32_768].to_string(),
            exact_body[32_768..].to_string(),
        ])
        .await;
        let client_ch_ok = HttpWatchtowerNotifier::new(url_ch_ok).unwrap();
        let req_ch_ok = sign_request(
            payload_for(
                &client_ch_ok.audience(),
                NotifierAction::Heartbeat,
                "j-ch-ok",
            ),
            &ctrl,
        )
        .unwrap();
        assert_eq!(
            client_ch_ok
                .heartbeat(&req_ch_ok)
                .await
                .unwrap()
                .last_polled_at,
            NOW
        );
        task_ch_ok.abort();

        // Chunked (no Content-Length): 32_768 + 32_769 = 65_537 rejected.
        let (url_ch_big, task_ch_big) =
            spawn_chunked_server(vec!["x".repeat(32_768), "y".repeat(32_769)]).await;
        let client_ch_big = HttpWatchtowerNotifier::new(url_ch_big).unwrap();
        let req_ch_big = sign_request(
            payload_for(
                &client_ch_big.audience(),
                NotifierAction::Heartbeat,
                "j-ch-big",
            ),
            &ctrl,
        )
        .unwrap();
        assert!(matches!(
            client_ch_big.heartbeat(&req_ch_big).await,
            Err(NotifierError::Transport(m)) if m.contains("larger than")
        ));
        task_ch_big.abort();
    }
}

//! The control channel, `/control/v1/`: how devices hand a runtime its lease and key,
//! take them back, and register their control keys. Not a public lexicon.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pdsswarm_core::blockstore::BlockStore;
use pdsswarm_core::car::write_car;
use pdsswarm_core::crypto::PublicKey;
use pdsswarm_core::dagcbor::cid_for_raw;
use pdsswarm_core::devices::DeviceList;
use pdsswarm_core::lease::{Lease, LeaseError};
use pdsswarm_core::Cid;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{device_lxm, is_password_hash, verify_device_token, AuthError};
use crate::bucket::LogEntryKind;
use crate::error::ApiError;
use crate::writer::WriteError;
use crate::xrpc::repo::{swap_commit, write_error, writes_from, writes_result, ApplyWrite};

use crate::xrpc::repo::MAX_BLOB_BYTES;
use crate::{wire, AppState, DEVICES_KEY};

pub const IDENTITY: &str = "/control/v1/identity";
pub const GRANT: &str = "/control/v1/grant";
pub const RELEASE: &str = "/control/v1/release";
pub const REFRESH_IDENTITY: &str = "/control/v1/refresh-identity";
pub const DEVICES: &str = "/control/v1/devices";
pub const ACCOUNT_STATE: &str = "/control/v1/account-state";
pub const ACTIVATE: &str = "/control/v1/activate";
/// `PUT /control/v1/blob/{cid}`.
pub const BLOB: &str = "/control/v1/blob";
/// The device's online write path (spec § The lease protocol, decided 2026-12-21).
pub const WRITE: &str = "/control/v1/write";

pub const HYDRATE: &str = "/control/v1/hydrate";
/// The largest hydrate body: the repo CAR, base64 in JSON.
pub const MAX_HYDRATE_BODY: usize = 256 * 1024 * 1024;

/// An anonymous `refresh-identity` is limited to once per this many µs.
pub const REFRESH_INTERVAL: u64 = 10_000_000;

type AppResult = Result<Json<Value>, ApiError>;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(IDENTITY, get(identity))
        .route(GRANT, post(grant))
        .route(RELEASE, post(release))
        .route(REFRESH_IDENTITY, post(refresh_identity))
        .route(DEVICES, post(devices))
        .route(
            ACCOUNT_STATE,
            get(get_account_state).post(put_account_state),
        )
        .route(ACTIVATE, post(activate))
        .route(WRITE, post(write))
        .route(
            HYDRATE,
            post(hydrate).layer(DefaultBodyLimit::max(MAX_HYDRATE_BODY)),
        )
        .route(
            "/control/v1/blob/{cid}",
            put(put_blob).layer(DefaultBodyLimit::max(MAX_BLOB_BYTES)),
        )
}

/// Authenticate a control request by device token against the registered device list;
/// returns the device id. The token must name this request's method and full path.
pub fn device_auth(
    state: &AppState,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<String, ApiError> {
    let lxm = device_lxm(method.as_str(), uri.path());
    let lxm = lxm.as_str();
    let devices = state.device_list();
    let devices = devices.as_ref();
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(AuthError::Missing);
    let now = state.clock.now_micros() / 1_000_000;
    let aud = format!("https://{}", state.cfg.hostname);
    token
        .and_then(|t| verify_device_token(t, lxm, &aud, devices, now, &state.device_jtis))
        .map_err(|e| {
            let name = match e {
                AuthError::Missing => "AuthMissing",
                AuthError::Invalid(_) => "InvalidToken",
                AuthError::Replayed => "TokenReplayed",
            };
            ApiError::new(StatusCode::UNAUTHORIZED, name, e.to_string())
        })
}

fn head_rev(state: &AppState) -> Option<pdsswarm_core::tid::Tid> {
    state.writer.read().repo.as_ref().map(|r| r.commit.rev)
}

async fn identity(State(state): State<Arc<AppState>>) -> Json<Value> {
    let rev = head_rev(&state);
    let lease = state.lease.lock().unwrap_or_else(|e| e.into_inner());
    let may_sign = state.keyslot.signer().is_some()
        && lease.may_sign(&state.holder_id, &*state.clock, rev.as_ref());
    let holder_epoch = lease
        .current()
        .filter(|c| c.holder == state.holder_id)
        .map(|c| c.epoch);
    Json(json!({
        "instance_id": state.instance_id,
        "holder_id": state.holder_id,
        "hpke_pub": URL_SAFE_NO_PAD.encode(state.hpke.public_bytes()),
        "did": state.cfg.did,
        "needs_lease": !may_sign,
        "holder_epoch": holder_epoch,
        // Decision 7 (2026-12-28): the longest lease this runtime accepts, the bound
        // `Lease::verify` applies; the device issues no longer.
        "max_lease_micros": lease.max_length(),
    }))
}

#[derive(Deserialize)]
struct SealedKey {
    enc: String,
    ct: String,
}

#[derive(Deserialize)]
struct GrantRequest {
    lease: Value,
    sealed_key: Option<SealedKey>,
}

pub(crate) fn lease_error(e: LeaseError) -> ApiError {
    match e {
        LeaseError::StaleEpoch { .. } => {
            ApiError::new(StatusCode::CONFLICT, "StaleLease", e.to_string())
        }
        LeaseError::NoDeviceList => {
            ApiError::new(StatusCode::CONFLICT, "NoDeviceList", e.to_string())
        }
        _ => ApiError::new(StatusCode::FORBIDDEN, "InvalidLease", e.to_string()),
    }
}

/// Take a lease, with the repo key sealed in or (a renewal) without. Every check runs on
/// a clone of the lease state; the state and the key slot change only if all pass.
async fn grant(State(state): State<Arc<AppState>>, Json(req): Json<GrantRequest>) -> AppResult {
    let lease: Lease = wire::from_json(&req.lease)
        .map_err(|e| ApiError::bad_request("InvalidRequest", format!("lease: {e}")))?;
    if lease.body.holder != state.holder_id {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "WrongHolder",
            "lease names another holder",
        ));
    }
    let epoch = lease.body.epoch;
    let forbidden = |name, msg: &str| ApiError::new(StatusCode::FORBIDDEN, name, msg);
    // Held across the checks, so a concurrent grant or identity change cannot interleave.
    let mut live = state.lease.lock().unwrap_or_else(|e| e.into_inner());
    // Read under the lease lock, which identity changes also take: a key rotated
    // after this point empties the slot only after this grant has finished.
    let atproto_key = state.did_data().atproto_key;
    let mut next = live.clone();
    next.accept(lease, &*state.clock).map_err(lease_error)?;
    let key = match req.sealed_key {
        Some(sealed) => {
            let decode = |s: &str| URL_SAFE_NO_PAD.decode(s);
            let (Ok(enc), Ok(ct)) = (decode(&sealed.enc), decode(&sealed.ct)) else {
                return Err(forbidden("BadSealedKey", "sealed key is not base64url"));
            };
            let alg = PublicKey::from_did_key(&atproto_key)
                .map_err(|_| ApiError::internal("bad atproto key"))?
                .alg();
            let key = state
                .hpke
                .open_key(&state.instance_id, epoch, &enc, &ct, alg)
                .map_err(|_| forbidden("BadSealedKey", "sealed key does not open"))?;
            if key.public().to_did_key() != atproto_key {
                return Err(forbidden(
                    "WrongRepoKey",
                    "key is not the DID's atproto key",
                ));
            }
            Some(key)
        }
        None if state.keyslot.signer().is_none() => {
            return Err(ApiError::bad_request(
                "KeyRequired",
                "this runtime holds no key: the grant must carry one",
            ));
        }
        None => None,
    };
    *live = next;
    if let Some(key) = key {
        state.keyslot.put(key);
    }
    Ok(Json(json!({"epoch": epoch})))
}

/// Writes from the device, as `applyWrites` takes them, committed by the runtime under
/// its lease: `RepoReadOnly` when it cannot sign. A registered device has the whole
/// repo, so no per-collection permission applies.
async fn write(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Json(req): Json<WriteRequest>,
) -> AppResult {
    device_auth(&state, &method, &uri, &headers)?;
    let (writes, kinds) = writes_from(&state, req.writes)?;
    if writes.is_empty() {
        return Ok(Json(json!({})));
    }
    let swap = swap_commit(&req.swap_commit)?;
    let out = state
        .writer
        .apply(writes, swap)
        .await
        .map_err(write_error)?;
    Ok(Json(writes_result(&kinds, &out)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WriteRequest {
    writes: Vec<ApplyWrite>,
    swap_commit: Option<String>,
}

/// Stop signing, under the writer lock so no commit is in flight, and report the head
/// the release names (design review B2).
async fn release(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> AppResult {
    device_auth(&state, &method, &uri, &headers)?;
    let mut core = state.writer.lock().await;
    // The head named must be the bucket's: resolve or close any put still in doubt.
    state.writer.settle(&mut core).await.map_err(write_error)?;
    let (head, rev) = {
        let s = state.writer.read();
        match s.repo.as_ref() {
            Some(r) => (
                json!({"commit": r.head.to_string(), "rev": r.commit.rev.to_string(), "seq": s.last_seq}),
                Some(r.commit.rev),
            ),
            None => (Value::Null, None),
        }
    };
    let not_holder = |m: &str| ApiError::new(StatusCode::CONFLICT, "NotHolder", m);
    let key = state
        .keyslot
        .signer()
        .ok_or_else(|| not_holder("this runtime holds no key"))?;
    let rel = state
        .lease
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .release(&state.holder_id, rev, &*key)
        .map_err(|e| not_holder(&e.to_string()))?;
    let rel = wire::to_json(&rel).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"release": rel, "head": head})))
}

/// Re-read PLC. Open to anyone (it only reads authoritative state), and rate-limited
/// for anonymous callers. A device-authenticated refresh is not limited (spec, "The
/// control channel checks the device before it reads", decided 2026-12-26). A missing
/// or failing token is an anonymous caller: a joining device, whose control key the
/// registered list does not name yet, refreshes this way.
async fn refresh_identity(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> AppResult {
    let device = headers.contains_key(axum::http::header::AUTHORIZATION)
        && device_auth(&state, &method, &uri, &headers).is_ok();
    let now = state.clock.now_micros();
    if !device {
        let mut last = state.last_refresh.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|l| now < l.saturating_add(REFRESH_INTERVAL)) {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "RateLimited",
                "identity refreshed less than 10 s ago",
            ));
        }
        *last = Some(now);
    }
    state
        .refresh_identity()
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "UpstreamFailure", e.to_string()))?;
    let announced = state.announce_identity().await.map_err(write_error)?;
    Ok(Json(json!({ "announced": announced })))
}

/// The lease state adopts `list` (its lease key; a changed key ends this runtime's
/// signing under the current lease), or a check-only run on a copy when `check` is set.
fn adopt_lease_key(state: &AppState, list: &DeviceList, check: bool) -> Result<(), ApiError> {
    let now = state.clock.now_micros();
    let mut live = state.lease.lock().unwrap_or_else(|e| e.into_inner());
    let r = if check {
        live.clone().set_device_list(list, now)
    } else {
        live.set_device_list(list, now)
    };
    r.map_err(|e| match e {
        LeaseError::StaleDeviceList { .. } => {
            ApiError::new(StatusCode::CONFLICT, "StaleDeviceList", e.to_string())
        }
        _ => ApiError::new(StatusCode::FORBIDDEN, "InvalidDeviceList", e.to_string()),
    })
}

/// Register a signed device list. Self-authenticating: it must verify against the
/// current rotation keys and be newer than the stored one. Its lease key takes effect
/// at once: a list that changes it ends this runtime's signing under the lease it
/// holds (decided 2026-12-21).
async fn devices(State(state): State<Arc<AppState>>, Json(body): Json<Value>) -> AppResult {
    let list = verified_list(&state, &body)?;
    let _update = state.devices_update.lock().await;
    if let Some(cur) = state.device_list() {
        if list.body.version <= cur.body.version {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "StaleDeviceList",
                format!(
                    "version {} is not newer than {}",
                    list.body.version, cur.body.version
                ),
            ));
        }
    }
    adopt_lease_key(&state, &list, true)?;
    state
        .bucket
        .put_json(DEVICES_KEY, &body)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    adopt_lease_key(&state, &list, false)?;
    *state.devices.write().unwrap_or_else(|e| e.into_inner()) = Some(list);
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct HydrateRequest {
    /// The repo CAR, standard base64 (padding optional).
    car: String,
    /// The last seq the device saw on this hostname: the first new seq exceeds it.
    seq_floor: u64,
}

/// Verify a device list for this DID against the current rotation keys.
fn verified_list(state: &AppState, body: &Value) -> Result<DeviceList, ApiError> {
    let list: DeviceList = wire::from_json(body)
        .map_err(|e| ApiError::bad_request("InvalidRequest", format!("device list: {e}")))?;
    let invalid = |m: String| ApiError::new(StatusCode::FORBIDDEN, "InvalidDeviceList", m);
    if list.body.did != state.cfg.did {
        return Err(invalid("wrong DID".into()));
    }
    list.verify(&state.did_data().rotation_keys, state.clock.now_micros())
        .map_err(|e| invalid(e.to_string()))?;
    Ok(list)
}

/// Hydrate an empty bucket from the device's repo CAR.
///
/// The device token is checked first, against the registered device list, before the
/// hydrate slot is taken or the body read (spec, "The control channel checks the
/// device before it reads", decided 2026-12-26). On a fresh bucket the device
/// registers its list first through the self-authenticating `POST
/// /control/v1/devices`. The body is still bounded: none is read once the bucket is
/// hydrated, only one at a time, and each within `cfg.hydrate_body_micros` (408
/// otherwise, which frees the slot).
async fn hydrate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> AppResult {
    device_auth(&state, req.method(), req.uri(), &headers)?;
    let already = || {
        ApiError::new(
            StatusCode::CONFLICT,
            "AlreadyHydrated",
            "the bucket already holds a repo",
        )
    };
    if state.writer.read().n != 0 {
        return Err(already());
    }
    let _slot = state.hydrate_slot.try_lock().map_err(|_| {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "HydrateInProgress",
            "another hydrate is in progress",
        )
    })?;
    // A total deadline on the body, so a slow client cannot hold the slot.
    let deadline = std::time::Duration::from_micros(state.cfg.hydrate_body_micros);
    let Json(req): Json<HydrateRequest> =
        tokio::time::timeout(deadline, ApiError::body(req, &state))
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::REQUEST_TIMEOUT,
                    "RequestTimeout",
                    "the hydrate body did not arrive in time",
                )
            })??;
    let b64 = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    let car = b64
        .decode(req.car.as_bytes())
        .map_err(|e| ApiError::bad_request("InvalidRequest", format!("car: {e}")))?;
    let key = PublicKey::from_did_key(&state.did_data().atproto_key)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let entry = state
        .writer
        .hydrate(&car, req.seq_floor, &key)
        .await
        .map_err(|e| match e {
            WriteError::AlreadyHydrated => already(),
            WriteError::BadRepo(m) => ApiError::bad_request("InvalidRepo", m),
            WriteError::Seq(e) => {
                ApiError::bad_request("InvalidRequest", format!("seq_floor: {e}"))
            }
            other => write_error(other),
        })?;
    let s = state.writer.read();
    let repo = s
        .repo
        .as_ref()
        .ok_or_else(|| ApiError::internal("no head"))?;
    Ok(Json(json!({"head": {
        "commit": repo.head.to_string(),
        "rev": repo.commit.rev.to_string(),
        "seq": entry.seq,
    }})))
}

/// The account state the device replicates: password hash, preferences, settings.
async fn get_account_state(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> AppResult {
    device_auth(&state, &method, &uri, &headers)?;
    let st = state
        .bucket
        .get_account_state()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        serde_json::to_value(st).map_err(|e| ApiError::internal(e.to_string()))?,
    ))
}

#[derive(Deserialize)]
struct AccountStateUpdate {
    password_hash: Option<String>,
    preferences: Option<Vec<Value>>,
    settings: Option<serde_json::Map<String, Value>>,
    /// The enrolled passkeys, as `GET` returns them (D6's rebuild path).
    passkeys: Option<Vec<crate::oauth::passkey::StoredPasskey>>,
    passkey_user_id: Option<String>,
}

/// Replace the fields present in the body; the rest are kept.
async fn put_account_state(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Json(req): Json<AccountStateUpdate>,
) -> AppResult {
    device_auth(&state, &method, &uri, &headers)?;
    if req
        .password_hash
        .as_deref()
        .is_some_and(|h| !is_password_hash(h))
    {
        return Err(ApiError::bad_request(
            "InvalidRequest",
            "password_hash must be an argon2 PHC string",
        ));
    }
    if req
        .passkeys
        .as_ref()
        .is_some_and(|ps| !ps.iter().all(|p| p.is_valid()))
    {
        return Err(ApiError::bad_request(
            "InvalidRequest",
            "every passkey must be a valid {v: 1} credential",
        ));
    }
    // N5: enrolment parses it, so a bad value would break every enrolment.
    if req
        .passkey_user_id
        .as_deref()
        .is_some_and(|u| webauthn_rs::prelude::Uuid::parse_str(u).is_err())
    {
        return Err(ApiError::bad_request(
            "InvalidRequest",
            "passkey_user_id must be a UUID",
        ));
    }
    let internal = |e: crate::bucket::BucketError| ApiError::internal(e.to_string());
    let _g = state.account_update.lock().await;
    let mut st = state.bucket.get_account_state().await.map_err(internal)?;
    if let Some(h) = req.password_hash {
        st.password_hash = Some(h);
    }
    if let Some(p) = req.preferences {
        st.preferences = p;
    }
    if let Some(s) = req.settings {
        st.settings = s;
    }
    let mut dropped = Vec::new();
    if let Some(p) = req.passkeys {
        dropped = st
            .passkeys
            .iter()
            .filter(|old| !p.iter().any(|new| new.id == old.id))
            .map(|old| old.id.clone())
            .collect();
        st.passkeys = p;
    }
    if let Some(u) = req.passkey_user_id {
        st.passkey_user_id = Some(u);
    }
    state
        .bucket
        .put_account_state(&st)
        .await
        .map_err(internal)?;
    // B1: a removed passkey's browser sessions end with it, as in `control_delete`.
    for id in &dropped {
        state.passkeys.end_sessions_for(id);
    }
    Ok(Json(json!({})))
}

/// Upload a blob from the device (hydration): its CID must be the hash of the body.
async fn put_blob(
    State(state): State<Arc<AppState>>,
    Path(cid): Path<String>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> AppResult {
    device_auth(&state, req.method(), req.uri(), &headers)?;
    let body: Bytes = ApiError::body(req, &state).await?;
    let cid = Cid::try_from(cid.as_str())
        .map_err(|_| ApiError::bad_request("InvalidRequest", "invalid CID"))?;
    if cid_for_raw(&body) != cid {
        return Err(ApiError::bad_request(
            "BlobHashMismatch",
            "the body does not hash to the CID",
        ));
    }
    let mime = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream");
    state
        .bucket
        .put_blob(&cid, body, mime)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({})))
}

/// After a host change: announce this host to relays with `#identity`, `#account`
/// (active) and `#sync`, in that order (spec § Constraints).
async fn activate(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> AppResult {
    device_auth(&state, &method, &uri, &headers)?;
    let did = state.cfg.did.clone();
    let announced = state.identity_to_announce();
    let (commit, rev, block) = {
        let s = state.writer.read();
        let repo = s
            .repo
            .as_ref()
            .ok_or_else(|| write_error(WriteError::NotHydrated))?;
        let block = s
            .store
            .get(&repo.head)
            .map_err(|e| ApiError::internal(e.to_string()))?
            .ok_or_else(|| ApiError::internal("head commit block missing"))?;
        (repo.head, repo.commit.rev, block)
    };
    let events = [
        LogEntryKind::Identity {
            did: did.clone(),
            handle: announced.handle.clone(),
        },
        LogEntryKind::Account {
            did: did.clone(),
            active: true,
            status: None,
        },
        LogEntryKind::Sync {
            did,
            blocks: write_car(&[commit], [(commit, block)]),
            rev,
        },
    ];
    let mut seq = 0;
    for (i, kind) in events.into_iter().enumerate() {
        seq = state.writer.emit(kind).await.map_err(write_error)?;
        if i == 0 {
            state
                .record_announced(&announced)
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
        }
    }
    Ok(Json(json!({"seq": seq})))
}

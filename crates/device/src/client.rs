//! The device's client for one runtime: the control channel (`/control/v1/`) and the
//! sync endpoints the replica needs.
//!
//! Device tokens (S7): ES256 JWTs from the control key, `iss` = device id, `aud` =
//! `https://{hostname}`, `lxm` = `"METHOD /path"` (the HTTP method and the full
//! path, without the query), `iat` = now, `exp` = now + 30 s, a fresh random `jti`
//! per request.
//! The runtime accepts `exp` up to 60 s ahead of its own clock, so a device clock
//! 25 s ahead still works.

use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use futures::{Stream, StreamExt};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeS, Serializable};
use pdsswarm_core::clock::Clock;
use pdsswarm_core::crypto::{sign_checked, CryptoError, Signer};
use pdsswarm_core::dagcbor::ipld_to_atjson;
use pdsswarm_core::devices::DeviceList;
use pdsswarm_core::frame::Frame;
use pdsswarm_core::lease::{Lease, Release};
use pdsswarm_core::repo::WriteOp;
use pdsswarm_core::sync::CommitEvent;
use pdsswarm_core::tid::Tid;
use pdsswarm_core::wire;
use pdsswarm_core::Cid;
use rand_core::{OsRng, RngCore};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

/// The HPKE info prefix for a key grant; the full info is `prefix ‖ instance_id ‖
/// epoch (u64 BE)` (N7), as the runtime's `keyslot::grant_info`.
pub const GRANT_INFO: &[u8] = b"pdsswarm.key-grant.v1";

/// How long a device token lives.
pub const TOKEN_SECS: u64 = 30;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The runtime could not be reached (connection refused or dropped, timeout).
    #[error("runtime unreachable: {0}")]
    Unreachable(String),
    /// The runtime answered with an error.
    #[error("{status} {error}: {message}")]
    Api {
        status: u16,
        error: String,
        message: String,
        body: Value,
    },
    #[error("bad response: {0}")]
    Bad(String),
    #[error("signing: {0}")]
    Sign(#[from] CryptoError),
}

impl ClientError {
    pub fn is_unreachable(&self) -> bool {
        matches!(self, ClientError::Unreachable(_))
    }

    /// The XRPC error name, for an answered error.
    pub fn error_name(&self) -> Option<&str> {
        match self {
            ClientError::Api { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// A firehose upgrade that failed. A 401 is the runtime refusing this device's token:
/// its own error name and message are kept (B2-P10). Anything else is unreachable.
fn upgrade_refused(e: tokio_tungstenite::tungstenite::Error) -> ClientError {
    use tokio_tungstenite::tungstenite::Error;
    match e {
        Error::Http(resp) if resp.status() == StatusCode::UNAUTHORIZED => {
            let body: Value = resp
                .body()
                .as_deref()
                .and_then(|b| serde_json::from_slice(b).ok())
                .unwrap_or(Value::Null);
            ClientError::Api {
                status: 401,
                error: body["error"].as_str().unwrap_or("AuthRequired").to_string(),
                message: body["message"].as_str().unwrap_or("").to_string(),
                body,
            }
        }
        e => ClientError::Unreachable(e.to_string()),
    }
}

fn bad(e: impl std::fmt::Display) -> ClientError {
    ClientError::Bad(e.to_string())
}

fn transport(e: reqwest::Error) -> ClientError {
    ClientError::Unreachable(e.to_string())
}

/// `GET /control/v1/identity`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub instance_id: String,
    pub holder_id: String,
    pub hpke_pub: Vec<u8>,
    pub did: String,
    pub needs_lease: bool,
    pub holder_epoch: Option<u64>,
    /// The longest lease the runtime accepts (µs): its length plus skew. `None` from
    /// a runtime older than 0.4.0 (decision 7, 2026-12-28).
    pub max_lease_micros: Option<u64>,
}

/// A repo key sealed to one runtime process for one lease epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedKey {
    pub enc: Vec<u8>,
    pub ct: Vec<u8>,
}

/// A runtime's repo head. `seq` is present where the runtime reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub commit: Cid,
    pub rev: Tid,
    pub seq: Option<u64>,
}

impl Head {
    /// `{commit, rev, seq?}` (control) or `{cid, rev}` (a write's commit).
    pub fn from_json(v: &Value) -> Result<Head, ClientError> {
        let commit = v["commit"]
            .as_str()
            .or_else(|| v["cid"].as_str())
            .ok_or_else(|| bad("head has no commit"))?;
        let rev = v["rev"].as_str().ok_or_else(|| bad("head has no rev"))?;
        Ok(Head {
            commit: Cid::try_from(commit).map_err(bad)?,
            rev: Tid::parse(rev).map_err(bad)?,
            seq: v["seq"].as_u64(),
        })
    }
}

/// Seal `secret` (the repo key) to the runtime process in `id`, for lease `epoch`:
/// HPKE base mode, X25519 / HKDF-SHA256 / ChaCha20-Poly1305.
pub fn seal_key(id: &Identity, epoch: u64, secret: &[u8; 32]) -> Result<SealedKey, ClientError> {
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&id.hpke_pub)
        .map_err(|_| bad("hpke_pub is not an X25519 key"))?;
    let mut info = GRANT_INFO.to_vec();
    info.extend_from_slice(id.instance_id.as_bytes());
    info.extend_from_slice(&epoch.to_be_bytes());
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &pk,
        &info,
        secret,
        b"",
    )
    .map_err(|e| bad(format!("hpke: {e}")))?;
    Ok(SealedKey {
        enc: enc.to_bytes().to_vec(),
        ct,
    })
}

/// A write as `applyWrites` takes it.
fn apply_write(op: &WriteOp) -> Result<Value, ClientError> {
    Ok(match op {
        WriteOp::Create {
            collection,
            rkey,
            record,
        } => json!({
            "$type": "com.atproto.repo.applyWrites#create",
            "collection": collection,
            "rkey": rkey,
            "value": ipld_to_atjson(record).map_err(bad)?,
        }),
        WriteOp::Update {
            collection,
            rkey,
            record,
        } => json!({
            "$type": "com.atproto.repo.applyWrites#update",
            "collection": collection,
            "rkey": rkey,
            "value": ipld_to_atjson(record).map_err(bad)?,
        }),
        WriteOp::Delete { collection, rkey } => json!({
            "$type": "com.atproto.repo.applyWrites#delete",
            "collection": collection,
            "rkey": rkey,
        }),
    })
}

pub struct RuntimeClient {
    /// Where the runtime listens, e.g. `https://pds.example.com` (no trailing slash).
    pub base: String,
    /// The hostname the runtime serves, for token audiences.
    pub hostname: String,
    pub did: String,
    pub device_id: String,
    control: Arc<dyn Signer>,
    clock: Arc<dyn Clock>,
    http: reqwest::Client,
    liveness: Liveness,
}

/// How the firehose connection is kept honest (MED-7): a ping every `ping_every`, the
/// first at once, and a connection that has carried nothing (no frame, no pong) for
/// `idle` is dropped as dead, so a silent half-open socket is reconnected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Liveness {
    pub ping_every: Duration,
    pub idle: Duration,
}

impl Default for Liveness {
    fn default() -> Self {
        Liveness {
            ping_every: Duration::from_secs(30),
            idle: Duration::from_secs(90),
        }
    }
}

/// What the firehose carried: a frame, or a sign of life (a pong, any other message).
#[derive(Debug)]
pub enum Heard {
    Frame(Frame),
    Alive,
}

impl RuntimeClient {
    pub fn new(
        base: &str,
        hostname: &str,
        did: &str,
        device_id: &str,
        control: Arc<dyn Signer>,
        clock: Arc<dyn Clock>,
    ) -> RuntimeClient {
        RuntimeClient {
            base: base.trim_end_matches('/').to_string(),
            hostname: hostname.to_string(),
            did: did.to_string(),
            device_id: device_id.to_string(),
            control,
            clock,
            http: crate::http::client(crate::http::Config::SERVICE).expect("reqwest client"),
            liveness: Liveness::default(),
        }
    }

    /// This client with no pooled connection: each call connects, and resolves the
    /// base's host, afresh (to see where a hostname points now, B1 bug 3).
    pub fn resolving_afresh(mut self) -> RuntimeClient {
        self.http = crate::http::client(crate::http::Config::SERVICE.resolving_afresh())
            .expect("reqwest client");
        self
    }

    /// The firehose's ping and idle limits (tests use short ones).
    pub fn with_liveness(mut self, liveness: Liveness) -> RuntimeClient {
        self.liveness = liveness;
        self
    }

    /// A device token for `method` on `path`: its `lxm` is `"METHOD /path"`, the full
    /// path without the query (spec, "The control channel checks the device before it
    /// reads", decided 2026-12-26).
    pub fn token(&self, method: &Method, path: &str) -> Result<String, ClientError> {
        let lxm = format!("{method} {path}");
        let now = self.clock.now_micros() / 1_000_000;
        let mut jti = [0u8; 16];
        OsRng.fill_bytes(&mut jti);
        let claims = json!({
            "iss": self.device_id,
            "aud": format!("https://{}", self.hostname),
            "lxm": lxm,
            "iat": now,
            "exp": now + TOKEN_SECS,
            "jti": URL_SAFE_NO_PAD.encode(jti),
        });
        let h = URL_SAFE_NO_PAD.encode(json!({"alg": "ES256", "typ": "JWT"}).to_string());
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        let msg = format!("{h}.{p}");
        let sig = sign_checked(&*self.control, msg.as_bytes())?;
        Ok(format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig)))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// Send, and turn an error status into [`ClientError::Api`].
    ///
    /// An unauthenticated GET is retried once on a transport error: a pooled connection
    /// to a runtime that has since restarted fails once, and such a request has no
    /// effect and no single-use token to replay.
    async fn send(&self, req: reqwest::RequestBuilder) -> Result<reqwest::Response, ClientError> {
        let (http, req) = req.build_split();
        let req = req.map_err(transport)?;
        let retry = (req.method() == Method::GET
            && !req.headers().contains_key(reqwest::header::AUTHORIZATION))
        .then(|| req.try_clone())
        .flatten();
        let resp = match (http.execute(req).await, retry) {
            (Ok(r), _) => r,
            (Err(_), Some(again)) => http.execute(again).await.map_err(transport)?,
            (Err(e), None) => return Err(transport(e)),
        };
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status().as_u16();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        Err(ClientError::Api {
            status,
            error: body["error"].as_str().unwrap_or("Unknown").to_string(),
            message: body["message"].as_str().unwrap_or("").to_string(),
            body,
        })
    }

    async fn json(&self, req: reqwest::RequestBuilder) -> Result<Value, ClientError> {
        self.send(req).await?.json().await.map_err(transport)
    }

    /// A control request: with a device token for this method and path when `authed`.
    /// The token names the path as the runtime will see it: the URL's. A path that
    /// parsing changes (a dot segment, a `?` or `#`, an encoding) is refused rather
    /// than signed as something else (A5-R5).
    fn control(
        &self,
        method: Method,
        path: &str,
        authed: bool,
    ) -> Result<reqwest::RequestBuilder, ClientError> {
        let url = reqwest::Url::parse(&self.url(path)).map_err(bad)?;
        if !url.path().ends_with(path) || url.query().is_some() || url.fragment().is_some() {
            return Err(ClientError::Bad(format!(
                "not a plain control path: {path:?}"
            )));
        }
        let token = if authed {
            Some(self.token(&method, url.path())?)
        } else {
            None
        };
        let mut req = self.http.request(method, url);
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        Ok(req)
    }

    async fn post(&self, path: &str, authed: bool, body: &Value) -> Result<Value, ClientError> {
        let req = self.control(Method::POST, path, authed)?;
        self.json(req.json(body)).await
    }

    // ---- Control ----

    pub async fn identity(&self) -> Result<Identity, ClientError> {
        let v = self
            .json(self.control(Method::GET, "/control/v1/identity", false)?)
            .await?;
        let s = |k: &str| {
            v[k].as_str()
                .map(str::to_string)
                .ok_or_else(|| bad(format!("identity has no {k}")))
        };
        Ok(Identity {
            instance_id: s("instance_id")?,
            holder_id: s("holder_id")?,
            hpke_pub: URL_SAFE_NO_PAD.decode(s("hpke_pub")?).map_err(bad)?,
            did: s("did")?,
            needs_lease: v["needs_lease"].as_bool().unwrap_or(true),
            holder_epoch: v["holder_epoch"].as_u64(),
            max_lease_micros: v["max_lease_micros"].as_u64(),
        })
    }

    /// Hand the runtime a lease, with the repo key sealed in or (a renewal) without.
    /// Returns the epoch.
    pub async fn grant(
        &self,
        lease: &Lease,
        sealed: Option<&SealedKey>,
    ) -> Result<u64, ClientError> {
        let mut body = json!({"lease": wire::to_json(lease).map_err(bad)?});
        if let Some(s) = sealed {
            body["sealed_key"] = json!({
                "enc": URL_SAFE_NO_PAD.encode(&s.enc),
                "ct": URL_SAFE_NO_PAD.encode(&s.ct),
            });
        }
        let v = self.post("/control/v1/grant", false, &body).await?;
        v["epoch"]
            .as_u64()
            .ok_or_else(|| bad("grant answer has no epoch"))
    }

    /// Stop the runtime signing; its release and the head it names.
    pub async fn release(&self) -> Result<(Release, Option<Head>), ClientError> {
        let v = self.post("/control/v1/release", true, &json!({})).await?;
        let rel: Release = wire::from_json(&v["release"]).map_err(bad)?;
        let head = match &v["head"] {
            Value::Null => None,
            h => Some(Head::from_json(h)?),
        };
        Ok((rel, head))
    }

    /// Ask the runtime to re-read PLC, with a device token: the runtime does not hold
    /// that to its shared limit for anonymous callers. A device whose control key the
    /// runtime's list does not name yet (a join) counts as anonymous, limited to once
    /// per 10 s: on 429 it waits (`Retry-After`, else 10 s) and tries once more.
    pub async fn refresh_identity(&self) -> Result<(), ClientError> {
        let path = "/control/v1/refresh-identity";
        let resp = self
            .control(Method::POST, path, true)?
            .json(&json!({}))
            .send()
            .await
            .map_err(transport)?;
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            let wait = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(10);
            tokio::time::sleep(Duration::from_secs(wait.min(60))).await;
            self.post(path, true, &json!({})).await?;
            return Ok(());
        }
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            return Err(ClientError::Api {
                status,
                error: body["error"].as_str().unwrap_or("Unknown").to_string(),
                message: body["message"].as_str().unwrap_or("").to_string(),
                body,
            });
        }
        Ok(())
    }

    /// Register a device list (unauthenticated: the list is signed).
    pub async fn put_devices(&self, list: &DeviceList) -> Result<(), ClientError> {
        let body = wire::to_json(list).map_err(bad)?;
        self.post("/control/v1/devices", false, &body).await?;
        Ok(())
    }

    pub async fn account_state(&self) -> Result<Value, ClientError> {
        let path = "/control/v1/account-state";
        self.json(self.control(Method::GET, path, true)?).await
    }

    /// Replace the account-state fields present in `v`.
    pub async fn put_account_state(&self, v: &Value) -> Result<(), ClientError> {
        self.post("/control/v1/account-state", true, v).await?;
        Ok(())
    }

    pub async fn activate(&self) -> Result<(), ClientError> {
        self.post("/control/v1/activate", true, &json!({})).await?;
        Ok(())
    }

    pub async fn put_blob(&self, cid: &Cid, mime: &str, bytes: Vec<u8>) -> Result<(), ClientError> {
        let req = self
            .control(Method::PUT, &format!("/control/v1/blob/{cid}"), true)?
            .header(reqwest::header::CONTENT_TYPE, mime)
            .body(bytes);
        self.send(req).await?;
        Ok(())
    }

    /// Hydrate an empty runtime from `car`, registering `list` with it first: the
    /// runtime checks the hydrate's device token against its registered list before it
    /// reads the body (spec, "The control channel checks the device before it reads").
    /// A list it already holds at this version or newer (a resumed run) is kept; the
    /// token then verifies against that.
    pub async fn hydrate(
        &self,
        list: &DeviceList,
        car: &[u8],
        seq_floor: u64,
    ) -> Result<Value, ClientError> {
        match self.put_devices(list).await {
            Ok(()) => {}
            Err(ClientError::Api { error, .. }) if error == "StaleDeviceList" => {}
            Err(e) => return Err(e),
        }
        let body = json!({
            "car": STANDARD.encode(car),
            "seq_floor": seq_floor,
        });
        self.post("/control/v1/hydrate", true, &body).await
    }

    /// Push commits the device signed while cut off, under its own lease. On an error
    /// the runtime's head is in the error body (`head`).
    pub async fn push(&self, lease: &Lease, commits: &[CommitEvent]) -> Result<Head, ClientError> {
        let commits = commits
            .iter()
            .map(wire::to_json)
            .collect::<Result<Vec<_>, _>>()
            .map_err(bad)?;
        let body = json!({
            "device_lease": wire::to_json(lease).map_err(bad)?,
            "commits": commits,
        });
        let v = self.post("/control/v1/push", true, &body).await?;
        Head::from_json(&v["head"])
    }

    /// Writes committed by the runtime under its lease (the online write path).
    /// Write `ops` in one commit as puts: each create or update is an upsert, a create
    /// or an update by whether the record exists, decided by the runtime under its
    /// writer lock (A2-R7); a delete is a delete.
    pub async fn upsert(&self, ops: &[WriteOp]) -> Result<Head, ClientError> {
        let writes = ops
            .iter()
            .map(|op| match op {
                WriteOp::Create {
                    collection,
                    rkey,
                    record,
                }
                | WriteOp::Update {
                    collection,
                    rkey,
                    record,
                } => Ok(json!({
                    "$type": "pdsswarm.control.write#upsert",
                    "collection": collection,
                    "rkey": rkey,
                    "value": ipld_to_atjson(record).map_err(bad)?,
                })),
                delete => apply_write(delete),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let v = self
            .post("/control/v1/write", true, &json!({"writes": writes}))
            .await?;
        Head::from_json(&v["commit"])
    }

    pub async fn write(&self, ops: &[WriteOp], swap: Option<&Cid>) -> Result<Head, ClientError> {
        let writes = ops.iter().map(apply_write).collect::<Result<Vec<_>, _>>()?;
        let mut body = json!({"writes": writes});
        if let Some(s) = swap {
            body["swapCommit"] = json!(s.to_string());
        }
        let v = self.post("/control/v1/write", true, &body).await?;
        Head::from_json(&v["commit"])
    }

    /// A one-time passkey enrolment link.
    pub async fn passkey_enrol(&self, name: &str) -> Result<String, ClientError> {
        let v = self
            .post("/control/v1/passkeys/enrol", true, &json!({"name": name}))
            .await?;
        v["url"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| bad("enrol answer has no url"))
    }

    pub async fn passkeys(&self) -> Result<Value, ClientError> {
        let path = "/control/v1/passkeys";
        self.json(self.control(Method::GET, path, true)?).await
    }

    /// Remove a passkey; with `revoke_sessions` (a lost device), also revoke every
    /// OAuth session it approved. Returns the runtime's answer (`revokedSessions`).
    pub async fn delete_passkey(
        &self,
        id: &str,
        revoke_sessions: bool,
    ) -> Result<Value, ClientError> {
        // The id comes from the runtime: one base64url segment, nothing else (A5-R5).
        let segment = !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !segment {
            return Err(ClientError::Bad(format!("not a passkey id: {id:?}")));
        }
        let req = self
            .control(Method::DELETE, &format!("/control/v1/passkeys/{id}"), true)?
            .query(&[("revokeSessions", revoke_sessions.to_string())]);
        self.json(req).await
    }

    /// End every OAuth session and replace the runtime's secrets.
    pub async fn oauth_reset(&self) -> Result<(), ClientError> {
        self.post("/control/v1/oauth/reset", true, &json!({}))
            .await?;
        Ok(())
    }

    // ---- Sync ----

    fn xrpc(&self, nsid: &str) -> reqwest::RequestBuilder {
        self.http
            .get(self.url(&format!("/xrpc/{nsid}")))
            .query(&[("did", &self.did)])
    }

    /// The version `/xrpc/_health` reports, if it names one as a string; `None` from a
    /// runtime with no `_health` (404) too, and from a 2xx whose body is not JSON (a
    /// proxy's page, A6-R5): an answer that names no version, not an unreachable host.
    pub async fn version(&self) -> Result<Option<String>, ClientError> {
        let resp = match self.send(self.http.get(self.url("/xrpc/_health"))).await {
            Ok(r) => r,
            Err(ClientError::Api { status: 404, .. }) => return Ok(None),
            Err(e) => return Err(e),
        };
        let body = resp.bytes().await.map_err(transport)?;
        Ok(serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v["version"].as_str().map(str::to_string)))
    }

    /// The repo as a CAR; with `since`, only the blocks of later commits (or the whole
    /// repo if the runtime's log does not reach back that far).
    pub async fn get_repo(&self, since: Option<&Tid>) -> Result<Vec<u8>, ClientError> {
        let mut req = self.xrpc("com.atproto.sync.getRepo");
        if let Some(s) = since {
            req = req.query(&[("since", s.to_string())]);
        }
        let resp = self.send(req).await?;
        Ok(resp.bytes().await.map_err(transport)?.to_vec())
    }

    pub async fn get_latest_commit(&self) -> Result<(Cid, Tid), ClientError> {
        let v = self
            .json(self.xrpc("com.atproto.sync.getLatestCommit"))
            .await?;
        let h = Head::from_json(&v)?;
        Ok((h.commit, h.rev))
    }

    /// One page of blob CIDs (every stored blob, or those first referenced after
    /// `since`), and the cursor for the next page.
    pub async fn list_blobs(
        &self,
        since: Option<&Tid>,
        cursor: Option<&str>,
    ) -> Result<(Vec<Cid>, Option<String>), ClientError> {
        let mut req = self.xrpc("com.atproto.sync.listBlobs");
        if let Some(s) = since {
            req = req.query(&[("since", s.to_string())]);
        }
        if let Some(c) = cursor {
            req = req.query(&[("cursor", c)]);
        }
        let v = self.json(req).await?;
        let cids = v["cids"]
            .as_array()
            .ok_or_else(|| bad("listBlobs answer has no cids"))?
            .iter()
            .map(|c| {
                c.as_str()
                    .ok_or_else(|| bad("cid is not a string"))
                    .and_then(|c| Cid::try_from(c).map_err(bad))
            })
            .collect::<Result<_, _>>()?;
        Ok((cids, v["cursor"].as_str().map(str::to_string)))
    }

    /// A blob's MIME type and bytes.
    pub async fn get_blob(&self, cid: &Cid) -> Result<(String, Vec<u8>), ClientError> {
        let req = self
            .xrpc("com.atproto.sync.getBlob")
            .query(&[("cid", cid.to_string())]);
        let resp = self.send(req).await?;
        let mime = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        Ok((mime, resp.bytes().await.map_err(transport)?.to_vec()))
    }

    /// The firehose from `cursor`, as decoded frames. The stream ends when the socket
    /// closes; a transport failure, or a connection silent past the idle limit, is one
    /// `Unreachable` item.
    pub async fn subscribe(
        &self,
        cursor: Option<u64>,
    ) -> Result<impl Stream<Item = Result<Frame, ClientError>> + Send + Unpin + 'static, ClientError>
    {
        let heard = self.subscribe_heard(cursor).await?;
        Ok(Box::pin(heard.filter_map(|h| async move {
            match h {
                Ok(Heard::Frame(f)) => Some(Ok(f)),
                Ok(Heard::Alive) => None,
                Err(e) => Some(Err(e)),
            }
        })))
    }

    /// As [`Self::subscribe`], with every sign of life the connection carried: the
    /// socket is pinged (see [`Liveness`]), and one silent past the idle limit ends with
    /// an `Unreachable` item.
    pub async fn subscribe_heard(
        &self,
        cursor: Option<u64>,
    ) -> Result<impl Stream<Item = Result<Heard, ClientError>> + Send + Unpin + 'static, ClientError>
    {
        use futures::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        let ws_base = if let Some(rest) = self.base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err(bad("base URL is not http(s)"));
        };
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        const PATH: &str = "/xrpc/com.atproto.sync.subscribeRepos";
        let q = cursor.map(|c| format!("?cursor={c}")).unwrap_or_default();
        let mut req = format!("{ws_base}{PATH}{q}")
            .into_client_request()
            .map_err(bad)?;
        // Decision 1 (2026-12-28): the follower subscribes as this device, into the
        // slots the runtime keeps for devices. No anonymous fallback: a refused token
        // is the runtime's answer, and the replica backs off on it.
        let auth = format!("Bearer {}", self.token(&Method::GET, PATH)?);
        req.headers_mut()
            .insert(reqwest::header::AUTHORIZATION, auth.parse().map_err(bad)?);
        let live = self.liveness;
        // The connect and the upgrade are bounded too: a runtime that accepts and
        // never upgrades is as dead as a silent one (A2-R1).
        let (ws, _) = tokio::time::timeout(live.idle, tokio_tungstenite::connect_async(req))
            .await
            .map_err(|_| {
                ClientError::Unreachable(format!(
                    "the firehose did not upgrade within {:?}",
                    live.idle
                ))
            })?
            .map_err(upgrade_refused)?;
        let (mut tx, rx) = futures::channel::mpsc::channel(16);
        tokio::spawn(async move {
            let (mut sink, mut stream) = ws.split();
            let mut ping = tokio::time::interval(live.ping_every);
            ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut heard = tokio::time::Instant::now();
            loop {
                let item = tokio::select! {
                    m = stream.next() => match m {
                        // A Close ends the stream: it is not contact (A2-R5).
                        None | Some(Ok(Message::Close(_))) => return,
                        Some(Ok(Message::Binary(b))) => {
                            Frame::decode(&b).map(Heard::Frame).map_err(bad)
                        }
                        Some(Ok(_)) => Ok(Heard::Alive),
                        Some(Err(e)) => Err(ClientError::Unreachable(e.to_string())),
                    },
                    _ = ping.tick() => {
                        // Nobody reads any more: the follower moved on.
                        if tx.is_closed() {
                            return;
                        }
                        if heard.elapsed() >= live.idle {
                            Err(ClientError::Unreachable(format!(
                                "the firehose carried nothing for {:?}",
                                live.idle
                            )))
                        } else if let Err(e) = sink.send(Message::Ping(Default::default())).await {
                            Err(ClientError::Unreachable(e.to_string()))
                        } else {
                            continue;
                        }
                    }
                };
                let end = item.is_err();
                if tx.send(item).await.is_err() || end {
                    return;
                }
                // Counted once the follower took it: time it spent busy is not silence.
                heard = tokio::time::Instant::now();
            }
        });
        Ok(rx)
    }
}

//! Shared test support: fault-injecting object store, test keys, a device-built repo,
//! and writers on a shared bucket.
#![allow(dead_code)]

use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures::stream::BoxStream;
use futures::StreamExt;
use object_store::memory::InMemory;
use object_store::path::Path;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    PutMultipartOptions, PutOptions, PutPayload, PutResult,
};
use pdsswarm_core::blockstore::MemoryBlockStore;
use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::lease::{Lease, LeaseConfig, LeaseState};
use pdsswarm_core::repo::Repo;
use pdsswarm_core::tid::Tid;
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::keyslot::KeySlot;
use pdsswarm_runtime::repo_state::RepoState;
use pdsswarm_runtime::writer::{Signing, Writer};
use tokio::sync::{broadcast, Notify};

pub const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
pub const T: u64 = 1_700_000_000_000_000;
pub const SEC: u64 = 1_000_000;

// ---- Fault-injecting object store ----

/// What the next put to `log/…` does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Fail without writing.
    Fail,
    /// Write, then report failure (a response lost after the put landed).
    LandThenFail,
    /// Write, then report that the object exists: a client-side retry of a put whose
    /// first attempt landed.
    LandThenExists,
}

/// Blocks puts to `log/…` until released.
#[derive(Debug, Default)]
pub struct Gate {
    pub entered: Notify,
    pub release: Notify,
    /// Notified when a late put (see `land_late_next_log_put`) has finished, with
    /// whether it landed.
    pub done: Notify,
    pub landed: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Default)]
pub struct FlakyStore {
    inner: Arc<InMemory>,
    late: Mutex<Option<Arc<Gate>>>,
    /// Reads (GET or HEAD) of this key that fail before reads succeed again.
    read_faults: Mutex<Option<(String, usize)>>,
    /// Puts under this prefix that fail before puts succeed again.
    put_faults: Mutex<Option<(String, usize)>>,
    /// The next put under this prefix waits on the gate.
    put_gate: Mutex<Option<(String, Arc<Gate>)>>,
    fault: Mutex<Option<Fault>>,
    fault_at: Mutex<Option<(u64, Fault)>>,
    gate: Mutex<Option<Arc<Gate>>>,
    log_puts: std::sync::atomic::AtomicU64,
    /// When set, every GET (not HEAD) of a `log/…` key takes one permit first.
    log_read_gate: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    /// When set, a GET of a `blobs/…` key streams its first chunk, then waits here.
    blob_trickle: Mutex<Option<Arc<Notify>>>,
    /// When set, every listing under `log/` takes one permit first, then lists.
    log_list_gate: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
}

/// The chunk a trickled blob read streams before it waits.
pub const TRICKLE_CHUNK: usize = 64 * 1024;

impl FlakyStore {
    pub fn new() -> Arc<FlakyStore> {
        Arc::new(FlakyStore::default())
    }
    pub fn fail_next_log_put(&self, f: Fault) {
        *self.fault.lock().unwrap() = Some(f);
    }
    /// How many puts to `log/…` were attempted.
    pub fn log_puts(&self) -> u64 {
        self.log_puts.load(std::sync::atomic::Ordering::SeqCst)
    }
    /// Fail the put of log entry `n`, once.
    pub fn fail_log_put_at(&self, n: u64, f: Fault) {
        *self.fault_at.lock().unwrap() = Some((n, f));
    }
    /// The next put to `log/…` runs detached, as a request already on the wire does:
    /// it waits for `gate.release`, then lands (create-only) whether or not the caller
    /// is still waiting.
    pub fn fail_reads(&self, key: &str, count: usize) {
        *self.read_faults.lock().unwrap() = Some((key.to_string(), count));
    }

    /// Block the next put under `prefix` until `gate.release` is notified.
    pub fn gate_next_put(&self, prefix: &str) -> Arc<Gate> {
        let g = Arc::new(Gate::default());
        *self.put_gate.lock().unwrap() = Some((prefix.to_string(), g.clone()));
        g
    }

    /// Fail the next `count` puts to keys under `prefix`.
    pub fn fail_puts(&self, prefix: &str, count: usize) {
        *self.put_faults.lock().unwrap() = Some((prefix.to_string(), count));
    }

    pub fn land_late_next_log_put(&self) -> Arc<Gate> {
        let g = Arc::new(Gate::default());
        *self.late.lock().unwrap() = Some(g.clone());
        g
    }
    /// From now on, each GET of a `log/…` key takes one permit of the returned
    /// semaphore, which starts with `permits`.
    pub fn gate_log_reads(&self, permits: usize) -> Arc<tokio::sync::Semaphore> {
        let s = Arc::new(tokio::sync::Semaphore::new(permits));
        *self.log_read_gate.lock().unwrap() = Some(s.clone());
        s
    }

    /// From now on, each listing under `log/` takes one permit of the returned
    /// semaphore, which starts with `permits`, and lists only once it has it.
    pub fn gate_log_lists(&self, permits: usize) -> Arc<tokio::sync::Semaphore> {
        let s = Arc::new(tokio::sync::Semaphore::new(permits));
        *self.log_list_gate.lock().unwrap() = Some(s.clone());
        s
    }

    /// From now on, a GET of a `blobs/…` key streams [`TRICKLE_CHUNK`] bytes, then
    /// waits for the returned notify before streaming the rest.
    pub fn trickle_blobs(&self) -> Arc<Notify> {
        let n = Arc::new(Notify::new());
        *self.blob_trickle.lock().unwrap() = Some(n.clone());
        n
    }

    /// Block the next put to `log/…` until `gate.release` is notified.
    pub fn gate_next_log_put(&self) -> Arc<Gate> {
        let g = Arc::new(Gate::default());
        *self.gate.lock().unwrap() = Some(g.clone());
        g
    }
}

impl fmt::Display for FlakyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FlakyStore")
    }
}

fn injected() -> object_store::Error {
    object_store::Error::Generic {
        store: "flaky",
        source: "injected failure".into(),
    }
}

#[async_trait]
impl ObjectStore for FlakyStore {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        let gate = {
            let mut g = self.put_gate.lock().unwrap();
            if g.as_ref()
                .is_some_and(|(p, _)| location.as_ref().starts_with(p.as_str()))
            {
                g.take().map(|(_, g)| g)
            } else {
                None
            }
        };
        if let Some(g) = gate {
            g.entered.notify_one();
            g.release.notified().await;
        }
        {
            let mut f = self.put_faults.lock().unwrap();
            if let Some((prefix, left)) = f.as_mut() {
                if location.as_ref().starts_with(prefix.as_str()) && *left > 0 {
                    *left -= 1;
                    return Err(injected());
                }
            }
        }
        if location.as_ref().starts_with("log/") {
            self.log_puts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let late = self.late.lock().unwrap().take();
            if let Some(g) = late {
                let inner = self.inner.clone();
                let location = location.clone();
                let task = tokio::spawn(async move {
                    g.entered.notify_one();
                    g.release.notified().await;
                    let r = inner.put_opts(&location, payload, opts).await;
                    g.landed
                        .store(r.is_ok(), std::sync::atomic::Ordering::SeqCst);
                    g.done.notify_one();
                    r
                });
                return task.await.expect("late put task");
            }
            let gate = self.gate.lock().unwrap().take();
            if let Some(g) = gate {
                g.entered.notify_one();
                g.release.notified().await;
            }
            let mut fault = self.fault.lock().unwrap().take();
            {
                let mut at = self.fault_at.lock().unwrap();
                if at
                    .as_ref()
                    .is_some_and(|(n, _)| location.as_ref() == format!("log/{n:020}"))
                {
                    fault = at.take().map(|(_, f)| f);
                }
            }
            match fault {
                Some(Fault::Fail) => return Err(injected()),
                Some(Fault::LandThenFail) => {
                    self.inner.put_opts(location, payload, opts).await?;
                    return Err(injected());
                }
                Some(Fault::LandThenExists) => {
                    self.inner.put_opts(location, payload, opts).await?;
                    return Err(object_store::Error::AlreadyExists {
                        path: location.to_string(),
                        source: "injected".into(),
                    });
                }
                None => {}
            }
        }
        self.inner.put_opts(location, payload, opts).await
    }
    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }
    async fn get_opts(
        &self,
        location: &Path,
        options: GetOptions,
    ) -> object_store::Result<GetResult> {
        {
            let mut f = self.read_faults.lock().unwrap();
            if let Some((key, left)) = f.as_mut() {
                if location.as_ref() == key.as_str() && *left > 0 {
                    *left -= 1;
                    return Err(injected());
                }
            }
        }
        let head = options.head;
        if !head && location.as_ref().starts_with("log/") {
            let gate = self.log_read_gate.lock().unwrap().clone();
            if let Some(g) = gate {
                g.acquire().await.expect("gate open").forget();
            }
        }
        let trickle = self.blob_trickle.lock().unwrap().clone();
        match trickle {
            Some(n) if !head && location.as_ref().starts_with("blobs/") => {
                let all = self
                    .inner
                    .get_opts(location, options.clone())
                    .await?
                    .bytes()
                    .await?;
                let mut r = self.inner.get_opts(location, options).await?;
                let cut = all.len().min(TRICKLE_CHUNK);
                let (first, rest) = (all.slice(..cut), all.slice(cut..));
                let stream = futures::stream::once(async move { Ok(first) }).chain(
                    futures::stream::once(async move {
                        n.notified().await;
                        Ok(rest)
                    }),
                );
                r.payload = object_store::GetResultPayload::Stream(Box::pin(stream));
                Ok(r)
            }
            _ => self.inner.get_opts(location, options).await,
        }
    }
    fn delete_stream(
        &self,
        locations: BoxStream<'static, object_store::Result<Path>>,
    ) -> BoxStream<'static, object_store::Result<Path>> {
        self.inner.delete_stream(locations)
    }
    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
        let gate = self.log_list_gate.lock().unwrap().clone();
        match gate {
            Some(g) if prefix.is_some_and(|p| p.as_ref().starts_with("log")) => {
                let (inner, prefix) = (self.inner.clone(), prefix.cloned());
                futures::stream::once(async move {
                    g.acquire().await.unwrap().forget();
                    inner.list(prefix.as_ref())
                })
                .flatten()
                .boxed()
            }
            _ => self.inner.list(prefix),
        }
    }
    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> object_store::Result<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }
    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: CopyOptions,
    ) -> object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}

// ---- Keys, leases, a device-built repo ----

pub struct Keys {
    /// The primary device's rotation key.
    pub primary: SigningKey,
    pub repo: SigningKey,
    /// The primary's lease key, named by its device list (decided 2026-12-21).
    pub lease: SigningKey,
}

pub fn keys() -> Keys {
    Keys {
        primary: SigningKey::from_bytes(KeyAlg::P256, &[1u8; 32]).unwrap(),
        repo: SigningKey::from_bytes(KeyAlg::K256, &[4u8; 32]).unwrap(),
        lease: SigningKey::from_bytes(KeyAlg::P256, &[6u8; 32]).unwrap(),
    }
}

/// The test device's control key.
pub fn control_key() -> SigningKey {
    SigningKey::from_bytes(KeyAlg::P256, &[5u8; 32]).unwrap()
}

impl Keys {
    pub fn rotation(&self) -> Vec<String> {
        vec![self.primary.public().to_did_key()]
    }
    /// A v2 device list naming the device "mac" and `lease_key`, signed by the primary.
    pub fn device_list_with(
        &self,
        version: u64,
        lease_key: &SigningKey,
    ) -> pdsswarm_core::devices::DeviceList {
        use pdsswarm_core::devices::{Device, DeviceList, DeviceListBody, DEVICE_LIST_TYPE};
        DeviceList::sign(
            DeviceListBody {
                ty: DEVICE_LIST_TYPE.into(),
                did: DID.into(),
                version,
                devices: vec![Device {
                    id: "mac".into(),
                    control_key: control_key().public().to_did_key(),
                }],
                lease_key: lease_key.public().to_did_key(),
                issuer: self.primary.public().to_did_key(),
            },
            &self.primary,
        )
        .unwrap()
    }
    /// `s` with this account's first device list (version 1) in force.
    pub fn with_list(&self, mut s: LeaseState) -> LeaseState {
        s.set_device_list(&self.device_list_with(1, &self.lease), 1)
            .unwrap();
        s
    }
    /// A fresh issuer (the primary's state) for a brand-new account.
    pub fn issuer(&self) -> LeaseState {
        self.with_list(LeaseState::genesis(
            DID,
            self.rotation(),
            self.repo.public(),
            LeaseConfig::default(),
        ))
    }
    /// A holder-side state, as a runtime builds at boot.
    pub fn holder(&self) -> LeaseState {
        self.issuer()
    }
    /// A lease to `holder` from a fresh issuer whose skew margin is `skew`.
    pub fn lease_with_skew(&self, holder: &str, now: u64, skew: u64) -> Lease {
        let cfg = LeaseConfig {
            skew_margin_micros: skew,
            ..LeaseConfig::default()
        };
        self.with_list(LeaseState::genesis(
            DID,
            self.rotation(),
            self.repo.public(),
            cfg,
        ))
        .issue(holder, now, None, &self.lease)
        .unwrap()
    }
    /// A lease to `holder` from a fresh issuer at wall time `now`.
    pub fn lease(&self, holder: &str, now: u64) -> Lease {
        self.issuer().issue(holder, now, None, &self.lease).unwrap()
    }
}

/// A one-commit repo, as the device builds for a brand-new account, and its CAR.
pub fn device_repo(k: &Keys) -> (MemoryBlockStore, Repo, Vec<u8>) {
    let mut store = MemoryBlockStore::new();
    let repo = Repo::create(&mut store, DID, &k.repo, Tid::from_parts(T - 60 * SEC, 0)).unwrap();
    let car = repo.export_car(&store).unwrap();
    (store, repo, car)
}

// ---- Writers ----

pub struct Rt {
    pub writer: Arc<Writer>,
    pub keyslot: Arc<KeySlot>,
    pub lease: Arc<Mutex<LeaseState>>,
    pub id: String,
    pub events: broadcast::Receiver<Arc<pdsswarm_runtime::bucket::LogEntry>>,
}

/// Boot a writer on `bucket`, with no key and no lease.
pub async fn boot(bucket: &Bucket, clock: Arc<FakeClock>, id: &str, snapshot_every: u64) -> Rt {
    let k = keys();
    let state = RepoState::boot(bucket, DID).await.unwrap();
    let keyslot = Arc::new(KeySlot::new());
    let lease = Arc::new(Mutex::new(k.holder()));
    let (tx, rx) = broadcast::channel(1024);
    let writer = Arc::new(Writer::new(
        state,
        bucket.clone(),
        clock as Arc<dyn Clock>,
        Signing {
            keyslot: keyslot.clone(),
            lease: lease.clone(),
            holder: id.to_string(),
        },
        tx,
        snapshot_every,
    ));
    Rt {
        writer,
        keyslot,
        lease,
        id: id.to_string(),
        events: rx,
    }
}

impl Rt {
    /// Give this runtime the repo key and a lease issued at `now`.
    pub fn grant(&self, clock: &FakeClock) {
        let k = keys();
        self.keyslot.put(k.repo.clone());
        let lease = k.lease(&self.id, clock.now_micros());
        self.lease.lock().unwrap().accept(lease, clock).unwrap();
    }
}

/// A fresh bucket hydrated from the device's one-commit repo, and a writer booted on it.
pub async fn hydrated(bucket: &Bucket, clock: Arc<FakeClock>, snapshot_every: u64) -> Rt {
    let k = keys();
    let rt = boot(bucket, clock, "rt-a", snapshot_every).await;
    let (_, _, car) = device_repo(&k);
    rt.writer.hydrate(&car, 0, &k.repo.public()).await.unwrap();
    rt
}

pub mod oauth;

// ---- Mock PLC directory ----

/// Moved to the runtime's `testkit` feature, which the device's tests share.
#[allow(unused_imports)]
pub use pdsswarm_runtime::testkit::MockPlc;

// ---- Firehose client ----

#[allow(dead_code)]
pub type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// The next frame as (header JSON, body JSON), or `None` once the socket closes.
#[allow(dead_code)]
pub async fn next_frame(ws: &mut Ws) -> Option<(serde_json::Value, serde_json::Value)> {
    use futures::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .expect("frame within 5 s");
        match msg {
            None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return None,
            Some(Ok(Message::Binary(b))) => {
                let (h, body) = pdsswarm_runtime::firehose::decode_frame(&b).unwrap();
                let j = pdsswarm_core::dagcbor::ipld_to_atjson;
                return Some((j(&h).unwrap(), j(&body).unwrap()));
            }
            Some(Ok(_)) => continue,
        }
    }
}

// ---- Mock AppView (any proxy target) ----

#[allow(unused_imports)]
pub use mock_appview::{MockAppView, Proxied, APPVIEW_DID};

mod mock_appview {
    use std::sync::{Arc, Mutex};

    use axum::body::Bytes;
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, Method, Uri};
    use axum::response::IntoResponse;
    use axum::routing::any;
    use axum::{Json, Router};
    use pdsswarm_runtime::identity::{DidData, Service};
    use serde_json::json;

    /// The default proxy target's DID; the runtime's `appview` is `{APPVIEW_DID}#bsky_appview`.
    pub const APPVIEW_DID: &str = "did:plc:appviewappviewappview";

    /// One request the mock received.
    #[derive(Clone, Debug)]
    pub struct Proxied {
        pub method: Method,
        pub uri: Uri,
        pub headers: HeaderMap,
        pub body: Bytes,
    }

    type Log = Arc<Mutex<Vec<Proxied>>>;

    /// A service on a local port that records every `/xrpc/{nsid}` call and answers
    /// `{"served_by": name, "nsid": nsid}` with an `atproto-repo-rev` header.
    pub struct MockAppView {
        pub did: String,
        pub id: String,
        pub url: String,
        log: Log,
    }

    impl MockAppView {
        pub async fn start(did: &str, id: &str) -> MockAppView {
            let log: Log = Arc::default();
            let app = Router::new()
                .route("/xrpc/{nsid}", any(handle))
                .with_state((log.clone(), did.to_string()));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            MockAppView {
                did: did.into(),
                id: id.into(),
                url,
                log,
            }
        }

        /// The default AppView.
        pub async fn appview() -> MockAppView {
            MockAppView::start(APPVIEW_DID, "bsky_appview").await
        }

        /// This service's DID data: a `did:plc` whose `services` names it.
        pub fn did_data(&self) -> DidData {
            DidData {
                did: self.did.clone(),
                rotation_keys: vec![],
                atproto_key: String::new(),
                handle: None,
                pds_endpoint: None,
                services: [(
                    self.id.clone(),
                    Service {
                        ty: "BskyAppView".into(),
                        endpoint: self.url.clone(),
                    },
                )]
                .into(),
            }
        }

        pub fn requests(&self) -> Vec<Proxied> {
            self.log.lock().unwrap().clone()
        }
    }

    async fn handle(
        State((log, did)): State<(Log, String)>,
        Path(nsid): Path<String>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        log.lock().unwrap().push(Proxied {
            method,
            uri,
            headers,
            body,
        });
        (
            [("atproto-repo-rev", "3kmockrev"), ("x-not-forwarded", "1")],
            Json(json!({"served_by": did, "nsid": nsid})),
        )
    }
}

// ---- Test device and in-process runtime ----

#[allow(unused_imports)]
pub use device::{
    boot_state, boot_state_with, password_hash, spawn_runtime, spawn_runtime_with, Opts,
    TestDevice, TestRuntime, HOST,
};

mod device {
    use std::sync::Arc;

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use hpke::aead::ChaCha20Poly1305;
    use hpke::kdf::HkdfSha256;
    use hpke::kem::X25519HkdfSha256;
    use hpke::{Deserializable, Kem, OpModeS, Serializable};
    use pdsswarm_core::clock::{Clock, FakeClock};
    use pdsswarm_core::crypto::{sign_checked, KeyAlg, SigningKey};
    use pdsswarm_core::devices::{Device, DeviceList, DeviceListBody, DEVICE_LIST_TYPE};
    use pdsswarm_core::lease::{Lease, LeaseState};
    use pdsswarm_runtime::bucket::Bucket;
    use pdsswarm_runtime::identity::{DidData, DidResolver, MemoryResolver};
    use pdsswarm_runtime::oauth::server::OAuthDeps;
    use pdsswarm_runtime::proxy::{DidServiceResolver, ProxyTargets};
    use pdsswarm_runtime::wire;
    use pdsswarm_runtime::{router, AppState, Deps};
    use rand_core::{OsRng, RngCore};
    use reqwest::StatusCode;
    use serde_json::{json, Value};

    use super::{keys, Keys, DID};

    pub const HOST: &str = "pds.test";

    pub struct TestDevice {
        pub keys: Keys,
        pub control: SigningKey,
        pub id: String,
        pub issuer: LeaseState,
        pub clock: Arc<FakeClock>,
    }

    impl TestDevice {
        pub fn new(clock: Arc<FakeClock>) -> TestDevice {
            let keys = keys();
            let issuer = keys.issuer();
            TestDevice {
                keys,
                control: super::control_key(),
                id: "mac".into(),
                issuer,
                clock,
            }
        }

        pub fn did_data(&self) -> DidData {
            DidData {
                did: DID.into(),
                rotation_keys: self.keys.rotation(),
                atproto_key: self.keys.repo.public().to_did_key(),
                handle: Some("alice.test".into()),
                pds_endpoint: Some(format!("https://{HOST}")),
                services: Default::default(),
            }
        }

        pub fn device_list_at(&self, version: u64) -> DeviceList {
            self.device_list_with(version, &self.keys.lease)
        }

        /// A list at `version` naming `lease_key` as the lease key.
        pub fn device_list_with(&self, version: u64, lease_key: &SigningKey) -> DeviceList {
            DeviceList::sign(
                DeviceListBody {
                    ty: DEVICE_LIST_TYPE.into(),
                    did: DID.into(),
                    version,
                    devices: vec![Device {
                        id: self.id.clone(),
                        control_key: self.control.public().to_did_key(),
                    }],
                    lease_key: lease_key.public().to_did_key(),
                    issuer: self.keys.primary.public().to_did_key(),
                },
                &self.keys.primary,
            )
            .unwrap()
        }

        pub fn device_list(&self) -> DeviceList {
            self.device_list_at(self.clock.now_micros())
        }

        /// A lease to the runtime named in `identity`, issued now.
        pub fn lease_for(&mut self, identity: &Value) -> Lease {
            let holder = identity["holder_id"].as_str().unwrap();
            self.issuer
                .issue(holder, self.clock.now_micros(), None, &self.keys.lease)
                .unwrap()
        }

        /// `secret` sealed to the runtime named in `identity`, for lease `epoch`.
        pub fn seal(&self, identity: &Value, epoch: u64, secret: &[u8]) -> Value {
            let pk_bytes = URL_SAFE_NO_PAD
                .decode(identity["hpke_pub"].as_str().unwrap())
                .unwrap();
            let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&pk_bytes).unwrap();
            let id = identity["instance_id"].as_str().unwrap();
            let mut info = b"pdsswarm.key-grant.v1".to_vec();
            info.extend_from_slice(id.as_bytes());
            info.extend_from_slice(&epoch.to_be_bytes());
            let (enc, ct) =
                hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
                    &OpModeS::Base,
                    &pk,
                    &info,
                    secret,
                    b"",
                )
                .unwrap();
            json!({
                "enc": URL_SAFE_NO_PAD.encode(enc.to_bytes()),
                "ct": URL_SAFE_NO_PAD.encode(ct),
            })
        }

        /// Release the runtime's lease through control and record it, as the primary
        /// does; returns the response.
        pub async fn release_self(&mut self, rt: &TestRuntime) -> Value {
            let tok = self.device_token("POST /control/v1/release");
            let (s, v) = rt.post("/control/v1/release", &json!({}), Some(&tok)).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            let rel: pdsswarm_core::lease::Release = wire::from_json(&v["release"]).unwrap();
            self.issuer.record_release(&rel).unwrap();
            v
        }

        /// The primary takes the lease for itself, at `head_rev`.
        pub fn takeover(&mut self, head_rev: Option<pdsswarm_core::tid::Tid>) -> Lease {
            self.issuer
                .takeover(
                    &self.id,
                    self.clock.now_micros(),
                    head_rev,
                    &self.keys.lease,
                )
                .unwrap()
        }

        /// `count` commits signed offline on top of `base`, one record each, with revs
        /// from the clock's now on.
        pub fn offline_commits(
            &self,
            base: &pdsswarm_runtime::repo_state::RepoState,
            count: usize,
            key: &SigningKey,
        ) -> Vec<pdsswarm_core::sync::CommitEvent> {
            use pdsswarm_core::repo::WriteOp;
            let mut store = base.store.clone();
            let mut repo = base.repo.clone().unwrap();
            let mut out = Vec::new();
            for i in 0..count {
                let rkey = format!("off{}{i}", self.clock.now_micros());
                let rec = json!({"$type": "app.bsky.feed.post", "text": rkey, "createdAt": "2026-12-14T00:00:00.000Z"});
                let op = WriteOp::Create {
                    collection: "app.bsky.feed.post".into(),
                    rkey,
                    record: pdsswarm_core::dagcbor::atjson_to_ipld(&rec).unwrap(),
                };
                let rev =
                    pdsswarm_core::tid::Tid::from_parts(self.clock.now_micros() + i as u64, 7);
                let (next, diff) = repo.apply_writes(&mut store, &[op], key, rev).unwrap();
                out.push(diff.to_event(&store).unwrap());
                repo = next;
            }
            out
        }

        /// The push body for `lease` and `commits`.
        pub fn push_body(
            &self,
            lease: &Lease,
            commits: &[pdsswarm_core::sync::CommitEvent],
        ) -> Value {
            json!({
                "device_lease": wire::to_json(lease).unwrap(),
                "commits": commits.iter().map(|c| wire::to_json(c).unwrap()).collect::<Vec<_>>(),
            })
        }

        /// A grant with the repo key sealed in.
        pub fn grant(&mut self, identity: &Value) -> Value {
            self.grant_at(identity, None)
        }

        /// A grant whose lease starts at `head_rev` (required after a release).
        pub fn grant_at(
            &mut self,
            identity: &Value,
            head_rev: Option<pdsswarm_core::tid::Tid>,
        ) -> Value {
            let holder = identity["holder_id"].as_str().unwrap();
            let lease = self
                .issuer
                .issue(holder, self.clock.now_micros(), head_rev, &self.keys.lease)
                .unwrap();
            let sealed = self.seal(identity, lease.body.epoch, &self.keys.repo.to_bytes());
            json!({"lease": wire::to_json(&lease).unwrap(), "sealed_key": sealed})
        }

        /// A renewal: a lease, no key.
        pub fn renew(&mut self, identity: &Value) -> Value {
            let lease = self.lease_for(identity);
            json!({"lease": wire::to_json(&lease).unwrap()})
        }

        /// An ES256 device token for `lxm`, signed with this device's control key.
        pub fn device_token(&self, lxm: &str) -> String {
            self.token_with(&self.control, json!(self.claims(lxm)))
        }

        pub fn claims(&self, lxm: &str) -> Value {
            let now = self.clock.now_micros() / 1_000_000;
            let mut jti = [0u8; 16];
            OsRng.fill_bytes(&mut jti);
            json!({
                "iss": self.id,
                "aud": format!("https://{HOST}"),
                "lxm": lxm,
                "iat": now,
                "exp": now + 60,
                "jti": URL_SAFE_NO_PAD.encode(jti),
            })
        }

        pub fn token_with(&self, key: &SigningKey, claims: Value) -> String {
            let alg = match key.alg() {
                KeyAlg::P256 => "ES256",
                KeyAlg::K256 => "ES256K",
            };
            let h = URL_SAFE_NO_PAD.encode(json!({"alg": alg, "typ": "JWT"}).to_string());
            let p = URL_SAFE_NO_PAD.encode(claims.to_string());
            let msg = format!("{h}.{p}");
            let sig = sign_checked(key, msg.as_bytes()).unwrap();
            format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig))
        }
    }

    /// An argon2id PHC hash with cheap parameters (tests run unoptimized).
    pub fn password_hash(password: &str) -> String {
        use argon2::password_hash::{PasswordHasher, SaltString};
        let params = argon2::Params::new(64, 1, 1, None).unwrap();
        let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        a.hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
            .unwrap()
            .to_string()
    }

    pub struct TestRuntime {
        pub url: String,
        pub state: Arc<AppState>,
        pub http: reqwest::Client,
    }

    /// The state of a runtime on `bucket`, not serving.
    pub async fn boot_state(
        bucket: Bucket,
        clock: Arc<FakeClock>,
        resolver: Arc<dyn DidResolver>,
    ) -> Arc<AppState> {
        boot_state_with(bucket, clock, resolver, Opts::default()).await
    }

    /// What a test runtime differs in.
    pub struct Opts {
        pub proxy_targets: ProxyTargets,
        /// Extra config variables.
        pub vars: Vec<(&'static str, String)>,
        /// The OAuth server's mocks; by default, no lexicon authority or client host.
        pub oauth: Option<OAuthDeps>,
    }

    impl Default for Opts {
        fn default() -> Self {
            Opts {
                // The mock services listen on 127.0.0.1.
                proxy_targets: ProxyTargets::Any,
                vars: Vec::new(),
                oauth: None,
            }
        }
    }

    pub async fn boot_state_with(
        bucket: Bucket,
        clock: Arc<FakeClock>,
        resolver: Arc<dyn DidResolver>,
        opts: Opts,
    ) -> Arc<AppState> {
        let proxy_targets = opts.proxy_targets;
        let cfg = pdsswarm_runtime::config::Config::from_vars(|k| {
            if let Some((_, v)) = opts.vars.iter().find(|(name, _)| *name == k) {
                return Some(v.clone());
            }
            match k {
                "PDSSWARM_DID" => Some(DID.into()),
                "PDSSWARM_HOSTNAME" => Some(HOST.into()),
                "PDSSWARM_BUCKET_URL" => Some("memory://".into()),
                "PDSSWARM_APPVIEW" => Some(format!("{}#bsky_appview", super::APPVIEW_DID)),
                _ => None,
            }
        })
        .unwrap();
        AppState::boot(
            cfg,
            bucket,
            Deps {
                services: Arc::new(
                    DidServiceResolver::new(resolver.clone())
                        .allow_http()
                        .targets(proxy_targets),
                ),
                resolver,
                clock: clock as Arc<dyn Clock>,
                snapshot_every: 1000,
                proxy_targets,
                oauth: opts.oauth.unwrap_or_else(|| OAuthDeps {
                    txt: Arc::new(super::oauth::MockTxt::default()),
                    lexicon_dids: Arc::new(MemoryResolver::default()),
                    client_mock: None,
                    allow_http: true,
                    resolve_timeout: pdsswarm_runtime::oauth::server::RESOLVE_TIMEOUT,
                }),
            },
        )
        .await
        .unwrap()
    }

    /// A runtime on `bucket`, serving on a local port.
    pub async fn spawn_runtime(
        bucket: Bucket,
        clock: Arc<FakeClock>,
        resolver: Arc<dyn DidResolver>,
    ) -> TestRuntime {
        spawn_runtime_with(bucket, clock, resolver, Opts::default()).await
    }

    pub async fn spawn_runtime_with(
        bucket: Bucket,
        clock: Arc<FakeClock>,
        resolver: Arc<dyn DidResolver>,
        opts: Opts,
    ) -> TestRuntime {
        let state = boot_state_with(bucket, clock, resolver, opts).await;
        let app =
            router(state.clone()).into_make_service_with_connect_info::<std::net::SocketAddr>();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        TestRuntime {
            url,
            state,
            http: reqwest::Client::new(),
        }
    }

    /// A resolver that knows the test device's DID.
    pub fn resolver_for(device: &TestDevice) -> Arc<MemoryResolver> {
        let r = Arc::new(MemoryResolver::default());
        r.set(device.did_data());
        r
    }

    impl TestRuntime {
        pub async fn get(&self, path: &str, bearer: Option<&str>) -> (StatusCode, Value) {
            let mut req = self.http.get(format!("{}{path}", self.url));
            if let Some(b) = bearer {
                req = req.bearer_auth(b);
            }
            let resp = req.send().await.unwrap();
            let status = resp.status();
            (status, resp.json().await.unwrap_or(Value::Null))
        }

        pub async fn post(
            &self,
            path: &str,
            body: &Value,
            bearer: Option<&str>,
        ) -> (StatusCode, Value) {
            let mut req = self.http.post(format!("{}{path}", self.url)).json(body);
            if let Some(b) = bearer {
                req = req.bearer_auth(b);
            }
            let resp = req.send().await.unwrap();
            let status = resp.status();
            (status, resp.json().await.unwrap_or(Value::Null))
        }

        /// Start a request whose body never finishes: headers declaring `len` bytes,
        /// then 1 KiB, then nothing. The socket stays open while the stream lives.
        pub async fn start_unfinished(
            &self,
            method: &str,
            path: &str,
            bearer: Option<&str>,
            len: usize,
        ) -> tokio::net::TcpStream {
            use tokio::io::AsyncWriteExt;
            let addr = self.url.trim_start_matches("http://");
            let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
            let auth = bearer.map_or(String::new(), |b| format!("authorization: Bearer {b}\r\n"));
            let head = format!(
                "{method} {path} HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\n{auth}content-length: {len}\r\n\r\n"
            );
            sock.write_all(head.as_bytes()).await.unwrap();
            sock.write_all(&[b' '; 1024]).await.unwrap();
            sock
        }

        /// The status the server answers on `sock` within `secs`, or `None` if it is
        /// still waiting for the body.
        pub async fn status_within(sock: &mut tokio::net::TcpStream, secs: u64) -> Option<u16> {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 64];
            let read = tokio::time::timeout(std::time::Duration::from_secs(secs), async {
                let mut got = 0;
                while got < 12 {
                    match sock.read(&mut buf[got..]).await {
                        Ok(0) | Err(_) => break,
                        Ok(k) => got += k,
                    }
                }
                got
            })
            .await
            .ok()?;
            let line = std::str::from_utf8(&buf[..read]).ok()?;
            line.get(9..12)?.parse().ok()
        }

        /// [`Self::start_unfinished`], then the status within 5 s: `Some` means the
        /// server decided without the body.
        pub async fn send_unfinished(
            &self,
            method: &str,
            path: &str,
            bearer: Option<&str>,
            len: usize,
        ) -> Option<u16> {
            let mut sock = self.start_unfinished(method, path, bearer, len).await;
            Self::status_within(&mut sock, 5).await
        }

        pub async fn identity(&self) -> Value {
            self.get("/control/v1/identity", None).await.1
        }

        /// `POST /control/v1/hydrate`, as a device does: its list is registered first
        /// when none is, since hydrate authenticates against the registered list.
        pub async fn hydrate(
            &self,
            device: &TestDevice,
            car: &[u8],
            seq_floor: u64,
        ) -> (StatusCode, Value) {
            use base64::engine::general_purpose::STANDARD;
            if self.state.device_list().is_none() {
                self.register(device).await;
            }
            let body = json!({
                "car": STANDARD.encode(car),
                "seq_floor": seq_floor,
            });
            let tok = device.device_token("POST /control/v1/hydrate");
            self.post("/control/v1/hydrate", &body, Some(&tok)).await
        }

        /// `POST /control/v1/activate`.
        pub async fn activate(&self, device: &TestDevice) {
            let tok = device.device_token("POST /control/v1/activate");
            let (s, v) = self
                .post("/control/v1/activate", &json!({}), Some(&tok))
                .await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }

        /// Upload a blob through control, as the device does when rebuilding.
        pub async fn put_blob(&self, device: &TestDevice, cid: &str, bytes: &[u8], mime: &str) {
            let tok = device.device_token(&format!("PUT /control/v1/blob/{cid}"));
            let resp = self
                .http
                .put(format!("{}/control/v1/blob/{cid}", self.url))
                .bearer_auth(tok)
                .header("content-type", mime)
                .body(bytes.to_vec())
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }

        /// A firehose subscription.
        pub async fn subscribe(&self, cursor: Option<u64>) -> super::Ws {
            let q = cursor.map(|c| format!("?cursor={c}")).unwrap_or_default();
            let url = format!(
                "{}/xrpc/com.atproto.sync.subscribeRepos{q}",
                self.url.replace("http://", "ws://")
            );
            tokio_tungstenite::connect_async(url).await.unwrap().0
        }

        /// Register `device`'s list, as the primary does once.
        pub async fn register(&self, device: &TestDevice) {
            let body = wire::to_json(&device.device_list()).unwrap();
            let (s, v) = self.post("/control/v1/devices", &body, None).await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }

        /// Set the account password through the control channel, as a device does.
        pub async fn set_password(&self, device: &TestDevice, password: &str) {
            let body = json!({"password_hash": password_hash(password)});
            let tok = device.device_token("POST /control/v1/account-state");
            let (s, v) = self
                .post("/control/v1/account-state", &body, Some(&tok))
                .await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }

        /// `createSession`; returns the status and body.
        pub async fn login(&self, identifier: &str, password: &str) -> (StatusCode, Value) {
            let body = json!({"identifier": identifier, "password": password});
            self.post("/xrpc/com.atproto.server.createSession", &body, None)
                .await
        }

        /// Grant this runtime a lease and the repo key, through the control channel.
        /// The device registers its list first if the runtime has none: a runtime takes
        /// leases only from the lease key a list names.
        pub async fn grant(&self, device: &mut TestDevice) {
            if self.state.device_list().is_none() {
                self.register(device).await;
            }
            let id = self.identity().await;

            let head = self.state.writer.read().repo.as_ref().map(|r| r.commit.rev);
            let g = device.grant_at(&id, head);
            let (s, v) = self.post("/control/v1/grant", &g, None).await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }

        /// A hydrated, registered, granted runtime with a password; returns an access
        /// token.
        pub async fn ready(&self, device: &mut TestDevice) -> String {
            self.hydrate_direct(device).await;
            self.register(device).await;
            self.grant(device).await;
            self.set_password(device, "pw").await;
            let (s, v) = self.login(super::DID, "pw").await;
            assert_eq!(s, StatusCode::OK, "{v}");
            v["accessJwt"].as_str().unwrap().to_string()
        }

        /// Hydrate the bucket directly with the device's one-commit repo.
        pub async fn hydrate_direct(&self, device: &TestDevice) {
            let (_, _, car) = super::device_repo(&device.keys);
            self.state
                .writer
                .hydrate(&car, 0, &device.keys.repo.public())
                .await
                .unwrap();
        }
    }
}

#[allow(unused_imports)]
pub use device::resolver_for;

#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::dagcbor::atjson_to_ipld;
use pdsswarm_core::devices::{Device, DeviceList, DeviceListBody, DEVICE_LIST_TYPE};
use pdsswarm_core::lease::{LeaseConfig, LeaseState};
use pdsswarm_core::repo::{Repo, WriteOp};
use pdsswarm_core::tid::Tid;
use pdsswarm_device::attach::DidInfo;
use pdsswarm_device::client::{seal_key, RuntimeClient};
use pdsswarm_device::lease_driver::LeaseDriver;
use pdsswarm_device::replica::Replica;
use pdsswarm_device::store::Store;
use pdsswarm_device::vault::{MemorySecretStore, SoftHardwareKeys, Vault};
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::identity::DidData;
use pdsswarm_runtime::testkit::{self, TestRuntime};
use serde_json::{json, Value};

pub mod cloud;
pub mod deploy;
pub mod identity;
pub mod invariants;
pub mod sweep;

pub const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
pub const T: u64 = 1_700_000_000_000_000;
pub const SEC: u64 = 1_000_000;
pub const DEVICE_ID: &str = "mac";
pub const POST: &str = "app.bsky.feed.post";

/// A device: its vault (software keys and hardware doubles) in a temp dir.
pub struct Dev {
    pub dir: tempfile::TempDir,
    pub vault: Vault,
    pub secrets: Arc<MemorySecretStore>,
    pub hw: Arc<SoftHardwareKeys>,
    pub clock: Arc<FakeClock>,
}

impl Dev {
    pub fn new(clock: Arc<FakeClock>) -> Dev {
        let dir = tempfile::tempdir().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let hw = Arc::new(SoftHardwareKeys::new());
        let vault = Vault::create(&dir.path().join("vault"), secrets.clone(), hw.clone()).unwrap();
        Dev {
            dir,
            vault,
            secrets,
            hw,
            clock,
        }
    }

    /// The DID as PLC has it for this vault: the rotation key first, the repo key as
    /// the atproto key.
    pub fn did_data(&self) -> DidData {
        let k = self.vault.public_keys();
        DidData {
            did: DID.into(),
            rotation_keys: vec![k.rotation],
            atproto_key: k.repo,
            handle: Some("alice.test".into()),
            pds_endpoint: Some(format!("https://{}", testkit::HOSTNAME)),
            services: Default::default(),
        }
    }

    pub fn device_list_at(&self, version: u64) -> DeviceList {
        let k = self.vault.public_keys();
        DeviceList::sign(
            DeviceListBody {
                ty: DEVICE_LIST_TYPE.into(),
                did: DID.into(),
                version,
                devices: vec![Device {
                    id: DEVICE_ID.into(),
                    control_key: k.control.clone(),
                }],
                lease_key: k.lease.clone(),
                issuer: k.rotation.clone(),
            },
            &*self.vault.rotation_signer("test"),
        )
        .unwrap()
    }

    pub fn device_list(&self) -> DeviceList {
        self.device_list_at(self.clock.now_micros())
    }

    /// A genesis issuer state that knows this vault's device list.
    pub fn issuer(&self) -> LeaseState {
        let mut s = LeaseState::genesis(
            DID,
            vec![self.vault.public_keys().rotation],
            self.vault.repo_signer().public(),
            LeaseConfig::default(),
        );
        s.set_device_list(&self.device_list_at(1), self.clock.now_micros())
            .unwrap();
        s
    }

    pub fn client(&self, rt: &TestRuntime) -> RuntimeClient {
        self.client_with_clock(rt, self.clock.clone())
    }

    pub fn client_with_clock(&self, rt: &TestRuntime, clock: Arc<dyn Clock>) -> RuntimeClient {
        RuntimeClient::new(
            &rt.url,
            &rt.hostname,
            DID,
            DEVICE_ID,
            self.vault.control_signer().into(),
            clock,
        )
    }

    /// A one-commit repo for a new account, and its CAR.
    pub fn new_repo(&self) -> (MemoryBlockStore, Repo, Vec<u8>) {
        let mut store = MemoryBlockStore::new();
        let repo = Repo::create(
            &mut store,
            DID,
            &*self.vault.repo_signer(),
            Tid::from_parts(T - 60 * SEC, 0),
        )
        .unwrap();
        let car = repo.export_car(&store).unwrap();
        (store, repo, car)
    }

    /// A runtime on a fresh bucket for this device.
    pub async fn runtime(&self) -> TestRuntime {
        testkit::spawn(self.did_data(), self.clock.clone(), Bucket::memory()).await
    }

    /// Hydrate `rt` with a new account's repo, through the client.
    pub async fn hydrate(&self, rt: &TestRuntime) {
        let (_, _, car) = self.new_repo();
        self.client(rt)
            .hydrate(&self.device_list_at(1), &car, 0)
            .await
            .unwrap();
    }

    /// Grant `rt` a lease from `issuer`, with the repo key sealed in.
    pub async fn grant(&self, rt: &TestRuntime, issuer: &mut LeaseState) {
        let c = self.client(rt);
        let id = c.identity().await.unwrap();
        let head = c.get_latest_commit().await.ok().map(|(_, rev)| rev);
        let lease = issuer
            .issue(
                &id.holder_id,
                self.clock.now_micros(),
                head,
                &*self.vault.lease_signer(),
            )
            .unwrap();
        let sealed = seal_key(&id, lease.body.epoch, &self.vault.repo_key_bytes()).unwrap();
        c.grant(&lease, Some(&sealed)).await.unwrap();
    }
}

/// A device whose store holds the account's first commit, and a runtime hydrated with
/// it (cursor at the hydrate's seq) and granted a lease.
pub struct Attached {
    pub dev: Dev,
    pub rt: TestRuntime,
    pub store: Arc<Mutex<Store>>,
    pub client: Arc<RuntimeClient>,
    pub issuer: LeaseState,
}

impl Attached {
    /// Hydrated and leased by a test issuer (`self.issuer`).
    pub async fn new() -> Attached {
        Self::make(true).await
    }

    /// Hydrated, no lease yet; the store holds the device list and a genesis issuer
    /// state, ready for a lease driver.
    pub async fn ungranted() -> Attached {
        Self::ungranted_with(true).await
    }

    /// As `ungranted`, with or without the issuer state.
    pub async fn ungranted_with(issuer_state: bool) -> Attached {
        let a = Self::make(false).await;
        let list = a.dev.device_list_at(1);
        let issuer = a.issuer.clone();
        a.store
            .lock()
            .unwrap()
            .transaction(|tx| {
                tx.set_device_list(&list)?;
                if issuer_state {
                    tx.set_issuer_state(&issuer)?;
                }
                Ok(())
            })
            .unwrap();
        a
    }

    async fn make(grant: bool) -> Attached {
        let dev = Dev::new(clock());
        let rt = dev.runtime().await;
        let (mem, repo, car) = dev.new_repo();
        let mut store = Store::open(&dev.dir.path().join("state")).unwrap();
        let v = dev
            .client(&rt)
            .hydrate(&dev.device_list_at(1), &car, 0)
            .await
            .unwrap();
        let seq = v["head"]["seq"].as_u64().unwrap();
        store
            .transaction(|tx| {
                tx.put_many(mem.into_blocks())?;
                tx.set_replica_head(&repo.head, &repo.commit.rev)?;
                tx.set_cursor(&rt.hostname, seq)
            })
            .unwrap();
        let mut issuer = dev.issuer();
        if grant {
            dev.grant(&rt, &mut issuer).await;
        }
        let client = Arc::new(dev.client(&rt));
        Attached {
            dev,
            rt,
            store: Arc::new(Mutex::new(store)),
            client,
            issuer,
        }
    }

    pub fn replica(&self) -> Arc<Replica> {
        self.replica_with(self.client.clone())
    }

    /// A follower over this device's store that talks to `client`.
    pub fn replica_with(&self, client: Arc<RuntimeClient>) -> Arc<Replica> {
        Arc::new(Replica::new(
            self.store.clone(),
            client,
            self.dev.vault.repo_signer().public(),
            self.dev.clock.clone(),
        ))
    }

    /// A client for this device at `url` (another runtime, or a stand-in).
    pub fn client_at(&self, url: &str) -> Arc<RuntimeClient> {
        Arc::new(RuntimeClient::new(
            url,
            &self.rt.hostname,
            DID,
            DEVICE_ID,
            self.dev.vault.control_signer().into(),
            self.dev.clock.clone(),
        ))
    }

    /// A lease driver over this device's store (a new one is a restarted daemon).
    pub fn driver(&self, replica: Arc<Replica>) -> Arc<LeaseDriver> {
        self.driver_with(self.client.clone(), replica)
    }

    /// As [`Self::driver`], talking to `client`.
    pub fn driver_with(
        &self,
        client: Arc<RuntimeClient>,
        replica: Arc<Replica>,
    ) -> Arc<LeaseDriver> {
        self.driver_cfg(client, replica, LeaseConfig::default())
    }

    /// As [`Self::driver_with`], on lease config `cfg` (a daemon's settings).
    pub fn driver_cfg(
        &self,
        client: Arc<RuntimeClient>,
        replica: Arc<Replica>,
        cfg: LeaseConfig,
    ) -> Arc<LeaseDriver> {
        self.driver_from(client, replica, cfg, None)
    }

    /// As [`Self::driver_cfg`], replacing the driver `carried` came from in the same
    /// process (a rebuild, a switch) when given.
    pub fn driver_from(
        &self,
        client: Arc<RuntimeClient>,
        replica: Arc<Replica>,
        cfg: LeaseConfig,
        carried: Option<pdsswarm_device::lease_driver::Carried>,
    ) -> Arc<LeaseDriver> {
        let vault = Arc::new(
            Vault::open(
                &self.dev.dir.path().join("vault"),
                self.dev.secrets.clone(),
                self.dev.hw.clone(),
            )
            .unwrap(),
        );
        let (store, clock) = (self.store.clone(), self.dev.clock.clone());
        let keys = vec![self.dev.vault.public_keys().rotation];
        Arc::new(
            match carried {
                None => {
                    LeaseDriver::new(vault, store, client, replica, clock, cfg, DEVICE_ID, keys)
                }
                Some(c) => LeaseDriver::replacing(
                    vault, store, client, replica, clock, cfg, DEVICE_ID, keys, c,
                ),
            }
            .unwrap(),
        )
    }

    pub fn head(&self) -> Option<(pdsswarm_core::Cid, Tid)> {
        self.store.lock().unwrap().replica_head().unwrap()
    }

    pub fn cursor(&self) -> Option<u64> {
        self.store.lock().unwrap().cursor().unwrap()
    }

    pub fn halt(&self) -> Option<String> {
        self.store.lock().unwrap().halt().unwrap()
    }
}

/// A follower running in the background, stopped on drop.
pub struct Following {
    pub replica: Arc<Replica>,
    stop: tokio::sync::watch::Sender<bool>,
    pub task: Option<tokio::task::JoinHandle<()>>,
}

impl Following {
    pub fn start(replica: Arc<Replica>) -> Following {
        let (stop, rx) = tokio::sync::watch::channel(false);
        let r = replica.clone();
        let task = tokio::spawn(async move { r.run(rx).await.unwrap() });
        Following {
            replica,
            stop,
            task: Some(task),
        }
    }

    /// Stop and wait for the follower to return.
    pub async fn stop(mut self) {
        let _ = self.stop.send(true);
        if let Some(t) = self.task.take() {
            t.await.unwrap();
        }
    }

    /// Wait for the follower to return by itself (it halted).
    pub async fn ended(mut self) {
        let t = self.task.take().unwrap();
        tokio::time::timeout(Duration::from_secs(10), t)
            .await
            .expect("the follower stops within 10 s")
            .unwrap();
    }
}

impl Drop for Following {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

/// Poll `f` every 20 ms until it holds; panic after 10 s.
pub async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub fn post(rkey: &str) -> WriteOp {
    WriteOp::Create {
        collection: POST.into(),
        rkey: rkey.into(),
        record: atjson_to_ipld(
            &json!({"$type": POST, "text": rkey, "createdAt": "2026-12-21T00:00:00.000Z"}),
        )
        .unwrap(),
    }
}

pub fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(T))
}

pub const PASSWORD: &str = "correct horse battery staple";

/// An argon2id hash with cheap parameters (tests run unoptimized).
pub fn cheap_hash(password: &str) -> String {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let params = argon2::Params::new(64, 1, 1, None).unwrap();
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    a.hash_password(
        password.as_bytes(),
        &SaltString::generate(&mut rand_core::OsRng),
    )
    .unwrap()
    .to_string()
}

pub fn did_info(dev: &Dev) -> DidInfo {
    let d = dev.did_data();
    DidInfo {
        did: d.did,
        rotation_keys: d.rotation_keys,
        atproto_key: d.atproto_key,
    }
}

/// HTTP as an app or a browser would speak it to `rt`.
pub struct App {
    pub http: reqwest::Client,
    pub url: String,
}

impl App {
    pub fn new(rt: &TestRuntime) -> App {
        App {
            http: reqwest::Client::new(),
            url: rt.url.clone(),
        }
    }

    pub async fn get(&self, path: &str, bearer: Option<&str>) -> (u16, Value) {
        let mut req = self.http.get(format!("{}{path}", self.url));
        if let Some(b) = bearer {
            req = req.bearer_auth(b);
        }
        let resp = req.send().await.unwrap();
        let s = resp.status().as_u16();
        (s, resp.json().await.unwrap_or(Value::Null))
    }

    pub async fn post(&self, path: &str, body: &Value, bearer: Option<&str>) -> (u16, Value) {
        let mut req = self.http.post(format!("{}{path}", self.url)).json(body);
        if let Some(b) = bearer {
            req = req.bearer_auth(b);
        }
        let resp = req.send().await.unwrap();
        let s = resp.status().as_u16();
        (s, resp.json().await.unwrap_or(Value::Null))
    }

    pub async fn login(&self) -> (u16, Value) {
        self.post(
            "/xrpc/com.atproto.server.createSession",
            &json!({"identifier": DID, "password": PASSWORD}),
            None,
        )
        .await
    }

    pub async fn upload_blob(&self, access: &str, bytes: Vec<u8>, mime: &str) -> Value {
        let resp = self
            .http
            .post(format!("{}/xrpc/com.atproto.repo.uploadBlob", self.url))
            .bearer_auth(access)
            .header("content-type", mime)
            .body(bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        resp.json::<Value>().await.unwrap()["blob"].clone()
    }
}

/// A soft passkey driving the enrolment and sign-in pages as a browser on
/// `https://pds.test` would.
pub struct Passkey {
    pub authn: webauthn_authenticator_rs::softpasskey::SoftPasskey,
    pub origin: webauthn_rs::prelude::Url,
}

impl Passkey {
    pub fn new() -> Passkey {
        Passkey {
            authn: webauthn_authenticator_rs::softpasskey::SoftPasskey::new(true),
            origin: webauthn_rs::prelude::Url::parse(&format!("https://{}", testkit::HOSTNAME))
                .unwrap(),
        }
    }

    pub async fn enrol(&mut self, app: &App, link: &str) -> String {
        use webauthn_authenticator_rs::WebauthnAuthenticator;
        let token = link.split_once('#').unwrap().1;
        let (s, opts) = app
            .post(
                "/account/passkeys/enrol/options",
                &json!({"token": token}),
                None,
            )
            .await;
        assert_eq!(s, 200, "{opts}");
        let cred = self
            .authn
            .do_registration(self.origin.clone(), serde_json::from_value(opts).unwrap())
            .unwrap();
        let (s, v) = app
            .post(
                "/account/passkeys/enrol/finish",
                &json!({"token": token, "credential": cred}),
                None,
            )
            .await;
        assert_eq!(s, 200, "{v}");
        v["id"].as_str().unwrap().to_string()
    }

    /// A whole sign-in: the finish status, or `Err` when the authenticator holds no
    /// credential the runtime asks for.
    pub async fn sign_in(&mut self, app: &App) -> Result<u16, String> {
        use webauthn_authenticator_rs::WebauthnAuthenticator;
        let (s, v) = app.post("/account/signin/options", &json!({}), None).await;
        if s != 200 {
            return Ok(s);
        }
        let opts = serde_json::from_value(v["options"].clone()).unwrap();
        let cred = self
            .authn
            .do_authentication(self.origin.clone(), opts)
            .map_err(|e| format!("{e:?}"))?;
        Ok(app
            .post(
                "/account/signin/finish",
                &json!({"id": v["id"], "credential": cred}),
                None,
            )
            .await
            .0)
    }
}

/// What a [`Fake`] runtime answers on one path.
#[derive(Clone)]
pub enum Reply {
    Json(u16, Value),
    /// Close the connection without an answer (the runtime went away mid-call).
    Drop,
    /// A redirect to the URL.
    Redirect(u16, String),
    /// Pass the request to the runtime at this base URL (`http://host:port`) and its
    /// answer back. Under the path `*`, for every path with no reply of its own.
    Forward(String),
    /// This reply, after a wait (a slow directory).
    Slow(std::time::Duration, Box<Reply>),
    /// This reply, after the hook has run (something that lands just before it).
    Before(Hook, Box<Reply>),
}

/// What [`Reply::Before`] runs.
pub type Hook = Arc<dyn Fn() -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

/// A stand-in runtime for the answers a real one does not give on demand: each path
/// gets a fixed [`Reply`] (404 for any other), and calls are counted per path.
pub struct Fake {
    pub url: String,
    routes: Arc<Mutex<std::collections::HashMap<String, Reply>>>,
    calls: Arc<Mutex<std::collections::HashMap<String, usize>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Fake {
    pub async fn start(routes: &[(&str, Reply)]) -> Fake {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let routes = Arc::new(Mutex::new(
            routes
                .iter()
                .map(|(p, r)| (p.to_string(), r.clone()))
                .collect::<std::collections::HashMap<_, _>>(),
        ));
        let calls = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let (r, c) = (routes.clone(), calls.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let (r, c) = (r.clone(), c.clone());
                tokio::spawn(async move {
                    // The request head, then as much body as it declares.
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let head_end = loop {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let len = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    while buf.len() < head_end + len {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let path = head
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("")
                        .split('?')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    *c.lock().unwrap().entry(path.clone()).or_insert(0) += 1;
                    let reply = {
                        let r = r.lock().unwrap();
                        r.get(&path).or_else(|| r.get("*")).cloned()
                    }
                    .unwrap_or_else(|| {
                        Reply::Json(404, json!({"error": "NotFound", "message": path}))
                    });
                    let reply = match reply {
                        Reply::Slow(wait, inner) => {
                            tokio::time::sleep(wait).await;
                            *inner
                        }
                        Reply::Before(hook, inner) => {
                            hook().await;
                            *inner
                        }
                        r => r,
                    };
                    if let Reply::Forward(to) = &reply {
                        let addr = to.trim_start_matches("http://").trim_end_matches('/');
                        let Ok(mut up) = tokio::net::TcpStream::connect(addr).await else {
                            return;
                        };
                        // One request per connection: the runtime closes after it.
                        let mut req: Vec<u8> = head
                            .lines()
                            .filter(|l| {
                                !l.is_empty() && !l.to_ascii_lowercase().starts_with("connection:")
                            })
                            .flat_map(|l| format!("{l}\r\n").into_bytes())
                            .collect();
                        req.extend_from_slice(b"connection: close\r\n\r\n");
                        req.extend_from_slice(&buf[head_end..]);
                        let mut answer = Vec::new();
                        if up.write_all(&req).await.is_err()
                            || up.read_to_end(&mut answer).await.is_err()
                        {
                            return;
                        }
                        let _ = sock.write_all(&answer).await;
                        let _ = sock.shutdown().await;
                        return;
                    }
                    let out = match reply {
                        Reply::Json(status, body) => {
                            let body = body.to_string();
                            format!(
                                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\
                                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        Reply::Redirect(status, to) => format!(
                            "HTTP/1.1 {status} X\r\nlocation: {to}\r\n\
                             content-length: 0\r\nconnection: close\r\n\r\n"
                        ),
                        Reply::Drop | Reply::Forward(_) | Reply::Slow(..) | Reply::Before(..) => {
                            return
                        }
                    };
                    let _ = sock.write_all(out.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        Fake {
            url,
            routes,
            calls,
            task,
        }
    }

    pub fn set(&self, path: &str, reply: Reply) {
        self.routes.lock().unwrap().insert(path.into(), reply);
    }

    /// Drop `path`'s own reply: it gets the `*` one, if any.
    pub fn unset(&self, path: &str) {
        self.routes.lock().unwrap().remove(path);
    }

    pub fn calls(&self, path: &str) -> usize {
        self.calls.lock().unwrap().get(path).copied().unwrap_or(0)
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// `rt`'s identity answer as JSON, for a [`Fake`] to give.
pub async fn identity_json(c: &RuntimeClient) -> Value {
    use base64::Engine;
    let id = c.identity().await.unwrap();
    json!({
        "instance_id": id.instance_id,
        "holder_id": id.holder_id,
        "hpke_pub": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&id.hpke_pub),
        "did": id.did,
        "needs_lease": id.needs_lease,
        "holder_epoch": id.holder_epoch,
    })
}

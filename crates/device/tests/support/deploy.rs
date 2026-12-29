//! A device with a DID in a `MockPlc`, every cloud mock, and the providers and
//! deployer over them: the rig the orchestration tests (plan 4b) run against.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_device::daemon::{Config, Daemon, DaemonError, Following, Intervals, SwitchRuntime};
use pdsswarm_device::identity;
use pdsswarm_device::identity::Ctx;
use pdsswarm_device::lease_driver::{DriverError, LeaseDriver, Tick};
use pdsswarm_device::provision::cloudflare::Cloudflare;
use pdsswarm_device::provision::fly::Fly;
use pdsswarm_device::provision::image::{pack, StoredImage, MIN_RUNTIME_VERSION};
use pdsswarm_device::provision::relay::RelayList;
use pdsswarm_device::provision::steps::{Deployer, Timing};
use pdsswarm_device::provision::tigris::Tigris;
use pdsswarm_device::provision::{
    CloudError, Dns, Providers, Record, RecordKind, RecordSpec, Zone,
};
use pdsswarm_device::store::Deployment;
use serde_json::Value;
use zeroize::Zeroizing;

use super::cloud::*;
use super::identity::World;
use super::DEVICE_ID;

pub const ZONE: &str = "example.com";
pub const HOSTNAME: &str = "pds.example.com";
pub const HANDLE_IN_ZONE: &str = "alice.example.com";

/// Cloudflare, with a switch that silently drops `_fly-ownership` records (a
/// certificate that never becomes ready).
pub struct GateDns {
    pub inner: Arc<dyn Dns>,
    pub drop_ownership: AtomicBool,
    /// Run once, at the next `_acme-challenge` upsert (a test reaching into a run).
    pub on_acme: Mutex<Option<futures::future::BoxFuture<'static, ()>>>,
    /// Run once, at the next record deleted by id (a test pausing a cleanup).
    pub on_delete: Mutex<Option<futures::future::BoxFuture<'static, ()>>>,
}

#[async_trait]
impl Dns for GateDns {
    async fn zone(&self, hostname: &str) -> Result<Zone, CloudError> {
        self.inner.zone(hostname).await
    }
    async fn records(&self, zone: &str, name: &str) -> Result<Vec<Record>, CloudError> {
        self.inner.records(zone, name).await
    }
    async fn upsert(&self, zone: &str, spec: &RecordSpec) -> Result<Record, CloudError> {
        if spec.name.starts_with("_acme-challenge.") {
            let hook = self.on_acme.lock().unwrap().take();
            if let Some(f) = hook {
                f.await;
            }
        }
        if self.drop_ownership.load(Ordering::SeqCst) && spec.name.starts_with("_fly-ownership.") {
            return Ok(Record {
                id: "dropped".into(),
                kind: spec.kind,
                name: spec.name.clone(),
                content: spec.content.clone(),
                ttl: spec.ttl,
                proxied: false,
            });
        }
        self.inner.upsert(zone, spec).await
    }
    async fn delete(&self, zone: &str, name: &str, kind: RecordKind) -> Result<(), CloudError> {
        self.inner.delete(zone, name, kind).await
    }
    async fn delete_record(&self, zone: &str, id: &str) -> Result<(), CloudError> {
        let hook = self.on_delete.lock().unwrap().take();
        if let Some(f) = hook {
            f.await;
        }
        self.inner.delete_record(zone, id).await
    }
    async fn check_token(&self) -> Result<(), CloudError> {
        self.inner.check_token().await
    }
}

/// The daemon a deployment switches: none until the first switch (first provisioning
/// runs before there is one), which writes the config and starts it, as the CLI does.
/// `fail` makes the next switches fail.
pub struct Switcher {
    pub w_dir: std::path::PathBuf,
    pub base: Config,
    pub daemon: Mutex<Option<Arc<Daemon>>>,
    pub fail: AtomicU32,
    pub seen: Mutex<Vec<Deployment>>,
    /// Run once, at the next `op_ctx` (a deployment run about to start an identity op).
    pub on_op_ctx: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run at every `op_ctx`, after `on_op_ctx`.
    pub on_every_op_ctx: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Run once, at the next switch, before it.
    pub on_switch: Mutex<Option<futures::future::BoxFuture<'static, ()>>>,
    /// Run once, at the `driver` call after the next `n` (`(n, hook)`), before it
    /// returns.
    pub on_driver: Mutex<Option<(u32, futures::future::BoxFuture<'static, ()>)>>,
    pub vault: Arc<pdsswarm_device::vault::Vault>,
    pub store: Arc<Mutex<pdsswarm_device::store::Store>>,
    pub clock: Arc<pdsswarm_core::clock::FakeClock>,
}

impl Switcher {
    pub fn daemon(&self) -> Option<Arc<Daemon>> {
        self.daemon.lock().unwrap().clone()
    }
}

#[async_trait]
impl SwitchRuntime for Switcher {
    async fn switch(&self, dep: &Deployment) -> Result<(), DaemonError> {
        if self
            .fail
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(DaemonError::Config("test: the switch fails".into()));
        }
        let hook = self.on_switch.lock().unwrap().take();
        if let Some(f) = hook {
            f.await;
        }
        self.seen.lock().unwrap().push(dep.clone());
        let existing = self.daemon();
        match existing {
            Some(d) => d.switch(dep).await,
            None => {
                let mut cfg = self.base.clone();
                cfg.runtime = dep.base_url.clone();
                cfg.hostname = dep.hostname.clone();
                cfg.save(&self.w_dir)?;
                let d = Daemon::new(
                    self.vault.clone(),
                    self.store.clone(),
                    self.clock.clone(),
                    &self.w_dir,
                    cfg,
                    Intervals::default(),
                )?;
                d.start();
                *self.daemon.lock().unwrap() = Some(d);
                Ok(())
            }
        }
    }
    async fn pause_following(&self) {
        let existing = self.daemon();
        if let Some(d) = existing {
            d.pause_following().await;
        }
    }
    fn resume_following(&self) {
        if let Some(d) = self.daemon() {
            d.resume_following();
        }
    }
}

pub struct Stack {
    pub w: World,
    pub cloud: Arc<Cloud>,
    pub fly: MockFly,
    pub tigris: MockTigris,
    pub cf: MockCloudflare,
    pub dns: Arc<GateDns>,
    pub net: Arc<MockInternet>,
    pub relay: MockRelay,
    pub image: StoredImage,
    pub switch: Arc<Switcher>,
    _img: tempfile::TempDir,
}

/// A stored runtime image over a stand-in binary.
pub fn test_image(dir: &Path) -> StoredImage {
    std::fs::write(dir.join("bin"), b"\x7fELF not really").unwrap();
    std::fs::write(dir.join("ca.pem"), b"-----BEGIN CERTIFICATE-----\n").unwrap();
    pack(
        &dir.join("bin"),
        &dir.join("ca.pem"),
        Some(MIN_RUNTIME_VERSION),
        &dir.join("img"),
    )
    .unwrap();
    StoredImage::open(&dir.join("img")).unwrap()
}

pub fn fast() -> Timing {
    Timing {
        poll: Duration::from_millis(10),
        start: Duration::from_secs(10),
        cert: Duration::from_secs(3),
        verify: Duration::from_secs(5),
        probe: Duration::from_millis(10),
    }
}

impl Stack {
    /// A DID this device created, naming `https://{HOSTNAME}`; nothing deployed.
    pub async fn new() -> Stack {
        Stack::with_handle(HANDLE_IN_ZONE).await
    }

    /// A stack over a DID made with `handle`.
    pub async fn with_handle(handle: &str) -> Stack {
        let mut w = World::bare().await;
        let endpoint: reqwest::Url = format!("https://{HOSTNAME}").parse().unwrap();
        w.did = identity::create(&w.ctx(None), &w.recovery, handle, &endpoint)
            .await
            .unwrap();
        Stack::over(w).await
    }

    /// No DID yet, and nothing deployed: for `create --provision`, which makes both.
    pub async fn bare() -> Stack {
        Stack::over(World::bare().await).await
    }

    async fn over(w: World) -> Stack {
        let cloud = Cloud::new();
        let fly = MockFly::start(cloud.clone(), w.clock.clone()).await;
        let (store, plc) = (w.store.clone(), w.plc.clone());
        fly.state.lock().unwrap().probe = Some(Arc::new(move || {
            let (journal, did) = {
                let st = store.lock().unwrap();
                let did = st.identity_state().ok().flatten().map(|i| i.did);
                (st.deploy_journal().ok().flatten(), did)
            };
            super::cloud::AtDestroy {
                journal,
                plc_ops: did.map(|d| plc.ops(&d).len()),
            }
        }));
        let tigris = MockTigris::start(cloud.clone()).await;
        let cf = MockCloudflare::start(cloud.clone(), &[ZONE, "other.net"]).await;
        let net = MockInternet::new(cloud.clone(), fly.state.clone());
        let relay = MockRelay::start(net.clone(), w.plc.clone()).await;
        let dns = Arc::new(GateDns {
            inner: Arc::new(Cloudflare::new(&cf.url, Zeroizing::new(CF_TOKEN.into())).unwrap()),
            drop_ownership: AtomicBool::new(false),
            on_acme: Mutex::new(None),
            on_delete: Mutex::new(None),
        });
        let img = tempfile::tempdir().unwrap();
        let image = test_image(img.path());
        let id = w.identity();
        let switch = Arc::new(Switcher {
            w_dir: w.dev.dir.path().join("state"),
            base: Config {
                did: w.did.clone(),
                rotation_keys: id
                    .as_ref()
                    .map(|i| i.rotation_keys.clone())
                    .unwrap_or_default(),
                atproto_key: id.map(|i| i.atproto_key).unwrap_or_default(),
                runtime: String::new(),
                hostname: String::new(),
                device_id: DEVICE_ID.into(),
                always_on: false,
                plc: Some(w.plc.url.to_string()),
                provider: None,
            },
            daemon: Mutex::new(None),
            fail: AtomicU32::new(0),
            seen: Mutex::new(Vec::new()),
            on_op_ctx: Mutex::new(None),
            on_every_op_ctx: Mutex::new(None),
            on_switch: Mutex::new(None),
            on_driver: Mutex::new(None),
            vault: w.vault.clone(),
            store: w.store.clone(),
            clock: w.clock.clone(),
        });
        Stack {
            w,
            cloud,
            fly,
            tigris,
            cf,
            dns,
            net,
            relay,
            image,
            switch,
            _img: img,
        }
    }

    pub fn providers(&self) -> Providers {
        Providers {
            compute: Arc::new(
                Fly::new(
                    &self.fly.url,
                    &format!("{}/graphql", self.fly.url),
                    &self.fly.url,
                    FLY_ORG,
                    Zeroizing::new(FLY_TOKEN.into()),
                )
                .unwrap()
                .with_poll(Duration::from_millis(10)),
            ),
            storage: Arc::new(
                Tigris::new(
                    &self.tigris.s3_url,
                    &self.tigris.iam_url,
                    TIGRIS_ADMIN_ID,
                    Zeroizing::new(TIGRIS_ADMIN_SECRET.into()),
                )
                .unwrap(),
            ),
            dns: self.dns.clone(),
            relays: Arc::new(RelayList::new(std::slice::from_ref(&self.relay.url)).unwrap()),
            net: self.net.clone(),
        }
    }

    pub fn deployer(&self) -> Deployer {
        self.deployer_for(&self.w.did)
    }

    /// The deployer for `did` (a bare stack's DID is made by the run that deploys it).
    pub fn deployer_for(&self, did: &str) -> Deployer {
        Deployer {
            store: self.w.store.clone(),
            vault: self.w.vault.clone(),
            clock: self.w.clock.clone(),
            p: self.providers(),
            did: did.to_string(),
            device_id: DEVICE_ID.into(),
            lease: LeaseConfig::default(),
            plc_url: self.w.plc.url.to_string(),
            image: self.image.clone(),
            region: None,
            timing: fast(),
        }
    }

    pub fn deployment(&self) -> Option<Deployment> {
        self.w.store.lock().unwrap().current_deployment().unwrap()
    }

    /// The app `HOSTNAME`'s records lead to.
    pub fn hostname_app(&self) -> Option<String> {
        self.net.app_for(HOSTNAME)
    }

    /// Sign in with the password and create a post through the public hostname.
    pub async fn app_post(&self, password: &str, rkey: &str) -> Value {
        use pdsswarm_device::provision::Net;
        let url = self.net.url_for(HOSTNAME).await.unwrap();
        let app = super::App {
            http: reqwest::Client::new(),
            url,
        };
        let (s, session) = app
            .post(
                "/xrpc/com.atproto.server.createSession",
                &serde_json::json!({"identifier": self.w.did, "password": password}),
                None,
            )
            .await;
        assert_eq!(s, 200, "{session}");
        let access = session["accessJwt"].as_str().unwrap();
        let (s, v) = app
            .post(
                "/xrpc/com.atproto.repo.createRecord",
                &serde_json::json!({"repo": self.w.did, "collection": super::POST, "rkey": rkey,
                    "record": {"$type": super::POST, "text": rkey,
                               "createdAt": "2026-12-23T00:00:00.000Z"}}),
                Some(access),
            )
            .await;
        assert_eq!(s, 200, "{v}");
        v
    }
}

impl Stack {
    /// Provisioned on `HOSTNAME` with a password account; the daemon leases it.
    pub async fn provisioned() -> Stack {
        Stack::provisioned_with_handle(HANDLE_IN_ZONE).await
    }

    /// [`Stack::provisioned`], over a DID made with `handle`.
    pub async fn provisioned_with_handle(handle: &str) -> Stack {
        let s = Stack::with_handle(handle).await;
        pdsswarm_device::provision::provision::provision(
            &s.deployer(),
            &*s.switch,
            HOSTNAME,
            Some(serde_json::json!({"password_hash": super::cheap_hash(super::PASSWORD)})),
        )
        .await
        .unwrap();
        s.daemon().lease_tick().await.unwrap();
        s
    }

    pub fn daemon(&self) -> Arc<Daemon> {
        self.switch.daemon().expect("the daemon is running")
    }

    /// The public hostname, through the mock internet.
    pub async fn public(&self) -> super::App {
        use pdsswarm_device::provision::Net;
        super::App {
            http: reqwest::Client::new(),
            url: self.net.url_for(HOSTNAME).await.unwrap(),
        }
    }

    /// An access token for the password account, through the hostname.
    pub async fn session(&self) -> String {
        let (s, v) = self
            .public()
            .await
            .post(
                "/xrpc/com.atproto.server.createSession",
                &serde_json::json!({"identifier": self.w.did, "password": super::PASSWORD}),
                None,
            )
            .await;
        assert_eq!(s, 200, "{v}");
        v["accessJwt"].as_str().unwrap().to_string()
    }

    /// Create a post with `access`, through the hostname; the status.
    pub async fn post_with(&self, access: &str, rkey: &str) -> (u16, Value) {
        self.public()
            .await
            .post(
                "/xrpc/com.atproto.repo.createRecord",
                &serde_json::json!({"repo": self.w.did, "collection": super::POST, "rkey": rkey,
                    "record": {"$type": super::POST, "text": rkey,
                               "createdAt": "2026-12-23T00:00:00.000Z"}}),
                Some(access),
            )
            .await
    }

    /// Whether the record `rkey` exists, read through the hostname.
    pub async fn has_post(&self, rkey: &str) -> bool {
        let path = format!(
            "/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={rkey}",
            self.w.did,
            super::POST
        );
        self.public().await.get(&path, None).await.0 == 200
    }

    /// Whether the runtime of the current deployment holds a lease.
    pub async fn leased(&self) -> bool {
        let dep = self.deployment().unwrap();
        let d = self.deployer();
        !d.client(&dep.base_url, &dep.hostname)
            .identity()
            .await
            .unwrap()
            .needs_lease
    }
}

#[async_trait]
impl Following for Switcher {
    async fn driver(&self) -> Arc<LeaseDriver> {
        let hook = {
            let mut g = self.on_driver.lock().unwrap();
            match g.take() {
                Some((0, f)) => Some(f),
                Some((n, f)) => {
                    *g = Some((n - 1, f));
                    None
                }
                None => None,
            }
        };
        if let Some(f) = hook {
            f.await;
        }
        self.daemon().expect("the daemon is running").driver().await
    }
    async fn op_ctx(&self) -> Result<Ctx, String> {
        let hook = self.on_op_ctx.lock().unwrap().take();
        if let Some(f) = hook {
            f();
        }
        let every = self.on_every_op_ctx.lock().unwrap().clone();
        if let Some(f) = every {
            f();
        }
        self.daemon().expect("the daemon is running").op_ctx().await
    }
    async fn lease_tick(&self) -> Result<Tick, DriverError> {
        let d = self.daemon().expect("the daemon is running");
        Following::lease_tick(&*d).await
    }
    async fn runtime_target(&self) -> (String, String) {
        self.daemon()
            .expect("the daemon is running")
            .runtime_target()
            .await
    }
}

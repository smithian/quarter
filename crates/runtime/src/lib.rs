pub mod auth;
pub mod bucket;
pub mod config;
pub mod control;
pub mod error;
pub mod firehose;
pub mod holder;
pub mod identity;
pub mod keyslot;
pub mod oauth;
pub mod proxy;
pub mod push;
pub mod repo_state;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod wire;
pub mod writer;
pub mod xrpc;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::Router;
use pdsswarm_core::clock::Clock;
use pdsswarm_core::crypto::PublicKey;
use pdsswarm_core::devices::DeviceList;
use pdsswarm_core::lease::LeaseState;
use pdsswarm_core::tid::TidGenerator;
use rand_core::{OsRng, RngCore};
use tokio::sync::broadcast;

use crate::auth::{JtiCache, SessionKey};
use crate::bucket::{AnnouncedIdentity, Bucket, BucketError, LogEntryKind, ANNOUNCED_IDENTITY_KEY};
use crate::config::Config;
use crate::identity::{DidData, DidResolver, ResolveError};
use crate::keyslot::{HpkeIdentity, KeySlot};
use crate::repo_state::{BootError, RepoState};
use crate::writer::{Signing, WriteError, Writer};

/// Where the signed device list is kept.
pub const DEVICES_KEY: &str = "account/devices.json";

/// How often the runtime re-reads its DID document on its own.
pub const IDENTITY_POLL: Duration = Duration::from_secs(300);

/// What the runtime is built from, besides its config and bucket.
pub struct Deps {
    pub resolver: Arc<dyn DidResolver>,
    /// Resolves proxy targets (`did#service`).
    pub services: Arc<dyn proxy::ServiceResolver>,
    pub clock: Arc<dyn Clock>,
    pub snapshot_every: u64,
    /// Which hosts the proxy may connect to.
    pub proxy_targets: proxy::ProxyTargets,
    pub oauth: oauth::server::OAuthDeps,
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("resolving the DID: {0}")]
    Resolve(#[from] ResolveError),
    #[error(transparent)]
    Boot(#[from] BootError),
    #[error(transparent)]
    Bucket(#[from] BucketError),
    #[error("passkeys: {0}")]
    Passkeys(String),
}

pub struct AppState {
    pub cfg: Config,
    /// 16 random bytes, base32: per process, never derived from anything else.
    pub instance_id: String,
    /// The bucket's holder id: every lease this process holds names it.
    pub holder_id: String,
    pub hpke: HpkeIdentity,
    pub keyslot: Arc<KeySlot>,
    pub lease: Arc<Mutex<LeaseState>>,
    pub writer: Arc<Writer>,
    pub did_data: RwLock<DidData>,
    /// The verified device list, if one is registered.
    pub devices: RwLock<Option<DeviceList>>,
    pub resolver: Arc<dyn DidResolver>,
    pub services: Arc<dyn proxy::ServiceResolver>,
    /// The client for proxied requests: no redirects, bounded connect time.
    pub proxy_http: reqwest::Client,
    pub(crate) proxy_targets: proxy::ProxyTargets,
    pub clock: Arc<dyn Clock>,
    pub bucket: Bucket,
    pub session_key: SessionKey,
    /// Fresh record keys for `createRecord` without an `rkey`.
    pub rkeys: Mutex<TidGenerator>,
    pub(crate) device_jtis: JtiCache,
    pub(crate) service_jtis: JtiCache,
    pub(crate) last_refresh: Mutex<Option<u64>>,
    pub(crate) devices_update: tokio::sync::Mutex<()>,
    /// Held while a hydrate body is read and applied: one at a time.
    pub(crate) hydrate_slot: tokio::sync::Mutex<()>,
    pub(crate) account_update: tokio::sync::Mutex<()>,
    pub(crate) sessions_update: tokio::sync::Mutex<()>,
    /// Held while comparing, emitting and recording the announced identity.
    pub(crate) announce_update: tokio::sync::Mutex<()>,
    /// Permits for concurrent password verifies.
    pub login_verifies: tokio::sync::Semaphore,
    /// Permits for concurrent firehose subscribers (`config::MAX_FIREHOSE_SUBSCRIBERS`).
    pub firehose_subscribers: Arc<tokio::sync::Semaphore>,
    /// A1-R1: firehose subscribers per client address.
    pub firehose_ips: Arc<firehose::SubscriberSlots>,
    /// Decision 1: permits for device-authenticated firehose subscribers
    /// (`config::DEVICE_FIREHOSE_SLOTS`).
    pub firehose_devices: Arc<tokio::sync::Semaphore>,
    pub(crate) login_failures: xrpc::server::FailureLimiter,
    pub passkeys: oauth::passkey::Passkeys,
    pub oauth: oauth::server::OAuth,
    /// S4: the secrets generation this process has loaded.
    secrets_gen: AtomicU64,
    /// S4: when a token failure last triggered a generation check (µs).
    secrets_checked_at: AtomicU64,
    secrets_reload: tokio::sync::Mutex<()>,
}

/// S4: a token failure checks the secrets generation at most this often (µs).
pub const SECRETS_FAILURE_CHECK_MICROS: u64 = 5_000_000;

pub fn new_instance_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    data_encoding::BASE32_NOPAD.encode(&b).to_ascii_lowercase()
}

impl AppState {
    /// Resolve the DID, load the device list and boot the repo from the bucket. The
    /// process holds no key and no lease until a device grants one.
    pub async fn boot(
        cfg: Config,
        bucket: Bucket,
        deps: Deps,
    ) -> Result<Arc<AppState>, StartError> {
        let did_data = deps.resolver.resolve(&cfg.did).await?;
        let repo_key = PublicKey::from_did_key(&did_data.atproto_key)
            .map_err(|_| ResolveError::Malformed("verificationMethods.atproto".into()))?;
        let lease = Arc::new(Mutex::new(LeaseState::genesis(
            &cfg.did,
            did_data.rotation_keys.clone(),
            repo_key,
            cfg.lease_cfg,
        )));
        // Decision 5: a list older than the device's at deploy time is refused, the
        // bucket's at load included.
        lease
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .raise_list_floor(cfg.min_device_list_version.saturating_sub(1));
        let now = deps.clock.now_micros();
        // The stored list names the lease key: a list the lease state refuses (a bad
        // lease key) is ignored like one that does not verify.
        let devices = load_devices(&bucket, &cfg.did, &did_data.rotation_keys, now)
            .await?
            .filter(|l| {
                lease
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .set_device_list(l, now)
                    .is_ok()
            });

        // S4: the generation first, so these secrets are at least that new.
        let secrets_gen = bucket.secrets_generation().await?;
        let session_key = SessionKey::new(bucket.session_secret().await?);
        let oauth_secret = zeroize::Zeroizing::new(bucket.oauth_secret().await?);
        let passkeys = oauth::passkey::Passkeys::new(&cfg.hostname, &oauth_secret)
            .map_err(StartError::Passkeys)?;
        let oauth = oauth::server::OAuth::new(
            deps.oauth,
            bucket.clone(),
            deps.proxy_targets,
            &oauth_secret,
        );
        let boot_secs = deps.clock.now_micros() / 1_000_000;
        oauth.store.spawn_sweep(boot_secs);
        // S9: a failure here only means each session is read on first use.
        let _ = oauth.store.load_live(boot_secs).await;
        let rkeys = Mutex::new(TidGenerator::new(deps.clock.clone(), &mut OsRng));
        let instance_id = new_instance_id();
        let holder_id = holder::holder_id(&bucket).await?;
        let keyslot = Arc::new(KeySlot::new());
        let state = RepoState::boot(&bucket, &cfg.did).await?;
        let (tx, _) = broadcast::channel(1024);
        let writer = Arc::new(Writer::new(
            state,
            bucket.clone(),
            deps.clock.clone(),
            Signing {
                keyslot: keyslot.clone(),
                lease: lease.clone(),
                holder: holder_id.clone(),
            },
            tx,
            deps.snapshot_every,
        ));
        Ok(Arc::new(AppState {
            cfg,
            instance_id,
            holder_id,
            hpke: HpkeIdentity::generate(),

            keyslot,
            lease,
            writer,
            did_data: RwLock::new(did_data),
            devices: RwLock::new(devices),
            resolver: deps.resolver,
            services: deps.services,
            proxy_http: proxy::outbound_client(deps.proxy_targets)
                .connect_timeout(std::time::Duration::from_secs(10))
                .read_timeout(std::time::Duration::from_secs(60))
                .build()
                .expect("reqwest client"),
            proxy_targets: deps.proxy_targets,
            clock: deps.clock,
            bucket,
            session_key,
            rkeys,
            device_jtis: JtiCache::default(),
            service_jtis: JtiCache::default(),
            last_refresh: Mutex::new(None),
            devices_update: tokio::sync::Mutex::new(()),
            hydrate_slot: tokio::sync::Mutex::new(()),
            account_update: tokio::sync::Mutex::new(()),
            sessions_update: tokio::sync::Mutex::new(()),
            announce_update: tokio::sync::Mutex::new(()),
            login_verifies: tokio::sync::Semaphore::new(xrpc::server::LOGIN_VERIFIES),
            firehose_subscribers: Arc::new(tokio::sync::Semaphore::new(
                config::MAX_FIREHOSE_SUBSCRIBERS,
            )),
            firehose_ips: Arc::default(),
            firehose_devices: Arc::new(tokio::sync::Semaphore::new(config::DEVICE_FIREHOSE_SLOTS)),
            login_failures: xrpc::server::FailureLimiter::new(
                xrpc::server::LOGIN_FAILURES_PER_IP,
                xrpc::server::LOGIN_FAILURES_GLOBAL,
                xrpc::server::LOGIN_WINDOW,
            ),
            passkeys,
            oauth,
            secrets_gen: AtomicU64::new(secrets_gen),
            secrets_checked_at: AtomicU64::new(0),
            secrets_reload: tokio::sync::Mutex::new(()),
        }))
    }

    /// D4 at this process: replace both secrets in the bucket, record the new
    /// generation (after the secrets, S4), adopt them, and end every session.
    pub async fn reset_secrets(&self) -> Result<(), BucketError> {
        let _g = self.secrets_reload.lock().await;
        let (session, oauth) = self.bucket.replace_secrets().await?;
        let generation = self.bucket.bump_secrets_generation().await?;
        self.adopt_secrets(session, &oauth, generation);
        self.oauth.store.clear_all().await
    }

    /// S4: if another process reset the secrets, load them and forget this
    /// process's sessions and codes. True if they changed.
    pub async fn check_secrets(&self) -> Result<bool, BucketError> {
        let _g = self.secrets_reload.lock().await;
        let generation = self.bucket.secrets_generation().await?;
        if generation <= self.secrets_gen.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let session = self.bucket.session_secret().await?;
        let oauth = zeroize::Zeroizing::new(self.bucket.oauth_secret().await?);
        self.adopt_secrets(session, &oauth, generation);
        Ok(true)
    }

    /// S4: after a token failed its MAC, `check_secrets`, at most every 5 s. True if
    /// the secrets changed, so the token is worth verifying again.
    pub async fn check_secrets_after_failure(&self) -> bool {
        let now = self.clock.now_micros();
        let last = self.secrets_checked_at.load(Ordering::SeqCst);
        if last != 0 && now < last + SECRETS_FAILURE_CHECK_MICROS {
            return false;
        }
        if self
            .secrets_checked_at
            .compare_exchange(last, now.max(1), Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return false;
        }
        self.check_secrets().await.unwrap_or(false)
    }

    fn adopt_secrets(&self, session: [u8; 32], oauth: &[u8; 32], generation: u64) {
        self.session_key.reset(session);
        self.oauth.reset_keys(oauth);
        self.passkeys.reset(oauth);
        self.oauth.store.forget_in_memory();
        self.secrets_gen.store(generation, Ordering::SeqCst);
    }

    /// This server's own DID: `did:web:{hostname}`.
    pub fn service_did(&self) -> String {
        format!("did:web:{}", self.cfg.hostname)
    }

    pub fn did_data(&self) -> DidData {
        self.did_data
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn device_list(&self) -> Option<DeviceList> {
        self.devices
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// What an `#identity` for the adopted DID document announces.
    pub fn identity_to_announce(&self) -> AnnouncedIdentity {
        let d = self.did_data();
        AnnouncedIdentity {
            handle: d.handle,
            atproto_key: d.atproto_key,
            endpoint: d.pds_endpoint,
        }
    }

    /// S2: emit `#identity` if the adopted DID document differs from the identity this
    /// bucket last announced, then record it. An emit that fails records nothing, so the
    /// next call retries. Not hydrated: nothing to announce yet, `Ok(false)`. Returns
    /// whether it emitted. The background poll never calls this: only the
    /// `refresh-identity` request does, so two processes never race on the log.
    pub async fn announce_identity(&self) -> Result<bool, WriteError> {
        let _g = self.announce_update.lock().await;
        let want = self.identity_to_announce();
        let have: Option<AnnouncedIdentity> = self.bucket.get_json(ANNOUNCED_IDENTITY_KEY).await?;
        if have.as_ref() == Some(&want) {
            return Ok(false);
        }
        let event = LogEntryKind::Identity {
            did: self.cfg.did.clone(),
            handle: want.handle.clone(),
        };
        match self.writer.emit(event).await {
            Ok(_) => {}
            Err(WriteError::NotHydrated) => return Ok(false),
            Err(e) => return Err(e),
        }
        self.bucket.put_json(ANNOUNCED_IDENTITY_KEY, &want).await?;
        Ok(true)
    }

    /// Record `id` as announced, after an `#identity` for it was emitted elsewhere.
    pub(crate) async fn record_announced(&self, id: &AnnouncedIdentity) -> Result<(), BucketError> {
        let _g = self.announce_update.lock().await;
        self.bucket.put_json(ANNOUNCED_IDENTITY_KEY, id).await
    }

    /// Re-read the DID document and adopt it at once (design review N12). Adopts only:
    /// announcing is [`AppState::announce_identity`]'s.
    pub async fn refresh_identity(&self) -> Result<(), ResolveError> {
        let new = self.resolver.resolve(&self.cfg.did).await?;
        self.adopt_did_data(new)
    }

    /// Adopt PLC state: new rotation keys go to the lease state (which enters its
    /// recovered window if the primary changed) and re-check the device list; a new
    /// atproto key ends every lease signed for the old one and empties the key slot
    /// (spec § Provisioning, fast failover).
    pub fn adopt_did_data(&self, new: DidData) -> Result<(), ResolveError> {
        let new_key = PublicKey::from_did_key(&new.atproto_key)
            .map_err(|_| ResolveError::Malformed("verificationMethods.atproto".into()))?;
        let now = self.clock.now_micros();
        let mut lease = self.lease.lock().unwrap_or_else(|e| e.into_inner());
        let mut cur = self.did_data.write().unwrap_or_else(|e| e.into_inner());
        if new.rotation_keys != cur.rotation_keys {
            lease.set_rotation_keys(new.rotation_keys.clone(), now);
        }
        if new.atproto_key != cur.atproto_key {
            lease.rotate_repo_key(new_key, now);
            self.keyslot.clear();
        }
        let mut devices = self.devices.write().unwrap_or_else(|e| e.into_inner());
        if devices
            .as_ref()
            .is_some_and(|l| l.verify(&new.rotation_keys, now).is_err())
        {
            *devices = None;
        }
        *cur = new;
        Ok(())
    }

    /// S4: check the secrets generation every `cfg.secrets_check_micros`, for as
    /// long as the state lives.
    pub fn spawn_secrets_poll(self: &Arc<AppState>) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        let every = Duration::from_micros(self.cfg.secrets_check_micros.max(1));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.tick().await;
            loop {
                tick.tick().await;
                let Some(state) = weak.upgrade() else { return };
                // A failed check changes nothing; the next one retries.
                let _ = state.check_secrets().await;
            }
        })
    }

    /// Poll the DID document every [`IDENTITY_POLL`], for as long as the state lives.
    pub fn spawn_identity_poll(self: &Arc<AppState>) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(IDENTITY_POLL);
            tick.tick().await;
            loop {
                tick.tick().await;
                let Some(state) = weak.upgrade() else { return };
                // A failed poll changes nothing; the next one retries.
                let _ = state.refresh_identity().await;
            }
        })
    }
}

/// The stored device list, if it verifies against `rotation_keys` for `did`. A list
/// that does not (tampered, or signed by a former primary) is ignored.
pub async fn load_devices(
    bucket: &Bucket,
    did: &str,
    rotation_keys: &[String],
    now: u64,
) -> Result<Option<DeviceList>, BucketError> {
    let Some(v) = bucket.get_json::<serde_json::Value>(DEVICES_KEY).await? else {
        return Ok(None);
    };
    Ok(wire::from_json::<DeviceList>(&v)
        .ok()
        .filter(|l| l.body.did == did && l.verify(rotation_keys, now).is_ok()))
}

/// Resolves on SIGTERM (how platforms stop a machine) or Ctrl-C, to start a graceful
/// shutdown (MED-1). The SIGTERM handler is installed before this returns, so a
/// signal sent after the call is never missed.
pub fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    })
}

/// This runtime's version: what `/xrpc/_health` reports and what the device's runtime
/// image must name (0.2.0: the control write's upsert, A2-R7).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What [`VERSION_MARKER`] starts with.
pub const VERSION_MARKER_PREFIX: &str = "pdsswarm-runtime-version=";

/// The version as it stands in the binary, for `pdsswarm image build` to read rather
/// than take on trust (A6-R1): the prefix, the version, and a `;`. `_health` reports
/// from it, so the linker keeps it.
pub const VERSION_MARKER: &str =
    concat!("pdsswarm-runtime-version=", env!("CARGO_PKG_VERSION"), ";");

/// `GET /xrpc/_health`: the process is up and serving, as the reference PDS reports.
async fn health() -> axum::Json<serde_json::Value> {
    // Read from the whole marker at run time, so it is never folded away; sliced by
    // length, so the prefix is not a string of its own in the binary.
    let marker = std::hint::black_box(VERSION_MARKER);
    let version = marker
        .get(VERSION_MARKER_PREFIX.len()..marker.len().saturating_sub(1))
        .unwrap_or(VERSION);
    axum::Json(serde_json::json!({ "version": version }))
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/xrpc/_health", axum::routing::get(health))
        .merge(control::routes())
        .merge(oauth::account::routes())
        .merge(oauth::passkey::routes())
        .merge(oauth::server::routes())
        .merge(push::routes())
        .merge(proxy::routes())
        .merge(xrpc::routes())
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            state,
            xrpc::credentials::dpop_nonce,
        ))
        .layer(axum::middleware::from_fn(oauth::server::cors))
}

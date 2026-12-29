//! The daemon: owns the vault and the store, follows the runtime's firehose, sweeps
//! blobs every 6 h, pulls the account state every 15 min, ticks the lease driver every
//! 30 s, and answers the CLI on its socket (see [`crate::ipc`]).
//!
//! Commands (`{cmd, args}`):
//! - `status` → lease holder, expiry, `waiting_until`, queued and provisional counts,
//!   replica lag, halt reason, stale-state flag.
//! - `write` `{action: create|put|delete, collection, rkey?, record?}`.
//! - `passkey.enrol` `{name}` → `{url}`; `passkey.list`; `passkey.remove` `{id, lost}`.
//! - `account.pull`; `oauth.reset`.
//! - `rebuild` `{runtime, hostname}`: rebuild an empty runtime from this device and
//!   follow it from then on.
//! - `resync` `{accept_runtime: true}`: take the runtime's repo over a halted replica.
//! - `identity.show`; `identity.set_handle` `{handle}`; `identity.rotate_repo_key`
//!   `{failover?}` (plan 4a, Task 9). They need a directory (`plc`). The daemon has no
//!   terminal (decided 2026-12-22): for a directory that is not loopback the operation
//!   is signed and journalled, and the answer is `{needs_confirmation: {op, cid, typed,
//!   directory}}`; nothing is held or sent. The CLI confirms on its own terminal and
//!   sends `identity.confirm` `{cid}`, which the journal keeps, and the operation runs.
//! - `identity.resume`: finish or re-ask for the journalled operation;
//!   `identity.abort`: drop it if it was never sent (a rotation's hold is lifted and the
//!   old key granted again). No command lifts an overridden recovery's halt: the
//!   recovery watch does, once the directory names this device again.
//!
//! At start it finishes an identity operation a crash interrupted, if it was confirmed;
//! while one holds grants, each lease tick retries it (see `retry_identity`).
//!
//! With a directory configured (`plc`), it watches a recovery this device made every
//! 5 min until it is final (plan 4a, Task 7); `status` shows `recovery_final_at` until
//! then, and `recovery_overridden_by` if a higher key overrode it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pdsswarm_core::clock::Clock;
use pdsswarm_core::dagcbor::atjson_to_ipld;
use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_core::repo::WriteOp;
use pdsswarm_core::tid::Tid;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{watch, RwLock};
use tokio::task::JoinHandle;

use crate::attach::{self, DidInfo};
use crate::client::RuntimeClient;
use crate::commands::done_json;
use crate::identity::{self, Ctx, RecoveryWatch, SystemTxt, TxtLookup, RECOVERY_OVERRIDDEN};
use crate::ipc::{self, Handler};
use crate::lease_driver::{DriverError, LeaseDriver, Tick, WriteOutcome};
use crate::lock::VaultLock;
use crate::plc::{Gate, PlcClient};
use crate::replica::Replica;
use crate::store::{Deployment, IdentityState, Store};
use crate::vault::{HardwareKeys, SecretStore, Vault};

pub const CONFIG_FILE: &str = "config.toml";

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error(transparent)]
    Vault(#[from] crate::vault::VaultError),
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    #[error(transparent)]
    Driver(#[from] DriverError),
    #[error(transparent)]
    Ipc(#[from] ipc::IpcError),
    #[error(transparent)]
    Lock(#[from] crate::lock::LockError),
    #[error("config: {0}")]
    Config(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

fn default_device_id() -> String {
    "mac".into()
}

/// `{dir}/config.toml`, written by `attach` (and `rebuild`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub did: String,
    /// The DID's keys as `attach` found them: they seed the store's identity state
    /// once, and are not read after that (identity operations update the store).
    #[serde(default)]
    pub rotation_keys: Vec<String>,
    #[serde(default)]
    pub atproto_key: String,
    /// Where the runtime listens, e.g. `https://pds.example.com`.
    pub runtime: String,
    /// The hostname the runtime serves.
    pub hostname: String,
    #[serde(default = "default_device_id")]
    pub device_id: String,
    /// The Mac never sleeps: 15 min leases instead of 24 h. Not for a laptop.
    #[serde(default)]
    pub always_on: bool,
    /// The PLC directory's base URL: the follower checks `#identity` in it, the
    /// recovery watch reads it, and identity commands submit to it (through the gate).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plc: Option<String>,
    /// The cloud providers the device deploys runtimes to (plan 4b).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<crate::provision::ProviderConfig>,
}

impl Config {
    pub fn did_info(&self) -> DidInfo {
        DidInfo {
            did: self.did.clone(),
            rotation_keys: self.rotation_keys.clone(),
            atproto_key: self.atproto_key.clone(),
        }
    }

    pub fn lease(&self) -> LeaseConfig {
        if self.always_on {
            LeaseConfig::with_renewer()
        } else {
            LeaseConfig::default()
        }
    }

    pub fn load(dir: &Path) -> Result<Config, DaemonError> {
        let text = std::fs::read_to_string(dir.join(CONFIG_FILE))?;
        toml::from_str(&text).map_err(|e| DaemonError::Config(e.to_string()))
    }

    /// Replace the file whole: written aside, synced, renamed.
    pub fn save(&self, dir: &Path) -> Result<(), DaemonError> {
        use std::io::Write;
        let text = toml::to_string(self).map_err(|e| DaemonError::Config(e.to_string()))?;
        let tmp = dir.join(format!("{CONFIG_FILE}.tmp"));
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, dir.join(CONFIG_FILE))?;
        Ok(())
    }
}

/// A runtime URL the device may send its sealed repo key to: https, or http to a
/// loopback host (tests and local development).
pub fn check_runtime_url(url: &str) -> Result<(), String> {
    let refuse = || format!("runtime URL {url}: must be https (http only to a loopback host)");
    let u = reqwest::Url::parse(url).map_err(|e| format!("{}: {e}", refuse()))?;
    match u.scheme() {
        "https" if u.host().is_some() => Ok(()),
        "http" if is_loopback(&u) => Ok(()),
        _ => Err(refuse()),
    }
}

/// Whether `u`'s host is `localhost` or a loopback address.
pub fn is_loopback(u: &reqwest::Url) -> bool {
    u.host_str().is_some_and(|h| {
        h == "localhost"
            || h.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|a| a.is_loopback())
    })
}

/// A handle in the one spelling DNS names use: lowercase, no trailing dot (a stored
/// handle may carry either, from a DID made elsewhere), so two spellings of one handle
/// are never taken for two (A3-R8).
fn handle_key(h: &str) -> String {
    identity::normalise_handle(h)
        .unwrap_or_else(|_| h.trim().trim_end_matches('.').to_ascii_lowercase())
}

/// How often the background work runs.
#[derive(Clone, Copy, Debug)]
pub struct Intervals {
    pub lease_tick: Duration,
    pub account_pull: Duration,
    pub blob_sweep: Duration,
    pub recovery_watch: Duration,
}

impl Default for Intervals {
    fn default() -> Self {
        Intervals {
            lease_tick: Duration::from_secs(30),
            account_pull: Duration::from_secs(15 * 60),
            blob_sweep: Duration::from_secs(6 * 60 * 60),
            recovery_watch: Duration::from_secs(5 * 60),
        }
    }
}

/// Everything bound to one runtime.
struct Parts {
    client: Arc<RuntimeClient>,
    replica: Arc<Replica>,
    driver: Arc<LeaseDriver>,
}

/// What the follower should be doing: running (a new generation restarts it) or
/// stopped while the daemon changes what it follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Follow {
    Run(u64),
    Paused,
}

pub struct Daemon {
    vault: Arc<Vault>,
    store: Arc<Mutex<Store>>,
    clock: Arc<dyn Clock>,
    dir: PathBuf,
    config: Mutex<Config>,
    /// Commands and ticks hold it to read; `rebuild` holds it to write.
    parts: RwLock<Arc<Parts>>,
    follow: watch::Sender<Follow>,
    /// A deployment (a failover or a move) has the follower paused while it rebuilds:
    /// no restart but its own resume or switch lifts the pause (A2-R8).
    follow_held: AtomicBool,
    /// Held by `resync` across its check of `follow_held` and its adoption; a
    /// deployment's pause waits on it, so no adoption is under way once it returns.
    resync_lock: tokio::sync::Mutex<()>,
    /// Held by every identity command and `identity.resume`, across the operation and
    /// the `_atproto` cleanup after it, so a cleanup never acts on what another command
    /// has changed meanwhile (A3-R9). Taken before the store's identity lock, never
    /// while holding it: a deployment, which holds that lock, ticks the lease through
    /// [`Following::lease_tick`], which retries no identity operation (A3-R13).
    handle_dns: tokio::sync::Mutex<()>,
    shutdown: watch::Sender<bool>,
    intervals: Intervals,
    /// Treat the directory as public even if it is loopback (tests of the confirmation).
    strict_directory: std::sync::atomic::AtomicBool,
    /// Handle checks; the system resolver unless set.
    txt: Mutex<Option<Arc<dyn TxtLookup>>>,
    /// Retries of a journalled operation that holds grants.
    retry: Mutex<Retry>,
    /// Automatic failover, once providers are configured.
    auto: Mutex<Option<Arc<crate::provision::auto::Auto>>>,
    /// Why the configured providers could not be used at open (an old saved image, a
    /// missing keychain item): what the provider commands answer with (B2, choice A).
    providers_error: Mutex<Option<String>>,
    /// The saved runtime reported a version older than [`MIN_RUNTIME_VERSION`] at start:
    /// it keeps running, and status warns until a switch or rebuild replaces it (B2).
    ///
    /// [`MIN_RUNTIME_VERSION`]: crate::provision::image::MIN_RUNTIME_VERSION
    runtime_version_warning: Mutex<Option<String>>,
    /// The vault's lock, from [`Daemon::open`]: one process per vault (HIGH-9).
    vault_lock: Mutex<Option<VaultLock>>,
    /// The running follower task and its stop signal.
    follower_task: tokio::sync::Mutex<Option<(watch::Sender<bool>, JoinHandle<()>)>>,
}

/// How often the daemon retries a journalled identity operation that holds grants
/// (a release that failed, a follower behind): at every tick for the first
/// [`FREE_RETRIES`] failures, then at most every [`RETRY_EVERY`].
#[derive(Default)]
struct Retry {
    failures: u32,
    /// Device time before which nothing is retried, unix micros.
    next_at: u64,
    /// The unconfirmed operation already reported, by CID.
    told: Option<String>,
}

pub const FREE_RETRIES: u32 = 3;
pub const RETRY_EVERY: Duration = Duration::from_secs(60);

/// What clears an operation waiting for a confirmation.
const CONFIRM_HINT: &str = "run `pdsswarm identity confirm` to confirm and finish it, or \
                            `pdsswarm identity abort` to drop it";

impl Daemon {
    /// Take the vault's lock, then open the vault (reading the keychain once, N1), the
    /// store and the config in `dir`. Another process holding the vault (a daemon on
    /// another socket, or a command that opened it) is an error naming it, before any
    /// lease driver exists.
    pub fn open(
        dir: &Path,
        secrets: Arc<dyn SecretStore>,
        hw: Arc<dyn HardwareKeys>,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Daemon>, DaemonError> {
        let lock = VaultLock::acquire(dir, crate::lock::DAEMON)?;
        let vault = Arc::new(Vault::open(dir, secrets.clone(), hw)?);
        let store = Arc::new(Mutex::new(Store::open(dir)?));
        let config = Config::load(dir)?;
        let daemon = Daemon::new(
            vault.clone(),
            store.clone(),
            clock.clone(),
            dir,
            config.clone(),
            Intervals::default(),
        )?;
        *daemon.vault_lock.lock().unwrap_or_else(|e| e.into_inner()) = Some(lock);
        if let Some(pc) = &config.provider {
            use crate::provision::auto::{Auto, InstantAwake};
            let endpoints = crate::provision::Endpoints::real();
            match crate::provision::steps::Deployer::from_config(
                dir, &config, vault, store, clock, &*secrets, &endpoints,
            ) {
                Ok(d) => daemon.set_auto(Some(Arc::new(Auto::new(
                    d,
                    pc.clone(),
                    Arc::new(InstantAwake::default()),
                )))),
                Err(e) => {
                    let e = format!("providers are configured but unusable: {e}");
                    eprintln!("pdsswarm: {e}");
                    *daemon
                        .providers_error
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(e);
                }
            }
        }
        Ok(daemon)
    }

    pub fn new(
        vault: Arc<Vault>,
        store: Arc<Mutex<Store>>,
        clock: Arc<dyn Clock>,
        dir: &Path,
        config: Config,
        intervals: Intervals,
    ) -> Result<Arc<Daemon>, DaemonError> {
        let info = seed_identity(&store, &config)?;
        let target = following(&store, &config)?;
        let parts = make_parts(&vault, &store, &clock, &target, &info, None)?;
        Ok(Arc::new(Daemon {
            vault,
            store,
            clock,
            dir: dir.to_path_buf(),
            config: Mutex::new(config),
            parts: RwLock::new(Arc::new(parts)),
            follow: watch::Sender::new(Follow::Run(0)),
            follow_held: AtomicBool::new(false),
            resync_lock: tokio::sync::Mutex::new(()),
            handle_dns: tokio::sync::Mutex::new(()),
            shutdown: watch::Sender::new(false),
            intervals,
            strict_directory: Default::default(),
            txt: Mutex::new(None),
            retry: Mutex::new(Retry::default()),
            auto: Mutex::new(None),
            providers_error: Mutex::new(None),
            runtime_version_warning: Mutex::new(None),
            vault_lock: Mutex::new(None),
            follower_task: Default::default(),
        }))
    }

    /// Ask for a confirmation even on a loopback directory: only stricter; tests drive
    /// the CLI's confirmation through it.
    pub fn treat_directory_as_public(&self) {
        self.strict_directory
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn set_txt(&self, txt: Arc<dyn TxtLookup>) {
        *self.txt.lock().unwrap_or_else(|e| e.into_inner()) = Some(txt);
    }

    /// The context for an identity operation on `parts`' runtime: no terminal.
    fn identity_ctx(&self, parts: &Parts) -> Result<Ctx, String> {
        let url = self
            .config()
            .plc
            .ok_or("no PLC directory is configured (`plc` in config.toml)")?;
        let mut plc = crate::commands::directory(&url)?;
        if self
            .strict_directory
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            plc = plc.strict();
        }
        let txt = match self.txt.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            Some(t) => t,
            None => Arc::new(SystemTxt::new()?),
        };
        Ok(Ctx {
            store: self.store.clone(),
            vault: self.vault.clone(),
            plc,
            runtime: Some(parts.client.clone()),
            tty: None,
            txt,
            clock: self.clock.clone(),
            lease: Some(parts.driver.clone()),
            password_hash: None,
        })
    }

    /// Whether identity operations go to a loopback directory (no confirmation).
    fn directory_is_loopback(&self) -> bool {
        let strict = self
            .strict_directory
            .load(std::sync::atomic::Ordering::SeqCst);
        !strict
            && self
                .config()
                .plc
                .and_then(|u| reqwest::Url::parse(&u).ok())
                .is_some_and(|u| is_loopback(&u))
    }

    /// The tick found grants held: resume the journalled operation that holds them
    /// (review R2), under the identity lock like any command. Only one past `Signed`,
    /// or confirmed (its CID journalled), or for a loopback directory: one never
    /// confirmed is reported, not retried. Backs off after [`FREE_RETRIES`] failures.
    async fn retry_identity(&self) {
        let lock = || self.retry.lock().unwrap_or_else(|e| e.into_inner());
        let journal = self
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .journal();
        let Ok(Some(_)) = journal else {
            *lock() = Retry::default();
            return;
        };
        if !self.directory_is_loopback() {
            if let Ok(Some(ask)) = identity::pending_confirmation(&self.store) {
                let cid = ask["cid"].as_str().unwrap_or_default().to_string();
                let mut r = lock();
                if r.told.as_deref() != Some(cid.as_str()) {
                    eprintln!(
                        "pdsswarm: an identity operation ({}) waits for a confirmation and \
                         holds grants: {CONFIRM_HINT}",
                        ask["kind"]
                    );
                    r.told = Some(cid);
                }
                return;
            }
        }
        let now = self.clock.now_micros();
        if now < lock().next_at {
            return;
        }
        match self.resume_identity().await {
            // Not the daemon's to finish (a hostname move's endpoint operation).
            Ok(v) if v.get("pending").is_some() => {}
            Ok(v) => {
                eprintln!("pdsswarm: finished the identity operation that held grants: {v}");
                *lock() = Retry::default();
            }
            Err(e) => {
                let mut r = lock();
                r.failures += 1;
                if r.failures >= FREE_RETRIES {
                    r.next_at = now + RETRY_EVERY.as_micros() as u64;
                }
                eprintln!("pdsswarm: the identity operation that holds grants: {e}; retrying");
            }
        }
    }

    /// Finish the journalled identity operation, if there is one: `{pending: null}`
    /// when there is none, `{needs_confirmation}` while it waits for the CLI.
    pub async fn resume_identity(&self) -> Result<Value, String> {
        let pending = self
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .journal()
            .map_err(|e| e.to_string())?;
        if pending.is_none() {
            return Ok(json!({"pending": null}));
        }
        // A hostname move's endpoint operation is sent by the move, at its stage 5, once
        // the new runtime serves: sent from here it could name a hostname nothing
        // serves yet, and the move could no longer be aborted.
        if self.endpoint_owned_by_move()? {
            return Ok(json!({"pending": {
                "kind": crate::store::IdentityKind::Endpoint,
                "owner": "a hostname move: `pdsswarm move-hostname H` sends it, \
                          `pdsswarm move-hostname --abort` drops it",
            }}));
        }
        let _dns = self.handle_dns.lock().await;
        let in_play = self.handles_in_play(None);
        let r = {
            let parts = self.parts.read().await;
            let ctx = self.identity_ctx(&parts)?;
            self.resumed(identity::resume(&ctx).await)
        };
        self.prune_handle_txts(in_play).await;
        drop(_dns);
        self.stop_following_if_tombstoned().await;
        r
    }

    /// A resume's answer: a journal another resume cleared meanwhile (the daemon's
    /// start, the lease ticker, a CLI call) is `{pending: null}` (MED-7c).
    fn resumed(
        &self,
        r: Result<Option<identity::Done>, identity::IdentityError>,
    ) -> Result<Value, String> {
        match r {
            Ok(None) => Ok(json!({"pending": null})),
            Ok(Some(done)) => self.identity_outcome(Ok(done)),
            Err(e) => self.identity_outcome(Err(e)),
        }
    }

    /// An identity operation's answer to the CLI: done, or the confirmation it waits
    /// for.
    fn identity_outcome(
        &self,
        r: Result<identity::Done, identity::IdentityError>,
    ) -> Result<Value, String> {
        match r {
            Ok(done) => Ok(done_json(&done)),
            Err(e @ identity::IdentityError::NeedsConfirmation { .. }) => {
                match identity::pending_confirmation(&self.store).map_err(|e| e.to_string())? {
                    Some(ask) => Ok(json!({"needs_confirmation": ask})),
                    None => Err(e.to_string()),
                }
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn identity_command(&self, cmd: &str, args: &Value) -> Result<Value, String> {
        let _dns = self.handle_dns.lock().await;
        // A handle change that could not start is refused before any record is
        // touched, and nothing is pruned after it (A3-R3, A3-R8).
        if cmd == "identity.set_handle" {
            let parts = self.parts.read().await;
            let ctx = self.identity_ctx(&parts)?;
            if let Err(e) = identity::may_start(&ctx) {
                return self.identity_outcome(Err(e));
            }
        }
        // Only a handle change takes a handle: another command's stray `handle` argument
        // steers no cleanup (A6-5).
        let asked = (cmd == "identity.set_handle")
            .then(|| args["handle"].as_str())
            .flatten();
        let in_play = self.handles_in_play(asked);
        let r = self.run_identity_command(cmd, args).await;
        self.prune_handle_txts(in_play).await;
        drop(_dns);
        self.stop_following_if_tombstoned().await;
        // An abort lifted a rotation hold: the old key is granted again at once. Run
        // outside the lock, as a tick may retry an operation through `resume_identity`.
        if cmd == "identity.abort" && r.is_ok() {
            let _ = self.lease_tick().await;
        }
        r
    }

    async fn run_identity_command(&self, cmd: &str, args: &Value) -> Result<Value, String> {
        let parts = self.parts.read().await;
        let ctx = self.identity_ctx(&parts)?;
        let r = match cmd {
            "identity.set_handle" => {
                let handle = args["handle"]
                    .as_str()
                    .ok_or("identity.set_handle: `handle` is required")?;
                let mut ctx = ctx;
                if let Some(txt) = self.handle_txt(&ctx, handle).await? {
                    ctx.txt = txt;
                }
                identity::set_handle(&ctx, handle).await
            }
            "identity.rotate_repo_key" => {
                let failover = args["failover"].as_bool().unwrap_or(false);
                identity::rotate_repo_key(&ctx, failover).await
            }
            "identity.tombstone" => {
                // Without the DID typed back: what the CLI must show and have typed,
                // and nothing signed. With it, identity::tombstone checks it against
                // the account's DID itself, so no caller can skip the check.
                let Some(did) = args["did"].as_str() else {
                    let ask = identity::tombstone_ask(&ctx)
                        .await
                        .map_err(|e| e.to_string())?;
                    return Ok(json!({"needs_did": ask}));
                };
                identity::tombstone(&ctx, did).await
            }
            "identity.confirm" => {
                let cid = args["cid"]
                    .as_str()
                    .ok_or("identity.confirm: `cid` is required")?;
                identity::record_confirmation(&self.store, cid).map_err(|e| e.to_string())?;
                // A hostname move's endpoint operation is sent by the move, which the CLI
                // asks again once this answers (R2S1).
                if self.endpoint_owned_by_move()? {
                    return Ok(json!({"confirmed": true}));
                }
                return self.resumed(identity::resume(&ctx).await);
            }
            "identity.abort" => {
                // A hostname move's endpoint operation belongs to the move: dropped, the
                // move would have to sign it again (B1).
                if self.endpoint_owned_by_move()? {
                    return Err(format!(
                        "the pending endpoint operation belongs to a hostname move: run \
                         `pdsswarm move-hostname H` again to finish it, or `{}` to drop the \
                         move",
                        crate::provision::move_hostname::ABORT_COMMAND
                    ));
                }
                identity::abort(&ctx).await.map_err(|e| e.to_string())?;
                return Ok(json!({"aborted": true}));
            }
            c => return Err(format!("unknown identity command {c}")),
        };
        self.identity_outcome(r)
    }

    /// Whether the pending identity operation is an endpoint operation a deployment
    /// journal (a hostname move) owns.
    fn endpoint_owned_by_move(&self) -> Result<bool, String> {
        let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let endpoint = s
            .journal()
            .map_err(|e| e.to_string())?
            .is_some_and(|j| j.kind == crate::store::IdentityKind::Endpoint);
        Ok(endpoint && s.deploy_journal().map_err(|e| e.to_string())?.is_some())
    }

    fn identity_show(&self) -> Result<Value, String> {
        let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let e = |e: crate::store::StoreError| e.to_string();
        let journal = s.journal().map_err(e)?;
        Ok(json!({
            "identity": s.identity_state().map_err(e)?,
            "pending": journal.map(|j| json!({"kind": j.kind, "stage": j.stage})),
            "recovery": s.recovery_record().map_err(e)?,
            "plc": self.config().plc,
        }))
    }

    /// The DID's keys, as the store's identity state has them.
    fn did_info(&self) -> Result<DidInfo, String> {
        let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        match s.identity_state().map_err(|e| e.to_string())? {
            Some(id) => Ok(DidInfo {
                did: id.did,
                rotation_keys: id.rotation_keys,
                atproto_key: id.atproto_key,
            }),
            None => Err("the store has no identity state".into()),
        }
    }

    fn config(&self) -> Config {
        self.config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Ask the saved runtime its version once: one older than [`MIN_RUNTIME_VERSION`]
    /// (or naming none) is a warning on stderr and in status, never a refusal: the
    /// daemon keeps leasing and following it, and a failover deploys a current image.
    /// An unreachable runtime is no warning; the lease tick reports it.
    ///
    /// [`MIN_RUNTIME_VERSION`]: crate::provision::image::MIN_RUNTIME_VERSION
    pub async fn check_saved_runtime(&self) {
        use crate::provision::image::{version_at_least, MIN_RUNTIME_VERSION};
        if self.runtime_gone() {
            return;
        }
        let parts = self.parts.read().await.clone();
        let Ok(have) = parts.client.version().await else {
            return;
        };
        if have
            .as_deref()
            .is_some_and(|v| version_at_least(v, MIN_RUNTIME_VERSION))
        {
            return;
        }
        let w = format!(
            "the saved runtime at {} reports version {}, older than {MIN_RUNTIME_VERSION}: \
             it keeps running, but a failover (`pdsswarm failover`) onto a current image \
             is advised",
            parts.client.hostname,
            have.as_deref().unwrap_or("(none)"),
        );
        // A switch or rebuild meanwhile replaced the runtime asked, or a teardown or
        // tombstone meanwhile ended the runtime: not its warning (B2-R2).
        let current = self.parts.read().await;
        if Arc::ptr_eq(&current, &parts) && !self.runtime_gone() {
            eprintln!("pdsswarm: warning: {w}");
            *self
                .runtime_version_warning
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(w);
        }
    }

    fn clear_runtime_version_warning(&self) {
        *self
            .runtime_version_warning
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Start the follower and the periodic work.
    pub fn start(self: &Arc<Self>) -> Vec<JoinHandle<()>> {
        let mut tasks = vec![tokio::spawn(self.clone().follower())];
        let d = self.clone();
        tasks.push(tokio::spawn(async move { d.check_saved_runtime().await }));
        let d = self.clone();
        tasks.push(tokio::spawn(async move {
            match d.resume_identity().await {
                Ok(v) if v.get("pending").is_some() => {}
                Ok(v) if v.get("needs_confirmation").is_some() => eprintln!(
                    "pdsswarm: an identity operation waits for a confirmation: {CONFIRM_HINT}"
                ),
                Ok(done) => {
                    eprintln!("pdsswarm: finished an interrupted identity operation: {done}")
                }
                Err(e) => eprintln!("pdsswarm: an interrupted identity operation: {e}"),
            }
            // Deployment journals after identity ones: a deployment's nested identity
            // operation is its own to finish.
            match d.resume_deployment().await {
                Ok(None) => {}
                Ok(Some(v)) => eprintln!("pdsswarm: an interrupted deployment operation: {v}"),
                Err(e) => eprintln!("pdsswarm: an interrupted deployment operation: {e}"),
            }
        }));
        let every =
            |period: Duration, job: fn(Arc<Daemon>) -> futures::future::BoxFuture<'static, ()>| {
                let d = self.clone();
                tokio::spawn(async move {
                    let mut shutdown = d.shutdown.subscribe();
                    let mut timer = tokio::time::interval(period);
                    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        tokio::select! {
                            _ = shutdown.changed() => return,
                            _ = timer.tick() => {}
                        }
                        if *shutdown.borrow() {
                            return;
                        }
                        // A job that panics is logged; the timer keeps going (MED-7c).
                        if let Err(e) = tokio::spawn(job(d.clone())).await {
                            eprintln!("pdsswarm: a periodic job failed: {e}");
                        }
                    }
                })
            };
        // The runtime jobs (lease, account state, blobs) idle while the deployment is
        // torn down: they would only call a destroyed app (MED-11).
        tasks.push(every(self.intervals.lease_tick, |d| {
            Box::pin(async move {
                if d.idle() {
                    return;
                }
                let _ = d.lease_tick().await;
            })
        }));
        tasks.push(every(self.intervals.account_pull, |d| {
            Box::pin(async move {
                if d.idle() {
                    return;
                }
                let replica = d.parts.read().await.replica.clone();
                replica.pull_account_state().await;
            })
        }));
        tasks.push(every(self.intervals.recovery_watch, |d| {
            Box::pin(async move {
                d.watch_recovery().await;
            })
        }));
        tasks.push(every(crate::provision::auto::PROBE_EVERY, |d| {
            Box::pin(async move {
                // Nothing to fail over or drill for a DID this device ended.
                if matches!(d.tombstoned(), Ok(Some(_))) {
                    return;
                }
                if let Some(auto) = d.auto() {
                    d.auto_failover_check().await;
                    auto.maybe_drill().await;
                }
            })
        }));
        tasks.push(every(self.intervals.blob_sweep, |d| {
            Box::pin(async move {
                if d.idle() {
                    return;
                }
                let replica = d.parts.read().await.replica.clone();
                if let Err(e) = replica.sweep_blobs().await {
                    eprintln!("pdsswarm: blob sweep failed: {e}");
                }
            })
        }));
        tasks
    }

    /// One read of the audit log for a recovery this device made, if any is unfinished
    /// and a directory is configured. An override is reported; the watch itself halts
    /// the follower and holds grants.
    pub async fn watch_recovery(&self) {
        let Some(url) = self.config().plc else {
            return;
        };
        let plc = match reqwest::Url::parse(&url)
            .map_err(|e| e.to_string())
            .and_then(|u| PlcClient::new(u, Gate::ReadOnly).map_err(|e| e.to_string()))
        {
            Ok(p) => p,
            Err(e) => {
                eprintln!("pdsswarm: recovery watch: directory {url}: {e}");
                return;
            }
        };
        match identity::watch_recovery(&self.store, &self.vault, &plc, self.clock.now_micros())
            .await
        {
            Ok(RecoveryWatch::Overridden { by }) => {
                eprintln!("pdsswarm: ALERT: {RECOVERY_OVERRIDDEN} {by}; grants are held")
            }
            Ok(RecoveryWatch::Restored { by }) => {
                eprintln!(
                    "pdsswarm: the directory names this device again after {RECOVERY_OVERRIDDEN} \
                     {by}: following and granting again"
                );
                self.restart_follower();
            }
            Ok(_) => {}
            Err(e) => eprintln!("pdsswarm: recovery watch: {e}"),
        }
    }

    /// Stop the follower, the periodic work and the socket.
    pub fn shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// One lease-driver tick, as the 30 s timer runs it; logged, and returned.
    /// Grants held by a journalled identity operation: it is retried (see
    /// [`Self::retry_identity`]).
    pub async fn lease_tick(&self) -> Result<Tick, DriverError> {
        let tick = self.tick_once().await;
        if let Ok(Tick::GrantsHeld(_)) = &tick {
            self.retry_identity().await;
        }
        tick
    }

    async fn tick_once(&self) -> Result<Tick, DriverError> {
        let parts = self.parts.read().await;
        let tick = parts.driver.tick().await;
        match &tick {
            Ok(Tick::Halted(reason)) => {
                eprintln!("pdsswarm: lease driver waits on a halted replica: {reason}")
            }
            Ok(Tick::WrongRuntime) => {
                eprintln!("pdsswarm: the runtime answers for another account")
            }
            Ok(_) => {}
            Err(e) => eprintln!("pdsswarm: lease tick failed: {e}"),
        }
        tick
    }

    /// Run the replica follower; restart it when told to, and leave it stopped after it
    /// halts until then.
    async fn follower(self: Arc<Self>) {
        let mut ctl = self.follow.subscribe();
        let mut shutdown = self.shutdown.subscribe();
        loop {
            if *shutdown.borrow() {
                return;
            }
            let state = *ctl.borrow_and_update();
            // Torn down: nothing to follow until a deployment replaces it (its switch
            // restarts the follower).
            if matches!(state, Follow::Run(_)) && !self.idle() {
                let replica = self.parts.read().await.replica.clone();
                let mut slot = self.follower_task.lock().await;
                // Any change sent meanwhile wins: a pause, or a pause, a swap of the
                // parts and a restart, after which `replica` is the old one (A2-R3).
                // Nothing starts; the loop reads the state again.
                if !ctl.has_changed().unwrap_or(true) && slot.is_none() {
                    let (stop, rx) = watch::channel(false);
                    let task = tokio::spawn(async move {
                        if let Err(e) = replica.run(rx).await {
                            eprintln!("pdsswarm: replica follower stopped: {e}");
                        }
                    });
                    *slot = Some((stop, task));
                }
            }
            let done = tokio::select! {
                c = ctl.changed() => c.is_err(),
                _ = shutdown.changed() => true,
            };
            self.stop_follower_task().await;
            if done {
                return;
            }
        }
    }

    /// Stop the running follower task, if any, and wait until it has returned.
    async fn stop_follower_task(&self) {
        let mut slot = self.follower_task.lock().await;
        if let Some((stop, task)) = slot.take() {
            let _ = stop.send(true);
            let _ = task.await;
        }
    }

    /// Pause the follower and wait until the old one has exited: what `rebuild` and
    /// `switch` do before they change what the replica follows (HIGH-11).
    async fn pause_follower(&self) {
        self.follow.send_replace(Follow::Paused);
        self.stop_follower_task().await;
    }

    /// Start the follower again (a new generation if it runs), unless a deployment
    /// holds it paused. The hold is read under the watch's lock, which the deployment's
    /// pause sends through after setting it, so no restart slips past it (A2-R8).
    fn restart_follower(&self) {
        self.follow.send_if_modified(|f| {
            if self.follow_held.load(Ordering::SeqCst) {
                return false;
            }
            *f = match *f {
                Follow::Run(g) => Follow::Run(g + 1),
                Follow::Paused => Follow::Run(0),
            };
            true
        });
    }

    async fn dispatch(&self, cmd: &str, args: Value) -> Result<Value, String> {
        let s = |v: &Value, k: &str| -> Result<String, String> {
            v[k].as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("{cmd}: `{k}` is required"))
        };
        match cmd {
            "status" => self.status().await,
            "write" => self.write(args).await,
            "passkey.enrol" => {
                let parts = self.parts.read().await;
                let url = parts
                    .client
                    .passkey_enrol(&s(&args, "name")?)
                    .await
                    .map_err(|e| e.to_string())?;
                // The CLI opens it: only an https link on the runtime's own host.
                let url = crate::ipc::check_enrol_link(&url, &parts.client.hostname)?;
                Ok(json!({"url": url.as_str()}))
            }
            "passkey.list" => {
                let parts = self.parts.read().await;
                parts.client.passkeys().await.map_err(|e| e.to_string())
            }
            "passkey.remove" => {
                let parts = self.parts.read().await;
                let lost = args["lost"].as_bool().unwrap_or(false);
                let v = parts
                    .client
                    .delete_passkey(&s(&args, "id")?, lost)
                    .await
                    .map_err(|e| e.to_string())?;
                parts
                    .replica
                    .try_pull_account_state()
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(v)
            }
            "account.pull" => {
                let parts = self.parts.read().await;
                parts
                    .replica
                    .try_pull_account_state()
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!({}))
            }
            "oauth.reset" => {
                let parts = self.parts.read().await;
                parts
                    .client
                    .oauth_reset()
                    .await
                    .map_err(|e| e.to_string())?;
                parts
                    .replica
                    .try_pull_account_state()
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!({}))
            }
            "identity.show" => self.identity_show(),
            "identity.set_handle"
            | "identity.rotate_repo_key"
            | "identity.tombstone"
            | "identity.confirm"
            | "identity.abort" => self.identity_command(cmd, &args).await,
            "identity.resume" => self.resume_identity().await,
            "deployment" => self.deployment_report().await,
            "unmanaged.forget" => {
                let app = s(&args, "app")?;
                let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
                crate::provision::steps::forget_unmanaged(&mut store, &app)?;
                Ok(json!({"forgotten": app}))
            }
            "provision" | "failover" | "move_hostname" | "drill" | "cleanup" | "teardown" => {
                self.infra(cmd, &args).await
            }
            "rebuild" => {
                self.rebuild(&s(&args, "runtime")?, &s(&args, "hostname")?)
                    .await
            }
            "resync" => {
                if args["accept_runtime"].as_bool() != Some(true) {
                    return Err("resync takes the runtime's repo only with accept_runtime".into());
                }
                let _resync = self.resync_lock.lock().await;
                // A deployment rebuilding the store for a new runtime has the follower
                // paused: taking the old runtime's repo now would write under it.
                if self.follow_held.load(Ordering::SeqCst) {
                    return Err(
                        "a deployment (a failover or a hostname move) is under way: resync \
                         once it has finished"
                            .into(),
                    );
                }
                let parts = self.parts.read().await;
                parts
                    .replica
                    .adopt_runtime()
                    .await
                    .map_err(|e| e.to_string())?;
                self.restart_follower();
                Ok(json!({}))
            }
            _ => Err(format!("unknown command: {cmd}")),
        }
    }

    /// Whether there is no runtime to follow, lease or sweep blobs from, so the
    /// follower stays stopped and the periodic runtime work is skipped:
    /// - the DID is tombstoned by this device, whatever deployment is still recorded
    ///   (nothing clears a tombstone; a teardown after it needs no replica check,
    ///   decision 9);
    /// - or this device's deployment was torn down and none has replaced it (MED-11).
    ///   A provision, failover or rebuild after it writes a deployment (or clears the
    ///   teardown) and ends this.
    pub fn idle(&self) -> bool {
        let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(s.tombstoned(), Ok(Some(_))) {
            return true;
        }
        let no_deployment = matches!(s.current_deployment(), Ok(None));
        no_deployment
            && matches!(s.torn_down(), Ok(Some(_)))
            && matches!(s.deploy_journal(), Ok(None))
    }

    /// Whether the runtime the daemon was given is gone: the DID tombstoned, or the
    /// deployment torn down and none recorded since. Unlike [`Daemon::idle`], a
    /// journalled provision or teardown under way does not change it: no warning about
    /// the destroyed runtime comes back while one runs (B2-R2-1).
    fn runtime_gone(&self) -> bool {
        let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        matches!(s.tombstoned(), Ok(Some(_)))
            || (matches!(s.current_deployment(), Ok(None)) && matches!(s.torn_down(), Ok(Some(_))))
    }

    /// Once a tombstone is recorded, stop the running follower: the restart finds the
    /// daemon idle and starts none. Called after an identity command or resume, with
    /// no lock held (B2-P3). A deployment's hold on the follower is left as it is.
    async fn stop_following_if_tombstoned(&self) {
        if matches!(self.tombstoned(), Ok(Some(_))) {
            self.pause_follower().await;
            self.restart_follower();
        }
    }

    /// Whether a replica follower is running.
    pub async fn following(&self) -> bool {
        self.follower_task.lock().await.is_some()
    }

    /// The tombstone this device made for the DID, if any: nothing clears it.
    fn tombstoned(&self) -> Result<Option<crate::store::TombstoneRecord>, String> {
        self.store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tombstoned()
            .map_err(|e| e.to_string())
    }

    /// What `pdsswarm status` prints.
    pub async fn status(&self) -> Result<Value, String> {
        let parts = self.parts.read().await;
        let lease = parts.driver.status().await.map_err(|e| e.to_string())?;
        let health = parts.replica.health();
        let cfg = self.config();
        let record = self
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recovery_record()
            .map_err(|e| e.to_string())?;
        let rotation_refused = record
            .as_ref()
            .and_then(|r| r.restored_after.as_deref())
            .map(identity::rotation_refused_after_restore);
        let recovery = record.filter(|r| !r.final_seen || r.overridden_by.is_some());
        let pending = identity::pending_confirmation(&self.store).map_err(|e| e.to_string())?;
        let journal = self
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .journal()
            .map_err(|e| e.to_string())?;
        let (deployment, operation, replica_halt, override_halt, cursor) = {
            let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            (
                s.current_deployment().map_err(|e| e.to_string())?,
                s.deploy_journal().map_err(|e| e.to_string())?,
                s.replica_halt().map_err(|e| e.to_string())?,
                s.override_halt().map_err(|e| e.to_string())?,
                s.cursor().map_err(|e| e.to_string())?,
            )
        };
        // After a switch the deployment names the runtime the daemon follows.
        let runtime = deployment
            .map(|d| d.base_url)
            .unwrap_or_else(|| cfg.runtime.clone());
        let operation = operation.map(|j| deploy_operation(&j));
        let identity_pending = journal.map(|j| {
            use crate::store::IdentityKind as K;
            // Only the kinds `identity` resumes are confirmed, aborted or retried here;
            // the others name the command that owns them (A6-R4).
            let next = match j.kind {
                K::Handle | K::RotateRepoKey | K::Tombstone if pending.is_some() => {
                    CONFIRM_HINT.to_string()
                }
                K::Handle | K::RotateRepoKey | K::Tombstone => {
                    "the daemon retries it; `pdsswarm identity resume` retries it now".into()
                }
                k => identity::finish_hint(k),
            };
            json!({
                "kind": j.kind,
                "stage": j.stage,
                "waits_for_confirmation": pending.is_some(),
                "next": next,
            })
        });
        let tombstoned = self.tombstoned()?;
        let mut warnings: Vec<String> = Vec::new();
        warnings.extend(
            self.providers_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        );
        // A runtime torn down or tombstoned has nothing to warn of, and no failover
        // would be taken for it (B2-R2, B2-R2-1).
        let gone = self.runtime_gone();
        if let Some(max) = lease
            .runtime_max_lease
            .filter(|m| !gone && *m < lease.configured_length)
        {
            warnings.push(format!(
                "the runtime accepts leases of at most {}, shorter than the configured {}: \
                 leases are {} until a failover deploys a runtime on the configured length \
                 (`pdsswarm failover`)",
                fmt_duration(max),
                fmt_duration(lease.configured_length),
                fmt_duration(max),
            ));
        }
        warnings.extend(
            self.runtime_version_warning
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .filter(|_| !gone),
        );
        Ok(json!({
            "warnings": warnings,
            "tombstoned": tombstoned,
            "identity_pending": identity_pending,
            "rotation_refused": rotation_refused,
            "recovery_final_at": recovery.as_ref().map(|r| r.final_at),
            "recovery_overridden_by": recovery.and_then(|r| r.overridden_by),
            "did": cfg.did,
            "runtime": runtime,
            "deployment_operation": operation,
            "auto_failover": self.auto().map(|a| a.report()),
            "drill": self.drill_status(),
            "holder": lease.holder,
            "expires": lease.expires,
            "waiting_until": lease.waiting_until,
            "queued": lease.queued,
            "provisional": lease.provisional,
            "stale_state": lease.stale_state,
            "push_error": lease.push_error,
            "lag_micros": health.lag_micros,
            "last_event": health.last_event,
            "halted": health.halted,
            // Apart (survey L2): the follower's own, and an overridden recovery's.
            "replica_halt": replica_halt,
            "override_halt": override_halt,
            "inactive": health.inactive,
            // A stored cursor beyond the clock: when a rebuild on this hostname is
            // possible, or that only a move is (decided 2026-12-26).
            "rebuild_refused": cursor
                .and_then(|c| attach::check_cursor(c, self.clock.now_micros()).err())
                .map(|e| e.to_string()),
        }))
    }

    async fn write(&self, args: Value) -> Result<Value, String> {
        let op = self.write_op(&args)?;
        let parts = self.parts.read().await;
        let out = if args["action"] == "put" {
            parts.driver.put(op).await
        } else {
            parts.driver.write(vec![op]).await
        }
        .map_err(|e| e.to_string())?;
        Ok(match out {
            WriteOutcome::Written(h) => json!({
                "outcome": "written",
                "commit": h.commit.to_string(),
                "rev": h.rev.to_string(),
            }),
            WriteOutcome::Queued => json!({"outcome": "queued"}),
            WriteOutcome::Provisional { head } => {
                json!({"outcome": "provisional", "commit": head.to_string()})
            }
        })
    }

    fn write_op(&self, args: &Value) -> Result<WriteOp, String> {
        let collection = args["collection"]
            .as_str()
            .ok_or("write: `collection` is required")?
            .to_string();
        let rkey = args["rkey"].as_str().map(str::to_string);
        let record = || {
            let r = args.get("record").ok_or("write: `record` is required")?;
            atjson_to_ipld(r).map_err(|e| format!("write: bad record: {e}"))
        };
        let need_rkey = || rkey.clone().ok_or("write: `rkey` is required".to_string());
        match args["action"].as_str() {
            Some("create") => Ok(WriteOp::Create {
                rkey: rkey.clone().unwrap_or_else(|| {
                    Tid::from_parts(self.clock.now_micros(), (OsRng.next_u32() & 0x3ff) as u16)
                        .to_string()
                }),
                collection,
                record: record()?,
            }),
            // A put is carried as an upsert and decided where it is applied (A2-R4):
            // `write` hands it to the driver as such.
            Some("put") => Ok(WriteOp::Create {
                rkey: need_rkey()?,
                collection,
                record: record()?,
            }),
            Some("delete") => Ok(WriteOp::Delete {
                rkey: need_rkey()?,
                collection,
            }),
            _ => Err("write: `action` must be create, put or delete".into()),
        }
    }

    /// Rebuild the empty runtime at `runtime` from this device, then follow it.
    async fn rebuild(&self, runtime: &str, hostname: &str) -> Result<Value, String> {
        check_runtime_url(runtime)?;
        // attach refuses too; this refuses before the follower pauses (S3).
        if let Some(t) = self.tombstoned()? {
            return Err(format!(
                "{} is tombstoned (by {}): no rebuild for it",
                t.did, t.op_cid
            ));
        }
        let mut parts = self.parts.write().await;
        self.pause_follower().await;
        let mut cfg = self.config();
        cfg.runtime = runtime.to_string();
        cfg.hostname = hostname.to_string();
        let client = new_client(&self.vault, &self.clock, &cfg);
        let info = match self.did_info() {
            Ok(i) => i,
            Err(e) => {
                self.restart_follower();
                return Err(e);
            }
        };
        let result = attach::rebuild(
            &self.vault,
            &self.store,
            &client,
            &info,
            &cfg.device_id,
            &*self.clock,
            cfg.lease(),
        )
        .await
        .map_err(|e| e.to_string());
        let seq = match result {
            Ok(seq) => seq,
            Err(e) => {
                self.restart_follower();
                return Err(format!("rebuild failed: {e}"));
            }
        };
        // The new driver keeps the process's start, issue record and recovered window
        // (F6, D2, A4-R2, A4-R11).
        let carried = parts.driver.carry().await;
        let made = make_parts(
            &self.vault,
            &self.store,
            &self.clock,
            &cfg,
            &info,
            Some(carried),
        )
        .map_err(|e| e.to_string())
        .and_then(|p| cfg.save(&self.dir).map_err(|e| e.to_string()).map(|_| p));
        match made {
            Ok(p) => {
                *parts = Arc::new(p);
                *self.config.lock().unwrap_or_else(|e| e.into_inner()) = cfg;
                self.clear_runtime_version_warning();
            }
            Err(e) => {
                self.restart_follower();
                return Err(format!("rebuilt, but switching to it failed: {e}"));
            }
        }
        drop(parts);
        self.restart_follower();
        let _ = self.lease_tick().await;
        Ok(json!({"seq": seq}))
    }

    /// The lease this process last issued, if any (what [`SwitchRuntime::switch`]
    /// carries to the new runtime's driver).
    pub async fn issued(&self) -> Option<crate::lease_driver::Issued> {
        self.parts.read().await.driver.issued().await
    }

    /// With providers configured, a handle in their zone gets `_atproto.{handle}`
    /// naming the DID before the PLC operation (plan 4b Task 4, HIGH-13.2): a DNS
    /// failure stops the change before anything is signed. A record there naming
    /// anything else is left as it is, and the change warns that the handle will not
    /// verify. An invalid handle is left
    /// for [`identity::set_handle`] to refuse.
    ///
    /// Returns the lookup the handle's warning check is to use when the record was set
    /// here: the zone's nameservers', not the system resolver (B1-R2).
    async fn handle_txt(
        &self,
        ctx: &Ctx,
        handle: &str,
    ) -> Result<Option<Arc<dyn TxtLookup>>, String> {
        use crate::provision::provision::{handle_txt, HandleTxt, ZoneTxt};
        let Some(auto) = self.auto() else {
            return Ok(None);
        };
        let Ok(handle) = identity::normalise_handle(handle) else {
            return Ok(None);
        };
        let Some(id) = ctx.store().identity_state().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let failed =
            |e: String| format!("_atproto.{handle} could not be set ({e}); nothing was signed");
        let p = &auto.deployer.p;
        let set = handle_txt(p, &auto.cfg.zone, &handle, &id.did)
            .await
            .map_err(|e| failed(e.to_string()))?;
        if set != HandleTxt::Set {
            return Ok(None);
        }
        let zone = p
            .dns
            .zone(&handle)
            .await
            .map_err(|e| failed(e.to_string()))?;
        Ok(Some(Arc::new(ZoneTxt {
            net: p.net.clone(),
            zone,
            want: format!("did={}", id.did),
            within: crate::provision::provision::ZONE_TXT_WAIT,
            every: auto.deployer.timing.poll,
        })))
    }

    /// The handles an identity command may move `_atproto` records between: the DID's
    /// handle now, a pending handle change's, and `asked` (a new one). Empty without
    /// providers: pdsswarm then made no such record.
    fn handles_in_play(&self, asked: Option<&str>) -> Vec<String> {
        if self.auto().is_none() {
            return Vec::new();
        }
        let Some((_, mut v)) = self.handles_held() else {
            return Vec::new();
        };
        v.extend(asked.and_then(|h| identity::normalise_handle(h).ok()));
        v.sort();
        v.dedup();
        v
    }

    /// The DID, and its handles in one spelling ([`handle_key`]): its handle now and a
    /// pending handle change's.
    fn handles_held(&self) -> Option<(String, Vec<String>)> {
        let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let id = s.identity_state().ok().flatten()?;
        let pending = s
            .journal()
            .ok()
            .flatten()
            .filter(|j| j.kind == crate::store::IdentityKind::Handle)
            .and_then(|j| j.data["handle"].as_str().map(str::to_string));
        let held = [id.handle, pending]
            .into_iter()
            .flatten()
            .map(|h| handle_key(&h))
            .collect();
        Some((id.did, held))
    }

    /// After an identity command: the `_atproto` record of every handle in `in_play`
    /// that is neither the DID's handle now nor a still-pending change's goes, if it
    /// names exactly this DID (A3-R3, A3-R5): the old handle's after a change, the new
    /// one's after a change that was refused, cancelled or aborted. A record naming
    /// anything else is someone else's and stays. The command's outcome stands either
    /// way; a record that could not be deleted is reported on stderr.
    async fn prune_handle_txts(&self, in_play: Vec<String>) {
        let Some(auto) = self.auto() else {
            return;
        };
        let Some((did, keep)) = self.handles_held() else {
            return;
        };
        for h in in_play.iter().filter(|h| !keep.contains(h)) {
            let p = &auto.deployer.p;
            if let Err(e) =
                crate::provision::provision::drop_handle_txt(p, &auto.cfg.zone, h, &did).await
            {
                eprintln!("pdsswarm: _atproto.{h} could not be deleted: {e}");
            }
        }
    }

    /// Turn automatic failover on (providers configured) or off.
    pub fn set_auto(&self, auto: Option<Arc<crate::provision::auto::Auto>>) {
        *self.auto.lock().unwrap_or_else(|e| e.into_inner()) = auto;
    }

    fn auto(&self) -> Option<Arc<crate::provision::auto::Auto>> {
        self.auto.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// One automatic-failover check (every [`crate::provision::auto::PROBE_EVERY`]).
    pub async fn auto_failover_check(&self) -> crate::provision::auto::Outcome {
        let Some(auto) = self.auto() else {
            return crate::provision::auto::Outcome::Blocked("no providers are configured".into());
        };
        let halted = self.parts.read().await.replica.health().halted;
        auto.check(self, halted).await
    }

    /// Continue the journalled deployment operation, if there is one (at start, after
    /// identity journals).
    pub async fn resume_deployment(&self) -> Result<Option<Value>, String> {
        use crate::provision::{drill, failover, move_hostname, provision, teardown};
        use crate::store::DeployKind;
        let Some(auto) = self.auto() else {
            return Ok(None);
        };
        let kind = self
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .deploy_journal()
            .map_err(|e| e.to_string())?
            .map(|j| j.kind);
        // Nothing is deployed for an ended DID (N5); what is left is still torn down.
        if let (Some(k), Some(t)) = (
            kind.filter(|k| *k != DeployKind::Teardown),
            self.tombstoned()?,
        ) {
            return Err(format!(
                "{} is tombstoned (by {}): the journalled {k:?} is not resumed",
                t.did, t.op_cid
            ));
        }
        let d = &auto.deployer;
        match kind {
            None => Ok(None),
            Some(DeployKind::Provision) => provision::resume_unattended(d, self).await,
            Some(DeployKind::Failover) => failover::resume(d, self).await,
            Some(DeployKind::MoveHostname) => move_hostname::resume(d, self).await,
            Some(DeployKind::Drill) => drill::run(d, &auto.cfg.zone).await.map(|r| Some(json!(r))),
            Some(DeployKind::Teardown) => teardown::resume(d, self).await,
        }
        .map_err(|e| e.to_string())
    }

    /// `provision`, `failover`, `move_hostname`, `drill` and `cleanup`: each needs the
    /// providers.
    async fn infra(&self, cmd: &str, args: &Value) -> Result<Value, String> {
        use crate::provision::{drill, failover, move_hostname, provision, teardown};
        let auto = self.auto().ok_or_else(|| {
            self.providers_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .unwrap_or_else(|| {
                    "no providers are configured: add [provider] to config.toml and run \
                     `pdsswarm provider set`"
                        .into()
                })
        })?;
        // After a tombstone nothing new is deployed for the ended DID; `cleanup` and
        // `teardown` still delete what is left (spec § Ending an identity).
        if cmd != "cleanup" && cmd != "teardown" {
            if let Some(t) = self.tombstoned()? {
                return Err(format!(
                    "{} is tombstoned (by {}): no {cmd} for it; `pdsswarm teardown` and \
                     `pdsswarm cleanup` still delete what is left",
                    t.did, t.op_cid
                ));
            }
        }
        let d = &auto.deployer;
        let hostname = || {
            args["hostname"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("{cmd}: `hostname` is required"))
        };
        let r = match cmd {
            "provision" => {
                let region = args["region"].as_str();
                provision::provision_in(d, self, &hostname()?, None, region).await
            }
            "failover" => {
                let opts = failover::FailoverOpts {
                    fast: args["fast"].as_bool() == Some(true),
                    from_device: args["from_device"].as_bool() == Some(true),
                    region: args["region"].as_str().map(str::to_string),
                    auto: false,
                };
                failover::run(d, self, opts).await
            }
            "move_hostname" if args["abort"].as_bool() == Some(true) => {
                move_hostname::abort(d, self).await
            }
            "move_hostname" => {
                let region = args["region"].as_str();
                move_hostname::run_in(d, self, &hostname()?, region).await
            }
            "drill" => drill::run(d, &auto.cfg.zone).await.map(|r| json!(r)),
            // Without the hostname typed back: the summary the CLI shows, nothing changed.
            "teardown" => match args["typed"].as_str() {
                None => teardown::summary(d)
                    .await
                    .map(|s| json!({"needs_hostname": s})),
                Some(typed) => teardown::teardown(d, self, typed).await,
            },
            "cleanup" => {
                let typed = args["typed"].as_str().unwrap_or_default();
                failover::cleanup(d, typed)
                    .await
                    .map(|deleted| json!({"deleted": deleted}))
            }
            _ => unreachable!("dispatch routes only these"),
        };
        // A nested identity operation waiting for its terminal confirmation (a fast
        // failover's rotation, a move's endpoint operation) is confirmed by the CLI, as
        // the identity commands' are (N4); the CLI then runs the command again.
        match r {
            Err(crate::provision::steps::DeployError::Identity(
                e @ identity::IdentityError::NeedsConfirmation { .. },
            )) => match identity::pending_confirmation(&self.store).map_err(|e| e.to_string())? {
                Some(ask) => Ok(json!({"needs_confirmation": ask})),
                None => Err(e.to_string()),
            },
            r => r.map_err(|e| e.to_string()),
        }
    }

    /// What `pdsswarm deployment` prints: the current deployment (and its previous
    /// one), retired buckets, unmanaged apps, any journalled operation, the last drill
    /// and the automatic-failover state. With providers, an unmanaged app seen when it
    /// was recorded and gone now is dropped first (B1, bug 7); best effort, as a report
    /// must not fail on a provider.
    async fn deployment_report(&self) -> Result<Value, String> {
        if let Some(auto) = self.auto() {
            let _ = crate::provision::steps::prune_unmanaged(&auto.deployer).await;
        }
        let (current, torn_down, retired, unmanaged, journal) = {
            let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            let e = |e: crate::store::StoreError| e.to_string();
            (
                s.current_deployment().map_err(e)?,
                s.torn_down().map_err(e)?,
                s.retired().map_err(e)?,
                s.unmanaged().map_err(e)?,
                s.deploy_journal().map_err(e)?,
            )
        };
        Ok(json!({
            "tombstoned": self.tombstoned()?,
            "current": current,
            "torn_down": torn_down,
            "retired": retired,
            "unmanaged": unmanaged,
            "operation": journal.map(|j| deploy_operation(&j)),
            "drill": self.drill_status(),
            "auto_failover": self.auto().map(|a| a.report()),
        }))
    }

    /// The last rebuild drill, and an alert when it failed or one is overdue.
    fn drill_status(&self) -> Value {
        let last = self
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_drill()
            .ok()
            .flatten();
        let every = self.auto().map(|a| a.cfg.drill_every_days).unwrap_or(0);
        let now = self.clock.now_micros();
        let alert = match (&last, every) {
            (_, 0) => None,
            (Some(r), _) if !r.ok => Some("the last rebuild drill failed".to_string()),
            (Some(r), d) if now.saturating_sub(r.at) > 2 * d * 24 * 3600 * 1_000_000 => {
                Some("the rebuild drill is overdue".to_string())
            }
            (None, _) => Some("no rebuild drill has run yet".to_string()),
            _ => None,
        };
        json!({"last": last, "alert": alert})
    }

    /// The lease driver for the runtime the daemon follows now.
    pub async fn driver(&self) -> Arc<LeaseDriver> {
        self.parts.read().await.driver.clone()
    }

    /// The context for an identity operation on the runtime the daemon follows now
    /// (a deployment run's nested operation).
    pub async fn op_ctx(&self) -> Result<Ctx, String> {
        let parts = self.parts.read().await;
        self.identity_ctx(&parts)
    }

    /// The base URL and hostname the daemon's runtime client talks to.
    pub async fn runtime_target(&self) -> (String, String) {
        let parts = self.parts.read().await;
        (parts.client.base.clone(), parts.client.hostname.clone())
    }
}

/// A duration for a person: hours, minutes and seconds, each left out when zero
/// ("15 min 30 s", "24 h").
fn fmt_duration(micros: u64) -> String {
    let secs = micros / 1_000_000;
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    let mut parts = Vec::new();
    if h > 0 {
        parts.push(format!("{h} h"));
    }
    if m > 0 {
        parts.push(format!("{m} min"));
    }
    if s > 0 || parts.is_empty() {
        parts.push(format!("{s} s"));
    }
    parts.join(" ")
}

/// The daemon follows a new runtime (B4): what `rebuild` does once the runtime is
/// serving, for a deployment written in the attach (or adopt) transaction.
#[async_trait::async_trait]
pub trait SwitchRuntime: Send + Sync {
    async fn switch(&self, deployment: &Deployment) -> Result<(), DaemonError>;
    /// Stop the follower and wait until it has exited, before a rebuild writes the
    /// store from the replica (A2-R3). The switch after restarts it.
    async fn pause_following(&self);
    /// Follow the current runtime again, after a pause with no switch (the rebuild
    /// failed).
    fn resume_following(&self);
}

#[async_trait::async_trait]
impl SwitchRuntime for Daemon {
    /// Pause the follower, make the client, follower and driver for the deployment's
    /// base URL and hostname, carry `issued` over, and restart the follower.
    /// `config.toml` is not changed: the store's deployment names the runtime (S8).
    async fn switch(&self, deployment: &Deployment) -> Result<(), DaemonError> {
        let mut parts = self.parts.write().await;
        self.pause_follower().await;
        let mut cfg = self.config();
        cfg.runtime = deployment.base_url.clone();
        cfg.hostname = deployment.hostname.clone();
        let carried = parts.driver.carry().await;
        let made = self
            .did_info()
            .map_err(DaemonError::Config)
            .and_then(|info| {
                make_parts(
                    &self.vault,
                    &self.store,
                    &self.clock,
                    &cfg,
                    &info,
                    Some(carried),
                )
            });
        let result = match made {
            Ok(p) => {
                *parts = Arc::new(p);
                self.clear_runtime_version_warning();
                Ok(())
            }
            Err(e) => Err(e),
        };
        drop(parts);
        self.follow_held.store(false, Ordering::SeqCst);
        self.restart_follower();
        result
    }

    async fn pause_following(&self) {
        self.follow_held.store(true, Ordering::SeqCst);
        // A resync that checked before the hold was set finishes first.
        drop(self.resync_lock.lock().await);
        self.pause_follower().await;
    }

    fn resume_following(&self) {
        self.follow_held.store(false, Ordering::SeqCst);
        self.restart_follower();
    }
}

/// What a deployment run needs of the daemon beyond the switch: the driver and an
/// identity context for the runtime it follows now, a lease tick, and its target.
#[async_trait::async_trait]
pub trait Following: SwitchRuntime {
    async fn driver(&self) -> Arc<LeaseDriver>;
    async fn op_ctx(&self) -> Result<Ctx, String>;
    async fn lease_tick(&self) -> Result<Tick, DriverError>;
    async fn runtime_target(&self) -> (String, String);
}

#[async_trait::async_trait]
impl Following for Daemon {
    async fn driver(&self) -> Arc<LeaseDriver> {
        Daemon::driver(self).await
    }
    async fn op_ctx(&self) -> Result<Ctx, String> {
        Daemon::op_ctx(self).await
    }
    /// The tick alone: a deployment calls this holding the store's identity lock, so it
    /// retries no identity operation (whose resume takes `handle_dns`, then that lock:
    /// A3-R13). The 30 s tick, which holds neither, retries one once the deployment ends.
    async fn lease_tick(&self) -> Result<Tick, DriverError> {
        self.tick_once().await
    }
    async fn runtime_target(&self) -> (String, String) {
        Daemon::runtime_target(self).await
    }
}

impl Handler for Daemon {
    async fn handle(&self, cmd: String, args: Value) -> Result<Value, String> {
        self.dispatch(&cmd, args).await
    }
}

fn new_client(vault: &Vault, clock: &Arc<dyn Clock>, cfg: &Config) -> RuntimeClient {
    RuntimeClient::new(
        &cfg.runtime,
        &cfg.hostname,
        &cfg.did,
        &cfg.device_id,
        vault.control_signer().into(),
        clock.clone(),
    )
}

/// What the daemon follows: the store's deployment (its base URL and hostname, S8) when
/// the device made one, else `config.toml`'s runtime.
fn following(store: &Mutex<Store>, cfg: &Config) -> Result<Config, DaemonError> {
    let mut cfg = cfg.clone();
    let deployment = store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .current_deployment()?;
    if let Some(d) = deployment {
        cfg.runtime = d.base_url;
        cfg.hostname = d.hostname;
    }
    Ok(cfg)
}

/// The store's identity state, written from `config.toml` the first time (a store from
/// before identity operations); after that the store is the device's copy of the DID's
/// keys, and `config.toml`'s are not read.
fn seed_identity(store: &Mutex<Store>, cfg: &Config) -> Result<DidInfo, DaemonError> {
    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    let id = match s.identity_state()? {
        Some(id) => id,
        None => {
            let id = IdentityState {
                did: cfg.did.clone(),
                rotation_keys: cfg.rotation_keys.clone(),
                atproto_key: cfg.atproto_key.clone(),
                handle: None,
                recovery_key: None,
            };
            s.transaction(|tx| tx.set_identity_state(&id))?;
            id
        }
    };
    if id.did != cfg.did {
        return Err(DaemonError::Config(format!(
            "config.toml names {}, but the store holds {}",
            cfg.did, id.did
        )));
    }
    Ok(DidInfo {
        did: id.did,
        rotation_keys: id.rotation_keys,
        atproto_key: id.atproto_key,
    })
}

fn make_parts(
    vault: &Arc<Vault>,
    store: &Arc<Mutex<Store>>,
    clock: &Arc<dyn Clock>,
    cfg: &Config,
    info: &DidInfo,
    carried: Option<crate::lease_driver::Carried>,
) -> Result<Parts, DaemonError> {
    let client = Arc::new(new_client(vault, clock, cfg));
    let mut replica = Replica::new(
        store.clone(),
        client.clone(),
        vault.repo_signer().public(),
        clock.clone(),
    );
    if let Some(url) = &cfg.plc {
        let plc = crate::commands::directory(url).map_err(DaemonError::Config)?;
        replica = replica.with_directory(plc, vault.clone());
    }
    let replica = Arc::new(replica);
    let driver = Arc::new(match carried {
        None => LeaseDriver::new(
            vault.clone(),
            store.clone(),
            client.clone(),
            replica.clone(),
            clock.clone(),
            cfg.lease(),
            &cfg.device_id,
            info.rotation_keys.clone(),
        )?,
        Some(c) => LeaseDriver::replacing(
            vault.clone(),
            store.clone(),
            client.clone(),
            replica.clone(),
            clock.clone(),
            cfg.lease(),
            &cfg.device_id,
            info.rotation_keys.clone(),
            c,
        )?,
    });
    Ok(Parts {
        client,
        replica,
        driver,
    })
}

/// Run `daemon` on the socket at `socket` until `daemon.shutdown()`.
pub async fn run(daemon: Arc<Daemon>, socket: &Path) -> Result<(), DaemonError> {
    let listener = ipc::bind(socket).await?;
    let tasks = daemon.start();
    ipc::serve(listener, daemon.clone(), daemon.shutdown.subscribe()).await;
    for t in tasks {
        let _ = t.await;
    }
    let _ = std::fs::remove_file(socket);
    Ok(())
}

/// A journalled deployment operation as `status` and `deployment` show it: with the
/// command it waits for, when its next stage needs a signature the daemon never
/// starts by itself (S2), and, while a dead new runtime that may hold a lease is waited
/// out, when it is healed (`heal_after`, µs) and why (D1).
fn deploy_operation(j: &crate::store::DeployJournal) -> Value {
    json!({
        "kind": format!("{:?}", j.kind),
        "stage": j.stage,
        "waiting": j.waiting,
        "next": j.data.get("needs").and_then(Value::as_str).map(|c| format!("run `{c}`")),
        "heal_after": j.data.get("heal_after").and_then(Value::as_u64),
        "heal_why": j.data.get("heal_why").and_then(Value::as_str),
    })
}

#[cfg(test)]
mod tests {
    use super::fmt_duration;

    #[test]
    fn durations_read_as_hours_minutes_and_seconds() {
        assert_eq!(fmt_duration(930_000_000), "15 min 30 s");
        assert_eq!(fmt_duration(900_000_000), "15 min");
        assert_eq!(fmt_duration(86_400_000_000), "24 h");
        assert_eq!(fmt_duration(86_430_000_000), "24 h 30 s");
        assert_eq!(fmt_duration(3_661_000_000), "1 h 1 min 1 s");
        assert_eq!(fmt_duration(0), "0 s");
    }
}

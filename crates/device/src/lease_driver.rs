//! The lease driver: the device as issuer (the primary) and, when cut off, as holder
//! (spec § The lease protocol).
//!
//! - Online, the runtime holds the lease and signs every commit, the device's writes
//!   included (decided 2026-12-21). The driver renews when less than half the lease
//!   remains, sealing the repo key in whenever the runtime has none.
//! - Cut off with writes queued, the driver takes the lease for the device, but only
//!   once `issuer.takeover` allows it (the runtime's lease has expired plus skew), and,
//!   for a lease this process issued, not before the same span has passed on the
//!   monotonic clock (Review Focus 3). A lease issued before this driver started binds
//!   for one full window from the start, its stored bound kept, on both clocks; so does
//!   every recovered window (D2). The device signs only while `holder.may_sign`.
//! - On reconnect it rebases its provisional commits over the runtime's tail, pushes
//!   them under its own lease, releases, and leases the runtime again.
//!
//! Every lease and lease-state change is committed to the store before anything that
//! depends on it is sent (design review S5). After a restart the holder state has no
//! monotonic deadline, so the driver renews its own lease before it signs again.
//!
//! A repo-key rotation (plan 4a, Task 6) holds every grant while it runs (S1), and ends
//! every earlier lease: once the issuer state records a rotation, the next lease is
//! immediate, with no monotonic wait and no recovered state (decided 2026-12-22). The
//! issuer state records a rotation only through [`LeaseDriver::rotate_states`], which
//! `identity::rotate_repo_key` calls for an operation signed by this vault's rotation
//! key, `rotationKeys[0]`, and recovery calls for a recovery operation.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use pdsswarm_core::clock::Clock;
use pdsswarm_core::crypto::PublicKey;
use pdsswarm_core::lease::{Lease, LeaseBody, LeaseConfig, LeaseError, LeaseState};
use pdsswarm_core::mst::MstError;
use pdsswarm_core::rebase::{rebase_with_keys, RebaseError};
use pdsswarm_core::repo::{CommitDiff, Repo, RepoError, WriteOp};
use pdsswarm_core::sync::CommitEvent;
use pdsswarm_core::tid::MAX_FUTURE_SKEW;
use pdsswarm_core::tid::{Tid, TidGenerator};
use pdsswarm_core::Cid;

use crate::client::{seal_key, ClientError, Head, Identity, RuntimeClient};
use crate::replica::Replica;
use crate::store::{Store, StoreError, Tx};
use crate::vault::Vault;

/// The driver's tick interval.
pub const TICK: Duration = Duration::from_secs(30);
/// The device renews its own lease when less than this much signing time remains.
pub const SELF_RENEW_MARGIN: u64 = 60_000_000;
/// How long a hand-back waits for the follower to reach the runtime's head.
pub const CATCH_UP_WAIT: Duration = Duration::from_secs(10);
/// How many times a hand-back rebases again when the runtime's head moves under it.
pub const MAX_PUSH_ATTEMPTS: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Lease(#[from] LeaseError),
    #[error(transparent)]
    Rebase(#[from] RebaseError),
    #[error("repo: {0}")]
    Repo(String),
    #[error("the store has no replica head")]
    NoReplica,
    #[error("the store has no device list")]
    NoDeviceList,
    #[error("the device may not take the lease before {0}")]
    NotYet(u64),
    /// This device ended the DID with a tombstone: it grants no lease and signs no
    /// commit for it again (spec § Ending an identity).
    #[error("{did} is tombstoned (by {cid}): this device grants no lease and signs no commit")]
    Tombstoned { did: String, cid: String },
    /// Grants are held for another reason: that hold is not this caller's to replace
    /// or lift.
    #[error("grants are held: {0}")]
    HeldElsewhere(String),
}

/// What one tick did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tick {
    /// The runtime's lease has time left; nothing to do.
    Held,
    /// The runtime was leased (granted or renewed) at this epoch.
    Renewed { epoch: u64 },
    /// No lease can be issued before this wall time.
    Waiting { until: u64 },
    /// The runtime cannot be reached and nothing is queued, or signing is not yet allowed.
    Unreachable,
    /// The device signed this many queued ops as provisional commits.
    Signed { commits: usize },
    /// The provisional commits were pushed and the runtime leased again.
    HandedBack { head: Cid, epoch: u64 },
    /// The follower has not reached the runtime's head yet.
    CatchingUp,
    /// The runtime refused the push for a reason other than a moved head.
    PushRefused(String),
    /// The follower is halted: nothing is pushed.
    Halted(String),
    /// The runtime serves another DID.
    WrongRuntime,
    /// Grants are held (a repo-key rotation is running): nothing was done.
    GrantsHeld(String),
    /// This device tombstoned the DID: nothing is granted, signed or pushed, ever again.
    Tombstoned(String),
}

/// What [`LeaseDriver::release_for_rotation`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationRelease {
    /// The runtime released; the head it names, if any.
    Released(Option<Cid>),
    /// The device holds the lease itself: the runtime signs nothing.
    SelfHeld,
    /// The runtime is unreachable, or holds no lease to release: only a failover goes
    /// on (decided 2026-12-22).
    CutOff(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The runtime signed it.
    Written(Head),
    /// Kept unsigned until the runtime is back or the device may sign.
    Queued,
    /// Signed by the device while cut off; provisional until pushed.
    Provisional { head: Cid },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseStatus {
    pub holder: Option<String>,
    pub expires: Option<u64>,
    pub waiting_until: Option<u64>,
    pub queued: usize,
    pub provisional: usize,
    /// The runtime held a lease above every epoch this device's state knows.
    pub stale_state: bool,
    /// Why the runtime last refused a hand-back push, until one succeeds.
    pub push_error: Option<String>,
    /// The lease length configured (µs), which may be more than is issued.
    pub configured_length: u64,
    /// The longest lease the runtime last reported accepting (µs), if it did.
    pub runtime_max_lease: Option<u64>,
}

/// A lease this process issued, with the monotonic time it did so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issued {
    mono: u64,
    body: LeaseBody,
}

impl Issued {
    /// The lease issued.
    pub fn body(&self) -> &LeaseBody {
        &self.body
    }
}

/// What the device knows beyond the stored issuer state about how long the leases it
/// issued can bind, by the monotonic clock (Review Focus 3, D1, D2): the decisions
/// the driver takes before it issues. Pure: every call takes the issuer state, the
/// config and both clocks' readings, so the decisions are tested on their own
/// (`tests/lease_wait_props.rs`). [`LeaseDriver::carry`] hands it to the driver that
/// replaces this one in the same process.
///
/// The invariant (A4-R13): within a process, a floor only grows. The claim's floor
/// is the latest, over every lease of the current claim this process issued or found
/// stored, of when it could stop binding: issued here, its issue's monotonic time
/// plus its own length and skew; found stored, one full window from when the driver
/// started. A renewal, a shortened config, a switch or a rebuild never lowers it.
/// Only a hand-over replaces it, and every hand-over is issued past it or after a
/// recorded release or rotation that ended the claim's every lease. The recovered
/// window's floor is the stored window's, tagged with its wall bound and entry count:
/// it is inherited only while it accounts for that window (A4-R15), and an issue,
/// which is never before it, ends it.
#[derive(Clone, Debug)]
pub struct LeaseWait {
    issued: Option<Issued>,
    /// The recovered window in force, on the monotonic clock (D2).
    window: Option<Window>,
    /// The floor of the current claim: the issuer's current lease's holder's leases
    /// since the last hand-over.
    claim: Option<Claim>,
}

/// Enter (or extend) `issuer`'s recovered window at wall time `now`, monotonic time
/// `mono`: one window of `cfg` on the wall clock, bounds kept, and its remaining span,
/// capped, on the monotonic clock (D2, A4-R9).
fn enter_window(issuer: &mut LeaseState, cfg: &LeaseConfig, now: u64, mono: u64) -> Window {
    issuer.enter_recovery(now, cfg.length_micros);
    let until = issuer.recovered_until().unwrap_or(now);
    let span = until.saturating_sub(now).min(mono_cap(cfg, issuer));
    Window {
        until,
        entries: issuer.recoveries(),
        mono: mono.saturating_add(span),
    }
}

/// The floor of a claim, for [`LeaseWait`].
#[derive(Clone, Debug, PartialEq, Eq)]
struct Claim {
    /// The epoch of the claim's latest lease this floor accounts for.
    epoch: u64,
    /// No lease to another holder before this monotonic time.
    mono: u64,
    /// Nor before this wall time: one full window from the start, for a lease found
    /// stored (D2).
    wall: Option<u64>,
}

/// A recovered window's floor, for [`LeaseWait`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Window {
    /// The stored window's wall bound (`LeaseState::recovered_until`) and entry count
    /// (`LeaseState::recoveries`) this floor accounts for.
    until: u64,
    entries: u64,
    /// No lease to any holder before this monotonic time.
    mono: u64,
}

/// The config to issue on (decision 7, 2026-12-28): `desired`'s skew, and its length
/// capped at what the runtime accepts, `runtime_max` (its length plus skew), or at the
/// `stored` length while no runtime has reported one (older than 0.4.0, or none seen
/// yet). The cap is never below two skews (B2-P2): a runtime reporting a tiny maximum
/// gets short leases, never ones too short to renew.
pub fn issue_config(
    desired: &LeaseConfig,
    stored: &LeaseConfig,
    runtime_max: Option<u64>,
) -> LeaseConfig {
    let cap = runtime_max
        .unwrap_or(stored.length_micros)
        .max(desired.skew_margin_micros.saturating_mul(2));
    LeaseConfig {
        length_micros: desired.length_micros.min(cap),
        skew_margin_micros: desired.skew_margin_micros,
    }
}

/// The name the daemon carries a driver's wait across a rebuild or a switch by.
pub type Carried = LeaseWait;

impl LeaseWait {
    /// The wait for a driver starting on `issuer` (the stored state) with `cfg` at wall
    /// time `now` and monotonic time `mono`; `carried` is the wait of the driver it
    /// replaces in the same process (a rebuild, a switch), if any.
    pub fn load(
        issuer: &mut LeaseState,
        cfg: &LeaseConfig,
        now: u64,
        mono: u64,
        carried: Option<LeaseWait>,
    ) -> LeaseWait {
        // Issue on the configured lease, no longer than the stored length until a
        // runtime reports the longest it accepts (decision 7, 2026-12-28): the first
        // tick then caps it at that (`issue_config`). The wait for a lease already
        // issued is its own (`restart_claim`), and the stored bounds are kept.
        issuer.adopt_config(issue_config(cfg, issuer.config(), None));
        // A recovered window not yet ended by an issue (a lost state's, attach's, or
        // one an earlier process left) binds on both clocks (D2): this process cannot
        // know how long it has run by the monotonic clock, so it runs one full window
        // from now, even when the wall clock says the stored window has passed: a wall
        // clock stepped forward across the restart must not end it (A4-R2).
        //
        // A driver replacing another in the same process knows how long the process
        // has run: for the window the carried floor accounts for (its wall bound is the
        // stored one, entered as often) it inherits the floor, value and all, neither entered again
        // (A4-R11) nor recomputed from a wall clock that may have stepped since
        // (A4-R14). The stored state's wall bound still holds on the wall clock. A
        // window the carried wait never tracked (none carried, or another bound or
        // count: one entered or extended behind it, even where a wall clock stepped
        // back left the bound as it was) is entered, as by a new process, never below
        // what was carried (A4-R15). No stored window, none in force.
        let carried_window = carried.as_ref().and_then(|c| c.window);
        let window = match (carried_window, issuer.recovered_until()) {
            (_, None) => None,
            (Some(w), Some(u)) if w.until == u && w.entries == issuer.recoveries() => Some(w),
            (w, Some(_)) => {
                let fresh = enter_window(issuer, cfg, now, mono);
                Some(Window {
                    mono: fresh.mono.max(w.map_or(0, |w| w.mono)),
                    ..fresh
                })
            }
        };
        let (issued, carried) = match carried {
            None => (None, None),
            Some(c) => (c.issued, c.claim),
        };
        // The carried claim's floor, value and all, while it accounts for the stored
        // lease. A stored lease it does not account for (none carried: a new process)
        // was issued at an unknown time: one full window from now, never less than
        // what was carried.
        let claim = match (carried, issuer.current()) {
            (Some(k), Some(cur)) if k.epoch == cur.epoch => Some(k),
            (k, Some(cur)) => {
                let fresh = restart_claim(issuer, cfg, cur.epoch, now, mono);
                Some(match k {
                    Some(k) => Claim {
                        epoch: fresh.epoch,
                        mono: fresh.mono.max(k.mono),
                        wall: fresh.wall.max(k.wall),
                    },
                    None => fresh,
                })
            }
            (k, None) => k,
        };
        LeaseWait {
            issued,
            window,
            claim,
        }
    }

    /// The wall time before which `issuer` may issue nothing to `holder`, at wall time
    /// `now` and monotonic time `mono`, by what this wait knows; `None` when it may.
    /// For a holder other than the current lease's (the device's own aside), the
    /// current claim binds by its floor (F6, D2, A4-R13). A recovered window's floor
    /// binds every holder.
    pub fn until(
        &self,
        issuer: &LeaseState,
        holder: &str,
        device_id: &str,
        now: u64,
        mono: u64,
    ) -> Option<u64> {
        let other = issuer
            .current()
            .is_some_and(|c| c.holder != holder && c.holder != device_id);
        // A repo-key rotation ended every earlier lease (decided 2026-12-22); a release
        // the issuer recorded ended the current one (decided 2026-12-23, B1). Either way
        // the stored state is kept: no recovered window replaces a recorded release. A
        // recovered window entered since still binds (A4-R1): it is for leases this
        // state does not know, which neither ended. (`rotated` drops the window a
        // rotation ends, when the rotation lands.)
        if !other || issuer.ended_by_rotation() || issuer.released() {
            return self.pending(now, mono);
        }
        let claim = self.claim.as_ref();
        let floor = self.window.map(|w| w.mono).max(claim.map(|k| k.mono));
        let by_mono = floor
            .filter(|&f| mono < f)
            .map(|f| now.saturating_add(f - mono));
        by_mono.max(claim.and_then(|k| k.wall).filter(|&w| now < w))
    }

    /// A monotonic floor already set (a recovered wait) that has not passed, as a wall
    /// time.
    fn pending(&self, now: u64, mono: u64) -> Option<u64> {
        let floor = self.window.map(|w| w.mono).filter(|f| mono < *f)?;
        Some(now.saturating_add(floor - mono))
    }

    /// `body` was just issued by `before` (the issuer state it was issued from), at
    /// monotonic time `mono`. A renewal of the claim raises its floor to the lease's
    /// own end if that is later; a hand-over (another holder, or after a release or a
    /// rotation) starts a new claim on this lease alone. An issue ends the recovered
    /// window, as it does the stored one: the gate ([`Self::until`]) issues to no
    /// holder before the window's floor.
    pub fn issued(&mut self, before: &LeaseState, body: &LeaseBody, mono: u64) {
        self.window = None;
        let hand_over =
            before.released() || before.current().is_none_or(|c| c.holder != body.holder);
        let end = mono.saturating_add(
            body.expires
                .saturating_add(before.skew_for(body))
                .saturating_sub(body.not_before),
        );
        self.claim = Some(match self.claim.take() {
            Some(k) if !hand_over => Claim {
                epoch: body.epoch,
                mono: k.mono.max(end),
                wall: k.wall,
            },
            _ => Claim {
                epoch: body.epoch,
                mono: end,
                wall: None,
            },
        });
        self.issued = Some(Issued {
            mono,
            body: body.clone(),
        });
    }

    /// The runtime holds a lease `issuer` never issued (lost or older state): it
    /// enters the recovered window, bounds kept, on both clocks (D2).
    pub fn observed_unknown(
        &mut self,
        issuer: &mut LeaseState,
        cfg: &LeaseConfig,
        now: u64,
        mono: u64,
    ) {
        let fresh = enter_window(issuer, cfg, now, mono);
        self.window = Some(Window {
            mono: fresh.mono.max(self.window.map_or(0, |w| w.mono)),
            ..fresh
        });
    }

    /// A repo-key rotation landed (`LeaseState::rotate_repo_key`): it ended every
    /// earlier lease and the recovered window. (The claim's floor binds nothing while
    /// the rotation ends its lease, and the next lease starts a new claim.)
    pub fn rotated(&mut self) {
        self.window = None;
    }

    /// The wall time before which a lease some runtime may hold could still bind, as
    /// the device `device_id` would reckon taking the lease itself ([`Self::until`]),
    /// with the stored bound (expiry plus skew) while a runtime holds and any recovered
    /// window ([`LeaseDriver::lease_bound`]). `None` once nothing binds.
    pub fn bound(&self, issuer: &LeaseState, device_id: &str, now: u64, mono: u64) -> Option<u64> {
        let runtime_holds = issuer.current().is_some_and(|c| c.holder != device_id);
        let by_mono = self.until(issuer, device_id, device_id, now, mono);
        let wall = issuer.binds_until().filter(|_| runtime_holds);
        [by_mono, wall, issuer.recovered_until()]
            .into_iter()
            .flatten()
            .filter(|&u| now < u)
            .max()
    }

    /// The lease this process last issued, if any.
    pub fn last_issued(&self) -> Option<&Issued> {
        self.issued.as_ref()
    }
}

/// The floor of a stored claim whose latest lease is `epoch`, issued before this
/// driver started at `(now, mono)` (D2): on the wall clock, the later of one full
/// window from now and the stored lease's bound (its furthest expiry plus skew); on
/// the monotonic clock, the same span from now. The window is the longest an
/// outstanding lease could run ([`longest_window`], A4-R3, A4-R10). So a lowered lease
/// length never shortens the wait for a lease already issued, and a wall clock stepped
/// either way never ends it early.
fn restart_claim(issuer: &LeaseState, cfg: &LeaseConfig, epoch: u64, now: u64, mono: u64) -> Claim {
    let (length, skew) = longest_window(cfg, issuer);
    let window = now.saturating_add(length).saturating_add(skew);
    let wall = window.max(issuer.binds_until().unwrap_or(0));
    // A lease issued before the start runs out within the window of real time, plus
    // the furthest an issuer's clock may have run ahead: a wall clock behind at the
    // start (before NTP) must not stretch the monotonic wait past that. The wall bound
    // still holds on the wall clock (A4-R9).
    let span = (wall - now).min(mono_cap(cfg, issuer));
    Claim {
        epoch,
        mono: mono.saturating_add(span),
        wall: Some(wall),
    }
}

struct Inner {
    issuer: LeaseState,
    holder: LeaseState,
    /// The device's own lease, as last accepted by this process.
    own: Option<Lease>,
    wait: LeaseWait,
    stale_state: bool,
    push_error: Option<String>,
    epoch_checked: bool,
    waiting_until: Option<u64>,
    tids: TidGenerator,
    /// The runtime's maximum lease from its last identity (not persisted).
    runtime_max: Option<u64>,
}

#[cfg(any(test, feature = "testkit"))]
type Hook = Box<dyn Fn() -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

pub struct LeaseDriver {
    vault: Arc<Vault>,
    store: Arc<Mutex<Store>>,
    client: Arc<RuntimeClient>,
    replica: Arc<Replica>,
    clock: Arc<dyn Clock>,
    cfg: LeaseConfig,
    device_id: String,
    inner: tokio::sync::Mutex<Inner>,
    #[cfg(any(test, feature = "testkit"))]
    before_push: Mutex<Option<Hook>>,
}

/// The longest window an outstanding lease or recovered window could have, as
/// `(length, skew)`: the longest of the configured length, the stored bound config's
/// (the longer one kept when the config was shortened, A4-R10) and the stored lease's
/// own span, and the largest of their skews and every recorded lease's (A4-R3).
fn longest_window(cfg: &LeaseConfig, issuer: &LeaseState) -> (u64, u64) {
    let stored = issuer.bound_config();
    let cur = issuer.current();
    let length = cfg
        .length_micros
        .max(stored.length_micros)
        .max(cur.map_or(0, |c| c.expires.saturating_sub(c.not_before)));
    let skew = cfg
        .skew_margin_micros
        .max(stored.skew_margin_micros)
        .max(issuer.max_skew())
        .max(cur.map_or(0, |c| issuer.skew_for(c)));
    (length, skew)
}

/// The longest span of real time a lease issued before now, or a recovered window
/// entered now, can bind: [`longest_window`], plus the furthest an issuer's clock may
/// run ahead. A monotonic wait is never longer, whatever a wall clock behind at the
/// time made the wall bound look like (A4-R9).
fn mono_cap(cfg: &LeaseConfig, issuer: &LeaseState) -> u64 {
    let (length, skew) = longest_window(cfg, issuer);
    length.saturating_add(skew).saturating_add(MAX_FUTURE_SKEW)
}

/// Run a signing step on a blocking thread: an enclave key may wait on the user.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .expect("signing task panicked")
}

impl LeaseDriver {
    /// Load the lease states from the store; a missing issuer state starts recovered
    /// (S5), a missing holder state starts empty. Both know the stored device list.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        vault: Arc<Vault>,
        store: Arc<Mutex<Store>>,
        client: Arc<RuntimeClient>,
        replica: Arc<Replica>,
        clock: Arc<dyn Clock>,
        cfg: LeaseConfig,
        device_id: &str,
        rotation_keys: Vec<String>,
    ) -> Result<LeaseDriver, DriverError> {
        Self::build(
            vault,
            store,
            client,
            replica,
            clock,
            cfg,
            device_id,
            rotation_keys,
            None,
        )
    }

    /// [`Self::new`] for a driver replacing `carried`'s in the same process (a rebuild,
    /// a switch): it keeps the process's start, the issue record and the recovered
    /// window as they stand, neither started again nor shortened (A4-R2, A4-R11).
    #[allow(clippy::too_many_arguments)]
    pub fn replacing(
        vault: Arc<Vault>,
        store: Arc<Mutex<Store>>,
        client: Arc<RuntimeClient>,
        replica: Arc<Replica>,
        clock: Arc<dyn Clock>,
        cfg: LeaseConfig,
        device_id: &str,
        rotation_keys: Vec<String>,
        carried: Carried,
    ) -> Result<LeaseDriver, DriverError> {
        Self::build(
            vault,
            store,
            client,
            replica,
            clock,
            cfg,
            device_id,
            rotation_keys,
            Some(carried),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        vault: Arc<Vault>,
        store: Arc<Mutex<Store>>,
        client: Arc<RuntimeClient>,
        replica: Arc<Replica>,
        clock: Arc<dyn Clock>,
        cfg: LeaseConfig,
        device_id: &str,
        rotation_keys: Vec<String>,
        carried: Option<Carried>,
    ) -> Result<LeaseDriver, DriverError> {
        let now = clock.now_micros();
        let mono_start = clock.monotonic_micros();
        let did = client.did.clone();
        let repo_key = vault.repo_signer().public();
        let mut s = lock(&store);
        let list = s.device_list()?.ok_or(DriverError::NoDeviceList)?;
        let fresh = |recovered: bool| -> Result<LeaseState, DriverError> {
            let mut st = if recovered {
                LeaseState::recovered(&did, rotation_keys.clone(), repo_key.clone(), cfg, now)
            } else {
                LeaseState::genesis(&did, rotation_keys.clone(), repo_key.clone(), cfg)
            };
            st.set_device_list(&list, now)?;
            Ok(st)
        };
        let mut issuer = match s.issuer_state()? {
            Some(st) => st,
            None => fresh(true)?,
        };
        let wait = LeaseWait::load(&mut issuer, &cfg, now, mono_start, carried);
        let mut holder = match s.holder_state()? {
            Some(st) => st,
            None => fresh(false)?,
        };
        // The device accepts its own self-leases, which are at most the configured
        // length (decision 7).
        holder.adopt_config(cfg);
        s.transaction(|tx| {
            tx.set_issuer_state(&issuer)?;
            tx.set_holder_state(&holder)
        })?;
        drop(s);
        let tids = TidGenerator::new(clock.clone(), &mut rand_core::OsRng);
        Ok(LeaseDriver {
            vault,
            store,
            client,
            replica,
            clock,
            cfg,
            device_id: device_id.to_string(),
            inner: tokio::sync::Mutex::new(Inner {
                issuer,
                holder,
                own: None,
                wait,
                stale_state: false,
                push_error: None,
                epoch_checked: false,
                waiting_until: None,
                tids,
                runtime_max: None,
            }),
            #[cfg(any(test, feature = "testkit"))]
            before_push: Mutex::new(None),
        })
    }

    /// Run `f` just before each push (tests: a runtime commit landing late).
    #[cfg(any(test, feature = "testkit"))]
    pub fn set_before_push(&self, f: Hook) {
        *self.before_push.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        lock(&self.store)
    }

    pub async fn status(&self) -> Result<LeaseStatus, DriverError> {
        let st = self.inner.lock().await;
        let s = self.store();
        let cur = st.issuer.current();
        Ok(LeaseStatus {
            holder: cur.map(|c| c.holder.clone()),
            expires: cur.map(|c| c.expires),
            waiting_until: st.waiting_until,
            queued: s.queued()?.len(),
            provisional: s.provisional()?.0.len(),
            stale_state: st.stale_state,
            push_error: st.push_error.clone(),
            configured_length: self.cfg.length_micros,
            runtime_max_lease: st.runtime_max,
        })
    }

    /// The lease this process last issued, if any.
    pub async fn issued(&self) -> Option<Issued> {
        self.inner.lock().await.wait.last_issued().cloned()
    }

    /// What a driver replacing this one in the same process (a rebuild, a switch)
    /// must keep binding: this driver's [`LeaseWait`] (F6, D2, A4-R2).
    pub async fn carry(&self) -> Carried {
        self.inner.lock().await.wait.clone()
    }

    /// [`LeaseWait::until`] for `holder` now, shown as what the driver waits for.
    fn wait_for(&self, st: &mut Inner, holder: &str) -> Option<u64> {
        let until = st.wait.until(
            &st.issuer,
            holder,
            &self.device_id,
            self.clock.now_micros(),
            self.clock.monotonic_micros(),
        );
        if until.is_some() {
            st.waiting_until = until;
        }
        until
    }

    /// The wall time before which a lease some runtime may hold could still bind, as
    /// the device itself would reckon a takeover: the stored bound (expiry plus skew),
    /// the monotonic floor of a lease this process issued or of one issued before this
    /// driver started, and any recovered window (D1, D2). `None` once nothing binds: no
    /// runtime holds a lease, it released, or a repo-key rotation ended it. A
    /// deployment that finds a runtime dead after its grants were released sets it
    /// aside only after this.
    pub async fn lease_bound(&self) -> Result<Option<u64>, DriverError> {
        let mut st = self.inner.lock().await;
        self.bound(&mut st)
    }

    /// Hold the grants for `reason` unless a lease some runtime may hold still binds
    /// ([`Self::lease_bound`]): checked and held under the one lock a tick leases
    /// under, so no tick leases the runtime between the check and the hold (A4-R5).
    /// The bound, if one binds, and then nothing is held.
    pub async fn hold_grants_unless_bound(&self, reason: &str) -> Result<Option<u64>, DriverError> {
        let mut st = self.inner.lock().await;
        if let Some(until) = self.bound(&mut st)? {
            return Ok(Some(until));
        }
        self.hold(reason)?;
        Ok(None)
    }

    fn bound(&self, st: &mut Inner) -> Result<Option<u64>, DriverError> {
        // What the lease driver shows it waits for is its own business, so nothing
        // is shown.
        Ok(st.wait.bound(
            &st.issuer,
            &self.device_id,
            self.clock.now_micros(),
            self.clock.monotonic_micros(),
        ))
    }

    /// Persist both lease states in one transaction.
    fn persist(&self, st: &Inner) -> Result<(), StoreError> {
        self.store().transaction(|tx| {
            tx.set_issuer_state(&st.issuer)?;
            tx.set_holder_state(&st.holder)
        })
    }

    /// The head new device commits go on, and the rev a lease for the device names:
    /// the provisional head if there is one, else the replica head.
    fn local_head(&self) -> Result<(Cid, Tid), DriverError> {
        let s = self.store();
        let (replica, rev) = s.replica_head()?.ok_or(DriverError::NoReplica)?;
        match s.provisional_head()? {
            Some(h) => {
                let r = Repo::load(&*s, h).map_err(|e| DriverError::Repo(e.to_string()))?;
                Ok((h, r.commit.rev))
            }
            None => Ok((replica, rev)),
        }
    }

    fn hand_back_pending(&self, st: &Inner) -> Result<bool, DriverError> {
        let provisional = {
            let s = self.store();
            s.provisional_head()?.is_some() || s.resigned()?.is_some()
        };
        let device_holds = st
            .issuer
            .current()
            .is_some_and(|c| c.holder == self.device_id);
        Ok(provisional || device_holds)
    }

    /// Refuse once the store records a tombstone this device made: checked wherever a
    /// lease is issued or a commit signed, so no path (a grant, a self-lease, a
    /// takeover, a queued op, a rebase, a re-sign) gets past it.
    fn ensure_not_ended(&self) -> Result<(), DriverError> {
        match self.store().tombstoned()? {
            Some(t) => Err(DriverError::Tombstoned {
                did: t.did,
                cid: t.op_cid,
            }),
            None => Ok(()),
        }
    }

    /// Every 30 s.
    pub async fn tick(&self) -> Result<Tick, DriverError> {
        let mut st = self.inner.lock().await;
        if let Some(t) = self.store().tombstoned()? {
            return Ok(Tick::Tombstoned(t.did));
        }
        lift_stale(&mut self.store())?;
        if let Some(reason) = self.store().grants_held()? {
            return Ok(Tick::GrantsHeld(reason));
        }
        let id = match self.client.identity().await {
            Ok(id) => id,
            Err(e) if e.is_unreachable() => return self.offline(&mut st).await,
            Err(e) => return Err(e.into()),
        };
        if id.did != self.client.did {
            return Ok(Tick::WrongRuntime);
        }
        // Decision 7: issue the configured lease, no longer than this runtime accepts.
        st.runtime_max = id.max_lease_micros;
        let want = issue_config(&self.cfg, st.issuer.config(), id.max_lease_micros);
        if st.issuer.adopt_config(want) {
            self.persist(&st)?;
        }
        if self.hand_back_pending(&st)? {
            return self.hand_back(&mut st).await;
        }
        if !st.epoch_checked {
            st.epoch_checked = true;
            // After a rotation no earlier lease binds, known or not.
            if id.holder_epoch > Some(st.issuer.highest_epoch()) && !st.issuer.ended_by_rotation() {
                // The runtime holds a lease this state never issued: lost or older state.
                // It enters the recovered window, bounds kept, on both clocks (D2).
                let inner = &mut *st;
                inner.wait.observed_unknown(
                    &mut inner.issuer,
                    &self.cfg,
                    self.clock.now_micros(),
                    self.clock.monotonic_micros(),
                );
                st.stale_state = true;
                self.persist(&st)?;
            }
        }
        // Renew first: nothing queued may hold up the lease (F3).
        let t = self.renew(&mut st, &id).await?;
        self.flush_queue().await?;
        Ok(t)
    }

    /// Write the queued ops through the runtime, now that it is back, oldest first and
    /// one at a time. An op the runtime refuses for good (a 4xx that is not about the
    /// lease or auth) is set aside as overwritten with the runtime's reason, so it
    /// blocks neither the ops after it nor later writes (F3).
    async fn flush_queue(&self) -> Result<(), DriverError> {
        loop {
            let front = self.store().queue_front()?;
            let Some((qid, op, time, upsert)) = front else {
                break;
            };
            match self.send(std::slice::from_ref(&op), upsert).await {
                Ok(_) => self.store().transaction(|tx| tx.dequeue(qid))?,
                Err(e) if refused(&e) => {
                    let reason = e.to_string();
                    eprintln!(
                        "pdsswarm: queued op {} refused by the runtime, kept as overwritten: {reason}",
                        op.path()
                    );
                    self.store().transaction(|tx| {
                        tx.set_aside(&op, time, &reason)?;
                        tx.dequeue(qid)
                    })?;
                }
                // Not yet (cut off, unleased, a server error): next tick.
                Err(e) => {
                    if !e.is_unreachable() && e.error_name() != Some("RepoReadOnly") {
                        eprintln!("pdsswarm: queued op {} not written yet: {e}", op.path());
                    }
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Write `ops` through the runtime; as upserts, which the runtime decides under its
    /// writer lock, when `upsert` (A2-R7).
    async fn send(&self, ops: &[WriteOp], upsert: bool) -> Result<Head, ClientError> {
        if upsert {
            self.client.upsert(ops).await
        } else {
            self.client.write(ops, None).await
        }
    }

    /// Lease the runtime when it needs it or less than half the lease remains.
    async fn renew(&self, st: &mut Inner, id: &Identity) -> Result<Tick, DriverError> {
        let now = self.clock.now_micros();
        if let Some(cur) = st.issuer.current() {
            // Half of the lease in force, not of the config: the config may have changed
            // since it was issued (decision 7).
            let half = cur.expires.saturating_sub(cur.not_before) / 2;
            if cur.holder == id.holder_id
                && !id.needs_lease
                && cur.expires.saturating_sub(now) >= half
            {
                st.waiting_until = None;
                return Ok(Tick::Held);
            }
        }
        let head = self.store().replica_head()?.map(|(_, r)| r);
        let mut retried = false;
        loop {
            let lease = match self.issue(st, &id.holder_id, head).await? {
                Ok(l) => l,
                Err(until) => return Ok(Tick::Waiting { until }),
            };
            match self.grant(id, &lease).await {
                Ok(epoch) => return Ok(Tick::Renewed { epoch }),
                Err(e) if e.error_name() == Some("StaleLease") && !retried => {
                    // The runtime has seen a higher epoch (N10): issue above it.
                    retried = true;
                    let theirs = self.client.identity().await?.holder_epoch.unwrap_or(0);
                    let now = self.clock.now_micros();
                    if theirs >= now {
                        st.waiting_until = Some(theirs + 1);
                        return Ok(Tick::Waiting { until: theirs + 1 });
                    }
                }
                Err(e) if e.is_unreachable() => return Ok(Tick::Unreachable),
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Issue a lease to `holder` and commit the issuer state before returning it.
    /// `Ok(Err(until))` when the current lease still binds.
    async fn issue(
        &self,
        st: &mut Inner,
        holder: &str,
        head: Option<Tid>,
    ) -> Result<Result<Lease, u64>, DriverError> {
        self.ensure_not_ended()?;
        // Every lease is issued past this process's floors (A4-R13): for a new holder,
        // the old claim must have run out by the monotonic clock too, not just by a
        // wall clock that may step (F6); one found stored binds a full window from the
        // start (D2).
        if let Some(until) = self.wait_for(st, holder) {
            return Ok(Err(until));
        }
        let now = self.clock.now_micros();
        let signer = self.vault.lease_signer();
        let holder_s = holder.to_string();
        let mut issuer = st.issuer.clone();
        let (issuer, r) = blocking(move || {
            let r = issuer.issue(&holder_s, now, head, &*signer);
            (issuer, r)
        })
        .await;
        let lease = match r {
            Ok(l) => l,
            Err(LeaseError::NotExpired { until })
            | Err(LeaseError::ClockBehind { not_before: until }) => {
                st.waiting_until = Some(until);
                return Ok(Err(until));
            }
            Err(e) => return Err(e.into()),
        };
        // Durable before it is sent or used.
        self.store()
            .transaction(|tx| tx.set_issuer_state(&issuer))?;
        st.wait
            .issued(&st.issuer, &lease.body, self.clock.monotonic_micros());
        st.issuer = issuer;
        st.waiting_until = None;
        Ok(Ok(lease))
    }

    /// Send a lease to the runtime, with the repo key sealed in if it needs one.
    async fn grant(&self, id: &Identity, lease: &Lease) -> Result<u64, ClientError> {
        let sealed = if id.needs_lease {
            Some(seal_key(
                id,
                lease.body.epoch,
                &self.vault.repo_key_bytes(),
            )?)
        } else {
            None
        };
        self.client.grant(lease, sealed.as_ref()).await
    }

    /// Make sure the device holds a lease it may sign under, with at least a minute of
    /// signing left: take it over from the runtime or renew its own. `Ok(Some(until))`
    /// when it may not yet.
    async fn ensure_own(&self, st: &mut Inner) -> Result<Option<u64>, DriverError> {
        let (_, head_rev) = self.local_head()?;
        let now = self.clock.now_micros();
        if st.own.is_some()
            && st
                .holder
                .may_sign(&self.device_id, &*self.clock, Some(&head_rev))
        {
            let left = st
                .holder
                .current()
                .map(|c| {
                    c.expires
                        .saturating_sub(st.holder.skew_for(c))
                        .saturating_sub(now)
                })
                .unwrap_or(0);
            if left >= SELF_RENEW_MARGIN {
                return Ok(None);
            }
        }
        let lease = match self
            .issue(st, &self.device_id.clone(), Some(head_rev))
            .await?
        {
            Ok(l) => l,
            Err(until) => return Ok(Some(until)),
        };
        let mut holder = st.holder.clone();
        holder.accept(lease.clone(), &*self.clock)?;
        self.store()
            .transaction(|tx| tx.set_holder_state(&holder))?;
        st.holder = holder;
        st.own = Some(lease);
        Ok(None)
    }

    /// Cut off: sign the queued ops if the device holds, or may take, the lease.
    async fn offline(&self, st: &mut Inner) -> Result<Tick, DriverError> {
        if self.store().queued()?.is_empty() {
            return Ok(Tick::Unreachable);
        }
        if let Some(until) = self.ensure_own(st).await? {
            return Ok(Tick::Waiting { until });
        }
        let n = self.sign_queued(st)?;
        Ok(Tick::Signed { commits: n })
    }

    /// Sign every queued op, one commit each, as provisional commits on the local head.
    fn sign_queued(&self, st: &mut Inner) -> Result<usize, DriverError> {
        self.ensure_not_ended()?;
        let (head, head_rev) = self.local_head()?;
        if !st
            .holder
            .may_sign(&self.device_id, &*self.clock, Some(&head_rev))
        {
            return Ok(0);
        }
        let (replica, _) = self.store().replica_head()?.ok_or(DriverError::NoReplica)?;
        let signer = self.vault.repo_signer();
        let tids = &mut st.tids;
        let n = self.store().transaction(|tx| {
            let ops = tx.take_queued()?;
            let (mut commits, pushed) = tx.provisional()?;
            if tx.provisional_base()?.is_none() {
                tx.set_provisional_base(&replica)?;
            }
            let mut repo = Repo::load(&*tx, head).map_err(repo_err)?;
            let mut n = 0;
            for (op, time, upsert) in ops {
                let op = if upsert {
                    let has = repo
                        .mst
                        .get(&*tx, &op.path())
                        .map_err(|e| repo_err(e.into()))?;
                    as_put(op, has.is_some())
                } else {
                    op
                };
                let rev = tids
                    .next_after(&repo.commit.rev)
                    .map_err(|e| StoreError::Repo(e.to_string()))?;
                match repo.apply_writes(tx, std::slice::from_ref(&op), &*signer, rev) {
                    Ok((next, _)) => {
                        repo = next;
                        commits.push(pdsswarm_core::rebase::ProvisionalCommit {
                            ops: vec![(op, time)],
                            rev,
                        });
                        n += 1;
                    }
                    // An op that does not apply (a bad path, a delete of nothing):
                    // set aside with why, as a refused one is.
                    Err(e @ RepoError::InvalidPath(_)) => {
                        eprintln!("pdsswarm: queued op {} set aside: {e}", op.path());
                        tx.set_aside(&op, time, &e.to_string())?;
                    }
                    Err(RepoError::Mst(e)) if !matches!(e, MstError::Store(_)) => {
                        eprintln!("pdsswarm: queued op {} set aside: {e}", op.path());
                        tx.set_aside(&op, time, &e.to_string())?;
                    }
                    Err(e) => return Err(repo_err(e)),
                }
            }
            if n > 0 {
                tx.set_provisional(&repo.head, &commits, &pushed)?;
            }
            Ok(n)
        })?;
        Ok(n)
    }

    /// Reconnect: rebase the provisional commits over the runtime's tail, push them
    /// under the device's lease, release, and lease the runtime again.
    async fn hand_back(&self, st: &mut Inner) -> Result<Tick, DriverError> {
        // The lease went back to the runtime already (a crash after it was issued).
        // Whether the push landed is read from the runtime, never inferred from who the
        // issuer names (survey item 4): the runtime's head is the last pushed commit.
        // Without that evidence the record stays: under another holder's lease the
        // follower clears it when the pushed commits come back; with no lease in force
        // the push is made again under the device's own.
        let current = st.issuer.current().map(|c| c.holder.clone());
        if current.as_deref() != Some(self.device_id.as_str()) {
            let (remote, _) = self.client.get_latest_commit().await?;
            let landed = {
                let s = self.store();
                let (commits, pushed) = s.provisional()?;
                s.provisional_head()? == Some(remote)
                    || pushed.get(&remote).is_some_and(|&i| i + 1 == commits.len())
            };
            if landed || current.is_some() {
                if landed {
                    self.store().transaction(|tx| tx.clear_provisional())?;
                }
                let id = self.client.identity().await?;
                let t = self.renew(st, &id).await?;
                // The runtime signs under its own lease: what was queued meanwhile
                // goes through it, never held behind a record that waits for its
                // evidence (review S4).
                self.flush_queue().await?;
                return Ok(t);
            }
        }
        for _ in 0..MAX_PUSH_ATTEMPTS {
            if let Some(until) = self.ensure_own(st).await? {
                return Ok(Tick::Waiting { until });
            }
            // 2. The follower must have the runtime's whole chain.
            let (mut remote, _) = self.client.get_latest_commit().await?;
            let resigned = self.store().resigned()?;
            if let Some(r) = resigned {
                match self.push_resigned(st, r, remote).await? {
                    Ok(r) => remote = r,
                    Err(t) => return Ok(t),
                }
            }
            if let Some(t) = self.caught_up(&remote).await? {
                return Ok(t);
            }
            // 3. Rebase, and record the result before anything is pushed.
            let events = self.rebase_onto(st, remote)?;
            // 4. Push under the device's lease.
            let head = match &events {
                None => remote,
                Some(evs) => {
                    #[cfg(any(test, feature = "testkit"))]
                    {
                        let hook = self
                            .before_push
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .as_ref()
                            .map(|f| f());
                        if let Some(h) = hook {
                            h.await;
                        }
                    }
                    let lease = st.own.clone().expect("ensure_own leaves a lease");
                    match self.client.push(&lease, evs).await {
                        Ok(h) => h.commit,
                        Err(e) if e.is_unreachable() => return Ok(Tick::Unreachable),
                        // The runtime's head moved (a late commit): catch up, rebase again.
                        Err(e) if e.error_name() == Some("InvalidChain") => continue,
                        Err(e @ ClientError::Api { .. }) => {
                            let msg = e.to_string();
                            eprintln!("pdsswarm: the runtime refused the push: {msg}");
                            st.push_error = Some(msg.clone());
                            return Ok(Tick::PushRefused(msg));
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            };
            return self.release_and_regrant(st, head).await;
        }
        Ok(Tick::CatchingUp)
    }

    /// Wait for the replica head to reach `remote`. `Some(tick)` if it does not.
    async fn caught_up(&self, remote: &Cid) -> Result<Option<Tick>, DriverError> {
        let deadline = tokio::time::Instant::now() + CATCH_UP_WAIT;
        loop {
            let (head, halt) = {
                let s = self.store();
                (s.replica_head()?.map(|h| h.0), s.halt()?)
            };
            if let Some(h) = halt {
                return Ok(Some(Tick::Halted(h)));
            }
            if head.as_ref() == Some(remote) {
                return Ok(None);
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(Some(Tick::CatchingUp));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // (The follower alone moves the replica head; this only watches it.)
    }

    /// Rebase the provisional commits onto `remote` and store the result, the `pushed`
    /// map and the overwritten records in one transaction. The commits to push, if any.
    fn rebase_onto(
        &self,
        st: &mut Inner,
        remote: Cid,
    ) -> Result<Option<Vec<CommitEvent>>, DriverError> {
        self.ensure_not_ended()?;
        let signer = self.vault.repo_signer();
        let keys = self.repo_keys(&*signer);
        let tids = &mut st.tids;
        let out = self.store().transaction(|tx| {
            let (commits, pushed) = tx.provisional()?;
            let Some(base) = tx.provisional_base()? else {
                return Ok(None);
            };
            if commits.is_empty() {
                return Ok(None);
            }
            let r = match rebase_with_keys(
                tx, base, remote, &keys, &commits, &pushed, &*signer, tids,
            ) {
                Ok(r) => r,
                // Nothing of a failed rebase is kept.
                Err(RebaseError::Repo(e)) => return Err(repo_err(e)),
                Err(e) => return Err(StoreError::Repo(e.to_string())),
            };
            let events = r
                .commits
                .iter()
                .map(|d| d.to_event(&*tx))
                .collect::<Result<Vec<_>, _>>()
                .map_err(repo_err)?;
            for o in &r.overwritten {
                tx.add_overwritten(o)?;
            }
            tx.set_provisional(&r.repo.head, &commits, &r.pushed)?;
            Ok((!events.is_empty()).then_some(events))
        })?;
        Ok(out)
    }

    /// Hand-back step 5: release the device's lease on `head`, lease the runtime, grant,
    /// then drop the provisional record.
    async fn release_and_regrant(&self, st: &mut Inner, head: Cid) -> Result<Tick, DriverError> {
        let rev = {
            let s = self.store();
            match s.get_commit_rev(&head) {
                Some(r) => r,
                None => return Err(DriverError::Repo(format!("no commit {head}"))),
            }
        };
        let signer = self.vault.repo_signer();
        let mut holder = st.holder.clone();
        let mut issuer = st.issuer.clone();
        let rel = holder.release(&self.device_id, Some(rev), &*signer)?;
        issuer.record_release(&rel)?;
        self.store().transaction(|tx| {
            tx.set_holder_state(&holder)?;
            tx.set_issuer_state(&issuer)
        })?;
        st.holder = holder;
        st.issuer = issuer;
        st.own = None;
        let id = self.client.identity().await?;
        let lease = match self.issue(st, &id.holder_id, Some(rev)).await? {
            Ok(l) => l,
            Err(until) => return Ok(Tick::Waiting { until }),
        };
        let epoch = self.grant(&id, &lease).await?;
        self.store().transaction(|tx| tx.clear_provisional())?;
        st.push_error = None;
        Ok(Tick::HandedBack { head, epoch })
    }

    /// A write: through the runtime when it is reachable and leased (it signs);
    /// otherwise queued, and signed at once if the device may sign. While grants are
    /// held (a rotation) it is only queued.
    pub async fn write(&self, ops: Vec<WriteOp>) -> Result<WriteOutcome, DriverError> {
        self.write_as(ops, false).await
    }

    /// A put: `op` (a create) is a create or an update by whether the record exists in
    /// the head it is applied to, decided there and not now: by the runtime under its
    /// writer lock, or offline against the device's own head (A2-R4, A2-R7). Otherwise as [`Self::write`].
    pub async fn put(&self, op: WriteOp) -> Result<WriteOutcome, DriverError> {
        self.write_as(vec![op], true).await
    }

    async fn write_as(&self, ops: Vec<WriteOp>, upsert: bool) -> Result<WriteOutcome, DriverError> {
        let mut st = self.inner.lock().await;
        // Neither sent nor queued: no commit for a tombstoned DID, now or later.
        self.ensure_not_ended()?;
        let held = self.store().grants_held()?.is_some();
        if !held && !self.hand_back_pending(&st)? && self.store().queued()?.is_empty() {
            match self.send(&ops, upsert).await {
                Ok(h) => return Ok(WriteOutcome::Written(h)),
                Err(e) if e.is_unreachable() || e.error_name() == Some("RepoReadOnly") => {}
                Err(e) => return Err(e.into()),
            }
        }
        let now = self.clock.now_micros();
        self.store().transaction(|tx| {
            for op in &ops {
                if upsert {
                    tx.queue_put(op, now)?;
                } else {
                    tx.queue(op, now)?;
                }
            }
            Ok(())
        })?;
        if !held
            && self
                .client
                .identity()
                .await
                .is_err_and(|e| e.is_unreachable())
        {
            if let Tick::Signed { commits } = self.offline(&mut st).await? {
                if commits > 0 {
                    let (head, _) = self.local_head()?;
                    return Ok(WriteOutcome::Provisional { head });
                }
            }
        }
        Ok(WriteOutcome::Queued)
    }

    /// The replica follower this driver waits on.
    pub fn replica(&self) -> &Arc<Replica> {
        &self.replica
    }

    /// The runtime this driver leases.
    pub fn client(&self) -> &Arc<RuntimeClient> {
        &self.client
    }

    /// Every key a commit in the repo's history may be signed with: `signer`'s (the
    /// current repo key) first, then the retired ones.
    fn repo_keys(&self, signer: &dyn pdsswarm_core::crypto::Signer) -> Vec<PublicKey> {
        let mut keys = vec![signer.public()];
        keys.extend(
            self.vault
                .retired_repo_keys()
                .iter()
                .filter_map(|k| PublicKey::from_did_key(k).ok()),
        );
        keys
    }

    /// Grant nothing to any runtime until [`Self::release_grants`] with the same
    /// `reason`, across restarts (S1). Ticks do nothing meanwhile, and writes are only
    /// queued. A hold for another reason (an overridden recovery, say) is never
    /// replaced: [`DriverError::HeldElsewhere`].
    pub async fn hold_grants(&self, reason: &str) -> Result<(), DriverError> {
        let _st = self.inner.lock().await;
        self.hold(reason)
    }

    /// [`Self::hold_grants`]'s write, under the caller's lock.
    fn hold(&self, reason: &str) -> Result<(), DriverError> {
        self.store().transaction(|tx| {
            lift_stale_hold(tx)?;
            if let Some(r) = tx.override_hold()? {
                return Ok(Err(DriverError::HeldElsewhere(r)));
            }
            match tx.operation_hold()? {
                Some(r) if r == reason => Ok(Ok(())),
                Some(r) => Ok(Err(DriverError::HeldElsewhere(r))),
                None => tx.set_grants_held(reason).map(Ok),
            }
        })?
    }

    /// Lift the hold placed for `reason`; a hold for another reason stays in force.
    pub async fn release_grants(&self, reason: &str) -> Result<(), DriverError> {
        self.release_grants_with(reason, |_| Ok(())).await
    }

    /// [`Self::release_grants`], with `with` written in the same transaction: an
    /// operation's journal goes with its hold, so no crash leaves one without the other.
    pub async fn release_grants_with(
        &self,
        reason: &str,
        with: impl FnOnce(&mut Tx) -> Result<(), StoreError>,
    ) -> Result<(), DriverError> {
        let _st = self.inner.lock().await;
        self.store().transaction(|tx| {
            if tx.operation_hold()?.as_deref() == Some(reason) {
                tx.clear_grants_held()?;
            }
            with(tx)
        })?;
        Ok(())
    }

    /// Rotation: have the runtime stop signing and record its release (see
    /// [`RotationRelease`]).
    pub async fn release_for_rotation(&self) -> Result<RotationRelease, DriverError> {
        let mut st = self.inner.lock().await;
        if st
            .issuer
            .current()
            .is_some_and(|c| c.holder == self.device_id)
        {
            return Ok(RotationRelease::SelfHeld);
        }
        let (rel, head) = match self.client.release().await {
            Ok(r) => r,
            Err(e) if e.is_unreachable() => {
                return Ok(RotationRelease::CutOff(format!("is unreachable ({e})")))
            }
            Err(e) if e.error_name() == Some("NotHolder") => {
                return Ok(RotationRelease::CutOff(
                    "holds no lease to release (NotHolder)".into(),
                ))
            }
            Err(e) => return Err(e.into()),
        };
        let mut issuer = st.issuer.clone();
        // A release for a lease this state does not know changes nothing here; the
        // rotation ends that lease anyway.
        if issuer.record_release(&rel).is_ok() {
            self.store()
                .transaction(|tx| tx.set_issuer_state(&issuer))?;
            st.issuer = issuer;
        }
        Ok(RotationRelease::Released(head.map(|h| h.commit)))
    }

    /// Wait (up to [`CATCH_UP_WAIT`]) for the follower to reach `head`.
    pub async fn wait_for_replica(&self, head: &Cid) -> Result<Option<Tick>, DriverError> {
        self.caught_up(head).await
    }

    /// The rotation to `new_key` is confirmed, and `at` is the device's time after the
    /// confirmation: both lease states record it, so every earlier lease has ended and
    /// releases verify with the new key.
    pub async fn rotate_states(&self, new_key: PublicKey, at: u64) -> Result<(), DriverError> {
        let mut st = self.inner.lock().await;
        let mut issuer = st.issuer.clone();
        let mut holder = st.holder.clone();
        issuer.rotate_repo_key(new_key.clone(), at);
        holder.rotate_repo_key(new_key, at);
        self.store().transaction(|tx| {
            tx.set_issuer_state(&issuer)?;
            tx.set_holder_state(&holder)
        })?;
        st.issuer = issuer;
        st.holder = holder;
        st.own = None;
        st.wait.rotated();
        Ok(())
    }

    /// After the rotation: lease the device at once, sign a new head over the replica
    /// head's data with the (promoted) repo key, and rebase any provisional commits
    /// onto it (S10). The new head becomes the replica head with the snapshot marker
    /// (the runtime's echo of it is history) and is recorded as `resigned` until a
    /// runtime holds it. The follower then verifies under the new key. Done already
    /// (the replica head verifies under the repo key) changes nothing.
    pub async fn resign_for_rotation(&self) -> Result<(), DriverError> {
        let mut st = self.inner.lock().await;
        self.ensure_not_ended()?;
        let signer = self.vault.repo_signer();
        let key = signer.public();
        let done = {
            let s = self.store();
            let (head, _) = s.replica_head()?.ok_or(DriverError::NoReplica)?;
            pdsswarm_core::repo::verify_commit(&*s, &head, &key).is_ok()
        };
        if !done {
            if let Some(until) = self.ensure_own(&mut st).await? {
                return Err(DriverError::NotYet(until));
            }
            let keys = self.repo_keys(&*signer);
            let tids = &mut st.tids;
            self.store().transaction(|tx| {
                let (head, rev) = tx
                    .replica_head()?
                    .ok_or_else(|| StoreError::Repo("no replica head".into()))?;
                let repo = Repo::load(&*tx, head).map_err(repo_err)?;
                let next = tids
                    .next_after(&rev)
                    .map_err(|e| StoreError::Repo(e.to_string()))?;
                let resigned = repo.resign(tx, &*signer, next).map_err(repo_err)?;
                let (commits, pushed) = tx.provisional()?;
                if let (Some(base), false) = (tx.provisional_base()?, commits.is_empty()) {
                    let r = match rebase_with_keys(
                        tx,
                        base,
                        resigned.head,
                        &keys,
                        &commits,
                        &pushed,
                        &*signer,
                        tids,
                    ) {
                        Ok(r) => r,
                        Err(RebaseError::Repo(e)) => return Err(repo_err(e)),
                        Err(e) => return Err(StoreError::Repo(e.to_string())),
                    };
                    for o in &r.overwritten {
                        tx.add_overwritten(o)?;
                    }
                    tx.set_provisional(&r.repo.head, &commits, &r.pushed)?;
                }
                tx.set_replica_head(&resigned.head, &resigned.commit.rev)?;
                tx.set_snapshot_rev(&resigned.commit.rev)?;
                tx.set_resigned(&resigned.head)
            })?;
        }
        self.replica.switch_key(key);
        Ok(())
    }

    /// Bring the runtime to the re-signed head `r`: done if it is there; pushed under
    /// the device's lease if it is at the head `r` re-signs. `Err(tick)` otherwise.
    /// Returns the re-signed head the runtime now holds: `r`, or `r` signed again when
    /// its rev lies before the device's current lease (a restart since), which no
    /// runtime would take. No runtime holds `r`, so replacing it moves nothing back.
    async fn push_resigned(
        &self,
        st: &mut Inner,
        mut r: Cid,
        remote: Cid,
    ) -> Result<Result<Cid, Tick>, DriverError> {
        let not_before = st.own.as_ref().map_or(0, |l| l.body.not_before);
        let stale = {
            let s = self.store();
            let repo = Repo::load(&*s, r).map_err(|e| DriverError::Repo(e.to_string()))?;
            remote != r && repo.commit.prev == Some(remote) && repo.commit.rev.micros() < not_before
        };
        if stale {
            let signer = self.vault.repo_signer();
            let tids = &mut st.tids;
            r = self.store().transaction(|tx| {
                let base = Repo::load(&*tx, remote).map_err(repo_err)?;
                let rev = tids
                    .next_after(&base.commit.rev)
                    .map_err(|e| StoreError::Repo(e.to_string()))?;
                let again = base.resign(tx, &*signer, rev).map_err(repo_err)?;
                tx.set_replica_head(&again.head, &again.commit.rev)?;
                tx.set_snapshot_rev(&again.commit.rev)?;
                tx.set_resigned(&again.head)?;
                Ok(again.head)
            })?;
        }
        let ev = {
            let s = self.store();
            let repo = Repo::load(&*s, r).map_err(|e| DriverError::Repo(e.to_string()))?;
            if remote != r && repo.commit.prev != Some(remote) {
                let msg = format!(
                    "the runtime's head {remote} is not the one the re-signed head {r} \
                     extends: rebuild the runtime from this device"
                );
                st.push_error = Some(msg.clone());
                return Ok(Err(Tick::PushRefused(msg)));
            }
            if remote == r {
                None
            } else {
                let diff = CommitDiff {
                    commit: r,
                    rev: repo.commit.rev,
                    prev_data: repo.commit.data,
                    ops: Vec::new(),
                    blocks: [r].into(),
                };
                Some(
                    diff.to_event(&*s)
                        .map_err(|e| DriverError::Repo(e.to_string()))?,
                )
            }
        };
        if let Some(ev) = ev {
            let lease = st.own.clone().expect("ensure_own leaves a lease");
            let mut refreshed = false;
            loop {
                match self.client.push(&lease, std::slice::from_ref(&ev)).await {
                    Ok(_) => break,
                    Err(e) if e.is_unreachable() => return Ok(Err(Tick::Unreachable)),
                    // The runtime may not know the new key yet: it re-reads PLC once.
                    Err(ClientError::Api { .. }) if !refreshed => {
                        refreshed = true;
                        if let Err(e) = self.client.refresh_identity().await {
                            if e.is_unreachable() {
                                return Ok(Err(Tick::Unreachable));
                            }
                        }
                    }
                    Err(e @ ClientError::Api { .. }) => {
                        let msg = e.to_string();
                        eprintln!("pdsswarm: the runtime refused the re-signed head: {msg}");
                        st.push_error = Some(msg.clone());
                        return Ok(Err(Tick::PushRefused(msg)));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        self.store().transaction(|tx| tx.clear_resigned())?;
        Ok(Ok(r))
    }
}

/// A refusal that retrying will not change: a 4xx about the op itself, not the lease
/// (`RepoReadOnly`), auth, or rate limits.
/// An upsert as the write it is where the record does (`has`) or does not exist.
fn as_put(op: WriteOp, has: bool) -> WriteOp {
    match op {
        WriteOp::Create {
            collection,
            rkey,
            record,
        }
        | WriteOp::Update {
            collection,
            rkey,
            record,
        } => {
            if has {
                WriteOp::Update {
                    collection,
                    rkey,
                    record,
                }
            } else {
                WriteOp::Create {
                    collection,
                    rkey,
                    record,
                }
            }
        }
        delete => delete,
    }
}

fn refused(e: &ClientError) -> bool {
    match e {
        ClientError::Api { status, error, .. } => {
            (400..500).contains(status)
                && !matches!(status, 401 | 403 | 408 | 429)
                && error != "RepoReadOnly"
        }
        _ => false,
    }
}

fn lock(store: &Mutex<Store>) -> MutexGuard<'_, Store> {
    store.lock().unwrap_or_else(|e| e.into_inner())
}

/// A store failure inside core comes back as the store's own error (an injected
/// fault included), so the transaction rolls back with it.
fn repo_err(e: RepoError) -> StoreError {
    match e {
        RepoError::Store(b) => b.into(),
        e => StoreError::Repo(e.to_string()),
    }
}

trait CommitRev {
    fn get_commit_rev(&self, cid: &Cid) -> Option<Tid>;
}

impl CommitRev for Store {
    fn get_commit_rev(&self, cid: &Cid) -> Option<Tid> {
        Repo::load(self, *cid).ok().map(|r| r.commit.rev)
    }
}

/// [`lift_stale_hold`] in its own transaction, written only when grants are held.
pub(crate) fn lift_stale(store: &mut Store) -> Result<Option<String>, StoreError> {
    if store.grants_held()?.is_none() {
        return Ok(None);
    }
    store.transaction(lift_stale_hold)
}

/// Whether the operation hold `reason` has its owner's journal: `Some(true)` while a
/// journal of the owning kind exists, `Some(false)` when none does, `None` for a reason
/// no operation gives (an overridden recovery's, a test's). Owner-exact (survey item
/// 3): a repo-key rotation's hold needs a rotation's identity journal; a failover's a
/// failover's deployment journal (or a hostname move's, which held for a failover's
/// reason before it had its own); a hostname move's a move's; a teardown's a
/// teardown's.
pub(crate) fn hold_owned(tx: &Tx, reason: &str) -> Result<Option<bool>, StoreError> {
    use crate::provision::{failover, move_hostname, teardown};
    use crate::store::{DeployKind, IdentityKind};
    let deploy =
        || -> Result<Option<DeployKind>, StoreError> { Ok(tx.deploy_journal()?.map(|j| j.kind)) };
    Ok(Some(if reason == crate::identity::ROTATION_HOLD {
        tx.journal()?
            .is_some_and(|j| j.kind == IdentityKind::RotateRepoKey)
    } else if reason == failover::HOLD_REASON {
        matches!(
            deploy()?,
            Some(DeployKind::Failover | DeployKind::MoveHostname)
        )
    } else if reason == move_hostname::HOLD_REASON {
        deploy()? == Some(DeployKind::MoveHostname)
    } else if reason == teardown::HOLD_REASON {
        deploy()? == Some(DeployKind::Teardown)
    } else {
        return Ok(None);
    }))
}

/// Lift an operation's hold whose owner has no journal: a stale hold, which nothing
/// else would ever lift (final re-check H1). Every owner journals before it holds and
/// releases before its journal goes, so a hold with its owner's journal is live and
/// stays ([`hold_owned`]). An overridden recovery's hold, or one for a reason no
/// operation gives, is never lifted this way.
pub(crate) fn lift_stale_hold(tx: &mut Tx) -> Result<Option<String>, StoreError> {
    let Some(reason) = tx.operation_hold()? else {
        return Ok(None);
    };
    if hold_owned(tx, &reason)? != Some(false) {
        return Ok(None);
    }
    tx.clear_grants_held()?;
    eprintln!("pdsswarm: lifted a stale grant hold ({reason}): no journal names its operation");
    Ok(Some(reason))
}

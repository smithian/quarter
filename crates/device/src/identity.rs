//! Identity operations, run as staged, journalled sequences (plan 4a; design review B4).
//!
//! Every operation is built, checked ([`check_op`]), signed with the vault's rotation
//! key, verified against the state it extends, and journalled at [`Stage::Signed`]
//! before anything is sent. Then: submit (on a transport error, look for the
//! operation's CID in the audit log) → [`Stage::Submitted`] → confirm (the directory's
//! head is the operation) → [`Stage::Confirmed`] → the kind's own steps, each recorded
//! as [`Stage::Applying`] before it starts. The last step's transaction updates the
//! identity state and clears the journal. A 4xx from the directory clears the journal:
//! the operation was not applied.
//!
//! [`resume`] continues from the recorded stage. An operation recorded as signed but
//! absent from the log is resubmitted only when it still extends the head and is
//! signed by `rotationKeys[0]`, so a resubmission can never override anyone's op.
//!
//! A recovery ([`recover`]) is signed by the old recovery key, and stays provisional for
//! 72 h: [`watch_recovery`] reads the audit log until it is final. Joining the runtime
//! after it ([`crate::attach::join`]) runs as steps of an [`IdentityKind::Join`] journal
//! that carries the confirmed recovery operation.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use pdsswarm_core::clock::Clock;
use pdsswarm_core::crypto::{sign_checked, CryptoError, PublicKey, Signer};
use pdsswarm_core::plc::{
    did_for_genesis, log_status, nullifiable_until, sign_op, sign_tombstone, update_from,
    validate_log, verify_op, verify_tombstone, DidStatus, PlcError, PlcOp, PlcService, PlcState,
    SignedOp, UnsignedOp, MAX_ROTATION_KEYS,
};
use pdsswarm_core::Cid;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::attach::AttachError;
use crate::client::{ClientError, RuntimeClient};
use crate::lease_driver::{DriverError, LeaseDriver, RotationRelease, Tick};
use crate::plc::{confirm_on_tty, Confirmed, PlcClient, PlcClientError};
use crate::recovery::RecoveryKey;
use crate::store::{
    CreatedGenesis, DeployJournal, IdentityKind, IdentityState, Journal, RecoveryRecord, Stage,
    Store, StoreError, TombstoneRecord, Tx,
};
use crate::tty::Tty;
use crate::vault::{Vault, VaultError};

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("refused before signing: {0}")]
    Check(String),
    #[error("operation: {0}")]
    Op(#[from] PlcError),
    #[error(transparent)]
    Plc(#[from] PlcClientError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("signing: {0}")]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Runtime(#[from] ClientError),
    /// The directory refused it; nothing was applied and the journal is cleared.
    #[error("the directory refused the operation: {0}")]
    Rejected(String),
    /// The pending operation no longer extends the head, which another key made; the
    /// journal is cleared.
    #[error("the DID's head is now {head}, an operation this device did not make; the pending operation was dropped")]
    Foreign { head: String },
    /// Another identity operation is pending; the message names the command that owns
    /// it (A6-R4).
    #[error("another identity operation is pending: {}", pending_refusal(*.0))]
    Busy(IdentityKind),
    /// A deployment operation is running (and not only waiting for a lease): identity
    /// operations wait for it, except the one it runs itself (B6).
    #[error("a deployment operation ({0}) is running; identity operations wait until it ends or waits for a lease")]
    Deploying(String),
    /// Another run holds the journal right now (see [`exclusive`]).
    #[error("an identity operation is running; try again when it ends")]
    Running,
    #[error("this device has no identity state")]
    NoIdentity,
    /// A question only a terminal can answer, and there is none.
    #[error("this needs a terminal to answer on")]
    NeedsTerminal,
    /// The journalled operation waits for a terminal confirmation (decided
    /// 2026-12-22): `typed` typed back for `directory`. Nothing is held or sent.
    #[error("the operation must be confirmed on a terminal (type {typed}) before it goes to {directory}")]
    NeedsConfirmation { typed: String, directory: String },
    #[error("the operation is not confirmed: {0}")]
    NotConfirmed(String),
    #[error("not a valid handle: {0}")]
    BadHandle(String),
    #[error(transparent)]
    Driver(#[from] DriverError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// The operation needs the lease driver (the daemon's), and the context has none.
    #[error("this operation runs in the daemon")]
    NoDriver,
    /// The follower has not reached the head the runtime released on; resume retries.
    #[error("the replica has not reached the runtime's head yet; try again")]
    CatchingUp,
    /// The key offered for a recovery is not one of the DID's rotation keys: nothing
    /// was signed (Review Focus 3).
    #[error("the recovery key does not control the DID: {0}")]
    WrongKey(String),
    #[error("this operation needs the runtime")]
    NoRuntime,
    #[error("this device has made no recovery to join after")]
    NoRecovery,
    #[error(transparent)]
    Attach(#[from] AttachError),
    /// This device ended the DID with a tombstone the directory confirmed: it starts no
    /// identity operation for it, and nothing on the device undoes that.
    #[error("{did} is tombstoned (by {cid}): this device starts no identity operation for it")]
    Tombstoned { did: String, cid: String },
    /// A sent operation was nullified by a higher-ranked key: it was dropped.
    #[error("the directory nullified {cid}, overridden by {by}: the operation was dropped")]
    Nullified { cid: String, by: String },
    /// A tombstone now would not be final: an operation in the log can still be nullified,
    /// and a tombstone becomes possible at `after` (unix micros, the window plus
    /// [`FINAL_MARGIN`]). Nothing was signed.
    #[error(
        "an operation in the log of {did} can still be nullified: a tombstone now would not \
         be final, so nothing was signed. It becomes possible at {}",
        pdsswarm_core::plc::format_rfc3339_millis(*after)
    )]
    NotYetFinal { did: String, after: u64 },
    /// The DID typed back for a tombstone is not the account's: nothing was signed.
    #[error("the DID typed is not {expected}: nothing was signed")]
    DidMismatch { expected: String },
}

/// Refuse when the store records a confirmed tombstone (spec § Ending an identity).
pub(crate) fn ensure_not_ended(s: &Store) -> Result<(), IdentityError> {
    match s.tombstoned()? {
        Some(t) => Err(IdentityError::Tombstoned {
            did: t.did,
            cid: t.op_cid,
        }),
        None => Ok(()),
    }
}

/// The halt and grant hold an override of this device's recovery sets: `"{this} {key}"`.
pub const RECOVERY_OVERRIDDEN: &str = "recovery overridden by";

/// Why grants are held while a repo-key rotation runs.
pub const ROTATION_HOLD: &str = "a repo-key rotation is running";

/// Why a repo-key rotation is refused after the directory undid an override of this
/// device's recovery by `by`: this device's identity state is not re-read from the
/// directory in plan 4a (the watchtower, plan 6, re-establishes it).
pub fn rotation_refused_after_restore(by: &str) -> String {
    format!(
        "the directory names this device again after its recovery was overridden by {by}, \
         but this device's identity state was not re-read from it: repo-key rotation stays \
         refused until the identity state is re-established"
    )
}

/// The 72 h within which a higher rotation key can override an operation.
pub const OVERRIDE_WINDOW: u64 = 72 * 3600 * 1_000_000;

/// How far past `final_at` a read must be before the watch calls a recovery final: the
/// device's clock may run a little ahead of the directory's (final review SF5).
pub const FINAL_MARGIN: u64 = 10 * 60 * 1_000_000;

/// DNS TXT lookups (for the `_atproto` handle check).
pub trait TxtLookup: Send + Sync {
    /// The TXT records at `name`; empty if there are none.
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>>;
}

/// [`TxtLookup`] over the system's DNS configuration.
pub struct SystemTxt(hickory_resolver::TokioResolver);

impl SystemTxt {
    pub fn new() -> Result<SystemTxt, String> {
        let r = hickory_resolver::TokioResolver::builder_tokio()
            .map_err(|e| e.to_string())?
            .build()
            .map_err(|e| e.to_string())?;
        Ok(SystemTxt(r))
    }
}

impl TxtLookup for SystemTxt {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            use hickory_resolver::proto::rr::RData;
            let fqdn = format!("{}.", name.trim_end_matches('.'));
            match self.0.txt_lookup(fqdn).await {
                Ok(l) => Ok(l
                    .answers()
                    .iter()
                    .filter_map(|r| match &r.data {
                        RData::TXT(t) => Some(
                            t.txt_data
                                .iter()
                                .map(|c| String::from_utf8_lossy(c))
                                .collect::<String>(),
                        ),
                        _ => None,
                    })
                    .collect()),
                Err(e) if e.is_no_records_found() || e.is_nx_domain() => Ok(Vec::new()),
                Err(e) => Err(e.to_string()),
            }
        })
    }
}

/// What an identity operation works with.
pub struct Ctx {
    pub store: Arc<Mutex<Store>>,
    pub vault: Arc<Vault>,
    pub plc: PlcClient,
    /// The runtime serving the DID, once there is one.
    pub runtime: Option<Arc<RuntimeClient>>,
    /// Where a non-loopback directory's confirmation is typed.
    pub tty: Option<Arc<dyn Tty>>,
    pub txt: Arc<dyn TxtLookup>,
    pub clock: Arc<dyn Clock>,
    /// The lease driver for the runtime (and through it the follower), in the daemon.
    pub lease: Option<Arc<LeaseDriver>>,
    /// A join's new account password (its argon2 hash), typed in this run. Never
    /// journalled: a join resumed without it stops before the reset.
    pub password_hash: Option<String>,
}

impl Ctx {
    pub(crate) fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn driver(&self) -> Result<&Arc<LeaseDriver>, IdentityError> {
        self.lease.as_ref().ok_or(IdentityError::NoDriver)
    }
}

/// A finished operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Done {
    pub did: String,
    pub cid: Cid,
    /// The directory's `createdAt`, unix micros.
    pub created_at: u64,
    /// Things the user should fix that did not stop the operation.
    pub warnings: Vec<String>,
}

/// Refuse an operation the plan's rules forbid: 1–5 distinct did:keys, the recovery key
/// present and last (the device keys before it), an atproto key, and `prev` the head of
/// `state` (none for a genesis).
pub fn check_op(
    state: Option<&PlcState>,
    op: &UnsignedOp,
    recovery_key: &str,
) -> Result<(), IdentityError> {
    let check = |m: String| Err(IdentityError::Check(m));
    let keys = &op.rotation_keys;
    if keys.is_empty() || keys.len() > MAX_ROTATION_KEYS {
        return check(format!(
            "{} rotation keys; 1 to {MAX_ROTATION_KEYS} are allowed",
            keys.len()
        ));
    }
    if keys.iter().collect::<BTreeSet<_>>().len() != keys.len() {
        return check("a rotation key is listed twice".into());
    }
    if let Some(k) = keys.iter().find(|k| PublicKey::from_did_key(k).is_err()) {
        return check(format!("{k} is not a did:key"));
    }
    if keys.last().map(String::as_str) != Some(recovery_key) {
        return check(format!(
            "the recovery key {recovery_key} must be the last rotation key"
        ));
    }
    match op.verification_methods.get("atproto") {
        Some(k) if PublicKey::from_did_key(k).is_ok() => {}
        _ => return check("no atproto verification key".into()),
    }
    let want = state.map(|s| s.head.to_string());
    if op.prev != want {
        return check(match want {
            Some(h) => format!("prev must be the head {h}"),
            None => "a genesis has no prev".into(),
        });
    }
    Ok(())
}

fn set_stage(ctx: &Ctx, j: &mut Journal, stage: Stage) -> Result<(), IdentityError> {
    j.stage = stage;
    ctx.store().transaction(|tx| tx.set_journal(j))?;
    Ok(())
}

fn clear(ctx: &Ctx) -> Result<(), IdentityError> {
    ctx.store().transaction(|tx| tx.clear_journal())?;
    Ok(())
}

fn ensure_idle(ctx: &Ctx) -> Result<(), IdentityError> {
    ensure_idle_as(ctx, false)
}

/// Whether an identity operation could start now: what a caller with side effects
/// before the operation (the daemon's `_atproto` record for a handle change) checks
/// first, so an ended DID, a busy journal or a deployment refuses before them (A3-R3).
pub fn may_start(ctx: &Ctx) -> Result<(), IdentityError> {
    ensure_idle(ctx)
}

/// No identity journal, and no deployment journal unless the caller is the deployment
/// run that owns the next identity operation (`nested`) or the deployment only waits
/// for a lease (S13).
fn ensure_idle_as(ctx: &Ctx, nested: bool) -> Result<(), IdentityError> {
    let s = ctx.store();
    ensure_not_ended(&s)?;
    if let Some(j) = s.journal()? {
        return Err(IdentityError::Busy(j.kind));
    }
    deployment_allows(s.deploy_journal()?, nested)
}

fn deployment_allows(d: Option<DeployJournal>, nested: bool) -> Result<(), IdentityError> {
    match d {
        // A drill with only its cleanup left touches no identity state.
        Some(d) if crate::provision::drill::only_cleaning_up(&d) => Ok(()),
        Some(d) if !nested && !d.waiting => Err(IdentityError::Deploying(
            format!("{:?}", d.kind).to_lowercase(),
        )),
        _ => Ok(()),
    }
}

/// One identity operation at a time on this store: the daemon's commands, its start-up
/// resume and its retries each hold this from their first read of the journal to their
/// last write of it, so no run acts on a journal another run has moved or dropped.
pub(crate) async fn exclusive(ctx: &Ctx) -> tokio::sync::OwnedMutexGuard<()> {
    let lock = ctx.store().identity_lock();
    lock.lock_owned().await
}

/// Check, sign, verify and journal `op`, then run it.
pub async fn start(
    ctx: &Ctx,
    kind: IdentityKind,
    state: Option<&PlcState>,
    op: UnsignedOp,
    recovery_key: &str,
    reason: &str,
    data: Value,
) -> Result<Done, IdentityError> {
    let _one = exclusive(ctx).await;
    start_held(ctx, false, kind, state, op, recovery_key, reason, data).await
}

/// [`start`], for a caller that holds [`exclusive`]; `nested` for the deployment run
/// that owns the operation.
#[allow(clippy::too_many_arguments)]
async fn start_held(
    ctx: &Ctx,
    nested: bool,
    kind: IdentityKind,
    state: Option<&PlcState>,
    op: UnsignedOp,
    recovery_key: &str,
    reason: &str,
    data: Value,
) -> Result<Done, IdentityError> {
    let signer = ctx.vault.rotation_signer(reason);
    let j = begin(
        ctx,
        nested,
        kind,
        state,
        op,
        recovery_key,
        signer,
        data,
        |_, _| Ok(()),
    )
    .await?;
    advance(ctx, j, false).await
}

/// Check, sign with `signer`, verify, and journal `op` at `Signed`; `with` writes what
/// must land in the same transaction.
#[allow(clippy::too_many_arguments)]
async fn begin(
    ctx: &Ctx,
    nested: bool,
    kind: IdentityKind,
    state: Option<&PlcState>,
    op: UnsignedOp,
    recovery_key: &str,
    signer: Box<dyn Signer>,
    mut data: Value,
    with: impl FnOnce(&mut Tx, &Journal) -> Result<(), StoreError>,
) -> Result<Journal, IdentityError> {
    ensure_idle_as(ctx, nested)?;
    check_op(state, &op, recovery_key)?;
    let signed = tokio::task::spawn_blocking(move || sign_op(op, &*signer))
        .await
        .expect("signing task panicked")?;
    let prev_keys = state.map_or(&signed.op.rotation_keys, |s| &s.rotation_keys);
    verify_op(&signed, prev_keys)?;
    let did = match state {
        Some(s) => s.did.clone(),
        None => did_for_genesis(&signed)?,
    };
    data["recovery_key"] = json!(recovery_key);
    journal_signed(ctx, nested, kind, did, signed.into(), data, with)
}

/// Journal the signed `op` at `Signed`, unless another operation is journalled, a
/// deployment forbids it or the DID is tombstoned; `with` writes what must land in the
/// same transaction.
fn journal_signed(
    ctx: &Ctx,
    nested: bool,
    kind: IdentityKind,
    did: String,
    op: PlcOp,
    mut data: Value,
    with: impl FnOnce(&mut Tx, &Journal) -> Result<(), StoreError>,
) -> Result<Journal, IdentityError> {
    // Never sent yet: a first send after a confirmation is not a resend (S2).
    data[SUBMIT_ATTEMPTED] = json!(false);
    let j = Journal {
        kind,
        did: Some(did),
        op,
        stage: Stage::Signed,
        data,
        plc: Some(ctx.plc.base().to_string()),
        confirmed: None,
    };
    let refused = ctx.store().transaction(|tx| {
        if let Some(t) = tx.tombstoned()? {
            return Ok(Some(IdentityError::Tombstoned {
                did: t.did,
                cid: t.op_cid,
            }));
        }
        if let Some(j) = tx.journal()? {
            return Ok(Some(IdentityError::Busy(j.kind)));
        }
        let deploy = tx.deploy_journal()?;
        if kind == IdentityKind::Tombstone {
            if let Err(e) = tombstone_allows(deploy.clone()) {
                return Ok(Some(e));
            }
        }
        if let Err(e) = deployment_allows(deploy, nested) {
            return Ok(Some(e));
        }
        tx.set_journal(&j)?;
        with(tx, &j)?;
        Ok(None)
    })?;
    if let Some(e) = refused {
        return Err(e);
    }
    Ok(j)
}

/// Run a journalled operation from its stage, as the process that signed it.
pub async fn run(ctx: &Ctx, j: Journal) -> Result<Done, IdentityError> {
    let _one = exclusive(ctx).await;
    advance(ctx, j, false).await
}

/// [`run`], for a caller that holds [`exclusive`] already.
pub async fn run_held(ctx: &Ctx, j: Journal) -> Result<Done, IdentityError> {
    advance(ctx, j, false).await
}

/// [`resume`], for a caller that holds the identity lock already (a deployment run
/// finishing its nested operation, B6).
pub async fn resume_held(ctx: &Ctx) -> Result<Option<Done>, IdentityError> {
    let Some(j) = ctx.store().journal()? else {
        return Ok(None);
    };
    advance(ctx, j, true).await.map(Some)
}

/// The command that finishes (or drops) a pending identity operation of `kind`
/// (A6-2, A6-R4): `create`, `recover` and `join` resume their own, a hostname move sends
/// its endpoint operation, and `identity resume` (after `identity confirm`, if it waits
/// for one) the rest.
pub fn finish_hint(kind: IdentityKind) -> String {
    let again = |c: &str| format!("run `pdsswarm {c}` again, with the same arguments");
    match kind {
        IdentityKind::Create => again("create"),
        IdentityKind::Recover => again("recover"),
        IdentityKind::Join => again("join"),
        IdentityKind::Endpoint => format!(
            "`pdsswarm move-hostname H` sends it, `{}` drops it",
            crate::provision::move_hostname::ABORT_COMMAND
        ),
        IdentityKind::Handle | IdentityKind::RotateRepoKey | IdentityKind::Tombstone => {
            "`pdsswarm identity resume` finishes it (`pdsswarm identity confirm` first, if \
             it waits for a confirmation), or `pdsswarm identity abort` drops it if it was \
             never sent"
                .into()
        }
    }
}

/// A refusal of a pending identity operation of `kind`, naming its owning command.
pub fn pending_refusal(kind: IdentityKind) -> String {
    format!(
        "{}; finish it first: {}",
        kind.described(),
        finish_hint(kind)
    )
}

/// Continue the journalled operation, if any, after a restart.
pub async fn resume(ctx: &Ctx) -> Result<Option<Done>, IdentityError> {
    let _one = exclusive(ctx).await;
    let Some(j) = ctx.store().journal()? else {
        return Ok(None);
    };
    if j.kind == IdentityKind::Endpoint {
        // Sent only by the hostname move, once the new runtime serves.
        return Err(IdentityError::Deploying(
            "a hostname move owns the endpoint operation; it finishes it".into(),
        ));
    }
    advance(ctx, j, true).await.map(Some)
}

/// The steps each kind runs after the operation is confirmed.
fn steps(kind: IdentityKind) -> u8 {
    match kind {
        IdentityKind::Handle => 1,
        IdentityKind::RotateRepoKey => 3,
        IdentityKind::Join => crate::attach::JOIN_STEPS,
        IdentityKind::Create
        | IdentityKind::Recover
        | IdentityKind::Endpoint
        | IdentityKind::Tombstone => 0,
    }
}

/// The journalled `plc_operation`; every kind but a tombstone carries one.
fn update_op(j: &Journal) -> Result<&SignedOp, IdentityError> {
    j.op.operation()
        .ok_or_else(|| IdentityError::Check(format!("{:?} journals no plc_operation", j.kind)))
}

/// The DID a journal is for: its own, or the one its genesis derives.
fn journal_did(j: &Journal) -> Result<String, IdentityError> {
    match &j.did {
        Some(d) => Ok(d.clone()),
        None => Ok(did_for_genesis(update_op(j)?)?),
    }
}

async fn step(ctx: &Ctx, j: &mut Journal, n: u8) -> Result<(), IdentityError> {
    match (j.kind, n) {
        (IdentityKind::Handle, 0) => {
            if let Some(rt) = &ctx.runtime {
                rt.refresh_identity().await?;
            }
            Ok(())
        }
        // 4. The vault's pending key becomes the repo key; both lease states record the
        // rotation at the device's time after the confirmation.
        (IdentityKind::RotateRepoKey, 0) => {
            let new = new_repo_key(j)?;
            ctx.vault.promote_repo_key(&new)?;
            // The device's own time, not the directory's `createdAt`: the directory's
            // clock may run ahead, and a floor in the device's future would block the
            // self-lease. Every lease issued before now predates the confirmation.
            let at = ctx.clock.now_micros();
            let key = PublicKey::from_did_key(&new).map_err(IdentityError::Crypto)?;
            ctx.driver()?.rotate_states(key, at).await?;
            Ok(())
        }
        // 5. Self-lease; the head re-signed with the new key, provisional commits
        // rebased onto it; the follower verifies under the new key.
        (IdentityKind::RotateRepoKey, 1) => Ok(ctx.driver()?.resign_for_rotation().await?),
        // 6. Reachable: the runtime re-reads PLC, then a tick pushes the re-signed head
        // and the rebased commits, releases, and grants the new key. Cut off: grants
        // resume, and a rebuild hydrates the re-signed head.
        (IdentityKind::RotateRepoKey, 2) => {
            let driver = ctx.driver()?;
            if caller_holds(j) {
                // A deployment run's hold stays until it has switched to its new
                // runtime: nothing is granted to, or asked of, the runtime this driver
                // serves (the plan's Global Constraint; problem 25).
                return Ok(());
            }
            let refreshed = match driver.client().refresh_identity().await {
                Ok(()) => true,
                Err(e) if e.is_unreachable() => false,
                Err(e) => {
                    note(j, format!("the runtime did not re-read the directory: {e}"));
                    true
                }
            };
            driver.release_grants(ROTATION_HOLD).await?;
            if refreshed {
                match driver.tick().await {
                    Ok(Tick::HandedBack { .. }) => {}
                    Ok(t) => note(
                        j,
                        format!("the runtime is not leased under the new key yet ({t:?}); the lease driver retries"),
                    ),
                    Err(e) => note(
                        j,
                        format!("the runtime is not leased under the new key yet ({e}); the lease driver retries"),
                    ),
                }
            }
            Ok(())
        }
        (IdentityKind::Join, n) => crate::attach::join_step(ctx, j, n).await,
        (kind, n) => Err(IdentityError::Check(format!("{kind:?} has no step {n}"))),
    }
}

/// Whether the rotation runs under a grant hold its caller (a deployment run) took and
/// lifts: the rotation then neither takes nor lifts one, and never ticks.
fn caller_holds(j: &Journal) -> bool {
    j.kind == IdentityKind::RotateRepoKey && j.data["caller_holds"].as_bool() == Some(true)
}

/// Record a warning for the operation's result.
pub(crate) fn note(j: &mut Journal, w: String) {
    match j.data["warnings"].as_array_mut() {
        Some(a) => a.push(json!(w)),
        None => j.data["warnings"] = json!([w]),
    }
}

fn new_repo_key(j: &Journal) -> Result<String, IdentityError> {
    update_op(j)?
        .op
        .verification_methods
        .get("atproto")
        .cloned()
        .ok_or_else(|| IdentityError::Check("the operation has no atproto key".into()))
}

/// Before a rotation is sent (S1): hold grants, have the runtime release, and wait for
/// the follower to hold every commit signed with the old key. The request and the
/// release are journalled: a resume after the runtime released (it then answers
/// NotHolder) waits for the runtime's latest commit instead. A runtime that is cut
/// off, or holds no lease when first asked, stops a routine rotation with nothing
/// changed; a failover goes on with only the hold (decided 2026-12-22).
async fn prepare_rotation(ctx: &Ctx, j: &mut Journal) -> Result<(), IdentityError> {
    let driver = ctx.driver()?;
    if !caller_holds(j) {
        driver.hold_grants(ROTATION_HOLD).await?;
    }
    let head = match j.data.get("released") {
        Some(h) => h
            .as_str()
            .map(Cid::try_from)
            .transpose()
            .map_err(|e| IdentityError::Check(format!("the journalled release head: {e}")))?,
        None => {
            let asked = j.data["releasing"].as_bool() == Some(true);
            if !asked {
                j.data["releasing"] = json!(true);
                ctx.store().transaction(|tx| tx.set_journal(j))?;
            }
            let found = match driver.release_for_rotation().await? {
                RotationRelease::CutOff(_) if asked => {
                    // Released for this rotation before a restart, perhaps: the
                    // runtime signs nothing now, and its latest commit is the head.
                    match driver.client().get_latest_commit().await {
                        Ok((head, _)) => RotationRelease::Released(Some(head)),
                        Err(e) if e.is_unreachable() => {
                            RotationRelease::CutOff(format!("is unreachable ({e})"))
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                r => r,
            };
            match found {
                RotationRelease::Released(head) => {
                    j.data["released"] = json!(head.map(|h| h.to_string()));
                    ctx.store().transaction(|tx| tx.set_journal(j))?;
                    head
                }
                // The device holds the lease, but a runtime that does not answer may
                // still hold commits the device never followed (signed before its own
                // lease ran out): a routine rotation would strand them (decided
                // 2026-12-22, D3). Reachable, the hand-back rebases over them.
                RotationRelease::SelfHeld if j.data["failover"].as_bool() != Some(true) => {
                    match driver.client().identity().await {
                        Ok(_) => None,
                        // Nothing was released (the device holds the lease): stop
                        // with nothing changed whatever the error.
                        Err(e) => {
                            let why = if e.is_unreachable() {
                                format!("is unreachable ({e})")
                            } else {
                                format!("did not give its identity ({e})")
                            };
                            abandon(ctx, j).await?;
                            return Err(IdentityError::Check(format!(
                                "the runtime {why}; nothing changed. To cut it off and \
                                 rotate anyway, run rotate-repo-key --failover"
                            )));
                        }
                    }
                }
                RotationRelease::SelfHeld => None,
                RotationRelease::CutOff(why) => {
                    if j.data["failover"].as_bool() != Some(true) {
                        abandon(ctx, j).await?;
                        return Err(IdentityError::Check(format!(
                            "the runtime {why}; nothing changed. To cut it off and rotate \
                             anyway, run rotate-repo-key --failover"
                        )));
                    }
                    None
                }
            }
        }
    };
    if let Some(head) = head {
        if driver.wait_for_replica(&head).await?.is_some() {
            return Err(IdentityError::CatchingUp);
        }
    }
    Ok(())
}

/// The operation will not happen: its journal goes, and a rotation's grant hold with
/// it (the runtime keeps the old key), in one transaction (H1: a crash between them
/// would leave the hold with no journal), by the lease driver when there is one, else
/// in the store.
async fn abandon(ctx: &Ctx, j: &Journal) -> Result<(), IdentityError> {
    if j.kind == IdentityKind::RotateRepoKey && !caller_holds(j) {
        match &ctx.lease {
            Some(d) => {
                d.release_grants_with(ROTATION_HOLD, |tx| tx.clear_journal())
                    .await?
            }
            None => ctx.store().transaction(|tx| {
                if tx.operation_hold()?.as_deref() == Some(ROTATION_HOLD) {
                    tx.clear_grants_held()?;
                }
                tx.clear_journal()
            })?,
        }
    } else {
        clear(ctx)?;
    }
    Ok(())
}

/// What the user types back to confirm `kind`'s operation on `did`.
fn typed_for(kind: IdentityKind, did: &str) -> String {
    match kind {
        IdentityKind::Create => "create".into(),
        _ => did.into(),
    }
}

/// The terminal confirmation for a directory that is not loopback, before anything is
/// held, released or sent, and kept in the journal (decided 2026-12-22). With no
/// terminal the operation waits ([`IdentityError::NeedsConfirmation`]).
fn ensure_confirmed(ctx: &Ctx, j: &mut Journal, did: &str, cid: Cid) -> Result<(), IdentityError> {
    if ctx.plc.is_loopback() || j.confirmed.as_deref() == Some(cid.to_string().as_str()) {
        return Ok(());
    }
    let typed = typed_for(j.kind, did);
    let directory = ctx.plc.base().to_string();
    let Some(tty) = &ctx.tty else {
        return Err(IdentityError::NeedsConfirmation { typed, directory });
    };
    let c = confirm_on_tty(&**tty, &j.op, &typed, &directory)?;
    j.confirmed = Some(c.cid().to_string());
    ctx.store().transaction(|tx| tx.set_journal(j))?;
    Ok(())
}

async fn submit(ctx: &Ctx, did: &str, j: &Journal, cid: Cid) -> Result<(), IdentityError> {
    let confirmed;
    let plc = if ctx.plc.is_loopback() {
        &ctx.plc
    } else {
        if j.confirmed.as_deref() != Some(cid.to_string().as_str()) {
            return Err(PlcClientError::NotConfirmed.into());
        }
        confirmed = ctx.plc.confirmed(Confirmed::recorded(cid));
        &confirmed
    };
    Ok(plc.submit(did, &j.op).await?)
}

/// Drop a journalled operation that was not applied. A genesis leaves nothing of its
/// DID behind; a rotation lifts its hold.
async fn drop_unsent(ctx: &Ctx, did: &str, j: &Journal) -> Result<(), IdentityError> {
    if j.kind == IdentityKind::Create {
        ctx.store().transaction(|tx| {
            if tx.identity_state()?.is_some_and(|s| s.did == did) {
                tx.clear_identity_state()?;
            }
            tx.clear_created_genesis()?;
            tx.clear_journal()
        })?;
    } else {
        abandon(ctx, j).await?;
    }
    Ok(())
}

/// The confirmation the operation waiting in the journal needs, for a terminal
/// elsewhere (the CLI's): `{op, cid, typed, directory}`; `None` if nothing waits.
pub fn pending_confirmation(store: &Arc<Mutex<Store>>) -> Result<Option<Value>, IdentityError> {
    let Some(j) = store.lock().unwrap_or_else(|e| e.into_inner()).journal()? else {
        return Ok(None);
    };
    let cid = j.op.cid().map_err(PlcError::Encode)?;
    if j.stage != Stage::Signed || j.confirmed.as_deref() == Some(cid.to_string().as_str()) {
        return Ok(None);
    }
    let did = journal_did(&j)?;
    Ok(Some(json!({
        "kind": j.kind,
        "op": j.op.to_json(),
        "cid": cid.to_string(),
        "typed": typed_for(j.kind, &did),
        "directory": j.plc,
    })))
}

/// Record that the journalled operation `cid` was confirmed on a terminal (the CLI's,
/// for the daemon). Any other CID is refused.
pub fn record_confirmation(store: &Arc<Mutex<Store>>, cid: &str) -> Result<(), IdentityError> {
    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    let lock = s.identity_lock();
    let Ok(_one) = lock.try_lock() else {
        return Err(IdentityError::Running);
    };
    let mut j = s
        .journal()?
        .ok_or_else(|| IdentityError::Check("no identity operation is pending".into()))?;
    let want = j.op.cid().map_err(PlcError::Encode)?.to_string();
    if cid != want || j.stage != Stage::Signed {
        return Err(IdentityError::Check(format!(
            "{cid} is not the pending operation waiting for a confirmation"
        )));
    }
    j.confirmed = Some(want);
    s.transaction(|tx| tx.set_journal(&j))?;
    Ok(())
}

/// Abort the journalled operation, only while it is signed and the directory's audit
/// log does not have it: the journal is cleared and a rotation's hold lifted, so the
/// lease driver grants the old key again.
pub async fn abort(ctx: &Ctx) -> Result<(), IdentityError> {
    let _one = exclusive(ctx).await;
    let j = ctx
        .store()
        .journal()?
        .ok_or_else(|| IdentityError::Check("no identity operation is pending".into()))?;
    if j.stage != Stage::Signed {
        return Err(IdentityError::Check(format!(
            "the operation was sent (it is at {:?}): resume it instead",
            j.stage
        )));
    }
    check_directory(ctx, &j)?;
    let did = journal_did(&j)?;
    let cid = j.op.cid().map_err(PlcError::Encode)?;
    if ctx.plc.audit_log(&did).await?.iter().any(|e| e.cid == cid) {
        return Err(IdentityError::Check(
            "the directory has the operation: it was sent, so resume it instead".into(),
        ));
    }
    drop_unsent(ctx, &did, &j).await
}

/// A journalled operation goes only to the directory it was made for.
fn check_directory(ctx: &Ctx, j: &Journal) -> Result<(), IdentityError> {
    match &j.plc {
        Some(p) if p != ctx.plc.base().as_str() => Err(IdentityError::Check(format!(
            "the pending operation was made for the directory {p}, not {}: refused",
            ctx.plc.base()
        ))),
        _ => Ok(()),
    }
}

async fn advance(ctx: &Ctx, mut j: Journal, resumed: bool) -> Result<Done, IdentityError> {
    check_directory(ctx, &j)?;
    let did = journal_did(&j)?;
    let cid = j.op.cid().map_err(PlcError::Encode)?;
    loop {
        match j.stage {
            Stage::Signed => {
                if resumed {
                    let log = ctx.plc.audit_log(&did).await?;
                    if log.iter().any(|e| e.cid == cid) {
                        set_stage(ctx, &mut j, Stage::Submitted)?;
                        continue;
                    }
                    // A first send is one confirmed on a terminal and never tried: the
                    // confirm, then resume path (S2). An unconfirmed one left by a
                    // restart keeps the resend rule (a recovery's phrase is void).
                    let first_send = !submit_attempted(&j)
                        && j.confirmed.as_deref() == Some(cid.to_string().as_str());
                    let attempted = !first_send;
                    if let Some(head) = resubmit_blocked(&did, &j.op, &log, attempted)? {
                        abandon(ctx, &j).await?;
                        if j.kind == IdentityKind::Recover {
                            // Signed by the recovery key, so never resubmitted unasked.
                            return Err(IdentityError::Check(
                                "the recovery operation was not sent before the restart, so the \
                                 new recovery phrase shown on that run is void: never use it. \
                                 Run recover again; it shows a new phrase"
                                    .into(),
                            ));
                        }
                        return Err(IdentityError::Foreign { head });
                    }
                }
                match ensure_confirmed(ctx, &mut j, &did, cid) {
                    Err(IdentityError::Plc(e @ PlcClientError::ConfirmRefused(_))) => {
                        // Refused on the terminal: never sent, so dropped.
                        drop_unsent(ctx, &did, &j).await?;
                        return Err(e.into());
                    }
                    r => r?,
                }
                if j.kind == IdentityKind::RotateRepoKey {
                    prepare_rotation(ctx, &mut j).await?;
                }
                if j.confirmed.is_some() && !submit_attempted(&j) {
                    // Durable before the send: after this, a restart is a resend. Only a
                    // confirmed operation can be a first send, so only it needs the write.
                    j.data[SUBMIT_ATTEMPTED] = json!(true);
                    set_stage(ctx, &mut j, Stage::Signed)?;
                }
                match submit(ctx, &did, &j, cid).await {
                    Ok(()) => set_stage(ctx, &mut j, Stage::Submitted)?,
                    Err(IdentityError::Plc(PlcClientError::Rejected { message, .. })) => {
                        drop_unsent(ctx, &did, &j).await?;
                        return Err(IdentityError::Rejected(message));
                    }
                    Err(IdentityError::Plc(e @ PlcClientError::Transport(_))) => {
                        // Sent, perhaps: the audit log says.
                        let log = ctx.plc.audit_log(&did).await?;
                        if !log.iter().any(|x| x.cid == cid) {
                            return Err(e.into());
                        }
                        set_stage(ctx, &mut j, Stage::Submitted)?;
                    }
                    Err(e) => return Err(e),
                }
            }
            Stage::Submitted => {
                let log = ctx.plc.audit_log(&did).await?;
                let entry = log.iter().find(|e| e.cid == cid).ok_or_else(|| {
                    IdentityError::NotConfirmed("the audit log does not have it".into())
                })?;
                if entry.nullified {
                    // Overridden: it will never apply, so the journal goes (S4).
                    let by = overridden_by(&did, &log, entry);
                    drop_unsent(ctx, &did, &j).await?;
                    return Err(IdentityError::Nullified {
                        cid: cid.to_string(),
                        by,
                    });
                }
                let head = log_status(&did, &log)?.head();
                if head != cid {
                    return Err(IdentityError::NotConfirmed(format!("the head is {head}")));
                }
                j.data["created_at"] = json!(entry.created_at);
                set_stage(
                    ctx,
                    &mut j,
                    Stage::Confirmed {
                        at: entry.created_at,
                    },
                )?;
            }
            Stage::Confirmed { at } => {
                j.data["created_at"] = json!(at);
                if steps(j.kind) == 0 {
                    return finished(ctx, &did, cid, &j).await;
                }
                set_stage(ctx, &mut j, Stage::Applying(0))?;
            }
            Stage::Applying(n) => {
                step(ctx, &mut j, n).await?;
                if n + 1 >= steps(j.kind) {
                    return finished(ctx, &did, cid, &j).await;
                }
                set_stage(ctx, &mut j, Stage::Applying(n + 1))?;
            }
        }
    }
}

/// Why a signed operation missing from the log must not be resubmitted: the head it
/// would land on, when that is not the head it extends or when its signer is not the
/// first rotation key (a resubmission could then override someone's operation).
///
/// `attempted` is false only for a first send: confirmed on a terminal and never tried.
/// That is blocked only when it no longer extends the head. The rule on the signer holds for a true
/// resend.
fn resubmit_blocked(
    did: &str,
    op: &PlcOp,
    log: &[pdsswarm_core::plc::AuditEntry],
    attempted: bool,
) -> Result<Option<String>, IdentityError> {
    if log.is_empty() {
        let ok = match op {
            PlcOp::Operation(op) => {
                op.op.prev.is_none() && verify_op(op, &op.op.rotation_keys)? == 0
            }
            PlcOp::Tombstone(_) => false,
        };
        return Ok((!ok).then(String::new));
    }
    // A tombstoned log takes nothing more: blocked, at the tombstone.
    let state = match log_status(did, log)? {
        DidStatus::Active(s) => s,
        DidStatus::Tombstoned(t) => return Ok(Some(t.cid.to_string())),
    };
    let head = state.head.to_string();
    let extends = op.prev() == Some(head.as_str());
    let first = !attempted || op.verify(&state.rotation_keys).is_ok_and(|i| i == 0);
    Ok((!(extends && first)).then_some(head))
}

/// The journal key recording whether a send of the operation was ever tried.
const SUBMIT_ATTEMPTED: &str = "submit_attempted";

/// Whether a send was ever tried. A journal from before the key was kept is taken as
/// tried, the stricter reading.
fn submit_attempted(j: &Journal) -> bool {
    j.data[SUBMIT_ATTEMPTED].as_bool().unwrap_or(true)
}

/// What nullified `entry`: the first operation in force made after it, and the key that
/// signed it (from the state before `entry`), as far as the log tells.
fn overridden_by(
    did: &str,
    log: &[pdsswarm_core::plc::AuditEntry],
    entry: &pdsswarm_core::plc::AuditEntry,
) -> String {
    let Some(over) = log
        .iter()
        .find(|e| !e.nullified && e.created_at > entry.created_at)
    else {
        return "an operation the audit log does not show".into();
    };
    let before: Vec<_> = log
        .iter()
        .filter(|e| e.created_at < entry.created_at)
        .cloned()
        .collect();
    let key = log_status(did, &before)
        .ok()
        .and_then(|s| match s {
            DidStatus::Active(s) => Some(s),
            DidStatus::Tombstoned(_) => None,
        })
        .and_then(|s| {
            over.op
                .verify(&s.rotation_keys)
                .ok()
                .map(|i| s.rotation_keys[i].clone())
        })
        .unwrap_or_else(|| "an unknown key".into());
    format!("operation {} signed by {key}", over.cid)
}

/// [`finish`], then what follows a confirmed tombstone outside the store: the runtime's
/// release.
async fn finished(ctx: &Ctx, did: &str, cid: Cid, j: &Journal) -> Result<Done, IdentityError> {
    let done = finish(ctx, did, cid, j)?;
    if j.kind == IdentityKind::Tombstone {
        release_after_tombstone(ctx).await;
    }
    Ok(done)
}

/// The identity state the operation leaves, and the journal cleared, in one
/// transaction.
fn finish(ctx: &Ctx, did: &str, cid: Cid, j: &Journal) -> Result<Done, IdentityError> {
    if j.kind == IdentityKind::Tombstone {
        return finish_tombstone(ctx, did, cid, j);
    }
    let prior = ctx.store().identity_state()?;
    let recovery_key = j.data["recovery_key"]
        .as_str()
        .map(str::to_string)
        .or_else(|| prior.and_then(|p| p.recovery_key));
    let state = identity_from_op(did, &update_op(j)?.op, recovery_key);
    let created_at = j.data["created_at"].as_u64().unwrap_or_default();
    let recovery = (j.kind == IdentityKind::Recover).then(|| RecoveryRecord {
        did: did.to_string(),
        op_cid: cid.to_string(),
        prior_atproto_key: j.data["prior_atproto_key"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        prior_rotation_keys: serde_json::from_value(j.data["prior_rotation_keys"].clone())
            .unwrap_or_default(),
        final_at: created_at + OVERRIDE_WINDOW,
        overridden_by: None,
        final_seen: false,
        restored_after: None,
    });
    ctx.store().transaction(|tx| {
        // A join changes no key: the recovery it continues set the identity state.
        if j.kind != IdentityKind::Join {
            tx.set_identity_state(&state)?;
        }
        if let Some(r) = &recovery {
            tx.set_recovery_record(r)?;
        }
        // Any repo-key rotation while a failover is journalled is recorded done in the
        // transaction that ends it, so a resumed run can never rotate a second time
        // (S1), whoever finished it (RS4: an escalated rotation runs without the hold).
        if j.kind == IdentityKind::RotateRepoKey {
            if let Some(mut d) = tx.deploy_journal()? {
                if d.kind == crate::store::DeployKind::Failover {
                    d.data["rotated"] = json!(true);
                    tx.set_deploy_journal(&d)?;
                }
            }
        }
        tx.clear_journal()
    })?;
    let warnings = j.data["warnings"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|w| w.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok(Done {
        did: did.to_string(),
        cid,
        created_at,
        warnings,
    })
}

/// The identity state an operation describes.
pub fn identity_from_op(did: &str, op: &UnsignedOp, recovery_key: Option<String>) -> IdentityState {
    IdentityState {
        did: did.to_string(),
        rotation_keys: op.rotation_keys.clone(),
        atproto_key: op
            .verification_methods
            .get("atproto")
            .cloned()
            .unwrap_or_default(),
        handle: op
            .also_known_as
            .iter()
            .find_map(|a| a.strip_prefix("at://"))
            .map(str::to_string),
        recovery_key,
    }
}

/// A handle, lowercased, if it is a valid domain handle.
pub fn normalise_handle(handle: &str) -> Result<String, IdentityError> {
    let h = handle.trim().trim_end_matches('.').to_ascii_lowercase();
    let bad = |m: &str| Err(IdentityError::BadHandle(format!("{handle}: {m}")));
    if h.len() > 253 {
        return bad("longer than 253 characters");
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 {
        return bad("needs at least two labels");
    }
    for l in &labels {
        if l.is_empty() || l.len() > 63 {
            return bad("a label is empty or longer than 63 characters");
        }
        if !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || l.starts_with('-')
            || l.ends_with('-')
        {
            return bad("labels are letters, digits and inner hyphens");
        }
    }
    if labels
        .last()
        .is_some_and(|l| l.as_bytes()[0].is_ascii_digit())
    {
        return bad("the last label starts with a digit");
    }
    Ok(h)
}

/// The recovery key the next operation must keep last: the recorded one, else the
/// state's last key.
fn recovery_key_for(id: &IdentityState, state: &PlcState) -> String {
    id.recovery_key
        .clone()
        .or_else(|| state.rotation_keys.last().cloned())
        .unwrap_or_default()
}

/// Point the DID at `handle`. Warns when `_atproto.{handle}` does not name the DID.
pub async fn set_handle(ctx: &Ctx, handle: &str) -> Result<Done, IdentityError> {
    let handle = normalise_handle(handle)?;
    ensure_idle(ctx)?;
    let id = ctx
        .store()
        .identity_state()?
        .ok_or(IdentityError::NoIdentity)?;
    let state = ctx.plc.state(&id.did).await?;
    let mut op = update_from(&state);
    op.also_known_as.retain(|a| !a.starts_with("at://"));
    op.also_known_as.insert(0, format!("at://{handle}"));
    let recovery = recovery_key_for(&id, &state);
    // Journalled, so an operation confirmed later (the CLI's terminal) still reports
    // them.
    let warnings = handle_warnings(ctx, &handle, &id.did).await;
    start(
        ctx,
        IdentityKind::Handle,
        Some(&state),
        op,
        &recovery,
        &format!("pdsswarm: set the handle of {} to {handle}", id.did),
        json!({"handle": handle, "warnings": warnings}),
    )
    .await
}

/// What a tombstone asks of the user before anything is signed: the DID to type back and
/// the warning (spec § Ending an identity). Only a final tombstone is ever signed, so
/// there is one warning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneAsk {
    pub did: String,
    pub directory: String,
    pub warning: String,
}

/// The warning shown before a tombstone.
pub fn tombstone_warning(did: &str) -> String {
    format!(
        "This ends {did} for good: the directory will answer that the DID is gone, and this \
         device will grant no lease, sign no commit and start no identity operation for it \
         again. This device's rotation key is rotationKeys[0] and no operation in the log \
         can still be nullified, so the tombstone is final: no key outranks it, and not even \
         the 72 h window can undo it. The cloud deployment is not touched; `pdsswarm \
         teardown` destroys it."
    )
}

/// The directory's state for `did`, if a tombstone signed now would be final (spec §
/// Ending an identity, decided 2026-12-25): this device's rotation key is
/// `rotationKeys[0]`, and no operation in the log can still be nullified. Otherwise the
/// refusal says when a tombstone becomes possible.
async fn final_tombstone_state(ctx: &Ctx, did: &str) -> Result<PlcState, IdentityError> {
    let log = ctx.plc.audit_log(did).await?;
    if log.is_empty() {
        return Err(PlcClientError::NoLog(did.into()).into());
    }
    let state = validate_log(did, &log)?;
    let mine = ctx.vault.public_keys().rotation;
    if state.rotation_keys.first() != Some(&mine) {
        return Err(IdentityError::Check(format!(
            "this device's rotation key {mine} is not rotationKeys[0] of {did}: only a final \
             tombstone is signed, and only by the first key. Run it on the device whose key \
             is first"
        )));
    }
    if let Some(until) = nullifiable_until(did, &log)? {
        // The directory judges the window by its own clock: the device waits out the
        // same margin as the recovery watch before it calls the log final.
        let after = until.saturating_add(FINAL_MARGIN);
        if ctx.clock.now_micros() < after {
            return Err(IdentityError::NotYetFinal {
                did: did.to_string(),
                after,
            });
        }
    }
    Ok(state)
}

/// The ask for a tombstone of the device's DID, once one would be final. Signs nothing.
pub async fn tombstone_ask(ctx: &Ctx) -> Result<TombstoneAsk, IdentityError> {
    ensure_tombstone_idle(ctx)?;
    let id = ctx
        .store()
        .identity_state()?
        .ok_or(IdentityError::NoIdentity)?;
    final_tombstone_state(ctx, &id.did).await?;
    Ok(TombstoneAsk {
        warning: tombstone_warning(&id.did),
        did: id.did,
        directory: ctx.plc.base().to_string(),
    })
}

/// Idle for a tombstone: as for any operation, and no failover journalled, even one
/// waiting for a lease (a call made in review, 2026-12-25).
fn ensure_tombstone_idle(ctx: &Ctx) -> Result<(), IdentityError> {
    ensure_idle(ctx)?;
    tombstone_allows(ctx.store().deploy_journal()?)
}

fn tombstone_allows(d: Option<DeployJournal>) -> Result<(), IdentityError> {
    match d {
        Some(d) if d.kind == crate::store::DeployKind::Failover => Err(IdentityError::Deploying(
            "failover: a tombstone does not start while a failover is journalled".into(),
        )),
        _ => Ok(()),
    }
}

/// End the DID with a `plc_tombstone` signed by this device's rotation key (Touch ID),
/// journalled and sent like every operation, behind the same terminal confirmation for a
/// public directory (spec § Ending an identity). `typed_did` is what the user typed back
/// on the terminal: anything but the account's DID refuses before anything is signed.
/// Only a final tombstone is signed ([`final_tombstone_state`]). Once the directory
/// confirms it, the store records the DID as ended and the leased runtime is asked to
/// release. No cloud call.
pub async fn tombstone(ctx: &Ctx, typed_did: &str) -> Result<Done, IdentityError> {
    let _one = exclusive(ctx).await;
    ensure_tombstone_idle(ctx)?;
    let id = ctx
        .store()
        .identity_state()?
        .ok_or(IdentityError::NoIdentity)?;
    if typed_did != id.did {
        return Err(IdentityError::DidMismatch { expected: id.did });
    }
    let state = final_tombstone_state(ctx, &id.did).await?;
    let signer = ctx
        .vault
        .rotation_signer(&format!("pdsswarm: END {} for good (tombstone)", id.did));
    let head = state.head.to_string();
    let signed = tokio::task::spawn_blocking(move || sign_tombstone(&head, &*signer))
        .await
        .expect("signing task panicked")?;
    if verify_tombstone(&signed, &state.rotation_keys)? != 0 {
        return Err(IdentityError::Check(
            "the tombstone is not by rotationKeys[0]".into(),
        ));
    }
    let data = json!({
        "typed_did": typed_did,
        "signer": ctx.vault.public_keys().rotation,
    });
    let j = journal_signed(
        ctx,
        false,
        IdentityKind::Tombstone,
        id.did,
        signed.into(),
        data,
        |_, _| Ok(()),
    )?;
    advance(ctx, j, false).await
}

/// After a confirmed tombstone, ask the leased runtime for a signed release so it goes
/// read-only at once (spec § Ending an identity, decided 2026-12-25). Best effort: an
/// unreachable runtime is logged, and its lease runs out.
async fn release_after_tombstone(ctx: &Ctx) {
    let r = match (&ctx.lease, &ctx.runtime) {
        (Some(d), _) => d.release_for_rotation().await.map_err(|e| e.to_string()),
        (None, Some(rt)) => rt
            .release()
            .await
            .map(|(_, h)| RotationRelease::Released(h.map(|h| h.commit)))
            .map_err(|e| e.to_string()),
        (None, None) => return,
    };
    match r {
        Ok(RotationRelease::CutOff(why)) => {
            eprintln!("pdsswarm: tombstoned; the runtime {why}: its lease runs out")
        }
        Ok(_) => {}
        Err(e) => eprintln!("pdsswarm: tombstoned; the runtime's release failed: {e}"),
    }
}

/// The confirmed tombstone recorded and the journal cleared, in one transaction. The
/// identity state stays, for `status`; the record is what ends the DID on the device.
fn finish_tombstone(ctx: &Ctx, did: &str, cid: Cid, j: &Journal) -> Result<Done, IdentityError> {
    let created_at = j.data["created_at"].as_u64().unwrap_or_default();
    let record = TombstoneRecord {
        did: did.to_string(),
        op_cid: cid.to_string(),
        created_at,
        signer: j.data["signer"].as_str().unwrap_or_default().to_string(),
        // Only a final tombstone is signed: by rotationKeys[0].
        rank: 0,
    };
    ctx.store().transaction(|tx| {
        tx.set_tombstoned(&record)?;
        tx.clear_journal()
    })?;
    Ok(Done {
        did: did.to_string(),
        cid,
        created_at,
        warnings: Vec::new(),
    })
}

/// Sign, confirm (on the terminal, for a public directory) and journal the operation
/// naming `endpoint` as the PDS, without sending it: the nested operation of a hostname
/// move (B6), whose caller holds the identity lock. [`run_held`] sends it.
pub async fn begin_endpoint_held(ctx: &Ctx, endpoint: &str) -> Result<Journal, IdentityError> {
    let id = ctx
        .store()
        .identity_state()?
        .ok_or(IdentityError::NoIdentity)?;
    let state = ctx.plc.state(&id.did).await?;
    let mut op = update_from(&state);
    op.services.insert(
        "atproto_pds".into(),
        PlcService {
            kind: "AtprotoPersonalDataServer".into(),
            endpoint: endpoint.to_string(),
        },
    );
    let recovery = recovery_key_for(&id, &state);
    let signer = ctx
        .vault
        .rotation_signer(&format!("pdsswarm: move {} to {endpoint}", id.did));
    let mut j = begin(
        ctx,
        true,
        IdentityKind::Endpoint,
        Some(&state),
        op,
        &recovery,
        signer,
        json!({"endpoint": endpoint}),
        |_, _| Ok(()),
    )
    .await?;
    let cid = j.op.cid().map_err(PlcError::Encode)?;
    if let Err(e) = ensure_confirmed(ctx, &mut j, &id.did, cid) {
        if matches!(e, IdentityError::Plc(PlcClientError::ConfirmRefused(_))) {
            clear(ctx)?;
        }
        return Err(e);
    }
    Ok(j)
}

async fn handle_warnings(ctx: &Ctx, handle: &str, did: &str) -> Vec<String> {
    let name = format!("_atproto.{handle}");
    let want = format!("did={did}");
    match ctx.txt.txt(&name).await {
        Ok(records) if records.iter().any(|r| r.trim() == want) => Vec::new(),
        Ok(_) => vec![format!(
            "{name} has no TXT record \"{want}\": the handle will not verify until it does"
        )],
        Err(e) => vec![format!("{name}: the TXT lookup failed ({e})")],
    }
}

/// Make a new DID: genesis `rotationKeys = [vault rotation, recovery]`, the vault's
/// repo key as the atproto key, `at://{handle}`, and `endpoint` as the PDS. The
/// marker, the identity state and the journal land in one transaction before the
/// genesis is sent. Returns the DID.
pub async fn create(
    ctx: &Ctx,
    recovery: &dyn RecoveryKey,
    handle: &str,
    endpoint: &reqwest::Url,
) -> Result<String, IdentityError> {
    let handle = normalise_handle(handle)?;
    ensure_idle(ctx)?;
    if let Some(id) = ctx.store().identity_state()? {
        return Err(IdentityError::Check(format!(
            "this device already holds {}",
            id.did
        )));
    }
    let recovery_key = check_usable(recovery, &handle)?;
    let keys = ctx.vault.public_keys();
    let op = UnsignedOp {
        rotation_keys: vec![keys.rotation, recovery_key.clone()],
        verification_methods: [("atproto".to_string(), keys.repo)].into(),
        also_known_as: vec![format!("at://{handle}")],
        services: [(
            "atproto_pds".to_string(),
            PlcService {
                kind: "AtprotoPersonalDataServer".into(),
                endpoint: endpoint.as_str().trim_end_matches('/').to_string(),
            },
        )]
        .into(),
        prev: None,
    };
    let _one = exclusive(ctx).await;
    let j = begin(
        ctx,
        false,
        IdentityKind::Create,
        None,
        op,
        &recovery_key,
        ctx.vault
            .rotation_signer(&format!("pdsswarm: create {handle}")),
        json!({"handle": handle}),
        |tx, j| {
            let did = j.did.clone().unwrap_or_default();
            let cid = j.op.cid().map_err(|e| StoreError::Decode {
                key: "created_genesis".into(),
                msg: e.to_string(),
            })?;
            tx.set_created_genesis(&CreatedGenesis {
                did: did.clone(),
                op_cid: cid.to_string(),
            })?;
            let op = j.op.operation().ok_or_else(|| StoreError::Decode {
                key: "journal".into(),
                msg: "a create journals a plc_operation".into(),
            })?;
            tx.set_identity_state(&identity_from_op(&did, &op.op, Some(recovery_key.clone())))
        },
    )
    .await?;
    Ok(advance(ctx, j, false).await?.did)
}

/// An unusable recovery key is a silent loss of the last resort: it must sign, and its
/// signature verify under the did:key that goes into the operation. Its did:key.
fn check_usable(recovery: &dyn RecoveryKey, what: &str) -> Result<String, IdentityError> {
    let recovery_key = recovery.did_key();
    let probe = format!("pdsswarm: recovery key check for {what}");
    let usable = sign_checked(&*recovery.signer(), probe.as_bytes())
        .ok()
        .zip(PublicKey::from_did_key(&recovery_key).ok())
        .is_some_and(|(sig, k)| k.verify(probe.as_bytes(), &sig).is_ok());
    if !usable {
        return Err(IdentityError::Check(format!(
            "the recovery key does not sign as {recovery_key}"
        )));
    }
    Ok(recovery_key)
}

/// Take DID control on this (new) device with the recovery key `old` (decided
/// 2026-12-22): `rotationKeys = [this vault's rotation key, new_recovery]`, every other
/// device key and the old recovery key removed, and this vault's repo key as the
/// atproto key. `old` must be one of the DID's rotation keys, checked before anything
/// is signed. The operation stays provisional for 72 h: the returned record says when
/// it is final, and [`watch_recovery`] watches it until then.
pub async fn recover(
    ctx: &Ctx,
    did: &str,
    old: &dyn RecoveryKey,
    new_recovery: &dyn RecoveryKey,
) -> Result<RecoveryRecord, IdentityError> {
    ensure_idle(ctx)?;
    if let Some(id) = ctx.store().identity_state()? {
        if id.did != did {
            return Err(IdentityError::Check(format!(
                "this device already holds {}",
                id.did
            )));
        }
    }
    let state = ctx.plc.state(did).await?;
    let old_key = old.did_key();
    if !state.rotation_keys.contains(&old_key) {
        return Err(IdentityError::WrongKey(format!(
            "{old_key} is not one of {did}'s rotation keys"
        )));
    }
    let new_key = check_usable(new_recovery, did)?;
    if new_key == old_key {
        return Err(IdentityError::Check(
            "the new recovery key must not be the one used to recover".into(),
        ));
    }
    let keys = ctx.vault.public_keys();
    let mut op = update_from(&state);
    op.rotation_keys = vec![keys.rotation, new_key.clone()];
    op.verification_methods
        .insert("atproto".to_string(), keys.repo);
    let data = json!({
        "prior_atproto_key": state.verification_methods.get("atproto"),
        "prior_rotation_keys": state.rotation_keys,
    });
    let _one = exclusive(ctx).await;
    let j = begin(
        ctx,
        false,
        IdentityKind::Recover,
        Some(&state),
        op,
        &new_key,
        old.signer(),
        data,
        |_, _| Ok(()),
    )
    .await?;
    advance(ctx, j, false).await?;
    ctx.store()
        .recovery_record()?
        .ok_or(IdentityError::NoRecovery)
}

/// What the watch over a recovery found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryWatch {
    /// No recovery to watch.
    None,
    /// Not final until `final_at` (unix micros).
    Pending { final_at: u64 },
    /// Past the override window: final, and no longer watched.
    Final,
    /// A higher key's operation nullified the recovery.
    Overridden { by: String },
    /// The directory names this device again (its rotation key, and an atproto key its
    /// vault holds): the override's halt and hold are lifted, and nothing is watched.
    Restored { by: String },
}

/// Read the audit log for the recovery this device made, until it is final (decided
/// 2026-12-22). An operation that nullified it halts the follower and holds every
/// grant, with `"recovery overridden by {key}"`. No command lifts that: only the
/// directory does, once it names this device again, its rotation key among the
/// rotation keys and an atproto key `vault` holds (decided 2026-12-22).
pub async fn watch_recovery(
    store: &Arc<Mutex<Store>>,
    vault: &Vault,
    plc: &PlcClient,
    now: u64,
) -> Result<RecoveryWatch, IdentityError> {
    let lock = || store.lock().unwrap_or_else(|e| e.into_inner());
    let Some(rec) = lock().recovery_record()? else {
        return Ok(RecoveryWatch::None);
    };
    if let Some(by) = rec.overridden_by.clone() {
        let state = plc.state(&rec.did).await?;
        let named = state.rotation_keys.contains(&vault.public_keys().rotation)
            && state
                .verification_methods
                .get("atproto")
                .is_some_and(|k| vault.holds_repo_key(k));
        if !named {
            return Ok(RecoveryWatch::Overridden { by });
        }
        let mut r = rec;
        r.overridden_by = None;
        r.final_seen = true;
        r.restored_after = Some(by.clone());
        lock().transaction(|tx| {
            // The override's own halt only: a halt of the follower's stays.
            tx.clear_override_halt()?;
            tx.clear_override_hold()?;
            tx.set_recovery_record(&r)
        })?;
        return Ok(RecoveryWatch::Restored { by });
    }
    if rec.final_seen {
        return Ok(RecoveryWatch::None);
    }
    let cid = Cid::try_from(rec.op_cid.as_str())
        .map_err(|e| IdentityError::Check(format!("recovery record: {e}")))?;
    let log = plc.audit_log(&rec.did).await?;
    let entry = log.iter().find(|e| e.cid == cid).ok_or_else(|| {
        IdentityError::NotConfirmed("the audit log does not have the recovery operation".into())
    })?;
    if entry.nullified {
        let by = log
            .iter()
            .filter(|e| !e.nullified && e.cid != cid && e.op.prev() == entry.op.prev())
            .find_map(|e| e.op.verify(&rec.prior_rotation_keys).ok())
            .map_or_else(
                || "an unknown key".to_string(),
                |i| rec.prior_rotation_keys[i].clone(),
            );
        let reason = format!("{RECOVERY_OVERRIDDEN} {by}");
        let mut r = rec.clone();
        r.overridden_by = Some(by.clone());
        lock().transaction(|tx| {
            tx.set_recovery_record(&r)?;
            tx.set_override_halt(&reason)?;
            tx.set_override_hold(&reason)
        })?;
        return Ok(RecoveryWatch::Overridden { by });
    }
    // Final only on a read well past `final_at`: the device's clock against the
    // directory's `createdAt` is good to a margin, not exactly.
    if now >= rec.final_at.saturating_add(FINAL_MARGIN) {
        let mut r = rec;
        r.final_seen = true;
        lock().transaction(|tx| tx.set_recovery_record(&r))?;
        return Ok(RecoveryWatch::Final);
    }
    Ok(RecoveryWatch::Pending {
        final_at: rec.final_at,
    })
}

/// Rotate the DID's atproto key to a new repo key (plan 4a, Task 6): the operation is
/// built, signed (Touch ID) and journalled before the runtime is touched, so a
/// cancelled signature leaves the runtime serving. Then, as journalled steps: hold
/// grants and have the runtime release (if reachable), submit and confirm, promote the
/// key and record the rotation in both lease states, lease the device and re-sign the
/// head, and finally lease the runtime under the new key (or, cut off, leave that to a
/// rebuild, which is leased at once).
///
/// A routine rotation (`failover` false) needs the runtime to release: unreachable, or
/// holding no lease, it stops with nothing changed. Only a failover cuts the runtime
/// off (decided 2026-12-22).
pub async fn rotate_repo_key(ctx: &Ctx, failover: bool) -> Result<Done, IdentityError> {
    let _one = exclusive(ctx).await;
    rotate(ctx, failover, false).await
}

/// [`rotate_repo_key`] as the nested operation of the deployment journal (B6): the
/// caller is the deployment run, and holds the store's identity lock.
pub async fn rotate_repo_key_held(ctx: &Ctx, failover: bool) -> Result<Done, IdentityError> {
    rotate(ctx, failover, true).await
}

async fn rotate(ctx: &Ctx, failover: bool, nested: bool) -> Result<Done, IdentityError> {
    ensure_idle_as(ctx, nested)?;
    ctx.driver()?;
    // A hold with no rotation running is someone else's (an overridden recovery): a
    // rotation would lift it when it ends. Nested in a deployment run, the hold is the
    // run's: the rotation keeps it and leaves it for the run to lift.
    // A hold whose owner left no journal is stale and goes first (H1).
    crate::lease_driver::lift_stale(&mut ctx.store())?;
    // Owner-exact (survey item 3): the caller's only when it is the deployment's own
    // hold under its own journal, never an overridden recovery's or another owner's.
    // Bound first: a guard in the match scrutinee would live through the arms.
    let held = ctx.store().grants_held()?;
    let caller_holds = match held {
        None => false,
        Some(reason) => {
            let theirs = nested
                && reason != ROTATION_HOLD
                && ctx.store().transaction(|tx| {
                    Ok(tx.override_hold()?.is_none()
                        && tx.operation_hold()?.as_deref() == Some(reason.as_str())
                        && crate::lease_driver::hold_owned(tx, &reason)? == Some(true))
                })?;
            if !theirs {
                return Err(IdentityError::Check(format!("grants are held: {reason}")));
            }
            true
        }
    };
    if let Some(by) = ctx
        .store()
        .recovery_record()?
        .and_then(|r| r.restored_after)
    {
        return Err(IdentityError::Check(rotation_refused_after_restore(&by)));
    }
    let id = ctx
        .store()
        .identity_state()?
        .ok_or(IdentityError::NoIdentity)?;
    let state = ctx.plc.state(&id.did).await?;
    if state.rotation_keys.first() != Some(&ctx.vault.public_keys().rotation) {
        return Err(IdentityError::Check(
            "this vault's rotation key is not the DID's first rotation key".into(),
        ));
    }
    let new = ctx.vault.begin_repo_rotation()?;
    let mut op = update_from(&state);
    op.verification_methods
        .insert("atproto".to_string(), new.clone());
    let recovery = recovery_key_for(&id, &state);
    start_held(
        ctx,
        nested,
        IdentityKind::RotateRepoKey,
        Some(&state),
        op,
        &recovery,
        &format!("pdsswarm: rotate the repo key of {}", id.did),
        json!({"new_key": new, "failover": failover, "caller_holds": caller_holds}),
    )
    .await
}

/// Core's PLC log generator, shared with its property tests.
#[cfg(test)]
#[path = "../../core/tests/support/plc_gen.rs"]
mod plc_gen;

#[cfg(test)]
mod props {
    //! A resend never overrides anyone: whatever `resubmit_blocked` lets through, the
    //! directory's rule nullifies nothing for.

    use pdsswarm_core::plc::{may_override, sign_tombstone, PlcOp};
    use proptest::prelude::*;
    use proptest::sample::Index;

    use super::plc_gen::{arb_log, arb_raw_op, sign_op, GAPS};
    use super::resubmit_blocked;

    proptest! {
        #[test]
        fn resend_never_overrides(
            g in arb_log(),
            prev in any::<Index>(),
            signer in 0usize..6,
            raw in arb_raw_op(),
            tombstone in any::<bool>(),
            attempted in any::<bool>(),
        ) {
            let prev = &g.log[prev.index(g.log.len())];
            let key = &g.keys[signer];
            let op = if tombstone {
                PlcOp::from(sign_tombstone(&prev.cid.to_string(), key).unwrap())
            } else {
                let rotation = g.did_keys(&raw.order[..raw.len]);
                PlcOp::from(sign_op(Some(&prev.cid), &rotation, key, 300))
            };
            let now = g.log[g.head()].created_at + GAPS[raw.gap];
            if resubmit_blocked(&g.did, &op, &g.log, attempted).unwrap().is_none() {
                let got = may_override(&g.log, &op, now);
                prop_assert!(
                    got.as_ref().map_or(true, Vec::is_empty),
                    "a resend would nullify {:?}",
                    got
                );
            }
        }
    }
}

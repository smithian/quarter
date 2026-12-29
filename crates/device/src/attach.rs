//! Attach the device to an empty runtime for an existing DID, and rebuild a runtime
//! from the device alone (spec § Provisioning, failover and rebuild; design review B1).
//!
//! The DID is made elsewhere in this plan (plan 4 creates it): its first rotation key
//! must be this vault's rotation key and its atproto key this vault's repo key. The
//! device signs a device list, hydrates the runtime with its replica (or a new empty
//! repo), restores every blob with its MIME type and the mirrored account state, and
//! activates the account. The first lease goes through the lease driver: a new bucket
//! is a new holder, so the driver waits out any lease the old one held.
//!
//! [`join`] is the other way round: after a recovery, the device takes its replica from
//! a running runtime.

use std::sync::{Arc, Mutex};

use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::car::read_car;
use pdsswarm_core::clock::Clock;
use pdsswarm_core::crypto::PublicKey;
use pdsswarm_core::devices::{Device, DeviceList, DeviceListBody, DEVICE_LIST_TYPE};
use pdsswarm_core::lease::{LeaseConfig, LeaseError, LeaseState};
use pdsswarm_core::plc::AuditEntry;
use pdsswarm_core::repo::{verify_commit, Repo, RepoError};
use pdsswarm_core::seq::{check_seq, SeqError, SEQ_BOUND};
use pdsswarm_core::tid::{Tid, MAX_FUTURE_SKEW};
use pdsswarm_core::Cid;
use serde_json::{json, Value};

use crate::client::{ClientError, RuntimeClient};
use crate::identity::{self, Ctx, Done, IdentityError, RECOVERY_OVERRIDDEN};
use crate::lease_driver::{LeaseDriver, Tick};
use crate::plc::{Gate, PlcClient};
use crate::provision::image::{version_at_least, MIN_RUNTIME_VERSION};
use crate::replica::Replica;
use crate::store::{IdentityKind, Journal, Stage, Store, StoreError, Tx};
use crate::vault::Vault;

/// What the device needs to know of the DID document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DidInfo {
    pub did: String,
    pub rotation_keys: Vec<String>,
    /// `verificationMethods.atproto`, as a did:key.
    pub atproto_key: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AttachError {
    #[error("this vault does not control the DID: {0}")]
    WrongVault(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Lease(#[from] LeaseError),
    #[error("repo: {0}")]
    Repo(#[from] RepoError),
    #[error("the runtime's hydrate answer has no seq")]
    NoSeq,
    /// The hydrate answer's seq is beyond the clock or not below 2^53: refused, and
    /// never stored (decided 2026-12-25).
    #[error("the runtime's hydrate answer: {0}")]
    BadSeq(SeqError),
    /// The stored cursor is beyond the clock, never clamped (relays may have seen it): a
    /// rebuild on this hostname waits until `until` (decided 2026-12-26).
    #[error(
        "the stored cursor {cursor} is beyond the clock (a runtime's seq from the future; it \
         is never lowered, since relays may have seen it): a rebuild on this hostname is \
         possible from {when} UTC, when the clock has passed it"
    )]
    CursorWaits {
        cursor: u64,
        until: u64,
        when: String,
    },
    /// The stored cursor is more than a day ahead of the clock or not below 2^53: no
    /// rebuild on this hostname; a new hostname starts a fresh seq space.
    #[error(
        "the stored cursor {cursor} is more than a day ahead of the clock or not below 2^53 \
         (a runtime's seq from the future; it is never lowered, since relays may have seen \
         it): no rebuild on this hostname. Run `pdsswarm move-hostname <new>`: a new \
         hostname starts a fresh seq space"
    )]
    CursorMove { cursor: u64 },
    #[error("the store has no replica to rebuild from")]
    NoReplica,
    #[error("the store has no device list")]
    NoDeviceList,
    /// The runtime to adopt is not the holder the device's lease names.
    #[error("not the expected runtime: {0}")]
    WrongHolder(String),
    /// The runtime to adopt is behind the replica (or has forked from it).
    #[error("the runtime's head {runtime} is behind the replica's {replica}")]
    Behind { runtime: String, replica: String },
    /// This device ended the DID with a tombstone: no runtime is attached or rebuilt for
    /// it (spec § Ending an identity, calls made in review).
    #[error("{did} is tombstoned (by {cid}): no runtime is attached or rebuilt for it")]
    Tombstoned { did: String, cid: String },
    /// This device's recovery is recorded overridden, not restored.
    #[error("{0}")]
    Overridden(String),
    /// The runtime reports a version older than this device drives, or none (A6-1).
    #[error(
        "the runtime at {hostname} reports version {have}, older than this device needs \
         ({min}): nothing was sent to it. Move onto the current runtime image: fail over \
         (`pdsswarm failover`) or rebuild onto a runtime from it (`pdsswarm rebuild`)"
    )]
    RuntimeTooOld {
        hostname: String,
        have: String,
        min: String,
    },
}

/// Refuse the runtime behind `client` if `/xrpc/_health` reports a version older than
/// [`MIN_RUNTIME_VERSION`]; a missing or unparseable version is older (A6-1). Every
/// path that adopts a runtime the device did not just build checks it first.
pub async fn check_runtime_version(client: &RuntimeClient) -> Result<(), AttachError> {
    match client.version().await? {
        Some(v) if version_at_least(&v, MIN_RUNTIME_VERSION) => Ok(()),
        have => Err(AttachError::RuntimeTooOld {
            hostname: client.hostname.clone(),
            have: have.map_or_else(|| "(none)".to_string(), |v| format!("{v:?}")),
            min: MIN_RUNTIME_VERSION.into(),
        }),
    }
}

/// How far ahead of the clock a stored cursor may be for a rebuild on the same
/// hostname to wait rather than refuse (decided 2026-12-26).
pub const CURSOR_WAIT_LIMIT: u64 = 24 * 3600 * 1_000_000;

/// The seq floor for a runtime on `attaching`: the highest seq known there (its kept
/// mark, which a cleared cursor no longer shows, review S7; a hostname served before
/// a move, review S10), and never below the hostname the cursor is in nor the cursor.
fn same_hostname_floor(s: &Store, attaching: &str) -> Result<u64, StoreError> {
    let followed = match s.followed_hostname()? {
        Some(h) => s.seq_mark(&h)?,
        None => 0,
    };
    Ok(followed
        .max(s.seq_mark(attaching)?)
        .max(s.cursor()?.unwrap_or(0)))
}

/// Whether a rebuild on the same hostname may hydrate with the stored `cursor` as its
/// seq floor at `now`. The cursor is never lowered: relays may have seen its seqs.
pub fn check_cursor(cursor: u64, now: u64) -> Result<(), AttachError> {
    if cursor >= SEQ_BOUND || cursor > now.saturating_add(CURSOR_WAIT_LIMIT) {
        return Err(AttachError::CursorMove { cursor });
    }
    if check_seq(cursor, now).is_err() {
        // The runtime takes a floor up to now + the future skew.
        let until = cursor - MAX_FUTURE_SKEW;
        return Err(AttachError::CursorWaits {
            cursor,
            until,
            when: pdsswarm_core::plc::format_rfc3339_millis(until),
        });
    }
    Ok(())
}

/// The seq a hydrate answer names, checked against the clock and 2^53 before anything
/// stores it.
fn hydrate_seq(v: &Value, now: u64) -> Result<u64, AttachError> {
    let seq = v["head"]["seq"].as_u64().ok_or(AttachError::NoSeq)?;
    check_seq(seq, now).map_err(AttachError::BadSeq)?;
    Ok(seq)
}

/// Hash a new account password for the runtime (argon2id, PHC string).
pub fn hash_password(password: &str) -> String {
    use argon2::password_hash::{PasswordHasher, SaltString};
    argon2::Argon2::default()
        .hash_password(
            password.as_bytes(),
            &SaltString::generate(&mut rand_core::OsRng),
        )
        .expect("argon2 with default parameters")
        .to_string()
}

/// Whether `list` is still this device's list for `did`: signed by the DID's first
/// rotation key (the vault's), naming exactly this device with the vault's control key,
/// and the vault's lease key.
fn list_is_current(
    list: &DeviceList,
    did: &DidInfo,
    keys: &crate::vault::VaultKeys,
    device_id: &str,
    now: u64,
) -> bool {
    list.body.did == did.did
        && list.body.issuer == keys.rotation
        && list.body.lease_key == keys.lease
        && list.body.devices.len() == 1
        && list.control_key(device_id) == Some(keys.control.as_str())
        && list.verify(&did.rotation_keys, now).is_ok()
}

/// Attach to the empty runtime behind `client`. With no replica in the store this is a
/// new account: a one-commit empty repo is made, and `new_account` (e.g. the password
/// hash) seeds the account state. With a replica it is a rebuild: the runtime gets the
/// replica, its blobs and the mirrored account state, and its first seq is above the
/// last one the device saw. Returns the hydrate's seq.
#[allow(clippy::too_many_arguments)]
pub async fn attach(
    vault: &Vault,
    store: &Arc<Mutex<Store>>,
    client: &RuntimeClient,
    did: &DidInfo,
    device_id: &str,
    clock: &dyn Clock,
    cfg: LeaseConfig,
    new_account: Option<Value>,
) -> Result<u64, AttachError> {
    attach_with(
        vault,
        store,
        client,
        did,
        device_id,
        clock,
        cfg,
        new_account,
        |_| Ok(()),
    )
    .await
}

/// [`attach`], with `with` writing what must land in the same transaction as the cursor
/// and the lease states (the deployment record, B4).
#[allow(clippy::too_many_arguments)]
pub async fn attach_with(
    vault: &Vault,
    store: &Arc<Mutex<Store>>,
    client: &RuntimeClient,
    did: &DidInfo,
    device_id: &str,
    clock: &dyn Clock,
    cfg: LeaseConfig,
    new_account: Option<Value>,
    with: impl FnOnce(&mut Tx) -> Result<(), StoreError>,
) -> Result<u64, AttachError> {
    attach_inner(
        vault,
        store,
        client,
        did,
        device_id,
        clock,
        cfg,
        new_account,
        AccountStrip::default(),
        None,
        with,
    )
    .await
}

/// [`rebuild_with`], with `strip`'s fields left out of the account state the runtime
/// gets (a hostname move drops the passkeys, whose RP ID is dead, N8). `floor` is the seq
/// floor for the hostname the runtime serves, when that is not the one the device follows
/// (a move): that hostname's mark, 0 if it never had a firehose of this DID's (decided
/// 2026-12-26; review S6). `None` floors at the stored cursor. Either is checked against
/// the clock before anything is signed. The cursor the attach stores is the new
/// runtime's, in the transaction `with` switches the deployment in, which keeps the old
/// hostname's mark.
#[allow(clippy::too_many_arguments)]
pub async fn rebuild_stripped(
    vault: &Vault,
    store: &Arc<Mutex<Store>>,
    client: &RuntimeClient,
    did: &DidInfo,
    device_id: &str,
    clock: &dyn Clock,
    cfg: LeaseConfig,
    strip: AccountStrip,
    floor: Option<u64>,
    with: impl FnOnce(&mut Tx) -> Result<(), StoreError>,
) -> Result<u64, AttachError> {
    if store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .replica_head()?
        .is_none()
    {
        return Err(AttachError::NoReplica);
    }
    attach_inner(
        vault, store, client, did, device_id, clock, cfg, None, strip, floor, with,
    )
    .await
}

/// Whether a rebuild now would sign a new device list with the rotation key (Touch
/// ID): the stored list is missing or no longer matches the vault, the DID or this
/// device. An unattended run stops before such a rebuild (N2).
pub fn device_list_needs_signature(
    vault: &Vault,
    store: &Arc<Mutex<Store>>,
    did: &DidInfo,
    device_id: &str,
    now: u64,
) -> Result<bool, StoreError> {
    let stored = store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .device_list()?;
    let keys = vault.public_keys();
    Ok(!stored.is_some_and(|l| list_is_current(&l, did, &keys, device_id, now)))
}

#[allow(clippy::too_many_arguments)]
async fn attach_inner(
    vault: &Vault,
    store: &Arc<Mutex<Store>>,
    client: &RuntimeClient,
    did: &DidInfo,
    device_id: &str,
    clock: &dyn Clock,
    cfg: LeaseConfig,
    new_account: Option<Value>,
    strip: AccountStrip,
    floor: Option<u64>,
    with: impl FnOnce(&mut Tx) -> Result<(), StoreError>,
) -> Result<u64, AttachError> {
    // 0. Every attach and rebuild comes here: none for a DID this device ended.
    if let Some(t) = store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .tombstoned()?
    {
        return Err(AttachError::Tombstoned {
            did: t.did,
            cid: t.op_cid,
        });
    }
    // Nor while this device's recovery is overridden (decided 2026-12-25): the attach
    // would clear the follower's halt and follow a runtime under the override.
    if let Some(why) = store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .override_refusal()?
    {
        return Err(AttachError::Overridden(why));
    }
    // The floor: the followed hostname's mark on the same hostname, or the given
    // hostname's; never lowered, and taken by the runtime only once the clock has passed
    // it (decided 2026-12-26). Checked before anything is signed.
    let seq_floor = match floor {
        Some(f) => f,
        None => same_hostname_floor(
            &store.lock().unwrap_or_else(|e| e.into_inner()),
            &client.hostname,
        )?,
    };
    check_cursor(seq_floor, clock.now_micros())?;
    // 1. This vault must control the DID.
    let keys = vault.public_keys();
    if did.rotation_keys.first() != Some(&keys.rotation) {
        return Err(AttachError::WrongVault(
            "its rotation key is not the DID's first rotation key".into(),
        ));
    }
    if did.atproto_key != keys.repo {
        return Err(AttachError::WrongVault(
            "its repo key is not the DID's atproto key".into(),
        ));
    }
    // A runtime too old for this device is refused before anything is signed or sent.
    check_runtime_version(client).await?;
    let lock = || store.lock().unwrap_or_else(|e| e.into_inner());

    // 2. A device list naming this device's control key and the vault's lease key: the
    // stored one while it still matches the vault and the DID (B5: no Touch ID for a
    // rebuild or a failover), else a new one.
    let now = clock.now_micros();
    let stored = lock().device_list()?;
    let (list, signed_new) = match stored {
        Some(l) if list_is_current(&l, did, &keys, device_id, now) => (l, false),
        stored => {
            let version = stored.map_or(now, |l| now.max(l.body.version + 1));
            let body = DeviceListBody {
                ty: DEVICE_LIST_TYPE.into(),
                did: did.did.clone(),
                version,
                devices: vec![Device {
                    id: device_id.into(),
                    control_key: keys.control.clone(),
                }],
                lease_key: keys.lease.clone(),
                issuer: keys.rotation.clone(),
            };
            let signer =
                vault.rotation_signer(&format!("pdsswarm: sign device list for {}", did.did));
            let list = tokio::task::spawn_blocking(move || DeviceList::sign(body, &*signer))
                .await
                .expect("signing task panicked")?;
            (list, true)
        }
    };

    // 3. The replica's repo, or a new one (kept in memory until the end).
    let (car, seq_floor, head, fresh_blocks) = {
        let s = lock();
        match s.replica_head()? {
            Some((head, rev)) => {
                let repo = Repo::load(&*s, head)?;
                (repo.export_car(&*s)?, seq_floor, (head, rev), None)
            }
            None => {
                let mut mem = MemoryBlockStore::new();
                let repo = Repo::create(
                    &mut mem,
                    &did.did,
                    &*vault.repo_signer(),
                    Tid::from_parts(now, 0),
                )?;
                let car = repo.export_car(&mem)?;
                (car, seq_floor, (repo.head, repo.commit.rev), Some(mem))
            }
        }
    };

    // What the store will hold once the runtime is serving: lease states that know
    // the list, and the account state. With no stored lease state, an unknown lease
    // may exist: the issuer starts recovered and waits length + skew (F2, decided
    // 2026-12-21), unless this device created the DID and has not attached since.
    let repo_key = vault.repo_signer().public();
    let (issuer, holder, account) = {
        let s = lock();
        // A DID this device created, attached for the first time: no lease can
        // exist yet, so it leases at once (decided 2026-12-22).
        let created = s.created_genesis()?.is_some_and(|m| m.did == did.did);
        let mut issuer = match s.issuer_state()? {
            Some(st) => st,
            None if created => {
                LeaseState::genesis(&did.did, did.rotation_keys.clone(), repo_key.clone(), cfg)
            }
            None => LeaseState::recovered(
                &did.did,
                did.rotation_keys.clone(),
                repo_key.clone(),
                cfg,
                now,
            ),
        };
        let mut holder = s.holder_state()?.unwrap_or_else(|| {
            LeaseState::genesis(&did.did, did.rotation_keys.clone(), repo_key, cfg)
        });
        // A state that knows the list already keeps it (and its current lease).
        for st in [&mut issuer, &mut holder] {
            if st.list_version() < list.body.version {
                st.set_device_list(&list, now)?;
            }
        }
        let mut account = s.account_state()?;
        if let Some(Value::Object(extra)) = new_account {
            let mut a = match account.take() {
                Some(Value::Object(m)) => m,
                _ => Default::default(),
            };
            a.extend(extra);
            account = Some(Value::Object(a));
        }
        strip.apply(&mut account);
        (issuer, holder, account)
    };

    // 4. Hydrate, blobs, account state, activation. The store is not touched until
    // every step has succeeded (F5): a failure leaves it following the old runtime.
    let v = client.hydrate(&list, &car, seq_floor).await?;
    let seq = hydrate_seq(&v, clock.now_micros())?;
    let cids = lock().blob_cids()?;
    for cid in cids {
        let Some((mime, bytes)) = lock().blob(&cid)? else {
            continue;
        };
        client.put_blob(&cid, &mime, bytes).await?;
    }
    if let Some(a) = &account {
        client.put_account_state(a).await?;
    }
    client.activate().await?;

    // 5. Together: the repo (new account), the list, the cursor on the new runtime's
    // log, the lease states and the account state. The device's copy is now the
    // runtime's: a halt is cleared (F4), and the runtime's log up to the head is
    // history (F1).
    lock().transaction(|tx| {
        if let Some(mem) = fresh_blocks {
            tx.put_many(mem.into_blocks())?;
            tx.set_replica_head(&head.0, &head.1)?;
        }
        if signed_new {
            tx.set_device_list(&list)?;
        }
        // On this hostname's log (the control token's audience): the old hostname's
        // mark is kept first.
        tx.set_cursor(&client.hostname, seq)?;
        tx.set_snapshot_rev(&head.1)?;
        tx.set_issuer_state(&issuer)?;
        tx.set_holder_state(&holder)?;
        // Lease state exists now: the marker has done its one job.
        tx.clear_created_genesis()?;
        // The device follows a runtime again: a teardown's marker no longer describes
        // the lease state, whatever attached it (a manual `rebuild` too; final
        // re-check M1).
        tx.clear_torn_down()?;
        // The runtime holds the replica head, re-signed after a rotation or not.
        tx.clear_resigned()?;
        if let Some(a) = &account {
            tx.set_account_state(a)?;
        }
        tx.clear_halt()?;
        with(tx)
    })?;
    Ok(seq)
}

/// Rebuild a runtime from the device alone: `attach` from the replica (B1).
#[allow(clippy::too_many_arguments)]
pub async fn rebuild(
    vault: &Vault,
    store: &Arc<Mutex<Store>>,
    client: &RuntimeClient,
    did: &DidInfo,
    device_id: &str,
    clock: &dyn Clock,
    cfg: LeaseConfig,
) -> Result<u64, AttachError> {
    rebuild_with(vault, store, client, did, device_id, clock, cfg, |_| Ok(())).await
}

/// [`rebuild`], with `with` written in the attach transaction (B4).
#[allow(clippy::too_many_arguments)]
pub async fn rebuild_with(
    vault: &Vault,
    store: &Arc<Mutex<Store>>,
    client: &RuntimeClient,
    did: &DidInfo,
    device_id: &str,
    clock: &dyn Clock,
    cfg: LeaseConfig,
    with: impl FnOnce(&mut Tx) -> Result<(), StoreError>,
) -> Result<u64, AttachError> {
    if store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .replica_head()?
        .is_none()
    {
        return Err(AttachError::NoReplica);
    }
    attach_with(vault, store, client, did, device_id, clock, cfg, None, with).await
}

/// Follow a runtime started on the bucket the device's lease already covers (a graceful
/// or waiting failover, B3): no hydrate, no blobs, no activation, no signature. The
/// runtime must report the holder the issuer state's current lease names (the bucket's
/// holder id) and a head at or ahead of the replica; then `with` is written.
pub async fn adopt(
    store: &Arc<Mutex<Store>>,
    client: &RuntimeClient,
    with: impl FnOnce(&mut Tx) -> Result<(), StoreError>,
) -> Result<(), AttachError> {
    let lock = || store.lock().unwrap_or_else(|e| e.into_inner());
    let (expected, replica) = {
        let s = lock();
        let expected = s
            .issuer_state()?
            .and_then(|st| st.current().map(|c| c.holder.clone()))
            .ok_or_else(|| {
                AttachError::WrongHolder("the device has no lease to carry over".into())
            })?;
        (expected, s.replica_head()?.ok_or(AttachError::NoReplica)?)
    };
    check_runtime_version(client).await?;
    let id = client.identity().await?;
    if id.did != client.did {
        return Err(AttachError::WrongHolder(format!(
            "the runtime serves {}, not {}",
            id.did, client.did
        )));
    }
    if id.holder_id != expected {
        return Err(AttachError::WrongHolder(format!(
            "the runtime is holder {}, the lease names {expected}",
            id.holder_id
        )));
    }
    let (head, rev) = client.get_latest_commit().await?;
    if rev < replica.1 || (rev == replica.1 && head != replica.0) {
        return Err(AttachError::Behind {
            runtime: format!("{head} at {rev}"),
            replica: format!("{} at {}", replica.0, replica.1),
        });
    }
    // B2-P1: the runtime is floored at the store's list version (decision 5), and a
    // reused bucket may hold an older list: the store's list is registered here, as a
    // hydrate does, or the follower's device token is refused. One it holds already
    // is stale, which is fine.
    let list = lock().device_list()?;
    if let Some(list) = list {
        match client.put_devices(&list).await {
            Ok(()) => {}
            Err(ClientError::Api { error, .. }) if error == "StaleDeviceList" => {}
            Err(e) => return Err(e.into()),
        }
    }
    lock().transaction(with)?;
    Ok(())
}

/// What [`hydrate_only`] leaves out of the account state it sends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountStrip {
    pub password_hash: bool,
    pub passkeys: bool,
}

impl AccountStrip {
    fn apply(&self, account: &mut Option<Value>) {
        if let Some(Value::Object(m)) = account.as_mut() {
            if self.password_hash {
                m.remove("password_hash");
            }
            if self.passkeys {
                m.remove("passkeys");
                m.remove("passkey_user_id");
            }
        }
    }
}

/// Hydrate the runtime behind `client` with the replica, the stored device list, the
/// blobs and the account state less `strip` (the drill, N1): no activation, no grant,
/// and nothing written to the store.
pub async fn hydrate_only(
    vault: &Vault,
    store: &Arc<Mutex<Store>>,
    client: &RuntimeClient,
    did: &DidInfo,
    clock: &dyn Clock,
    strip: AccountStrip,
) -> Result<u64, AttachError> {
    if did.rotation_keys.first() != Some(&vault.public_keys().rotation) {
        return Err(AttachError::WrongVault(
            "its rotation key is not the DID's first rotation key".into(),
        ));
    }
    let lock = || store.lock().unwrap_or_else(|e| e.into_inner());
    let (list, car, seq_floor, account) = {
        let s = lock();
        let list = s.device_list()?.ok_or(AttachError::NoDeviceList)?;
        let (head, _) = s.replica_head()?.ok_or(AttachError::NoReplica)?;
        let car = Repo::load(&*s, head)?.export_car(&*s)?;
        let mut account = s.account_state()?;
        strip.apply(&mut account);
        // The drill proves the same-hostname rebuild: the same floor and rule.
        let floor = same_hostname_floor(&s, &client.hostname)?;
        check_cursor(floor, clock.now_micros())?;
        (list, car, floor, account)
    };
    check_runtime_version(client).await?;
    let v = client.hydrate(&list, &car, seq_floor).await?;
    let seq = hydrate_seq(&v, clock.now_micros())?;
    let cids = lock().blob_cids()?;
    for cid in cids {
        let Some((mime, bytes)) = lock().blob(&cid)? else {
            continue;
        };
        client.put_blob(&cid, &mime, bytes).await?;
    }
    if let Some(a) = &account {
        client.put_account_state(a).await?;
    }
    Ok(seq)
}

/// The steps of an [`IdentityKind::Join`] journal.
pub(crate) const JOIN_STEPS: u8 = 3;

/// Join the runtime behind `ctx.runtime` after this device's recovery (plan 4a, Task 7;
/// decided 2026-12-22). Journalled steps, each resumable: (0) the runtime re-reads the
/// directory and gets this device's list (one Touch ID); (1) the runtime's repo,
/// verified in full under the atproto key from before the recovery, its blobs and its
/// account state become the replica (its head checked before step 0 by
/// [`accept_runtime_repo`]), and both lease states start recovered and record
/// the rotation to this vault's repo key, so the next lease is immediate; (2) the
/// device leases itself, re-signs the head with its repo key, resets the account
/// ([`reset_account`], with `ctx.password_hash`, the password typed in this run: it is
/// never journalled, so a resumed join needs it typed again), and pushes the re-signed
/// head and grants the runtime the new key.
/// The repo came from the runtime: the result warns that no surviving device vouched
/// for it.
pub async fn join(ctx: &Ctx, device_id: &str, cfg: LeaseConfig) -> Result<Done, IdentityError> {
    let rt = ctx.runtime.as_ref().ok_or(IdentityError::NoRuntime)?;
    if ctx.password_hash.is_none() {
        return Err(IdentityError::Check(
            "a join resets the account: it needs the new password".into(),
        ));
    }
    let rec = ctx
        .store()
        .recovery_record()?
        .ok_or(IdentityError::NoRecovery)?;
    if let Some(by) = &rec.overridden_by {
        return Err(IdentityError::Check(format!(
            "{RECOVERY_OVERRIDDEN} {by}: nothing to join"
        )));
    }
    if rt.did != rec.did {
        return Err(IdentityError::Check(format!(
            "the runtime serves {}, not {}",
            rt.did, rec.did
        )));
    }
    check_runtime_version(rt).await?;
    let cid = Cid::try_from(rec.op_cid.as_str())
        .map_err(|e| IdentityError::Check(format!("recovery record: {e}")))?;
    let log = ctx.plc.audit_log(&rec.did).await?;
    let entry = log
        .iter()
        .find(|e| e.cid == cid && !e.nullified)
        .ok_or_else(|| {
            IdentityError::NotConfirmed("the directory does not have the recovery".into())
        })?;
    let mut warnings = Vec::new();
    let repo_key = if ctx.store().replica_head()?.is_some() {
        rec.prior_atproto_key.clone()
    } else {
        accept_runtime_repo(ctx, rt, &rec.did, &log, cid, &mut warnings).await?
    };
    let j = Journal {
        kind: IdentityKind::Join,
        did: Some(rec.did.clone()),
        op: entry.op.clone(),
        stage: Stage::Confirmed {
            at: entry.created_at,
        },
        data: json!({
            "device_id": device_id,
            "lease": cfg,
            "prior_atproto_key": rec.prior_atproto_key,
            "repo_key": repo_key,
            "warnings": warnings,
        }),
        plc: Some(ctx.plc.base().to_string()),
        // Never sent: the recovery it continues is in the directory already.
        confirmed: None,
    };
    let _one = identity::exclusive(ctx).await;
    let busy = ctx.store().transaction(|tx| {
        if let Some(p) = tx.journal()? {
            return Ok(Some(p.kind));
        }
        tx.set_journal(&j)?;
        Ok(None)
    })?;
    if let Some(kind) = busy {
        return Err(IdentityError::Busy(kind));
    }
    identity::run_held(ctx, j).await
}

/// The DID's atproto keys before the recovery `recovery` (non-nullified entries, in
/// order), each with when the next one replaced it.
fn past_repo_keys(log: &[AuditEntry], recovery: Cid) -> Vec<(String, Option<u64>)> {
    let mut keys: Vec<(String, Option<u64>)> = Vec::new();
    for e in log.iter().filter(|e| !e.nullified) {
        if e.cid == recovery {
            break;
        }
        let Some(k) =
            e.op.operation()
                .and_then(|o| o.op.verification_methods.get("atproto"))
        else {
            continue;
        };
        if keys.last().map(|(last, _)| last) != Some(k) {
            if let Some(last) = keys.last_mut() {
                last.1 = Some(e.created_at);
            }
            keys.retain(|(old, _)| old != k);
            keys.push((k.clone(), None));
        }
    }
    keys
}

/// Which past atproto key signs the runtime's head (decided 2026-12-22): the last one
/// before the recovery is taken as before; an earlier one (a lost device's unfinished
/// failover) only after a warning on the terminal and the DID typed back. Nothing is
/// changed until then.
async fn accept_runtime_repo(
    ctx: &Ctx,
    rt: &RuntimeClient,
    did: &str,
    log: &[AuditEntry],
    recovery: Cid,
    warnings: &mut Vec<String>,
) -> Result<String, IdentityError> {
    let keys = past_repo_keys(log, recovery);
    let car = rt.get_repo(None).await?;
    let refused = |m: String| IdentityError::Check(format!("the runtime's repo: {m}"));
    let (roots, blocks) = read_car(&car).map_err(|e| refused(e.to_string()))?;
    let root = *roots
        .first()
        .ok_or_else(|| refused("getRepo has no root".into()))?;
    let mut mem = MemoryBlockStore::new();
    mem.put_many(blocks).map_err(|e| refused(e.to_string()))?;
    let signed_by = keys.iter().rposition(|(k, _)| {
        PublicKey::from_did_key(k).is_ok_and(|key| verify_commit(&mem, &root, &key).is_ok())
    });
    let Some(i) = signed_by else {
        return Err(refused(format!(
            "its head verifies under none of {did}'s atproto keys before the recovery"
        )));
    };
    let (key, replaced) = keys[i].clone();
    if i + 1 == keys.len() {
        return Ok(key);
    }
    let when = replaced.map_or_else(
        || "an unknown time".to_string(),
        pdsswarm_core::plc::format_rfc3339_millis,
    );
    let warning = format!(
        "the runtime's repo is signed by {key}, an earlier atproto key of {did}, replaced \
         at {when}. A lost device's unfinished failover leaves this; so would a \
         compromised runtime that kept signing with that key"
    );
    let tty = ctx.tty.as_ref().ok_or(IdentityError::NeedsTerminal)?;
    let tty_err = |e: std::io::Error| IdentityError::Check(format!("terminal: {e}"));
    tty.show(&format!("Warning: {warning}.\n"))
        .map_err(tty_err)?;
    let answer = tty
        .read_line(&format!("Type {did} to take this repo: "))
        .map_err(tty_err)?;
    if answer.trim() != did {
        return Err(IdentityError::Check(
            "the runtime's repo was not accepted: nothing changed".into(),
        ));
    }
    warnings.push(warning);
    Ok(key)
}

fn data_str<'a>(j: &'a Journal, k: &str) -> Result<&'a str, IdentityError> {
    j.data[k]
        .as_str()
        .ok_or_else(|| IdentityError::Check(format!("the join journal has no {k}")))
}

fn join_cfg(j: &Journal) -> Result<LeaseConfig, IdentityError> {
    serde_json::from_value(j.data["lease"].clone())
        .map_err(|e| IdentityError::Check(format!("the join journal's lease config: {e}")))
}

/// The join journal's marker that step 1 (the replica, account and lease states) is
/// done, written in the step's own transaction.
const JOIN_STEP_1_DONE: &str = "step_1_done";

/// The runtime's repo for `did`, verified in full under `prior` (`prior_key`): its
/// root, rev and blocks.
async fn fetch_runtime_repo(
    rt: &RuntimeClient,
    did: &str,
    prior_key: &str,
    prior: &PublicKey,
) -> Result<(Cid, Tid, Vec<(Cid, Vec<u8>)>), IdentityError> {
    let car = rt.get_repo(None).await?;
    let refused = |m: String| {
        IdentityError::Check(format!(
            "the runtime's repo does not verify under {prior_key}: {m}"
        ))
    };
    let (roots, blocks) = read_car(&car).map_err(|e| refused(e.to_string()))?;
    let root = *roots
        .first()
        .ok_or_else(|| refused("getRepo has no root".into()))?;
    let mut mem = MemoryBlockStore::new();
    mem.put_many(blocks.clone())
        .map_err(|e| refused(e.to_string()))?;
    let commit = verify_commit(&mem, &root, prior).map_err(|e| refused(e.to_string()))?;
    if commit.did != did {
        return Err(refused("the repo is for another DID".into()));
    }
    // Every node and record must be present.
    Repo::load(&mem, root)
        .and_then(|r| r.export_car(&mem))
        .map_err(|e| refused(e.to_string()))?;
    Ok((root, commit.rev, blocks))
}

/// One step of a join (see [`join`]).
pub(crate) async fn join_step(ctx: &Ctx, j: &mut Journal, n: u8) -> Result<(), IdentityError> {
    let rt = ctx.runtime.clone().ok_or(IdentityError::NoRuntime)?;
    // A resumed join too: an override recorded since the join began stops it here.
    if let Some(why) = ctx.store().override_refusal()? {
        return Err(IdentityError::Check(why));
    }
    // A resumed join may be against another runtime than the one it began on.
    check_runtime_version(&rt).await?;
    let did = j.did.clone().unwrap_or_default();
    let id = ctx
        .store()
        .identity_state()?
        .ok_or(IdentityError::NoIdentity)?;
    match n {
        0 => {
            rt.refresh_identity().await?;
            let keys = ctx.vault.public_keys();
            let now = ctx.clock.now_micros();
            let version = ctx
                .store()
                .device_list()?
                .map_or(now, |l| now.max(l.body.version + 1));
            let body = DeviceListBody {
                ty: DEVICE_LIST_TYPE.into(),
                did: did.clone(),
                version,
                devices: vec![Device {
                    id: data_str(j, "device_id")?.to_string(),
                    control_key: keys.control.clone(),
                }],
                lease_key: keys.lease.clone(),
                issuer: keys.rotation.clone(),
            };
            let signer = ctx
                .vault
                .rotation_signer(&format!("pdsswarm: sign device list for {did}"));
            let list = tokio::task::spawn_blocking(move || DeviceList::sign(body, &*signer))
                .await
                .expect("signing task panicked")
                .map_err(AttachError::from)?;
            rt.put_devices(&list).await?;
            ctx.store().transaction(|tx| tx.set_device_list(&list))?;
            Ok(())
        }
        1 => {
            fetch_all_blobs(ctx, &rt).await?;
            // Done is journalled with the step's own writes (survey item 6c), never
            // inferred from a replica head: a store may hold a replica from before the
            // join, and its lease states and account state are still to be set.
            if j.data[JOIN_STEP_1_DONE].as_bool() == Some(true) {
                return Ok(());
            }
            // A replica kept from before is the device's copy and stays (`join` took the
            // last atproto key before the recovery for it); otherwise the runtime's repo
            // becomes the replica.
            let kept = ctx.store().replica_head()?.is_some();
            // The key `join` accepted the runtime's head under.
            let prior_key = j.data["repo_key"]
                .as_str()
                .map_or_else(|| data_str(j, "prior_atproto_key"), Ok)?;
            let prior = PublicKey::from_did_key(prior_key)?;
            let fetched = if kept {
                None
            } else {
                Some(fetch_runtime_repo(&rt, &did, prior_key, &prior).await?)
            };
            let account = rt.account_state().await?;
            let cfg = join_cfg(j)?;
            let list = ctx
                .store()
                .device_list()?
                .ok_or_else(|| IdentityError::Check("no device list".into()))?;
            let now = ctx.clock.now_micros();
            let new = ctx.vault.repo_signer().public();
            // No lease state: an unknown lease may exist, but the recovery rotated the
            // repo key, so every earlier lease is dead and the next is immediate.
            let mut issuer =
                LeaseState::recovered(&did, id.rotation_keys.clone(), prior.clone(), cfg, now);
            let mut holder = LeaseState::genesis(&did, id.rotation_keys.clone(), prior, cfg);
            for st in [&mut issuer, &mut holder] {
                st.set_device_list(&list, now).map_err(AttachError::from)?;
                st.rotate_repo_key(new.clone(), now);
            }
            let mut done = j.clone();
            done.data[JOIN_STEP_1_DONE] = json!(true);
            ctx.store().transaction(|tx| {
                if let Some((root, rev, blocks)) = fetched {
                    tx.put_many(blocks)?;
                    tx.set_replica_head(&root, &rev)?;
                    // The runtime's log is replayed from 0; up to this rev it is history.
                    tx.clear_cursor()?;
                    tx.set_snapshot_rev(&rev)?;
                    tx.clear_halt()?;
                }
                tx.set_account_state(&account)?;
                tx.set_issuer_state(&issuer)?;
                tx.set_holder_state(&holder)?;
                // New lease state: a teardown's marker described the old (M1).
                tx.clear_torn_down()?;
                tx.set_journal(&done)
            })?;
            *j = done;
            Ok(())
        }
        2 => {
            let cfg = join_cfg(j)?;
            let driver = match &ctx.lease {
                Some(d) => d.clone(),
                None => {
                    let plc = PlcClient::new(ctx.plc.base().clone(), Gate::ReadOnly)?;
                    let replica = Arc::new(
                        Replica::new(
                            ctx.store.clone(),
                            rt.clone(),
                            ctx.vault.repo_signer().public(),
                            ctx.clock.clone(),
                        )
                        .with_directory(plc, ctx.vault.clone()),
                    );
                    Arc::new(LeaseDriver::new(
                        ctx.vault.clone(),
                        ctx.store.clone(),
                        rt.clone(),
                        replica,
                        ctx.clock.clone(),
                        cfg,
                        data_str(j, "device_id")?,
                        id.rotation_keys.clone(),
                    )?)
                }
            };
            driver.resign_for_rotation().await?;
            let password_hash = ctx.password_hash.as_deref().ok_or_else(|| {
                IdentityError::Check(
                    "the account reset needs the new password: run join again".into(),
                )
            })?;
            reset_account(&rt, password_hash).await?;
            let account = rt.account_state().await?;
            ctx.store()
                .transaction(|tx| tx.set_account_state(&account))?;
            match driver.tick().await {
                Ok(Tick::HandedBack { .. }) => {}
                Ok(t) => identity::note(
                    j,
                    format!("the runtime is not leased yet ({t:?}); the lease driver retries"),
                ),
                Err(e) => identity::note(
                    j,
                    format!("the runtime is not leased yet ({e}); the lease driver retries"),
                ),
            }
            identity::note(
                j,
                "the repo came from the runtime: no surviving device vouched for it".into(),
            );
            Ok(())
        }
        n => Err(IdentityError::Check(format!("a join has no step {n}"))),
    }
}

/// The account reset after a recovery: the lost device may have enrolled a passkey or
/// set the password, and every session it could hold ends. The order matters (final
/// review SF1): a password change ends no session, so the reset of the signing secrets
/// comes last, after the old password stopped working.
pub async fn reset_account(rt: &RuntimeClient, password_hash: &str) -> Result<(), ClientError> {
    rt.put_account_state(&json!({"password_hash": password_hash}))
        .await?;
    let listed = rt.passkeys().await?;
    for p in listed["passkeys"].as_array().into_iter().flatten() {
        if let Some(pid) = p["id"].as_str() {
            rt.delete_passkey(pid, true).await?;
        }
    }
    rt.oauth_reset().await?;
    Ok(())
}

/// Every blob the runtime lists that the store lacks.
async fn fetch_all_blobs(ctx: &Ctx, rt: &RuntimeClient) -> Result<(), IdentityError> {
    let mut cursor: Option<String> = None;
    loop {
        let (cids, next) = rt.list_blobs(None, cursor.as_deref()).await?;
        for cid in cids {
            if ctx.store().has_blob(&cid)? {
                continue;
            }
            let (mime, bytes) = rt.get_blob(&cid).await?;
            ctx.store().put_blob(&cid, &mime, &bytes)?;
        }
        match next {
            Some(c) => cursor = Some(c),
            None => return Ok(()),
        }
    }
}

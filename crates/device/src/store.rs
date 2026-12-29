//! The device's replica store: SQLite (WAL, `synchronous=FULL`) for blocks and state,
//! files for blobs.
//!
//! Every change goes through [`Store::transaction`], so a commit's blocks, the replica
//! head, the cursor and any lease-state change land together or not at all (Review
//! Focus 2). Blocks are never deleted: the replica only grows, and is never rolled
//! back (spec § Replica and sync).
//!
//! Blobs are written to a temp file, synced, renamed into `blobs/{cid}`, the directory
//! synced, and only then recorded (with their MIME type) in SQLite: a blob is there
//! once its row is. A row whose file is missing anyway is an error, never an absent
//! blob ([`StoreError::BlobMissing`]).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pdsswarm_core::blockstore::{BlockStore, StoreError as BlockError};
use pdsswarm_core::dagcbor::cid_matches;
use pdsswarm_core::devices::DeviceList;
use pdsswarm_core::lease::LeaseState;
use pdsswarm_core::plc::PlcOp;
use pdsswarm_core::rebase::{OverwrittenRecord, ProvisionalCommit};
use pdsswarm_core::repo::WriteOp;
use pdsswarm_core::tid::Tid;
use pdsswarm_core::Cid;
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Block(BlockError),
    #[error("cannot decode {key}: {msg}")]
    Decode { key: String, msg: String },
    #[error("blob bytes do not hash to {0}")]
    BlobMismatch(Cid),
    /// A blob's row is there but its file is not (a crash before the directory was
    /// synced, or a file removed by hand): the blob sweep fetches it again from a
    /// runtime that has it.
    #[error("blob {0} is recorded but its file is missing")]
    BlobMissing(Cid),
    /// The replica's own repo does not load (a corrupt store).
    #[error("replica repo: {0}")]
    Repo(String),
    /// An injected fault (tests).
    #[error("injected fault")]
    Fault,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS blocks (cid BLOB PRIMARY KEY, bytes BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS queue (id INTEGER PRIMARY KEY AUTOINCREMENT, op TEXT NOT NULL, time INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS overwritten (id INTEGER PRIMARY KEY AUTOINCREMENT, record TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blobs (cid TEXT PRIMARY KEY, mime TEXT NOT NULL, size INTEGER NOT NULL) WITHOUT ROWID;
";

const REPLICA_HEAD: &str = "replica_head";
const CURSOR: &str = "cursor";
const PROVISIONAL: &str = "provisional";
const ISSUER_STATE: &str = "issuer_state";
const HOLDER_STATE: &str = "holder_state";
const ACCOUNT_STATE: &str = "account_state";
/// The replica follower's own halt (a diverged or bad frame), set and cleared only by
/// the follower, attach and resync.
const HALT: &str = "halt";
/// An overridden recovery's halt, apart from the follower's (survey L2): set and
/// cleared only by the recovery watch.
const OVERRIDE_HALT: &str = "override_halt";
const PROVISIONAL_BASE: &str = "provisional_base";
const DEVICE_LIST: &str = "device_list";
const SNAPSHOT_REV: &str = "snapshot_rev";
const IDENTITY_STATE: &str = "identity_state";
const JOURNAL: &str = "identity_journal";
const CREATED_GENESIS: &str = "created_genesis";
const GRANTS_HELD: &str = "grants_held";
/// An overridden recovery's hold, apart from a rotation's (final review): the end of a
/// rotation lifts its own hold only.
const OVERRIDE_HOLD: &str = "override_hold";
const RESIGNED: &str = "resigned";
const RECOVERY: &str = "recovery";
const DEPLOYMENT: &str = "deployment";
/// Per hostname, the highest seq this device followed or a runtime emitted there: kept
/// when the device moves off a hostname, so a return never goes backwards (review S6).
const SEQ_MARKS: &str = "seq_marks";
/// The hostname of the runtime whose log the cursor is in, recorded with every cursor
/// (`Tx::set_cursor`; the control token's audience, which the runtime enforces): keys
/// the seq mark whether or not a deployment is recorded (reviews S8, S9).
const FOLLOWED: &str = "followed_hostname";
/// A checked teardown removed the deployment (spec § Tearing down a deployment).
const TORN_DOWN: &str = "torn_down";
const DEPLOY_JOURNAL: &str = "deploy_journal";
const RETIRED: &str = "retired";
const UNMANAGED: &str = "unmanaged";
const LAST_AUTO_FAILOVER: &str = "last_auto_failover";
const LAST_DRILL: &str = "last_drill";
/// The DID this device ended with a tombstone. Written once the directory confirms it,
/// and never cleared (spec § Ending an identity).
const TOMBSTONED: &str = "tombstoned";

/// The cloud deployment serving the DID (plan 4b): written in the transaction that
/// makes it the runtime the device follows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deployment {
    pub app: String,
    pub bucket: String,
    /// The runtime's scoped storage key and its policy.
    pub key_id: String,
    pub policy_arn: String,
    /// Where the device reaches the runtime for control traffic (the Fly address).
    pub base_url: String,
    /// The hostname the runtime serves (the control token's audience).
    pub hostname: String,
    pub region: String,
    pub image_digest: String,
    /// The app this one replaced, until it is destroyed.
    #[serde(default)]
    pub previous: Option<PreviousApp>,
    /// Unix micros.
    pub created_at: u64,
}

/// The deployment a checked `pdsswarm teardown` removed: the replica held its runtime's
/// head, blobs and account state, and the lease state was kept, so `provision` may build
/// a new one from the replica. Cleared when a deployment is recorded again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TornDown {
    pub hostname: String,
    /// Unix micros.
    pub at: u64,
}

/// A replaced app still to be torn down, with its scoped key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviousApp {
    pub app: String,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub policy_arn: Option<String>,
}

/// A bucket no runtime uses any more, kept until `pdsswarm cleanup` deletes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retired {
    pub bucket: String,
    /// Unix micros.
    pub at: u64,
}

/// An app the device could not tear down (another account, or gone): left to the user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unmanaged {
    pub app: String,
    pub reason: String,
    /// Unix micros.
    pub at: u64,
    /// Fly showed the app in our org when the entry was written (B1, bug 7): only then
    /// does a later 404 prove it was deleted, and the entry go by itself. An entry
    /// written before this field (and a key, or an app in another account) reads as not
    /// seen and goes only when the user forgets it.
    #[serde(default)]
    pub seen: bool,
    /// The canonical org (Fly's slug) the app was seen in (B1-R6): a 404 proves it
    /// gone only from that org, never from another account configured since.
    #[serde(default)]
    pub seen_org: Option<String>,
}

/// Which deployment operation a [`DeployJournal`] is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployKind {
    Provision,
    Failover,
    MoveHostname,
    Drill,
    Teardown,
}

/// A deployment operation in progress: each resource is named in `data` before the call
/// that creates it, so a resume finds it by name. It may own one nested identity
/// journal (B6).
/// What a rebuild drill found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillReport {
    pub ok: bool,
    /// Each check by name, and whether it passed.
    pub checks: Vec<(String, bool)>,
    pub duration_secs: u64,
    /// When it finished (device clock, unix micros).
    pub at: u64,
    /// Why it failed, if it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployJournal {
    pub kind: DeployKind,
    /// The first step not known to be finished.
    pub stage: u8,
    pub data: Value,
    /// Everything but the wait for a lease is done (S13): the daemon finishes it, and
    /// identity operations may run meanwhile.
    #[serde(default)]
    pub waiting: bool,
}

/// "Created in the same run" (decided 2026-12-22): this device made the DID's genesis,
/// and no attach has written lease state for it since. The first attach that finds it
/// with no lease state leases at once, and clears it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedGenesis {
    pub did: String,
    pub op_cid: String,
}

/// The DID as this device last confirmed it in the directory. The device's own copy of
/// the DID's keys (`config.toml` keeps only the DID); updated in the transaction that
/// completes an identity operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityState {
    pub did: String,
    pub rotation_keys: Vec<String>,
    /// `verificationMethods.atproto`, as a did:key.
    pub atproto_key: String,
    pub handle: Option<String>,
    /// The recovery key's did:key (never its secret), when this device knows it.
    pub recovery_key: Option<String>,
}

/// A recovery this device made, watched until it is final (decided 2026-12-22): every
/// device key outranks the recovery key, so for 72 h the lost device's key can
/// override it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRecord {
    pub did: String,
    /// The recovery operation's CID.
    pub op_cid: String,
    /// The atproto key before the recovery: the runtime's repo verifies under it.
    pub prior_atproto_key: String,
    /// The rotation keys before the recovery: an override is signed by one of them.
    pub prior_rotation_keys: Vec<String>,
    /// The directory's `createdAt` plus 72 h, unix micros: no key can override it after.
    pub final_at: u64,
    /// The key whose operation nullified the recovery, once the watch has seen one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overridden_by: Option<String>,
    /// The watch saw the window close with the recovery standing: it is final. The
    /// record stays, since a later join needs the prior key.
    #[serde(default)]
    pub final_seen: bool,
    /// The key whose override the directory later undid by naming this device again.
    /// This device's identity state is not re-read from the directory (that is the
    /// watchtower's, plan 6), so until it is re-established a repo-key rotation is
    /// refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_after: Option<String>,
}

/// A tombstone this device signed and the directory confirmed (spec § Ending an identity,
/// decided 2026-12-25): from then on the device grants no lease, signs no commit and
/// starts no identity operation for the DID. Nothing on the device clears it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneRecord {
    pub did: String,
    /// The tombstone's CID.
    pub op_cid: String,
    /// The directory's `createdAt`, unix micros.
    pub created_at: u64,
    /// The rotation key that signed it, and its rank in the rotation keys of the state it
    /// ended: rank 0 is final; a lower rank can be nullified by a higher key within
    /// 72 h, which this device does not undo (nothing clears the record).
    pub signer: String,
    pub rank: usize,
}

/// Which identity operation a journal is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    Create,
    Handle,
    RotateRepoKey,
    Recover,
    /// Joining the runtime after a recovery: its steps continue the recovery operation,
    /// which the journal carries (confirmed already).
    Join,
    /// A new PDS endpoint (a hostname move): signed and journalled by the move, sent
    /// only once the new runtime serves.
    Endpoint,
    /// A `plc_tombstone`: ends the DID for good (spec § Ending an identity). The journal
    /// carries the DID the user typed.
    Tombstone,
}

impl IdentityKind {
    /// The operation in words, with its article, for messages (A6-R2-4).
    pub fn described(self) -> &'static str {
        match self {
            IdentityKind::Create => "a DID creation",
            IdentityKind::Handle => "a handle change",
            IdentityKind::RotateRepoKey => "a repo-key rotation",
            IdentityKind::Recover => "a recovery",
            IdentityKind::Join => "a join",
            IdentityKind::Endpoint => "an endpoint change",
            IdentityKind::Tombstone => "a tombstone",
        }
    }
}

/// How far an identity operation got.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Signed and verified; maybe sent, maybe not.
    Signed,
    /// The directory accepted it (or its audit log shows it).
    Submitted,
    /// The directory's head is the operation, created at `at` (unix micros).
    Confirmed { at: u64 },
    /// The kind's step `n` has started (and every step before it finished).
    Applying(u8),
}

/// An identity operation in progress: written before the operation is sent, cleared
/// only in the transaction that finishes its last step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journal {
    pub kind: IdentityKind,
    pub did: Option<String>,
    #[serde(with = "plc_op_json")]
    pub op: PlcOp,
    pub stage: Stage,
    /// What the kind's steps need (e.g. the new handle).
    pub data: Value,
    /// The directory the operation was made for; it is sent to no other.
    #[serde(default)]
    pub plc: Option<String>,
    /// The CID confirmed on a terminal for a directory that is not loopback (decided
    /// 2026-12-22), so a resumed operation is sent without a terminal.
    #[serde(default)]
    pub confirmed: Option<String>,
}

mod plc_op_json {
    use pdsswarm_core::plc::PlcOp;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(op: &PlcOp, s: S) -> Result<S::Ok, S::Error> {
        op.to_json().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PlcOp, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        PlcOp::from_json(&v).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Deserialize)]
struct Head {
    cid: String,
    rev: Tid,
}

/// Offline commits not yet accepted by a runtime, with the head they lead to and, for
/// each commit CID already pushed, its index.
#[derive(Serialize, Deserialize)]
struct Provisional {
    head: String,
    commits: Vec<ProvisionalCommit>,
    pushed: Vec<(String, usize)>,
}

fn decode<T: DeserializeOwned>(key: &str, s: &str) -> Result<T, StoreError> {
    serde_json::from_str(s).map_err(|e| StoreError::Decode {
        key: key.into(),
        msg: e.to_string(),
    })
}

fn encode<T: Serialize>(key: &str, v: &T) -> Result<String, StoreError> {
    serde_json::to_string(v).map_err(|e| StoreError::Decode {
        key: key.into(),
        msg: e.to_string(),
    })
}

fn parse_cid(key: &str, s: &str) -> Result<Cid, StoreError> {
    Cid::try_from(s).map_err(|e| StoreError::Decode {
        key: key.into(),
        msg: e.to_string(),
    })
}

/// The highest seq known on `hostname`: its kept mark, or the cursor while the device
/// follows a runtime there (which is how the mark of the hostname followed when this
/// store was made, or upgraded, is seeded).
fn seq_mark(c: &Connection, hostname: &str) -> Result<u64, StoreError> {
    let marks: BTreeMap<String, u64> = kv_get(c, SEQ_MARKS)?.unwrap_or_default();
    let mut m = marks.get(hostname).copied().unwrap_or(0);
    if followed_hostname(c)?.is_some_and(|h| h == hostname) {
        m = m.max(kv_get::<u64>(c, CURSOR)?.unwrap_or(0));
    }
    Ok(m)
}

/// The hostname the cursor describes: the one recorded with it, else the deployment's
/// (a store from before the record has only the deployment).
fn followed_hostname(c: &Connection) -> Result<Option<String>, StoreError> {
    if let Some(h) = kv_get(c, FOLLOWED)? {
        return Ok(Some(h));
    }
    Ok(kv_get::<Deployment>(c, DEPLOYMENT)?.map(|d| d.hostname))
}

/// Reads shared by [`Store`] and [`Tx`].
fn kv_get<T: DeserializeOwned>(c: &Connection, key: &str) -> Result<Option<T>, StoreError> {
    let v: Option<String> = c
        .query_row("SELECT value FROM kv WHERE key = ?1", [key], |r| r.get(0))
        .optional()?;
    v.map(|s| decode(key, &s)).transpose()
}

fn get_block(c: &Connection, cid: &Cid) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(c.query_row(
        "SELECT bytes FROM blocks WHERE cid = ?1",
        [cid.to_bytes()],
        |r| r.get(0),
    )
    .optional()?)
}

fn replica_head(c: &Connection) -> Result<Option<(Cid, Tid)>, StoreError> {
    kv_get::<Head>(c, REPLICA_HEAD)?
        .map(|h| Ok((parse_cid(REPLICA_HEAD, &h.cid)?, h.rev)))
        .transpose()
}

/// The provisional head, the commits, and which were pushed.
type ProvisionalParts = (Cid, Vec<ProvisionalCommit>, BTreeMap<Cid, usize>);

fn provisional(c: &Connection) -> Result<Option<ProvisionalParts>, StoreError> {
    let Some(p) = kv_get::<Provisional>(c, PROVISIONAL)? else {
        return Ok(None);
    };
    let pushed = p
        .pushed
        .iter()
        .map(|(c, i)| Ok((parse_cid(PROVISIONAL, c)?, *i)))
        .collect::<Result<_, StoreError>>()?;
    Ok(Some((parse_cid(PROVISIONAL, &p.head)?, p.commits, pushed)))
}

fn resigned(c: &Connection) -> Result<Option<Cid>, StoreError> {
    kv_get::<String>(c, RESIGNED)?
        .map(|s| parse_cid(RESIGNED, &s))
        .transpose()
}

fn provisional_base(c: &Connection) -> Result<Option<Cid>, StoreError> {
    kv_get::<String>(c, PROVISIONAL_BASE)?
        .map(|s| parse_cid(PROVISIONAL_BASE, &s))
        .transpose()
}

/// Every queued op, oldest first, with its time and whether it is an upsert.
fn queued(c: &Connection) -> Result<Vec<(WriteOp, u64, bool)>, StoreError> {
    let mut stmt = c.prepare("SELECT op, time FROM queue ORDER BY id")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    rows.map(|r| {
        let (op, time) = r?;
        let (op, upsert) = decode_queued(&op)?;
        Ok((op, time as u64, upsert))
    })
    .collect()
}

/// A queued op as stored: the op, and for a put `"upsert": true` beside its fields. A
/// put is queued as a create and applied as a create or an update by whether the
/// record is in the head it goes on (A2-R4).
fn encode_queued(op: &WriteOp, upsert: bool) -> Result<String, StoreError> {
    let mut v: Value = decode("queue", &encode("queue", op)?)?;
    if upsert {
        v["upsert"] = Value::Bool(true);
    }
    Ok(v.to_string())
}

fn decode_queued(s: &str) -> Result<(WriteOp, bool), StoreError> {
    let v: Value = decode("queue", s)?;
    let upsert = v["upsert"].as_bool().unwrap_or(false);
    let op = serde_json::from_value(v).map_err(|e| StoreError::Decode {
        key: "queue".into(),
        msg: e.to_string(),
    })?;
    Ok((op, upsert))
}

/// The fault counter: `Some(n)` fails the `n`-th fault point from now (0 = the next).
type Faults = Cell<Option<u64>>;

fn fault_point(f: &Faults) -> Result<(), StoreError> {
    match f.get() {
        Some(0) => {
            f.set(None);
            Err(StoreError::Fault)
        }
        Some(n) => {
            f.set(Some(n - 1));
            Ok(())
        }
        None => Ok(()),
    }
}

pub struct Store {
    conn: Connection,
    dir: PathBuf,
    faults: Faults,
    /// Held by whoever runs the journalled identity operation: one at a time.
    identity: Arc<tokio::sync::Mutex<()>>,
}

impl Store {
    /// Open (or create) the store in `dir`: `state.sqlite` and `blobs/`.
    pub fn open(dir: &Path) -> Result<Store, StoreError> {
        std::fs::create_dir_all(dir.join("blobs"))?;
        // Owner-only: it holds the queue and the account state (the password hash).
        // SQLite gives its WAL and shared-memory files the database file's mode.
        let path = dir.join("state.sqlite");
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        let conn = Connection::open(&path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA)?;
        let mut store = Store {
            conn,
            dir: dir.to_path_buf(),
            faults: Cell::new(None),
            identity: Default::default(),
        };
        store.sweep_temp()?;
        store.migrate_override_halt()?;
        Ok(store)
    }

    /// A store written before the halts were apart kept an override's halt under the
    /// follower's key, where the follower could overwrite it and an attach clear it
    /// (survey L2, review S3). The override halt is set from the recovery record, which
    /// says whether an override is in force, never from the old text. An old override
    /// text leaves the follower's key; any other old text stays there as the
    /// follower's halt.
    fn migrate_override_halt(&mut self) -> Result<(), StoreError> {
        let overridden = self.recovery_record()?.and_then(|r| r.overridden_by);
        let old_text = self
            .replica_halt()?
            .filter(|h| h.starts_with(crate::identity::RECOVERY_OVERRIDDEN));
        let missing = overridden.is_some() && self.override_halt()?.is_none();
        if !missing && old_text.is_none() {
            return Ok(());
        }
        self.transaction(|tx| {
            if let Some(by) = overridden.as_ref().filter(|_| missing) {
                tx.set_override_halt(&format!("{} {by}", crate::identity::RECOVERY_OVERRIDDEN))?;
            }
            if old_text.is_some() {
                tx.clear_halt()?;
            }
            Ok(())
        })
    }

    /// The lock an identity operation holds while it reads or moves the journal, so
    /// two never run on one journal at once (a resume and an abort, say).
    pub fn identity_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        self.identity.clone()
    }

    /// Remove blob temp files a crash left behind.
    fn sweep_temp(&self) -> Result<(), StoreError> {
        for e in std::fs::read_dir(self.dir.join("blobs"))? {
            let e = e?;
            if e.file_name().to_string_lossy().starts_with(".tmp-") {
                let _ = std::fs::remove_file(e.path());
            }
        }
        Ok(())
    }

    /// Fail the `n`-th fault point from now (0 = the next one). Fault points: every
    /// write a [`Tx`] makes, the commit of a transaction, and each step of `put_blob`.
    #[cfg(any(test, feature = "testkit"))]
    pub fn fail_after(&self, n: u64) {
        self.faults.set(Some(n));
    }

    /// Whether a fault set by `fail_after` has yet to fire.
    #[cfg(any(test, feature = "testkit"))]
    pub fn faults_pending(&self) -> bool {
        self.faults.get().is_some()
    }

    /// Disarm a fault set by `fail_after` that has not fired.
    #[cfg(any(test, feature = "testkit"))]
    pub fn clear_faults(&self) {
        self.faults.set(None);
    }

    /// Run `f` in one SQLite transaction: everything it wrote is kept if it returns
    /// `Ok`, nothing if it returns `Err` (or the process dies first).
    pub fn transaction<R>(
        &mut self,
        f: impl FnOnce(&mut Tx) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut t = Tx {
            tx,
            faults: &self.faults,
        };
        let armed = t.faults.get().is_some();
        let r = match f(&mut t) {
            Ok(r) => r,
            // A fault fired inside `f`, whatever error core wrapped it in.
            Err(_) if armed && t.faults.get().is_none() => return Err(StoreError::Fault),
            Err(e) => return Err(e),
        };
        fault_point(t.faults)?;
        t.tx.commit()?;
        Ok(r)
    }

    pub fn replica_head(&self) -> Result<Option<(Cid, Tid)>, StoreError> {
        replica_head(&self.conn)
    }

    pub fn cursor(&self) -> Result<Option<u64>, StoreError> {
        kv_get(&self.conn, CURSOR)
    }

    /// The highest seq known on `hostname`: kept when the device moved off it, or the
    /// cursor while it follows a runtime there. A runtime on `hostname` starts above it.
    pub fn seq_mark(&self, hostname: &str) -> Result<u64, StoreError> {
        seq_mark(&self.conn, hostname)
    }

    /// The hostname of the runtime whose log the cursor is in: the one recorded with it,
    /// else the deployment's.
    pub fn followed_hostname(&self) -> Result<Option<String>, StoreError> {
        followed_hostname(&self.conn)
    }

    pub fn provisional_head(&self) -> Result<Option<Cid>, StoreError> {
        Ok(provisional(&self.conn)?.map(|(h, _, _)| h))
    }

    /// The offline commits not yet accepted, and which of them were pushed.
    pub fn provisional(
        &self,
    ) -> Result<(Vec<ProvisionalCommit>, BTreeMap<Cid, usize>), StoreError> {
        Ok(provisional(&self.conn)?
            .map(|(_, c, p)| (c, p))
            .unwrap_or_default())
    }

    pub fn queued(&self) -> Result<Vec<(WriteOp, u64)>, StoreError> {
        Ok(queued(&self.conn)?
            .into_iter()
            .map(|(op, time, _)| (op, time))
            .collect())
    }

    /// The oldest queued op, with its queue id, its time and whether it is an upsert.
    pub fn queue_front(&self) -> Result<Option<(i64, WriteOp, u64, bool)>, StoreError> {
        let row: Option<(i64, String, i64)> = self
            .conn
            .query_row(
                "SELECT id, op, time FROM queue ORDER BY id LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        row.map(|(id, op, time)| {
            let (op, upsert) = decode_queued(&op)?;
            Ok((id, op, time as u64, upsert))
        })
        .transpose()
    }

    /// The replica head the provisional commits were first made on (the takeover's).
    pub fn provisional_base(&self) -> Result<Option<Cid>, StoreError> {
        provisional_base(&self.conn)
    }

    /// The device list in force, as the device signed it.
    pub fn device_list(&self) -> Result<Option<DeviceList>, StoreError> {
        kv_get(&self.conn, DEVICE_LIST)
    }

    pub fn issuer_state(&self) -> Result<Option<LeaseState>, StoreError> {
        kv_get(&self.conn, ISSUER_STATE)
    }

    pub fn holder_state(&self) -> Result<Option<LeaseState>, StoreError> {
        kv_get(&self.conn, HOLDER_STATE)
    }

    pub fn overwritten(&self) -> Result<Vec<OverwrittenRecord>, StoreError> {
        Ok(self
            .overwritten_entries()?
            .into_iter()
            .map(|(r, _)| r)
            .collect())
    }

    /// Every overwritten record with why it was set aside, if a reason was given
    /// (a queued op the runtime refused, or one that could not be applied).
    pub fn overwritten_entries(
        &self,
    ) -> Result<Vec<(OverwrittenRecord, Option<String>)>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT record FROM overwritten ORDER BY id")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|r| {
            let text = r?;
            let reason = decode::<Value>("overwritten", &text)?["reason"]
                .as_str()
                .map(str::to_string);
            Ok((decode("overwritten", &text)?, reason))
        })
        .collect()
    }

    /// While set, the replica head came from a snapshot at this rev (an adopted
    /// runtime repo or a rebuild): log frames at or below it are history.
    pub fn snapshot_rev(&self) -> Result<Option<Tid>, StoreError> {
        kv_get(&self.conn, SNAPSHOT_REV)
    }

    pub fn account_state(&self) -> Result<Option<Value>, StoreError> {
        kv_get(&self.conn, ACCOUNT_STATE)
    }

    /// Why the follower halted, if it has: an overridden recovery's halt, else the
    /// follower's own.
    pub fn halt(&self) -> Result<Option<String>, StoreError> {
        match kv_get(&self.conn, OVERRIDE_HALT)? {
            Some(r) => Ok(Some(r)),
            None => kv_get(&self.conn, HALT),
        }
    }

    /// The follower's own halt (a diverged or bad frame).
    pub fn replica_halt(&self) -> Result<Option<String>, StoreError> {
        kv_get(&self.conn, HALT)
    }

    /// An overridden recovery's halt.
    pub fn override_halt(&self) -> Result<Option<String>, StoreError> {
        kv_get(&self.conn, OVERRIDE_HALT)
    }

    /// Why no runtime may be attached, rebuilt, adopted or joined now: this device's
    /// recovery is recorded overridden and the directory has not named it again.
    pub fn override_refusal(&self) -> Result<Option<String>, StoreError> {
        Ok(self
            .recovery_record()?
            .and_then(|r| r.overridden_by)
            .map(|by| {
                format!(
                    "{} {by}: no runtime is attached, rebuilt, adopted or joined meanwhile. No \
                 command lifts it: it ends when the directory names this device again (its \
                 rotation key and an atproto key this vault holds), which the daemon's \
                 recovery watch reads; `pdsswarm status` shows it",
                    crate::identity::RECOVERY_OVERRIDDEN
                )
            }))
    }

    pub fn identity_state(&self) -> Result<Option<IdentityState>, StoreError> {
        kv_get(&self.conn, IDENTITY_STATE)
    }

    /// The identity operation in progress, if any.
    pub fn journal(&self) -> Result<Option<Journal>, StoreError> {
        kv_get(&self.conn, JOURNAL)
    }

    pub fn created_genesis(&self) -> Result<Option<CreatedGenesis>, StoreError> {
        kv_get(&self.conn, CREATED_GENESIS)
    }

    /// Why the lease driver grants nothing to a runtime now, if it does not: an
    /// overridden recovery's hold, else a repo-key rotation's.
    pub fn grants_held(&self) -> Result<Option<String>, StoreError> {
        match kv_get(&self.conn, OVERRIDE_HOLD)? {
            Some(r) => Ok(Some(r)),
            None => kv_get(&self.conn, GRANTS_HELD),
        }
    }

    /// The re-signed head a repo-key rotation made, until a runtime holds it.
    pub fn resigned(&self) -> Result<Option<Cid>, StoreError> {
        resigned(&self.conn)
    }

    /// The recovery this device made, until it is final.
    pub fn recovery_record(&self) -> Result<Option<RecoveryRecord>, StoreError> {
        kv_get(&self.conn, RECOVERY)
    }

    /// The deployment serving the DID, if the device made one.
    pub fn current_deployment(&self) -> Result<Option<Deployment>, StoreError> {
        kv_get(&self.conn, DEPLOYMENT)
    }

    /// The deployment a checked teardown removed, until another is recorded.
    pub fn torn_down(&self) -> Result<Option<TornDown>, StoreError> {
        kv_get(&self.conn, TORN_DOWN)
    }

    /// Buckets waiting for `pdsswarm cleanup`.
    pub fn retired(&self) -> Result<Vec<Retired>, StoreError> {
        Ok(kv_get(&self.conn, RETIRED)?.unwrap_or_default())
    }

    /// Apps the device gave up tearing down.
    pub fn unmanaged(&self) -> Result<Vec<Unmanaged>, StoreError> {
        Ok(kv_get(&self.conn, UNMANAGED)?.unwrap_or_default())
    }

    /// The deployment operation in progress, if any.
    pub fn deploy_journal(&self) -> Result<Option<DeployJournal>, StoreError> {
        kv_get(&self.conn, DEPLOY_JOURNAL)
    }

    /// When the daemon last started an automatic failover (device clock, unix micros).
    pub fn last_auto_failover(&self) -> Result<Option<u64>, StoreError> {
        kv_get(&self.conn, LAST_AUTO_FAILOVER)
    }

    /// The last rebuild drill's report.
    pub fn last_drill(&self) -> Result<Option<DrillReport>, StoreError> {
        kv_get(&self.conn, LAST_DRILL)
    }

    /// The tombstone that ended the DID, if this device made one.
    pub fn tombstoned(&self) -> Result<Option<TombstoneRecord>, StoreError> {
        kv_get(&self.conn, TOMBSTONED)
    }

    fn blob_path(&self, cid: &Cid) -> PathBuf {
        self.dir.join("blobs").join(cid.to_string())
    }

    /// Store a blob, after checking its hash.
    pub fn put_blob(&self, cid: &Cid, mime: &str, bytes: &[u8]) -> Result<(), StoreError> {
        if !cid_matches(cid, bytes) {
            return Err(StoreError::BlobMismatch(*cid));
        }
        let mut r = [0u8; 8];
        OsRng.fill_bytes(&mut r);
        let tmp = self
            .dir
            .join("blobs")
            .join(format!(".tmp-{}", data_encoding::HEXLOWER.encode(&r)));
        let result = (|| {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            fault_point(&self.faults)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, self.blob_path(cid))?;
            // The rename is durable only once the directory is: else a power cut can
            // keep the row and lose the file.
            std::fs::File::open(self.dir.join("blobs"))?.sync_all()?;
            fault_point(&self.faults)?;
            self.conn.execute(
                "INSERT INTO blobs (cid, mime, size) VALUES (?1, ?2, ?3)
                 ON CONFLICT (cid) DO UPDATE SET mime = excluded.mime, size = excluded.size",
                params![cid.to_string(), mime, bytes.len() as i64],
            )?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    /// A blob and its MIME type. A file without its row, or whose bytes do not hash to
    /// `cid`, is not a blob; a row without its file is [`StoreError::BlobMissing`].
    pub fn blob(&self, cid: &Cid) -> Result<Option<(String, Vec<u8>)>, StoreError> {
        let mime: Option<String> = self
            .conn
            .query_row(
                "SELECT mime FROM blobs WHERE cid = ?1",
                [cid.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(mime) = mime else {
            return Ok(None);
        };
        match std::fs::read(self.blob_path(cid)) {
            Ok(bytes) if cid_matches(cid, &bytes) => Ok(Some((mime, bytes))),
            Ok(_) => Err(StoreError::BlobMismatch(*cid)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(StoreError::BlobMissing(*cid))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Whether the store holds `cid`: its row, and a file of the row's size. What the
    /// blob sweep skips; anything else it fetches (again).
    pub fn has_blob(&self, cid: &Cid) -> Result<bool, StoreError> {
        let size: Option<i64> = self
            .conn
            .query_row(
                "SELECT size FROM blobs WHERE cid = ?1",
                [cid.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(size) = size else {
            return Ok(false);
        };
        match std::fs::metadata(self.blob_path(cid)) {
            Ok(m) => Ok(m.is_file() && m.len() == size as u64),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub fn blob_cids(&self) -> Result<BTreeSet<Cid>, StoreError> {
        let mut stmt = self.conn.prepare("SELECT cid FROM blobs")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|r| parse_cid("blobs", &r?)).collect()
    }
}

/// How an injected fault crosses the [`BlockStore`] interface.
const FAULT: &str = "injected fault";

impl From<BlockError> for StoreError {
    fn from(e: BlockError) -> Self {
        match e {
            BlockError::Backend(m) if m == FAULT => StoreError::Fault,
            e => StoreError::Block(e),
        }
    }
}

fn backend(e: StoreError) -> BlockError {
    match e {
        StoreError::Fault => BlockError::Backend(FAULT.into()),
        StoreError::Block(b) => b,
        e => BlockError::Backend(e.to_string()),
    }
}

/// Reads outside a transaction. Writes through this impl are single statements, each
/// atomic; anything that must land with other state goes through a [`Tx`].
impl BlockStore for Store {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockError> {
        get_block(&self.conn, cid).map_err(backend)
    }

    fn put_raw(&mut self, cid: Cid, bytes: Vec<u8>) -> Result<(), BlockError> {
        self.put_many(vec![(cid, bytes)])
    }

    fn put_many(&mut self, blocks: Vec<(Cid, Vec<u8>)>) -> Result<(), BlockError> {
        self.transaction(|tx| tx.put_many(blocks).map_err(StoreError::from))
            .map_err(backend)
    }

    /// Blocks are never deleted.
    fn delete(&mut self, _cid: &Cid) -> Result<(), BlockError> {
        Ok(())
    }
}

/// One transaction: a [`BlockStore`] plus the state setters.
pub struct Tx<'a> {
    tx: rusqlite::Transaction<'a>,
    faults: &'a Faults,
}

impl Tx<'_> {
    fn kv_put<T: Serialize>(&mut self, key: &str, v: &T) -> Result<(), StoreError> {
        fault_point(self.faults)?;
        self.tx.execute(
            "INSERT INTO kv (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, encode(key, v)?],
        )?;
        Ok(())
    }

    fn kv_delete(&mut self, key: &str) -> Result<(), StoreError> {
        fault_point(self.faults)?;
        self.tx.execute("DELETE FROM kv WHERE key = ?1", [key])?;
        Ok(())
    }

    pub fn replica_head(&self) -> Result<Option<(Cid, Tid)>, StoreError> {
        replica_head(&self.tx)
    }

    pub fn cursor(&self) -> Result<Option<u64>, StoreError> {
        kv_get(&self.tx, CURSOR)
    }

    pub fn set_replica_head(&mut self, cid: &Cid, rev: &Tid) -> Result<(), StoreError> {
        self.kv_put(
            REPLICA_HEAD,
            &Head {
                cid: cid.to_string(),
                rev: *rev,
            },
        )
    }

    /// The log position on `hostname`'s runtime, the one the seq came from. A cursor
    /// always says whose log it is in: a move to another hostname keeps the old one's
    /// mark first, from the cursor that still describes it (reviews S7, S8, S9).
    pub fn set_cursor(&mut self, hostname: &str, seq: u64) -> Result<(), StoreError> {
        if self.followed_hostname()?.is_some_and(|h| h != hostname) {
            self.keep_seq_mark()?;
        }
        if kv_get::<String>(&self.tx, FOLLOWED)?.as_deref() != Some(hostname) {
            self.kv_put(FOLLOWED, &hostname)?;
        }
        self.kv_put(CURSOR, &seq)
    }

    /// The highest seq known on `hostname` (see [`Store::seq_mark`]).
    pub fn seq_mark(&self, hostname: &str) -> Result<u64, StoreError> {
        seq_mark(&self.tx, hostname)
    }

    /// Keep the followed hostname's mark: the cursor is about to stop describing it
    /// (a cursor on another hostname, a cleared cursor).
    fn keep_seq_mark(&mut self) -> Result<(), StoreError> {
        let Some(hostname) = followed_hostname(&self.tx)? else {
            return Ok(());
        };
        let m = seq_mark(&self.tx, &hostname)?;
        let mut marks: BTreeMap<String, u64> = kv_get(&self.tx, SEQ_MARKS)?.unwrap_or_default();
        if marks.get(&hostname) != Some(&m) {
            marks.insert(hostname, m);
            self.kv_put(SEQ_MARKS, &marks)?;
        }
        Ok(())
    }

    /// The hostname of the runtime the device follows (see [`Store::followed_hostname`]).
    pub fn followed_hostname(&self) -> Result<Option<String>, StoreError> {
        followed_hostname(&self.tx)
    }

    /// A store from before the record names the cursor's hostname only through the
    /// deployment: record it before the deployment changes, so the cursor stays its.
    fn pin_followed_hostname(&mut self) -> Result<(), StoreError> {
        if kv_get::<String>(&self.tx, FOLLOWED)?.is_none() {
            if let Some(d) = self.current_deployment()? {
                self.kv_put(FOLLOWED, &d.hostname)?;
            }
        }
        Ok(())
    }

    /// Forget the log position: the head came from a snapshot (`adopt_runtime`).
    pub fn clear_cursor(&mut self) -> Result<(), StoreError> {
        self.keep_seq_mark()?;
        self.kv_delete(CURSOR)
    }

    pub fn provisional(
        &self,
    ) -> Result<(Vec<ProvisionalCommit>, BTreeMap<Cid, usize>), StoreError> {
        Ok(provisional(&self.tx)?
            .map(|(_, c, p)| (c, p))
            .unwrap_or_default())
    }

    pub fn set_provisional(
        &mut self,
        head: &Cid,
        commits: &[ProvisionalCommit],
        pushed: &BTreeMap<Cid, usize>,
    ) -> Result<(), StoreError> {
        self.kv_put(
            PROVISIONAL,
            &Provisional {
                head: head.to_string(),
                commits: commits.to_vec(),
                pushed: pushed.iter().map(|(c, i)| (c.to_string(), *i)).collect(),
            },
        )
    }

    /// Drop the provisional commits and their base.
    pub fn clear_provisional(&mut self) -> Result<(), StoreError> {
        self.kv_delete(PROVISIONAL)?;
        self.kv_delete(PROVISIONAL_BASE)
    }

    pub fn provisional_base(&self) -> Result<Option<Cid>, StoreError> {
        provisional_base(&self.tx)
    }

    pub fn set_provisional_base(&mut self, base: &Cid) -> Result<(), StoreError> {
        self.kv_put(PROVISIONAL_BASE, &base.to_string())
    }

    pub fn set_device_list(&mut self, list: &DeviceList) -> Result<(), StoreError> {
        self.kv_put(DEVICE_LIST, list)
    }

    pub fn queue(&mut self, op: &WriteOp, time: u64) -> Result<(), StoreError> {
        self.queue_as(op, time, false)
    }

    /// Queue a put: `op` (a create) is applied as an update if the record exists in the
    /// head it goes on (A2-R4).
    pub fn queue_put(&mut self, op: &WriteOp, time: u64) -> Result<(), StoreError> {
        self.queue_as(op, time, true)
    }

    fn queue_as(&mut self, op: &WriteOp, time: u64, upsert: bool) -> Result<(), StoreError> {
        fault_point(self.faults)?;
        self.tx.execute(
            "INSERT INTO queue (op, time) VALUES (?1, ?2)",
            params![encode_queued(op, upsert)?, time as i64],
        )?;
        Ok(())
    }

    /// Remove one queued op (from [`Store::queue_front`]).
    pub fn dequeue(&mut self, id: i64) -> Result<(), StoreError> {
        fault_point(self.faults)?;
        self.tx.execute("DELETE FROM queue WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Set a queued op aside as overwritten, with why: its record (if any) is kept as
    /// a block the entry names.
    pub fn set_aside(&mut self, op: &WriteOp, time: u64, reason: &str) -> Result<(), StoreError> {
        let cid = match op {
            WriteOp::Create { record, .. } | WriteOp::Update { record, .. } => {
                let bytes = pdsswarm_core::dagcbor::to_dag_cbor(record).map_err(|e| {
                    StoreError::Decode {
                        key: "overwritten".into(),
                        msg: e.to_string(),
                    }
                })?;
                Some(BlockStore::put(self, bytes).map_err(|e| StoreError::Repo(e.to_string()))?)
            }
            WriteOp::Delete { .. } => None,
        };
        let r = OverwrittenRecord {
            path: op.path(),
            cid,
            time,
            side: pdsswarm_core::rebase::Side::Local,
        };
        self.add_overwritten_entry(&r, Some(reason))
    }

    /// Every queued op, oldest first, with its time and whether it is an upsert; the
    /// queue is left empty.
    pub fn take_queued(&mut self) -> Result<Vec<(WriteOp, u64, bool)>, StoreError> {
        let out = queued(&self.tx)?;
        fault_point(self.faults)?;
        self.tx.execute("DELETE FROM queue", [])?;
        Ok(out)
    }

    pub fn issuer_state(&self) -> Result<Option<LeaseState>, StoreError> {
        kv_get(&self.tx, ISSUER_STATE)
    }

    pub fn holder_state(&self) -> Result<Option<LeaseState>, StoreError> {
        kv_get(&self.tx, HOLDER_STATE)
    }

    pub fn set_issuer_state(&mut self, s: &LeaseState) -> Result<(), StoreError> {
        self.kv_put(ISSUER_STATE, s)
    }

    pub fn set_holder_state(&mut self, s: &LeaseState) -> Result<(), StoreError> {
        self.kv_put(HOLDER_STATE, s)
    }

    pub fn add_overwritten(&mut self, r: &OverwrittenRecord) -> Result<(), StoreError> {
        self.add_overwritten_entry(r, None)
    }

    /// As [`Self::add_overwritten`], with why the record was set aside.
    pub fn add_overwritten_entry(
        &mut self,
        r: &OverwrittenRecord,
        reason: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut v = serde_json::to_value(r).map_err(|e| StoreError::Decode {
            key: "overwritten".into(),
            msg: e.to_string(),
        })?;
        if let (Some(reason), Some(m)) = (reason, v.as_object_mut()) {
            m.insert("reason".into(), Value::String(reason.into()));
        }
        fault_point(self.faults)?;
        self.tx.execute(
            "INSERT INTO overwritten (record) VALUES (?1)",
            [encode("overwritten", &v)?],
        )?;
        Ok(())
    }

    pub fn set_account_state(&mut self, v: &Value) -> Result<(), StoreError> {
        self.kv_put(ACCOUNT_STATE, v)
    }

    pub fn snapshot_rev(&self) -> Result<Option<Tid>, StoreError> {
        kv_get(&self.tx, SNAPSHOT_REV)
    }

    pub fn set_snapshot_rev(&mut self, rev: &Tid) -> Result<(), StoreError> {
        self.kv_put(SNAPSHOT_REV, rev)
    }

    pub fn clear_snapshot_rev(&mut self) -> Result<(), StoreError> {
        self.kv_delete(SNAPSHOT_REV)
    }

    /// The follower's own halt; an override's is [`Self::override_halt`].
    pub fn replica_halt(&self) -> Result<Option<String>, StoreError> {
        kv_get(&self.tx, HALT)
    }

    /// Halt the follower for its own reason; an override's halt is apart.
    pub fn set_halt(&mut self, reason: &str) -> Result<(), StoreError> {
        self.kv_put(HALT, &reason)
    }

    /// Lift the follower's own halt; an override's stays.
    pub fn clear_halt(&mut self) -> Result<(), StoreError> {
        self.kv_delete(HALT)
    }

    pub fn override_halt(&self) -> Result<Option<String>, StoreError> {
        kv_get(&self.tx, OVERRIDE_HALT)
    }

    pub fn set_override_halt(&mut self, reason: &str) -> Result<(), StoreError> {
        self.kv_put(OVERRIDE_HALT, &reason)
    }

    pub fn clear_override_halt(&mut self) -> Result<(), StoreError> {
        self.kv_delete(OVERRIDE_HALT)
    }

    pub fn identity_state(&self) -> Result<Option<IdentityState>, StoreError> {
        kv_get(&self.tx, IDENTITY_STATE)
    }

    pub fn set_identity_state(&mut self, s: &IdentityState) -> Result<(), StoreError> {
        self.kv_put(IDENTITY_STATE, s)
    }

    pub fn journal(&self) -> Result<Option<Journal>, StoreError> {
        kv_get(&self.tx, JOURNAL)
    }

    pub fn set_journal(&mut self, j: &Journal) -> Result<(), StoreError> {
        self.kv_put(JOURNAL, j)
    }

    pub fn clear_journal(&mut self) -> Result<(), StoreError> {
        self.kv_delete(JOURNAL)
    }

    pub fn set_created_genesis(&mut self, m: &CreatedGenesis) -> Result<(), StoreError> {
        self.kv_put(CREATED_GENESIS, m)
    }

    pub fn clear_created_genesis(&mut self) -> Result<(), StoreError> {
        self.kv_delete(CREATED_GENESIS)
    }

    /// A repo-key rotation's hold.
    pub fn set_grants_held(&mut self, reason: &str) -> Result<(), StoreError> {
        self.kv_put(GRANTS_HELD, &reason)
    }

    /// The hold an operation placed (a rotation's, a failover's, a teardown's), apart
    /// from an overridden recovery's.
    pub fn operation_hold(&self) -> Result<Option<String>, StoreError> {
        kv_get(&self.tx, GRANTS_HELD)
    }

    /// An overridden recovery's hold.
    pub fn override_hold(&self) -> Result<Option<String>, StoreError> {
        kv_get(&self.tx, OVERRIDE_HOLD)
    }

    /// Lift a rotation's hold; an override's stays.
    pub fn clear_grants_held(&mut self) -> Result<(), StoreError> {
        self.kv_delete(GRANTS_HELD)
    }

    pub fn set_override_hold(&mut self, reason: &str) -> Result<(), StoreError> {
        self.kv_put(OVERRIDE_HOLD, &reason)
    }

    pub fn clear_override_hold(&mut self) -> Result<(), StoreError> {
        self.kv_delete(OVERRIDE_HOLD)
    }

    pub fn set_resigned(&mut self, head: &Cid) -> Result<(), StoreError> {
        self.kv_put(RESIGNED, &head.to_string())
    }

    pub fn clear_resigned(&mut self) -> Result<(), StoreError> {
        self.kv_delete(RESIGNED)
    }

    pub fn clear_identity_state(&mut self) -> Result<(), StoreError> {
        self.kv_delete(IDENTITY_STATE)
    }

    pub fn set_recovery_record(&mut self, r: &RecoveryRecord) -> Result<(), StoreError> {
        self.kv_put(RECOVERY, r)
    }

    pub fn current_deployment(&self) -> Result<Option<Deployment>, StoreError> {
        kv_get(&self.tx, DEPLOYMENT)
    }

    pub fn set_deployment(&mut self, d: &Deployment) -> Result<(), StoreError> {
        // The cursor's hostname is the one its seqs came from, never the deployment's:
        // a new deployment's runtime names its own when the cursor moves to its log
        // (`set_cursor`), so an old mark is never raised to the new runtime's seq (N8).
        self.pin_followed_hostname()?;
        self.kv_delete(TORN_DOWN)?;
        self.kv_put(DEPLOYMENT, d)
    }

    pub fn set_torn_down(&mut self, t: &TornDown) -> Result<(), StoreError> {
        self.kv_put(TORN_DOWN, t)
    }

    /// Forget a teardown's marker; written only when there is one.
    pub fn clear_torn_down(&mut self) -> Result<(), StoreError> {
        if kv_get::<TornDown>(&self.tx, TORN_DOWN)?.is_some() {
            self.kv_delete(TORN_DOWN)?;
        }
        Ok(())
    }

    /// The deployment is gone (`pdsswarm teardown`).
    pub fn clear_deployment(&mut self) -> Result<(), StoreError> {
        self.pin_followed_hostname()?;
        self.kv_delete(DEPLOYMENT)
    }

    /// Keep `bucket` for `pdsswarm cleanup`; once only.
    pub fn retire_bucket(&mut self, bucket: &str, at: u64) -> Result<(), StoreError> {
        let mut all: Vec<Retired> = kv_get(&self.tx, RETIRED)?.unwrap_or_default();
        if all.iter().any(|r| r.bucket == bucket) {
            return Ok(());
        }
        all.push(Retired {
            bucket: bucket.to_string(),
            at,
        });
        self.kv_put(RETIRED, &all)
    }

    /// `bucket` was deleted (or is in use again).
    pub fn unretire_bucket(&mut self, bucket: &str) -> Result<(), StoreError> {
        let mut all: Vec<Retired> = kv_get(&self.tx, RETIRED)?.unwrap_or_default();
        all.retain(|r| r.bucket != bucket);
        self.kv_put(RETIRED, &all)
    }

    /// Record `app` as left to the user, `seen_in` the canonical org Fly showed it in
    /// (if it did); once only, though a later sighting marks an entry seen.
    pub fn add_unmanaged(
        &mut self,
        app: &str,
        reason: &str,
        at: u64,
        seen_in: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut all: Vec<Unmanaged> = kv_get(&self.tx, UNMANAGED)?.unwrap_or_default();
        if let Some(u) = all.iter_mut().find(|u| u.app == app) {
            // A sighting with no org recorded yet records it: an entry marked seen
            // before `seen_org` existed takes its next sighting's (B1-R6-1).
            if seen_in.is_none() || u.seen_org.is_some() {
                return Ok(());
            }
            u.seen = true;
            u.seen_org = seen_in.map(str::to_string);
            return self.kv_put(UNMANAGED, &all);
        }
        all.push(Unmanaged {
            app: app.to_string(),
            reason: reason.to_string(),
            at,
            seen: seen_in.is_some(),
            seen_org: seen_in.map(str::to_string),
        });
        self.kv_put(UNMANAGED, &all)
    }

    /// `app` is no longer left to the user (a later run destroyed it).
    pub fn remove_unmanaged(&mut self, app: &str) -> Result<(), StoreError> {
        let mut all: Vec<Unmanaged> = kv_get(&self.tx, UNMANAGED)?.unwrap_or_default();
        all.retain(|u| u.app != app);
        self.kv_put(UNMANAGED, &all)
    }

    pub fn deploy_journal(&self) -> Result<Option<DeployJournal>, StoreError> {
        kv_get(&self.tx, DEPLOY_JOURNAL)
    }

    pub fn set_deploy_journal(&mut self, j: &DeployJournal) -> Result<(), StoreError> {
        self.kv_put(DEPLOY_JOURNAL, j)
    }

    pub fn clear_deploy_journal(&mut self) -> Result<(), StoreError> {
        self.kv_delete(DEPLOY_JOURNAL)
    }

    pub fn set_last_auto_failover(&mut self, at: u64) -> Result<(), StoreError> {
        self.kv_put(LAST_AUTO_FAILOVER, &at)
    }

    pub fn set_last_drill(&mut self, r: &DrillReport) -> Result<(), StoreError> {
        self.kv_put(LAST_DRILL, r)
    }

    pub fn tombstoned(&self) -> Result<Option<TombstoneRecord>, StoreError> {
        kv_get(&self.tx, TOMBSTONED)
    }

    /// Record the confirmed tombstone. There is no way to clear it.
    pub fn set_tombstoned(&mut self, r: &TombstoneRecord) -> Result<(), StoreError> {
        self.kv_put(TOMBSTONED, r)
    }
}

impl BlockStore for Tx<'_> {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockError> {
        get_block(&self.tx, cid).map_err(backend)
    }

    fn put_raw(&mut self, cid: Cid, bytes: Vec<u8>) -> Result<(), BlockError> {
        self.put_many(vec![(cid, bytes)])
    }

    fn put_many(&mut self, blocks: Vec<(Cid, Vec<u8>)>) -> Result<(), BlockError> {
        if let Some((cid, _)) = blocks.iter().find(|(c, b)| !cid_matches(c, b)) {
            return Err(BlockError::HashMismatch(*cid));
        }
        for (cid, bytes) in blocks {
            fault_point(self.faults).map_err(backend)?;
            self.tx
                .execute(
                    "INSERT OR IGNORE INTO blocks (cid, bytes) VALUES (?1, ?2)",
                    params![cid.to_bytes(), bytes],
                )
                .map_err(|e| backend(e.into()))?;
        }
        Ok(())
    }

    /// Blocks are never deleted.
    fn delete(&mut self, _cid: &Cid) -> Result<(), BlockError> {
        Ok(())
    }
}

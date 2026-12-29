//! Sync: turn a commit into a firehose-style event, and verify-and-apply such an event
//! to a replica. The runtime's push endpoint and the device replica both use this.

use ipld_core::cid::Cid;
use ipld_core::ipld::Ipld;
use serde::{Deserialize, Serialize};

use crate::blockstore::{BlockStore, MemoryBlockStore, StoreError};
use crate::car::{read_car, write_car};
use crate::clock::Clock;
use crate::crypto::PublicKey;
use crate::dagcbor::from_dag_cbor;
use crate::mst::{Mst, MstError};
use crate::repo::{get_block, verify_commit, CommitDiff, Repo, RepoError};
use crate::tid::{Tid, MAX_FUTURE_SKEW};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Create,
    Update,
    Delete,
}

/// One record operation: `cid` is the new value (absent for a delete), `prev` the old
/// one (absent for a create). Encoded as the `repoOp` lexicon has it: `cid` is null for
/// a delete, and `prev` is left out for a create.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoOp {
    pub action: Action,
    pub path: String,
    pub cid: Option<Cid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<Cid>,
}

/// A commit as it travels: the `#commit` event's content. Field names are the
/// lexicon's: `since` is null (not absent) on a first commit; `prevData` is left out
/// when unknown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitEvent {
    pub commit: Cid,
    pub rev: Tid,
    pub since: Option<Tid>,
    #[serde(rename = "prevData", default, skip_serializing_if = "Option::is_none")]
    pub prev_data: Option<Cid>,
    /// A CAR holding the commit, new records and covering proofs.
    #[serde(with = "serde_bytes")]
    pub blocks: Vec<u8>,
    pub ops: Vec<RepoOp>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SyncError {
    #[error("bad block in event: {0}")]
    BadBlock(String),
    #[error("commit signature does not verify")]
    BadSignature,
    #[error("rev {proposed} is not after the current rev {current}")]
    RevNotIncreasing { current: Tid, proposed: Tid },
    #[error("rev {rev} is beyond the future bound {limit_micros} µs")]
    FutureRev { rev: Tid, limit_micros: u64 },
    #[error("commit prev is not the current head")]
    PrevMismatch,
    #[error("event since is not the current rev")]
    SinceMismatch,
    #[error("event prev_data does not match the current data root")]
    PrevDataMismatch,
    #[error("inverting the ops does not yield prev_data")]
    InversionFailed,
    #[error("block missing from event: {0}")]
    MissingBlock(Cid),
    #[error("the record is not in the proof")]
    RecordNotFound,
    #[error(transparent)]
    Repo(RepoError),
}

impl From<RepoError> for SyncError {
    fn from(e: RepoError) -> Self {
        match e {
            RepoError::MissingBlock(c) => SyncError::MissingBlock(c),
            RepoError::BadSignature => SyncError::BadSignature,
            other => SyncError::Repo(other),
        }
    }
}

/// MST errors while checking an event: a missing block is reported as such; anything
/// else (a key absent or present against the ops) means the ops do not invert.
fn mst_err(e: MstError) -> SyncError {
    match e {
        MstError::MissingBlock(c) => SyncError::MissingBlock(c),
        _ => SyncError::InversionFailed,
    }
}

impl CommitDiff {
    pub fn to_event(&self, store: &dyn BlockStore) -> Result<CommitEvent, RepoError> {
        let commit = Repo::load(store, self.commit)?.commit;
        let since = match commit.prev {
            Some(prev) => Some(Repo::load(store, prev)?.commit.rev),
            None => None,
        };
        let blocks = self
            .blocks
            .iter()
            .map(|c| Ok((*c, get_block(store, c)?)))
            .collect::<Result<Vec<_>, RepoError>>()?;
        let ops = self
            .ops
            .iter()
            .map(|c| RepoOp {
                action: match (c.old, c.new) {
                    (None, _) => Action::Create,
                    (Some(_), Some(_)) => Action::Update,
                    (Some(_), None) => Action::Delete,
                },
                path: c.key.clone(),
                cid: c.new,
                prev: c.old,
            })
            .collect();
        Ok(CommitEvent {
            commit: self.commit,
            rev: self.rev,
            since,
            prev_data: Some(self.prev_data),
            blocks: write_car(&[self.commit], blocks),
            ops,
        })
    }
}

/// Reads fall through to `base`; writes stay in `extra`.
struct Overlay<'a> {
    base: &'a dyn BlockStore,
    extra: MemoryBlockStore,
}

impl BlockStore for Overlay<'_> {
    fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StoreError> {
        match self.extra.get(cid)? {
            Some(b) => Ok(Some(b)),
            None => self.base.get(cid),
        }
    }

    fn put_raw(&mut self, cid: Cid, bytes: Vec<u8>) -> Result<(), StoreError> {
        self.extra.put_raw(cid, bytes)
    }

    fn put_many(&mut self, blocks: Vec<(Cid, Vec<u8>)>) -> Result<(), StoreError> {
        self.extra.put_many(blocks)
    }

    // The MST never deletes blocks; this exists because the trait requires it.
    fn delete(&mut self, cid: &Cid) -> Result<(), StoreError> {
        self.extra.delete(cid)
    }
}

/// Verify a commit event against the replica `current` and, only if every check
/// passes, write its blocks and return the new repo state. Checks, in order: the CAR's
/// blocks hash-check; the commit is for this repo and its signature verifies with
/// `key`; its rev is after the current one and no more than [`MAX_FUTURE_SKEW`] past
/// `clock`; its `prev` (if any) is the current head, `since` (if any) the current rev,
/// and `prev_data` the current data root; inverting the ops over the event's blocks
/// alone yields `prev_data`; every created or updated record is in the event or already
/// stored; applying the ops to the current tree yields the commit's data root.
pub fn verify_and_apply(
    store: &mut dyn BlockStore,
    current: &Repo,
    ev: &CommitEvent,
    key: &PublicKey,
    clock: &dyn Clock,
) -> Result<Repo, SyncError> {
    // 1. Blocks.
    let (_, blocks) = read_car(&ev.blocks).map_err(|e| SyncError::BadBlock(e.to_string()))?;
    let mut partial = MemoryBlockStore::new();
    partial
        .put_many(blocks.clone())
        .map_err(|e| SyncError::BadBlock(e.to_string()))?;

    // 2. Signature, and the commit belongs to this repo.
    let commit = verify_commit(&partial, &ev.commit, key)?;
    if commit.did != current.did || commit.rev != ev.rev {
        return Err(SyncError::Repo(RepoError::BadCommit(
            "event does not match its commit".into(),
        )));
    }

    // 3. Rev order.
    if commit.rev <= current.commit.rev {
        return Err(SyncError::RevNotIncreasing {
            current: current.commit.rev,
            proposed: commit.rev,
        });
    }
    let limit = clock.now_micros().saturating_add(MAX_FUTURE_SKEW);
    if commit.rev.micros() > limit {
        return Err(SyncError::FutureRev {
            rev: commit.rev,
            limit_micros: limit,
        });
    }

    // 4. Chain.
    if commit.prev.is_some_and(|p| p != current.head) {
        return Err(SyncError::PrevMismatch);
    }
    if ev.since.is_some_and(|s| s != current.commit.rev) {
        return Err(SyncError::SinceMismatch);
    }
    if ev.prev_data != Some(current.commit.data) {
        return Err(SyncError::PrevDataMismatch);
    }

    // 5. Inversion over the event's blocks alone.
    let mut mst = Mst::load(commit.data);
    for op in &ev.ops {
        if mst.get(&partial, &op.path).map_err(mst_err)? != op.cid {
            return Err(SyncError::InversionFailed);
        }
        mst = match (op.action, op.cid, op.prev) {
            (Action::Create, Some(_), None) => mst.delete(&mut partial, &op.path),
            (Action::Update, Some(_), Some(prev)) => mst.update(&mut partial, &op.path, prev),
            (Action::Delete, None, Some(prev)) => mst.add(&mut partial, &op.path, prev),
            _ => return Err(SyncError::InversionFailed),
        }
        .map_err(mst_err)?;
    }
    if mst.root() != current.commit.data {
        return Err(SyncError::InversionFailed);
    }
    // Every new record value arrives with the event or is already stored.
    for cid in ev.ops.iter().filter_map(|op| op.cid) {
        if !partial.has(&cid).map_err(SyncError::from_store)?
            && !store.has(&cid).map_err(SyncError::from_store)?
        {
            return Err(SyncError::MissingBlock(cid));
        }
    }

    // 6. Apply forward to the replica's tree, in an overlay, so the store gets every
    //    node of the new tree; nothing is written until this succeeds.
    let mut overlay = Overlay {
        base: &*store,
        extra: MemoryBlockStore::new(),
    };
    overlay.put_many(blocks).map_err(SyncError::from_store)?;
    let mut mst = current.mst;
    for op in &ev.ops {
        mst = match (op.action, op.cid) {
            (Action::Create, Some(cid)) => mst.add(&mut overlay, &op.path, cid),
            (Action::Update, Some(cid)) => mst.update(&mut overlay, &op.path, cid),
            _ => mst.delete(&mut overlay, &op.path),
        }
        .map_err(mst_err)?;
    }
    if mst.root() != commit.data {
        return Err(SyncError::InversionFailed);
    }
    let extra = overlay.extra.into_blocks();
    store.put_many(extra).map_err(SyncError::from_store)?;
    Ok(Repo {
        did: current.did.clone(),
        head: ev.commit,
        mst,
        commit,
    })
}

/// Verify a record proof, as `com.atproto.sync.getRecord` returns one, and return the
/// record. Checks: every block hash-checks (so the record's does); the CAR has one root
/// and it is a commit for `did` whose signature verifies with `key`; the commit's tree
/// maps `collection/rkey` to a CID, over the proof's blocks alone; and that block is
/// in the proof and decodes.
pub fn verify_record_proof(
    car: &[u8],
    did: &str,
    key: &PublicKey,
    collection: &str,
    rkey: &str,
) -> Result<Ipld, SyncError> {
    let (roots, blocks) = read_car(car).map_err(|e| SyncError::BadBlock(e.to_string()))?;
    let [root] = roots[..] else {
        return Err(SyncError::BadBlock("the proof must have one root".into()));
    };
    let mut store = MemoryBlockStore::new();
    store
        .put_many(blocks)
        .map_err(|e| SyncError::BadBlock(e.to_string()))?;
    let commit = verify_commit(&store, &root, key)?;
    if commit.did != did {
        return Err(SyncError::Repo(RepoError::BadCommit(format!(
            "the proof is for {}",
            commit.did
        ))));
    }
    let cid = Mst::load(commit.data)
        .get(&store, &format!("{collection}/{rkey}"))
        .map_err(|e| match e {
            MstError::MissingBlock(c) => SyncError::MissingBlock(c),
            other => SyncError::Repo(RepoError::Mst(other)),
        })?
        .ok_or(SyncError::RecordNotFound)?;
    let bytes = get_block(&store, &cid)?;
    from_dag_cbor(&bytes).map_err(|e| SyncError::BadBlock(e.to_string()))
}

impl SyncError {
    fn from_store(e: StoreError) -> SyncError {
        SyncError::Repo(RepoError::Store(e))
    }
}

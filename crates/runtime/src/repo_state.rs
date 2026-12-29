//! The in-memory repo: every block, the current commit, and the log position. Booted
//! from the bucket: the newest snapshot, then the log entries after it.

use std::collections::BTreeSet;

use ipld_core::cid::Cid;
use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore, StoreError};
use pdsswarm_core::car::read_car;
use pdsswarm_core::dagcbor::from_dag_cbor;
use pdsswarm_core::repo::{Repo, RepoError};
use pdsswarm_core::Ipld;

use crate::bucket::{Bucket, BucketError, LogEntry, LogEntryKind};

#[derive(Debug, thiserror::Error)]
pub enum BootError {
    #[error(transparent)]
    Bucket(#[from] BucketError),
    #[error("bad CAR: {0}")]
    Car(String),
    #[error(transparent)]
    Repo(#[from] RepoError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("log entry {n}: {msg}")]
    Chain { n: u64, msg: String },
    #[error("no snapshot in the log")]
    NoSnapshot,
}

#[derive(Clone, Debug)]
pub struct RepoState {
    pub did: String,
    pub store: MemoryBlockStore,
    /// `None` until hydrated.
    pub repo: Option<Repo>,
    /// The log index of the last entry applied; 0 for an empty log.
    pub n: u64,
    /// The seq of the last entry applied.
    pub last_seq: u64,
    /// The newest snapshot recorded in the log, and the last entry it includes.
    pub snapshot_key: Option<String>,
    pub snapshot_base: u64,
    /// Every blob CID referenced by a record since the snapshot's records were scanned.
    pub blob_refs: BTreeSet<Cid>,
    /// Entries replayed at boot, the snapshot's own entry included.
    pub replayed: usize,
}

impl RepoState {
    pub fn empty(did: &str) -> RepoState {
        RepoState {
            did: did.to_string(),
            store: MemoryBlockStore::new(),
            repo: None,
            n: 0,
            last_seq: 0,
            snapshot_key: None,
            snapshot_base: 0,
            blob_refs: BTreeSet::new(),
            replayed: 0,
        }
    }

    /// Load the bucket: find the log's tail (the head is only a hint), scan back to the
    /// newest entry that names a snapshot, load it, then apply that entry and every
    /// later one.
    pub async fn boot(bucket: &Bucket, did: &str) -> Result<RepoState, BootError> {
        let mut st = RepoState::empty(did);
        let hint = match bucket.read_head().await? {
            Some(h) if bucket.get_log(h.n).await?.is_some() => Some(h.n),
            _ => None,
        };
        let tail = match hint {
            Some(n) => bucket.log_tail_from(n).await?,
            None => match bucket.log_bounds().await? {
                Some((_, last)) => last,
                None => return Ok(st),
            },
        };
        let mut entries = Vec::new();
        let mut k = tail;
        let key = loop {
            let e = bucket.get_log(k).await?.ok_or(BootError::NoSnapshot)?;
            let key = e.snapshot.clone();
            entries.push(e);
            if let Some(key) = key {
                break key;
            }
            k = k.checked_sub(1).ok_or(BootError::NoSnapshot)?;
        };
        entries.reverse();
        let car = bucket.get_snapshot(&key).await?;
        let (roots, blocks) = read_car(&car).map_err(|e| BootError::Car(e.to_string()))?;
        let root = *roots
            .first()
            .ok_or_else(|| BootError::Car("no root".into()))?;
        st.store.put_many(blocks)?;
        let repo = Repo::load(&st.store, root)?;
        st.blob_refs = repo_blob_refs(&st.store, &repo)?;
        st.repo = Some(repo);
        for e in &entries {
            st.apply_entry(e)?;
        }
        st.replayed = entries.len();
        Ok(st)
    }

    /// Apply one log entry read back from the bucket.
    pub fn apply_entry(&mut self, e: &LogEntry) -> Result<(), BootError> {
        let chain = |msg: &str| BootError::Chain {
            n: e.n,
            msg: msg.to_string(),
        };
        match &e.kind {
            LogEntryKind::Commit { event, blobs, .. } => {
                let (_, blocks) =
                    read_car(&event.blocks).map_err(|err| BootError::Car(err.to_string()))?;
                self.store.put_many(blocks)?;
                let prev = self.repo.as_ref().map(|r| r.head);
                let next = Repo::load(&self.store, event.commit)?;
                if next.commit.prev != prev {
                    return Err(chain("commit does not chain from the head"));
                }
                self.repo = Some(next);
                self.blob_refs.extend(blobs.iter().copied());
            }
            LogEntryKind::Hydrate { commit, blobs, .. } => {
                self.repo = Some(Repo::load(&self.store, *commit)?);
                self.blob_refs.extend(blobs.iter().copied());
            }
            LogEntryKind::Sync { .. }
            | LogEntryKind::Identity { .. }
            | LogEntryKind::Account { .. }
            | LogEntryKind::Closed { .. } => {}
        }
        if let Some(key) = &e.snapshot {
            self.snapshot_key = Some(key.clone());
            self.snapshot_base =
                e.n.checked_sub(1)
                    .ok_or_else(|| chain("entry 0 names a snapshot"))?;
        }
        self.n = e.n;
        self.last_seq = e.seq;
        Ok(())
    }
}

/// The blob CIDs referenced in a record: every `{"$type": "blob", "ref": link}`.
pub fn blob_refs(record: &Ipld, out: &mut BTreeSet<Cid>) {
    match record {
        Ipld::Map(m) => {
            if let (Some(Ipld::String(t)), Some(Ipld::Link(c))) = (m.get("$type"), m.get("ref")) {
                if t == "blob" {
                    out.insert(*c);
                }
            }
            m.values().for_each(|v| blob_refs(v, out));
        }
        Ipld::List(l) => l.iter().for_each(|v| blob_refs(v, out)),
        _ => {}
    }
}

/// Every blob CID referenced by any record in `repo`.
pub fn repo_blob_refs(store: &dyn BlockStore, repo: &Repo) -> Result<BTreeSet<Cid>, BootError> {
    let mut out = BTreeSet::new();
    for (_, cid) in repo.mst.entries(store).map_err(RepoError::from)? {
        if let Some(bytes) = store.get(&cid)? {
            if let Ok(rec) = from_dag_cbor::<Ipld>(&bytes) {
                blob_refs(&rec, &mut out);
            }
        }
    }
    Ok(out)
}

/// Reads fall through to `base`; writes stay in `extra`. Lets a commit be computed
/// without touching the live store, which is merged only once the commit is durable.
pub struct Overlay<'a> {
    base: &'a dyn BlockStore,
    pub extra: MemoryBlockStore,
}

impl<'a> Overlay<'a> {
    pub fn new(base: &'a dyn BlockStore) -> Overlay<'a> {
        Overlay {
            base,
            extra: MemoryBlockStore::new(),
        }
    }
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

    fn delete(&mut self, cid: &Cid) -> Result<(), StoreError> {
        self.extra.delete(cid)
    }
}

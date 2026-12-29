//! Signed repo commits over the MST: create, apply writes, verify, export.

use std::collections::BTreeSet;

use ipld_core::cid::Cid;
use ipld_core::ipld::Ipld;
use serde::{Deserialize, Serialize};

use crate::blockstore::{BlockStore, StoreError};
use crate::car::{write_car, CarError};
use crate::crypto::{sign_checked, CryptoError, PublicKey, Signer};
use crate::dagcbor::{from_dag_cbor, to_dag_cbor, EncodeError};
use crate::mst::{KeyChange, Mst, MstError};
use crate::syntax::is_valid_repo_path;
use crate::tid::Tid;

/// The repo format version this engine writes and accepts.
pub const REPO_VERSION: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RepoError {
    #[error("rev {proposed} is not after the current rev {current}")]
    RevNotIncreasing { current: Tid, proposed: Tid },
    #[error("commit signature does not verify")]
    BadSignature,
    #[error("block not found: {0}")]
    MissingBlock(Cid),
    #[error("malformed commit: {0}")]
    BadCommit(String),
    #[error("invalid repo path: {0:?}")]
    InvalidPath(String),
    #[error(transparent)]
    Mst(MstError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Encode(#[from] EncodeError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Car(#[from] CarError),
}

impl From<MstError> for RepoError {
    fn from(e: MstError) -> Self {
        match e {
            MstError::MissingBlock(c) => RepoError::MissingBlock(c),
            other => RepoError::Mst(other),
        }
    }
}

/// A signed commit. Field names are the wire names; `prev` is always present (null or a
/// link). The signature covers the DAG-CBOR of every field but `sig`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commit {
    pub did: String,
    pub version: u8,
    pub data: Cid,
    pub rev: Tid,
    pub prev: Option<Cid>,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

#[derive(Serialize)]
struct UnsignedCommit<'a> {
    did: &'a str,
    version: u8,
    data: Cid,
    rev: Tid,
    prev: Option<Cid>,
}

impl Commit {
    fn unsigned_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        to_dag_cbor(&UnsignedCommit {
            did: &self.did,
            version: self.version,
            data: self.data,
            rev: self.rev,
            prev: self.prev,
        })
    }

    fn signed(
        did: &str,
        data: Cid,
        rev: Tid,
        prev: Option<Cid>,
        signer: &dyn Signer,
    ) -> Result<Commit, RepoError> {
        let mut c = Commit {
            did: did.to_string(),
            version: REPO_VERSION,
            data,
            rev,
            prev,
            sig: Vec::new(),
        };
        c.sig = sign_checked(signer, &c.unsigned_bytes()?)?.to_vec();
        Ok(c)
    }
}

/// One record write. Serialized (for storage) with an `action` tag and the record as
/// its DAG-CBOR bytes, so links and bytes survive any serde format.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum WriteOp {
    Create {
        collection: String,
        rkey: String,
        #[serde(with = "crate::wire::ipld_bytes")]
        record: Ipld,
    },
    Update {
        collection: String,
        rkey: String,
        #[serde(with = "crate::wire::ipld_bytes")]
        record: Ipld,
    },

    Delete {
        collection: String,
        rkey: String,
    },
}

impl WriteOp {
    /// `Ok(())` if the collection is an NSID and the rkey a record key.
    fn check_path(&self) -> Result<(), RepoError> {
        let (WriteOp::Create {
            collection, rkey, ..
        }
        | WriteOp::Update {
            collection, rkey, ..
        }
        | WriteOp::Delete { collection, rkey }) = self;
        if is_valid_repo_path(collection, rkey) {
            Ok(())
        } else {
            Err(RepoError::InvalidPath(self.path()))
        }
    }

    pub fn path(&self) -> String {
        match self {
            WriteOp::Create {
                collection, rkey, ..
            }
            | WriteOp::Update {
                collection, rkey, ..
            }
            | WriteOp::Delete { collection, rkey } => format!("{collection}/{rkey}"),
        }
    }
}

/// What one commit changed: enough to emit it on the firehose and to verify it
/// inductively (sync 1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitDiff {
    pub commit: Cid,
    pub rev: Tid,
    pub prev_data: Cid,
    pub ops: Vec<KeyChange>,
    /// The commit block, new records, and the covering proof of every changed key.
    pub blocks: BTreeSet<Cid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repo {
    pub did: String,
    pub head: Cid,
    pub commit: Commit,
    pub mst: Mst,
}

impl Repo {
    /// A new, empty repo with a first signed commit.
    pub fn create(
        store: &mut dyn BlockStore,
        did: &str,
        signer: &dyn Signer,
        rev: Tid,
    ) -> Result<Repo, RepoError> {
        let mst = Mst::create(store)?;
        let commit = Commit::signed(did, mst.root(), rev, None, signer)?;
        let head = store.put(to_dag_cbor(&commit)?)?;
        Ok(Repo {
            did: did.to_string(),
            head,
            commit,
            mst,
        })
    }

    /// Load from a commit CID. Does not verify the signature (see [`verify_commit`]).
    pub fn load(store: &dyn BlockStore, head: Cid) -> Result<Repo, RepoError> {
        let commit = read_commit(store, &head)?;
        Ok(Repo {
            did: commit.did.clone(),
            head,
            mst: Mst::load(commit.data),
            commit,
        })
    }

    pub fn apply_writes(
        &self,
        store: &mut dyn BlockStore,
        ops: &[WriteOp],
        signer: &dyn Signer,
        rev: Tid,
    ) -> Result<(Repo, CommitDiff), RepoError> {
        if rev <= self.commit.rev {
            return Err(RepoError::RevNotIncreasing {
                current: self.commit.rev,
                proposed: rev,
            });
        }
        for op in ops {
            op.check_path()?;
        }
        let mut mst = self.mst;
        let mut blocks = BTreeSet::new();
        for op in ops {
            let path = op.path();
            mst = match op {
                WriteOp::Create { record, .. } | WriteOp::Update { record, .. } => {
                    let cid = store.put(to_dag_cbor(record)?)?;
                    blocks.insert(cid);
                    if matches!(op, WriteOp::Create { .. }) {
                        mst.add(store, &path, cid)?
                    } else {
                        mst.update(store, &path, cid)?
                    }
                }
                WriteOp::Delete { .. } => mst.delete(store, &path)?,
            };
        }
        let changes = self.mst.diff(store, &mst)?;
        for c in &changes {
            blocks.extend(mst.covering_proof(store, &c.key)?);
        }
        let commit = Commit::signed(&self.did, mst.root(), rev, Some(self.head), signer)?;
        let head = store.put(to_dag_cbor(&commit)?)?;
        blocks.insert(head);
        let diff = CommitDiff {
            commit: head,
            rev,
            prev_data: self.commit.data,
            ops: changes,
            blocks,
        };
        let repo = Repo {
            did: self.did.clone(),
            head,
            commit,
            mst,
        };
        Ok((repo, diff))
    }

    /// A new commit over the same data, `prev` = the current head, signed by `signer`.
    /// Used after a repo-key rotation, so the head verifies under the new key.
    pub fn resign(
        &self,
        store: &mut dyn BlockStore,
        signer: &dyn Signer,
        rev: Tid,
    ) -> Result<Repo, RepoError> {
        if rev <= self.commit.rev {
            return Err(RepoError::RevNotIncreasing {
                current: self.commit.rev,
                proposed: rev,
            });
        }
        let commit = Commit::signed(&self.did, self.commit.data, rev, Some(self.head), signer)?;
        let head = store.put(to_dag_cbor(&commit)?)?;
        Ok(Repo {
            did: self.did.clone(),
            head,
            commit,
            mst: self.mst,
        })
    }

    /// The whole repo as a CAR: the head commit, every MST node and every record.
    pub fn export_car(&self, store: &dyn BlockStore) -> Result<Vec<u8>, RepoError> {
        let mut cids = vec![self.head];
        cids.extend(self.mst.node_cids(store)?);
        cids.extend(self.mst.entries(store)?.into_iter().map(|(_, v)| v));
        let blocks = cids
            .into_iter()
            .map(|c| Ok((c, get_block(store, &c)?)))
            .collect::<Result<Vec<_>, RepoError>>()?;
        Ok(write_car(&[self.head], blocks))
    }
}

pub(crate) fn get_block(store: &dyn BlockStore, cid: &Cid) -> Result<Vec<u8>, RepoError> {
    store.get(cid)?.ok_or(RepoError::MissingBlock(*cid))
}

fn read_commit(store: &dyn BlockStore, cid: &Cid) -> Result<Commit, RepoError> {
    let commit: Commit =
        from_dag_cbor(&get_block(store, cid)?).map_err(|e| RepoError::BadCommit(e.to_string()))?;
    if commit.version != REPO_VERSION {
        return Err(RepoError::BadCommit(format!("version {}", commit.version)));
    }
    Ok(commit)
}

/// Load a commit and check its signature against `key`.
pub fn verify_commit(
    store: &dyn BlockStore,
    commit_cid: &Cid,
    key: &PublicKey,
) -> Result<Commit, RepoError> {
    let commit = read_commit(store, commit_cid)?;
    key.verify(&commit.unsigned_bytes()?, &commit.sig)
        .map_err(|_| RepoError::BadSignature)?;
    Ok(commit)
}

//! Rebase the device's provisional offline commits onto the runtime's tail (spec § The
//! lease protocol, "Offline commits are provisional").
//!
//! The remote chain from `base` to `remote_head` is verified, then the offline ops are
//! replayed on top of it, re-signed with fresh revs. Record CIDs do not change. Where
//! both sides touched a path, the later time wins (a tie goes to the remote, which is
//! already published) and the losing version is returned in `overwritten`, never
//! silently dropped.
//!
//! Which remote commits are the device's own is known positively, never guessed from
//! values: the caller passes `pushed`, the rebased commits it pushed earlier (from an
//! earlier [`RebaseResult::pushed`]). Their changes carry the original offline op times,
//! and their provisional commits are not replayed again, so a re-run after a partial
//! push is idempotent. Every other remote change, deletions included, is the runtime's.

use std::collections::{BTreeMap, BTreeSet};

use ipld_core::cid::Cid;

use crate::blockstore::BlockStore;
use crate::crypto::{PublicKey, Signer};
use crate::dagcbor::{cid_for_cbor, to_dag_cbor};
use crate::repo::{verify_commit, Commit, CommitDiff, Repo, RepoError, WriteOp};
use crate::tid::{Tid, TidError, TidGenerator};

/// A commit the device signed while cut off: its ops, each with the time it was made
/// (unix µs), and its provisional rev.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ProvisionalCommit {
    pub ops: Vec<(WriteOp, u64)>,
    pub rev: Tid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Local,
    Remote,
}

/// A version of a record that lost a conflict. `cid` is `None` for a deletion.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OverwrittenRecord {
    pub path: String,
    #[serde(with = "crate::wire::opt_cid_string")]
    pub cid: Option<Cid>,

    pub time: u64,
    pub side: Side,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RebaseResult {
    pub repo: Repo,
    pub commits: Vec<CommitDiff>,
    pub overwritten: Vec<OverwrittenRecord>,
    /// Rebased commit CID -> provisional-commit index, for every commit in the result's
    /// history that came from `offline`: the pushed ones found in the remote chain and
    /// the ones made by this run. Pass the entries actually pushed to the next run.
    pub pushed: BTreeMap<Cid, usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RebaseError {
    #[error("the remote chain does not verify")]
    BrokenRemoteChain,
    #[error("base is not an ancestor of the remote head; resync")]
    BaseNotAncestor,
    #[error(transparent)]
    Tid(#[from] TidError),
    #[error(transparent)]
    Repo(#[from] RepoError),
}

/// The newest remote change to a path.
struct Touch {
    time: u64,
    cid: Option<Cid>,
    /// The change came from a commit this device pushed.
    ours: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn rebase(
    store: &mut dyn BlockStore,
    base: Cid,
    remote_head: Cid,
    remote_key: &PublicKey,
    offline: &[ProvisionalCommit],
    pushed: &BTreeMap<Cid, usize>,
    signer: &dyn Signer,
    tids: &mut TidGenerator,
) -> Result<RebaseResult, RebaseError> {
    rebase_with_keys(
        store,
        base,
        remote_head,
        std::slice::from_ref(remote_key),
        offline,
        pushed,
        signer,
        tids,
    )
}

/// [`rebase`] over a remote chain that spans repo-key rotations: each remote commit
/// must verify under one of `remote_keys` (the current key and the retired ones).
#[allow(clippy::too_many_arguments)]
pub fn rebase_with_keys(
    store: &mut dyn BlockStore,
    base: Cid,
    remote_head: Cid,
    remote_keys: &[PublicKey],
    offline: &[ProvisionalCommit],
    pushed: &BTreeMap<Cid, usize>,
    signer: &dyn Signer,
    tids: &mut TidGenerator,
) -> Result<RebaseResult, RebaseError> {
    let base_repo = Repo::load(store, base)?;
    let chain = remote_chain(store, &base_repo, remote_head, remote_keys)?;

    // The pushed commits the remote holds, and the provisional commits they came from.
    let mut result_pushed: BTreeMap<Cid, usize> = BTreeMap::new();
    for (cid, _) in &chain {
        if let Some(&i) = pushed.get(cid) {
            result_pushed.insert(*cid, i);
        }
    }
    let done: BTreeSet<usize> = result_pushed.values().copied().collect();

    // The newest remote touch per path. A change from one of our pushed commits takes
    // the time of the offline op that made it.
    let mut touched: BTreeMap<String, Touch> = BTreeMap::new();
    let mut prev_mst = base_repo.mst;
    for (cid, c) in chain.iter().rev() {
        let mine = result_pushed.get(cid).and_then(|&i| offline.get(i));
        let mst = crate::mst::Mst::load(c.data);
        for change in prev_mst.diff(store, &mst).map_err(RepoError::from)? {
            let op_time = mine.and_then(|pc| {
                pc.ops
                    .iter()
                    .rev()
                    .find(|(op, _)| op.path() == change.key)
                    .map(|(_, t)| *t)
            });
            let touch = Touch {
                time: op_time.unwrap_or(c.rev.micros()),
                cid: change.new,
                ours: mine.is_some(),
            };
            touched.insert(change.key, touch);
        }
        prev_mst = mst;
    }

    let mut repo = Repo::load(store, remote_head)?;
    tids.resync(&repo.commit.rev);
    let mut commits = Vec::new();
    let mut overwritten = Vec::new();
    for (i, pc) in offline.iter().enumerate() {
        if done.contains(&i) {
            continue;
        }
        // The state as this commit's ops apply, over the tree.
        let mut pending: BTreeMap<String, Option<Cid>> = BTreeMap::new();
        let mut writes: Vec<(String, WriteOp)> = Vec::new();
        for (op, time) in &pc.ops {
            let path = op.path();
            let want = result_cid(op)?;
            let have = match pending.get(&path) {
                Some(v) => *v,
                None => repo.mst.get(store, &path).map_err(RepoError::from)?,
            };
            if have == want {
                continue;
            }
            if let Some(t) = touched.get(&path) {
                if *time <= t.time {
                    overwritten.push(OverwrittenRecord {
                        path,
                        cid: want,
                        time: *time,
                        side: Side::Local,
                    });
                    continue;
                }
                if !t.ours && have == t.cid {
                    overwritten.push(OverwrittenRecord {
                        path: path.clone(),
                        cid: t.cid,
                        time: t.time,
                        side: Side::Remote,
                    });
                }
            }
            writes.retain(|(p, _)| *p != path);
            pending.insert(path.clone(), want);
            let before = repo.mst.get(store, &path).map_err(RepoError::from)?;
            if let Some(w) = convert(op, before, want) {
                writes.push((path, w));
            }
        }
        if writes.is_empty() {
            continue;
        }
        let ops: Vec<WriteOp> = writes.into_iter().map(|(_, w)| w).collect();
        let rev = tids.next_after(&repo.commit.rev)?;
        let (next, diff) = repo.apply_writes(store, &ops, signer, rev)?;
        repo = next;
        result_pushed.insert(diff.commit, i);
        commits.push(diff);
    }
    Ok(RebaseResult {
        repo,
        commits,
        overwritten,
        pushed: result_pushed,
    })
}

/// Verify the remote commits from `head` back to `base`, newest first, with their CIDs:
/// each is signed with `key`, is for the base's DID, and has a rev below the one after
/// it; the oldest has a rev above the base's.
fn remote_chain(
    store: &dyn BlockStore,
    base: &Repo,
    head: Cid,
    keys: &[PublicKey],
) -> Result<Vec<(Cid, Commit)>, RebaseError> {
    let mut chain: Vec<(Cid, Commit)> = Vec::new();
    let mut cursor = head;
    while cursor != base.head {
        let mut verified = Err(RebaseError::BrokenRemoteChain);
        for key in keys {
            match verify_commit(store, &cursor, key) {
                Ok(c) => {
                    verified = Ok(c);
                    break;
                }
                Err(RepoError::BadSignature) => {}
                Err(other) => return Err(RebaseError::Repo(other)),
            }
        }
        let c = verified?;
        if c.did != base.did || chain.last().is_some_and(|(_, newer)| newer.rev <= c.rev) {
            return Err(RebaseError::BrokenRemoteChain);
        }
        let prev = c.prev.ok_or(RebaseError::BaseNotAncestor)?;
        chain.push((cursor, c));
        cursor = prev;
    }
    if chain
        .last()
        .is_some_and(|(_, oldest)| oldest.rev <= base.commit.rev)
    {
        return Err(RebaseError::BrokenRemoteChain);
    }
    Ok(chain)
}

/// The record CID an op leaves at its path (`None` for a delete).
fn result_cid(op: &WriteOp) -> Result<Option<Cid>, RebaseError> {
    Ok(match op {
        WriteOp::Create { record, .. } | WriteOp::Update { record, .. } => {
            Some(cid_for_cbor(&to_dag_cbor(record).map_err(RepoError::from)?))
        }
        WriteOp::Delete { .. } => None,
    })
}

/// The write that takes `path` from `before` (in the committed tree) to the op's result.
fn convert(op: &WriteOp, before: Option<Cid>, want: Option<Cid>) -> Option<WriteOp> {
    if before == want {
        return None;
    }
    let (collection, rkey) = match op {
        WriteOp::Create {
            collection, rkey, ..
        }
        | WriteOp::Update {
            collection, rkey, ..
        }
        | WriteOp::Delete { collection, rkey } => (collection.clone(), rkey.clone()),
    };
    Some(match (op, before) {
        (WriteOp::Create { record, .. } | WriteOp::Update { record, .. }, None) => {
            WriteOp::Create {
                collection,
                rkey,
                record: record.clone(),
            }
        }
        (WriteOp::Create { record, .. } | WriteOp::Update { record, .. }, Some(_)) => {
            WriteOp::Update {
                collection,
                rkey,
                record: record.clone(),
            }
        }
        (WriteOp::Delete { .. }, _) => WriteOp::Delete { collection, rkey },
    })
}

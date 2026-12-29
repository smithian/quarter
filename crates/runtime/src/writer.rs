//! The single write path: lease gate → commit → persist → publish.
//!
//! Every event (commit, `#identity`, `#account`, `#sync`, and the internal hydrate) is
//! a log entry `log/{n}` written create-only, where `n` is one past the last entry this
//! writer applied. That put is the commit point. Only after it succeeds is the entry
//! merged into memory and broadcast; the `head` cache is written after that.
//!
//! - Losing the race for `n` (`Exists`) means another writer holds it. If the entry
//!   there is this writer's own (a put retried after it landed, or one that reported
//!   failure but landed), it is adopted. Otherwise the writer is fenced: every later
//!   call fails with `HeadMoved` until a reboot.
//! - A put that fails is kept as pending: it may still land. The next call resolves it
//!   first, adopting it if it did.
//! - Bucket I/O inside `apply` is bounded by `min(signing time left, 10 s)`. The
//!   residual risk is a put that lands after its timeout: it is adopted by the next
//!   call (or the next boot), so it can become visible after the lease window it was
//!   signed in. The device's rebase absorbs that case (design review S12).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use ipld_core::cid::Cid;
use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore, StoreError};
use pdsswarm_core::car::read_car;
use pdsswarm_core::clock::Clock;
use pdsswarm_core::crypto::{PublicKey, SigningKey};
use pdsswarm_core::dagcbor::{cid_for_cbor, from_dag_cbor, to_dag_cbor};
use pdsswarm_core::lease::LeaseState;
use pdsswarm_core::repo::{verify_commit, Repo, RepoError, WriteOp};
use pdsswarm_core::seq::{check_seq, SeqError, SeqGenerator};
use pdsswarm_core::sync::{verify_and_apply, CommitEvent};
use pdsswarm_core::tid::{Tid, TidError, TidGenerator};
use pdsswarm_core::Ipld;
use rand_core::OsRng;
use tokio::sync::broadcast;

use crate::bucket::{rfc3339, Bucket, BucketError, Head, LogEntry, LogEntryKind};
use crate::keyslot::KeySlot;
use crate::repo_state::{blob_refs, repo_blob_refs, BootError, Overlay, RepoState};

/// The longest any single bucket operation inside the writer may take.
pub const MAX_IO: Duration = Duration::from_secs(10);

/// What a write does to one record.
#[derive(Clone, Debug, PartialEq)]
pub enum WriteSpec {
    Exact(WriteOp),
    /// Create if absent, update if present: resolved under the writer lock.
    Upsert {
        collection: String,
        rkey: String,
        record: Ipld,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Write {
    pub op: WriteSpec,
    /// `Some(expected)`: the record's current CID must be `expected` (`None` = absent).
    pub swap_record: Option<Option<Cid>>,
}

impl Write {
    pub fn new(op: WriteOp) -> Write {
        Write {
            op: WriteSpec::Exact(op),
            swap_record: None,
        }
    }

    pub fn upsert(collection: &str, rkey: &str, record: Ipld) -> Write {
        Write {
            op: WriteSpec::Upsert {
                collection: collection.to_string(),
                rkey: rkey.to_string(),
                record,
            },
            swap_record: None,
        }
    }

    fn path(&self) -> String {
        match &self.op {
            WriteSpec::Exact(op) => op.path(),
            WriteSpec::Upsert {
                collection, rkey, ..
            } => format!("{collection}/{rkey}"),
        }
    }

    /// The concrete op, given the record's current CID.
    fn resolve(&self, current: Option<Cid>) -> WriteOp {
        match &self.op {
            WriteSpec::Exact(op) => op.clone(),
            WriteSpec::Upsert {
                collection,
                rkey,
                record,
            } => {
                let (collection, rkey, record) = (collection.clone(), rkey.clone(), record.clone());
                match current {
                    Some(_) => WriteOp::Update {
                        collection,
                        rkey,
                        record,
                    },
                    None => WriteOp::Create {
                        collection,
                        rkey,
                        record,
                    },
                }
            }
        }
    }
}

/// What one read of the lease allows a commit (LOW-4(a)).
struct SigningWindow {
    /// How long bucket I/O may take: the signing time left, at most [`MAX_IO`].
    io: Duration,
    /// The lease's start (µs): no rev before it.
    not_before: u64,
    /// The lease's end, `expires - skew` (µs): no rev at or after it.
    end: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitOutcome {
    pub commit: Cid,
    pub rev: Tid,
    pub seq: u64,
    /// Per write: the record's `at://` URI and its new CID (`None` for a delete).
    pub results: Vec<(String, Option<Cid>)>,
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error("no valid signing lease")]
    ReadOnly,
    #[error("the repo has not been hydrated")]
    NotHydrated,
    #[error("another writer holds the bucket")]
    HeadMoved,
    #[error("swap did not match")]
    InvalidSwap,
    #[error("bucket operation timed out")]
    Timeout,
    #[error("the bucket is already hydrated")]
    AlreadyHydrated,
    #[error("bad repo: {0}")]
    BadRepo(String),
    #[error(transparent)]
    Repo(#[from] RepoError),
    #[error(transparent)]
    Tid(#[from] TidError),
    #[error(transparent)]
    Seq(#[from] SeqError),
    #[error(transparent)]
    Bucket(#[from] BucketError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Boot(#[from] BootError),
}

/// Why a push of device-signed commits failed.
#[derive(Debug)]
pub enum PushError<E> {
    /// The caller's gate refused it.
    Gate(E),
    /// Commit `index` does not verify on top of the state before it.
    Invalid {
        index: usize,
        reason: String,
    },
    Write(WriteError),
}

/// What gates commit signing.
pub struct Signing {
    pub keyslot: Arc<KeySlot>,
    pub lease: Arc<Mutex<LeaseState>>,
    /// The holder id leases must name: the bucket's.
    pub holder: String,
}

/// An entry ready to persist, with what publishing it changes in memory.
struct Prepared {
    entry: LogEntry,
    extra: Vec<(Cid, Vec<u8>)>,
    repo: Option<Repo>,
}

/// State touched only under the writer lock.
pub struct Core {
    tids: TidGenerator,
    seqs: SeqGenerator,
    fenced: bool,
    /// Entries whose put failed but may have landed, all for the same `n`.
    pending: Vec<Prepared>,
    /// A snapshot of the state after the last entry, to be named by the next entry.
    pending_snapshot: Option<String>,
}

pub struct Writer {
    core: tokio::sync::Mutex<Core>,
    state: RwLock<RepoState>,
    bucket: Bucket,
    clock: Arc<dyn Clock>,
    signing: Signing,
    events: broadcast::Sender<Arc<LogEntry>>,
    snapshot_every: u64,
}

impl Writer {
    pub fn new(
        state: RepoState,
        bucket: Bucket,
        clock: Arc<dyn Clock>,
        signing: Signing,
        events: broadcast::Sender<Arc<LogEntry>>,
        snapshot_every: u64,
    ) -> Writer {
        let core = Core {
            tids: TidGenerator::new(clock.clone(), &mut OsRng),
            seqs: SeqGenerator::new(clock.clone()).with_floor(state.last_seq),
            fenced: false,
            pending: Vec::new(),
            pending_snapshot: None,
        };
        Writer {
            core: tokio::sync::Mutex::new(core),
            state: RwLock::new(state),
            bucket,
            clock,
            signing,
            events,
            snapshot_every: snapshot_every.max(1),
        }
    }

    /// The in-memory state, for reads. Only published entries are in it.
    pub fn read(&self) -> RwLockReadGuard<'_, RepoState> {
        self.state.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_state(&self) -> RwLockWriteGuard<'_, RepoState> {
        self.state.write().unwrap_or_else(|e| e.into_inner())
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<LogEntry>> {
        self.events.subscribe()
    }

    pub fn bucket(&self) -> &Bucket {
        &self.bucket
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    pub fn signing(&self) -> &Signing {
        &self.signing
    }

    /// Hold the writer lock: no entry is persisted while the guard lives.
    pub async fn lock(&self) -> tokio::sync::MutexGuard<'_, Core> {
        self.core.lock().await
    }

    /// Commit `writes` as one commit. Swaps and upserts are resolved under the lock.
    pub async fn apply(
        &self,
        writes: Vec<Write>,
        swap_commit: Option<Cid>,
    ) -> Result<CommitOutcome, WriteError> {
        let mut core = self.core.lock().await;
        // Without a lease, adopt nothing: a released runtime broadcasts nothing more.
        self.signing.keyslot.signer().ok_or(WriteError::ReadOnly)?;
        {
            let head_rev = self.read().repo.as_ref().map(|r| r.commit.rev);
            let head_rev = head_rev.ok_or(WriteError::NotHydrated)?;
            self.signing_window(&head_rev).ok_or(WriteError::ReadOnly)?;
        }
        self.check_fence(&mut core).await?;
        // Each retry follows the adoption of a pending entry, which empties `pending`,
        // so this runs at most twice.
        loop {
            let key = self.signing.keyslot.signer().ok_or(WriteError::ReadOnly)?;
            let head_rev = self
                .read()
                .repo
                .as_ref()
                .map(|r| r.commit.rev)
                .ok_or(WriteError::NotHydrated)?;
            let w = self.signing_window(&head_rev).ok_or(WriteError::ReadOnly)?;
            let rev = core.tids.next_after(&head_rev)?;
            // The commit's rev stays inside the lease it is signed under (LOW-4(a),
            // decided 2026-12-28). A refusal leaves the rev generator at the head, so
            // refused commits never push later revs past a renewed lease (B2-P4).
            if rev.micros() < w.not_before || rev.micros() >= w.end {
                core.tids.resync(&head_rev);
                return Err(WriteError::ReadOnly);
            }
            let (p, outcome) = self.prepare_commit(&mut core, &key, rev, &writes, swap_commit)?;
            if !self.persist(&mut core, p, w.io).await? {
                return Ok(outcome);
            }
        }
    }

    /// Append a non-commit event (`#identity`, `#account`, `#sync`). No lease needed:
    /// it signs nothing.
    pub async fn emit(&self, kind: LogEntryKind) -> Result<u64, WriteError> {
        let mut core = self.core.lock().await;
        self.check_fence(&mut core).await?;
        loop {
            if self.read().repo.is_none() {
                return Err(WriteError::NotHydrated);
            }
            let p = self.prepare_entry(&mut core, kind.clone(), Vec::new(), None)?;
            let seq = p.entry.seq;
            if !self.persist(&mut core, p, MAX_IO).await? {
                return Ok(seq);
            }
        }
    }

    /// Append commits the device signed offline (spec § The lease protocol, offline
    /// push). Under the writer lock: `gate` runs first (the caller's lease checks), then
    /// any pending entry is resolved, then every commit is verified on top of the one
    /// before it, then each is persisted and published in order. Commits up to and including the current head are skipped, so
    /// a retry after a partial failure completes the push. Nothing is written unless the
    /// whole remaining chain verifies; a bucket failure at commit k leaves the head at
    /// commit k − 1.
    pub async fn push<E>(
        &self,
        events: &[CommitEvent],
        key: &PublicKey,
        gate: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), PushError<E>> {
        let mut core = self.core.lock().await;
        // The lease first: without one, adopt nothing.
        gate().map_err(PushError::Gate)?;
        self.check_fence(&mut core)
            .await
            .map_err(PushError::Write)?;
        // A restart follows the adoption of a pending entry (it moved the head), which
        // empties `pending`, so this runs at most twice.
        'verify: loop {
            for (kind, extra, repo) in self.verify_chain(events, key)? {
                let p = self
                    .prepare_entry(&mut core, kind, extra, Some(repo))
                    .map_err(PushError::Write)?;
                if self
                    .persist(&mut core, p, MAX_IO)
                    .await
                    .map_err(PushError::Write)?
                {
                    continue 'verify;
                }
            }
            return Ok(());
        }
    }

    /// Verify `events` in order on top of the head, skipping those up to the head.
    #[allow(clippy::type_complexity)]
    fn verify_chain<E>(
        &self,
        events: &[CommitEvent],
        key: &PublicKey,
    ) -> Result<Vec<(LogEntryKind, Vec<(Cid, Vec<u8>)>, Repo)>, PushError<E>> {
        let st = self.read();
        let mut cur = st
            .repo
            .clone()
            .ok_or(PushError::Write(WriteError::NotHydrated))?;
        let start = events
            .iter()
            .position(|e| e.commit == cur.head)
            .map_or(0, |i| i + 1);
        let mut layer = Overlay::new(&st.store);
        let mut seen = st.blob_refs.clone();
        let mut out = Vec::new();
        for (index, ev) in events.iter().enumerate().skip(start) {
            let invalid = |reason: String| PushError::Invalid { index, reason };
            let mut ov = Overlay::new(&layer);
            let next = verify_and_apply(&mut ov, &cur, ev, key, &*self.clock)
                .map_err(|e| invalid(e.to_string()))?;
            // Boot's rule (`RepoState::apply_entry`): every logged commit names the one
            // before it.
            if next.commit.prev != Some(cur.head) {
                return Err(invalid("commit prev is not the head".into()));
            }
            let mut refs = BTreeSet::new();
            for cid in ev.ops.iter().filter_map(|op| op.cid) {
                let bytes = ov
                    .get(&cid)
                    .ok()
                    .flatten()
                    .ok_or_else(|| invalid(format!("record {cid} missing")))?;
                let rec: Ipld = from_dag_cbor(&bytes).map_err(|e| invalid(e.to_string()))?;
                blob_refs(&rec, &mut refs);
            }
            let blobs: Vec<Cid> = refs.difference(&seen).copied().collect();
            seen.extend(blobs.iter().copied());
            let extra = ov.extra.into_blocks();
            layer
                .extra
                .put_many(extra.clone())
                .map_err(|e| invalid(e.to_string()))?;
            let kind = LogEntryKind::Commit {
                did: st.did.clone(),
                event: Box::new(ev.clone()),
                blobs,
            };
            out.push((kind, extra, next.clone()));
            cur = next;
        }
        Ok(out)
    }

    /// Hydrate an empty bucket from a device-built repo CAR, whose root commit must
    /// verify with `key`. The first seq is `max(seq_floor, now)`.
    pub async fn hydrate(
        &self,
        car: &[u8],
        seq_floor: u64,
        key: &PublicKey,
    ) -> Result<LogEntry, WriteError> {
        // A floor from beyond the clock would carry every later seq with it, past 2^53
        // in the end (decided 2026-12-25).
        check_seq(seq_floor, self.clock.now_micros())?;
        let mut core = self.core.lock().await;
        if core.fenced {
            return Err(WriteError::HeadMoved);
        }
        if self.read().n != 0 {
            return Err(WriteError::AlreadyHydrated);
        }
        let bad = |e: &dyn std::fmt::Display| WriteError::BadRepo(e.to_string());
        let (roots, blocks) = read_car(car).map_err(|e| bad(&e))?;
        let root = *roots.first().ok_or_else(|| bad(&"no root"))?;
        let mut store = MemoryBlockStore::new();
        store.put_many(blocks)?;
        let commit = verify_commit(&store, &root, key).map_err(|e| bad(&e))?;
        let did = self.read().did.clone();
        if commit.did != did {
            return Err(bad(&"commit is for another DID"));
        }
        let repo = Repo::load(&store, root)?;
        // Every node and record must be present.
        repo.export_car(&store).map_err(|e| bad(&e))?;
        let blobs = repo_blob_refs(&store, &repo)?;
        // A hydrate whose log put landed but reported failure: the bucket is taken.
        if timed(MAX_IO, self.bucket.get_log(1)).await?.is_some() {
            self.reload(&mut core).await?;
            return Err(WriteError::AlreadyHydrated);
        }
        let snapshot = timed(MAX_IO, self.bucket.put_snapshot(0, &root, car.to_vec())).await?;
        let seq = seq_floor.max(self.clock.now_micros());
        core.seqs = SeqGenerator::new(self.clock.clone()).with_floor(seq);
        let entry = LogEntry {
            n: 1,
            seq,
            time: rfc3339(self.clock.now_micros()),
            snapshot: Some(snapshot),
            kind: LogEntryKind::Hydrate {
                did,
                commit: root,
                rev: commit.rev,
                blobs: blobs.into_iter().collect(),
            },
        };
        let p = Prepared {
            entry: entry.clone(),
            extra: store.into_blocks(),
            repo: Some(repo),
        };
        match timed(MAX_IO, self.bucket.append_log(&entry)).await {
            Ok(()) => {}
            Err(WriteError::Bucket(BucketError::Exists)) => {
                if self.bucket.get_log(1).await?.as_ref() != Some(&entry) {
                    // Another runtime hydrated this bucket: load what it wrote.
                    self.reload(&mut core).await?;
                    return Err(WriteError::AlreadyHydrated);
                }
            }
            Err(e) => return Err(e),
        }
        self.publish(&mut core, p).await;
        Ok(entry)
    }

    /// Replace the in-memory state with what the bucket holds.
    async fn reload(&self, core: &mut Core) -> Result<(), WriteError> {
        let did = self.read().did.clone();
        let st = RepoState::boot(&self.bucket, &did).await?;
        core.seqs = SeqGenerator::new(self.clock.clone()).with_floor(st.last_seq);
        *self.write_state() = st;
        Ok(())
    }

    /// Leave no put in doubt: resolve any pending entry, and if one is still unresolved
    /// (its put may yet land, however late), take its slot with a `Closed` entry, then
    /// resolve again. Afterwards the in-memory head is the bucket's, and no put of this
    /// writer's can land behind it. `release` runs this before naming the head.
    pub async fn settle(&self, core: &mut Core) -> Result<(), WriteError> {
        self.check_fence(core).await?;
        // A retry follows an adoption, which empties `pending`: this runs at most twice.
        while !core.pending.is_empty() {
            let did = self.read().did.clone();
            let p = self.prepare_entry(core, LogEntryKind::Closed { did }, Vec::new(), None)?;
            self.persist(core, p, MAX_IO).await?;
        }
        Ok(())
    }

    /// `HeadMoved` if fenced; otherwise resolve any pending entry.
    async fn check_fence(&self, core: &mut Core) -> Result<(), WriteError> {
        if core.fenced {
            return Err(WriteError::HeadMoved);
        }
        let Some(n) = core.pending.first().map(|p| p.entry.n) else {
            return Ok(());
        };
        match timed(MAX_IO, self.bucket.get_log(n)).await? {
            // Not landed (yet): keep it pending.
            None => Ok(()),
            Some(theirs) => self.adopt_or_fence(core, &theirs).await,
        }
    }

    /// Entry `theirs` holds the `n` this writer's pending entries were for: adopt the
    /// one that matches, or fence.
    async fn adopt_or_fence(&self, core: &mut Core, theirs: &LogEntry) -> Result<(), WriteError> {
        match core.pending.iter().position(|p| &p.entry == theirs) {
            Some(i) => {
                let p = core.pending.swap_remove(i);
                // The others were for this same `n`, which is now taken: they can never
                // land.
                core.pending.clear();
                self.publish(core, p).await;
                Ok(())
            }
            None => {
                core.fenced = true;
                Err(WriteError::HeadMoved)
            }
        }
    }

    /// The window a commit on `head_rev` may be signed in, or `None` if this runtime
    /// may not sign at all. Read under one acquisition of the lease lock, so the I/O
    /// bound and the lease's span are those of one lease (LOW-4(a)).
    fn signing_window(&self, head_rev: &Tid) -> Option<SigningWindow> {
        let lease = self.signing.lease.lock().unwrap_or_else(|e| e.into_inner());
        if !lease.may_sign(&self.signing.holder, &*self.clock, Some(head_rev)) {
            return None;
        }
        let cur = lease.current()?;
        let end = cur.expires.saturating_sub(lease.skew_for(cur));
        let left = end.saturating_sub(self.clock.now_micros());
        Some(SigningWindow {
            io: Duration::from_micros(left).min(MAX_IO),
            not_before: cur.not_before,
            end,
        })
    }

    fn prepare_entry(
        &self,
        core: &mut Core,
        kind: LogEntryKind,
        extra: Vec<(Cid, Vec<u8>)>,
        repo: Option<Repo>,
    ) -> Result<Prepared, WriteError> {
        let n = self.read().n + 1;
        Ok(Prepared {
            entry: LogEntry {
                n,
                seq: core.seqs.next()?,
                time: rfc3339(self.clock.now_micros()),
                snapshot: core.pending_snapshot.clone(),
                kind,
            },
            extra,
            repo,
        })
    }

    fn prepare_commit(
        &self,
        core: &mut Core,
        key: &SigningKey,
        rev: Tid,
        writes: &[Write],
        swap_commit: Option<Cid>,
    ) -> Result<(Prepared, CommitOutcome), WriteError> {
        let st = self.read();
        let repo = st.repo.as_ref().ok_or(WriteError::NotHydrated)?;
        if swap_commit.is_some_and(|c| c != repo.head) {
            return Err(WriteError::InvalidSwap);
        }
        let mut ops = Vec::with_capacity(writes.len());
        for w in writes {
            let current = repo
                .mst
                .get(&st.store, &w.path())
                .map_err(RepoError::from)?;
            if w.swap_record.is_some_and(|want| want != current) {
                return Err(WriteError::InvalidSwap);
            }
            ops.push(w.resolve(current));
        }
        let mut ov = Overlay::new(&st.store);
        let (next, diff) = repo.apply_writes(&mut ov, &ops, key, rev)?;
        let event = diff.to_event(&ov)?;
        let mut refs = BTreeSet::new();
        let mut results = Vec::with_capacity(ops.len());
        for op in &ops {
            let cid = match op {
                WriteOp::Create { record, .. } | WriteOp::Update { record, .. } => {
                    blob_refs(record, &mut refs);
                    Some(cid_for_cbor(&to_dag_cbor(record).map_err(RepoError::from)?))
                }
                WriteOp::Delete { .. } => None,
            };
            results.push((format!("at://{}/{}", st.did, op.path()), cid));
        }
        let blobs = refs.difference(&st.blob_refs).copied().collect();
        let outcome = CommitOutcome {
            commit: next.head,
            rev,
            seq: 0,
            results,
        };
        let kind = LogEntryKind::Commit {
            did: st.did.clone(),
            event: Box::new(event),
            blobs,
        };
        let extra = ov.extra.into_blocks();
        drop(st);
        let p = self.prepare_entry(core, kind, extra, Some(next))?;
        let outcome = CommitOutcome {
            seq: p.entry.seq,
            ..outcome
        };
        Ok((p, outcome))
    }

    /// Put the entry; publish it once durable. `Ok(true)` asks the caller to retry:
    /// a pending entry of this writer's took `n` and has now been published.
    async fn persist(
        &self,
        core: &mut Core,
        p: Prepared,
        bound: Duration,
    ) -> Result<bool, WriteError> {
        match timed(bound, self.bucket.append_log(&p.entry)).await {
            Ok(()) => {
                core.pending.clear();
                self.publish(core, p).await;
                Ok(false)
            }
            Err(WriteError::Bucket(BucketError::Exists)) => {
                let theirs = timed(MAX_IO, self.bucket.get_log(p.entry.n)).await?;
                match theirs {
                    // Our own put, retried after it landed.
                    Some(e) if e == p.entry => {
                        core.pending.clear();
                        self.publish(core, p).await;
                        Ok(false)
                    }
                    Some(e) => self.adopt_or_fence(core, &e).await.map(|()| true),
                    None => {
                        core.fenced = true;
                        Err(WriteError::HeadMoved)
                    }
                }
            }
            Err(e) => {
                core.pending.push(p);
                Err(e)
            }
        }
    }

    /// Merge a durable entry into memory, broadcast it, then refresh the head cache and
    /// take a snapshot if one is due. Failures after the merge are not the caller's:
    /// the entry is already committed.
    async fn publish(&self, core: &mut Core, p: Prepared) {
        let entry = Arc::new(p.entry);
        {
            let mut st = self.write_state();
            // The overlay hash-checked every block as it was written.
            st.store
                .put_many(p.extra)
                .expect("overlay blocks are hash-checked");
            if let Some(repo) = p.repo {
                st.repo = Some(repo);
            }
            match &entry.kind {
                LogEntryKind::Commit { blobs, .. } | LogEntryKind::Hydrate { blobs, .. } => {
                    st.blob_refs.extend(blobs.iter().copied())
                }
                _ => {}
            }
            if let Some(key) = &entry.snapshot {
                st.snapshot_key = Some(key.clone());
                st.snapshot_base = entry.n - 1;
                core.pending_snapshot = None;
            }
            st.n = entry.n;
            st.last_seq = entry.seq;
        }
        let _ = self.events.send(entry);
        let head = {
            let st = self.read();
            st.repo.as_ref().map(|r| Head {
                n: st.n,
                commit: r.head,
                rev: r.commit.rev,
                seq: st.last_seq,
                snapshot: st.snapshot_key.clone().unwrap_or_default(),
            })
        };
        if let Some(head) = head {
            // A cache: boot repairs it from the log if this fails.
            let _ = timed(MAX_IO, self.bucket.write_head(&head)).await;
        }
        self.maybe_snapshot(core).await;
    }

    async fn maybe_snapshot(&self, core: &mut Core) {
        if core.pending_snapshot.is_some() {
            return;
        }
        let (n, root, car) = {
            let st = self.read();
            let Some(repo) = st.repo.as_ref() else {
                return;
            };
            if st.n - st.snapshot_base < self.snapshot_every {
                return;
            }
            match repo.export_car(&st.store) {
                Ok(car) => (st.n, repo.head, car),
                Err(_) => return,
            }
        };
        // On failure, the next entry tries again.
        if let Ok(key) = timed(MAX_IO, self.bucket.put_snapshot(n, &root, car)).await {
            core.pending_snapshot = Some(key);
        }
    }
}

async fn timed<T>(
    bound: Duration,
    f: impl std::future::Future<Output = Result<T, BucketError>>,
) -> Result<T, WriteError> {
    match tokio::time::timeout(bound, f).await {
        Ok(r) => r.map_err(WriteError::from),
        Err(_) => Err(WriteError::Timeout),
    }
}

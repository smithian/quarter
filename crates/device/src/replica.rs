//! The replica follower: keeps the device's copy of the repo, blobs and account state
//! current from the runtime's firehose, and never rolls it back (spec § Replica and
//! sync, decided 2026-12-21).
//!
//! Only the follower moves the replica head and the cursor (design review B3). A
//! `#commit` moves the head only if it verifies and extends the head; it lands in one
//! store transaction with the cursor. Anything that would move the copy backwards or
//! sideways — a bad signature, a broken chain, a non-increasing rev, a `#sync` to
//! another head, a cursor the runtime cannot serve — halts the follower with the head
//! and cursor unchanged. Only `pdsswarm resync --accept-runtime` ([`Replica::adopt_runtime`])
//! clears a halt, and only by moving forward, or, for a halt on a frame's seq
//! when the runtime serves the replica's own repo, by replaying the runtime's log.
//!
//! The key commits verify under changes only by [`Replica::switch_key`], which a repo-key
//! rotation calls once the follower has every commit signed with the old key. On
//! `#identity` the follower re-reads the directory (when it has one): an atproto key
//! this vault does not hold halts it, since another key holder changed the DID
//! (decided 2026-12-22).

use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;

use futures::StreamExt;
use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::car::read_car;
use pdsswarm_core::clock::Clock;
use pdsswarm_core::crypto::PublicKey;
use pdsswarm_core::frame::Frame;
use pdsswarm_core::rebase::{OverwrittenRecord, Side};
use pdsswarm_core::repo::{verify_commit, Repo};
use pdsswarm_core::seq::check_seq;
use pdsswarm_core::sync::{verify_and_apply, CommitEvent};
use pdsswarm_core::tid::Tid;
use pdsswarm_core::Cid;
use tokio::sync::watch;

use crate::client::{ClientError, Heard, RuntimeClient};
use crate::plc::{PlcClient, PlcClientError};
use crate::store::{Store, StoreError, Tx};
use crate::vault::Vault;

/// Why the follower halts when the DID's atproto key changes to a key this vault does
/// not hold.
pub const FOREIGN_KEY_HALT: &str = "repo key changed by another key holder";

/// Why the follower halts when the directory's answer on `#identity` will not change on
/// a retry (no log, a tombstone, a redirect, a log that does not validate).
pub const IDENTITY_UNREADABLE_HALT: &str = "the DID's directory answer cannot be checked";

/// The first reconnect delay; it doubles up to [`MAX_BACKOFF`].
pub const MIN_BACKOFF: Duration = Duration::from_secs(1);
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum ReplicaError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error("the store has no replica head")]
    NoReplica,
    #[error("refused: {0}")]
    Refused(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    /// How long the runtime may hold events the device has not seen: 0 while the
    /// follower hears from it (a frame or a pong on a live connection), else the time
    /// since it last did. A connection that only accepted, and stays silent, is not
    /// heard (MED-7).
    pub lag_micros: u64,
    /// When the follower last applied a frame (device clock).
    pub last_event: Option<u64>,
    pub halted: Option<String>,
    /// The last `#account` said the account is inactive (its status, or "inactive").
    pub inactive: Option<String>,
}

#[derive(Default)]
struct Live {
    /// The current connection has carried something.
    connected: bool,
    /// When the follower last heard from the runtime (device clock).
    last_contact: Option<u64>,
    last_event: Option<u64>,
    inactive: Option<String>,
}

pub struct Replica {
    store: Arc<Mutex<Store>>,
    client: Arc<RuntimeClient>,
    atproto_key: RwLock<PublicKey>,
    clock: Arc<dyn Clock>,
    live: Mutex<Live>,
    /// Where `#identity` is checked, if anywhere.
    directory: Option<(PlcClient, Arc<Vault>)>,
    /// Tests: awaited at the start of every blob fetch.
    #[cfg(feature = "testkit")]
    before_fetch: Mutex<Option<FetchHook>>,
}

/// A test hook awaited before each blob fetch.
#[cfg(feature = "testkit")]
pub type FetchHook = Arc<dyn Fn() -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

/// `f`, or `None` once `stop` says stop: no network wait outlasts a pause (A2-R1).
async fn unless_stopped<T>(
    stop: &mut watch::Receiver<bool>,
    f: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        _ = stop.wait_for(|s| *s) => None,
        v = f => Some(v),
    }
}

/// What an `#identity` check found.
enum Checked {
    /// The DID's atproto key is one this vault holds.
    Fine,
    /// The directory could not be read: nothing decided.
    Unread,
    /// Another key holder changed the key: halted.
    Halted,
}

/// What handling one frame did.
enum Step {
    Continue,
    /// A commit was applied over a head at this rev: fetch the blobs it brought.
    Applied(Tid),
    /// Account state may have changed: pull it.
    PullAccount,
    /// The DID document may have changed at this seq: check its atproto key, move the
    /// cursor past the frame, then pull.
    Identity(u64),
    Halted,
}

impl Replica {
    pub fn new(
        store: Arc<Mutex<Store>>,
        client: Arc<RuntimeClient>,
        atproto_key: PublicKey,
        clock: Arc<dyn Clock>,
    ) -> Replica {
        Replica {
            store,
            client,
            atproto_key: RwLock::new(atproto_key),
            clock,
            live: Mutex::new(Live::default()),
            directory: None,
            #[cfg(feature = "testkit")]
            before_fetch: Mutex::new(None),
        }
    }

    /// Tests: await `hook` at the start of every blob fetch.
    #[cfg(feature = "testkit")]
    pub fn set_before_fetch(&self, hook: FetchHook) {
        *self.before_fetch.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    /// Check the DID's atproto key in `plc` on every `#identity`; `vault` says which
    /// keys are this device's.
    pub fn with_directory(mut self, plc: PlcClient, vault: Arc<Vault>) -> Replica {
        self.directory = Some((plc, vault));
        self
    }

    /// The key commits must verify under.
    pub fn key(&self) -> PublicKey {
        self.atproto_key
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Verify commits under `new` from now on. A repo-key rotation calls this once the
    /// follower holds every commit signed with the old key (the release's head), or at
    /// once when cut off.
    pub fn switch_key(&self, new: PublicKey) {
        *self.atproto_key.write().unwrap_or_else(|e| e.into_inner()) = new;
    }

    /// `#identity`: the directory's atproto key must be one this vault holds. Adopt it
    /// if it is; halt if not. A failed read changes nothing and decides nothing: the
    /// frame is read again (HIGH-11).
    async fn check_identity(&self) -> Result<Checked, ReplicaError> {
        let Some((plc, vault)) = &self.directory else {
            return Ok(Checked::Fine);
        };
        let state = match plc.state(&self.client.did).await {
            Ok(s) => s,
            // No answer, or a 5xx: read again.
            Err(e @ PlcClientError::Transport(_)) => {
                eprintln!("pdsswarm: #identity: the directory read failed: {e}; reading it again");
                return Ok(Checked::Unread);
            }
            // An answer a retry will not change (no log, a tombstone, a redirect, a log
            // that does not validate): halted, with why (A2-R2).
            Err(e) => {
                self.halt(&format!("{IDENTITY_UNREADABLE_HALT}: {e}"))?;
                return Ok(Checked::Halted);
            }
        };
        let Some(key) = state.verification_methods.get("atproto") else {
            self.halt(&format!("{FOREIGN_KEY_HALT}: the DID has no atproto key"))?;
            return Ok(Checked::Halted);
        };
        if *key == self.key().to_did_key() {
            return Ok(Checked::Fine);
        }
        match PublicKey::from_did_key(key) {
            Ok(k) if vault.holds_repo_key(key) => {
                self.switch_key(k);
                Ok(Checked::Fine)
            }
            _ => {
                self.halt(&format!("{FOREIGN_KEY_HALT}: {key}"))?;
                Ok(Checked::Halted)
            }
        }
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn health(&self) -> Health {
        let now = self.clock.now_micros();
        let halted = self.store().halt().ok().flatten();
        let live = self.live();
        let lag_micros = match (live.connected, live.last_contact) {
            (true, _) => 0,
            (false, Some(t)) => now.saturating_sub(t),
            (false, None) => now,
        };
        Health {
            lag_micros,
            last_event: live.last_event,
            halted,
            inactive: live.inactive.clone(),
        }
    }

    /// The runtime is heard: a frame was handled, or a pong came with nothing left
    /// unhandled. A reconnect that only replays a frame the follower could not handle
    /// (an `#identity` the directory did not answer) is not contact, so lag shows the
    /// stall (A2-R2).
    fn heard(&self) {
        let now = self.clock.now_micros();
        let mut live = self.live();
        live.connected = true;
        live.last_contact = Some(now);
    }

    /// The connection is gone: lag counts from when the runtime was last heard.
    fn disconnected(&self) {
        self.live().connected = false;
    }

    fn halt(&self, reason: &str) -> Result<(), StoreError> {
        eprintln!("pdsswarm: replica follower halted: {reason}");
        self.store().transaction(|tx| tx.set_halt(reason))
    }

    /// Follow the firehose until `shutdown` turns true or the follower halts. Reconnects
    /// with backoff on transport errors only.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) -> Result<(), ReplicaError> {
        let mut backoff = MIN_BACKOFF;
        // A frame was left unhandled: until one is handled, nothing counts as contact.
        let mut stuck = false;
        loop {
            if *shutdown.borrow() || self.store().halt()?.is_some() {
                return Ok(());
            }
            if self.store().replica_head()?.is_none() {
                return Err(ReplicaError::NoReplica);
            }
            let cursor = self.store().cursor()?.unwrap_or(0);
            let Some(subscribed) =
                unless_stopped(&mut shutdown, self.client.subscribe_heard(Some(cursor))).await
            else {
                return Ok(());
            };
            match subscribed {
                Ok(mut frames) => {
                    loop {
                        let next = tokio::select! {
                            _ = shutdown.changed() => {
                                self.disconnected();
                                return Ok(());
                            }
                            f = frames.next() => f,
                        };
                        let frame = match next {
                            None => break,
                            Some(Err(e)) if e.is_unreachable() => break,
                            Some(Err(e)) => {
                                self.halt(&format!("undecodable frame: {e}"))?;
                                self.disconnected();
                                return Ok(());
                            }
                            Some(Ok(Heard::Alive)) => {
                                if !stuck {
                                    self.heard();
                                }
                                continue;
                            }
                            Some(Ok(Heard::Frame(f))) => f,
                        };
                        self.note_account(&frame);
                        // Each network wait below gives way to a stop, so a pause is
                        // prompt (A2-R1); what it cuts short is fetched again later.
                        let stopped = match self.handle(frame)? {
                            Step::Continue => false,
                            Step::Applied(prev) => {
                                unless_stopped(&mut shutdown, self.fetch_blobs(Some(&prev)))
                                    .await
                                    .is_none()
                            }
                            Step::PullAccount => {
                                unless_stopped(&mut shutdown, self.pull_account_state())
                                    .await
                                    .is_none()
                            }
                            Step::Identity(seq) => {
                                match unless_stopped(&mut shutdown, self.check_identity())
                                    .await
                                    .transpose()?
                                {
                                    None => true,
                                    Some(Checked::Fine) => {
                                        self.pass_identity(seq)?;
                                        unless_stopped(&mut shutdown, self.pull_account_state())
                                            .await
                                            .is_none()
                                    }
                                    // The cursor stays short of the frame: reconnected
                                    // after the backoff, the runtime sends it again.
                                    Some(Checked::Unread) => {
                                        stuck = true;
                                        break;
                                    }
                                    Some(Checked::Halted) => {
                                        self.disconnected();
                                        return Ok(());
                                    }
                                }
                            }
                            Step::Halted => {
                                self.disconnected();
                                return Ok(());
                            }
                        };
                        if stopped {
                            self.disconnected();
                            return Ok(());
                        }
                        // A frame handled: the backoff starts over (not on an
                        // `#identity` still unread, so its retries back off).
                        backoff = MIN_BACKOFF;
                        stuck = false;
                        self.heard();
                        self.live().last_event = Some(self.clock.now_micros());
                    }
                    self.disconnected();
                }
                Err(e) => eprintln!("pdsswarm: firehose connect failed: {e}"),
            }
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// Apply one frame to the store.
    fn handle(&self, frame: Frame) -> Result<Step, ReplicaError> {
        let did = self.client.did.clone();
        // The cursor is a position in the log of the runtime followed (S9).
        let hostname = &self.client.hostname;
        let key = self.key();
        let clock = self.clock.clone();
        let mut store = self.store();
        let seq = match &frame {
            Frame::Commit { seq, .. }
            | Frame::Sync { seq, .. }
            | Frame::Identity { seq, .. }
            | Frame::Account { seq, .. } => Some(*seq),
            _ => None,
        };
        let step = store.transaction(|tx| {
            // A seq from beyond the clock, or at or above 2^53, would poison the cursor
            // and the next rebuild's floor: a bad frame (decided 2026-12-25).
            if let Some(seq) = seq {
                if let Err(e) = check_seq(seq, clock.now_micros()) {
                    tx.set_halt(&format!("{SEQ_HALT}{seq}: {e}"))?;
                    return Ok(Step::Halted);
                }
            }
            let cursor = tx.cursor()?;
            // A frame at or below the cursor was applied already.
            let seen = |seq: u64| cursor.is_some_and(|c| seq <= c);
            match frame {
                Frame::Commit {
                    seq, repo, event, ..
                } => {
                    if seen(seq) {
                        return Ok(Step::Continue);
                    }
                    if repo != did {
                        tx.set_halt(&format!("#commit {seq} is for {repo}"))?;
                        return Ok(Step::Halted);
                    }
                    apply_commit(tx, hostname, seq, &event, &key, &*clock)
                }
                Frame::Sync {
                    seq,
                    did: d,
                    blocks,
                    rev,
                    ..
                } => {
                    if seen(seq) {
                        return Ok(Step::Continue);
                    }
                    // History the snapshot holds: passed over.
                    match tx.snapshot_rev()? {
                        Some(s) if rev <= s => {
                            tx.set_cursor(hostname, seq)?;
                            return Ok(Step::Continue);
                        }
                        Some(_) => tx.clear_snapshot_rev()?,
                        None => {}
                    }
                    match check_sync(tx, &did, &d, &blocks, rev, &key) {
                        Ok(()) => {
                            tx.set_cursor(hostname, seq)?;
                            Ok(Step::Continue)
                        }
                        Err(reason) => {
                            tx.set_halt(&format!("#sync {seq}: {reason}"))?;
                            Ok(Step::Halted)
                        }
                    }
                }
                // The cursor passes the frame only once the directory is read
                // (`Replica::pass_identity`).
                Frame::Identity { seq, .. } => {
                    if seen(seq) {
                        return Ok(Step::Continue);
                    }
                    Ok(Step::Identity(seq))
                }
                Frame::Account { seq, .. } => {
                    if seen(seq) {
                        return Ok(Step::Continue);
                    }
                    tx.set_cursor(hostname, seq)?;
                    Ok(Step::PullAccount)
                }
                Frame::Info { name, message } => {
                    if name == "OutdatedCursor" {
                        tx.set_halt(&format!("OutdatedCursor: {}", message.unwrap_or_default()))?;
                        return Ok(Step::Halted);
                    }
                    Ok(Step::Continue)
                }
                Frame::Error { error, message } => {
                    tx.set_halt(&format!("{error}: {}", message.unwrap_or_default()))?;
                    Ok(Step::Halted)
                }
                Frame::Unknown { .. } => Ok(Step::Continue),
            }
        });
        drop(store);
        let step = step.map_err(|e| match e {
            StoreError::Repo(m) if m == NO_REPLICA => ReplicaError::NoReplica,
            e => ReplicaError::Store(e),
        })?;
        Ok(step)
    }

    /// Move the cursor past an `#identity` frame at `seq` once its check is done.
    fn pass_identity(&self, seq: u64) -> Result<(), StoreError> {
        let hostname = &self.client.hostname;
        self.store().transaction(|tx| {
            if tx.cursor()?.is_none_or(|c| c < seq) {
                tx.set_cursor(hostname, seq)?;
            }
            Ok(())
        })
    }

    /// Note an `#account` frame's status for health. Called before the frame is applied.
    fn note_account(&self, frame: &Frame) {
        if let Frame::Account { active, status, .. } = frame {
            self.live().inactive = if *active {
                None
            } else {
                Some(status.clone().unwrap_or_else(|| "inactive".into()))
            };
        }
    }

    /// Pull the account state the runtime holds outside the repo. Failures are left to
    /// the next periodic pull.
    pub async fn pull_account_state(&self) {
        if let Err(e) = self.try_pull_account_state().await {
            eprintln!("pdsswarm: account state pull failed: {e}");
        }
    }

    /// As [`Self::pull_account_state`], for a caller that reports the failure.
    pub async fn try_pull_account_state(&self) -> Result<(), ReplicaError> {
        let v = self.client.account_state().await?;
        self.store().transaction(|tx| tx.set_account_state(&v))?;
        Ok(())
    }

    /// Fetch every blob the runtime lists (all, or those first referenced after
    /// `since`) that the store lacks, or has a row for without its file. Failures are
    /// left to the next sweep.
    async fn fetch_blobs(&self, since: Option<&Tid>) {
        if let Err(e) = self.try_fetch_blobs(since).await {
            eprintln!("pdsswarm: blob fetch failed: {e}");
        }
    }

    async fn try_fetch_blobs(&self, since: Option<&Tid>) -> Result<(), ReplicaError> {
        #[cfg(feature = "testkit")]
        {
            let hook = self
                .before_fetch
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(h) = hook {
                h().await;
            }
        }
        let mut cursor: Option<String> = None;
        loop {
            let (cids, next) = self.client.list_blobs(since, cursor.as_deref()).await?;
            for cid in cids {
                // A row whose file is gone is fetched again (HIGH-10).
                if self.store().has_blob(&cid)? {
                    continue;
                }
                let (mime, bytes) = self.client.get_blob(&cid).await?;
                self.store().put_blob(&cid, &mime, &bytes)?;
            }
            match next {
                Some(n) => cursor = Some(n),
                None => return Ok(()),
            }
        }
    }

    /// The full sweep: every blob the runtime stores, referenced or not.
    pub async fn sweep_blobs(&self) -> Result<(), ReplicaError> {
        self.try_fetch_blobs(None).await
    }

    /// Take the runtime's repo in place of the replica's, and clear the halt. Only
    /// forward: the runtime's commit must verify in full and be at a later rev. No
    /// block is deleted, the queue is untouched, provisional commits are dropped only
    /// when the adopted chain holds the last one pushed (review S4), and every record
    /// version the replica's tree loses is kept in `overwritten`. A halt on a frame's
    /// seq with the runtime serving the replica's own repo is lifted by a replay of the
    /// runtime's log (review N1).
    pub async fn adopt_runtime(&self) -> Result<(), ReplicaError> {
        // Never under an overridden recovery (decided 2026-12-25).
        if let Some(why) = self.store().override_refusal()? {
            return Err(ReplicaError::Refused(why));
        }
        let car = self.client.get_repo(None).await?;
        let refused = |m: &dyn std::fmt::Display| ReplicaError::Refused(m.to_string());
        let (roots, blocks) = read_car(&car).map_err(|e| refused(&e))?;
        let root = *roots
            .first()
            .ok_or_else(|| refused(&"getRepo has no root"))?;
        let mut mem = MemoryBlockStore::new();
        mem.put_many(blocks.clone()).map_err(|e| refused(&e))?;
        let commit = verify_commit(&mem, &root, &self.key()).map_err(|e| refused(&e))?;
        if commit.did != self.client.did {
            return Err(refused(&"the runtime's repo is for another DID"));
        }
        let theirs = Repo::load(&mem, root).map_err(|e| refused(&e))?;
        // Every node and record must be present, as the runtime's hydrate requires.
        theirs.export_car(&mem).map_err(|e| refused(&e))?;
        let key = self.key();
        let now = self.clock.now_micros();
        self.store()
            .transaction(|tx| {
                let (head, rev) = tx
                    .replica_head()?
                    .ok_or_else(|| StoreError::Repo(NO_REPLICA.into()))?;
                // A halt for a frame's seq on the very repo the runtime serves: nothing
                // to adopt. The runtime's log is replayed from 0, every seq checked
                // against the bound again, so a log still beyond it halts once more
                // (review N1).
                let seq_halt = tx.replica_halt()?.is_some_and(|h| h.starts_with(SEQ_HALT));
                if seq_halt && root == head {
                    tx.clear_cursor()?;
                    tx.set_snapshot_rev(&rev)?;
                    tx.clear_halt()?;
                    return Ok(Ok(()));
                }
                if commit.rev <= rev {
                    return Ok(Err(format!(
                        "the runtime's rev {} is not after the replica's {rev}",
                        commit.rev
                    )));
                }
                tx.put_many(blocks)?;
                let ours = Repo::load(tx, head).map_err(repo_err)?;
                for change in ours.mst.diff(tx, &theirs.mst).map_err(repo_err)? {
                    if change.old.is_some() {
                        tx.add_overwritten(&OverwrittenRecord {
                            path: change.key,
                            cid: change.old,
                            time: now,
                            side: Side::Local,
                        })?;
                    }
                }
                tx.set_replica_head(&root, &commit.rev)?;
                // A kept provisional record whose pushed commits this repo holds is done
                // (review S4).
                clear_if_reached(tx, &root, &key)?;
                // The runtime's whole log is replayed from 0; what is at or below the
                // adopted rev is history (F1).
                tx.clear_cursor()?;
                tx.set_snapshot_rev(&commit.rev)?;
                tx.clear_halt()?;
                Ok(Ok(()))
            })?
            .map_err(ReplicaError::Refused)?;
        self.fetch_blobs(None).await;
        self.pull_account_state().await;
        Ok(())
    }
}

const NO_REPLICA: &str = "no replica head";

/// How a halt for a frame's seq begins.
const SEQ_HALT: &str = "frame seq ";

/// The last of the device's pushed provisional commits, while a record is kept.
fn last_pushed(tx: &Tx) -> Result<Option<Cid>, StoreError> {
    let (commits, pushed) = tx.provisional()?;
    Ok(pushed
        .into_iter()
        .find(|&(_, i)| i + 1 == commits.len())
        .map(|(c, _)| c))
}

/// Clear a kept provisional record when the chain from `head` reaches the device's
/// last pushed commit: the runtime committed it, so the push landed. The chain is
/// walked back through `prev` over the blocks this store holds, each commit verified
/// with the repo key; it stops at a block the store lacks or below the pushed rev,
/// and then the record stays for the follower to clear (no evidence, no clearing).
fn clear_if_reached(tx: &mut Tx, head: &Cid, key: &PublicKey) -> Result<(), StoreError> {
    let Some(target) = last_pushed(tx)? else {
        return Ok(());
    };
    let Ok(want) = verify_commit(tx, &target, key) else {
        return Ok(());
    };
    let mut at = *head;
    loop {
        if at == target {
            return tx.clear_provisional();
        }
        match verify_commit(tx, &at, key) {
            Ok(c) if c.rev > want.rev => match c.prev {
                Some(p) => at = p,
                None => return Ok(()),
            },
            _ => return Ok(()),
        }
    }
}

fn repo_err(e: impl std::fmt::Display) -> StoreError {
    StoreError::Repo(e.to_string())
}

/// Verify `ev` on top of the replica head and apply it with the cursor. While the head
/// is a snapshot's (`snapshot_rev` set), a commit at or below that rev is history the
/// snapshot holds: it is passed over, never applied. The first one above it ends the
/// snapshot's history.
fn apply_commit(
    tx: &mut Tx,
    hostname: &str,
    seq: u64,
    ev: &CommitEvent,
    key: &PublicKey,
    clock: &dyn Clock,
) -> Result<Step, StoreError> {
    let (head, rev) = tx
        .replica_head()?
        .ok_or_else(|| StoreError::Repo(NO_REPLICA.into()))?;
    match tx.snapshot_rev()? {
        Some(s) if ev.rev <= s => {
            // History the snapshot holds may be the device's own last pushed
            // commit coming back: the runtime committed it (review S4).
            if last_pushed(tx)? == Some(ev.commit) {
                tx.clear_provisional()?;
            }
            tx.set_cursor(hostname, seq)?;
            return Ok(Step::Continue);
        }
        Some(_) => tx.clear_snapshot_rev()?,
        None => {}
    }
    let current = Repo::load(tx, head).map_err(repo_err)?;
    let next = match verify_and_apply(tx, &current, ev, key, clock) {
        Ok(r) => r,
        Err(e) => {
            tx.set_halt(&format!("#commit {seq}: {e}"))?;
            return Ok(Step::Halted);
        }
    };
    tx.set_replica_head(&next.head, &next.commit.rev)?;
    tx.set_cursor(hostname, seq)?;
    // The device's own pushed commits come back once: when the last one is in, the
    // provisional chain is accepted.
    let (commits, pushed) = tx.provisional()?;
    if pushed
        .get(&next.head)
        .is_some_and(|&i| i + 1 == commits.len())
    {
        tx.clear_provisional()?;
    }
    Ok(Step::Applied(rev))
}

/// A `#sync` must carry a validly signed commit for this DID that is the replica head.
fn check_sync(
    tx: &Tx,
    did: &str,
    frame_did: &str,
    blocks: &[u8],
    rev: Tid,
    key: &PublicKey,
) -> Result<(), String> {
    if frame_did != did {
        return Err(format!("for {frame_did}"));
    }
    let (roots, blocks) = read_car(blocks).map_err(|e| e.to_string())?;
    let root = *roots.first().ok_or("no root")?;
    let mut mem = MemoryBlockStore::new();
    mem.put_many(blocks).map_err(|e| e.to_string())?;
    let commit = verify_commit(&mem, &root, key).map_err(|e| e.to_string())?;
    if commit.did != did || commit.rev != rev {
        return Err("the commit does not match the frame".into());
    }
    let (head, _) = tx
        .replica_head()
        .map_err(|e| e.to_string())?
        .ok_or(NO_REPLICA)?;
    if root == head {
        return Ok(());
    }
    Err(format!(
        "names {root} at {rev}, not the replica head {head}"
    ))
}

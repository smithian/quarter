mod support;

use std::sync::Arc;
use std::time::Duration;

use object_store::ObjectStoreExt;
use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::dagcbor::atjson_to_ipld;
use pdsswarm_core::repo::WriteOp;
use pdsswarm_core::tid::TidError;
use pdsswarm_runtime::bucket::{Bucket, LogEntryKind};
use pdsswarm_runtime::keyslot::KeySlot;
use pdsswarm_runtime::repo_state::RepoState;
use pdsswarm_runtime::writer::{Write, WriteError};
use serde_json::json;
use support::*;

fn post(rkey: &str, text: &str) -> Write {
    Write::new(WriteOp::Create {
        collection: "app.bsky.feed.post".into(),
        rkey: rkey.into(),
        record: atjson_to_ipld(&json!({"$type": "app.bsky.feed.post", "text": text})).unwrap(),
    })
}

fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(T))
}

/// The records in a state, as (path, cid).
fn records(st: &RepoState) -> Vec<(String, pdsswarm_core::Cid)> {
    st.repo.as_ref().unwrap().mst.entries(&st.store).unwrap()
}

#[tokio::test]
async fn boot_replays_log_after_snapshot() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    for i in 0..3 {
        rt.writer
            .apply(vec![post(&format!("r{i}"), "hi")], None)
            .await
            .unwrap();
    }
    let live = rt.writer.read().clone();
    let booted = RepoState::boot(&bucket, DID).await.unwrap();
    assert_eq!(booted.repo, live.repo);
    assert_eq!(booted.n, live.n);
    assert_eq!(booted.last_seq, live.last_seq);
    assert_eq!(records(&booted), records(&live));
    assert_eq!(records(&booted).len(), 3);
    assert_eq!(booted.replayed, 4);
}

#[tokio::test]
async fn write_without_key_or_lease_is_read_only() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    let n0 = bucket.log_bounds().await.unwrap();
    assert!(matches!(
        rt.writer.apply(vec![post("a", "x")], None).await,
        Err(WriteError::ReadOnly)
    ));
    // A key, but the lease has expired.
    rt.grant(&c);
    c.advance(25 * 3600 * SEC);
    assert!(matches!(
        rt.writer.apply(vec![post("a", "x")], None).await,
        Err(WriteError::ReadOnly)
    ));
    // A lease but no key.
    rt.grant(&c);
    rt.keyslot.clear();
    assert!(matches!(
        rt.writer.apply(vec![post("a", "x")], None).await,
        Err(WriteError::ReadOnly)
    ));
    assert_eq!(bucket.log_bounds().await.unwrap(), n0);
}

#[tokio::test]
async fn not_hydrated_is_reported() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = boot(&bucket, c.clone(), "rt-a", 1000).await;
    rt.grant(&c);
    assert!(matches!(
        rt.writer.apply(vec![post("a", "x")], None).await,
        Err(WriteError::NotHydrated)
    ));
}

#[tokio::test]
async fn concurrent_writes_serialize() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    let tasks: Vec<_> = (0..20)
        .map(|i| {
            let w = rt.writer.clone();
            tokio::spawn(async move { w.apply(vec![post(&format!("r{i:02}"), "x")], None).await })
        })
        .collect();
    let mut outs = Vec::new();
    for t in tasks {
        outs.push(t.await.unwrap().unwrap());
    }
    outs.sort_by_key(|o| o.seq);
    for w in outs.windows(2) {
        assert!(w[0].rev < w[1].rev);
        assert!(w[0].seq < w[1].seq);
    }
    assert_eq!(records(&rt.writer.read()).len(), 20);
}

#[tokio::test]
async fn concurrent_swaps_exactly_one_wins() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    let head = rt.writer.read().repo.as_ref().unwrap().head;
    let a = rt.writer.apply(vec![post("a", "x")], Some(head));
    let b = rt.writer.apply(vec![post("b", "x")], Some(head));
    let (a, b) = tokio::join!(a, b);
    let oks = [&a, &b].iter().filter(|r| r.is_ok()).count();
    assert_eq!(oks, 1);
    assert!([a, b]
        .into_iter()
        .any(|r| matches!(r, Err(WriteError::InvalidSwap))));
    // swapRecord: the expected current value, None meaning absent.
    let cid = records(&rt.writer.read())[0].1;
    let mut w = post("zz", "x");
    w.swap_record = Some(Some(cid));
    assert!(matches!(
        rt.writer.apply(vec![w], None).await,
        Err(WriteError::InvalidSwap)
    ));
    let mut w = post("zz", "x");
    w.swap_record = Some(None);
    rt.writer.apply(vec![w], None).await.unwrap();
}

#[tokio::test]
async fn upsert_creates_then_updates() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    let rec = |t: &str| {
        atjson_to_ipld(&json!({"$type": "app.bsky.actor.profile", "displayName": t})).unwrap()
    };
    let up = |t: &str| Write::upsert("app.bsky.actor.profile", "self", rec(t));
    let o1 = rt.writer.apply(vec![up("one")], None).await.unwrap();
    let o2 = rt.writer.apply(vec![up("two")], None).await.unwrap();
    assert_ne!(o1.results[0].1, o2.results[0].1);
    assert_eq!(records(&rt.writer.read()).len(), 1);
    assert_eq!(
        o2.results[0].0,
        format!("at://{DID}/app.bsky.actor.profile/self")
    );
}

/// Two runtimes on one bucket: the one that loses the race for `n` is fenced, and its
/// commit is never readable or broadcast anywhere.
#[tokio::test]
async fn head_conflict_fences_writer_and_hides_commit() {
    let bucket = Bucket::memory();
    let c = clock();
    let mut a = hydrated(&bucket, c.clone(), 1000).await;
    let mut b = boot(&bucket, c.clone(), "rt-b", 1000).await;
    // Split brain: each holds a lease from a separate issuer.
    a.grant(&c);
    b.grant(&c);
    while a.events.try_recv().is_ok() {}
    b.writer
        .apply(vec![post("b1", "from b")], None)
        .await
        .unwrap();
    let before = records(&a.writer.read());
    assert!(matches!(
        a.writer.apply(vec![post("a1", "from a")], None).await,
        Err(WriteError::HeadMoved)
    ));
    assert_eq!(records(&a.writer.read()), before);
    assert!(a.events.try_recv().is_err());
    assert!(matches!(
        a.writer.apply(vec![post("a2", "from a")], None).await,
        Err(WriteError::HeadMoved)
    ));
    // b's view and the bucket hold only b's commit.
    let ev = b.events.try_recv().unwrap();
    assert!(matches!(ev.kind, LogEntryKind::Commit { .. }));
    assert!(b.events.try_recv().is_err());
    let booted = RepoState::boot(&bucket, DID).await.unwrap();
    let paths: Vec<String> = records(&booted).into_iter().map(|(p, _)| p).collect();
    assert_eq!(paths, ["app.bsky.feed.post/b1"]);
}

#[tokio::test]
async fn fenced_writer_entry_never_reaches_other_subscribers() {
    let bucket = Bucket::memory();
    let c = clock();
    let a = hydrated(&bucket, c.clone(), 1000).await;
    let mut b = boot(&bucket, c.clone(), "rt-b", 1000).await;
    a.grant(&c);
    b.grant(&c);
    b.writer.apply(vec![post("b1", "x")], None).await.unwrap();
    let _ = a.writer.apply(vec![post("a1", "x")], None).await;
    b.writer.apply(vec![post("b2", "x")], None).await.unwrap();
    // Every entry in the bucket and on b's stream is b's.
    let log = bucket.read_log_from(0).await.unwrap();
    let mut commits = 0;
    for e in &log {
        if let LogEntryKind::Commit { event, .. } = &e.kind {
            commits += 1;
            assert!(event.ops.iter().all(|o| o.path.contains("/b")));
        }
    }
    assert_eq!(commits, 2);
    for _ in 0..2 {
        let e = b.events.try_recv().unwrap();
        let LogEntryKind::Commit { event, .. } = &e.kind else {
            panic!("not a commit")
        };
        assert!(event.ops.iter().all(|o| o.path.contains("/b")));
    }
}

#[tokio::test]
async fn failed_log_put_leaves_nothing_readable() {
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let c = clock();
    let mut rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    while rt.events.try_recv().is_ok() {}
    let before = (rt.writer.read().repo.clone(), rt.writer.read().n);
    store.fail_next_log_put(Fault::Fail);
    assert!(matches!(
        rt.writer.apply(vec![post("a", "x")], None).await,
        Err(WriteError::Bucket(_))
    ));
    assert_eq!((rt.writer.read().repo.clone(), rt.writer.read().n), before);
    assert!(rt.events.try_recv().is_err());
    assert_eq!(bucket.read_log_from(0).await.unwrap().len(), 1);
    let booted = RepoState::boot(&bucket, DID).await.unwrap();
    assert_eq!(booted.repo, before.0);
    // The writer carries on: the next write lands at the same n.
    rt.writer.apply(vec![post("b", "x")], None).await.unwrap();
    assert_eq!(rt.writer.read().n, before.1 + 1);
    assert_eq!(records(&rt.writer.read()).len(), 1);
}

/// N5: a put that reported failure but landed is this writer's own commit: adopt it.
#[tokio::test]
async fn timed_out_put_that_landed_is_adopted() {
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let c = clock();
    let mut rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    while rt.events.try_recv().is_ok() {}
    store.fail_next_log_put(Fault::LandThenFail);
    assert!(rt.writer.apply(vec![post("a", "x")], None).await.is_err());
    // The next write adopts the landed entry first, then commits on top of it.
    let out = rt.writer.apply(vec![post("b", "x")], None).await.unwrap();
    let paths: Vec<String> = records(&rt.writer.read())
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(paths, ["app.bsky.feed.post/a", "app.bsky.feed.post/b"]);
    let first = rt.events.try_recv().unwrap();
    let second = rt.events.try_recv().unwrap();
    assert!(first.seq < second.seq);
    assert_eq!(second.seq, out.seq);
    let booted = RepoState::boot(&bucket, DID).await.unwrap();
    assert_eq!(booted.repo, rt.writer.read().repo);
}

/// S12: bucket I/O inside `apply` is bounded by the time left in the lease.
#[tokio::test(start_paused = true)]
async fn log_put_is_bounded_by_the_lease() {
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    // 2 s of signing time left: expires − skew − now.
    let left = 2 * SEC;
    let cfg = *rt.lease.lock().unwrap().config();
    c.advance(cfg.length_micros - cfg.skew_margin_micros - left);
    let _gate = store.gate_next_log_put();
    let start = tokio::time::Instant::now();
    assert!(matches!(
        rt.writer.apply(vec![post("a", "x")], None).await,
        Err(WriteError::Timeout)
    ));
    assert_eq!(start.elapsed(), Duration::from_micros(left));
}

#[tokio::test]
async fn boot_uses_latest_snapshot() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 2).await;
    rt.grant(&c);
    for i in 0..5 {
        rt.writer
            .apply(vec![post(&format!("r{i}"), "x")], None)
            .await
            .unwrap();
    }
    // Entries: 1 hydrate, 2..=6 commits. Snapshots after 2 and 4; entry 5 carries the
    // latest, so boot loads it and replays entries 5 and 6.
    let booted = RepoState::boot(&bucket, DID).await.unwrap();
    let key = booted.snapshot_key.as_deref().unwrap();
    assert!(key.starts_with("snap/00000000000000000004-"), "{key}");
    assert_eq!(booted.replayed, 2);
    assert_eq!(records(&booted).len(), 5);
    assert_eq!(booted.repo, rt.writer.read().repo);
}

/// A head cache that lags, or is missing, is repaired from the log at boot.
#[tokio::test]
async fn stale_or_missing_head_is_repaired_at_boot() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    let stale = bucket.read_head().await.unwrap().unwrap();
    rt.writer.apply(vec![post("a", "x")], None).await.unwrap();
    rt.writer.apply(vec![post("b", "x")], None).await.unwrap();
    bucket.write_head(&stale).await.unwrap();
    let booted = RepoState::boot(&bucket, DID).await.unwrap();
    assert_eq!(booted.repo, rt.writer.read().repo);
    bucket
        .store()
        .delete(&object_store::path::Path::from("head"))
        .await
        .unwrap();
    let booted = RepoState::boot(&bucket, DID).await.unwrap();
    assert_eq!(booted.repo, rt.writer.read().repo);
}

#[tokio::test]
async fn seq_never_goes_backwards_across_reboot() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    let first = rt.writer.apply(vec![post("a", "x")], None).await.unwrap();
    // Reboot with the wall clock 200 s earlier: within the TID future bound.
    let c2 = Arc::new(FakeClock::new(T - 200 * SEC));
    let rt2 = boot(&bucket, c2.clone(), "rt-a2", 1000).await;
    rt2.grant(&c2);
    let second = rt2.writer.apply(vec![post("b", "x")], None).await.unwrap();
    assert!(second.seq > first.seq);
    assert!(second.rev > first.rev);
    // An hour earlier, the head's rev is more than MAX_FUTURE_SKEW ahead: no commit is
    // signed at all, and the next event's seq is still above every earlier one.
    let c3 = Arc::new(FakeClock::new(T - 3600 * SEC));
    let rt3 = boot(&bucket, c3.clone(), "rt-a3", 1000).await;
    rt3.grant(&c3);
    assert!(matches!(
        rt3.writer.apply(vec![post("c", "x")], None).await,
        Err(WriteError::Tid(TidError::FutureRev { .. }))
    ));
    let seq = rt3
        .writer
        .emit(LogEntryKind::Identity {
            did: DID.into(),
            handle: None,
        })
        .await
        .unwrap();
    assert!(seq > second.seq);
}

#[tokio::test]
async fn emit_advances_seq_floor_across_reboot() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    let mut last = 0;
    for _ in 0..3 {
        last = rt
            .writer
            .emit(LogEntryKind::Account {
                did: DID.into(),
                active: true,
                status: None,
            })
            .await
            .unwrap();
    }
    let c2 = Arc::new(FakeClock::new(T - 3600 * SEC));
    let rt2 = boot(&bucket, c2, "rt-b", 1000).await;
    assert_eq!(rt2.writer.read().last_seq, last);
    let next = rt2
        .writer
        .emit(LogEntryKind::Identity {
            did: DID.into(),
            handle: None,
        })
        .await
        .unwrap();
    assert!(next > last);
}

#[tokio::test]
async fn hydrate_only_once_and_checks_the_key() {
    let bucket = Bucket::memory();
    let c = clock();
    let k = keys();
    let (_, repo, car) = device_repo(&k);
    let rt = boot(&bucket, c.clone(), "rt-a", 1000).await;
    let other = pdsswarm_core::crypto::SigningKey::from_bytes(
        pdsswarm_core::crypto::KeyAlg::K256,
        &[7u8; 32],
    )
    .unwrap();
    assert!(matches!(
        rt.writer.hydrate(&car, 0, &other.public()).await,
        Err(WriteError::BadRepo(_))
    ));
    let e = rt.writer.hydrate(&car, 5, &k.repo.public()).await.unwrap();
    // The seq floor is at least the clock (N3).
    assert_eq!(e.seq, T);
    assert_eq!(rt.writer.read().repo.as_ref().unwrap().head, repo.head);
    assert!(matches!(
        rt.writer.hydrate(&car, 0, &k.repo.public()).await,
        Err(WriteError::AlreadyHydrated)
    ));
    // A second runtime on the same bucket also sees it as hydrated.
    let rt2 = boot(&Bucket::new(bucket.store().clone()), c, "rt-b", 1000).await;
    assert!(matches!(
        rt2.writer.hydrate(&car, 0, &k.repo.public()).await,
        Err(WriteError::AlreadyHydrated)
    ));
}

#[test]
fn keyslot_debug_redacts() {
    let k = keys();
    let slot = KeySlot::new();
    assert_eq!(format!("{slot:?}"), "KeySlot(<empty>)");
    slot.put(k.repo.clone());
    let s = format!("{slot:?}");
    assert_eq!(s, "KeySlot(<present>)");
    let secret = k.repo.to_bytes();
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!s.contains(&hex));
    assert!(slot.signer().is_some());
    slot.clear();
    assert!(slot.signer().is_none());
}

/// A put that reports `Exists` though it was this writer's own (a client retry of a
/// landed put) is a success, not a fence.
#[tokio::test]
async fn own_put_reported_as_existing_is_a_success() {
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let c = clock();
    let mut rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    while rt.events.try_recv().is_ok() {}
    store.fail_next_log_put(Fault::LandThenExists);
    let out = rt.writer.apply(vec![post("a", "x")], None).await.unwrap();
    assert_eq!(rt.events.try_recv().unwrap().seq, out.seq);
    rt.writer.apply(vec![post("b", "x")], None).await.unwrap();
    let booted = RepoState::boot(&bucket, DID).await.unwrap();
    assert_eq!(booted.repo, rt.writer.read().repo);
}

/// Once fenced, a writer makes no further log puts.
#[tokio::test]
async fn fenced_writer_makes_no_more_puts() {
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let c = clock();
    let a = hydrated(&bucket, c.clone(), 1000).await;
    let b = boot(&bucket, c.clone(), "rt-b", 1000).await;
    a.grant(&c);
    b.grant(&c);
    b.writer.apply(vec![post("b1", "b")], None).await.unwrap();
    assert!(matches!(
        a.writer.apply(vec![post("a1", "a")], None).await,
        Err(WriteError::HeadMoved)
    ));
    let puts = store.log_puts();
    for rkey in ["a2", "a3"] {
        assert!(matches!(
            a.writer.apply(vec![post(rkey, "a")], None).await,
            Err(WriteError::HeadMoved)
        ));
    }
    assert_eq!(store.log_puts(), puts);
}

/// Two runtimes hydrate the same empty bucket at once: the loser reports
/// `AlreadyHydrated` and loads the winner's state.
#[tokio::test]
async fn hydrate_race_loser_loads_the_winner() {
    let bucket = Bucket::memory();
    let c = clock();
    let k = keys();
    let (_, repo, car) = device_repo(&k);
    let a = boot(&bucket, c.clone(), "rt-a", 1000).await;
    let b = boot(&bucket, c.clone(), "rt-b", 1000).await;
    let won = a.writer.hydrate(&car, 0, &k.repo.public()).await.unwrap();
    // b booted before a hydrated; its entry differs (another seq floor).
    assert!(matches!(
        b.writer
            .hydrate(&car, T + 100 * SEC, &k.repo.public())
            .await,
        Err(WriteError::AlreadyHydrated)
    ));
    let st = b.writer.read().clone();
    assert_eq!(st.repo.as_ref().unwrap().head, repo.head);
    assert_eq!(st.last_seq, won.seq);
    assert_eq!(bucket.get_log(1).await.unwrap().unwrap(), won);
}

/// F2 (final review): two failed puts at one `n`, the second landed; the call that
/// adopts it fails its own put. The leftover pending entry must not fence the writer.
#[tokio::test]
async fn adopting_clears_stale_pending_entries() {
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    store.fail_next_log_put(Fault::Fail);
    assert!(rt.writer.apply(vec![post("a", "x")], None).await.is_err());
    store.fail_next_log_put(Fault::LandThenFail);
    assert!(rt.writer.apply(vec![post("b", "x")], None).await.is_err());
    store.fail_next_log_put(Fault::Fail);
    assert!(rt.writer.apply(vec![post("c", "x")], None).await.is_err());
    rt.writer.apply(vec![post("d", "x")], None).await.unwrap();
    rt.writer.apply(vec![post("e", "x")], None).await.unwrap();
    let paths: Vec<String> = records(&RepoState::boot(&bucket, DID).await.unwrap())
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(
        paths,
        [
            "app.bsky.feed.post/b",
            "app.bsky.feed.post/d",
            "app.bsky.feed.post/e"
        ]
    );
}

/// F1 (final review): a put still on the wire after `MAX_IO`. Settling (what `release`
/// does first) closes its slot, so it can never land behind the released head.
#[tokio::test(start_paused = true)]
async fn settle_closes_the_slot_of_a_put_still_in_flight() {
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let c = clock();
    let mut rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    let before = rt.writer.read().repo.as_ref().unwrap().commit.rev;
    let gate = store.land_late_next_log_put();
    assert!(matches!(
        rt.writer.apply(vec![post("late", "x")], None).await,
        Err(WriteError::Timeout)
    ));
    while rt.events.try_recv().is_ok() {}
    {
        let mut core = rt.writer.lock().await;
        rt.writer.settle(&mut core).await.unwrap();
    }
    let n = rt.writer.read().n;
    assert!(matches!(
        bucket.get_log(n).await.unwrap().unwrap().kind,
        LogEntryKind::Closed { .. }
    ));
    assert_eq!(rt.writer.read().repo.as_ref().unwrap().commit.rev, before);
    // The late put now arrives, and loses.
    gate.release.notify_one();
    gate.done.notified().await;
    assert!(!gate.landed.load(std::sync::atomic::Ordering::SeqCst));
    let booted = RepoState::boot(&bucket, DID).await.unwrap();
    assert_eq!(booted.repo.as_ref().unwrap().commit.rev, before);
    for e in bucket.read_log_from(0).await.unwrap() {
        if let LogEntryKind::Commit { event, .. } = &e.kind {
            assert!(event.rev <= before, "a commit past the settled head");
        }
    }
    // Only the internal closing entry was published.
    let e = rt.events.try_recv().unwrap();
    assert!(matches!(e.kind, LogEntryKind::Closed { .. }));
    assert!(rt.events.try_recv().is_err());
}

/// F1: the in-flight put landed before the settle: it is adopted, so the head the
/// release names includes it.
#[tokio::test(start_paused = true)]
async fn settle_adopts_a_late_put_that_landed() {
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    let gate = store.land_late_next_log_put();
    assert!(matches!(
        rt.writer.apply(vec![post("late", "x")], None).await,
        Err(WriteError::Timeout)
    ));
    gate.release.notify_one();
    gate.done.notified().await;
    assert!(gate.landed.load(std::sync::atomic::Ordering::SeqCst));
    {
        let mut core = rt.writer.lock().await;
        rt.writer.settle(&mut core).await.unwrap();
    }
    let booted = RepoState::boot(&bucket, DID).await.unwrap();
    assert_eq!(booted.repo, rt.writer.read().repo);
    let paths: Vec<String> = records(&rt.writer.read())
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(paths, ["app.bsky.feed.post/late"]);
}

/// F4 (final review): a hydrate whose log put landed but reported failure, retried with
/// a different CAR, must not replace the snapshot `log/1` names.
#[tokio::test]
async fn hydrate_retry_with_another_car_keeps_the_landed_snapshot() {
    use pdsswarm_core::blockstore::MemoryBlockStore;
    use pdsswarm_core::repo::Repo;
    use pdsswarm_core::tid::Tid;
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let c = clock();
    let k = keys();
    let rt = support::boot(&bucket, c.clone(), "rt-a", 1000).await;
    let (_, repo1, car1) = device_repo(&k);
    store.fail_next_log_put(Fault::LandThenFail);
    assert!(rt.writer.hydrate(&car1, 0, &k.repo.public()).await.is_err());
    let mut s2 = MemoryBlockStore::new();
    let repo2 = Repo::create(&mut s2, DID, &k.repo, Tid::from_parts(T - 30 * SEC, 0)).unwrap();
    let car2 = repo2.export_car(&s2).unwrap();
    let puts = store.log_puts();
    assert!(matches!(
        rt.writer.hydrate(&car2, 0, &k.repo.public()).await,
        Err(WriteError::AlreadyHydrated)
    ));
    // Refused on reading `log/1`, before any put.
    assert_eq!(store.log_puts(), puts);
    assert_eq!(rt.writer.read().repo.as_ref().unwrap().head, repo1.head);
    let booted = RepoState::boot(&bucket, DID).await.unwrap();
    assert_eq!(booted.repo.unwrap().head, repo1.head);
}

/// N-e (final review): only `NotFound` ends the log. Another error is retried, then
/// returned: it must not cut the tail (and so the booted head) short.
#[tokio::test]
async fn log_tail_only_ends_at_not_found() {
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    for i in 0..2 {
        rt.writer
            .apply(vec![post(&format!("r{i}"), "x")], None)
            .await
            .unwrap();
    }
    assert_eq!(bucket.log_tail_from(1).await.unwrap(), 3);
    store.fail_reads("log/00000000000000000003", 1);
    assert_eq!(bucket.log_tail_from(1).await.unwrap(), 3, "retried");
    store.fail_reads("log/00000000000000000003", 100);
    assert!(bucket.log_tail_from(1).await.is_err());
    // Boot fails rather than load a short repo.
    store.fail_reads("log/00000000000000000003", 100);
    assert!(RepoState::boot(&bucket, DID).await.is_err());
}

/// The lease's skew margin (decided 2026-12-18): when it is larger than the runtime's
/// config, the runtime stops signing, and bounds bucket I/O, by `expires − lease skew`.
#[tokio::test(start_paused = true)]
async fn a_larger_lease_skew_stops_the_runtime_earlier() {
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    let k = keys();
    let cfg = *rt.lease.lock().unwrap().config();
    let skew = cfg.skew_margin_micros * 4;
    rt.keyslot.put(k.repo.clone());
    let lease = k.lease_with_skew(&rt.id, c.now_micros(), skew);
    let expires = lease.body.expires;
    rt.lease.lock().unwrap().accept(lease, &*c).unwrap();
    // The I/O bound: 2 s before `expires − lease skew`.
    let left = 2 * SEC;
    c.set(expires - skew - left);
    let gate = store.gate_next_log_put();
    let start = tokio::time::Instant::now();
    assert!(matches!(
        rt.writer.apply(vec![post("a", "x")], None).await,
        Err(WriteError::Timeout)
    ));
    assert_eq!(start.elapsed(), Duration::from_micros(left));
    gate.release.notify_one();
    // Past `expires − lease skew`, though well inside `expires − config skew`.
    c.set(expires - skew);
    assert!(matches!(
        rt.writer.apply(vec![post("b", "x")], None).await,
        Err(WriteError::ReadOnly)
    ));
}

/// A runtime config skew larger than the lease's still wins.
#[tokio::test]
async fn a_larger_config_skew_still_wins() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    let k = keys();
    let cfg = *rt.lease.lock().unwrap().config();
    rt.keyslot.put(k.repo.clone());
    let lease = k.lease_with_skew(&rt.id, c.now_micros(), cfg.skew_margin_micros / 10);
    let expires = lease.body.expires;
    rt.lease.lock().unwrap().accept(lease, &*c).unwrap();
    c.set(expires - cfg.skew_margin_micros - 1);
    rt.writer.apply(vec![post("a", "x")], None).await.unwrap();
    c.set(expires - cfg.skew_margin_micros);
    assert!(matches!(
        rt.writer.apply(vec![post("b", "x")], None).await,
        Err(WriteError::ReadOnly)
    ));
}

/// LOW-4(a), decided 2026-12-28: a commit's rev stays inside the lease. With one
/// microsecond of signing left, the first commit takes it; the next needs a rev at the
/// lease end, and is refused read-only, with nothing written.
#[tokio::test]
async fn a_commit_whose_rev_reaches_the_lease_end_is_read_only() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    let cfg = *rt.lease.lock().unwrap().config();
    let end = c.now_micros() + cfg.length_micros - cfg.skew_margin_micros;
    c.advance(cfg.length_micros - cfg.skew_margin_micros - 1);
    let out = rt.writer.apply(vec![post("a", "x")], None).await.unwrap();
    assert_eq!(out.rev.micros(), end - 1);
    let (head, n) = {
        let s = rt.writer.read();
        (s.repo.as_ref().unwrap().head, s.n)
    };
    assert!(matches!(
        rt.writer.apply(vec![post("b", "x")], None).await,
        Err(WriteError::ReadOnly)
    ));
    let s = rt.writer.read();
    assert_eq!(s.repo.as_ref().unwrap().head, head);
    assert_eq!(s.n, n);
}

/// B2-P4: a refused commit does not move the rev generator on: after a hundred
/// refusals and a renewal, the next commit's rev is the old end, not past it.
#[tokio::test]
async fn refused_commits_do_not_advance_the_rev() {
    let bucket = Bucket::memory();
    let c = clock();
    let rt = hydrated(&bucket, c.clone(), 1000).await;
    rt.grant(&c);
    let cfg = *rt.lease.lock().unwrap().config();
    let end = c.now_micros() + cfg.length_micros - cfg.skew_margin_micros;
    c.advance(cfg.length_micros - cfg.skew_margin_micros - 1);
    rt.writer.apply(vec![post("a", "x")], None).await.unwrap();
    for i in 0..100 {
        assert!(matches!(
            rt.writer
                .apply(vec![post(&format!("r{i}"), "x")], None)
                .await,
            Err(WriteError::ReadOnly)
        ));
    }
    c.advance(1);
    rt.grant(&c);
    let out = rt.writer.apply(vec![post("c", "x")], None).await.unwrap();
    assert_eq!(out.rev.micros(), end);
}

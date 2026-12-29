use std::collections::BTreeMap;
use std::sync::Arc;

use pdsswarm_core::blockstore::MemoryBlockStore;
use pdsswarm_core::clock::FakeClock;
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::dagcbor::{atjson_to_ipld, cid_for_cbor, to_dag_cbor};
use pdsswarm_core::rebase::{
    rebase, rebase_with_keys, OverwrittenRecord, ProvisionalCommit, RebaseError, RebaseResult, Side,
};
use pdsswarm_core::repo::{verify_commit, Repo, WriteOp};
use pdsswarm_core::tid::{Tid, TidGenerator, MAX_FUTURE_SKEW};
use pdsswarm_core::{Cid, Ipld};
use rand_core::OsRng;
use serde_json::json;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const T: u64 = 1_700_000_000_000_000;
const S: u64 = 1_000_000;
const COLL: &str = "app.bsky.feed.post";

fn rev(micros: u64) -> Tid {
    Tid::from_parts(micros, 1)
}

fn record(text: &str) -> Ipld {
    atjson_to_ipld(&json!({"$type": COLL, "text": text})).unwrap()
}

fn rcid(text: &str) -> Cid {
    cid_for_cbor(&to_dag_cbor(&record(text)).unwrap())
}

fn create(rkey: &str, text: &str) -> WriteOp {
    WriteOp::Create {
        collection: COLL.into(),
        rkey: rkey.into(),
        record: record(text),
    }
}

fn update(rkey: &str, text: &str) -> WriteOp {
    WriteOp::Update {
        collection: COLL.into(),
        rkey: rkey.into(),
        record: record(text),
    }
}

fn delete(rkey: &str) -> WriteOp {
    WriteOp::Delete {
        collection: COLL.into(),
        rkey: rkey.into(),
    }
}

fn path(rkey: &str) -> String {
    format!("{COLL}/{rkey}")
}

struct World {
    store: MemoryBlockStore,
    key: SigningKey,
    base: Repo,
    remote: Repo,
    tids: TidGenerator,
    /// Remote commits this device pushed: commit CID -> provisional-commit index.
    pushed: BTreeMap<Cid, usize>,
}

/// A base repo holding `x` and `y` at T, then remote commits (`remote_ops`, one commit
/// each, at T + 10 s, T + 11 s, ...) signed with the shared repo key.
fn world(remote_ops: &[WriteOp]) -> World {
    let mut store = MemoryBlockStore::new();
    let key = SigningKey::generate(KeyAlg::K256, &mut OsRng);
    let base = Repo::create(&mut store, DID, &key, rev(T - S)).unwrap();
    let (base, _) = base
        .apply_writes(
            &mut store,
            &[create("x", "x0"), create("y", "y0")],
            &key,
            rev(T),
        )
        .unwrap();
    let mut remote = base.clone();
    for (i, op) in remote_ops.iter().enumerate() {
        remote = remote
            .apply_writes(
                &mut store,
                std::slice::from_ref(op),
                &key,
                rev(T + (10 + i as u64) * S),
            )
            .unwrap()
            .0;
    }
    let clock = Arc::new(FakeClock::new(T + 100 * S));
    World {
        store,
        key,
        base,
        remote,
        tids: TidGenerator::with_clock_id(clock, 9),
        pushed: BTreeMap::new(),
    }
}

fn provisional(ops: Vec<(WriteOp, u64)>, at: u64) -> ProvisionalCommit {
    ProvisionalCommit { ops, rev: rev(at) }
}

fn run(w: &mut World, offline: &[ProvisionalCommit]) -> Result<RebaseResult, RebaseError> {
    rebase(
        &mut w.store,
        w.base.head,
        w.remote.head,
        &w.key.public(),
        offline,
        &w.pushed,
        &w.key,
        &mut w.tids,
    )
}

fn value(w: &World, r: &RebaseResult, rkey: &str) -> Option<Cid> {
    r.repo.mst.get(&w.store, &path(rkey)).unwrap()
}

/// The emitted commits chain from the remote head, verify, and have increasing revs.
fn check_chain(w: &World, r: &RebaseResult) {
    let mut prev = w.remote.head;
    let mut prev_rev = w.remote.commit.rev;
    for d in &r.commits {
        let c = verify_commit(&w.store, &d.commit, &w.key.public()).unwrap();
        assert_eq!(c.prev, Some(prev));
        assert!(c.rev > prev_rev);
        prev = d.commit;
        prev_rev = c.rev;
    }
    assert_eq!(r.repo.head, prev);
}

#[test]
fn disjoint_changes_merge_linearly() {
    let mut w = world(&[create("a", "remote A")]);
    let offline = [
        provisional(vec![(create("b", "offline B"), T + 20 * S)], T + 20 * S),
        provisional(vec![(create("c", "offline C"), T + 21 * S)], T + 21 * S),
    ];
    let r = run(&mut w, &offline).unwrap();
    assert_eq!(r.commits.len(), 2);
    check_chain(&w, &r);
    assert_eq!(value(&w, &r, "a"), Some(rcid("remote A")));
    assert_eq!(value(&w, &r, "b"), Some(rcid("offline B")));
    assert_eq!(value(&w, &r, "c"), Some(rcid("offline C")));
    assert_eq!(value(&w, &r, "x"), Some(rcid("x0")));
    assert!(r.overwritten.is_empty());
}

#[test]
fn record_cids_unchanged_by_rebase() {
    let mut w = world(&[create("a", "remote A")]);
    let offline = [provisional(
        vec![(create("b", "offline B"), T + 20 * S)],
        T + 20 * S,
    )];
    let r = run(&mut w, &offline).unwrap();
    assert_eq!(value(&w, &r, "b"), Some(rcid("offline B")));
    assert_eq!(r.commits[0].ops[0].new, Some(rcid("offline B")));
}

#[test]
fn offline_update_vs_remote_delete_later_wins() {
    // Remote deletes x at T+10s; offline updates x at T+20s: the update wins.
    let mut w = world(&[delete("x")]);
    let r = run(
        &mut w,
        &[provisional(
            vec![(update("x", "x1"), T + 20 * S)],
            T + 20 * S,
        )],
    )
    .unwrap();
    assert_eq!(value(&w, &r, "x"), Some(rcid("x1")));
    assert_eq!(
        r.overwritten,
        vec![OverwrittenRecord {
            path: path("x"),
            cid: None,
            time: T + 10 * S,
            side: Side::Remote
        }]
    );
    check_chain(&w, &r);
    // Offline update at T+5s: the delete wins, and the offline value is kept.
    let mut w = world(&[delete("x")]);
    let r = run(
        &mut w,
        &[provisional(vec![(update("x", "x1"), T + 5 * S)], T + 5 * S)],
    )
    .unwrap();
    assert_eq!(value(&w, &r, "x"), None);
    assert!(r.commits.is_empty());
    assert_eq!(r.repo.head, w.remote.head);
    assert_eq!(
        r.overwritten,
        vec![OverwrittenRecord {
            path: path("x"),
            cid: Some(rcid("x1")),
            time: T + 5 * S,
            side: Side::Local
        }]
    );
}

#[test]
fn offline_delete_vs_remote_update_later_wins() {
    // Remote updates x at T+10s; offline deletes x at T+20s: the delete wins.
    let mut w = world(&[update("x", "remote x")]);
    let r = run(
        &mut w,
        &[provisional(vec![(delete("x"), T + 20 * S)], T + 20 * S)],
    )
    .unwrap();
    assert_eq!(value(&w, &r, "x"), None);
    assert_eq!(
        r.overwritten,
        vec![OverwrittenRecord {
            path: path("x"),
            cid: Some(rcid("remote x")),
            time: T + 10 * S,
            side: Side::Remote
        }]
    );
    check_chain(&w, &r);
    // Offline delete at T+5s: the remote update wins.
    let mut w = world(&[update("x", "remote x")]);
    let r = run(
        &mut w,
        &[provisional(vec![(delete("x"), T + 5 * S)], T + 5 * S)],
    )
    .unwrap();
    assert_eq!(value(&w, &r, "x"), Some(rcid("remote x")));
    assert_eq!(
        r.overwritten,
        vec![OverwrittenRecord {
            path: path("x"),
            cid: None,
            time: T + 5 * S,
            side: Side::Local
        }]
    );
}

#[test]
fn equal_times_go_to_the_remote() {
    let mut w = world(&[update("x", "remote x")]);
    let r = run(
        &mut w,
        &[provisional(
            vec![(update("x", "local x"), T + 10 * S)],
            T + 10 * S,
        )],
    )
    .unwrap();
    assert_eq!(value(&w, &r, "x"), Some(rcid("remote x")));
    assert_eq!(r.overwritten[0].side, Side::Local);
}

#[test]
fn offline_create_on_a_path_the_remote_created_becomes_an_update() {
    let mut w = world(&[create("n", "remote n")]);
    let r = run(
        &mut w,
        &[provisional(
            vec![(create("n", "local n"), T + 20 * S)],
            T + 20 * S,
        )],
    )
    .unwrap();
    assert_eq!(value(&w, &r, "n"), Some(rcid("local n")));
    assert_eq!(r.commits[0].ops[0].old, Some(rcid("remote n")));
    assert_eq!(r.overwritten[0].side, Side::Remote);
}

#[test]
fn rebase_is_idempotent_after_partial_push() {
    // Offline commit 1 (create b) was pushed before the link dropped; commit 2 was not.
    let mut w = world(&[create("b", "offline B")]);
    w.pushed.insert(w.remote.head, 0);
    let offline = [
        provisional(vec![(create("b", "offline B"), T + 5 * S)], T + 5 * S),
        provisional(
            vec![
                (create("c", "offline C"), T + 6 * S),
                (delete("y"), T + 6 * S),
            ],
            T + 6 * S,
        ),
    ];
    let r = run(&mut w, &offline).unwrap();
    assert_eq!(r.commits.len(), 1);
    assert_eq!(r.commits[0].ops.len(), 2);
    assert_eq!(value(&w, &r, "b"), Some(rcid("offline B")));
    assert_eq!(value(&w, &r, "c"), Some(rcid("offline C")));
    assert_eq!(value(&w, &r, "y"), None);
    assert_eq!(r.repo.mst.entries(&w.store).unwrap().len(), 3);
    assert!(r.overwritten.is_empty());
    check_chain(&w, &r);
    // The result records what this run made, and what was already pushed.
    let expect: BTreeMap<Cid, usize> = [(w.remote.head, 0), (r.commits[0].commit, 1)].into();
    assert_eq!(r.pushed, expect);
    // Once those are pushed, running it again on top of the result changes nothing.
    w.remote = r.repo.clone();
    w.pushed = r.pushed.clone();
    let again = run(&mut w, &offline).unwrap();
    assert!(again.commits.is_empty());
    assert!(again.overwritten.is_empty());
    assert_eq!(again.repo.head, r.repo.head);
}

#[test]
fn rerun_after_partial_push_same_path_keeps_latest() {
    // Offline x -> v1 (t=10) and x -> v2 (t=20); only the first reached the remote, and
    // the remote stamped it with its own, later rev (T + 30 s).
    let mut store_ops = world(&[]);
    let pushed = store_ops
        .remote
        .apply_writes(
            &mut store_ops.store,
            &[update("x", "v1")],
            &store_ops.key,
            rev(T + 30 * S),
        )
        .unwrap()
        .0;
    store_ops.pushed.insert(pushed.head, 0);
    store_ops.remote = pushed;
    let mut w = store_ops;
    let offline = [
        provisional(vec![(update("x", "v1"), T + 10 * S)], T + 10 * S),
        provisional(vec![(update("x", "v2"), T + 20 * S)], T + 20 * S),
    ];
    let r = run(&mut w, &offline).unwrap();
    assert_eq!(value(&w, &r, "x"), Some(rcid("v2")));
    assert!(r.overwritten.is_empty(), "{:?}", r.overwritten);
    assert_eq!(r.commits.len(), 1);
}

#[test]
fn fast_clock_provisional_revs_not_inherited() {
    let mut w = world(&[create("a", "remote A")]);
    // The device's clock ran a day fast while offline, then was corrected.
    let clock = Arc::new(FakeClock::new(T + 86_400 * S));
    let mut tids = TidGenerator::with_clock_id(clock.clone(), 9);
    let future = tids.next().unwrap();
    clock.set(T + 100 * S);
    let offline = [ProvisionalCommit {
        ops: vec![(create("b", "B"), T + 20 * S)],
        rev: future,
    }];
    let r = rebase(
        &mut w.store,
        w.base.head,
        w.remote.head,
        &w.key.public(),
        &offline,
        &BTreeMap::new(),
        &w.key,
        &mut tids,
    )
    .unwrap();
    let new_rev = r.repo.commit.rev;
    assert!(new_rev > w.remote.commit.rev);
    assert!(new_rev < future);
    assert!(new_rev.micros() <= T + 100 * S + MAX_FUTURE_SKEW);
}

#[test]
fn rejects_forged_remote_chain() {
    let mut w = world(&[create("a", "remote A")]);
    let forger = SigningKey::generate(KeyAlg::K256, &mut OsRng);
    let forged = w
        .remote
        .apply_writes(
            &mut w.store,
            &[create("z", "evil")],
            &forger,
            rev(T + 50 * S),
        )
        .unwrap()
        .0;
    w.remote = forged;
    let offline = [provisional(
        vec![(create("b", "B"), T + 20 * S)],
        T + 20 * S,
    )];
    assert!(matches!(
        run(&mut w, &offline),
        Err(RebaseError::BrokenRemoteChain)
    ));
}

#[test]
fn rejects_base_not_ancestor() {
    let mut w = world(&[create("a", "remote A")]);
    // A base from an unrelated history.
    let other = Repo::create(&mut w.store, DID, &w.key, rev(T - 2 * S)).unwrap();
    w.base = other;
    let offline = [provisional(
        vec![(create("b", "B"), T + 20 * S)],
        T + 20 * S,
    )];
    assert!(matches!(
        run(&mut w, &offline),
        Err(RebaseError::BaseNotAncestor)
    ));
}

#[test]
fn no_remote_changes_replays_everything() {
    let mut w = world(&[]);
    let offline = [provisional(
        vec![
            (create("b", "B"), T + 20 * S),
            (update("x", "x9"), T + 20 * S),
            (delete("y"), T + 20 * S),
        ],
        T + 20 * S,
    )];
    let r = run(&mut w, &offline).unwrap();
    assert_eq!(r.commits.len(), 1);
    assert_eq!(r.commits[0].ops.len(), 3);
    assert_eq!(value(&w, &r, "x"), Some(rcid("x9")));
    assert!(r.overwritten.is_empty());
    check_chain(&w, &r);
}

#[test]
fn rejects_remote_chain_with_non_increasing_revs() {
    let mut w = world(&[create("a", "remote A")]);
    // A validly signed commit on top of the remote head, but with an older rev.
    let mut stale = w.remote.clone();
    stale.commit.rev = rev(0);
    let bad = stale
        .apply_writes(&mut w.store, &[create("z", "z")], &w.key, rev(T + 5 * S))
        .unwrap()
        .0;
    assert_eq!(bad.commit.prev, Some(w.remote.head));
    w.remote = bad;
    let offline = [provisional(
        vec![(create("b", "B"), T + 20 * S)],
        T + 20 * S,
    )];
    assert!(matches!(
        run(&mut w, &offline),
        Err(RebaseError::BrokenRemoteChain)
    ));
}

#[test]
fn rejects_remote_chain_for_another_did() {
    let mut w = world(&[create("a", "remote A")]);
    let mut other = w.remote.clone();
    other.did = "did:plc:someoneelse".into();
    let bad = other
        .apply_writes(&mut w.store, &[create("z", "z")], &w.key, rev(T + 50 * S))
        .unwrap()
        .0;
    w.remote = bad;
    let offline = [provisional(
        vec![(create("b", "B"), T + 20 * S)],
        T + 20 * S,
    )];
    assert!(matches!(
        run(&mut w, &offline),
        Err(RebaseError::BrokenRemoteChain)
    ));
}

/// F-B4 (probe): a remote delete is the runtime's, never "ours", even when the offline
/// log also deleted the path; the later remote delete wins.
#[test]
fn later_remote_delete_beats_an_offline_delete_and_recreate() {
    let mut w = world(&[delete("x")]); // the runtime deletes x at T + 10 s
    let offline = [
        provisional(vec![(delete("x"), T + 3 * S)], T + 3 * S),
        provisional(vec![(create("x", "x2"), T + 5 * S)], T + 5 * S),
    ];
    let r = run(&mut w, &offline).unwrap();
    assert_eq!(value(&w, &r, "x"), None);
    assert!(r.commits.is_empty());
    assert_eq!(
        r.overwritten,
        vec![OverwrittenRecord {
            path: path("x"),
            cid: Some(rcid("x2")),
            time: T + 5 * S,
            side: Side::Local,
        }]
    );
}

/// F-B4: a remote write that happens to equal an offline value is still the runtime's.
#[test]
fn remote_write_equal_to_an_offline_value_is_not_ours() {
    let mut w = world(&[update("x", "v1")]); // the runtime, at T + 10 s
    let offline = [
        provisional(vec![(update("x", "v1"), T + 3 * S)], T + 3 * S),
        provisional(vec![(update("x", "v2"), T + 5 * S)], T + 5 * S),
    ];
    let r = run(&mut w, &offline).unwrap();
    assert_eq!(value(&w, &r, "x"), Some(rcid("v1")));
    assert_eq!(
        r.overwritten,
        vec![OverwrittenRecord {
            path: path("x"),
            cid: Some(rcid("v2")),
            time: T + 5 * S,
            side: Side::Local,
        }]
    );
}

/// N1 (probe): when every offline commit was pushed, a re-run makes no commits and
/// reports nothing overwritten.
#[test]
fn full_rerun_reports_nothing_overwritten() {
    let mut w = world(&[update("x", "v1"), update("x", "v2")]);
    let first = w.remote.commit.prev.unwrap();
    w.pushed = [(first, 0), (w.remote.head, 1)].into();
    let offline = [
        provisional(vec![(update("x", "v1"), T + 3 * S)], T + 3 * S),
        provisional(vec![(update("x", "v2"), T + 5 * S)], T + 5 * S),
    ];
    let r = run(&mut w, &offline).unwrap();
    assert_eq!(value(&w, &r, "x"), Some(rcid("v2")));
    assert!(r.commits.is_empty());
    assert!(r.overwritten.is_empty(), "{:?}", r.overwritten);
    assert_eq!(r.pushed, w.pushed);
}

/// F-B4: a pushed commit's provisional commit is skipped on re-run even when the
/// runtime has since changed the path; one not in the remote chain is replayed.
#[test]
fn pushed_commits_are_skipped_only_when_in_the_remote_chain() {
    let mut w = world(&[update("x", "v1"), update("x", "v3")]);
    let first = w.remote.commit.prev.unwrap();
    let offline = [
        provisional(vec![(update("x", "v1"), T + 3 * S)], T + 3 * S),
        provisional(vec![(create("b", "B"), T + 4 * S)], T + 4 * S),
    ];
    // Commit 1 is recorded as pushed, but under a CID the remote never received.
    w.pushed = [(first, 0), (cid_for_cbor(b"never arrived"), 1)].into();
    let r = run(&mut w, &offline).unwrap();
    assert_eq!(value(&w, &r, "x"), Some(rcid("v3")));
    assert_eq!(value(&w, &r, "b"), Some(rcid("B")));
    assert!(r.overwritten.is_empty(), "{:?}", r.overwritten);
    assert_eq!(r.commits.len(), 1);
    let expect: BTreeMap<Cid, usize> = [(first, 0), (r.commits[0].commit, 1)].into();
    assert_eq!(r.pushed, expect);
}

/// F-B4: our pushed touch carries the original op time, so a later offline op on the
/// same path wins over it, but not over a later runtime write.
#[test]
fn pushed_touch_uses_the_original_op_time() {
    // Pushed x -> v1 (op at T + 3 s) reached the remote at T + 10 s; the runtime then
    // wrote y at T + 11 s.
    let mut w = world(&[update("x", "v1"), update("y", "y1")]);
    w.pushed = [(w.remote.commit.prev.unwrap(), 0)].into();
    let offline = [
        provisional(vec![(update("x", "v1"), T + 3 * S)], T + 3 * S),
        provisional(
            vec![
                (update("x", "v2"), T + 5 * S),
                (update("y", "y2"), T + 5 * S),
            ],
            T + 5 * S,
        ),
    ];
    let r = run(&mut w, &offline).unwrap();
    assert_eq!(value(&w, &r, "x"), Some(rcid("v2")));
    assert_eq!(value(&w, &r, "y"), Some(rcid("y1")));
    assert_eq!(
        r.overwritten,
        vec![OverwrittenRecord {
            path: path("y"),
            cid: Some(rcid("y2")),
            time: T + 5 * S,
            side: Side::Local,
        }]
    );
}

/// F-S6: the oldest remote commit must have a rev above the base's.
#[test]
fn rejects_remote_chain_starting_at_or_below_the_base_rev() {
    for r_micros in [T - S / 2, T] {
        let mut w = world(&[]);
        let mut stale = w.base.clone();
        stale.commit.rev = rev(0);
        let bad = stale
            .apply_writes(&mut w.store, &[create("z", "z")], &w.key, rev(r_micros))
            .unwrap()
            .0;
        assert_eq!(bad.commit.prev, Some(w.base.head));
        w.remote = bad;
        let offline = [provisional(
            vec![(create("b", "B"), T + 20 * S)],
            T + 20 * S,
        )];
        assert!(matches!(
            run(&mut w, &offline),
            Err(RebaseError::BrokenRemoteChain)
        ));
    }
}

/// Plan 4a Task 6 (S10): a remote chain across a repo-key rotation (old-key commits,
/// then a head re-signed with the new key) rebases under both keys, and is refused
/// under either alone or under a key that signed none of it.
#[test]
fn chain_across_a_rotation_verifies_under_each_key() {
    let mut w = world(&[create("a", "remote A")]);
    let new = SigningKey::generate(KeyAlg::K256, &mut OsRng);
    let resigned = w
        .remote
        .resign(&mut w.store, &new, rev(T + 30 * S))
        .unwrap();
    let offline = [provisional(
        vec![(create("b", "offline B"), T + 20 * S)],
        T + 20 * S,
    )];
    let go = |w: &mut World, keys: &[pdsswarm_core::crypto::PublicKey]| {
        rebase_with_keys(
            &mut w.store,
            w.base.head,
            resigned.head,
            keys,
            &offline,
            &w.pushed,
            &new,
            &mut w.tids,
        )
    };
    let stranger = SigningKey::generate(KeyAlg::K256, &mut OsRng).public();
    for keys in [
        vec![new.public()],
        vec![w.key.public()],
        vec![stranger.clone()],
        vec![],
    ] {
        assert_eq!(
            go(&mut w, &keys).err(),
            Some(RebaseError::BrokenRemoteChain)
        );
    }
    let old = w.key.public();
    let r = go(&mut w, &[stranger, new.public(), old]).unwrap();
    assert_eq!(r.commits.len(), 1);
    let c = verify_commit(&w.store, &r.commits[0].commit, &new.public()).unwrap();
    assert_eq!(c.prev, Some(resigned.head));
    assert_eq!(value(&w, &r, "a"), Some(rcid("remote A")));
    assert_eq!(value(&w, &r, "b"), Some(rcid("offline B")));
}

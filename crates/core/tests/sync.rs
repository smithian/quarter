use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::car::{read_car, write_car};
use pdsswarm_core::clock::FakeClock;
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::dagcbor::{atjson_to_ipld, cid_for_cbor, from_dag_cbor, to_dag_cbor};
use pdsswarm_core::repo::{Repo, WriteOp};
use pdsswarm_core::sync::{verify_and_apply, verify_record_proof, Action, CommitEvent, SyncError};
use pdsswarm_core::tid::{Tid, MAX_FUTURE_SKEW};
use pdsswarm_core::Ipld;
use rand_core::OsRng;
use serde_json::json;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const T: u64 = 1_700_000_000_000_000;

fn rev(i: u64) -> Tid {
    Tid::from_parts(T + i, 0)
}

fn create(rkey: u64, text: &str) -> WriteOp {
    WriteOp::Create {
        collection: "app.bsky.feed.post".into(),
        rkey: rev(rkey).to_string(),
        record: atjson_to_ipld(&json!({"$type": "app.bsky.feed.post", "text": text})).unwrap(),
    }
}

fn update(rkey: u64, text: &str) -> WriteOp {
    WriteOp::Update {
        collection: "app.bsky.feed.post".into(),
        rkey: rev(rkey).to_string(),
        record: atjson_to_ipld(&json!({"$type": "app.bsky.feed.post", "text": text})).unwrap(),
    }
}

fn delete(rkey: u64) -> WriteOp {
    WriteOp::Delete {
        collection: "app.bsky.feed.post".into(),
        rkey: rev(rkey).to_string(),
    }
}

struct World {
    producer: MemoryBlockStore,
    key: SigningKey,
    head: Repo,
    consumer: MemoryBlockStore,
    replica: Repo,
    /// The consumer's clock: well after every rev the tests use.
    clock: FakeClock,
}

const NOW: u64 = T + 1_000_000_000;

/// A producer repo with 30 records, and a consumer replica hydrated from its CAR.
fn world() -> World {
    let mut producer = MemoryBlockStore::new();
    let key = SigningKey::generate(KeyAlg::K256, &mut OsRng);
    let mut head = Repo::create(&mut producer, DID, &key, rev(1)).unwrap();
    for i in 0..30 {
        head = head
            .apply_writes(
                &mut producer,
                &[create(1000 + i, &format!("p{i}"))],
                &key,
                rev(10 + i),
            )
            .unwrap()
            .0;
    }
    let mut consumer = MemoryBlockStore::new();
    let (_, blocks) = read_car(&head.export_car(&producer).unwrap()).unwrap();
    consumer.put_many(blocks).unwrap();
    let replica = Repo::load(&consumer, head.head).unwrap();
    World {
        producer,
        key,
        head,
        consumer,
        replica,
        clock: FakeClock::new(NOW),
    }
}

fn next_event(w: &mut World, ops: &[WriteOp], r: Tid) -> CommitEvent {
    let (next, diff) = w
        .head
        .apply_writes(&mut w.producer, ops, &w.key, r)
        .unwrap();
    w.head = next;
    diff.to_event(&w.producer).unwrap()
}

#[test]
fn applies_valid_event_from_apply_writes() {
    let mut w = world();
    let batches = [
        vec![create(5000, "new")],
        vec![update(1003, "edited"), delete(1007), create(5001, "more")],
        vec![delete(1000), delete(1001), delete(1002)],
    ];
    for (i, ops) in batches.iter().enumerate() {
        let before = (w.replica.commit.rev, w.replica.head);
        let ev = next_event(&mut w, ops, rev(100 + i as u64));
        assert_eq!(ev.since, Some(before.0));
        assert_eq!(ev.prev_data, Some(w.replica.commit.data));
        let applied =
            verify_and_apply(&mut w.consumer, &w.replica, &ev, &w.key.public(), &w.clock).unwrap();
        assert_eq!(applied.head, w.head.head);
        assert_eq!(applied.commit, w.head.commit);
        assert_eq!(
            applied.mst.entries(&w.consumer).unwrap(),
            w.head.mst.entries(&w.producer).unwrap()
        );
        // Every record value is present in the consumer's store.
        for (_, cid) in applied.mst.entries(&w.consumer).unwrap() {
            assert!(w.consumer.has(&cid).unwrap());
        }
        w.replica = applied;
    }
}

#[test]
fn event_ops_describe_the_changes() {
    let mut w = world();
    let ev = next_event(
        &mut w,
        &[create(5000, "new"), update(1003, "edited"), delete(1007)],
        rev(100),
    );
    assert_eq!(ev.commit, w.head.head);
    assert_eq!(ev.rev, rev(100));
    let actions: Vec<(Action, String, bool, bool)> = ev
        .ops
        .iter()
        .map(|o| (o.action, o.path.clone(), o.cid.is_some(), o.prev.is_some()))
        .collect();
    let p = |i: u64| format!("app.bsky.feed.post/{}", rev(i));
    assert_eq!(
        actions,
        vec![
            (Action::Update, p(1003), true, true),
            (Action::Delete, p(1007), false, true),
            (Action::Create, p(5000), true, false),
        ]
    );
    let (roots, _) = read_car(&ev.blocks).unwrap();
    assert_eq!(roots, vec![ev.commit]);
}

/// Runs `verify_and_apply` and checks that a rejection left the store exactly as it was.
fn rejected(w: &mut World, ev: &CommitEvent, key: &SigningKey) -> SyncError {
    let before = w.consumer.clone().into_blocks();
    let err =
        verify_and_apply(&mut w.consumer, &w.replica, ev, &key.public(), &w.clock).unwrap_err();
    assert!(
        w.consumer.clone().into_blocks() == before,
        "a rejected event changed the store: {err:?}"
    );
    err
}

#[test]
fn rejects_tampered_block() {
    let mut w = world();
    let mut ev = next_event(&mut w, &[create(5000, "new")], rev(100));
    let last = ev.blocks.len() - 1;
    ev.blocks[last] ^= 0x01;
    let key = w.key.clone();
    assert!(matches!(
        rejected(&mut w, &ev, &key),
        SyncError::BadBlock(_)
    ));
}

#[test]
fn rejects_bad_signature() {
    let mut w = world();
    let ev = next_event(&mut w, &[create(5000, "new")], rev(100));
    let other = SigningKey::generate(KeyAlg::K256, &mut OsRng);
    assert_eq!(rejected(&mut w, &ev, &other), SyncError::BadSignature);
}

#[test]
fn rejects_rev_not_increasing() {
    let mut w = world();
    let ev = next_event(&mut w, &[create(5000, "new")], rev(100));
    let key = w.key.clone();
    w.replica =
        verify_and_apply(&mut w.consumer, &w.replica, &ev, &key.public(), &w.clock).unwrap();
    // Replaying the same event.
    assert!(matches!(
        rejected(&mut w, &ev, &key),
        SyncError::RevNotIncreasing { .. }
    ));
}

#[test]
fn rejects_prev_data_mismatch() {
    let mut w = world();
    let ev = next_event(&mut w, &[create(5000, "new")], rev(100));
    let key = w.key.clone();
    // The commit chains onto the head, but the event claims another data root.
    let mut other = ev.clone();
    other.prev_data = Some(w.head.commit.data);
    assert_eq!(rejected(&mut w, &other, &key), SyncError::PrevDataMismatch);
    let mut none = ev.clone();
    none.prev_data = None;
    assert_eq!(rejected(&mut w, &none, &key), SyncError::PrevDataMismatch);
    // A skipped commit is caught one step earlier, by its prev.
    let ev2 = next_event(&mut w, &[create(5001, "next")], rev(101));
    assert_eq!(rejected(&mut w, &ev2, &key), SyncError::PrevMismatch);
}

#[test]
fn rejects_tampered_op_cid() {
    let bogus = cid_for_cbor(b"bogus");
    // A create whose cid is not what the tree holds.
    let mut w = world();
    let key = w.key.clone();
    let mut ev = next_event(&mut w, &[create(5000, "new")], rev(100));
    ev.ops[0].cid = Some(bogus);
    assert_eq!(rejected(&mut w, &ev, &key), SyncError::InversionFailed);
    // An update with the wrong new cid, then with the wrong prev.
    let mut w = world();
    let key = w.key.clone();
    let ev = next_event(&mut w, &[update(1003, "edited")], rev(100));
    let mut bad = ev.clone();
    bad.ops[0].cid = Some(bogus);
    assert_eq!(rejected(&mut w, &bad, &key), SyncError::InversionFailed);
    let mut bad = ev.clone();
    bad.ops[0].prev = Some(bogus);
    assert_eq!(rejected(&mut w, &bad, &key), SyncError::InversionFailed);
    // An op on a path the commit did not touch.
    let mut bad = ev.clone();
    bad.ops[0].path = format!("app.bsky.feed.post/{}", rev(1004));
    assert_eq!(rejected(&mut w, &bad, &key), SyncError::InversionFailed);
    // A delete with the wrong prev, and with none.
    let mut w = world();
    let key = w.key.clone();
    let ev = next_event(&mut w, &[delete(1010)], rev(100));
    let mut bad = ev.clone();
    bad.ops[0].prev = Some(bogus);
    assert_eq!(rejected(&mut w, &bad, &key), SyncError::InversionFailed);
    bad.ops[0].prev = None;
    assert_eq!(rejected(&mut w, &bad, &key), SyncError::InversionFailed);
    // A dropped op.
    let mut bad = ev.clone();
    bad.ops.clear();
    assert_eq!(rejected(&mut w, &bad, &key), SyncError::InversionFailed);
    // The genuine event still applies.
    verify_and_apply(&mut w.consumer, &w.replica, &ev, &key.public(), &w.clock).unwrap();
}

#[test]
fn rejects_missing_block() {
    let mut w = world();
    let mut ev = next_event(&mut w, &[create(5000, "new")], rev(100));
    let (roots, blocks) = read_car(&ev.blocks).unwrap();
    let data = w.head.commit.data;
    ev.blocks = write_car(&roots, blocks.into_iter().filter(|(c, _)| *c != data));
    let key = w.key.clone();
    assert_eq!(rejected(&mut w, &ev, &key), SyncError::MissingBlock(data));
    // Without the commit block itself.
    let mut ev2 = next_event(&mut w, &[create(5001, "x")], rev(101));
    let (roots, blocks) = read_car(&ev2.blocks).unwrap();
    ev2.blocks = write_car(&roots, blocks.into_iter().filter(|(c, _)| *c != ev2.commit));
    assert_eq!(
        rejected(&mut w, &ev2, &key),
        SyncError::MissingBlock(ev2.commit)
    );
}

#[test]
fn rejected_event_writes_nothing() {
    // Every rejection test goes through `rejected`, which checks the store is unchanged. Here, an
    // event for another repo, signed with the same key, at a rev that would be accepted.
    let mut w = world();
    let mut other_store = MemoryBlockStore::new();
    let other = Repo::create(&mut other_store, "did:plc:other", &w.key, rev(1)).unwrap();
    let (_, diff) = other
        .apply_writes(&mut other_store, &[create(5000, "x")], &w.key, rev(100))
        .unwrap();
    let ev = diff.to_event(&other_store).unwrap();
    let key = w.key.clone();
    assert!(matches!(rejected(&mut w, &ev, &key), SyncError::Repo(_)));
    // And the event `since` the other repo's genesis.
    assert_eq!(ev.since, Some(rev(1)));
}

#[test]
fn rejects_event_rev_that_differs_from_its_commit() {
    let mut w = world();
    let mut ev = next_event(&mut w, &[create(5000, "new")], rev(100));
    ev.rev = rev(101);
    let key = w.key.clone();
    assert!(matches!(rejected(&mut w, &ev, &key), SyncError::Repo(_)));
}

/// F-B5 (probe): every created or updated record must arrive with the event or already
/// be in the store.
#[test]
fn rejects_event_without_its_record_block() {
    let mut w = world();
    let mut ev = next_event(&mut w, &[create(5000, "new")], rev(100));
    let rec = ev.ops[0].cid.unwrap();
    let (roots, blocks) = read_car(&ev.blocks).unwrap();
    ev.blocks = write_car(&roots, blocks.into_iter().filter(|(c, _)| *c != rec));
    let key = w.key.clone();
    assert_eq!(rejected(&mut w, &ev, &key), SyncError::MissingBlock(rec));
    assert!(!w.consumer.has(&rec).unwrap());
    // An update without its new record, likewise.
    let mut w = world();
    let key = w.key.clone();
    let mut ev = next_event(&mut w, &[update(1003, "edited")], rev(100));
    let rec = ev.ops[0].cid.unwrap();
    let (roots, blocks) = read_car(&ev.blocks).unwrap();
    ev.blocks = write_car(&roots, blocks.into_iter().filter(|(c, _)| *c != rec));
    assert_eq!(rejected(&mut w, &ev, &key), SyncError::MissingBlock(rec));
    // A record the replica already holds need not be resent.
    let mut w = world();
    let key = w.key.clone();
    let mut ev = next_event(&mut w, &[create(5000, "p3")], rev(100));
    let rec = ev.ops[0].cid.unwrap();
    assert!(w.consumer.has(&rec).unwrap());
    let (roots, blocks) = read_car(&ev.blocks).unwrap();
    ev.blocks = write_car(&roots, blocks.into_iter().filter(|(c, _)| *c != rec));
    verify_and_apply(&mut w.consumer, &w.replica, &ev, &key.public(), &w.clock).unwrap();
}

/// F-S2 (probe): the commit's `prev` must be the replica's head, and `since`, if
/// present, the replica's rev.
#[test]
fn rejects_commit_whose_prev_is_not_the_replica_head() {
    let mut w = world();
    let mut lying = w.head.clone();
    lying.head = w.head.commit.prev.unwrap();
    let (_, diff) = lying
        .apply_writes(&mut w.producer, &[create(5000, "new")], &w.key, rev(100))
        .unwrap();
    let ev = diff.to_event(&w.producer).unwrap();
    assert_eq!(ev.prev_data, Some(w.replica.commit.data));
    let key = w.key.clone();
    assert_eq!(rejected(&mut w, &ev, &key), SyncError::PrevMismatch);
}

#[test]
fn rejects_event_since_other_than_the_replica_rev() {
    let mut w = world();
    let ev = next_event(&mut w, &[create(5000, "new")], rev(100));
    let key = w.key.clone();
    let mut bad = ev.clone();
    bad.since = Some(rev(2));
    assert_eq!(rejected(&mut w, &bad, &key), SyncError::SinceMismatch);
    // `since` is optional.
    let mut none = ev.clone();
    none.since = None;
    verify_and_apply(&mut w.consumer, &w.replica, &none, &key.public(), &w.clock).unwrap();
}

/// F-S3 (probe): a rev beyond the consumer's clock plus the drift bound is refused.
#[test]
fn rejects_future_rev() {
    let limit = NOW + MAX_FUTURE_SKEW;
    let mut w = world();
    let key = w.key.clone();
    let far = Tid::from_parts(T + 10 * 365 * 86_400_000_000, 0);
    let ev = next_event(&mut w, &[create(5000, "new")], far);
    assert_eq!(
        rejected(&mut w, &ev, &key),
        SyncError::FutureRev {
            rev: far,
            limit_micros: limit
        }
    );
    let mut w = world();
    let key = w.key.clone();
    let just_over = Tid::from_parts(limit + 1, 0);
    let ev = next_event(&mut w, &[create(5000, "new")], just_over);
    assert!(matches!(
        rejected(&mut w, &ev, &key),
        SyncError::FutureRev { .. }
    ));
    // At the bound itself, accepted.
    let mut w = world();
    let key = w.key.clone();
    let ev = next_event(&mut w, &[create(5000, "new")], Tid::from_parts(limit, 0));
    verify_and_apply(&mut w.consumer, &w.replica, &ev, &key.public(), &w.clock).unwrap();
}

/// C3: a `CommitEvent` encodes with the `#commit` lexicon's field names: `prevData`,
/// `since` as null (not absent) on a first commit, `prev` absent on a create and `cid`
/// null on a delete. It round-trips through DAG-CBOR.
#[test]
fn commit_event_serde_uses_lexicon_names() {
    let mut w = world();
    let ev = next_event(
        &mut w,
        &[create(5000, "new"), update(1003, "edited"), delete(1007)],
        rev(100),
    );
    let bytes = to_dag_cbor(&ev).unwrap();
    assert_eq!(from_dag_cbor::<CommitEvent>(&bytes).unwrap(), ev);
    let Ipld::Map(m) = from_dag_cbor::<Ipld>(&bytes).unwrap() else {
        panic!("not a map")
    };
    let keys: Vec<&str> = m.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["blocks", "commit", "ops", "prevData", "rev", "since"]
    );
    assert_eq!(m["since"], Ipld::String(ev.since.unwrap().to_string()));
    assert_eq!(m["prevData"], Ipld::Link(ev.prev_data.unwrap()));
    assert_eq!(m["rev"], Ipld::String(ev.rev.to_string()));
    assert!(matches!(m["blocks"], Ipld::Bytes(_)));
    let Ipld::List(ops) = &m["ops"] else {
        panic!("ops not a list")
    };
    let op = |i: usize| match &ops[i] {
        Ipld::Map(o) => o.clone(),
        _ => panic!("op not a map"),
    };
    // Sorted by path: 1003 (update), 1007 (delete), 5000 (create).
    let (upd, del, cre) = (op(0), op(1), op(2));
    assert_eq!(upd["action"], Ipld::String("update".into()));
    assert!(matches!(upd["prev"], Ipld::Link(_)));
    assert_eq!(del["action"], Ipld::String("delete".into()));
    assert_eq!(del["cid"], Ipld::Null);
    assert!(matches!(del["prev"], Ipld::Link(_)));
    assert_eq!(cre["action"], Ipld::String("create".into()));
    assert!(matches!(cre["cid"], Ipld::Link(_)));
    assert!(!cre.contains_key("prev"));
    assert!(cre.contains_key("path"));

    // A first commit has no `since`: it is encoded as null, not left out.
    let first = CommitEvent {
        since: None,
        prev_data: None,
        ops: vec![],
        ..ev
    };
    let bytes = to_dag_cbor(&first).unwrap();
    let Ipld::Map(m) = from_dag_cbor::<Ipld>(&bytes).unwrap() else {
        panic!("not a map")
    };
    assert_eq!(m["since"], Ipld::Null);
    assert!(!m.contains_key("prevData"));
    assert_eq!(from_dag_cbor::<CommitEvent>(&bytes).unwrap(), first);
    let _ = Action::Create;
}

// ---- Record proofs ----

/// A `getRecord`-style proof for `path`: the commit, the covering proof and the record.
fn record_proof(w: &World, path: &str, with_record: bool) -> Vec<u8> {
    let mut cids = w.head.mst.covering_proof(&w.producer, path).unwrap();
    cids.insert(w.head.head);
    if let Some(rec) = w
        .head
        .mst
        .get(&w.producer, path)
        .unwrap()
        .filter(|_| with_record)
    {
        cids.insert(rec);
    }
    let blocks = cids
        .into_iter()
        .map(|c| (c, w.producer.get(&c).unwrap().unwrap()))
        .collect::<Vec<_>>();
    write_car(&[w.head.head], blocks)
}

fn post_rkey(i: u64) -> String {
    rev(1000 + i).to_string()
}

#[test]
fn record_proof_verifies_and_returns_the_record() {
    let w = world();
    let rkey = post_rkey(7);
    let car = record_proof(&w, &format!("app.bsky.feed.post/{rkey}"), true);
    let rec = verify_record_proof(&car, DID, &w.key.public(), "app.bsky.feed.post", &rkey).unwrap();
    let want = atjson_to_ipld(&json!({"$type": "app.bsky.feed.post", "text": "p7"})).unwrap();
    assert_eq!(rec, want);
}

#[test]
fn record_proof_rejects_tampering() {
    let w = world();
    let rkey = post_rkey(7);
    let path = format!("app.bsky.feed.post/{rkey}");
    let car = record_proof(&w, &path, true);
    let key = w.key.public();
    let verify = |car: &[u8], did: &str, key, rkey: &str| {
        verify_record_proof(car, did, key, "app.bsky.feed.post", rkey)
    };

    // Altered record bytes no longer hash to their CID.
    let rec_cid = w.head.mst.get(&w.producer, &path).unwrap().unwrap();
    let rec_bytes = w.producer.get(&rec_cid).unwrap().unwrap();
    let (roots, blocks) = read_car(&car).unwrap();
    let forged: Vec<_> = blocks
        .iter()
        .map(|(c, b)| {
            if *c == rec_cid {
                let mut b = b.clone();
                let i = b.windows(2).position(|x| x == b"p7").unwrap();
                b[i + 1] = b'8';
                (*c, b)
            } else {
                (*c, b.clone())
            }
        })
        .collect();
    let mut raw = write_car(&roots, Vec::new());
    for (c, b) in &forged {
        let cb = c.to_bytes();
        let len = cb.len() + b.len();
        raw.push(len as u8 | 0x80);
        raw.push((len >> 7) as u8);
        raw.extend(cb);
        raw.extend(b);
    }
    assert!(matches!(
        verify(&raw, DID, &key, &rkey),
        Err(SyncError::BadBlock(_))
    ));

    // A different record under its own CID: the tree still names the original.
    let other = to_dag_cbor(
        &atjson_to_ipld(&json!({"$type": "app.bsky.feed.post", "text": "evil"})).unwrap(),
    )
    .unwrap();
    let swapped: Vec<_> = blocks
        .iter()
        .filter(|(c, _)| *c != rec_cid)
        .cloned()
        .chain([(cid_for_cbor(&other), other)])
        .collect();
    let car2 = write_car(&roots, swapped);
    assert_eq!(
        verify(&car2, DID, &key, &rkey),
        Err(SyncError::MissingBlock(rec_cid))
    );
    assert_ne!(rec_bytes.len(), 0);

    // Wrong key, wrong DID, an absent record, no record block, two roots.
    let other_key = SigningKey::generate(KeyAlg::K256, &mut OsRng).public();
    assert_eq!(
        verify(&car, DID, &other_key, &rkey),
        Err(SyncError::BadSignature)
    );
    assert!(matches!(
        verify(&car, "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz", &key, &rkey),
        Err(SyncError::Repo(_))
    ));
    let absent = rev(5000).to_string();
    let car3 = record_proof(&w, &format!("app.bsky.feed.post/{absent}"), true);
    assert_eq!(
        verify(&car3, DID, &key, &absent),
        Err(SyncError::RecordNotFound)
    );
    let car4 = record_proof(&w, &path, false);
    assert_eq!(
        verify(&car4, DID, &key, &rkey),
        Err(SyncError::MissingBlock(rec_cid))
    );
    let car5 = write_car(&[roots[0], roots[0]], blocks.clone());
    assert!(matches!(
        verify(&car5, DID, &key, &rkey),
        Err(SyncError::BadBlock(_))
    ));
    // A root that is the record, not a commit.
    let car6 = write_car(&[rec_cid], blocks);
    assert!(verify(&car6, DID, &key, &rkey).is_err());
}

use std::collections::BTreeMap;
use std::path::Path;

use pdsswarm_core::blockstore::BlockStore;
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::dagcbor::{atjson_to_ipld, cid_for_raw, to_dag_cbor};
use pdsswarm_core::lease::{LeaseConfig, LeaseState};
use pdsswarm_core::rebase::{OverwrittenRecord, ProvisionalCommit, Side};
use pdsswarm_core::repo::WriteOp;
use pdsswarm_core::tid::Tid;
use pdsswarm_core::Cid;
use pdsswarm_device::store::{Store, StoreError, Tx};
use serde_json::{json, Value};

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const T: u64 = 1_700_000_000_000_000;

fn block(tag: &str) -> (Cid, Vec<u8>) {
    let bytes = to_dag_cbor(&atjson_to_ipld(&json!({"tag": tag})).unwrap()).unwrap();
    (pdsswarm_core::dagcbor::cid_for_cbor(&bytes), bytes)
}

fn op(rkey: &str) -> WriteOp {
    WriteOp::Create {
        collection: "app.bsky.feed.post".into(),
        rkey: rkey.into(),
        record: atjson_to_ipld(&json!({"$type": "app.bsky.feed.post", "text": rkey})).unwrap(),
    }
}

fn lease_state(cfg: LeaseConfig) -> LeaseState {
    let k = |b| {
        SigningKey::from_bytes(KeyAlg::P256, &[b; 32])
            .unwrap()
            .public()
            .to_did_key()
    };
    let repo = SigningKey::from_bytes(KeyAlg::K256, &[9; 32]).unwrap();
    LeaseState::genesis(DID, vec![k(1), k(2)], repo.public(), cfg)
}

/// Everything a transaction can change, comparable.
#[derive(Debug, PartialEq)]
struct Snapshot {
    head: Option<(Cid, Tid)>,
    cursor: Option<u64>,
    provisional_head: Option<Cid>,
    provisional: (Vec<ProvisionalCommit>, BTreeMap<Cid, usize>),
    queued: Vec<(WriteOp, u64)>,
    issuer: Option<Value>,
    holder: Option<Value>,
    overwritten: Vec<OverwrittenRecord>,
    account: Option<Value>,
    halt: Option<String>,
    blocks: Vec<bool>,
}

fn snapshot(s: &Store, probe: &[Cid]) -> Snapshot {
    Snapshot {
        head: s.replica_head().unwrap(),
        cursor: s.cursor().unwrap(),
        provisional_head: s.provisional_head().unwrap(),
        provisional: s.provisional().unwrap(),
        queued: s.queued().unwrap(),
        issuer: s
            .issuer_state()
            .unwrap()
            .map(|l| serde_json::to_value(l).unwrap()),
        holder: s
            .holder_state()
            .unwrap()
            .map(|l| serde_json::to_value(l).unwrap()),
        overwritten: s.overwritten().unwrap(),
        account: s.account_state().unwrap(),
        halt: s.halt().unwrap(),
        blocks: probe.iter().map(|c| s.has(c).unwrap()).collect(),
    }
}

/// A store with some state already in it.
fn baseline(dir: &Path) -> Store {
    let mut s = Store::open(dir).unwrap();
    let (c0, b0) = block("base");
    s.transaction(|tx| {
        tx.put_raw(c0, b0)?;
        tx.set_replica_head(&c0, &Tid::from_parts(T, 0))?;
        tx.set_cursor("h", 10)?;
        tx.queue(&op("q1"), T)?;
        tx.queue(&op("q2"), T + 1)?;
        tx.set_issuer_state(&lease_state(LeaseConfig::default()))?;
        Ok(())
    })
    .unwrap();
    s
}

type Change = fn(&mut Tx) -> Result<(), StoreError>;

/// For every fault point in `change`: the transaction fails, and after a reopen the
/// store is exactly as before. Then, unfaulted, it lands whole. Returns the number of
/// fault points.
fn atomic_under_fault(change: Change, probe: &[Cid]) -> u64 {
    let mut n = 0;
    loop {
        let dir = tempfile::tempdir().unwrap();
        let before = snapshot(&baseline(dir.path()), probe);
        let mut s = Store::open(dir.path()).unwrap();
        s.fail_after(n);
        let r = s.transaction(change);
        drop(s);
        let s = Store::open(dir.path()).unwrap();
        match r {
            Err(StoreError::Fault) => {
                assert_eq!(snapshot(&s, probe), before, "fault point {n}");
                n += 1;
            }
            Ok(()) => {
                let after = snapshot(&s, probe);
                assert_ne!(after, before);
                // Unfaulted, from the same baseline, gives the same result.
                let dir2 = tempfile::tempdir().unwrap();
                let mut s2 = baseline(dir2.path());
                s2.transaction(change).unwrap();
                assert_eq!(snapshot(&s2, probe), after);
                return n;
            }
            Err(e) => panic!("fault point {n}: {e}"),
        }
    }
}

fn commit_shaped(tx: &mut Tx) -> Result<(), StoreError> {
    let blocks: Vec<_> = ["c1", "c2", "c3"].into_iter().map(block).collect();
    let head = blocks[0].0;
    tx.put_many(blocks)?;
    tx.set_replica_head(&head, &Tid::from_parts(T, 1))?;
    tx.set_cursor("h", 11)?;
    Ok(())
}

fn provisional_shaped(tx: &mut Tx) -> Result<(), StoreError> {
    let (c, b) = block("p1");
    tx.put_raw(c, b)?;
    let ops = tx.take_queued()?;
    let pc = ProvisionalCommit {
        ops: ops.into_iter().map(|(op, time, _)| (op, time)).collect(),
        rev: Tid::from_parts(T, 5),
    };
    tx.set_provisional(&c, &[pc], &BTreeMap::from([(c, 0)]))?;
    tx.add_overwritten(&OverwrittenRecord {
        path: "app.bsky.feed.post/q1".into(),
        cid: None,
        time: T,
        side: Side::Remote,
    })?;
    Ok(())
}

fn lease_shaped(tx: &mut Tx) -> Result<(), StoreError> {
    let mut issuer = tx.issuer_state()?.unwrap();
    issuer.set_rotation_keys(vec![], T);
    tx.set_issuer_state(&issuer)?;
    tx.set_holder_state(&lease_state(LeaseConfig::with_renewer()))?;
    tx.set_account_state(&json!({"handle": "alice.test"}))?;
    tx.set_halt("test")?;
    Ok(())
}

#[test]
fn transaction_is_atomic_under_fault() {
    let probe: Vec<Cid> = ["c1", "c2", "c3", "p1"]
        .into_iter()
        .map(|t| block(t).0)
        .collect();
    // Blocks (3) + head + cursor + commit.
    assert_eq!(atomic_under_fault(commit_shaped, &probe), 6);
    // Block + take queue + provisional + overwritten + commit.
    assert_eq!(atomic_under_fault(provisional_shaped, &probe), 5);
    // Issuer + holder + account + halt + commit.
    assert_eq!(atomic_under_fault(lease_shaped, &probe), 5);
}

#[test]
fn bad_block_fails_the_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = baseline(dir.path());
    let before = snapshot(&s, &[]);
    let (c, _) = block("x");
    let r = s.transaction(|tx| {
        tx.set_cursor("h", 99)?;
        tx.put_raw(c, b"not it".to_vec())?;
        Ok(())
    });
    assert!(matches!(r, Err(StoreError::Block(_))), "{r:?}");
    assert_eq!(snapshot(&s, &[]), before);
    // Nothing is deleted.
    let (c0, _) = block("base");
    s.transaction(|tx| Ok(tx.delete(&c0)?)).unwrap();
    assert!(s.has(&c0).unwrap());
}

#[test]
fn blob_hash_mismatch_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(dir.path()).unwrap();
    let cid = cid_for_raw(b"the blob");
    assert!(matches!(
        s.put_blob(&cid, "image/png", b"another blob"),
        Err(StoreError::BlobMismatch(_))
    ));
    assert_eq!(s.blob(&cid).unwrap(), None);
    assert!(s.blob_cids().unwrap().is_empty());
    // A file swapped under the store is not served.
    s.put_blob(&cid, "image/png", b"the blob").unwrap();
    std::fs::write(dir.path().join("blobs").join(cid.to_string()), b"tampered").unwrap();
    assert!(matches!(s.blob(&cid), Err(StoreError::BlobMismatch(_))));
}

fn blob_dir_entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir.join("blobs"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn blob_write_is_atomic() {
    let bytes = b"blob bytes".to_vec();
    let cid = cid_for_raw(&bytes);
    let mut points = 0;
    loop {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path()).unwrap();
        s.fail_after(points);
        match s.put_blob(&cid, "video/mp4", &bytes) {
            Err(StoreError::Fault) => {
                drop(s);
                let s = Store::open(dir.path()).unwrap();
                assert_eq!(s.blob(&cid).unwrap(), None, "fault point {points}");
                assert!(s.blob_cids().unwrap().is_empty());
                assert!(
                    blob_dir_entries(dir.path())
                        .iter()
                        .all(|n| !n.starts_with(".tmp-")),
                    "no temp file left"
                );
                // A retry lands it.
                s.put_blob(&cid, "video/mp4", &bytes).unwrap();
                assert_eq!(
                    s.blob(&cid).unwrap(),
                    Some(("video/mp4".into(), bytes.clone()))
                );
                points += 1;
            }
            Ok(()) => break,
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(points, 2);
    // A temp file a crash left behind is swept on open.
    let dir = tempfile::tempdir().unwrap();
    drop(Store::open(dir.path()).unwrap());
    std::fs::write(dir.path().join("blobs/.tmp-dead"), b"partial").unwrap();
    drop(Store::open(dir.path()).unwrap());
    assert!(blob_dir_entries(dir.path()).is_empty());
}

#[test]
fn blob_mime_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(dir.path()).unwrap();
    let a = cid_for_raw(b"a");
    let b = cid_for_raw(b"b");
    s.put_blob(&a, "image/jpeg", b"a").unwrap();
    s.put_blob(&b, "video/mp4", b"b").unwrap();
    drop(s);
    let s = Store::open(dir.path()).unwrap();
    assert_eq!(
        s.blob(&a).unwrap(),
        Some(("image/jpeg".into(), b"a".to_vec()))
    );
    assert_eq!(
        s.blob(&b).unwrap(),
        Some(("video/mp4".into(), b"b".to_vec()))
    );
    assert_eq!(s.blob_cids().unwrap(), [a, b].into_iter().collect());
    assert_eq!(s.blob(&cid_for_raw(b"c")).unwrap(), None);
}

#[test]
fn two_lease_states_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(dir.path()).unwrap();
    assert!(s.issuer_state().unwrap().is_none());
    assert!(s.holder_state().unwrap().is_none());
    let issuer = lease_state(LeaseConfig::default());
    let holder = lease_state(LeaseConfig::with_renewer());
    s.transaction(|tx| {
        tx.set_issuer_state(&issuer)?;
        tx.set_holder_state(&holder)
    })
    .unwrap();
    drop(s);
    let s = Store::open(dir.path()).unwrap();
    let j = |l: &LeaseState| serde_json::to_value(l).unwrap();
    assert_eq!(j(&s.issuer_state().unwrap().unwrap()), j(&issuer));
    assert_eq!(j(&s.holder_state().unwrap().unwrap()), j(&holder));
    assert_ne!(j(&issuer), j(&holder));
}

#[test]
fn queue_keeps_order() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(dir.path()).unwrap();
    let ops: Vec<_> = (0..20).map(|i| (op(&format!("r{i:02}")), T - i)).collect();
    for (o, t) in &ops {
        s.transaction(|tx| tx.queue(o, *t)).unwrap();
    }
    drop(s);
    let mut s = Store::open(dir.path()).unwrap();
    assert_eq!(s.queued().unwrap(), ops);
    let taken = s.transaction(|tx| tx.take_queued()).unwrap();
    let plain: Vec<_> = ops.iter().map(|(o, t)| (o.clone(), *t, false)).collect();
    assert_eq!(taken, plain);
    assert!(s.queued().unwrap().is_empty());
    s.transaction(|tx| tx.queue(&op("next"), 1)).unwrap();
    assert_eq!(s.queued().unwrap(), vec![(op("next"), 1)]);
}

/// The store holds the queue and the account state (the password hash): owner-only.
#[test]
fn state_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    store.transaction(|tx| tx.set_cursor("h", 1)).unwrap();
    for name in ["state.sqlite", "state.sqlite-wal"] {
        let mode = std::fs::metadata(dir.path().join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
}

/// Reads inside a transaction see what it wrote; `clear_cursor` forgets the cursor.
#[test]
fn transaction_reads_its_own_writes() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let holder = lease_state(LeaseConfig::default());
    let (cursor, held) = store
        .transaction(|tx| {
            assert_eq!(tx.cursor()?, None);
            assert!(tx.holder_state()?.is_none());
            tx.set_cursor("h", 7)?;
            tx.set_holder_state(&holder)?;
            Ok((tx.cursor()?, tx.holder_state()?))
        })
        .unwrap();
    assert_eq!(cursor, Some(7));
    assert_eq!(
        serde_json::to_string(&held.unwrap()).unwrap(),
        serde_json::to_string(&holder).unwrap()
    );
    let cleared = store
        .transaction(|tx| {
            tx.clear_cursor()?;
            tx.cursor()
        })
        .unwrap();
    assert_eq!(cleared, None);
    assert_eq!(store.cursor().unwrap(), None);
}

/// `dequeue` removes the one op it names.
#[test]
fn dequeue_removes_one_op() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    store
        .transaction(|tx| {
            tx.queue(&op("a"), 1)?;
            tx.queue_put(&op("b"), 2)
        })
        .unwrap();
    let (id, first, time, upsert) = store.queue_front().unwrap().unwrap();
    assert_eq!((first, time, upsert), (op("a"), 1, false));
    store.transaction(|tx| tx.dequeue(id)).unwrap();
    assert_eq!(store.queued().unwrap(), vec![(op("b"), 2)]);
    // A put keeps its mark (A2-R4).
    let (id, _, _, upsert) = store.queue_front().unwrap().unwrap();
    assert!(upsert);
    store.transaction(|tx| tx.dequeue(id)).unwrap();
    assert_eq!(store.queue_front().unwrap(), None);
}

#[test]
fn provisional_base_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    assert_eq!(store.provisional_base().unwrap(), None);
    let (cid, _) = block("base");
    store
        .transaction(|tx| tx.set_provisional_base(&cid))
        .unwrap();
    assert_eq!(store.provisional_base().unwrap(), Some(cid));
}

/// A blob whose row is there but whose file is gone is an error naming it, never an
/// absent blob (HIGH-10), and the store no longer counts it as held; one whose file
/// cannot be read is an error too.
#[test]
fn blob_missing_file_is_an_error_unreadable_is_error() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let bytes = b"a blob".to_vec();
    let cid = cid_for_raw(&bytes);
    store.put_blob(&cid, "text/plain", &bytes).unwrap();
    assert!(store.has_blob(&cid).unwrap());
    let path = dir.path().join("blobs").join(cid.to_string());
    std::fs::remove_file(&path).unwrap();
    match store.blob(&cid) {
        Err(StoreError::BlobMissing(c)) => assert_eq!(c, cid),
        other => panic!("{other:?}"),
    }
    assert!(!store.has_blob(&cid).unwrap());
    // A truncated file is not held either.
    std::fs::write(&path, b"a bl").unwrap();
    assert!(!store.has_blob(&cid).unwrap());
    std::fs::remove_file(&path).unwrap();
    // A directory where the file should be: reading it fails, and says so.
    std::fs::create_dir(&path).unwrap();
    assert!(store.blob(&cid).is_err());
}

/// Blocks written through the store's own `BlockStore` (outside a transaction) land,
/// and an injected fault crossing that interface comes back as the fault.
#[test]
fn block_store_writes_and_faults() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let (a, ab) = block("a");
    let (b, bb) = block("b");
    let (c, cb) = block("c");
    BlockStore::put_raw(&mut store, a, ab.clone()).unwrap();
    BlockStore::put_many(&mut store, vec![(b, bb.clone())]).unwrap();
    assert_eq!(BlockStore::get(&store, &a).unwrap(), Some(ab));
    assert_eq!(BlockStore::get(&store, &b).unwrap(), Some(bb));
    store.fail_after(0);
    let e = BlockStore::put_raw(&mut store, c, cb).unwrap_err();
    assert!(matches!(StoreError::from(e), StoreError::Fault));
    assert_eq!(BlockStore::get(&store, &c).unwrap(), None);
    // Any other backend error stays what it is.
    let other = pdsswarm_core::blockstore::StoreError::Backend("disk on fire".into());
    assert!(!matches!(StoreError::from(other), StoreError::Fault));
}

fn overridden_record() -> pdsswarm_device::store::RecoveryRecord {
    pdsswarm_device::store::RecoveryRecord {
        did: "did:plc:x".into(),
        op_cid: "bafy".into(),
        prior_atproto_key: "did:key:zP".into(),
        prior_rotation_keys: vec![],
        final_at: 1,
        overridden_by: Some("did:key:zA".into()),
        final_seen: false,
        restored_after: None,
    }
}

/// Survey L2, review S3: a store from before the halts were apart is migrated on open
/// from its recovery record. Overridden: the override halt is set, and an old
/// override text leaves the follower's key. Not overridden: an old override text is
/// dropped (no override is in force). A follower's own halt stays where it is.
#[test]
fn an_old_override_halt_is_migrated_from_the_recovery_record() {
    let over = format!(
        "{} did:key:zA",
        pdsswarm_device::identity::RECOVERY_OVERRIDDEN
    );
    for overridden in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        s.transaction(|tx| {
            if overridden {
                tx.set_recovery_record(&overridden_record())?;
            }
            tx.set_halt(&over)
        })
        .unwrap();
        drop(s);
        let s = Store::open(dir.path()).unwrap();
        let want = overridden.then(|| over.clone());
        assert_eq!(s.override_halt().unwrap(), want, "{overridden}");
        assert_eq!(s.replica_halt().unwrap(), None, "{overridden}");
        assert_eq!(s.halt().unwrap(), want, "{overridden}");
    }

    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(dir.path()).unwrap();
    s.transaction(|tx| tx.set_halt("#commit 3: bad")).unwrap();
    drop(s);
    let s = Store::open(dir.path()).unwrap();
    assert_eq!(s.override_halt().unwrap(), None);
    assert_eq!(s.replica_halt().unwrap().as_deref(), Some("#commit 3: bad"));
}

/// Review S3: a store from before the split, recorded overridden, whose shared halt
/// no longer holds the override's text (the follower overwrote it, or an attach
/// cleared it), still gets its override halt on open; a follower's text stays.
#[test]
fn review_an_overridden_store_whose_halt_was_overwritten_or_cleared() {
    let over = format!(
        "{} did:key:zA",
        pdsswarm_device::identity::RECOVERY_OVERRIDDEN
    );
    for old_halt in [Some("#commit 3: bad"), None] {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        s.transaction(|tx| {
            tx.set_recovery_record(&overridden_record())?;
            if let Some(h) = old_halt {
                tx.set_halt(h)?;
            }
            Ok(())
        })
        .unwrap();
        drop(s);
        let s = Store::open(dir.path()).unwrap();
        assert!(s.override_refusal().unwrap().is_some());
        assert_eq!(
            s.override_halt().unwrap().as_deref(),
            Some(over.as_str()),
            "{old_halt:?}"
        );
        assert_eq!(s.replica_halt().unwrap().as_deref(), old_halt);
        assert_eq!(s.halt().unwrap().as_deref(), Some(over.as_str()));
        // Opened again: nothing changes.
        drop(s);
        let s = Store::open(dir.path()).unwrap();
        assert_eq!(s.override_halt().unwrap().as_deref(), Some(over.as_str()));
        assert_eq!(s.replica_halt().unwrap().as_deref(), old_halt);
    }
}

fn deployment_on(hostname: &str) -> pdsswarm_device::store::Deployment {
    pdsswarm_device::store::Deployment {
        app: format!("app-{hostname}"),
        bucket: "b".into(),
        key_id: "k".into(),
        policy_arn: "p".into(),
        base_url: "http://x".into(),
        hostname: hostname.into(),
        region: "iad".into(),
        image_digest: "sha256:0".into(),
        previous: None,
        created_at: T,
    }
}

/// Review S6: each hostname keeps the highest seq known there. The mark of the hostname
/// whose log the cursor is in is its cursor; a cursor on another hostname keeps the old
/// one's, whatever the cursor does next; a cleared cursor keeps it too; a later, higher
/// cursor on a hostname raises it. A deployment's record or removal never moves the
/// cursor's hostname (review S9).
#[test]
fn each_hostname_keeps_its_seq_mark() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(dir.path()).unwrap();
    s.transaction(|tx| {
        tx.set_deployment(&deployment_on("a"))?;
        tx.set_cursor("a", T + 500)
    })
    .unwrap();
    assert_eq!(s.seq_mark("a").unwrap(), T + 500);
    assert_eq!(s.seq_mark("b").unwrap(), 0);
    // The attach's order: the cursor moved to the new runtime's log (here higher than
    // any seq seen on a), then the switch. a keeps the highest seq seen there (N8).
    s.transaction(|tx| {
        tx.set_cursor("b", T + 9_000)?;
        tx.set_deployment(&deployment_on("b"))
    })
    .unwrap();
    assert_eq!(s.seq_mark("a").unwrap(), T + 500, "kept past the switch");
    assert_eq!(s.seq_mark("b").unwrap(), T + 9_000);
    // A deployment alone does not move the cursor: it is still b's.
    s.transaction(|tx| tx.set_deployment(&deployment_on("c")))
        .unwrap();
    assert_eq!(s.followed_hostname().unwrap(), Some("b".into()));
    assert_eq!(s.seq_mark("b").unwrap(), T + 9_000);
    assert_eq!(s.seq_mark("c").unwrap(), 0);
    s.transaction(|tx| tx.set_cursor("c", T + 20)).unwrap();
    assert_eq!(
        s.seq_mark("b").unwrap(),
        T + 9_000,
        "kept past the cursor's move"
    );
    assert_eq!(s.seq_mark("c").unwrap(), T + 20);
    s.transaction(|tx| tx.clear_cursor()).unwrap();
    assert_eq!(
        s.seq_mark("c").unwrap(),
        T + 20,
        "kept past a cleared cursor"
    );
    s.transaction(|tx| {
        tx.set_cursor("c", T + 30)?;
        tx.clear_deployment()
    })
    .unwrap();
    assert_eq!(s.seq_mark("c").unwrap(), T + 30, "kept past a teardown");
    assert_eq!(s.seq_mark("a").unwrap(), T + 500);
    drop(s);
    let s = Store::open(dir.path()).unwrap();
    assert_eq!(s.seq_mark("a").unwrap(), T + 500, "durable");
    assert_eq!(s.seq_mark("c").unwrap(), T + 30, "durable");
}

/// Review N8: whichever order the cursor's move to the new runtime's higher seq and the
/// switch come in, the old hostname's mark stays the highest seq seen there.
#[test]
fn review3_switch_overwrites_the_old_hostnames_mark_with_the_new_runtimes_seq() {
    for cursor_first in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(dir.path()).unwrap();
        s.transaction(|tx| {
            tx.set_deployment(&deployment_on("a"))?;
            tx.set_cursor("a", T + 500)
        })
        .unwrap();
        s.transaction(|tx| {
            if cursor_first {
                tx.set_cursor("b", T + 9_000)?;
                tx.set_deployment(&deployment_on("b"))
            } else {
                tx.set_deployment(&deployment_on("b"))?;
                tx.set_cursor("b", T + 9_000)
            }
        })
        .unwrap();
        assert_eq!(s.seq_mark("a").unwrap(), T + 500, "{cursor_first}");
        assert_eq!(s.seq_mark("b").unwrap(), T + 9_000, "{cursor_first}");
    }
}

/// Review S9: a cursor set with no deployment recorded (a joined or recovered device,
/// a manual attach) keeps its hostname's mark when cleared, across a reopen.
#[test]
fn a_cursor_without_a_deployment_keeps_its_mark() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(dir.path()).unwrap();
    s.transaction(|tx| tx.set_cursor("h", T + 700)).unwrap();
    assert_eq!(s.seq_mark("h").unwrap(), T + 700);
    s.transaction(|tx| tx.clear_cursor()).unwrap();
    drop(s);
    let s = Store::open(dir.path()).unwrap();
    assert_eq!(s.seq_mark("h").unwrap(), T + 700);
    assert_eq!(s.followed_hostname().unwrap(), Some("h".into()));
}

/// Review S9: a store from before the record names the cursor's hostname only through
/// the deployment. Its mark is the cursor; a new deployment pins the cursor to the old
/// hostname rather than moving it, and the cursor's move to the new log keeps the mark.
#[test]
fn an_upgraded_store_keys_the_cursor_by_its_deployment() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = Store::open(dir.path()).unwrap();
    s.transaction(|tx| {
        tx.set_deployment(&deployment_on("a"))?;
        tx.set_cursor("a", T + 500)
    })
    .unwrap();
    drop(s);
    // As written before the record existed.
    let c = rusqlite::Connection::open(dir.path().join("state.sqlite")).unwrap();
    c.execute("DELETE FROM kv WHERE key = 'followed_hostname'", [])
        .unwrap();
    drop(c);
    let mut s = Store::open(dir.path()).unwrap();
    assert_eq!(s.followed_hostname().unwrap(), Some("a".into()));
    assert_eq!(s.seq_mark("a").unwrap(), T + 500);
    s.transaction(|tx| tx.set_deployment(&deployment_on("b")))
        .unwrap();
    assert_eq!(s.followed_hostname().unwrap(), Some("a".into()), "pinned");
    assert_eq!(s.seq_mark("a").unwrap(), T + 500);
    assert_eq!(s.seq_mark("b").unwrap(), 0);
    s.transaction(|tx| tx.set_cursor("b", T + 9_000)).unwrap();
    assert_eq!(s.seq_mark("a").unwrap(), T + 500, "kept");
    assert_eq!(s.seq_mark("b").unwrap(), T + 9_000);
}

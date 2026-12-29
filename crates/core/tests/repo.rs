use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::car::read_car;
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::dagcbor::{atjson_to_ipld, cid_for_cbor, to_dag_cbor};
use pdsswarm_core::mst::Mst;
use pdsswarm_core::repo::{verify_commit, Commit, Repo, RepoError, WriteOp};
use pdsswarm_core::tid::Tid;
use pdsswarm_core::Ipld;
use rand_core::OsRng;
use serde_json::json;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const T: u64 = 1_700_000_000_000_000;

fn rev(i: u64) -> Tid {
    Tid::from_parts(T + i, 0)
}

fn post(text: &str) -> Ipld {
    atjson_to_ipld(
        &json!({"$type": "app.bsky.feed.post", "text": text, "createdAt": "2026-12-12T00:00:00Z"}),
    )
    .unwrap()
}

fn create(collection: &str, rkey: &str, text: &str) -> WriteOp {
    WriteOp::Create {
        collection: collection.into(),
        rkey: rkey.into(),
        record: post(text),
    }
}

fn setup() -> (MemoryBlockStore, SigningKey, Repo) {
    let mut store = MemoryBlockStore::new();
    let key = SigningKey::generate(KeyAlg::K256, &mut OsRng);
    let repo = Repo::create(&mut store, DID, &key, rev(1)).unwrap();
    (store, key, repo)
}

#[test]
fn create_then_apply_and_verify() {
    let (mut store, key, repo) = setup();
    assert_eq!(repo.commit.version, 3);
    assert_eq!(repo.commit.prev, None);
    assert_eq!(repo.commit.did, DID);
    verify_commit(&store, &repo.head, &key.public()).unwrap();
    let rkey = rev(2).to_string();
    let (next, diff) = repo
        .apply_writes(
            &mut store,
            &[create("app.bsky.feed.post", &rkey, "hi")],
            &key,
            rev(2),
        )
        .unwrap();
    let c = verify_commit(&store, &next.head, &key.public()).unwrap();
    assert_eq!(c, next.commit);
    assert_eq!(c.prev, Some(repo.head));
    assert_eq!(c.rev, rev(2));
    let path = format!("app.bsky.feed.post/{rkey}");
    let record_cid = cid_for_cbor(&to_dag_cbor(&post("hi")).unwrap());
    assert_eq!(next.mst.get(&store, &path).unwrap(), Some(record_cid));
    assert_eq!(diff.commit, next.head);
    assert_eq!(diff.rev, rev(2));
    assert_eq!(diff.prev_data, repo.commit.data);
    assert_eq!(diff.ops.len(), 1);
    assert_eq!(diff.ops[0].key, path);
    assert_eq!(diff.ops[0].new, Some(record_cid));
    assert!(diff.blocks.contains(&record_cid));
    assert!(diff.blocks.contains(&next.head));
    // Load from the head gives the same repo.
    let loaded = Repo::load(&store, next.head).unwrap();
    assert_eq!(loaded.commit, next.commit);
    assert_eq!(loaded.mst.root(), next.mst.root());
}

#[test]
fn commit_wire_form_matches_the_repo_spec() {
    let (store, key, repo) = setup();
    let bytes = store.get(&repo.head).unwrap().unwrap();
    let ipld: Ipld = pdsswarm_core::dagcbor::from_dag_cbor(&bytes).unwrap();
    let Ipld::Map(m) = ipld else {
        panic!("commit is a map")
    };
    let keys: Vec<&str> = m.keys().map(|k| k.as_str()).collect();
    assert_eq!(keys, vec!["data", "did", "prev", "rev", "sig", "version"]);
    assert_eq!(m["prev"], Ipld::Null);
    assert_eq!(m["version"], Ipld::Integer(3));
    assert_eq!(m["rev"], Ipld::String(rev(1).to_string()));
    assert!(matches!(&m["sig"], Ipld::Bytes(b) if b.len() == 64));
    // The signature covers the commit without `sig`.
    let mut unsigned = m.clone();
    let Some(Ipld::Bytes(sig)) = unsigned.remove("sig") else {
        panic!()
    };
    key.public()
        .verify(&to_dag_cbor(&Ipld::Map(unsigned)).unwrap(), &sig)
        .unwrap();
}

#[test]
fn rev_must_strictly_increase() {
    let (mut store, key, repo) = setup();
    let op = create("app.bsky.feed.post", "a", "x");
    for bad in [rev(1), rev(0)] {
        assert_eq!(
            repo.apply_writes(&mut store, std::slice::from_ref(&op), &key, bad)
                .err(),
            Some(RepoError::RevNotIncreasing {
                current: rev(1),
                proposed: bad
            })
        );
    }
}

#[test]
fn verify_rejects_wrong_key() {
    let (store, _key, repo) = setup();
    let other = SigningKey::generate(KeyAlg::K256, &mut OsRng);
    assert_eq!(
        verify_commit(&store, &repo.head, &other.public()).err(),
        Some(RepoError::BadSignature)
    );
    let missing = cid_for_cbor(b"nope");
    assert_eq!(
        verify_commit(&store, &missing, &other.public()).err(),
        Some(RepoError::MissingBlock(missing))
    );
}

#[test]
fn verify_rejects_tampered_commit() {
    let (mut store, key, repo) = setup();
    let mut c: Commit = repo.commit.clone();
    c.rev = rev(9);
    let cid = store.put(to_dag_cbor(&c).unwrap()).unwrap();
    assert_eq!(
        verify_commit(&store, &cid, &key.public()).err(),
        Some(RepoError::BadSignature)
    );
}

#[test]
fn update_and_delete_ops() {
    let (mut store, key, repo) = setup();
    let (r1, _) = repo
        .apply_writes(
            &mut store,
            &[
                create("app.bsky.feed.post", "a", "one"),
                create("app.bsky.feed.post", "b", "two"),
            ],
            &key,
            rev(2),
        )
        .unwrap();
    let ops = [
        WriteOp::Update {
            collection: "app.bsky.feed.post".into(),
            rkey: "a".into(),
            record: post("uno"),
        },
        WriteOp::Delete {
            collection: "app.bsky.feed.post".into(),
            rkey: "b".into(),
        },
    ];
    assert_eq!(ops[1].path(), "app.bsky.feed.post/b");
    let (r2, diff) = r1.apply_writes(&mut store, &ops, &key, rev(3)).unwrap();
    let entries = r2.mst.entries(&store).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].1,
        cid_for_cbor(&to_dag_cbor(&post("uno")).unwrap())
    );
    assert_eq!(diff.ops.len(), 2);
    // Errors from the MST surface as RepoError::Mst.
    assert!(matches!(
        r2.apply_writes(&mut store, &ops[1..], &key, rev(4)),
        Err(RepoError::Mst(_))
    ));
}

#[test]
fn export_car_roundtrips_into_fresh_store() {
    let (mut store, key, mut repo) = setup();
    for i in 0..30u64 {
        let rkey = rev(100 + i).to_string();
        repo = repo
            .apply_writes(
                &mut store,
                &[create("app.bsky.feed.post", &rkey, &format!("p{i}"))],
                &key,
                rev(10 + i),
            )
            .unwrap()
            .0;
    }
    let car = repo.export_car(&store).unwrap();
    let (roots, blocks) = read_car(&car).unwrap();
    assert_eq!(roots, vec![repo.head]);
    let mut fresh = MemoryBlockStore::new();
    fresh.put_many(blocks).unwrap();
    let loaded = Repo::load(&fresh, repo.head).unwrap();
    verify_commit(&fresh, &loaded.head, &key.public()).unwrap();
    let entries = loaded.mst.entries(&fresh).unwrap();
    assert_eq!(entries, repo.mst.entries(&store).unwrap());
    for (_, cid) in entries {
        assert!(fresh.has(&cid).unwrap());
    }
}

#[test]
fn diff_blocks_invert_to_prev_data() {
    let (mut store, key, mut repo) = setup();
    for i in 0..40u64 {
        let rkey = rev(1000 + i).to_string();
        repo = repo
            .apply_writes(
                &mut store,
                &[create("app.bsky.feed.post", &rkey, &format!("p{i}"))],
                &key,
                rev(10 + i),
            )
            .unwrap()
            .0;
    }
    let ops = [
        create("app.bsky.feed.post", &rev(5000).to_string(), "new"),
        WriteOp::Delete {
            collection: "app.bsky.feed.post".into(),
            rkey: rev(1003).to_string(),
        },
        WriteOp::Update {
            collection: "app.bsky.feed.post".into(),
            rkey: rev(1020).to_string(),
            record: post("edited"),
        },
    ];
    let (next, diff) = repo.apply_writes(&mut store, &ops, &key, rev(100)).unwrap();
    let mut partial = MemoryBlockStore::new();
    for c in &diff.blocks {
        partial.put_raw(*c, store.get(c).unwrap().unwrap()).unwrap();
    }
    let mut mst = Mst::load(next.commit.data);
    for op in &diff.ops {
        mst = match (op.old, op.new) {
            (None, Some(_)) => mst.delete(&mut partial, &op.key).unwrap(),
            (Some(old), None) => mst.add(&mut partial, &op.key, old).unwrap(),
            (Some(old), Some(_)) => mst.update(&mut partial, &op.key, old).unwrap(),
            (None, None) => unreachable!(),
        };
    }
    assert_eq!(mst.root(), diff.prev_data);
    assert_eq!(diff.prev_data, repo.commit.data);
}

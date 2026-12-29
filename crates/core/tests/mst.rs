use std::collections::{BTreeMap, BTreeSet};

use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::dagcbor::{cid_for_cbor, to_dag_cbor};
use pdsswarm_core::mst::{common_prefix_len, key_height, KeyChange, Mst, MstError};
use pdsswarm_core::Cid;
use serde::Deserialize;

fn fixture<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[derive(Deserialize)]
struct KeyHeight {
    key: String,
    height: u8,
}

#[derive(Deserialize)]
struct CommonPrefix {
    left: String,
    right: String,
    len: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommitProof {
    comment: String,
    leaf_value: String,
    keys: Vec<String>,
    adds: Vec<String>,
    dels: Vec<String>,
    root_before_commit: String,
    root_after_commit: String,
    blocks_in_proof: Vec<String>,
}

fn cid(s: &str) -> Cid {
    Cid::try_from(s).unwrap()
}

fn value(i: u64) -> Cid {
    cid_for_cbor(&to_dag_cbor(&i).unwrap())
}

fn build(store: &mut MemoryBlockStore, keys: &[String], v: Cid) -> Mst {
    let mut mst = Mst::create(store).unwrap();
    for k in keys {
        mst = mst.add(store, k, v).unwrap();
    }
    mst
}

/// Deterministic pseudo-random record keys with a spread of heights.
fn keys(n: u64, seed: u64) -> Vec<String> {
    (0..n)
        .map(|i| {
            let h = cid_for_cbor(&to_dag_cbor(&(seed, i)).unwrap());
            let tail: String = h.to_string().chars().skip(20).take(12).collect();
            format!("app.bsky.feed.post/{tail}")
        })
        .collect()
}

#[test]
fn key_heights_fixture() {
    let entries: Vec<KeyHeight> = fixture("key_heights.json");
    assert_eq!(entries.len(), 9);
    for e in entries {
        assert_eq!(key_height(&e.key), e.height, "{}", e.key);
    }
}

#[test]
fn common_prefix_fixture() {
    let entries: Vec<CommonPrefix> = fixture("common_prefix.json");
    assert_eq!(entries.len(), 13);
    for e in entries {
        assert_eq!(
            common_prefix_len(&e.left, &e.right),
            e.len,
            "{:?} {:?}",
            e.left,
            e.right
        );
    }
}

#[test]
fn commit_proof_fixture_roots() {
    let entries: Vec<CommitProof> = fixture("commit-proof-fixtures.json");
    assert_eq!(entries.len(), 6);
    for e in entries {
        let mut store = MemoryBlockStore::new();
        let v = cid(&e.leaf_value);
        let mut mst = build(&mut store, &e.keys, v);
        assert_eq!(
            mst.root(),
            cid(&e.root_before_commit),
            "before: {}",
            e.comment
        );
        for k in &e.adds {
            mst = mst.add(&mut store, k, v).unwrap();
        }
        for k in &e.dels {
            mst = mst.delete(&mut store, k).unwrap();
        }
        assert_eq!(
            mst.root(),
            cid(&e.root_after_commit),
            "after: {}",
            e.comment
        );
        // And the reverse: undo the commit, get the original root back.
        for k in &e.dels {
            mst = mst.add(&mut store, k, v).unwrap();
        }
        for k in &e.adds {
            mst = mst.delete(&mut store, k).unwrap();
        }
        assert_eq!(
            mst.root(),
            cid(&e.root_before_commit),
            "undo: {}",
            e.comment
        );
    }
}

#[test]
fn insertion_order_does_not_change_root() {
    let ks = keys(300, 1);
    let mut store = MemoryBlockStore::new();
    let fwd = build(&mut store, &ks, value(1));
    let mut rev = ks.clone();
    rev.reverse();
    let back = build(&mut store, &rev, value(1));
    assert_eq!(fwd.root(), back.root());
    let mut sorted = ks.clone();
    sorted.sort();
    assert_eq!(build(&mut store, &sorted, value(1)).root(), fwd.root());
}

#[test]
fn random_adds_and_deletes_match_a_fresh_build() {
    let ks = keys(400, 2);
    let mut store = MemoryBlockStore::new();
    let mut mst = Mst::create(&mut store).unwrap();
    let mut model: BTreeMap<String, Cid> = BTreeMap::new();
    for (i, k) in ks.iter().enumerate() {
        mst = mst.add(&mut store, k, value(i as u64)).unwrap();
        model.insert(k.clone(), value(i as u64));
        if i % 3 == 2 {
            let victim = &ks[i / 2];
            if model.remove(victim).is_some() {
                mst = mst.delete(&mut store, victim).unwrap();
            }
        }
        if i % 5 == 4 {
            let k = &ks[i - 1];
            if model.contains_key(k) {
                mst = mst.update(&mut store, k, value(9_000 + i as u64)).unwrap();
                model.insert(k.clone(), value(9_000 + i as u64));
            }
        }
    }
    let mut fresh_store = MemoryBlockStore::new();
    let mut fresh = Mst::create(&mut fresh_store).unwrap();
    for (k, v) in model.iter().rev() {
        fresh = fresh.add(&mut fresh_store, k, *v).unwrap();
    }
    assert_eq!(mst.root(), fresh.root());
    let got = mst.entries(&store).unwrap();
    assert_eq!(got, model.clone().into_iter().collect::<Vec<_>>());
    for (k, v) in &model {
        assert_eq!(mst.get(&store, k).unwrap(), Some(*v));
    }
    // Delete everything: back to the empty tree.
    for k in model.keys() {
        mst = mst.delete(&mut store, k).unwrap();
    }
    assert_eq!(mst.root(), Mst::create(&mut store).unwrap().root());
}

#[test]
fn empty_tree_root_is_the_canonical_empty_node() {
    let mut store = MemoryBlockStore::new();
    let mst = Mst::create(&mut store).unwrap();
    // {"e": [], "l": null}
    assert_eq!(
        mst.root().to_string(),
        "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"
    );
    assert!(store.has(&mst.root()).unwrap());
    assert_eq!(mst.entries(&store).unwrap(), vec![]);
    assert_eq!(mst.get(&store, "a/b").unwrap(), None);
}

#[test]
fn add_update_delete_errors() {
    let mut store = MemoryBlockStore::new();
    let mst = Mst::create(&mut store).unwrap();
    let mst = mst.add(&mut store, "com.ex/a", value(1)).unwrap();
    assert_eq!(
        mst.add(&mut store, "com.ex/a", value(2)).err(),
        Some(MstError::KeyExists("com.ex/a".into()))
    );
    assert_eq!(
        mst.update(&mut store, "com.ex/b", value(2)).err(),
        Some(MstError::KeyMissing("com.ex/b".into()))
    );
    assert_eq!(
        mst.delete(&mut store, "com.ex/b").err(),
        Some(MstError::KeyMissing("com.ex/b".into()))
    );
    // A key whose height exceeds the root's layer is absent.
    let tall = keys(2000, 3)
        .into_iter()
        .find(|k| key_height(k) >= 2)
        .unwrap();
    assert_eq!(
        mst.delete(&mut store, &tall).err(),
        Some(MstError::KeyMissing(tall.clone()))
    );
    assert_eq!(
        mst.update(&mut store, &tall, value(1)).err(),
        Some(MstError::KeyMissing(tall))
    );
    assert!(matches!(
        mst.add(&mut store, "", value(1)),
        Err(MstError::InvalidKey(_))
    ));
    let up = mst.update(&mut store, "com.ex/a", value(7)).unwrap();
    assert_eq!(up.get(&store, "com.ex/a").unwrap(), Some(value(7)));
    assert_eq!(mst.get(&store, "com.ex/a").unwrap(), Some(value(1)));
}

#[test]
fn missing_block_is_reported() {
    let mut store = MemoryBlockStore::new();
    let mst = build(&mut store, &keys(50, 4), value(1));
    let empty = MemoryBlockStore::new();
    assert_eq!(
        mst.get(&empty, "x/y").err(),
        Some(MstError::MissingBlock(mst.root()))
    );
}

#[test]
fn load_rejects_a_leaf_at_the_wrong_layer() {
    // A hand-made node claiming two keys of different heights share a layer.
    let ks = keys(200, 5);
    let a = ks.iter().find(|k| key_height(k) == 0).unwrap();
    let b = ks.iter().find(|k| key_height(k) == 1).unwrap();
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let v = value(1);
    let node = serde_json::json!({
        "l": null,
        "e": [
            {"p": 0, "k": {"$bytes": b64(lo.as_bytes())}, "v": {"$link": v.to_string()}, "t": null},
            {"p": 0, "k": {"$bytes": b64(hi.as_bytes())}, "v": {"$link": v.to_string()}, "t": null},
        ]
    });
    let ipld = pdsswarm_core::dagcbor::atjson_to_ipld(&node).unwrap();
    let mut store = MemoryBlockStore::new();
    let root = store.put(to_dag_cbor(&ipld).unwrap()).unwrap();
    let mst = Mst::load(root);
    assert!(matches!(mst.entries(&store), Err(MstError::InvalidNode(_))));
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(b)
}

#[test]
fn commit_proof_fixture_blocks() {
    let entries: Vec<CommitProof> = fixture("commit-proof-fixtures.json");
    for e in entries {
        let mut store = MemoryBlockStore::new();
        let v = cid(&e.leaf_value);
        let mut mst = build(&mut store, &e.keys, v);
        for k in &e.adds {
            mst = mst.add(&mut store, k, v).unwrap();
        }
        for k in &e.dels {
            mst = mst.delete(&mut store, k).unwrap();
        }
        let mut proof = BTreeSet::new();
        for k in e.adds.iter().chain(&e.dels) {
            proof.extend(mst.covering_proof(&store, k).unwrap());
        }
        let want: BTreeSet<Cid> = e.blocks_in_proof.iter().map(|c| cid(c)).collect();
        assert!(want.is_subset(&proof), "subset: {}", e.comment);
        assert_eq!(proof, want, "equality: {}", e.comment);

        // Inversion from the proof blocks alone (sync 1.1), in both op orders.
        let inverse: Vec<(bool, &String)> = e
            .adds
            .iter()
            .map(|k| (true, k))
            .chain(e.dels.iter().map(|k| (false, k)))
            .collect();
        for order in [false, true] {
            let mut partial = MemoryBlockStore::new();
            for c in &proof {
                partial.put_raw(*c, store.get(c).unwrap().unwrap()).unwrap();
            }
            let mut inv = Mst::load(mst.root());
            let mut ops = inverse.clone();
            if order {
                ops.reverse();
            }
            for (was_add, k) in ops {
                inv = if was_add {
                    inv.delete(&mut partial, k).unwrap()
                } else {
                    inv.add(&mut partial, k, v).unwrap()
                };
            }
            assert_eq!(
                inv.root(),
                cid(&e.root_before_commit),
                "inversion: {}",
                e.comment
            );
        }
    }
}

#[test]
fn covering_proof_proves_presence_and_absence() {
    let ks = keys(200, 6);
    let mut store = MemoryBlockStore::new();
    let mst = build(&mut store, &ks, value(1));
    for k in ks
        .iter()
        .take(40)
        .chain(["zzz/absent".to_string(), "a/absent".to_string()].iter())
    {
        let proof = mst.covering_proof(&store, k).unwrap();
        assert!(proof.contains(&mst.root()), "{k}");
        let mut partial = MemoryBlockStore::new();
        for c in &proof {
            partial.put_raw(*c, store.get(c).unwrap().unwrap()).unwrap();
        }
        let expect = if ks.contains(k) { Some(value(1)) } else { None };
        assert_eq!(
            Mst::load(mst.root()).get(&partial, k).unwrap(),
            expect,
            "{k}"
        );
    }
}

#[test]
fn diff_reports_add_update_delete() {
    let mut store = MemoryBlockStore::new();
    let base = build(
        &mut store,
        &["com.ex/a".into(), "com.ex/b".into(), "com.ex/c".into()],
        value(1),
    );
    let newer = base
        .add(&mut store, "com.ex/d", value(2))
        .unwrap()
        .update(&mut store, "com.ex/b", value(3))
        .unwrap()
        .delete(&mut store, "com.ex/a")
        .unwrap();
    let d = base.diff(&store, &newer).unwrap();
    assert_eq!(
        d,
        vec![
            KeyChange {
                key: "com.ex/a".into(),
                old: Some(value(1)),
                new: None
            },
            KeyChange {
                key: "com.ex/b".into(),
                old: Some(value(1)),
                new: Some(value(3))
            },
            KeyChange {
                key: "com.ex/d".into(),
                old: None,
                new: Some(value(2))
            },
        ]
    );
    assert_eq!(base.diff(&store, &base).unwrap(), vec![]);
    let back = newer.diff(&store, &base).unwrap();
    assert_eq!(back.len(), 3);
    assert_eq!(
        back[0],
        KeyChange {
            key: "com.ex/a".into(),
            old: None,
            new: Some(value(1))
        }
    );
}

#[test]
fn diff_matches_a_model_across_layers() {
    let ks = keys(500, 7);
    let mut store = MemoryBlockStore::new();
    let empty = Mst::create(&mut store).unwrap();
    let a = build(&mut store, &ks[..300], value(1));
    let mut b = a;
    let mut model: BTreeMap<String, (Option<Cid>, Option<Cid>)> = BTreeMap::new();
    for k in &ks[300..] {
        b = b.add(&mut store, k, value(2)).unwrap();
        model.insert(k.clone(), (None, Some(value(2))));
    }
    for k in ks[..300].iter().step_by(7) {
        b = b.delete(&mut store, k).unwrap();
        model.insert(k.clone(), (Some(value(1)), None));
    }
    for k in ks[1..300].iter().step_by(11) {
        if !model.contains_key(k) {
            b = b.update(&mut store, k, value(3)).unwrap();
            model.insert(k.clone(), (Some(value(1)), Some(value(3))));
        }
    }
    let want: Vec<KeyChange> = model
        .into_iter()
        .map(|(key, (old, new))| KeyChange { key, old, new })
        .collect();
    assert_eq!(a.diff(&store, &b).unwrap(), want);
    // From and to the empty tree (different root layers).
    let all = empty.diff(&store, &a).unwrap();
    assert_eq!(all.len(), 300);
    assert!(all
        .iter()
        .all(|c| c.old.is_none() && c.new == Some(value(1))));
    assert!(all.windows(2).all(|w| w[0].key < w[1].key));
    assert_eq!(a.diff(&store, &empty).unwrap().len(), 300);
}

/// A chain of `n` pointer-only nodes `{l: child, e: []}` above `bottom`.
fn pointer_chain(store: &mut MemoryBlockStore, bottom: Cid, n: usize) -> Cid {
    let mut cid = bottom;
    for _ in 0..n {
        let node = serde_json::json!({"l": {"$link": cid.to_string()}, "e": []});
        let ipld = pdsswarm_core::dagcbor::atjson_to_ipld(&node).unwrap();
        cid = store.put(to_dag_cbor(&ipld).unwrap()).unwrap();
    }
    cid
}

/// A one-key leaf node whose key has height 0.
fn leaf_node(store: &mut MemoryBlockStore) -> (Cid, String) {
    let k = keys(50, 6)
        .into_iter()
        .find(|k| key_height(k) == 0)
        .unwrap();
    let node = serde_json::json!({
        "l": null,
        "e": [{"p": 0, "k": {"$bytes": b64(k.as_bytes())}, "v": {"$link": value(1).to_string()}, "t": null}]
    });
    let ipld = pdsswarm_core::dagcbor::atjson_to_ipld(&node).unwrap();
    (store.put(to_dag_cbor(&ipld).unwrap()).unwrap(), k)
}

#[test]
fn a_pointer_chain_deeper_than_the_max_height_is_invalid() {
    // HIGH-5: 256 pointer-only nodes over a layer-0 leaf would put the root at layer
    // 256, past a u8 and past the 128 a SHA-256 key height can reach.
    let mut store = MemoryBlockStore::new();
    let (leaf, k) = leaf_node(&mut store);
    let mst = Mst::load(pointer_chain(&mut store, leaf, 256));
    assert!(matches!(mst.get(&store, &k), Err(MstError::InvalidNode(_))));
    assert!(matches!(mst.entries(&store), Err(MstError::InvalidNode(_))));
    assert!(matches!(
        mst.node_cids(&store),
        Err(MstError::InvalidNode(_))
    ));
    let empty = Mst::create(&mut store).unwrap();
    assert!(matches!(
        empty.diff(&store, &mst),
        Err(MstError::InvalidNode(_))
    ));
    assert!(matches!(
        mst.covering_proof(&store, &k),
        Err(MstError::InvalidNode(_))
    ));
}

#[test]
fn a_pointer_chain_within_the_max_height_still_loads() {
    // 128 pointer nodes over a layer-0 leaf: root layer 128, the most a key can reach.
    let mut store = MemoryBlockStore::new();
    let (leaf, k) = leaf_node(&mut store);
    let mst = Mst::load(pointer_chain(&mut store, leaf, 128));
    assert_eq!(mst.get(&store, &k).unwrap(), Some(value(1)));
    assert_eq!(mst.entries(&store).unwrap(), vec![(k, value(1))]);
    let mst = Mst::load(pointer_chain(&mut store, leaf, 129));
    assert!(matches!(mst.entries(&store), Err(MstError::InvalidNode(_))));
}

#[test]
fn a_pointer_to_an_empty_node_is_invalid() {
    // Only the root of an empty tree may be empty; a pointer to an empty node is not
    // canonical and must not count as a layer.
    let mut store = MemoryBlockStore::new();
    let empty = Mst::create(&mut store).unwrap().root();
    for n in [1, 3] {
        let mst = Mst::load(pointer_chain(&mut store, empty, n));
        assert!(matches!(mst.entries(&store), Err(MstError::InvalidNode(_))));
        assert!(matches!(
            mst.get(&store, "a/b"),
            Err(MstError::InvalidNode(_))
        ));
    }
}

#[test]
fn a_very_long_pointer_chain_fails_on_a_small_stack() {
    // A 10,000-node chain once overflowed the stack and aborted the process.
    let mut store = MemoryBlockStore::new();
    let (leaf, k) = leaf_node(&mut store);
    let mst = Mst::load(pointer_chain(&mut store, leaf, 10_000));
    let handle = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            let got = mst.get(&store, &k).map(|_| ()).map_err(|e| e.to_string());
            let walked = mst.entries(&store).map(|_| ()).map_err(|e| e.to_string());
            (got, walked)
        })
        .unwrap();
    let (got, walked) = handle.join().expect("no panic or abort");
    assert!(got.is_err() && walked.is_err());
}

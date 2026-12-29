//! Final-review F-S4: repo paths are validated (NSID, record key, MST key).

use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::dagcbor::{atjson_to_ipld, cid_for_cbor, to_dag_cbor};
use pdsswarm_core::mst::{Mst, MstError};
use pdsswarm_core::repo::{Repo, RepoError, WriteOp};
use pdsswarm_core::syntax::{is_valid_mst_key, is_valid_nsid, is_valid_record_key};
use pdsswarm_core::tid::Tid;
use serde_json::json;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const T: u64 = 1_700_000_000_000_000;

/// The cases in an upstream `syntax/*.txt` file: blank and `#` lines skipped, no trim.
fn cases(name: &str) -> Vec<String> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap();
    let v: Vec<String> = text
        .split('\n')
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect();
    assert!(!v.is_empty());
    v
}

#[test]
fn nsid_fixtures() {
    for c in cases("nsid_syntax_valid.txt") {
        assert!(is_valid_nsid(&c), "valid NSID rejected: {c:?}");
    }
    for c in cases("nsid_syntax_invalid.txt") {
        assert!(!is_valid_nsid(&c), "invalid NSID accepted: {c:?}");
    }
}

#[test]
fn record_key_fixtures() {
    for c in cases("recordkey_syntax_valid.txt") {
        assert!(is_valid_record_key(&c), "valid record key rejected: {c:?}");
    }
    for c in cases("recordkey_syntax_invalid.txt") {
        assert!(
            !is_valid_record_key(&c),
            "invalid record key accepted: {c:?}"
        );
    }
    // Cases the fixtures skip as comments, and the empty key.
    for c in ["", "#extra", "a/b", "a b"] {
        assert!(!is_valid_record_key(c), "{c:?}");
    }
}

#[test]
fn nsid_edges() {
    // Length: 317 in all; segments up to 63.
    let seg = |n: usize| "a".repeat(n);
    let long = format!(
        "{}.{}.{}.{}.{}.b",
        seg(63),
        seg(63),
        seg(63),
        seg(63),
        seg(59)
    );
    assert_eq!(long.len(), 317);
    assert!(is_valid_nsid(&long));
    let longer = format!(
        "{}.{}.{}.{}.{}.b",
        seg(63),
        seg(63),
        seg(63),
        seg(63),
        seg(60)
    );
    assert!(!is_valid_nsid(&longer));
    for c in ["a.b.c", "a.b-c.d", "a9.b.cD3", "com.example.x"] {
        assert!(is_valid_nsid(c), "{c:?}");
    }
    for c in [
        "", "a.b", "-a.b.c", "a.b-.c", "a.-b.c", "a.b.c-d", "a.b.9c", "9a.b.c", "a..c", "a.b.",
        "a_b.c.d", "a.b.c_d", "é.b.c",
    ] {
        assert!(!is_valid_nsid(c), "{c:?}");
    }
}

#[test]
fn mst_key_syntax() {
    for k in [
        "app.bsky.feed.post/3jzfcijpj2z2a",
        "A0/501344",
        "com.ex/a",
        "a/b",
        "a_~-:./b_~-:.",
    ] {
        assert!(is_valid_mst_key(k), "{k:?}");
    }
    let max = format!("a/{}", "b".repeat(1022));
    assert!(is_valid_mst_key(&max));
    let over = format!("a/{}", "b".repeat(1023));
    for k in [
        "",
        "a",
        "/b",
        "a/",
        "a/b/c",
        "a b/c",
        "a/b c",
        "a/b#",
        "a/é",
        over.as_str(),
    ] {
        assert!(!is_valid_mst_key(k), "{k:?}");
    }
}

fn op(collection: &str, rkey: &str) -> WriteOp {
    WriteOp::Create {
        collection: collection.into(),
        rkey: rkey.into(),
        record: atjson_to_ipld(&json!({"a": 1})).unwrap(),
    }
}

/// The probe: each of these paths was accepted by `apply_writes`.
#[test]
fn apply_writes_rejects_invalid_paths_and_writes_nothing() {
    let mut store = MemoryBlockStore::new();
    let key = SigningKey::from_bytes(KeyAlg::K256, &[7u8; 32]).unwrap();
    let g = Repo::create(&mut store, DID, &key, Tid::from_parts(T, 0)).unwrap();
    let before = store.clone().into_blocks();
    let bad = [
        ("not an nsid", "x"),
        ("com.example", "x"),
        ("app.bsky.feed.post", ".."),
        ("app.bsky.feed.post", "."),
        ("app.bsky.feed.post", "a/b"),
        ("app.bsky.feed.post", ""),
        ("app.bsky.feed.post", "a b"),
    ];
    for (c, r) in bad {
        let ops = [op("app.bsky.feed.post", "ok"), op(c, r)];
        assert_eq!(
            g.apply_writes(&mut store, &ops, &key, Tid::from_parts(T + 1, 0))
                .err(),
            Some(RepoError::InvalidPath(format!("{c}/{r}"))),
            "{c:?}/{r:?}"
        );
        let del = WriteOp::Delete {
            collection: c.into(),
            rkey: r.into(),
        };
        assert!(matches!(
            g.apply_writes(&mut store, &[del], &key, Tid::from_parts(T + 1, 0)),
            Err(RepoError::InvalidPath(_))
        ));
    }
    assert!(
        store.clone().into_blocks() == before,
        "a rejected write stored blocks"
    );
    let ok = [
        op("app.bsky.feed.post", "self"),
        op("com.example.x", "a:b~c"),
    ];
    assert!(g
        .apply_writes(&mut store, &ok, &key, Tid::from_parts(T + 1, 0))
        .is_ok());
}

#[test]
fn mst_put_rejects_invalid_keys() {
    let mut store = MemoryBlockStore::new();
    let mst = Mst::create(&mut store).unwrap();
    let v = cid_for_cbor(&to_dag_cbor(&1u8).unwrap());
    for k in ["", "nosla", "a/b/c", "a b/c"] {
        assert_eq!(
            mst.add(&mut store, k, v).err(),
            Some(MstError::InvalidKey(k.into()))
        );
        assert_eq!(
            mst.update(&mut store, k, v).err(),
            Some(MstError::InvalidKey(k.into()))
        );
    }
}

#[test]
fn mst_read_rejects_invalid_keys() {
    let v = cid_for_cbor(&to_dag_cbor(&1u8).unwrap());
    for bad in ["no slash", "a/b/c", "a//b"] {
        let node = json!({
            "l": null,
            "e": [{"p": 0, "k": {"$bytes": b64(bad.as_bytes())}, "v": {"$link": v.to_string()}, "t": null}],
        });
        let mut store = MemoryBlockStore::new();
        let root = store
            .put(to_dag_cbor(&atjson_to_ipld(&node).unwrap()).unwrap())
            .unwrap();
        let err = Mst::load(root).get(&store, "a/b").unwrap_err();
        assert!(matches!(err, MstError::InvalidNode(_)), "{bad:?}: {err:?}");
    }
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(b)
}

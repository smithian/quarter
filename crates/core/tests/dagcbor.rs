use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore, StoreError};
use pdsswarm_core::dagcbor::{
    atjson_to_ipld, cid_for_cbor, from_dag_cbor, to_dag_cbor, EncodeError,
};
use pdsswarm_core::Ipld;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Deserialize)]
struct DataModelFixture {
    json: serde_json::Value,
    cbor_base64: String,
    cid: String,
}

fn fixture<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn data_model_fixtures_cbor_and_cid() {
    let entries: Vec<DataModelFixture> = fixture("data-model-fixtures.json");
    assert_eq!(entries.len(), 3);
    for e in entries {
        let ipld = atjson_to_ipld(&e.json).unwrap();
        let bytes = to_dag_cbor(&ipld).unwrap();
        assert_eq!(STANDARD_NO_PAD.encode(&bytes), e.cbor_base64);
        assert_eq!(cid_for_cbor(&bytes).to_string(), e.cid);
        let back: Ipld = from_dag_cbor(&bytes).unwrap();
        assert_eq!(back, ipld);
    }
}

#[test]
fn atjson_rejects_floats_and_bad_links() {
    assert_eq!(atjson_to_ipld(&json!({"a": 1.5})), Err(EncodeError::Float));
    assert!(matches!(
        atjson_to_ipld(&json!({"$link": "nope"})),
        Err(EncodeError::BadLink(_))
    ));
    assert!(matches!(
        atjson_to_ipld(&json!({"$bytes": "!!"})),
        Err(EncodeError::BadBytes(_))
    ));
    // An object with $link plus other keys is an ordinary map.
    let m = atjson_to_ipld(&json!({"$link": "x", "y": 1})).unwrap();
    assert!(matches!(m, Ipld::Map(_)));
}

#[derive(Serialize)]
struct Unsorted {
    version: u8,
    data: u8,
    did: u8,
}

#[test]
fn struct_keys_are_canonically_ordered() {
    // DAG-CBOR orders map keys by length, then bytewise: did, data, version.
    let a = to_dag_cbor(&Unsorted {
        version: 3,
        data: 2,
        did: 1,
    })
    .unwrap();
    let b =
        to_dag_cbor(&atjson_to_ipld(&json!({"did": 1, "data": 2, "version": 3})).unwrap()).unwrap();
    assert_eq!(a, b);
}

#[test]
fn put_raw_rejects_mismatched_hash() {
    let mut store = MemoryBlockStore::new();
    let a = to_dag_cbor(&"a").unwrap();
    let b = to_dag_cbor(&"b").unwrap();
    let cid_a = cid_for_cbor(&a);
    assert_eq!(
        store.put_raw(cid_a, b),
        Err(StoreError::HashMismatch(cid_a))
    );
    assert!(!store.has(&cid_a).unwrap());
    store.put_raw(cid_a, a.clone()).unwrap();
    assert_eq!(store.get(&cid_a).unwrap(), Some(a));
}

#[test]
fn put_get_has_delete() {
    let mut store = MemoryBlockStore::new();
    let bytes = to_dag_cbor(&"hello").unwrap();
    let cid = store.put(bytes.clone()).unwrap();
    assert_eq!(cid, cid_for_cbor(&bytes));
    assert!(store.has(&cid).unwrap());
    assert_eq!(store.get(&cid).unwrap(), Some(bytes));
    store.delete(&cid).unwrap();
    assert!(!store.has(&cid).unwrap());
    assert_eq!(store.get(&cid).unwrap(), None);
}

#[test]
fn put_many_is_all_or_nothing() {
    let mut store = MemoryBlockStore::new();
    let a = to_dag_cbor(&"a").unwrap();
    let b = to_dag_cbor(&"b").unwrap();
    let (ca, cb) = (cid_for_cbor(&a), cid_for_cbor(&b));
    let bad = vec![(ca, a.clone()), (cb, a.clone())];
    assert_eq!(store.put_many(bad), Err(StoreError::HashMismatch(cb)));
    assert!(!store.has(&ca).unwrap());
    store.put_many(vec![(ca, a), (cb, b)]).unwrap();
    assert!(store.has(&ca).unwrap() && store.has(&cb).unwrap());
}

/// C4: a blob's CID is CIDv1, raw codec, sha2-256.
#[test]
fn cid_for_raw_is_v1_raw_sha256() {
    use pdsswarm_core::dagcbor::{cid_for_raw, cid_matches, RAW, SHA2_256};
    let cid = cid_for_raw(b"hello world");
    assert_eq!(cid.version(), pdsswarm_core::Cid::default().version());
    assert_eq!(cid.codec(), RAW);
    assert_eq!(cid.hash().code(), SHA2_256);
    assert!(cid_matches(&cid, b"hello world"));
    // The well-known CID of "hello world" as a raw block.
    assert_eq!(
        cid.to_string(),
        "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e"
    );
    assert_ne!(cid, cid_for_cbor(b"hello world"));
}

/// C4: `ipld_to_atjson` inverts `atjson_to_ipld`.
#[test]
fn ipld_to_atjson_inverts_atjson_to_ipld() {
    use pdsswarm_core::dagcbor::ipld_to_atjson;
    let v = json!({
        "$type": "app.bsky.feed.post",
        "text": "hi",
        "n": -3,
        "big": 9007199254740991u64,
        "ok": true,
        "none": null,
        "list": [1, "two", {"$link": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"}],
        "img": {"$type": "blob", "ref": {"$link": "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e"}, "mimeType": "image/png", "size": 11},
        "raw": {"$bytes": "nFERjvLLiw9qm45JrqH9QTzyC2Lu1Xb4ne6+sBrCzI0"}
    });
    let ipld = atjson_to_ipld(&v).unwrap();
    assert_eq!(ipld_to_atjson(&ipld).unwrap(), v);
    assert_eq!(
        ipld_to_atjson(&Ipld::Float(1.5)).err(),
        Some(EncodeError::Float)
    );
    assert!(ipld_to_atjson(&Ipld::Integer(i128::from(u64::MAX) + 1)).is_err());
}

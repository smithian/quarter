//! `testkit::MockPlc` as a validating directory, and runtimes that resolve from it.

use std::collections::BTreeMap;
use std::sync::Arc;

use pdsswarm_core::clock::FakeClock;
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::plc::{
    did_for_genesis, log_status, parse_audit_log, sign_op, sign_tombstone, update_from,
    validate_log, DidStatus, PlcError, PlcOp, PlcService, PlcState, SignedOp, UnsignedOp,
};
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::testkit::{self, MockPlc};
use reqwest::StatusCode;
use serde_json::{json, Value};

const T: u64 = 1_700_000_000_000_000;
const HOUR: u64 = 3_600_000_000;

fn key(alg: KeyAlg, b: u8) -> SigningKey {
    SigningKey::from_bytes(alg, &[b; 32]).unwrap()
}

struct Keys {
    a: SigningKey,
    b: SigningKey,
    repo: SigningKey,
}

fn keys() -> Keys {
    Keys {
        a: key(KeyAlg::P256, 1),
        b: key(KeyAlg::P256, 2),
        repo: key(KeyAlg::K256, 3),
    }
}

fn genesis(k: &Keys) -> SignedOp {
    let op = UnsignedOp {
        rotation_keys: vec![k.a.public().to_did_key(), k.b.public().to_did_key()],
        verification_methods: BTreeMap::from([(
            "atproto".to_string(),
            k.repo.public().to_did_key(),
        )]),
        also_known_as: vec!["at://alice.test".into()],
        services: BTreeMap::from([(
            "atproto_pds".to_string(),
            PlcService {
                kind: "AtprotoPersonalDataServer".into(),
                endpoint: "https://pds.test".into(),
            },
        )]),
        prev: None,
    };
    sign_op(op, &k.a).unwrap()
}

async fn post(plc: &MockPlc, did: &str, op: impl Into<PlcOp>) -> (StatusCode, Value) {
    let op: PlcOp = op.into();
    let r = reqwest::Client::new()
        .post(format!("{}/{did}", plc.url))
        .json(&op.to_json())
        .send()
        .await
        .unwrap();
    let s = r.status();
    (s, r.json().await.unwrap_or(Value::Null))
}

async fn get(plc: &MockPlc, path: &str) -> (StatusCode, Value) {
    let r = reqwest::get(format!("{}{path}", plc.url)).await.unwrap();
    let s = r.status();
    (s, r.json().await.unwrap_or(Value::Null))
}

async fn state(plc: &MockPlc, did: &str) -> PlcState {
    let (s, v) = get(plc, &format!("/{did}/log/audit")).await;
    assert_eq!(s, StatusCode::OK);
    validate_log(did, &parse_audit_log(did, &v).unwrap()).unwrap()
}

async fn mock() -> MockPlc {
    MockPlc::start_with_clock(Arc::new(FakeClock::new(T))).await
}

#[tokio::test]
async fn mock_accepts_genesis_and_update() {
    let plc = mock().await;
    let k = keys();
    let g = genesis(&k);
    let did = did_for_genesis(&g).unwrap();
    assert_eq!(
        get(&plc, &format!("/{did}/data")).await.0,
        StatusCode::NOT_FOUND
    );
    let (s, v) = post(&plc, &did, &g).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, data) = get(&plc, &format!("/{did}/data")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(data["did"], did);
    assert_eq!(data["alsoKnownAs"], json!(["at://alice.test"]));
    assert_eq!(
        data["verificationMethods"]["atproto"],
        k.repo.public().to_did_key()
    );
    assert_eq!(plc.get(&did).unwrap().handle.as_deref(), Some("alice.test"));
    // An update by the second key.
    plc.advance(HOUR);
    let st = state(&plc, &did).await;
    assert_eq!(st.head_created_at, T);
    let mut next = update_from(&st);
    next.also_known_as = vec!["at://bob.test".into()];
    let op = sign_op(next, &k.b).unwrap();
    let (s, v) = post(&plc, &did, &op).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, last) = get(&plc, &format!("/{did}/log/last")).await;
    assert_eq!(last, op.to_json());
    let st = state(&plc, &did).await;
    assert_eq!(st.head, op.cid().unwrap());
    assert_eq!(st.head_created_at, T + HOUR);
    assert_eq!(plc.ops(&did).len(), 2);
    assert_eq!(plc.get(&did).unwrap().handle.as_deref(), Some("bob.test"));
    // createdAt strictly increases even when the clock does not move.
    let op3 = sign_op(update_from(&st), &k.a).unwrap();
    assert_eq!(post(&plc, &did, &op3).await.0, StatusCode::OK);
    assert!(plc.ops(&did)[2].created_at > T + HOUR);
    // The same op again is refused (its prev is no longer the head, and equal rank).
    let (s, v) = post(&plc, &did, &op3).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // A second genesis for the DID is refused.
    assert_eq!(post(&plc, &did, &g).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn mock_rejects_wrong_did_path() {
    let plc = mock().await;
    let g = genesis(&keys());
    let (s, v) = post(&plc, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", &g).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v["message"].as_str().unwrap().contains("did"), "{v}");
    assert!(plc.ops("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").is_empty());
    // Not an operation at all.
    let r = reqwest::Client::new()
        .post(format!("{}/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", plc.url))
        .json(&json!({"type": "plc_tombstone", "prev": "x", "sig": "y"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn mock_rejects_non_rotation_signer() {
    let plc = mock().await;
    let k = keys();
    let g = genesis(&k);
    let did = did_for_genesis(&g).unwrap();
    post(&plc, &did, &g).await;
    let st = state(&plc, &did).await;
    let stranger = key(KeyAlg::P256, 9);
    let op = sign_op(update_from(&st), &stranger).unwrap();
    let (s, v) = post(&plc, &did, &op).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v["message"].is_string());
    // Six keys are refused even from a listed signer.
    let mut six = update_from(&st);
    six.rotation_keys = (10..16)
        .map(|i| key(KeyAlg::P256, i).public().to_did_key())
        .collect();
    let op = sign_op(six, &k.a).unwrap();
    assert_eq!(post(&plc, &did, &op).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(plc.ops(&did).len(), 1);
}

/// Genesis [a, b]; b changes the handle at T + 1 h; returns the state after genesis.
async fn forked(plc: &MockPlc, k: &Keys) -> (String, PlcState, SignedOp) {
    let g = genesis(k);
    let did = did_for_genesis(&g).unwrap();
    post(plc, &did, &g).await;
    let st0 = state(plc, &did).await;
    plc.advance(HOUR);
    let mut by_b = update_from(&st0);
    by_b.also_known_as = vec!["at://b.test".into()];
    let by_b = sign_op(by_b, &k.b).unwrap();
    assert_eq!(post(plc, &did, &by_b).await.0, StatusCode::OK);
    (did, st0, by_b)
}

#[tokio::test]
async fn mock_accepts_override_within_72h() {
    let plc = mock().await;
    let k = keys();
    let (did, st0, by_b) = forked(&plc, &k).await;
    plc.advance(72 * HOUR);
    let mut over = update_from(&st0);
    over.also_known_as = vec!["at://a.test".into()];
    let over = sign_op(over, &k.a).unwrap();
    let (s, v) = post(&plc, &did, &over).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let st = state(&plc, &did).await;
    assert_eq!(st.head, over.cid().unwrap());
    assert_eq!(st.also_known_as, vec!["at://a.test".to_string()]);
    let ops = plc.ops(&did);
    assert_eq!(ops.len(), 3);
    assert!(ops[1].nullified);
    assert_eq!(ops[1].cid, by_b.cid().unwrap());
    // b cannot answer it: a outranks b.
    let mut back = update_from(&st0);
    back.also_known_as = vec!["at://b-again.test".into()];
    let back = sign_op(back, &k.b).unwrap();
    assert_eq!(post(&plc, &did, &back).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn mock_refuses_override_after_72h() {
    let plc = mock().await;
    let k = keys();
    let (did, st0, _) = forked(&plc, &k).await;
    plc.advance(72 * HOUR + 1_000);
    let over = sign_op(update_from(&st0), &k.a).unwrap();
    let (s, v) = post(&plc, &did, &over).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v["message"].as_str().unwrap().contains("72"), "{v}");
}

#[tokio::test]
async fn mock_audit_log_marks_nullified() {
    let plc = mock().await;
    let k = keys();
    let (did, st0, by_b) = forked(&plc, &k).await;
    let over = sign_op(update_from(&st0), &k.a).unwrap();
    post(&plc, &did, &over).await;
    let (_, log) = get(&plc, &format!("/{did}/log/audit")).await;
    let log = log.as_array().unwrap();
    assert_eq!(log.len(), 3);
    assert_eq!(log[1]["cid"], by_b.cid().unwrap().to_string());
    assert_eq!(log[1]["nullified"], true);
    assert_eq!(log[0]["nullified"], false);
    assert_eq!(log[2]["nullified"], false);
    assert_eq!(log[2]["did"], did);
    // /log/last is the last op that stands.
    let (_, last) = get(&plc, &format!("/{did}/log/last")).await;
    assert_eq!(last, over.to_json());
    assert_eq!(
        get(&plc, "/did:plc:nobody/log/audit").await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn mock_fail_next_post_records_then_drops() {
    let plc = mock().await;
    let g = genesis(&keys());
    let did = did_for_genesis(&g).unwrap();
    plc.fail_next_post();
    let r = reqwest::Client::new()
        .post(format!("{}/{did}", plc.url))
        .json(&g.to_json())
        .send()
        .await;
    assert!(r.is_err(), "the response is lost");
    assert_eq!(plc.ops(&did).len(), 1, "but the op landed");
    // Only the next one.
    let st = state(&plc, &did).await;
    let op = sign_op(update_from(&st), &keys().a).unwrap();
    assert_eq!(post(&plc, &did, &op).await.0, StatusCode::OK);
}

#[tokio::test]
async fn runtime_resolves_from_mock() {
    let plc = mock().await;
    let k = keys();
    let g = genesis(&k);
    let did = did_for_genesis(&g).unwrap();
    post(&plc, &did, &g).await;
    let clock = Arc::new(FakeClock::new(T));
    let rt = testkit::spawn_resolving(&plc, &did, clock.clone(), Bucket::memory()).await;
    let d = rt.state.did_data();
    assert_eq!(d.did, did);
    assert_eq!(d.handle.as_deref(), Some("alice.test"));
    assert_eq!(d.rotation_keys, g.op.rotation_keys);
    // A handle change on the directory reaches the runtime through refresh-identity.
    let st = state(&plc, &did).await;
    let mut next = update_from(&st);
    next.also_known_as = vec!["at://bob.test".into()];
    post(&plc, &did, &sign_op(next, &k.a).unwrap()).await;
    let r = reqwest::Client::new()
        .post(format!("{}/control/v1/refresh-identity", rt.url))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(rt.state.did_data().handle.as_deref(), Some("bob.test"));
    // And a respawn resolves from the directory too.
    let rt2 = testkit::respawn(&rt).await;
    assert_eq!(rt2.state.did_data().handle.as_deref(), Some("bob.test"));
}

/// A tombstone by a key not among the current rotation keys is refused, and changes
/// nothing (spec § Ending an identity).
#[tokio::test]
async fn mock_rejects_tombstone_by_stranger() {
    let plc = mock().await;
    let k = keys();
    let g = genesis(&k);
    let did = did_for_genesis(&g).unwrap();
    post(&plc, &did, &g).await;
    let st = state(&plc, &did).await;
    let stranger = key(KeyAlg::P256, 9);
    let t = sign_tombstone(&st.head.to_string(), &stranger).unwrap();
    let (s, v) = post(&plc, &did, &t).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["message"].is_string());
    // One by a current key whose prev is not the head is refused too.
    let off = sign_tombstone(&t.cid().unwrap().to_string(), &k.a).unwrap();
    assert_eq!(post(&plc, &did, &off).await.0, StatusCode::BAD_REQUEST);
    // A tombstone cannot start a log.
    let lone = sign_tombstone(&st.head.to_string(), &k.a).unwrap();
    let other = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(post(&plc, other, &lone).await.0, StatusCode::BAD_REQUEST);
    assert!(plc.ops(other).is_empty());
    assert_eq!(plc.ops(&did).len(), 1);
    assert_eq!(get(&plc, &format!("/{did}/data")).await.0, StatusCode::OK);
    // The same tombstone signed by a current key is accepted.
    assert_eq!(post(&plc, &did, &lone).await.0, StatusCode::OK);
    assert_eq!(plc.ops(&did).len(), 2);
}

/// A tombstone by a current rotation key ends the DID: `/data` answers 410 Gone, the
/// audit log and `/log/last` end with the tombstone, and nothing is accepted after it.
#[tokio::test]
async fn mock_tombstone_answers_gone() {
    let plc = mock().await;
    let k = keys();
    let g = genesis(&k);
    let did = did_for_genesis(&g).unwrap();
    post(&plc, &did, &g).await;
    plc.advance(HOUR);
    let st = state(&plc, &did).await;
    let t = sign_tombstone(&st.head.to_string(), &k.a).unwrap();
    let (s, v) = post(&plc, &did, &t).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(get(&plc, &format!("/{did}/data")).await.0, StatusCode::GONE);
    assert!(plc.get(&did).is_none());
    let (s, last) = get(&plc, &format!("/{did}/log/last")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(last, t.to_json());
    let (s, raw) = get(&plc, &format!("/{did}/log/audit")).await;
    assert_eq!(s, StatusCode::OK);
    let log = parse_audit_log(&did, &raw).unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!(log[1].op, PlcOp::Tombstone(t.clone()));
    assert_eq!(log[1].cid, t.cid().unwrap());
    assert_eq!(log[1].created_at, T + HOUR);
    match log_status(&did, &log).unwrap() {
        DidStatus::Tombstoned(ts) => {
            assert_eq!(ts.cid, t.cid().unwrap());
            assert_eq!(ts.signer, 0);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        validate_log(&did, &log),
        Err(PlcError::Tombstoned(t.cid().unwrap().to_string()))
    );
    // Nothing after it: an update or a second tombstone on it, by either key.
    let after = UnsignedOp {
        prev: Some(t.cid().unwrap().to_string()),
        ..update_from(&st)
    };
    for signer in [&k.a, &k.b] {
        let op = sign_op(after.clone(), signer).unwrap();
        assert_eq!(post(&plc, &did, &op).await.0, StatusCode::BAD_REQUEST);
        let again = sign_tombstone(&t.cid().unwrap().to_string(), signer).unwrap();
        assert_eq!(post(&plc, &did, &again).await.0, StatusCode::BAD_REQUEST);
    }
    // Signed by rotationKeys[0]: b cannot override it, even at once.
    let over = sign_op(update_from(&st), &k.b).unwrap();
    assert_eq!(post(&plc, &did, &over).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(plc.ops(&did).len(), 2);
}

/// A tombstone by a lower-ranked key can be nullified by a higher one within 72 h,
/// after which the DID resolves again.
#[tokio::test]
async fn mock_tombstone_by_lower_key_can_be_undone() {
    let plc = mock().await;
    let k = keys();
    let g = genesis(&k);
    let did = did_for_genesis(&g).unwrap();
    post(&plc, &did, &g).await;
    let st = state(&plc, &did).await;
    let t = sign_tombstone(&st.head.to_string(), &k.b).unwrap();
    assert_eq!(post(&plc, &did, &t).await.0, StatusCode::OK);
    assert_eq!(get(&plc, &format!("/{did}/data")).await.0, StatusCode::GONE);
    plc.advance(HOUR);
    let over = sign_op(update_from(&st), &k.a).unwrap();
    let (s, v) = post(&plc, &did, &over).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(plc.ops(&did)[1].nullified);
    assert_eq!(get(&plc, &format!("/{did}/data")).await.0, StatusCode::OK);
    assert_eq!(state(&plc, &did).await.head, over.cid().unwrap());
}

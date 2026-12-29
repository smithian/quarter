use std::collections::BTreeMap;

use pdsswarm_core::blockstore::MemoryBlockStore;
use pdsswarm_core::crypto::{sign_checked, KeyAlg, PublicKey, Signer, SigningKey};
use pdsswarm_core::dagcbor::{from_dag_cbor, to_dag_cbor};
use pdsswarm_core::plc::{
    did_for_genesis, format_rfc3339_millis, log_status, may_override, nullifiable_until,
    parse_audit_log, parse_rfc3339_micros, sign_op, sign_tombstone, update_from, validate_log,
    verify_op, verify_tombstone, AuditEntry, DidStatus, PlcError, PlcOp, PlcService, SignedOp,
    SignedTombstone, TombstoneState, UnsignedOp, OVERRIDE_WINDOW,
};
use pdsswarm_core::repo::{verify_commit, Repo, RepoError, WriteOp};
use pdsswarm_core::tid::Tid;
use pdsswarm_core::{Cid, Ipld};
use serde_json::{json, Value};

const BSKY_DID: &str = "did:plc:z72i7hdynmk6r22z27h6tvur";
const T: u64 = 1_700_000_000_000_000;
const HOUR: u64 = 3_600_000_000;

fn fixture() -> Value {
    let path = format!(
        "{}/tests/fixtures/plc/bsky-app-audit.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn key(alg: KeyAlg, b: u8) -> SigningKey {
    SigningKey::from_bytes(alg, &[b; 32]).unwrap()
}

fn did_key(k: &SigningKey) -> String {
    k.public().to_did_key()
}

fn genesis(rotation: &[&SigningKey], atproto: &SigningKey) -> UnsignedOp {
    UnsignedOp {
        rotation_keys: rotation.iter().map(|k| did_key(k)).collect(),
        verification_methods: BTreeMap::from([("atproto".to_string(), did_key(atproto))]),
        also_known_as: vec!["at://alice.example.com".into()],
        services: BTreeMap::from([(
            "atproto_pds".to_string(),
            PlcService {
                kind: "AtprotoPersonalDataServer".into(),
                endpoint: "https://pds.example.com".into(),
            },
        )]),
        prev: None,
    }
}

fn entry(op: impl Into<PlcOp>, created_at: u64) -> AuditEntry {
    let op = op.into();
    AuditEntry {
        cid: op.cid().unwrap(),
        op,
        nullified: false,
        created_at,
    }
}

/// The entry's `plc_operation`.
fn sop(e: &AuditEntry) -> &SignedOp {
    e.op.operation().expect("a plc_operation")
}

/// A two-key log: genesis by `a`, then a handle change by `a`.
struct Chain {
    a: SigningKey,
    b: SigningKey,
    did: String,
    log: Vec<AuditEntry>,
}

fn chain() -> Chain {
    let a = key(KeyAlg::P256, 1);
    let b = key(KeyAlg::P256, 2);
    let g = sign_op(genesis(&[&a, &b], &key(KeyAlg::K256, 3)), &a).unwrap();
    let did = did_for_genesis(&g).unwrap();
    let log = vec![entry(g, T)];
    let state = validate_log(&did, &log).unwrap();
    let mut next = update_from(&state);
    next.also_known_as = vec!["at://bob.example.com".into()];
    let op2 = sign_op(next, &a).unwrap();
    let mut log = log;
    log.push(entry(op2, T + HOUR));
    Chain { a, b, did, log }
}

// ---- the bsky.app fixture ----

#[test]
fn bsky_fixture_genesis_derives_its_did() {
    let log = parse_audit_log(BSKY_DID, &fixture()).unwrap();
    assert_eq!(log.len(), 5);
    assert_eq!(sop(&log[0]).op.prev, None);
    assert_eq!(did_for_genesis(sop(&log[0])).unwrap(), BSKY_DID);
}

#[test]
fn bsky_fixture_cids_match() {
    let raw = fixture();
    let log = parse_audit_log(BSKY_DID, &raw).unwrap();
    for (e, r) in log.iter().zip(raw.as_array().unwrap()) {
        assert_eq!(e.op.cid().unwrap().to_string(), r["cid"].as_str().unwrap());
        assert_eq!(e.cid, e.op.cid().unwrap());
        // The JSON round-trips exactly, so the CID is of the bytes the directory hashed.
        assert_eq!(e.op.to_json(), r["operation"]);
        assert_eq!(e.to_json(BSKY_DID), *r);
    }
    // A CID that disagrees with the operation is refused.
    let mut bad = raw.clone();
    bad[1]["cid"] = raw[2]["cid"].clone();
    assert!(matches!(
        parse_audit_log(BSKY_DID, &bad),
        Err(PlcError::CidMismatch { .. })
    ));
    // So is an entry for another DID.
    let mut other = raw.clone();
    other[1]["did"] = json!("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa");
    assert!(matches!(
        parse_audit_log(BSKY_DID, &other),
        Err(PlcError::WrongDid { .. })
    ));
}

#[test]
fn bsky_fixture_log_validates() {
    let log = parse_audit_log(BSKY_DID, &fixture()).unwrap();
    // Every op is signed by a key of the state it extends.
    for w in log.windows(2) {
        assert_eq!(sop(&w[1]).op.prev.as_deref(), Some(&*w[0].cid.to_string()));
        let i = verify_op(sop(&w[1]), &sop(&w[0]).op.rotation_keys).unwrap();
        assert!(i < sop(&w[0]).op.rotation_keys.len());
    }
    let state = validate_log(BSKY_DID, &log).unwrap();
    assert_eq!(state.did, BSKY_DID);
    assert_eq!(state.head, log[4].cid);
}

#[test]
fn bsky_fixture_final_state() {
    let raw = fixture();
    let log = parse_audit_log(BSKY_DID, &raw).unwrap();
    let state = validate_log(BSKY_DID, &log).unwrap();
    let last = &raw[4]["operation"];
    assert_eq!(
        state.rotation_keys,
        serde_json::from_value::<Vec<String>>(last["rotationKeys"].clone()).unwrap()
    );
    assert_eq!(state.also_known_as, vec!["at://bsky.app".to_string()]);
    assert_eq!(state.verification_methods.len(), 2);
    assert_eq!(
        state.verification_methods["atproto"],
        "did:key:zQ3shQo6TF2moaqMTrUZEM1jeuYRQXeHEx4evX9751y2qPqRA"
    );
    assert_eq!(
        state.services["atproto_pds"].endpoint,
        "https://puffball.us-east.host.bsky.network"
    );
    assert_eq!(
        state.head_created_at,
        parse_rfc3339_micros("2026-12-18T02:15:42.341Z").unwrap()
    );
    assert_eq!(
        parse_rfc3339_micros("2023-04-12T04:53:57.057Z").unwrap(),
        1_681_275_237_057_000
    );
    assert_eq!(log[0].created_at, 1_681_275_237_057_000);
}

// ---- encoding and signing ----

#[test]
fn roundtrip_k256_and_p256() {
    for alg in [KeyAlg::K256, KeyAlg::P256] {
        let k = key(alg, 7);
        let repo = key(KeyAlg::K256, 8);
        let op = sign_op(genesis(&[&k], &repo), &k).unwrap();
        assert_eq!(verify_op(&op, &[did_key(&k)]).unwrap(), 0);
        let back = SignedOp::from_json(&op.to_json()).unwrap();
        assert_eq!(back, op);
        assert_eq!(back.cid().unwrap(), op.cid().unwrap());
        // The signature is unpadded base64url of 64 bytes.
        let sig = op.to_json()["sig"].as_str().unwrap().to_string();
        assert_eq!(sig.len(), 86);
        assert!(!sig.contains('=') && !sig.contains('+') && !sig.contains('/'));
        let did = did_for_genesis(&op).unwrap();
        assert!(did.starts_with("did:plc:"));
        assert_eq!(did.len(), "did:plc:".len() + 24);
        assert!(did["did:plc:".len()..]
            .chars()
            .all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c)));
    }
}

#[test]
fn padded_or_non_canonical_sig_rejected() {
    let k = key(KeyAlg::P256, 7);
    let op = sign_op(genesis(&[&k], &k), &k).unwrap();
    let mut j = op.to_json();
    let s = j["sig"].as_str().unwrap().to_string();
    j["sig"] = json!(format!("{s}=="));
    assert!(SignedOp::from_json(&j).is_err());
}

#[test]
fn genesis_prev_is_cbor_null() {
    let k = key(KeyAlg::P256, 7);
    let op = sign_op(genesis(&[&k], &k), &k).unwrap();
    let bytes = op.to_cbor().unwrap();
    let ipld: Ipld = from_dag_cbor(&bytes).unwrap();
    let Ipld::Map(m) = ipld else { panic!() };
    assert_eq!(m.get("prev"), Some(&Ipld::Null));
    assert_eq!(
        m.get("type"),
        Some(&Ipld::String("plc_operation".to_string()))
    );
    // The signed bytes are the same map without `sig`, prev still present.
    let unsigned: Ipld = from_dag_cbor(&op.op.unsigned_bytes().unwrap()).unwrap();
    let Ipld::Map(u) = unsigned else { panic!() };
    assert!(!u.contains_key("sig"));
    assert_eq!(u.get("prev"), Some(&Ipld::Null));
}

#[test]
fn prev_is_a_string_not_a_link() {
    let c = chain();
    let op = &c.log[1].op;
    let ipld: Ipld = from_dag_cbor(&op.to_cbor().unwrap()).unwrap();
    let Ipld::Map(m) = ipld else { panic!() };
    assert_eq!(m.get("prev"), Some(&Ipld::String(c.log[0].cid.to_string())));
    // And the same thing with the prev as a link has a different CID.
    let mut linked = m.clone();
    linked.insert("prev".into(), Ipld::Link(c.log[0].cid));
    let linked_bytes = to_dag_cbor(&Ipld::Map(linked)).unwrap();
    assert_ne!(
        pdsswarm_core::dagcbor::cid_for_cbor(&linked_bytes),
        op.cid().unwrap()
    );
}

#[test]
fn tampered_op_fails() {
    let c = chain();
    let mut op = sop(&c.log[1]).clone();
    op.op.also_known_as = vec!["at://mallory.example.com".into()];
    assert_eq!(
        verify_op(&op, &sop(&c.log[0]).op.rotation_keys),
        Err(PlcError::BadSignature)
    );
    let mut log = c.log.clone();
    log[1] = entry(op, T + HOUR);
    assert_eq!(validate_log(&c.did, &log), Err(PlcError::BadSignature));
}

#[test]
fn signer_not_in_previous_keys_rejected() {
    let c = chain();
    let state = validate_log(&c.did, &c.log).unwrap();
    let stranger = key(KeyAlg::P256, 9);
    let mut next = update_from(&state);
    // Even listing itself in the new op does not help: the previous keys decide.
    next.rotation_keys.insert(0, did_key(&stranger));
    let op = sign_op(next, &stranger).unwrap();
    assert_eq!(
        verify_op(&op, &state.rotation_keys),
        Err(PlcError::BadSignature)
    );
    let mut log = c.log.clone();
    log.push(entry(op, T + 2 * HOUR));
    assert_eq!(validate_log(&c.did, &log), Err(PlcError::BadSignature));
    // The second key signs fine, and reports its index.
    let op = sign_op(update_from(&state), &c.b).unwrap();
    assert_eq!(verify_op(&op, &state.rotation_keys), Ok(1));
}

#[test]
fn six_keys_rejected() {
    let ks: Vec<SigningKey> = (1..=6).map(|i| key(KeyAlg::P256, i)).collect();
    let refs: Vec<&SigningKey> = ks.iter().collect();
    let op = sign_op(genesis(&refs, &ks[0]), &ks[0]).unwrap();
    let all: Vec<String> = ks.iter().map(did_key).collect();
    assert_eq!(verify_op(&op, &all), Err(PlcError::RotationKeyCount(6)));
    assert_eq!(did_for_genesis(&op), Err(PlcError::RotationKeyCount(6)));
    // Five is fine.
    let op = sign_op(genesis(&refs[..5], &ks[0]), &ks[0]).unwrap();
    assert_eq!(verify_op(&op, &all), Ok(0));
    // Zero is not.
    let mut none = genesis(&refs[..1], &ks[0]);
    none.rotation_keys.clear();
    let op = sign_op(none, &ks[0]).unwrap();
    assert_eq!(verify_op(&op, &all), Err(PlcError::RotationKeyCount(0)));
}

#[test]
fn duplicate_keys_rejected() {
    let a = key(KeyAlg::P256, 1);
    let b = key(KeyAlg::P256, 2);
    let op = sign_op(genesis(&[&a, &b, &a], &b), &a).unwrap();
    assert_eq!(
        verify_op(&op, &[did_key(&a)]),
        Err(PlcError::DuplicateKey(did_key(&a)))
    );
    // A key that is not a did:key is refused too.
    let mut bad = genesis(&[&a], &b);
    bad.rotation_keys.push("did:key:zNotAKey".into());
    let op = sign_op(bad, &a).unwrap();
    assert!(matches!(
        verify_op(&op, &[did_key(&a)]),
        Err(PlcError::BadKey(_))
    ));
}

#[test]
fn genesis_signed_by_foreign_key_rejected() {
    let a = key(KeyAlg::P256, 1);
    let stranger = key(KeyAlg::P256, 9);
    let op = sign_op(genesis(&[&a], &a), &stranger).unwrap();
    assert_eq!(did_for_genesis(&op), Err(PlcError::BadSignature));
    // A genesis must have a null prev.
    let c = chain();
    assert_eq!(did_for_genesis(sop(&c.log[1])), Err(PlcError::NotGenesis));
    // And validate_log refuses the foreign genesis whatever DID it is filed under.
    let cid = op.cid().unwrap();
    let log = vec![AuditEntry {
        op: op.into(),
        cid,
        nullified: false,
        created_at: T,
    }];
    assert_eq!(
        validate_log("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", &log),
        Err(PlcError::BadSignature)
    );
}

#[test]
fn wrong_prev_rejected() {
    let c = chain();
    let state = validate_log(&c.did, &c.log).unwrap();
    // prev pointing at the genesis while the log goes on from op 2.
    let mut next = update_from(&state);
    next.prev = Some(c.log[0].cid.to_string());
    let op = sign_op(next, &c.a).unwrap();
    let mut log = c.log.clone();
    log.push(entry(op, T + 2 * HOUR));
    assert!(matches!(
        validate_log(&c.did, &log),
        Err(PlcError::PrevMismatch { .. })
    ));
    // A genesis filed under another DID.
    assert!(matches!(
        validate_log("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", &c.log),
        Err(PlcError::WrongDid { .. })
    ));
    // An entry whose cid is not its op's.
    let mut log = c.log.clone();
    log[1].cid = c.log[0].cid;
    assert!(matches!(
        validate_log(&c.did, &log),
        Err(PlcError::CidMismatch { .. })
    ));
    // Timestamps must increase.
    let mut log = c.log.clone();
    log[1].created_at = T;
    assert_eq!(validate_log(&c.did, &log), Err(PlcError::TimeNotIncreasing));
    assert_eq!(validate_log(&c.did, &[]), Err(PlcError::EmptyLog));
}

#[test]
fn nullified_entries_skipped() {
    let c = chain();
    let state1 = validate_log(&c.did, &c.log[..1]).unwrap();
    // A nullified op between the genesis and op 2, forking from the genesis.
    let mut fork = update_from(&state1);
    fork.also_known_as = vec!["at://mallory.example.com".into()];
    let fork = sign_op(fork, &c.b).unwrap();
    let mut nulled = entry(fork, T + 1);
    nulled.nullified = true;
    let log = vec![c.log[0].clone(), nulled, c.log[1].clone()];
    let state = validate_log(&c.did, &log).unwrap();
    assert_eq!(state.head, c.log[1].cid);
    assert_eq!(
        state.also_known_as,
        vec!["at://bob.example.com".to_string()]
    );
}

#[test]
fn legacy_create_unsupported() {
    let legacy = json!({
        "type": "create",
        "signingKey": "did:key:zQ3shXjHeiBuRCKmM36cuYnm7YEMzhGnCmCyW92sRJ9pribSF",
        "recoveryKey": "did:key:zQ3shhCGUqDKjStzuDxPkTxN6ujddP4RkEKJJouJGRRkaLGbg",
        "handle": "alice.example.com",
        "service": "https://pds.example.com",
        "prev": null,
        "sig": "AAAA"
    });
    assert!(matches!(
        SignedOp::from_json(&legacy),
        Err(PlcError::Unsupported(t)) if t == "create"
    ));
    let tomb = json!({"type": "plc_tombstone", "prev": "bafy", "sig": "AAAA"});
    assert!(matches!(
        SignedOp::from_json(&tomb),
        Err(PlcError::Unsupported(t)) if t == "plc_tombstone"
    ));
    assert!(matches!(
        SignedOp::from_json(&json!({"type": "other"})),
        Err(PlcError::Malformed(_))
    ));
}

#[test]
fn unknown_fields_rejected() {
    let k = key(KeyAlg::P256, 7);
    let op = sign_op(genesis(&[&k], &k), &k).unwrap();
    let mut j = op.to_json();
    j["extra"] = json!(1);
    assert!(matches!(
        SignedOp::from_json(&j),
        Err(PlcError::Malformed(_))
    ));
}

/// The high-S twin of a compact signature: (r, n - s).
fn high_s_twin(alg: KeyAlg, sig: &[u8]) -> Vec<u8> {
    let n: [u8; 32] = match alg {
        KeyAlg::K256 => hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),
        KeyAlg::P256 => hex32("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
    };
    let s = &sig[32..];
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = n[i] as i16 - s[i] as i16 - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = d as u8;
    }
    let mut v = sig[..32].to_vec();
    v.extend_from_slice(&out);
    v
}

fn hex32(s: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}

/// A signer that returns a fixed signature: the only way to get a high-S signature
/// into an op, since `sign_checked` refuses one.
struct Fixed(PublicKey, Vec<u8>);
impl Signer for Fixed {
    fn public(&self) -> PublicKey {
        self.0.clone()
    }
    fn sign(&self, _: &[u8]) -> Result<[u8; 64], pdsswarm_core::crypto::CryptoError> {
        Ok(self.1.clone().try_into().unwrap())
    }
}

#[test]
fn verify_op_rejects_high_s() {
    for alg in [KeyAlg::K256, KeyAlg::P256] {
        let k = key(alg, 7);
        let op = sign_op(genesis(&[&k], &k), &k).unwrap();
        let low = op.sig.clone();
        let high = high_s_twin(alg, &low);
        assert_ne!(high, low);
        let mut twin = op.clone();
        twin.sig = high.clone();
        assert_eq!(verify_op(&twin, &[did_key(&k)]), Err(PlcError::HighS));
        assert_eq!(did_for_genesis(&twin), Err(PlcError::HighS));
        // sign_op goes through sign_checked, which never emits it.
        let fixed = Fixed(k.public(), high);
        assert!(sign_op(genesis(&[&k], &k), &fixed).is_err());
        // Sanity: the low twin verifies through the plain crypto path too.
        assert!(sign_checked(&k, b"x").is_ok());
    }
}

// ---- the directory's override rule ----

/// Chain plus a third op by `b` (index 1) on top, created at `t3`.
fn chain_with_b_op(t3: u64) -> (Chain, SignedOp) {
    let mut c = chain();
    let state = validate_log(&c.did, &c.log).unwrap();
    let mut next = update_from(&state);
    next.also_known_as = vec!["at://b-was-here.example.com".into()];
    let op = sign_op(next, &c.b).unwrap();
    c.log.push(entry(op, t3));
    // The override: `a` (index 0) forks from op 2, nullifying b's op.
    let state2 = validate_log(&c.did, &c.log[..2]).unwrap();
    let mut over = update_from(&state2);
    over.also_known_as = vec!["at://a-again.example.com".into()];
    let over = sign_op(over, &c.a).unwrap();
    (c, over)
}

#[test]
fn override_within_72h_by_higher_key_allowed() {
    let t3 = T + 2 * HOUR;
    let (c, over) = chain_with_b_op(t3);
    let nullified = may_override(&c.log, &PlcOp::from(&over), t3 + OVERRIDE_WINDOW).unwrap();
    assert_eq!(nullified, vec![c.log[2].cid]);
    // A plain extension of the head nullifies nothing.
    let state = validate_log(&c.did, &c.log).unwrap();
    let ext = sign_op(update_from(&state), &c.b).unwrap();
    assert_eq!(
        may_override(&c.log, &PlcOp::from(&ext), t3).unwrap(),
        Vec::<Cid>::new()
    );
    // Nullified entries in the log are skipped, as the directory does.
    let mut log = c.log.clone();
    let mut n = log[2].clone();
    n.nullified = true;
    log[2] = n;
    assert_eq!(
        may_override(&log, &PlcOp::from(&over), t3).unwrap(),
        Vec::<Cid>::new()
    );
}

#[test]
fn override_after_72h_refused() {
    let t3 = T + 2 * HOUR;
    let (c, over) = chain_with_b_op(t3);
    assert_eq!(
        may_override(&c.log, &PlcOp::from(&over), t3 + OVERRIDE_WINDOW + 1),
        Err(PlcError::LateOverride)
    );
}

#[test]
fn override_by_lower_key_refused() {
    let t3 = T + 2 * HOUR;
    let mut c = chain();
    // The third op is by `a` (index 0); `b` tries to fork it away.
    let state = validate_log(&c.did, &c.log).unwrap();
    let op3 = sign_op(update_from(&state), &c.a).unwrap();
    c.log.push(entry(op3, t3));
    let state2 = validate_log(&c.did, &c.log[..2]).unwrap();
    let over = sign_op(update_from(&state2), &c.b).unwrap();
    assert_eq!(
        may_override(&c.log, &PlcOp::from(&over), t3 + 1),
        Err(PlcError::NotOutranking)
    );
    // Equal rank cannot override either.
    let over = sign_op(update_from(&state2), &c.a).unwrap();
    assert_eq!(
        may_override(&c.log, &PlcOp::from(&over), t3 + 1),
        Err(PlcError::NotOutranking)
    );
    // Only the first nullified op's signer counts (did-method-plc): with b's op first
    // and a's op after it, `a` may fork from before both.
    let mut c = chain();
    let s = validate_log(&c.did, &c.log).unwrap();
    let opb = sign_op(update_from(&s), &c.b).unwrap();
    c.log.push(entry(opb, t3));
    let s = validate_log(&c.did, &c.log).unwrap();
    let opa = sign_op(update_from(&s), &c.a).unwrap();
    c.log.push(entry(opa, t3 + 1));
    let state2 = validate_log(&c.did, &c.log[..2]).unwrap();
    let over = sign_op(update_from(&state2), &c.a).unwrap();
    assert_eq!(
        may_override(&c.log, &PlcOp::from(&over), t3 + 2).unwrap(),
        vec![c.log[2].cid, c.log[3].cid]
    );
    // An unknown prev is refused.
    let mut stray = update_from(&state2);
    stray.prev = Some(pdsswarm_core::dagcbor::cid_for_cbor(b"elsewhere").to_string());
    let stray = sign_op(stray, &c.a).unwrap();
    assert_eq!(
        may_override(&c.log, &PlcOp::from(&stray), t3 + 2),
        Err(PlcError::UnknownPrev)
    );
}

// ---- Repo::resign ----

#[test]
fn resign_keeps_data_and_verifies_with_new_key() {
    let mut store = MemoryBlockStore::new();
    let old = key(KeyAlg::K256, 3);
    let new = key(KeyAlg::K256, 4);
    let did = "did:plc:abcdefghijklmnopqrstuvwx";
    let repo = Repo::create(&mut store, did, &old, Tid::from_parts(T, 0)).unwrap();
    let rec = pdsswarm_core::dagcbor::atjson_to_ipld(
        &json!({"$type": "app.bsky.feed.post", "text": "hi", "createdAt": "2026-12-22T00:00:00Z"}),
    )
    .unwrap();
    let (repo, _) = repo
        .apply_writes(
            &mut store,
            &[WriteOp::Create {
                collection: "app.bsky.feed.post".into(),
                rkey: Tid::from_parts(T + 1, 0).to_string(),
                record: rec,
            }],
            &old,
            Tid::from_parts(T + 1, 0),
        )
        .unwrap();
    let re = repo
        .resign(&mut store, &new, Tid::from_parts(T + 2, 0))
        .unwrap();
    assert_eq!(re.commit.data, repo.commit.data);
    assert_eq!(re.commit.prev, Some(repo.head));
    assert_eq!(re.commit.rev, Tid::from_parts(T + 2, 0));
    assert_eq!(re.mst, repo.mst);
    assert_ne!(re.head, repo.head);
    verify_commit(&store, &re.head, &new.public()).unwrap();
    assert_eq!(
        verify_commit(&store, &re.head, &old.public()),
        Err(RepoError::BadSignature)
    );
    assert!(matches!(
        repo.resign(&mut store, &new, Tid::from_parts(T + 1, 0)),
        Err(RepoError::RevNotIncreasing { .. })
    ));
}

#[test]
fn rfc3339_parse_and_format() {
    let ok = [
        ("1970-01-01T00:00:00.000Z", 0),
        ("1970-01-01T00:00:00Z", 0),
        ("2000-02-29T23:59:59.5Z", 951_868_799_500_000),
        ("2024-12-31T12:34:56.123456789Z", 1_735_648_496_123_456),
        ("2023-03-01T00:00:00.001Z", 1_677_628_800_001_000),
    ];
    for (s, want) in ok {
        assert_eq!(parse_rfc3339_micros(s), Ok(want), "{s}");
    }
    assert_eq!(
        format_rfc3339_millis(951_868_799_500_999),
        "2000-02-29T23:59:59.500Z"
    );
    assert_eq!(
        format_rfc3339_millis(1_677_628_800_001_000),
        "2023-03-01T00:00:00.001Z"
    );
    assert_eq!(format_rfc3339_millis(0), "1970-01-01T00:00:00.000Z");
    for bad in [
        "",
        "2023-03-01T00:00:00.001",
        "2023-03-01 00:00:00.001Z",
        "2023/03-01T00:00:00Z",
        "2023-03/01T00:00:00Z",
        "2023-03-01T00-00:00Z",
        "2023-03-01T00:00-00Z",
        "2023-13-01T00:00:00Z",
        "2023-00-01T00:00:00Z",
        "2023-01-00T00:00:00Z",
        "2023-01-32T00:00:00Z",
        "2023-01-01T24:00:00Z",
        "2023-01-01T00:60:00Z",
        "2023-01-01T00:00:61Z",
        "1969-12-31T23:59:59Z",
        "2023-01-01T00:00:00.Z",
        "2023-01-01T00:00:00.1aZ",
        "2023-01-01T00:00:00+0Z",
        "2023-0a-01T00:00:00Z",
        "+023-01-01T00:00:00Z",
    ] {
        assert!(parse_rfc3339_micros(bad).is_err(), "{bad}");
    }
}

/// A nullified legacy `create` changes no state: the parser skips it rather than
/// refusing the whole log (final review SF4). One in force still refuses. (A tombstone
/// parses now: see the tombstone tests below.)
#[test]
fn nullified_unsupported_entry_in_audit_log_is_skipped() {
    let c = chain();
    let mut v: Vec<serde_json::Value> = c.log.iter().map(|e| e.to_json(&c.did)).collect();
    let legacy = |nullified: bool| {
        json!({
            "did": c.did,
            "operation": {
                "type": "create",
                "signingKey": "did:key:zQ3shXjHeiBuRCKmM36cuYnm7YEMzhGnCmCyW92sRJ9pribSF",
                "recoveryKey": "did:key:zQ3shhCGUqDKjStzuDxPkTxN6ujddP4RkEKJJouJGRRkaLGbg",
                "handle": "alice.example.com",
                "service": "https://pds.example.com",
                "prev": null,
                "sig": "AAAA"
            },
            "cid": "bafyreigp6shzy6dlcxuowwoxz7u5nemdrkad2my5zwzpwilcnhih7bw6zm",
            "nullified": nullified,
            "createdAt": "2026-01-01T00:00:00.500Z",
        })
    };
    v.insert(1, legacy(true));
    let log = pdsswarm_core::plc::parse_audit_log(&c.did, &json!(v));
    assert_eq!(log.as_ref().ok(), Some(&c.log), "{:?}", log.as_ref().err());
    v[1] = legacy(false);
    assert!(matches!(
        pdsswarm_core::plc::parse_audit_log(&c.did, &json!(v)),
        Err(PlcError::Unsupported(_))
    ));
}

// ---- plc_tombstone ----

/// The DAG-CBOR of `{prev, sig?, type}`, built by hand as a map rather than through the
/// wire struct: the bytes the directory hashes.
fn tombstone_cbor(prev: &str, sig: Option<&[u8]>) -> Vec<u8> {
    use base64::Engine;
    let mut m = BTreeMap::new();
    m.insert("type".to_string(), Ipld::String("plc_tombstone".into()));
    m.insert("prev".to_string(), Ipld::String(prev.into()));
    if let Some(sig) = sig {
        let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig);
        m.insert("sig".to_string(), Ipld::String(text));
    }
    to_dag_cbor(&Ipld::Map(m)).unwrap()
}

#[test]
fn tombstone_roundtrip_low_s_and_cid() {
    for alg in [KeyAlg::K256, KeyAlg::P256] {
        let c = chain();
        let k = key(alg, 7);
        let prev = c.log[1].cid.to_string();
        let t = sign_tombstone(&prev, &k).unwrap();
        // Signed over {prev, type}; verified against the keys of the state it ends.
        assert_eq!(t.unsigned_bytes().unwrap(), tombstone_cbor(&prev, None));
        assert_eq!(verify_tombstone(&t, &[did_key(&k)]), Ok(0));
        assert_eq!(
            verify_tombstone(&t, &[did_key(&c.a), did_key(&k)]),
            Ok(1),
            "the signer's rank"
        );
        // The CID is of the DAG-CBOR of the whole map.
        let cbor = tombstone_cbor(&prev, Some(&t.sig));
        assert_eq!(t.to_cbor().unwrap(), cbor);
        assert_eq!(
            t.cid().unwrap(),
            pdsswarm_core::dagcbor::cid_for_cbor(&cbor)
        );
        // The wire form: exactly {type, prev, sig}, sig unpadded base64url of 64 bytes.
        let j = t.to_json();
        assert_eq!(j.as_object().unwrap().len(), 3);
        assert_eq!(j["type"], json!("plc_tombstone"));
        assert_eq!(j["prev"], json!(prev));
        let sig = j["sig"].as_str().unwrap();
        assert_eq!(sig.len(), 86);
        assert!(!sig.contains('=') && !sig.contains('+') && !sig.contains('/'));
        // JSON round-trips, as itself and as an audit-log operation.
        assert_eq!(SignedTombstone::from_json(&j).unwrap(), t);
        let op = PlcOp::from_json(&j).unwrap();
        assert_eq!(op, PlcOp::Tombstone(t.clone()));
        assert!(op.is_tombstone());
        assert_eq!(op.operation(), None);
        assert_eq!(op.to_json(), j);
        assert_eq!(op.cid().unwrap(), t.cid().unwrap());
        assert_eq!(op.prev(), Some(prev.as_str()));
        assert_eq!(op.verify(&[did_key(&k)]), Ok(0));
        // Low-S only: the high-S twin of the signature is refused.
        let mut twin = t.clone();
        twin.sig = high_s_twin(alg, &t.sig);
        assert_ne!(twin.sig, t.sig);
        assert_eq!(
            verify_tombstone(&twin, &[did_key(&k)]),
            Err(PlcError::HighS)
        );
        // Signing goes through sign_checked, which never emits a high-S signature.
        let fixed = Fixed(k.public(), twin.sig.clone());
        assert!(sign_tombstone(&prev, &fixed).is_err());
        // A moved prev no longer verifies.
        let mut moved = t.clone();
        moved.prev = c.log[0].cid.to_string();
        assert_eq!(
            verify_tombstone(&moved, &[did_key(&k)]),
            Err(PlcError::BadSignature)
        );
    }
}

#[test]
fn tombstone_wire_is_strict() {
    let c = chain();
    let t = sign_tombstone(&c.log[1].cid.to_string(), &c.a).unwrap();
    let mut j = t.to_json();
    j["extra"] = json!(1);
    assert!(matches!(PlcOp::from_json(&j), Err(PlcError::Malformed(_))));
    let mut j = t.to_json();
    let s = j["sig"].as_str().unwrap().to_string();
    j["sig"] = json!(format!("{s}=="));
    assert!(PlcOp::from_json(&j).is_err());
    let mut j = t.to_json();
    j.as_object_mut().unwrap().remove("sig");
    assert!(PlcOp::from_json(&j).is_err());
    // A plc_operation still parses as one, and a legacy create is still Unsupported.
    assert!(matches!(
        PlcOp::from_json(&c.log[1].op.to_json()),
        Ok(PlcOp::Operation(_))
    ));
    assert!(matches!(
        PlcOp::from_json(&json!({"type": "create", "prev": null, "sig": "AAAA"})),
        Err(PlcError::Unsupported(_))
    ));
}

#[test]
fn tombstone_by_stranger_rejected() {
    let c = chain();
    let state = validate_log(&c.did, &c.log).unwrap();
    let stranger = key(KeyAlg::P256, 9);
    let t = sign_tombstone(&state.head.to_string(), &stranger).unwrap();
    assert_eq!(
        verify_tombstone(&t, &state.rotation_keys),
        Err(PlcError::BadSignature)
    );
    assert_eq!(
        may_override(&c.log, &PlcOp::from(&t), T + 2 * HOUR),
        Err(PlcError::BadSignature)
    );
    let mut log = c.log.clone();
    log.push(entry(t, T + 2 * HOUR));
    assert_eq!(validate_log(&c.did, &log), Err(PlcError::BadSignature));
}

#[test]
fn tombstoned_log_status() {
    let c = chain();
    let state = validate_log(&c.did, &c.log).unwrap();
    assert_eq!(
        log_status(&c.did, &c.log),
        Ok(DidStatus::Active(state.clone()))
    );
    for (signer, k) in [(0, &c.a), (1, &c.b)] {
        let t = sign_tombstone(&state.head.to_string(), k).unwrap();
        assert_eq!(
            may_override(&c.log, &PlcOp::from(&t), T + 2 * HOUR),
            Ok(Vec::new())
        );
        let mut log = c.log.clone();
        log.push(entry(t.clone(), T + 2 * HOUR));
        let cid = t.cid().unwrap();
        let status = log_status(&c.did, &log).unwrap();
        assert_eq!(status.head(), cid);
        assert_eq!(
            status,
            DidStatus::Tombstoned(TombstoneState {
                did: c.did.clone(),
                cid,
                created_at: T + 2 * HOUR,
                signer,
                prior: state.clone(),
            })
        );
        // A tombstoned DID has no current state.
        assert_eq!(
            validate_log(&c.did, &log),
            Err(PlcError::Tombstoned(cid.to_string()))
        );
        // Its audit log round-trips through the parser.
        let raw = json!(log.iter().map(|e| e.to_json(&c.did)).collect::<Vec<_>>());
        assert_eq!(parse_audit_log(&c.did, &raw).unwrap(), log);
    }
}

#[test]
fn nothing_extends_a_tombstone() {
    let c = chain();
    let state = validate_log(&c.did, &c.log).unwrap();
    let t = sign_tombstone(&state.head.to_string(), &c.a).unwrap();
    let mut log = c.log.clone();
    log.push(entry(t.clone(), T + 2 * HOUR));
    let after = UnsignedOp {
        prev: Some(t.cid().unwrap().to_string()),
        ..update_from(&state)
    };
    let after = sign_op(after, &c.a).unwrap();
    assert_eq!(
        may_override(&log, &PlcOp::from(&after), T + 3 * HOUR),
        Err(PlcError::AfterTombstone)
    );
    let again = sign_tombstone(&t.cid().unwrap().to_string(), &c.a).unwrap();
    assert_eq!(
        may_override(&log, &PlcOp::from(&again), T + 3 * HOUR),
        Err(PlcError::AfterTombstone)
    );
    // A log that carries an op after a tombstone in force is refused.
    let mut bad = log.clone();
    bad.push(entry(after, T + 3 * HOUR));
    assert_eq!(validate_log(&c.did, &bad), Err(PlcError::AfterTombstone));
    // A tombstone is no genesis.
    let g = sign_tombstone(&c.log[0].cid.to_string(), &c.a).unwrap();
    assert_eq!(
        validate_log(&c.did, &[entry(g, T)]),
        Err(PlcError::TombstoneGenesis)
    );
}

/// Final when `rotationKeys[0]` signs it: no key outranks it. One by a lower key can be
/// nullified by a higher one within 72 h, like any operation (spec § Ending an
/// identity).
#[test]
fn tombstone_override_rules() {
    let t3 = T + 2 * HOUR;
    // By `b` (rank 1): `a` may nullify it within 72 h, and not after.
    let c = chain();
    let state = validate_log(&c.did, &c.log).unwrap();
    let tb = sign_tombstone(&state.head.to_string(), &c.b).unwrap();
    let mut log = c.log.clone();
    log.push(entry(tb.clone(), t3));
    let over = sign_op(update_from(&state), &c.a).unwrap();
    assert_eq!(
        may_override(&log, &PlcOp::from(&over), t3 + OVERRIDE_WINDOW),
        Ok(vec![tb.cid().unwrap()])
    );
    assert_eq!(
        may_override(&log, &PlcOp::from(&over), t3 + OVERRIDE_WINDOW + 1),
        Err(PlcError::LateOverride)
    );
    // Nullified, the tombstone changes nothing: the DID is active again.
    let mut undone = log.clone();
    undone[2].nullified = true;
    undone.push(entry(over, t3 + HOUR));
    assert!(matches!(
        log_status(&c.did, &undone),
        Ok(DidStatus::Active(_))
    ));
    let raw = json!(undone.iter().map(|e| e.to_json(&c.did)).collect::<Vec<_>>());
    assert_eq!(parse_audit_log(&c.did, &raw).unwrap(), undone);
    // By `a` (rank 0): neither key outranks it, even at once.
    let ta = sign_tombstone(&state.head.to_string(), &c.a).unwrap();
    let mut log = c.log.clone();
    log.push(entry(ta, t3));
    for k in [&c.a, &c.b] {
        let over = sign_op(update_from(&state), k).unwrap();
        assert_eq!(
            may_override(&log, &PlcOp::from(&over), t3 + 1),
            Err(PlcError::NotOutranking)
        );
    }
}

/// Pins for the calendar arithmetic and the override window (mutants at 2e47195): a
/// leap second parses, every day from 1970 to 2400 formats to the date that parses
/// back to it (leap years, century years, the day after 1970-01-01), and the window
/// is 72 h.
#[test]
fn rfc3339_calendar_pins() {
    assert_eq!(
        parse_rfc3339_micros("2016-12-31T23:59:60.000001Z"),
        Ok(1_483_228_800_000_001),
        "a leap second, with micros"
    );
    assert!(parse_rfc3339_micros("2016-12-31T23:59:61Z").is_err());
    let day = 86_400_000_000u64;
    for (micros, want) in [
        (day, "1970-01-02T00:00:00.000Z"),
        (day - 1_000, "1970-01-01T23:59:59.999Z"),
        (68_169_600_000_000, "1972-02-29T00:00:00.000Z"),
        (94_608_000_000_000, "1972-12-31T00:00:00.000Z"),
        (4_107_456_000_000_000, "2100-02-28T00:00:00.000Z"),
        (4_107_542_400_000_000, "2100-03-01T00:00:00.000Z"),
        (13_574_563_200_000_000, "2400-02-29T00:00:00.000Z"),
    ] {
        assert_eq!(format_rfc3339_millis(micros), want);
        assert_eq!(parse_rfc3339_micros(want), Ok(micros), "{want}");
    }
    for d in 0..(430 * 366) {
        let micros = d * day + 37_000;
        let s = format_rfc3339_millis(micros);
        assert_eq!(parse_rfc3339_micros(&s), Ok(micros), "day {d}: {s}");
    }
    assert_eq!(OVERRIDE_WINDOW, 72 * 3600 * 1_000_000);
}

/// An operation by a lower-ranked key can be nullified for 72 h, and overriding it
/// nullifies what came after: until then a tombstone would not be final (spec § Ending
/// an identity, "Only a final tombstone is signed").
#[test]
fn nullifiable_until_the_window_of_a_lower_key_op() {
    let c = chain();
    // Everything by `a` (rank 0): nothing is nullifiable.
    assert_eq!(nullifiable_until(&c.did, &c.log), Ok(None));
    let t3 = T + 2 * HOUR;
    let (c, _) = chain_with_b_op(t3);
    assert_eq!(
        nullifiable_until(&c.did, &c.log),
        Ok(Some(t3 + OVERRIDE_WINDOW))
    );
    // A later op by `a` does not end the window: overriding b's op nullifies it too.
    let mut log = c.log.clone();
    let state = validate_log(&c.did, &log).unwrap();
    log.push(entry(
        sign_op(update_from(&state), &c.a).unwrap(),
        t3 + HOUR,
    ));
    assert_eq!(
        nullifiable_until(&c.did, &log),
        Ok(Some(t3 + OVERRIDE_WINDOW))
    );
    // Two lower-key ops: the later window.
    let state = validate_log(&c.did, &log).unwrap();
    log.push(entry(
        sign_op(update_from(&state), &c.b).unwrap(),
        t3 + 5 * HOUR,
    ));
    assert_eq!(
        nullifiable_until(&c.did, &log),
        Ok(Some(t3 + 5 * HOUR + OVERRIDE_WINDOW))
    );
    // A nullified one does not count.
    let mut n = c.log.clone();
    n[2].nullified = true;
    assert_eq!(nullifiable_until(&c.did, &n), Ok(None));
}

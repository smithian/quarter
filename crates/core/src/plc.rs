//! did:plc operations: the signed operation format, did derivation, and validation of an
//! audit log, including the directory's rule for overriding recent operations.
//!
//! Wire format (did-method-plc): a `plc_operation` is a map of `type`, `rotationKeys`,
//! `verificationMethods`, `alsoKnownAs`, `services` and `prev`. `prev` is the previous
//! operation's CID as a *text string* (CBOR null for a genesis, never omitted). The
//! signature is compact low-S ECDSA over the DAG-CBOR of the map without `sig`, carried
//! as unpadded base64url. An operation's CID is of the DAG-CBOR of the whole map.
//!
//! A `plc_tombstone` (`{type, prev, sig}`, signed the same way by a rotation key of the
//! state it extends) ends the DID: nothing may extend it, though a higher-ranked key may
//! still nullify it within 72 h, as any operation. [`PlcOp`] is either kind, as an audit
//! log carries them; [`log_status`] says whether the DID is active or tombstoned.
//!
//! Times are unix microseconds, as everywhere in core.

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ipld_core::cid::Cid;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::crypto::{sign_checked, CryptoError, PublicKey, Signer};
use crate::dagcbor::{cid_for_cbor, to_dag_cbor, EncodeError};

/// The operation type this module signs and accepts.
pub const OP_TYPE: &str = "plc_operation";
/// The operation that ends a DID.
pub const TOMBSTONE_TYPE: &str = "plc_tombstone";
/// The most `rotationKeys` an operation may list (did:plc spec).
pub const MAX_ROTATION_KEYS: usize = 5;
/// How long after an operation a higher-ranked key may still nullify it (did-method-plc
/// `RECOVERY_WINDOW`, 72 h; an override exactly at the limit is allowed).
pub const OVERRIDE_WINDOW: u64 = 72 * 3_600_000_000;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PlcError {
    #[error("malformed operation: {0}")]
    Malformed(String),
    #[error("unsupported operation type {0:?}")]
    Unsupported(String),
    #[error("signature does not verify against any allowed rotation key")]
    BadSignature,
    #[error("signature is not low-S")]
    HighS,
    #[error("an operation must list 1 to 5 rotation keys, not {0}")]
    RotationKeyCount(usize),
    #[error("rotation key listed twice: {0}")]
    DuplicateKey(String),
    #[error("not a usable did:key: {0}")]
    BadKey(String),
    #[error("not a genesis operation (prev is set)")]
    NotGenesis,
    #[error("wrong did: expected {expected}, got {got}")]
    WrongDid { expected: String, got: String },
    #[error("cid {claimed} is not the operation's cid {actual}")]
    CidMismatch { claimed: String, actual: String },
    #[error("prev {got:?} does not follow {expected}")]
    PrevMismatch {
        expected: String,
        got: Option<String>,
    },
    #[error("operation timestamps do not increase")]
    TimeNotIncreasing,
    #[error("empty audit log")]
    EmptyLog,
    #[error("prev is not an operation in the log")]
    UnknownPrev,
    #[error("the signer does not outrank the signer of the first operation it would nullify")]
    NotOutranking,
    #[error("the operation it would nullify is older than 72 h")]
    LateOverride,
    #[error("bad timestamp {0:?}")]
    BadTime(String),
    /// The DID's head is this tombstone: it has ended.
    #[error("the DID is tombstoned (by {0})")]
    Tombstoned(String),
    /// An operation whose `prev` is a tombstone: nothing extends a tombstone.
    #[error("an operation cannot extend a tombstone")]
    AfterTombstone,
    #[error("a tombstone cannot be a genesis")]
    TombstoneGenesis,
    #[error(transparent)]
    Encode(#[from] EncodeError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// A service entry (`services.atproto_pds` and the like).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlcService {
    #[serde(rename = "type")]
    pub kind: String,
    pub endpoint: String,
}

/// A `plc_operation` before signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedOp {
    pub rotation_keys: Vec<String>,
    pub verification_methods: BTreeMap<String, String>,
    pub also_known_as: Vec<String>,
    pub services: BTreeMap<String, PlcService>,
    /// The previous operation's CID as text; `None` for a genesis.
    pub prev: Option<String>,
}

/// A signed `plc_operation`. `sig` is the 64-byte compact signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedOp {
    pub op: UnsignedOp,
    pub sig: Vec<u8>,
}

/// The wire form; serde_ipld_dagcbor writes map keys in DAG-CBOR order.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Wire {
    #[serde(rename = "type")]
    kind: String,
    rotation_keys: Vec<String>,
    verification_methods: BTreeMap<String, String>,
    also_known_as: Vec<String>,
    services: BTreeMap<String, PlcService>,
    prev: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig: Option<String>,
}

impl UnsignedOp {
    fn wire(&self, sig: Option<String>) -> Wire {
        Wire {
            kind: OP_TYPE.to_string(),
            rotation_keys: self.rotation_keys.clone(),
            verification_methods: self.verification_methods.clone(),
            also_known_as: self.also_known_as.clone(),
            services: self.services.clone(),
            prev: self.prev.clone(),
            sig,
        }
    }

    /// The bytes a rotation key signs: DAG-CBOR of the operation without `sig`.
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        to_dag_cbor(&self.wire(None))
    }
}

impl SignedOp {
    fn sig_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.sig)
    }

    /// DAG-CBOR of the whole operation.
    pub fn to_cbor(&self) -> Result<Vec<u8>, EncodeError> {
        to_dag_cbor(&self.op.wire(Some(self.sig_text())))
    }

    pub fn cid(&self) -> Result<Cid, EncodeError> {
        Ok(cid_for_cbor(&self.to_cbor()?))
    }

    pub fn to_json(&self) -> Value {
        serde_json::to_value(self.op.wire(Some(self.sig_text()))).expect("plain json")
    }

    /// Parse a `plc_operation`. Legacy `create` and `plc_tombstone` are `Unsupported`
    /// here; [`PlcOp::from_json`] parses a tombstone.
    /// The signature must be canonical unpadded base64url, so that the CID computed
    /// here is the CID of the bytes the directory hashed.
    pub fn from_json(v: &Value) -> Result<SignedOp, PlcError> {
        match v.get("type").and_then(Value::as_str) {
            Some(OP_TYPE) => {}
            Some(t @ ("create" | "plc_tombstone")) => {
                return Err(PlcError::Unsupported(t.to_string()))
            }
            other => return Err(PlcError::Malformed(format!("type {other:?}"))),
        }
        let w: Wire =
            serde_json::from_value(v.clone()).map_err(|e| PlcError::Malformed(e.to_string()))?;
        let sig = decode_sig(w.sig)?;
        Ok(SignedOp {
            op: UnsignedOp {
                rotation_keys: w.rotation_keys,
                verification_methods: w.verification_methods,
                also_known_as: w.also_known_as,
                services: w.services,
                prev: w.prev,
            },
            sig,
        })
    }
}

/// The signature of a parsed operation: canonical unpadded base64url, so that the CID
/// computed here is the CID of the bytes the directory hashed.
fn decode_sig(text: Option<String>) -> Result<Vec<u8>, PlcError> {
    let text = text.ok_or_else(|| PlcError::Malformed("no sig".into()))?;
    let sig = URL_SAFE_NO_PAD
        .decode(&text)
        .map_err(|e| PlcError::Malformed(format!("sig: {e}")))?;
    if URL_SAFE_NO_PAD.encode(&sig) != text {
        return Err(PlcError::Malformed("sig is not canonical base64url".into()));
    }
    Ok(sig)
}

/// A signed `plc_tombstone`: `prev` is the CID (as text) of the operation after which
/// it ends the DID; `sig` is the 64-byte compact signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTombstone {
    pub prev: String,
    pub sig: Vec<u8>,
}

/// The tombstone's wire form; DAG-CBOR orders the keys canonically (shorter first,
/// then bytewise): `sig`, `prev`, `type`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TombstoneWire {
    #[serde(rename = "type")]
    kind: String,
    prev: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig: Option<String>,
}

fn tombstone_wire(prev: &str, sig: Option<String>) -> TombstoneWire {
    TombstoneWire {
        kind: TOMBSTONE_TYPE.to_string(),
        prev: prev.to_string(),
        sig,
    }
}

impl SignedTombstone {
    /// The bytes a rotation key signs to end the DID after `prev`: DAG-CBOR of
    /// `{type, prev}`.
    pub fn unsigned_bytes_for(prev: &str) -> Result<Vec<u8>, EncodeError> {
        to_dag_cbor(&tombstone_wire(prev, None))
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        Self::unsigned_bytes_for(&self.prev)
    }

    fn wire(&self) -> TombstoneWire {
        tombstone_wire(&self.prev, Some(URL_SAFE_NO_PAD.encode(&self.sig)))
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, EncodeError> {
        to_dag_cbor(&self.wire())
    }

    pub fn cid(&self) -> Result<Cid, EncodeError> {
        Ok(cid_for_cbor(&self.to_cbor()?))
    }

    pub fn to_json(&self) -> Value {
        serde_json::to_value(self.wire()).expect("plain json")
    }

    /// Parse a `plc_tombstone`, its signature canonical unpadded base64url.
    pub fn from_json(v: &Value) -> Result<SignedTombstone, PlcError> {
        match v.get("type").and_then(Value::as_str) {
            Some(TOMBSTONE_TYPE) => {}
            other => return Err(PlcError::Malformed(format!("type {other:?}"))),
        }
        let w: TombstoneWire =
            serde_json::from_value(v.clone()).map_err(|e| PlcError::Malformed(e.to_string()))?;
        Ok(SignedTombstone {
            prev: w.prev,
            sig: decode_sig(w.sig)?,
        })
    }
}

/// Sign a tombstone after `prev` through `sign_checked`, so the signature is verified
/// before it is used.
pub fn sign_tombstone(prev: &str, signer: &dyn Signer) -> Result<SignedTombstone, PlcError> {
    let sig = sign_checked(signer, &SignedTombstone::unsigned_bytes_for(prev)?)?;
    Ok(SignedTombstone {
        prev: prev.to_string(),
        sig: sig.to_vec(),
    })
}

/// Verify a tombstone against the rotation keys of the state it ends. Returns the
/// index of the signer in `prev_rotation_keys`; the signature must be low-S.
pub fn verify_tombstone(
    t: &SignedTombstone,
    prev_rotation_keys: &[String],
) -> Result<usize, PlcError> {
    signer_index_of(&t.unsigned_bytes()?, &t.sig, prev_rotation_keys)
}

/// Either operation an audit log carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlcOp {
    Operation(SignedOp),
    Tombstone(SignedTombstone),
}

impl From<SignedOp> for PlcOp {
    fn from(op: SignedOp) -> PlcOp {
        PlcOp::Operation(op)
    }
}

impl From<&SignedOp> for PlcOp {
    fn from(op: &SignedOp) -> PlcOp {
        PlcOp::Operation(op.clone())
    }
}

impl From<SignedTombstone> for PlcOp {
    fn from(t: SignedTombstone) -> PlcOp {
        PlcOp::Tombstone(t)
    }
}

impl From<&SignedTombstone> for PlcOp {
    fn from(t: &SignedTombstone) -> PlcOp {
        PlcOp::Tombstone(t.clone())
    }
}

impl From<&PlcOp> for PlcOp {
    fn from(op: &PlcOp) -> PlcOp {
        op.clone()
    }
}

impl PlcOp {
    /// Parse a `plc_operation` or a `plc_tombstone`; a legacy `create` is
    /// `Unsupported`.
    pub fn from_json(v: &Value) -> Result<PlcOp, PlcError> {
        match v.get("type").and_then(Value::as_str) {
            Some(TOMBSTONE_TYPE) => Ok(PlcOp::Tombstone(SignedTombstone::from_json(v)?)),
            _ => Ok(PlcOp::Operation(SignedOp::from_json(v)?)),
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            PlcOp::Operation(op) => op.to_json(),
            PlcOp::Tombstone(t) => t.to_json(),
        }
    }

    pub fn to_cbor(&self) -> Result<Vec<u8>, EncodeError> {
        match self {
            PlcOp::Operation(op) => op.to_cbor(),
            PlcOp::Tombstone(t) => t.to_cbor(),
        }
    }

    pub fn cid(&self) -> Result<Cid, EncodeError> {
        Ok(cid_for_cbor(&self.to_cbor()?))
    }

    /// The previous operation's CID as text; `None` for a genesis.
    pub fn prev(&self) -> Option<&str> {
        match self {
            PlcOp::Operation(op) => op.op.prev.as_deref(),
            PlcOp::Tombstone(t) => Some(&t.prev),
        }
    }

    /// The `plc_operation`, if this is one.
    pub fn operation(&self) -> Option<&SignedOp> {
        match self {
            PlcOp::Operation(op) => Some(op),
            PlcOp::Tombstone(_) => None,
        }
    }

    pub fn is_tombstone(&self) -> bool {
        matches!(self, PlcOp::Tombstone(_))
    }

    /// Verify against the rotation keys of the state it extends ([`verify_op`] or
    /// [`verify_tombstone`]); the index of the signer.
    pub fn verify(&self, prev_rotation_keys: &[String]) -> Result<usize, PlcError> {
        match self {
            PlcOp::Operation(op) => verify_op(op, prev_rotation_keys),
            PlcOp::Tombstone(t) => verify_tombstone(t, prev_rotation_keys),
        }
    }

    /// The signer's index in `allowed`, without checking the op's own keys.
    fn signer_index(&self, allowed: &[String]) -> Result<usize, PlcError> {
        match self {
            PlcOp::Operation(op) => signer_index(op, allowed),
            PlcOp::Tombstone(t) => verify_tombstone(t, allowed),
        }
    }
}

/// Sign through `sign_checked`, so the signature is verified before it is used.
pub fn sign_op(op: UnsignedOp, signer: &dyn Signer) -> Result<SignedOp, PlcError> {
    let sig = sign_checked(signer, &op.unsigned_bytes()?)?;
    Ok(SignedOp {
        op,
        sig: sig.to_vec(),
    })
}

/// Check the op's own rotation keys: 1 to 5, distinct, each a P-256 or K-256 did:key.
fn check_keys(op: &UnsignedOp) -> Result<(), PlcError> {
    let n = op.rotation_keys.len();
    if n == 0 || n > MAX_ROTATION_KEYS {
        return Err(PlcError::RotationKeyCount(n));
    }
    for (i, k) in op.rotation_keys.iter().enumerate() {
        PublicKey::from_did_key(k).map_err(|_| PlcError::BadKey(k.clone()))?;
        if op.rotation_keys[..i].contains(k) {
            return Err(PlcError::DuplicateKey(k.clone()));
        }
    }
    Ok(())
}

/// Index of the first of `allowed` whose signature this is, checking the signature is
/// low-S. Keys in `allowed` that do not parse are skipped.
fn signer_index(op: &SignedOp, allowed: &[String]) -> Result<usize, PlcError> {
    signer_index_of(&op.op.unsigned_bytes()?, &op.sig, allowed)
}

/// [`signer_index`] over the signed bytes and the signature.
fn signer_index_of(bytes: &[u8], sig: &[u8], allowed: &[String]) -> Result<usize, PlcError> {
    for (i, k) in allowed.iter().enumerate() {
        let Ok(key) = PublicKey::from_did_key(k) else {
            continue;
        };
        match key.verify(bytes, sig) {
            Ok(()) => return Ok(i),
            Err(CryptoError::HighS) => return Err(PlcError::HighS),
            Err(_) => {}
        }
    }
    Err(PlcError::BadSignature)
}

/// Verify `op` against the rotation keys of the state it extends. Returns the index of
/// the signer in `prev_rotation_keys`. The *new* op's keys must be 1 to 5, distinct and
/// valid did:keys; the signature must be low-S.
pub fn verify_op(op: &SignedOp, prev_rotation_keys: &[String]) -> Result<usize, PlcError> {
    check_keys(&op.op)?;
    signer_index(op, prev_rotation_keys)
}

/// `did:plc:` + the first 24 characters of base32-lower(SHA-256(DAG-CBOR of the signed
/// genesis)). The genesis must verify against its own rotation keys.
pub fn did_for_genesis(op: &SignedOp) -> Result<String, PlcError> {
    if op.op.prev.is_some() {
        return Err(PlcError::NotGenesis);
    }
    verify_op(op, &op.op.rotation_keys)?;
    let hash = Sha256::digest(op.to_cbor()?);
    let mut b32 = base32_lower(&hash);
    b32.truncate(24);
    Ok(format!("did:plc:{b32}"))
}

/// base32-lower (RFC 4648 alphabet) of the whole 5-bit groups of `bytes`; the did only
/// uses the first 24 characters, so a trailing partial group is never needed.
fn base32_lower(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &b in bytes {
        // The low byte of `acc << 8` is zero, so `|` here equals `^` or `+` (an
        // equivalent mutant, mut14 477:26).
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    out
}

/// One entry of `/{did}/log/audit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub op: PlcOp,
    pub cid: Cid,
    pub nullified: bool,
    /// Unix microseconds (the directory keeps milliseconds).
    pub created_at: u64,
}

impl AuditEntry {
    /// Parse one entry for `did`; its `cid` must be the operation's.
    pub fn from_json(did: &str, v: &Value) -> Result<AuditEntry, PlcError> {
        let got = v.get("did").and_then(Value::as_str).unwrap_or_default();
        if got != did {
            return Err(PlcError::WrongDid {
                expected: did.to_string(),
                got: got.to_string(),
            });
        }
        let op = PlcOp::from_json(
            v.get("operation")
                .ok_or_else(|| PlcError::Malformed("no operation".into()))?,
        )?;
        let claimed = v.get("cid").and_then(Value::as_str).unwrap_or_default();
        let actual = op.cid()?;
        if claimed != actual.to_string() {
            return Err(PlcError::CidMismatch {
                claimed: claimed.to_string(),
                actual: actual.to_string(),
            });
        }
        let nullified = v
            .get("nullified")
            .and_then(Value::as_bool)
            .ok_or_else(|| PlcError::Malformed("nullified".into()))?;
        let created_at = parse_rfc3339_micros(
            v.get("createdAt")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )?;
        Ok(AuditEntry {
            op,
            cid: actual,
            nullified,
            created_at,
        })
    }

    pub fn to_json(&self, did: &str) -> Value {
        serde_json::json!({
            "did": did,
            "operation": self.op.to_json(),
            "cid": self.cid.to_string(),
            "nullified": self.nullified,
            "createdAt": format_rfc3339_millis(self.created_at),
        })
    }
}

/// Parse a whole `/log/audit` response for `did`. A nullified entry whose operation
/// pdsswarm does not parse (a legacy `create`) is skipped: nullified, it changes no
/// state, and refusing the log for it would lock the DID's owner out of every identity
/// command after overriding it. Tombstones parse, nullified or not.
pub fn parse_audit_log(did: &str, v: &Value) -> Result<Vec<AuditEntry>, PlcError> {
    let mut out = Vec::new();
    for e in v
        .as_array()
        .ok_or_else(|| PlcError::Malformed("audit log is not an array".into()))?
    {
        let nullified = e.get("nullified").and_then(Value::as_bool) == Some(true);
        match AuditEntry::from_json(did, e) {
            Ok(entry) => out.push(entry),
            Err(PlcError::Unsupported(_)) if nullified => {}
            Err(err) => return Err(err),
        }
    }
    Ok(out)
}

/// The DID's current state: the last non-nullified operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlcState {
    pub did: String,
    pub rotation_keys: Vec<String>,
    pub verification_methods: BTreeMap<String, String>,
    pub also_known_as: Vec<String>,
    pub services: BTreeMap<String, PlcService>,
    pub head: Cid,
    pub head_created_at: u64,
}

impl PlcState {
    /// The state after `e`, which extends `before`. A tombstone ends the log: nothing
    /// reads a state past it (an op after it is refused, and [`log_status`] reports the
    /// state it ended), so it keeps `before` as it is.
    fn after(did: &str, e: &AuditEntry, before: Option<&PlcState>) -> Result<PlcState, PlcError> {
        Ok(match &e.op {
            PlcOp::Operation(op) => PlcState {
                did: did.to_string(),
                rotation_keys: op.op.rotation_keys.clone(),
                verification_methods: op.op.verification_methods.clone(),
                also_known_as: op.op.also_known_as.clone(),
                services: op.op.services.clone(),
                head: e.cid,
                head_created_at: e.created_at,
            },
            PlcOp::Tombstone(_) => before.ok_or(PlcError::TombstoneGenesis)?.clone(),
        })
    }
}

/// A DID whose head is a tombstone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TombstoneState {
    pub did: String,
    pub cid: Cid,
    pub created_at: u64,
    /// The signer's index in `prior.rotation_keys`: 0 is final, since no key outranks
    /// it; any other can still be nullified by a higher key within 72 h.
    pub signer: usize,
    /// The state the tombstone ended.
    pub prior: PlcState,
}

/// What a valid audit log says of the DID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DidStatus {
    Active(PlcState),
    Tombstoned(TombstoneState),
}

impl DidStatus {
    /// The head operation's CID.
    pub fn head(&self) -> Cid {
        match self {
            DidStatus::Active(s) => s.head,
            DidStatus::Tombstoned(t) => t.cid,
        }
    }
}

/// The non-nullified entries, each with the state after it, checked from the genesis:
/// the genesis derives `did`, each op's `prev` is the one before, each is signed by a
/// rotation key of the state it extends, CIDs match and timestamps strictly increase.
/// Nullified entries are skipped (judging them is the watchtower's job).
fn replay<'a>(
    did: &str,
    log: &'a [AuditEntry],
) -> Result<Vec<(&'a AuditEntry, PlcState)>, PlcError> {
    let mut out: Vec<(&AuditEntry, PlcState)> = Vec::new();
    for e in log.iter().filter(|e| !e.nullified) {
        let actual = e.op.cid()?;
        if actual != e.cid {
            return Err(PlcError::CidMismatch {
                claimed: e.cid.to_string(),
                actual: actual.to_string(),
            });
        }
        match out.last() {
            None => {
                let genesis = e.op.operation().ok_or(PlcError::TombstoneGenesis)?;
                let got = did_for_genesis(genesis)?;
                if got != did {
                    return Err(PlcError::WrongDid {
                        expected: did.to_string(),
                        got,
                    });
                }
            }
            Some((last, prev)) => {
                if last.op.is_tombstone() {
                    return Err(PlcError::AfterTombstone);
                }
                let expected = prev.head.to_string();
                if e.op.prev() != Some(&*expected) {
                    return Err(PlcError::PrevMismatch {
                        expected,
                        got: e.op.prev().map(str::to_string),
                    });
                }
                if e.created_at <= prev.head_created_at {
                    return Err(PlcError::TimeNotIncreasing);
                }
                e.op.verify(&prev.rotation_keys)?;
            }
        }
        let state = PlcState::after(did, e, out.last().map(|(_, s)| s))?;
        out.push((e, state));
    }
    Ok(out)
}

/// Validate an audit log (see [`replay`]) and say whether the DID is active or
/// tombstoned.
pub fn log_status(did: &str, log: &[AuditEntry]) -> Result<DidStatus, PlcError> {
    let mut states = replay(did, log)?;
    let (last, state) = states.pop().ok_or(PlcError::EmptyLog)?;
    if !last.op.is_tombstone() {
        return Ok(DidStatus::Active(state));
    }
    let (_, prior) = states.pop().ok_or(PlcError::TombstoneGenesis)?;
    let signer = last.op.verify(&prior.rotation_keys)?;
    Ok(DidStatus::Tombstoned(TombstoneState {
        did: did.to_string(),
        cid: last.cid,
        created_at: last.created_at,
        signer,
        prior,
    }))
}

/// Validate an audit log (see [`replay`]) and return the current state. A tombstoned
/// DID has none: [`PlcError::Tombstoned`].
pub fn validate_log(did: &str, log: &[AuditEntry]) -> Result<PlcState, PlcError> {
    match log_status(did, log)? {
        DidStatus::Active(s) => Ok(s),
        DidStatus::Tombstoned(t) => Err(PlcError::Tombstoned(t.cid.to_string())),
    }
}

/// The directory's rule for a new operation on an existing log (did-method-plc
/// `assureValidNextOp`): `prev` must be a non-nullified op in the log. If it is the
/// head, the op must be signed by one of the head's rotation keys. If not, the ops after
/// `prev` would be nullified: the op must be signed by a key ranked strictly above the
/// signer of the *first* of them (ranks from the rotation keys of `prev`'s state), and
/// that first op must be at most 72 h old at `now`. Returns the CIDs it would nullify.
/// Also checks a `plc_operation`'s own keys (1 to 5, distinct, valid). `prev` must not
/// be a tombstone (did-method-plc refuses any op after one); a tombstone among the ops
/// after `prev` is nullified like any other.
pub fn may_override(log: &[AuditEntry], op: &PlcOp, now: u64) -> Result<Vec<Cid>, PlcError> {
    if let PlcOp::Operation(o) = op {
        check_keys(&o.op)?;
    }
    let genesis = log
        .iter()
        .find(|e| !e.nullified)
        .ok_or(PlcError::EmptyLog)?;
    let did = did_for_genesis(genesis.op.operation().ok_or(PlcError::TombstoneGenesis)?)?;
    let states = replay(&did, log)?;
    let prev = op.prev().ok_or(PlcError::UnknownPrev)?;
    let at = states
        .iter()
        .position(|(e, _)| e.cid.to_string() == prev)
        .ok_or(PlcError::UnknownPrev)?;
    if states[at].0.op.is_tombstone() {
        return Err(PlcError::AfterTombstone);
    }
    let keys = &states[at].1.rotation_keys;
    let later = &states[at + 1..];
    let Some((first, _)) = later.first() else {
        op.signer_index(keys)?;
        return Ok(Vec::new());
    };
    let disputed = first.op.signer_index(keys)?;
    op.signer_index(&keys[..disputed]).map_err(|e| match e {
        PlcError::BadSignature => PlcError::NotOutranking,
        other => other,
    })?;
    if now.saturating_sub(first.created_at) > OVERRIDE_WINDOW {
        return Err(PlcError::LateOverride);
    }
    Ok(later.iter().map(|(e, _)| e.cid).collect())
}

/// Until when some operation in the log can still be nullified, unix micros (inclusive,
/// as [`may_override`] judges the window): the latest `createdAt + OVERRIDE_WINDOW` of
/// a non-nullified operation whose signer was not `rotationKeys[0]` of the state it
/// extended (a phrase recovery, say). Overriding it nullifies everything after it too.
/// `None` when every operation was signed by the first rotation key of the state it
/// extended.
pub fn nullifiable_until(did: &str, log: &[AuditEntry]) -> Result<Option<u64>, PlcError> {
    let states = replay(did, log)?;
    let mut until = None;
    for pair in states.windows(2) {
        let (before, (e, _)) = (&pair[0].1, &pair[1]);
        if e.op.verify(&before.rotation_keys)? > 0 {
            until = until.max(Some(e.created_at + OVERRIDE_WINDOW));
        }
    }
    Ok(until)
}

/// A next operation that keeps everything and extends the head.
pub fn update_from(state: &PlcState) -> UnsignedOp {
    UnsignedOp {
        rotation_keys: state.rotation_keys.clone(),
        verification_methods: state.verification_methods.clone(),
        also_known_as: state.also_known_as.clone(),
        services: state.services.clone(),
        prev: Some(state.head.to_string()),
    }
}

/// Parse `YYYY-MM-DDTHH:MM:SS[.fff…]Z` (UTC, as the directory writes it) to unix micros.
pub fn parse_rfc3339_micros(s: &str) -> Result<u64, PlcError> {
    let bad = || PlcError::BadTime(s.to_string());
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' {
        return Err(bad());
    }
    if b[16] != b':' || *b.last().ok_or_else(bad)? != b'Z' {
        return Err(bad());
    }
    let num = |r: std::ops::Range<usize>| -> Result<u64, PlcError> {
        let t = s.get(r).ok_or_else(bad)?;
        if !t.bytes().all(|c| c.is_ascii_digit()) {
            return Err(bad());
        }
        t.parse().map_err(|_| bad())
    };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, se) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let frac = &s[19..s.len() - 1];
    let micros = match frac.strip_prefix('.') {
        None if frac.is_empty() => 0,
        Some(f) if !f.is_empty() && f.bytes().all(|c| c.is_ascii_digit()) => {
            let mut digits: String = f.chars().take(6).collect();
            while digits.len() < 6 {
                digits.push('0');
            }
            digits.parse::<u64>().map_err(|_| bad())?
        }
        _ => return Err(bad()),
    };
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || h > 23
        || mi > 59
        || se > 60
    {
        return Err(bad());
    }
    let days = days_from_civil(y as i64, mo as i64, d as i64);
    let secs = days as u64 * 86_400 + h * 3600 + mi * 60 + se;
    Ok(secs * 1_000_000 + micros)
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`, the directory's form.
pub fn format_rfc3339_millis(micros: u64) -> String {
    let secs = micros / 1_000_000;
    let millis = (micros / 1_000) % 1_000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

// Howard Hinnant's civil-date algorithms.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

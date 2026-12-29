//! DAG-CBOR encoding, CIDs, and the ATproto JSON → IPLD mapping.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use ipld_core::cid::multihash::Multihash;
use ipld_core::cid::Cid;
use ipld_core::ipld::Ipld;
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Multicodec for DAG-CBOR.
pub const DAG_CBOR: u64 = 0x71;
/// Multicodec for raw bytes (blobs).
pub const RAW: u64 = 0x55;
/// Multihash code for SHA2-256.
pub const SHA2_256: u64 = 0x12;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EncodeError {
    #[error("dag-cbor: {0}")]
    Cbor(String),
    #[error("floats are not allowed in the atproto data model")]
    Float,
    #[error("bad $link: {0}")]
    BadLink(String),
    #[error("bad $bytes: {0}")]
    BadBytes(String),
}

pub fn to_dag_cbor<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, EncodeError> {
    serde_ipld_dagcbor::to_vec(v).map_err(|e| EncodeError::Cbor(e.to_string()))
}

pub fn from_dag_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, EncodeError> {
    serde_ipld_dagcbor::from_slice(bytes).map_err(|e| EncodeError::Cbor(e.to_string()))
}

/// The SHA2-256 multihash of `bytes`.
pub fn sha256_multihash(bytes: &[u8]) -> Multihash<64> {
    Multihash::wrap(SHA2_256, &Sha256::digest(bytes)).expect("32-byte digest fits")
}

/// CIDv1, codec dag-cbor, sha2-256.
pub fn cid_for_cbor(bytes: &[u8]) -> Cid {
    Cid::new_v1(DAG_CBOR, sha256_multihash(bytes))
}

/// CIDv1, codec raw, sha2-256: a blob's CID.
pub fn cid_for_raw(bytes: &[u8]) -> Cid {
    Cid::new_v1(RAW, sha256_multihash(bytes))
}

/// Whether `cid` is a sha2-256 CID of exactly `bytes` (any codec).
pub fn cid_matches(cid: &Cid, bytes: &[u8]) -> bool {
    cid.hash().code() == SHA2_256 && cid.hash().digest() == &Sha256::digest(bytes)[..]
}

/// Map ATproto JSON to IPLD: `{"$link": cid}` becomes a link, `{"$bytes": b64}` becomes
/// bytes (standard base64, no padding). Floats are rejected.
pub fn atjson_to_ipld(v: &serde_json::Value) -> Result<Ipld, EncodeError> {
    use serde_json::Value;
    Ok(match v {
        Value::Null => Ipld::Null,
        Value::Bool(b) => Ipld::Bool(*b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => Ipld::Integer(i.into()),
            None => match n.as_u64() {
                Some(u) => Ipld::Integer(u.into()),
                None => return Err(EncodeError::Float),
            },
        },
        Value::String(s) => Ipld::String(s.clone()),
        Value::Array(a) => Ipld::List(a.iter().map(atjson_to_ipld).collect::<Result<_, _>>()?),
        Value::Object(o) => {
            if o.len() == 1 {
                if let Some(Value::String(s)) = o.get("$link") {
                    let cid = Cid::try_from(s.as_str())
                        .map_err(|e| EncodeError::BadLink(e.to_string()))?;
                    return Ok(Ipld::Link(cid));
                }
                if let Some(Value::String(s)) = o.get("$bytes") {
                    let b = STANDARD_NO_PAD
                        .decode(s)
                        .map_err(|e| EncodeError::BadBytes(e.to_string()))?;
                    return Ok(Ipld::Bytes(b));
                }
            }
            let mut m = BTreeMap::new();
            for (k, v) in o {
                m.insert(k.clone(), atjson_to_ipld(v)?);
            }
            Ipld::Map(m)
        }
    })
}

/// The inverse of [`atjson_to_ipld`]: links become `{"$link": cid}`, bytes become
/// `{"$bytes": b64}` (standard base64, no padding). Floats, and integers outside the
/// range JSON numbers carry exactly here (i64 or u64), are rejected.
pub fn ipld_to_atjson(v: &Ipld) -> Result<serde_json::Value, EncodeError> {
    use serde_json::{json, Map, Value};
    Ok(match v {
        Ipld::Null => Value::Null,
        Ipld::Bool(b) => Value::Bool(*b),
        Ipld::Integer(i) => match (i64::try_from(*i), u64::try_from(*i)) {
            (Ok(n), _) => json!(n),
            (_, Ok(n)) => json!(n),
            _ => return Err(EncodeError::Cbor(format!("integer {i} out of range"))),
        },
        Ipld::Float(_) => return Err(EncodeError::Float),
        Ipld::String(s) => Value::String(s.clone()),
        Ipld::Bytes(b) => json!({ "$bytes": STANDARD_NO_PAD.encode(b) }),
        Ipld::List(l) => Value::Array(l.iter().map(ipld_to_atjson).collect::<Result<_, _>>()?),
        Ipld::Map(m) => {
            let mut o = Map::new();
            for (k, v) in m {
                o.insert(k.clone(), ipld_to_atjson(v)?);
            }
            Value::Object(o)
        }
        Ipld::Link(c) => json!({ "$link": c.to_string() }),
    })
}

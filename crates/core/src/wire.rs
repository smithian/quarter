//! DAG-JSON-style JSON for signed core types (leases, releases, device lists, commit
//! events), shared by the runtime and the device.
//!
//! A value goes through its DAG-CBOR form, so bytes become `{"$bytes": b64}` and links
//! `{"$link": cid}`, exactly as ATproto JSON writes them. Decoding takes the inverse
//! path, so a signature over the DAG-CBOR body survives the round trip.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::dagcbor::{atjson_to_ipld, from_dag_cbor, ipld_to_atjson, to_dag_cbor, EncodeError};
use crate::{Cid, Ipld};

pub fn to_json<T: Serialize>(v: &T) -> Result<Value, EncodeError> {
    let ipld: Ipld = from_dag_cbor(&to_dag_cbor(v)?)?;
    ipld_to_atjson(&ipld)
}

pub fn from_json<T: DeserializeOwned>(v: &Value) -> Result<T, EncodeError> {
    from_dag_cbor(&to_dag_cbor(&atjson_to_ipld(v)?)?)
}

/// `#[serde(with = "ipld_bytes")]`: an IPLD value as its DAG-CBOR bytes, for storing
/// record values in formats (JSON) that cannot carry links and bytes faithfully.
pub mod ipld_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(v: &Ipld, s: S) -> Result<S::Ok, S::Error> {
        let bytes = to_dag_cbor(v).map_err(serde::ser::Error::custom)?;
        serde_bytes::serialize(&bytes, s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Ipld, D::Error> {
        let bytes: serde_bytes::ByteBuf = serde_bytes::deserialize(d)?;
        from_dag_cbor(&bytes).map_err(serde::de::Error::custom)
    }
}

/// `#[serde(with = "cid_string")]`: a CID as its string form.
pub mod cid_string {
    use super::*;

    pub fn serialize<S: Serializer>(c: &Cid, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(c)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Cid, D::Error> {
        let s = String::deserialize(d)?;
        Cid::try_from(s.as_str()).map_err(serde::de::Error::custom)
    }
}

/// `#[serde(with = "opt_cid_string")]`: an optional CID as its string form or null.
pub mod opt_cid_string {
    use super::*;

    pub fn serialize<S: Serializer>(c: &Option<Cid>, s: S) -> Result<S::Ok, S::Error> {
        match c {
            Some(c) => s.collect_str(c),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Cid>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| Cid::try_from(s.as_str()).map_err(serde::de::Error::custom))
            .transpose()
    }
}

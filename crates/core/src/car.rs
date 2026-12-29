//! CARv1: a DAG-CBOR header `{version: 1, roots}`, then varint-length-prefixed
//! `cid ‖ bytes` sections. Reading checks every block's hash.

use ipld_core::cid::Cid;
use serde::{Deserialize, Serialize};

use crate::dagcbor::{cid_matches, from_dag_cbor, to_dag_cbor};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CarError {
    #[error("CAR is truncated")]
    Truncated,
    #[error("bad varint")]
    BadVarint,
    #[error("bad CAR header: {0}")]
    BadHeader(String),
    #[error("unsupported CAR version {0}")]
    UnsupportedVersion(u64),
    #[error("bad CID in CAR section")]
    BadCid,
    #[error("block does not hash to {0}")]
    HashMismatch(Cid),
}

/// A block: its CID and its bytes.
pub type Block = (Cid, Vec<u8>);

#[derive(Serialize, Deserialize)]
struct Header {
    version: u64,
    roots: Vec<Cid>,
}

fn put_varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// Reads an unsigned LEB128 varint (at most 9 bytes, minimally encoded, as the
/// multiformats unsigned-varint spec requires), advancing `buf`.
fn take_varint(buf: &mut &[u8]) -> Result<u64, CarError> {
    let mut n: u64 = 0;
    for i in 0..9 {
        let (&b, rest) = buf.split_first().ok_or(CarError::Truncated)?;
        *buf = rest;
        n |= u64::from(b & 0x7f) << (7 * i);
        if b < 0x80 {
            // A last byte of 0 after the first adds nothing: an overlong encoding.
            if b == 0 && i > 0 {
                return Err(CarError::BadVarint);
            }
            return Ok(n);
        }
    }
    Err(CarError::BadVarint)
}

/// Takes a varint length and that many bytes, advancing `buf`.
fn take_section<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], CarError> {
    let len = take_varint(buf)?;
    if len > buf.len() as u64 {
        return Err(CarError::Truncated);
    }
    let (section, rest) = buf.split_at(len as usize);
    *buf = rest;
    Ok(section)
}

pub fn write_car(roots: &[Cid], blocks: impl IntoIterator<Item = Block>) -> Vec<u8> {
    let header = to_dag_cbor(&Header {
        version: 1,
        roots: roots.to_vec(),
    })
    .expect("a CAR header always encodes");
    let mut out = Vec::new();
    put_varint(&mut out, header.len() as u64);
    out.extend(header);
    for (cid, bytes) in blocks {
        let c = cid.to_bytes();
        put_varint(&mut out, (c.len() + bytes.len()) as u64);
        out.extend(c);
        out.extend(bytes);
    }
    out
}

pub fn read_car(bytes: &[u8]) -> Result<(Vec<Cid>, Vec<Block>), CarError> {
    let mut buf = bytes;
    let header: Header =
        from_dag_cbor(take_section(&mut buf)?).map_err(|e| CarError::BadHeader(e.to_string()))?;
    if header.version != 1 {
        return Err(CarError::UnsupportedVersion(header.version));
    }
    let mut blocks = Vec::new();
    while !buf.is_empty() {
        let mut section = take_section(&mut buf)?;
        let cid = Cid::read_bytes(&mut section).map_err(|_| CarError::BadCid)?;
        if !cid_matches(&cid, section) {
            return Err(CarError::HashMismatch(cid));
        }
        blocks.push((cid, section.to_vec()));
    }
    Ok((header.roots, blocks))
}

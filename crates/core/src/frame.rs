//! Decoding `com.atproto.sync.subscribeRepos` frames, for anything that follows a
//! firehose (the device's replica follower; the runtime's tests).
//!
//! A frame is a DAG-CBOR header (`{op: 1, t}`, or `{op: -1}` for an error) followed by
//! a DAG-CBOR body.

use serde::Deserialize;

use crate::dagcbor::EncodeError;
use crate::sync::{CommitEvent, RepoOp};
use crate::tid::Tid;
use crate::{Cid, Ipld};

/// A frame header: `op` 1 for a message (`t` names its type), -1 for an error.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct FrameHeader {
    pub op: i64,
    #[serde(default)]
    pub t: Option<String>,
}

/// A decoded frame.
#[derive(Clone, Debug, PartialEq)]
pub enum Frame {
    /// `#commit`, carried as the [`CommitEvent`] that `verify_and_apply` takes.
    Commit {
        seq: u64,
        repo: String,
        event: Box<CommitEvent>,
        time: String,
    },
    /// `#sync`: a CAR holding the signed commit at `rev`.
    Sync {
        seq: u64,
        did: String,
        blocks: Vec<u8>,
        rev: Tid,
        time: String,
    },
    Identity {
        seq: u64,
        did: String,
        handle: Option<String>,
        time: String,
    },
    Account {
        seq: u64,
        did: String,
        active: bool,
        status: Option<String>,
        time: String,
    },
    /// `#info`, e.g. `OutdatedCursor`.
    Info {
        name: String,
        message: Option<String>,
    },
    /// An error frame (`op: -1`), e.g. `FutureCursor`; the stream ends after it.
    Error {
        error: String,
        message: Option<String>,
    },
    /// A message type this decoder does not know.
    Unknown { t: Option<String> },
}

/// Split a frame into its header and body.
pub fn decode_frame(bytes: &[u8]) -> Result<(Ipld, Ipld), EncodeError> {
    let mut reader = std::io::Cursor::new(bytes);
    let header: Ipld = serde_ipld_dagcbor::de::from_reader_once(&mut reader)
        .map_err(|e| EncodeError::Cbor(e.to_string()))?;
    let rest = &bytes[reader.position() as usize..];
    let body: Ipld =
        serde_ipld_dagcbor::from_slice(rest).map_err(|e| EncodeError::Cbor(e.to_string()))?;
    Ok((header, body))
}

/// The header, and the bytes of the body after it.
fn split(bytes: &[u8]) -> Result<(FrameHeader, &[u8]), EncodeError> {
    let mut reader = std::io::Cursor::new(bytes);
    let header: FrameHeader = serde_ipld_dagcbor::de::from_reader_once(&mut reader)
        .map_err(|e| EncodeError::Cbor(e.to_string()))?;
    Ok((header, &bytes[reader.position() as usize..]))
}

fn body<T: serde::de::DeserializeOwned>(rest: &[u8]) -> Result<T, EncodeError> {
    serde_ipld_dagcbor::from_slice(rest).map_err(|e| EncodeError::Cbor(e.to_string()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommitBody {
    seq: u64,
    repo: String,
    commit: Cid,
    rev: Tid,
    since: Option<Tid>,
    #[serde(with = "serde_bytes")]
    blocks: Vec<u8>,
    ops: Vec<RepoOp>,
    #[serde(default)]
    prev_data: Option<Cid>,
    time: String,
}

#[derive(Deserialize)]
struct SyncBody {
    seq: u64,
    did: String,
    #[serde(with = "serde_bytes")]
    blocks: Vec<u8>,
    rev: Tid,
    time: String,
}

#[derive(Deserialize)]
struct IdentityBody {
    seq: u64,
    did: String,
    #[serde(default)]
    handle: Option<String>,
    time: String,
}

#[derive(Deserialize)]
struct AccountBody {
    seq: u64,
    did: String,
    active: bool,
    #[serde(default)]
    status: Option<String>,
    time: String,
}

#[derive(Deserialize)]
struct InfoBody {
    name: String,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
    #[serde(default)]
    message: Option<String>,
}

impl Frame {
    pub fn decode(bytes: &[u8]) -> Result<Frame, EncodeError> {
        let (h, rest) = split(bytes)?;
        if h.op == -1 {
            let b: ErrorBody = body(rest)?;
            return Ok(Frame::Error {
                error: b.error,
                message: b.message,
            });
        }
        if h.op != 1 {
            return Err(EncodeError::Cbor(format!("unknown frame op {}", h.op)));
        }
        Ok(match h.t.as_deref() {
            Some("#commit") => {
                let b: CommitBody = body(rest)?;
                Frame::Commit {
                    seq: b.seq,
                    repo: b.repo,
                    event: Box::new(CommitEvent {
                        commit: b.commit,
                        rev: b.rev,
                        since: b.since,
                        prev_data: b.prev_data,
                        blocks: b.blocks,
                        ops: b.ops,
                    }),
                    time: b.time,
                }
            }
            Some("#sync") => {
                let b: SyncBody = body(rest)?;
                Frame::Sync {
                    seq: b.seq,
                    did: b.did,
                    blocks: b.blocks,
                    rev: b.rev,
                    time: b.time,
                }
            }
            Some("#identity") => {
                let b: IdentityBody = body(rest)?;
                Frame::Identity {
                    seq: b.seq,
                    did: b.did,
                    handle: b.handle,
                    time: b.time,
                }
            }
            Some("#account") => {
                let b: AccountBody = body(rest)?;
                Frame::Account {
                    seq: b.seq,
                    did: b.did,
                    active: b.active,
                    status: b.status,
                    time: b.time,
                }
            }
            Some("#info") => {
                let b: InfoBody = body(rest)?;
                Frame::Info {
                    name: b.name,
                    message: b.message,
                }
            }
            _ => Frame::Unknown { t: h.t },
        })
    }

    /// The event's seq, for the frames that carry one.
    pub fn seq(&self) -> Option<u64> {
        match self {
            Frame::Commit { seq, .. }
            | Frame::Sync { seq, .. }
            | Frame::Identity { seq, .. }
            | Frame::Account { seq, .. } => Some(*seq),
            _ => None,
        }
    }
}

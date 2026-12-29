//! `com.atproto.sync.subscribeRepos`: the firehose.
//!
//! Every frame is a DAG-CBOR header (`{op: 1, t}`, or `{op: -1}` for an error) followed
//! by a DAG-CBOR body. Frames are built from log entries; the internal hydrate entry is
//! never sent.
//!
//! The cursor is exclusive (`seq > cursor`), as in the reference. A subscriber with a
//! cursor gets the log from the bucket, then live events; it subscribes to the
//! broadcast *before* reading the log and drops live events at or below the last seq
//! replayed, so there is no gap and no duplicate. `cursor = 0` replays from the oldest
//! retained entry and is never told `OutdatedCursor` (design review N2).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{Extensions, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use pdsswarm_core::dagcbor::to_dag_cbor;
use pdsswarm_core::sync::RepoOp;
use pdsswarm_core::tid::Tid;
use pdsswarm_core::Cid;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::error::{RecvError, TryRecvError};

use crate::bucket::{LogEntry, LogEntryKind};
use crate::AppState;

#[derive(Serialize)]
struct Header<'a> {
    op: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    t: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CommitBody<'a> {
    seq: u64,
    rebase: bool,
    too_big: bool,
    repo: &'a str,
    commit: Cid,
    rev: Tid,
    since: Option<Tid>,
    #[serde(with = "serde_bytes")]
    blocks: &'a [u8],
    ops: &'a [RepoOp],
    /// Deprecated in the lexicon; always empty.
    blobs: Vec<Cid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prev_data: Option<Cid>,
    time: &'a str,
}

#[derive(Serialize)]
struct SyncBody<'a> {
    seq: u64,
    did: &'a str,
    #[serde(with = "serde_bytes")]
    blocks: &'a [u8],
    rev: Tid,
    time: &'a str,
}

#[derive(Serialize)]
struct IdentityBody<'a> {
    seq: u64,
    did: &'a str,
    time: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<&'a str>,
}

#[derive(Serialize)]
struct AccountBody<'a> {
    seq: u64,
    did: &'a str,
    time: &'a str,
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'a str>,
}

#[derive(Serialize)]
struct Named<'a> {
    #[serde(rename = "error", skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
}

fn frame<B: Serialize>(t: Option<&str>, op: i64, body: &B) -> Vec<u8> {
    let mut out = to_dag_cbor(&Header { op, t }).expect("header encodes");
    out.extend(to_dag_cbor(body).expect("frame body encodes"));
    out
}

/// The frame for a log entry; `None` for the internal hydrate entry.
pub fn entry_frame(e: &LogEntry) -> Option<Vec<u8>> {
    let (seq, time) = (e.seq, e.time.as_str());
    Some(match &e.kind {
        LogEntryKind::Commit { did, event, .. } => frame(
            Some("#commit"),
            1,
            &CommitBody {
                seq,
                rebase: false,
                too_big: false,
                repo: did,
                commit: event.commit,
                rev: event.rev,
                since: event.since,
                blocks: &event.blocks,
                ops: &event.ops,
                blobs: Vec::new(),
                prev_data: event.prev_data,
                time,
            },
        ),
        LogEntryKind::Sync { did, blocks, rev } => frame(
            Some("#sync"),
            1,
            &SyncBody {
                seq,
                did,
                blocks,
                rev: *rev,
                time,
            },
        ),
        LogEntryKind::Identity { did, handle } => frame(
            Some("#identity"),
            1,
            &IdentityBody {
                seq,
                did,
                time,
                handle: handle.as_deref(),
            },
        ),
        LogEntryKind::Account {
            did,
            active,
            status,
        } => frame(
            Some("#account"),
            1,
            &AccountBody {
                seq,
                did,
                time,
                active: *active,
                status: status.as_deref(),
            },
        ),
        LogEntryKind::Hydrate { .. } | LogEntryKind::Closed { .. } => return None,
    })
}

pub fn error_frame(error: &str, message: &str) -> Vec<u8> {
    frame(
        None,
        -1,
        &Named {
            error: Some(error),
            name: None,
            message: Some(message),
        },
    )
}

pub fn info_frame(name: &str, message: &str) -> Vec<u8> {
    frame(
        Some("#info"),
        1,
        &Named {
            error: None,
            name: Some(name),
            message: Some(message),
        },
    )
}

/// Frame decoding lives in core, shared with the device's follower.
pub use pdsswarm_core::frame::decode_frame;

/// HIGH-4: how many log entries a backfill reads before it sends them.
pub const BACKFILL_BATCH: usize = 32;

#[derive(Deserialize)]
pub struct SubscribeParams {
    cursor: Option<u64>,
}

/// A1-R1: firehose subscribers per client address, capped at
/// [`MAX_FIREHOSE_SUBSCRIBERS_PER_IP`](crate::config::MAX_FIREHOSE_SUBSCRIBERS_PER_IP).
#[derive(Debug, Default)]
pub struct SubscriberSlots {
    per_ip: Mutex<HashMap<IpAddr, usize>>,
}

/// One address's slot, given back on drop.
pub struct IpSlot {
    slots: Arc<SubscriberSlots>,
    key: IpAddr,
}

impl SubscriberSlots {
    /// A slot for `ip`, or `None` with its address at the cap. IPv6 counts by /64,
    /// the block one host is routinely given; an IPv4-mapped address as IPv4.
    pub fn take(self: &Arc<Self>, ip: IpAddr) -> Option<IpSlot> {
        let key = crate::xrpc::server::client_key(ip);
        let mut m = self.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(key).or_default();
        if *n >= crate::config::MAX_FIREHOSE_SUBSCRIBERS_PER_IP {
            return None;
        }
        *n += 1;
        Some(IpSlot {
            slots: self.clone(),
            key,
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut m = self.slots.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

pub async fn subscribe_repos(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Query(q): Query<SubscribeParams>,
    ext: Extensions,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    // Decision 1 (2026-12-28): a request with credentials is a device's, and must
    // prove it: a bad token is refused, never served from the public pool. A device
    // takes one of its own slots, and neither an address slot nor a public permit.
    if headers.contains_key(axum::http::header::AUTHORIZATION) {
        if let Err(e) = crate::control::device_auth(&state, &method, &uri, &headers) {
            return e.into_response();
        }
        let Ok(permit) = state.firehose_devices.clone().try_acquire_owned() else {
            return crate::xrpc::XrpcError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "TooManySubscribers",
                "too many device firehose subscribers",
            )
            .into_response();
        };
        return ws.on_upgrade(move |socket| async move {
            serve(socket, state, q.cursor).await;
            drop(permit);
        });
    }
    // A1-R1: one address cannot hold every slot below (the trusted proxy header names
    // it, as for the rate limits).
    let ip = crate::oauth::passkey::peer_ip(&state, &ext, &headers);
    let Some(slot) = state.firehose_ips.take(ip) else {
        return crate::xrpc::XrpcError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "RateLimitExceeded",
            "too many firehose subscribers from this address",
        )
        .into_response();
    };
    // HIGH-4: a subscriber holds its permit for as long as its socket is served.
    let Ok(permit) = state.firehose_subscribers.clone().try_acquire_owned() else {
        return crate::xrpc::XrpcError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "TooManySubscribers",
            "too many firehose subscribers",
        )
        .into_response();
    };
    ws.on_upgrade(move |socket| async move {
        serve(socket, state, q.cursor).await;
        drop((permit, slot));
    })
}

/// Send one frame; false once the socket is gone or the peer took `stall` to accept
/// it (A1-R1: a peer that stopped reading gives its slot back).
async fn send(socket: &mut WebSocket, stall: Duration, bytes: Vec<u8>) -> bool {
    matches!(
        tokio::time::timeout(stall, socket.send(Message::Binary(bytes.into()))).await,
        Ok(Ok(()))
    )
}

fn outdated_frame() -> Vec<u8> {
    info_frame("OutdatedCursor", "cursor is older than the retained log")
}

async fn close_with(mut socket: WebSocket, stall: Duration, bytes: Vec<u8>) {
    if send(&mut socket, stall, bytes).await {
        let _ = tokio::time::timeout(stall, socket.send(Message::Close(None))).await;
    }
}

async fn serve(mut socket: WebSocket, state: Arc<AppState>, cursor: Option<u64>) {
    let ping_every = Duration::from_micros(state.cfg.firehose_ping_micros);
    let stall = ping_every.saturating_mul(2);
    let mut live = state.writer.subscribe();
    let mut last = 0u64;
    // The first live entry, when the backfill's hand-over read it.
    let mut pending = None;
    if let Some(cursor) = cursor {
        let current = state.writer.read().last_seq;
        if cursor > current {
            return close_with(
                socket,
                stall,
                error_frame("FutureCursor", "cursor is in the future"),
            )
            .await;
        }
        // HIGH-4: stream the backfill in batches of `BACKFILL_BATCH`, never holding
        // the whole log. Seqs increase with `n`, so the start is a binary search.
        let bucket = &state.bucket;
        let upper = state.writer.read().n;
        let start = async {
            let Some(first) = bucket.log_first().await? else {
                return Ok((false, None));
            };
            if cursor == 0 {
                return Ok((false, Some(first)));
            }
            let oldest = bucket.get_log(first).await?.map_or(0, |e| e.seq);
            // Entries before `first` existed and are gone.
            if first > 1 && cursor < oldest {
                return Ok((true, Some(first)));
            }
            Ok((
                false,
                Some(bucket.first_log_after(first, upper, cursor).await?),
            ))
        }
        .await;
        let (outdated, start) = match start {
            Ok(x) => x,
            Err(e) => {
                let e: crate::bucket::BucketError = e;
                return close_with(socket, stall, error_frame("InternalError", &e.to_string()))
                    .await;
            }
        };
        let mut outdated = outdated;
        // Whether the backfill has sent a frame yet (A1-R7).
        let mut sent = false;
        if outdated && !send(&mut socket, stall, outdated_frame()).await {
            return;
        }
        last = cursor;
        let mut next_n = start;
        // Where the backfill stopped reading: an empty log's first entry comes after
        // the writer's `n`.
        let mut end = start.unwrap_or(upper.saturating_add(1));
        loop {
            while let Some(n) = next_n {
                let batch = match bucket.read_log_batch(n, BACKFILL_BATCH).await {
                    Ok(b) => b,
                    Err(e) => {
                        return close_with(
                            socket,
                            stall,
                            error_frame("InternalError", &e.to_string()),
                        )
                        .await
                    }
                };
                end = n + batch.len() as u64;
                // A short batch reached the end of the contiguous log.
                next_n = (batch.len() == BACKFILL_BATCH).then_some(end);
                for e in batch {
                    if e.seq <= last {
                        continue;
                    }
                    if let Some(f) = entry_frame(&e) {
                        if !send(&mut socket, stall, f).await {
                            return;
                        }
                        sent = true;
                    }
                    last = e.seq;
                }
            }
            // A1-R5: the gap at `end` is the log's end, unless retention pruned from
            // the front past it meanwhile (`first_log_after` may even have answered an
            // `n` already gone). Then the entries before the oldest left are lost to
            // this subscriber: say so, as for an outdated cursor, and read on from it.
            // A cursor of 0 with nothing sent yet asked for the oldest retained entry
            // on, which is just the new oldest: never told OutdatedCursor (N2, A1-R7).
            match bucket.log_first().await {
                Ok(Some(first)) if first > end => {
                    if !outdated && (cursor != 0 || sent) {
                        if !send(&mut socket, stall, outdated_frame()).await {
                            return;
                        }
                        outdated = true;
                    }
                    next_n = Some(first);
                }
                Ok(_) => {}
                Err(e) => {
                    return close_with(socket, stall, error_frame("InternalError", &e.to_string()))
                        .await
                }
            }
            if next_n.is_some() {
                continue;
            }
            // A1-R4: `live` went unread through the backfill, which has delivered every
            // entry durable by its last read. If `live` lagged meanwhile, subscribe
            // afresh and read on from `end`: entries are durable before they are
            // broadcast, so that read and the new subscription overlap, and seqs drop
            // the overlap. Without a lag, `live` holds everything since it subscribed.
            match live.try_recv() {
                Ok(e) => {
                    pending = Some(e);
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Lagged(_)) => {
                    live = state.writer.subscribe();
                    next_n = Some(end);
                }
                Err(TryRecvError::Closed) => return,
            }
        }
    }
    if let Some(e) = pending {
        if e.seq > last {
            last = e.seq;
            if let Some(f) = entry_frame(&e) {
                if !send(&mut socket, stall, f).await {
                    return;
                }
            }
        }
    }
    // A1-R1: ping on an interval; a peer silent for `stall` (no pong, nothing) is
    // stalled or half-open, and its socket is dropped so its slot comes back.
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + ping_every, ping_every);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut heard = tokio::time::Instant::now();
    loop {
        tokio::select! {
            _ = ping.tick() => {
                if heard.elapsed() >= stall {
                    return;
                }
                let ping = socket.send(Message::Ping(Default::default()));
                if !matches!(tokio::time::timeout(stall, ping).await, Ok(Ok(()))) {
                    return;
                }
            }
            ev = live.recv() => match ev {
                Ok(e) => {
                    if e.seq <= last {
                        continue;
                    }
                    last = e.seq;
                    if let Some(f) = entry_frame(&e) {
                        if !send(&mut socket, stall, f).await {
                            return;
                        }
                    }
                }
                Err(RecvError::Lagged(_)) => {
                    return close_with(socket, stall, error_frame("ConsumerTooSlow", "subscriber fell behind")).await;
                }
                Err(RecvError::Closed) => return,
            },
            msg = socket.recv() => match msg {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(_)) => heard = tokio::time::Instant::now(),
            },
        }
    }
}

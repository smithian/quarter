//! `com.atproto.sync.*`: repo and record CARs, status, blobs. The firehose is in
//! `crate::firehose`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use pdsswarm_core::blockstore::BlockStore;
use pdsswarm_core::car::{read_car, write_car, Block};
use pdsswarm_core::tid::Tid;
use pdsswarm_core::Cid;
use serde::Deserialize;
use serde_json::{json, Value};

use super::XrpcError;
use crate::bucket::{BucketError, LogEntryKind};
use crate::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/xrpc/com.atproto.sync.getBlob", get(get_blob))
        .route("/xrpc/com.atproto.sync.listBlobs", get(list_blobs))
        .route("/xrpc/com.atproto.sync.getRepo", get(get_repo))
        .route("/xrpc/com.atproto.sync.getRecord", get(get_record))
        .route(
            "/xrpc/com.atproto.sync.getLatestCommit",
            get(get_latest_commit),
        )
        .route("/xrpc/com.atproto.sync.getRepoStatus", get(get_repo_status))
        .route("/xrpc/com.atproto.sync.listRepos", get(list_repos))
        .route(
            "/xrpc/com.atproto.sync.subscribeRepos",
            get(crate::firehose::subscribe_repos),
        )
}

fn internal(e: BucketError) -> XrpcError {
    XrpcError::internal(e.to_string())
}

/// `did` must be this account.
pub fn check_did(state: &AppState, did: &str) -> Result<(), XrpcError> {
    if did == state.cfg.did {
        Ok(())
    } else {
        Err(XrpcError::new(
            StatusCode::NOT_FOUND,
            "RepoNotFound",
            format!("Could not find repo for DID: {did}"),
        ))
    }
}

#[derive(Deserialize)]
struct GetBlob {
    did: String,
    cid: String,
}

/// Blob bytes: immutable, never sniffed, never run as a document (design review S10).
async fn get_blob(
    State(state): State<Arc<AppState>>,
    Query(q): Query<GetBlob>,
) -> Result<Response, XrpcError> {
    let not_found = || XrpcError::new(StatusCode::NOT_FOUND, "BlobNotFound", "Blob not found");
    if q.did != state.cfg.did {
        return Err(not_found());
    }
    let cid = Cid::try_from(q.cid.as_str())
        .map_err(|_| XrpcError::bad_request("InvalidRequest", "invalid CID"))?;
    let blob = state
        .bucket
        .get_blob(&cid)
        .await
        .map_err(internal)?
        .ok_or_else(not_found)?;
    Ok((
        [
            (header::CONTENT_TYPE, blob.mime),
            (header::CONTENT_LENGTH, blob.size.to_string()),
            (
                header::CACHE_CONTROL,
                "public, max-age=31536000, immutable".to_string(),
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; sandbox".to_string(),
            ),
        ],
        axum::body::Body::from_stream(blob.body),
    )
        .into_response())
}

#[derive(Deserialize)]
struct ListBlobs {
    did: String,
    since: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}

/// Every stored blob, referenced or not (decided 2026-12-18); with `since`, those first
/// referenced by a commit after that rev (design review S15: derived from the log). Sorted by CID; the
/// cursor is the last CID returned.
async fn list_blobs(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ListBlobs>,
) -> Result<Json<Value>, XrpcError> {
    check_did(&state, &q.did)?;
    let limit = q.limit.unwrap_or(500).clamp(1, 1000);
    let cids: BTreeSet<Cid> = match &q.since {
        // Every stored blob, referenced or not: devices replicate them all (decided
        // 2026-12-18). Unreferenced blobs are not collected in this plan.
        None => state.bucket.list_blobs().await.map_err(internal)?,
        Some(since) => {
            let since = Tid::parse(since)
                .map_err(|_| XrpcError::bad_request("InvalidRequest", "invalid since rev"))?;
            blobs_since(&state, &since).await?
        }
    };
    let mut sorted: Vec<String> = cids.iter().map(Cid::to_string).collect();
    sorted.sort();
    let page: Vec<String> = sorted
        .into_iter()
        .filter(|c| q.cursor.as_ref().is_none_or(|cur| c > cur))
        .take(limit)
        .collect();
    let mut out = json!({"cids": page});
    if page.len() == limit {
        out["cursor"] = json!(page.last());
    }
    Ok(Json(out))
}

/// Blobs first referenced by commits after `since`: the log read backwards from its
/// tail until a commit at or before `since` (revs increase along the log).
async fn blobs_since(state: &AppState, since: &Tid) -> Result<BTreeSet<Cid>, XrpcError> {
    let mut out = BTreeSet::new();
    // The tail from the writer's own `n`, the start by one probe: no listing of every
    // log key (HIGH-4). Only CIDs are held, never entries.
    let Some(first) = state.bucket.log_first().await.map_err(internal)? else {
        return Ok(out);
    };
    // `log_tail_from` needs an entry that exists: a process behind a pruned log
    // starts from the oldest one (A1-R3).
    let hint = state.writer.read().n.max(first);
    let last = state.bucket.log_tail_from(hint).await.map_err(internal)?;
    for n in (first..=last).rev() {
        let Some(e) = state.bucket.get_log(n).await.map_err(internal)? else {
            break;
        };
        let (rev, blobs) = match &e.kind {
            LogEntryKind::Commit { event, blobs, .. } => (event.rev, blobs),
            LogEntryKind::Hydrate { rev, blobs, .. } => (*rev, blobs),
            _ => continue,
        };
        if rev <= *since {
            break;
        }
        out.extend(blobs.iter().copied());
    }
    Ok(out)
}

fn car_response(bytes: Vec<u8>) -> Response {
    ([(header::CONTENT_TYPE, "application/vnd.ipld.car")], bytes).into_response()
}

fn not_ready() -> XrpcError {
    XrpcError::new(
        StatusCode::NOT_FOUND,
        "RepoNotFound",
        "the repo has not been hydrated",
    )
}

fn store_err(e: impl std::fmt::Display) -> XrpcError {
    XrpcError::internal(e.to_string())
}

#[derive(Deserialize)]
struct GetRepo {
    did: String,
    since: Option<String>,
}

/// The whole repo as a CAR, or with `since`, the blocks of every commit after that rev
/// (from the log). If the log does not reach back to `since`, the whole repo.
async fn get_repo(
    State(state): State<Arc<AppState>>,
    Query(q): Query<GetRepo>,
) -> Result<Response, XrpcError> {
    check_did(&state, &q.did)?;
    let (head, n) = {
        let s = state.writer.read();
        (s.repo.as_ref().map(|r| r.head).ok_or_else(not_ready)?, s.n)
    };
    if let Some(since) = &q.since {
        let since = Tid::parse(since)
            .map_err(|_| XrpcError::bad_request("InvalidRequest", "invalid since rev"))?;
        if let Some(blocks) = blocks_since(&state, n, &since).await? {
            return Ok(car_response(write_car(&[head], blocks)));
        }
    }
    let s = state.writer.read();
    let repo = s.repo.as_ref().ok_or_else(not_ready)?;
    Ok(car_response(repo.export_car(&s.store).map_err(store_err)?))
}

/// The union of the blocks of commits after `since`, walking the log back from entry
/// `n`. `None` if the walk reaches the hydrate entry or the log's start first.
async fn blocks_since(
    state: &AppState,
    n: u64,
    since: &Tid,
) -> Result<Option<Vec<Block>>, XrpcError> {
    let mut blocks = BTreeMap::new();
    let Some(first) = state.bucket.log_first().await.map_err(internal)? else {
        return Ok(None);
    };
    for i in (first..=n).rev() {
        let Some(e) = state.bucket.get_log(i).await.map_err(internal)? else {
            return Ok(None);
        };
        match &e.kind {
            LogEntryKind::Commit { event, .. } if event.rev > *since => {
                let (_, bs) = read_car(&event.blocks).map_err(store_err)?;
                blocks.extend(bs);
            }
            LogEntryKind::Commit { .. } => return Ok(Some(blocks.into_iter().collect())),
            LogEntryKind::Hydrate { rev, .. } if rev <= since => {
                return Ok(Some(blocks.into_iter().collect()))
            }
            LogEntryKind::Hydrate { .. } => return Ok(None),
            _ => {}
        }
    }
    Ok(None)
}

#[derive(Deserialize)]
struct SyncGetRecord {
    did: String,
    collection: String,
    rkey: String,
}

/// A CAR proving the record's presence or absence: the signed commit, the MST nodes
/// covering the key, and the record if present.
async fn get_record(
    State(state): State<Arc<AppState>>,
    Query(q): Query<SyncGetRecord>,
) -> Result<Response, XrpcError> {
    check_did(&state, &q.did)?;
    let s = state.writer.read();
    let repo = s.repo.as_ref().ok_or_else(not_ready)?;
    let path = format!("{}/{}", q.collection, q.rkey);
    let mut cids: BTreeSet<Cid> = repo
        .mst
        .covering_proof(&s.store, &path)
        .map_err(store_err)?;
    cids.insert(repo.head);
    if let Some(rec) = repo.mst.get(&s.store, &path).map_err(store_err)? {
        cids.insert(rec);
    }
    let blocks = cids
        .into_iter()
        .map(|c| {
            s.store
                .get(&c)
                .map_err(store_err)?
                .map(|b| (c, b))
                .ok_or_else(|| store_err(format!("missing block {c}")))
        })
        .collect::<Result<Vec<Block>, XrpcError>>()?;
    Ok(car_response(write_car(&[repo.head], blocks)))
}

#[derive(Deserialize)]
struct DidParam {
    did: String,
}

async fn get_latest_commit(
    State(state): State<Arc<AppState>>,
    Query(q): Query<DidParam>,
) -> Result<Json<Value>, XrpcError> {
    check_did(&state, &q.did)?;
    let s = state.writer.read();
    let repo = s.repo.as_ref().ok_or_else(not_ready)?;
    Ok(Json(
        json!({"cid": repo.head.to_string(), "rev": repo.commit.rev.to_string()}),
    ))
}

async fn get_repo_status(
    State(state): State<Arc<AppState>>,
    Query(q): Query<DidParam>,
) -> Result<Json<Value>, XrpcError> {
    check_did(&state, &q.did)?;
    let s = state.writer.read();
    let mut out = json!({"did": state.cfg.did, "active": true});
    if let Some(repo) = s.repo.as_ref() {
        out["rev"] = json!(repo.commit.rev.to_string());
    }
    Ok(Json(out))
}

async fn list_repos(State(state): State<Arc<AppState>>) -> Json<Value> {
    let s = state.writer.read();
    let repos: Vec<Value> = s
        .repo
        .iter()
        .map(|r| {
            json!({
                "did": state.cfg.did,
                "head": r.head.to_string(),
                "rev": r.commit.rev.to_string(),
                "active": true,
            })
        })
        .collect();
    Json(json!({"repos": repos}))
}

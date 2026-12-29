//! `com.atproto.repo.*`: record writes through the single writer, and record reads.
//!
//! Records are ATproto JSON in and out (`$link`, `$bytes`). Response shapes follow the
//! lexicons (design review N10): `deleteRecord` → `{commit?}`, `applyWrites` →
//! `{commit?, results?}`.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use pdsswarm_core::blockstore::BlockStore;
use pdsswarm_core::dagcbor::{atjson_to_ipld, cid_for_raw, from_dag_cbor, ipld_to_atjson};
use pdsswarm_core::mst::MstError;
use pdsswarm_core::repo::{RepoError, WriteOp};
use pdsswarm_core::syntax::is_valid_repo_path;
use pdsswarm_core::{Cid, Ipld};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};

use super::{bearer, credentials, Credentials, XrpcError};
use crate::auth::{jwt_alg, verify_service_token};
use crate::oauth::scopes::RepoAction;
use crate::writer::{CommitOutcome, Write, WriteError};
use crate::AppState;

type XrpcResult = Result<Json<Value>, XrpcError>;

/// The largest blob `uploadBlob` takes (video included).
pub const MAX_BLOB_BYTES: usize = 100 * 1024 * 1024;

/// The most writes one `applyWrites` may carry (the reference's limit).
pub const MAX_WRITES: usize = 200;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/xrpc/com.atproto.repo.createRecord", post(create_record))
        .route("/xrpc/com.atproto.repo.putRecord", post(put_record))
        .route("/xrpc/com.atproto.repo.deleteRecord", post(delete_record))
        .route("/xrpc/com.atproto.repo.applyWrites", post(apply_writes))
        .route("/xrpc/com.atproto.repo.getRecord", get(get_record))
        .route("/xrpc/com.atproto.repo.listRecords", get(list_records))
        .route("/xrpc/com.atproto.repo.describeRepo", get(describe_repo))
        .route(
            "/xrpc/com.atproto.repo.uploadBlob",
            post(upload_blob).layer(DefaultBodyLimit::max(MAX_BLOB_BYTES)),
        )
}

fn invalid(msg: impl Into<String>) -> XrpcError {
    XrpcError::bad_request("InvalidRequest", msg)
}

pub fn write_error(e: WriteError) -> XrpcError {
    let unavailable = |name, msg: &str| XrpcError::new(StatusCode::SERVICE_UNAVAILABLE, name, msg);
    match e {
        WriteError::ReadOnly => unavailable("RepoReadOnly", "no valid signing lease"),
        WriteError::NotHydrated => unavailable("RepoNotReady", "the repo has not been hydrated"),
        WriteError::HeadMoved => unavailable("RepoFenced", "another writer holds the bucket"),
        WriteError::Timeout => unavailable("RepoUnavailable", "bucket operation timed out"),
        WriteError::InvalidSwap => XrpcError::bad_request("InvalidSwap", "swap did not match"),
        WriteError::Repo(RepoError::InvalidPath(p)) => invalid(format!("invalid repo path: {p}")),
        WriteError::Repo(RepoError::Mst(MstError::KeyExists(k))) => {
            invalid(format!("record already exists: {k}"))
        }
        WriteError::Repo(RepoError::Mst(MstError::KeyMissing(k))) => {
            invalid(format!("record not found: {k}"))
        }
        other => XrpcError::internal(other.to_string()),
    }
}

/// `repo` must name this account, by DID or handle.
pub fn check_repo(state: &AppState, repo: &str) -> Result<(), XrpcError> {
    let lower = repo.to_ascii_lowercase();
    let ok = repo == state.cfg.did
        || state
            .did_data()
            .handle
            .is_some_and(|h| h.to_ascii_lowercase() == lower);
    if ok {
        Ok(())
    } else {
        Err(XrpcError::bad_request(
            "RepoNotFound",
            format!("Could not find repo: {repo}"),
        ))
    }
}

fn parse_cid(s: &str) -> Result<Cid, XrpcError> {
    Cid::try_from(s).map_err(|_| invalid(format!("invalid CID: {s}")))
}

fn check_path(collection: &str, rkey: &str) -> Result<(), XrpcError> {
    if is_valid_repo_path(collection, rkey) {
        Ok(())
    } else {
        Err(invalid(format!(
            "invalid collection or rkey: {collection}/{rkey}"
        )))
    }
}

/// The record as IPLD; its `$type` must name `collection`.
fn record(collection: &str, value: &Value) -> Result<Ipld, XrpcError> {
    let bad = |m: String| XrpcError::bad_request("InvalidRecord", m);
    if value.get("$type").and_then(Value::as_str) != Some(collection) {
        return Err(bad(format!("record $type must be {collection}")));
    }
    atjson_to_ipld(value).map_err(|e| bad(e.to_string()))
}

/// `Some(None)` for an explicit null, `None` when absent.
fn nullable<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

fn swap_record(s: &Option<Option<String>>) -> Result<Option<Option<Cid>>, XrpcError> {
    match s {
        None => Ok(None),
        Some(None) => Ok(Some(None)),
        Some(Some(c)) => parse_cid(c).map(|c| Some(Some(c))),
    }
}

pub(crate) fn swap_commit(s: &Option<String>) -> Result<Option<Cid>, XrpcError> {
    s.as_deref().map(parse_cid).transpose()
}

fn commit_meta(out: &CommitOutcome) -> Value {
    json!({"cid": out.commit.to_string(), "rev": out.rev.to_string()})
}

fn next_rkey(state: &AppState) -> Result<String, XrpcError> {
    state
        .rkeys
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .next()
        .map(|t| t.to_string())
        .map_err(|e| XrpcError::internal(e.to_string()))
}

async fn apply(
    state: &AppState,
    writes: Vec<Write>,
    swap: Option<Cid>,
) -> Result<CommitOutcome, XrpcError> {
    state.writer.apply(writes, swap).await.map_err(write_error)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateRecord {
    repo: String,
    collection: String,
    rkey: Option<String>,
    record: Value,
    swap_commit: Option<String>,
}

async fn create_record(
    State(state): State<Arc<AppState>>,
    creds: Credentials,
    Json(req): Json<CreateRecord>,
) -> XrpcResult {
    creds.require(
        creds
            .permissions
            .assert_repo(&req.collection, RepoAction::Create),
    )?;
    check_repo(&state, &req.repo)?;
    let rkey = match req.rkey {
        Some(k) => k,
        None => next_rkey(&state)?,
    };
    check_path(&req.collection, &rkey)?;
    let record = record(&req.collection, &req.record)?;
    let op = WriteOp::Create {
        collection: req.collection,
        rkey,
        record,
    };
    let out = apply(&state, vec![Write::new(op)], swap_commit(&req.swap_commit)?).await?;
    let (uri, cid) = &out.results[0];
    Ok(Json(json!({
        "uri": uri,
        "cid": cid.map(|c| c.to_string()),
        "commit": commit_meta(&out),
        "validationStatus": "unknown",
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutRecord {
    repo: String,
    collection: String,
    rkey: String,
    record: Value,
    #[serde(default, deserialize_with = "nullable")]
    swap_record: Option<Option<String>>,
    swap_commit: Option<String>,
}

async fn put_record(
    State(state): State<Arc<AppState>>,
    creds: Credentials,
    Json(req): Json<PutRecord>,
) -> XrpcResult {
    // An upsert: the reference asserts both.
    creds.require(
        creds
            .permissions
            .assert_repo(&req.collection, RepoAction::Create),
    )?;
    creds.require(
        creds
            .permissions
            .assert_repo(&req.collection, RepoAction::Update),
    )?;
    check_repo(&state, &req.repo)?;
    check_path(&req.collection, &req.rkey)?;
    let record = record(&req.collection, &req.record)?;
    let mut w = Write::upsert(&req.collection, &req.rkey, record);
    w.swap_record = swap_record(&req.swap_record)?;
    let out = apply(&state, vec![w], swap_commit(&req.swap_commit)?).await?;
    let (uri, cid) = &out.results[0];
    Ok(Json(json!({
        "uri": uri,
        "cid": cid.map(|c| c.to_string()),
        "commit": commit_meta(&out),
        "validationStatus": "unknown",
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteRecord {
    repo: String,
    collection: String,
    rkey: String,
    #[serde(default, deserialize_with = "nullable")]
    swap_record: Option<Option<String>>,
    swap_commit: Option<String>,
}

/// Deleting an absent record (with no swap) succeeds without a commit, as in the
/// reference.
async fn delete_record(
    State(state): State<Arc<AppState>>,
    creds: Credentials,
    Json(req): Json<DeleteRecord>,
) -> XrpcResult {
    creds.require(
        creds
            .permissions
            .assert_repo(&req.collection, RepoAction::Delete),
    )?;
    check_repo(&state, &req.repo)?;
    check_path(&req.collection, &req.rkey)?;
    let swap = swap_record(&req.swap_record)?;
    let path = format!("{}/{}", req.collection, req.rkey);
    if swap.is_none() && record_cid(&state, &path)?.is_none() {
        return Ok(Json(json!({})));
    }
    let mut w = Write::new(WriteOp::Delete {
        collection: req.collection,
        rkey: req.rkey,
    });
    w.swap_record = swap;
    match state
        .writer
        .apply(vec![w], swap_commit(&req.swap_commit)?)
        .await
    {
        Ok(out) => Ok(Json(json!({"commit": commit_meta(&out)}))),
        // Deleted concurrently, after the check above.
        Err(WriteError::Repo(RepoError::Mst(MstError::KeyMissing(_)))) if swap.is_none() => {
            Ok(Json(json!({})))
        }
        Err(e) => Err(write_error(e)),
    }
}

/// One write as `applyWrites` (and the control write) takes it.
#[derive(Deserialize)]
#[serde(tag = "$type")]
pub(crate) enum ApplyWrite {
    #[serde(rename = "com.atproto.repo.applyWrites#create")]
    Create {
        collection: String,
        rkey: Option<String>,
        value: Value,
    },
    #[serde(rename = "com.atproto.repo.applyWrites#update")]
    Update {
        collection: String,
        rkey: String,
        value: Value,
    },
    #[serde(rename = "com.atproto.repo.applyWrites#delete")]
    Delete { collection: String, rkey: String },
    /// The control write's put: a create or an update by whether the record exists,
    /// decided under the writer's lock (A2-R7). Not a lexicon type: `applyWrites`
    /// refuses it.
    #[serde(rename = "pdsswarm.control.write#upsert")]
    Upsert {
        collection: String,
        rkey: String,
        value: Value,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApplyWrites {
    repo: String,
    writes: Vec<ApplyWrite>,
    swap_commit: Option<String>,
}

async fn apply_writes(
    State(state): State<Arc<AppState>>,
    creds: Credentials,
    Json(req): Json<ApplyWrites>,
) -> XrpcResult {
    check_repo(&state, &req.repo)?;
    // Every op is authorized before anything is written.
    for w in &req.writes {
        let (collection, action) = match w {
            ApplyWrite::Create { collection, .. } => (collection, RepoAction::Create),
            ApplyWrite::Update { collection, .. } => (collection, RepoAction::Update),
            ApplyWrite::Delete { collection, .. } => (collection, RepoAction::Delete),
            ApplyWrite::Upsert { .. } => {
                return Err(invalid("applyWrites takes create, update and delete"))
            }
        };
        creds.require(creds.permissions.assert_repo(collection, action))?;
    }
    let (ops, kinds) = writes_from(&state, req.writes)?;
    if ops.is_empty() {
        return Ok(Json(json!({})));
    }
    let out = apply(&state, ops, swap_commit(&req.swap_commit)?).await?;
    Ok(Json(writes_result(&kinds, &out)))
}

/// The writes to commit and, for each, its kind (`create`, `update`, `delete`, or for
/// the control write `upsert`).
pub(crate) fn writes_from(
    state: &AppState,
    writes: Vec<ApplyWrite>,
) -> Result<(Vec<Write>, Vec<&'static str>), XrpcError> {
    if writes.len() > MAX_WRITES {
        return Err(invalid(format!("at most {MAX_WRITES} writes")));
    }
    let mut ops = Vec::with_capacity(writes.len());
    let mut kinds = Vec::with_capacity(writes.len());
    for w in writes {
        let op = match w {
            ApplyWrite::Create {
                collection,
                rkey,
                value,
            } => {
                let rkey = match rkey {
                    Some(k) => k,
                    None => next_rkey(state)?,
                };
                check_path(&collection, &rkey)?;
                let record = record(&collection, &value)?;
                kinds.push("create");
                WriteOp::Create {
                    collection,
                    rkey,
                    record,
                }
            }
            ApplyWrite::Update {
                collection,
                rkey,
                value,
            } => {
                check_path(&collection, &rkey)?;
                let record = record(&collection, &value)?;
                kinds.push("update");
                WriteOp::Update {
                    collection,
                    rkey,
                    record,
                }
            }
            ApplyWrite::Delete { collection, rkey } => {
                check_path(&collection, &rkey)?;
                kinds.push("delete");
                WriteOp::Delete { collection, rkey }
            }
            ApplyWrite::Upsert {
                collection,
                rkey,
                value,
            } => {
                check_path(&collection, &rkey)?;
                let record = record(&collection, &value)?;
                kinds.push("upsert");
                ops.push(Write::upsert(&collection, &rkey, record));
                continue;
            }
        };
        ops.push(Write::new(op));
    }
    Ok((ops, kinds))
}

/// `{commit, results}`, as `applyWrites` answers.
pub(crate) fn writes_result(kinds: &[&str], out: &CommitOutcome) -> Value {
    let results: Vec<Value> = kinds
        .iter()
        .zip(&out.results)
        .map(|(kind, (uri, cid))| match *kind {
            "delete" => json!({"$type": "com.atproto.repo.applyWrites#deleteResult"}),
            "upsert" => json!({
                "$type": "pdsswarm.control.write#upsertResult",
                "uri": uri,
                "cid": cid.map(|c| c.to_string()),
            }),
            k => json!({
                "$type": format!("com.atproto.repo.applyWrites#{k}Result"),
                "uri": uri,
                "cid": cid.map(|c| c.to_string()),
                "validationStatus": "unknown",
            }),
        })
        .collect();
    json!({"commit": commit_meta(out), "results": results})
}

/// Store a blob. Needs a session or a single-use service-auth token from the account's
/// atproto key; needs no lease, since nothing is signed.
async fn upload_blob(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> XrpcResult {
    // MED-6: MIME types are case-insensitive and may carry parameters; the scope check
    // and the stored type both use the bare, lower-cased type.
    let mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "application/octet-stream".to_string());
    // S17: the DPoP scheme is OAuth; a Bearer that is a session (or an OAuth token
    // misused) is handled as by every endpoint; any other Bearer is service auth.
    let is_dpop = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("DPoP "));
    if is_dpop {
        let creds =
            credentials::authenticate(&state, req.method(), req.uri().path(), &headers).await?;
        creds.require(creds.permissions.assert_blob(&mime))?;
    } else {
        let token = bearer(&headers).ok_or_else(|| {
            XrpcError::new(
                StatusCode::UNAUTHORIZED,
                "AuthRequired",
                "Authentication Required",
            )
        })?;
        if jwt_alg(token).as_deref() == Some("HS256") {
            credentials::bearer(&state, &headers).await?;
        } else {
            let d = state.did_data();
            let now = state.clock.now_micros() / 1_000_000;
            verify_service_token(
                token,
                &d.did,
                &d.atproto_key,
                &state.service_did(),
                "com.atproto.repo.uploadBlob",
                now,
                &state.service_jtis,
            )
            .map_err(|e| XrpcError::new(StatusCode::UNAUTHORIZED, "InvalidToken", e.to_string()))?;
        }
    }
    let body: Bytes = XrpcError::body(req, &state).await?;
    let cid = cid_for_raw(&body);
    let size = body.len();
    state
        .bucket
        .put_blob(&cid, body, &mime)
        .await
        .map_err(|e| XrpcError::internal(e.to_string()))?;
    Ok(Json(json!({"blob": {
        "$type": "blob",
        "ref": {"$link": cid.to_string()},
        "mimeType": mime,
        "size": size,
    }})))
}

// ---- Reads ----

/// The CID of the record at `path`, if present.
fn record_cid(state: &AppState, path: &str) -> Result<Option<Cid>, XrpcError> {
    let s = state.writer.read();
    let Some(repo) = s.repo.as_ref() else {
        return Ok(None);
    };
    repo.mst
        .get(&s.store, path)
        .map_err(|e| XrpcError::internal(e.to_string()))
}

/// A record's ATproto JSON, read from the in-memory store.
pub fn record_json(store: &dyn BlockStore, cid: &Cid) -> Result<Value, XrpcError> {
    let internal = |e: String| XrpcError::internal(e);
    let bytes = store
        .get(cid)
        .map_err(|e| internal(e.to_string()))?
        .ok_or_else(|| internal(format!("missing block {cid}")))?;
    let ipld: Ipld = from_dag_cbor(&bytes).map_err(|e| internal(e.to_string()))?;
    ipld_to_atjson(&ipld).map_err(|e| internal(e.to_string()))
}

/// Every `(path, cid)` in the repo, in key order.
fn entries(state: &AppState) -> Result<Vec<(String, Cid)>, XrpcError> {
    let s = state.writer.read();
    let Some(repo) = s.repo.as_ref() else {
        return Ok(Vec::new());
    };
    repo.mst
        .entries(&s.store)
        .map_err(|e| XrpcError::internal(e.to_string()))
}

#[derive(Deserialize)]
struct GetRecord {
    repo: String,
    collection: String,
    rkey: String,
    cid: Option<String>,
}

async fn get_record(State(state): State<Arc<AppState>>, Query(q): Query<GetRecord>) -> XrpcResult {
    check_repo(&state, &q.repo)?;
    let path = format!("{}/{}", q.collection, q.rkey);
    let not_found =
        || XrpcError::bad_request("RecordNotFound", format!("Could not locate record: {path}"));
    let cid = record_cid(&state, &path)?.ok_or_else(not_found)?;
    if q.cid.as_deref().is_some_and(|c| c != cid.to_string()) {
        return Err(not_found());
    }
    let value = record_json(&state.writer.read().store, &cid)?;
    Ok(Json(json!({
        "uri": format!("at://{}/{path}", state.cfg.did),
        "cid": cid.to_string(),
        "value": value,
    })))
}

#[derive(Deserialize)]
struct ListRecords {
    repo: String,
    collection: String,
    limit: Option<usize>,
    cursor: Option<String>,
    reverse: Option<bool>,
}

/// Newest first (rkey descending), or oldest first with `reverse`. The cursor is the
/// last rkey returned.
async fn list_records(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ListRecords>,
) -> XrpcResult {
    check_repo(&state, &q.repo)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 100);
    let prefix = format!("{}/", q.collection);
    let mut keyed: Vec<(String, Cid)> = entries(&state)?
        .into_iter()
        .filter_map(|(k, c)| k.strip_prefix(&prefix).map(|r| (r.to_string(), c)))
        .collect();
    let reverse = q.reverse.unwrap_or(false);
    if !reverse {
        keyed.reverse();
    }
    let page: Vec<(String, Cid)> = keyed
        .into_iter()
        .filter(|(k, _)| match &q.cursor {
            None => true,
            Some(c) if reverse => k > c,
            Some(c) => k < c,
        })
        .take(limit)
        .collect();
    let s = state.writer.read();
    let records = page
        .iter()
        .map(|(rkey, cid)| {
            Ok(json!({
                "uri": format!("at://{}/{prefix}{rkey}", state.cfg.did),
                "cid": cid.to_string(),
                "value": record_json(&s.store, cid)?,
            }))
        })
        .collect::<Result<Vec<_>, XrpcError>>()?;
    let mut out = json!({"records": records});
    if page.len() == limit {
        out["cursor"] = json!(page.last().map(|(k, _)| k));
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
struct DescribeRepo {
    repo: String,
}

/// The DID document, as `describeRepo` and `getSession` return it.
pub fn did_doc(state: &AppState) -> Value {
    let d = state.did_data();
    let did = &d.did;
    let mut doc = json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1",
            "https://w3id.org/security/suites/secp256k1-2019/v1",
        ],
        "id": did,
        "alsoKnownAs": d.handle.iter().map(|h| format!("at://{h}")).collect::<Vec<_>>(),
        "verificationMethod": [{
            "id": format!("{did}#atproto"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": d.atproto_key.strip_prefix("did:key:").unwrap_or(&d.atproto_key),
        }],
    });
    if let Some(ep) = &d.pds_endpoint {
        doc["service"] = json!([{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": ep,
        }]);
    }
    doc
}

async fn describe_repo(
    State(state): State<Arc<AppState>>,
    Query(q): Query<DescribeRepo>,
) -> XrpcResult {
    check_repo(&state, &q.repo)?;
    let collections: BTreeSet<String> = entries(&state)?
        .into_iter()
        .filter_map(|(k, _)| k.split_once('/').map(|(c, _)| c.to_string()))
        .collect();
    let handle = state.did_data().handle;
    Ok(Json(json!({
        "handle": handle.clone().unwrap_or_else(|| "handle.invalid".into()),
        "did": state.cfg.did,
        "didDoc": did_doc(&state),
        "collections": collections,
        "handleIsCorrect": handle.is_some(),
    })))
}

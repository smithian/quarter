//! The bucket: the runtime's durable state, over any `object_store` backend.
//!
//! Layout:
//! - `log/{n:020}`: one DAG-CBOR [`LogEntry`] per firehose event. `n` is a dense
//!   counter and every entry is written create-only, so the put of `log/{n}` is the
//!   commit point: of two writers, exactly one wins each `n`. Readers trust only the
//!   contiguous run of entries, so nothing past a gap is ever served.
//! - `head`: JSON [`Head`], a non-authoritative cache of the tail. Boot reads it as a
//!   hint and walks the log forward from it.
//! - `snap/{n:020}-{root}.car`: the full repo after entry `n`, whose commit is `root`.
//!   Written create-only and named by the root, so a snapshot a log entry names is
//!   never replaced.
//! - `blobs/{cid}` and `blobmeta/{cid}` (JSON: the MIME type).
//! - `account/state.json`, `account/devices.json`, `account/sessions.json`,
//!   `account/holder-id` (the lease holder; see `holder`).
//! - `secrets/session-hmac`.
//!
//! The log is append-only, so a device can mirror the bucket by copying objects.

use std::sync::Arc;

use futures::{StreamExt, TryStreamExt};
use ipld_core::cid::Cid;
use object_store::memory::InMemory;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload};
use pdsswarm_core::dagcbor::{from_dag_cbor, to_dag_cbor};
use pdsswarm_core::sync::CommitEvent;
use pdsswarm_core::tid::Tid;
use rand_core::{OsRng, RngCore};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum BucketError {
    #[error("object already exists")]
    Exists,
    #[error("cannot decode {key}: {msg}")]
    Decode { key: String, msg: String },
    #[error(transparent)]
    Store(#[from] object_store::Error),
}

/// A cache of the log's tail. Never trusted over the log itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub n: u64,
    pub commit: Cid,
    pub rev: Tid,
    pub seq: u64,
    /// The key of the latest snapshot.
    pub snapshot: String,
}

/// One firehose event, as stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// The dense log index.
    pub n: u64,
    /// The firehose seq.
    pub seq: u64,
    /// RFC 3339.
    pub time: String,
    /// Set when the snapshot of the repo after entry `n − 1` was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    pub kind: LogEntryKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogEntryKind {
    Commit {
        did: String,
        event: Box<CommitEvent>,
        /// The blob CIDs first referenced by this commit.
        blobs: Vec<Cid>,
    },
    Sync {
        did: String,
        #[serde(with = "serde_bytes")]
        blocks: Vec<u8>,
        rev: Tid,
    },
    Identity {
        did: String,
        handle: Option<String>,
    },
    Account {
        did: String,
        active: bool,
        status: Option<String>,
    },
    /// The repo was hydrated from a device-built CAR, stored as the snapshot this entry
    /// names. Internal: never emitted on the firehose.
    Hydrate {
        did: String,
        commit: Cid,
        rev: Tid,
        /// Every blob CID the hydrated records reference.
        blobs: Vec<Cid>,
    },
    /// Closes slot `n` when a writer stops (a release) while a put for `n` may still be
    /// in flight: that put, if it arrives, finds the slot taken and changes nothing.
    /// Changes no state. Internal: never emitted on the firehose.
    Closed {
        did: String,
    },
}

/// Account state outside the repo, replicated to the device over the control channel.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AccountState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    #[serde(default)]
    pub preferences: Vec<serde_json::Value>,
    #[serde(default)]
    pub settings: serde_json::Map<String, serde_json::Value>,
    /// Enrolled passkeys: public credentials only.
    #[serde(default)]
    pub passkeys: Vec<crate::oauth::passkey::StoredPasskey>,
    /// The WebAuthn `user.id` of the account, created at the first enrolment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_user_id: Option<String>,
}

/// Revoked refresh-token `jti`s with their expiry (unix seconds). Kept apart from
/// `account/state.json`, which is replicated to the device; this is not.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Sessions {
    #[serde(default)]
    pub revoked: std::collections::BTreeMap<String, u64>,
}

/// A stored blob, its body still in the store.
pub struct BlobBody {
    pub mime: String,
    pub size: u64,
    pub body: futures::stream::BoxStream<'static, object_store::Result<bytes::Bytes>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlobMeta {
    mime_type: String,
}

const HEAD: &str = "head";
const LOG: &str = "log";
const ACCOUNT_STATE: &str = "account/state.json";
const SESSION_SECRET: &str = "secrets/session-hmac";
const OAUTH_SECRET: &str = "secrets/oauth-hmac";
/// S4: one create-only object per reset, `secrets/generation/{n:020}`.
const GENERATION: &str = "secrets/generation";
const SESSIONS: &str = "account/sessions.json";
/// The identity this bucket's runtimes last announced with `#identity` (design review
/// S2): `{handle, atproto_key, endpoint}`.
pub const ANNOUNCED_IDENTITY_KEY: &str = "account/announced-identity.json";

/// What an `#identity` announces, as compared across processes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnouncedIdentity {
    pub handle: Option<String>,
    pub atproto_key: String,
    pub endpoint: Option<String>,
}

fn log_key(n: u64) -> Path {
    Path::from(format!("{LOG}/{n:020}"))
}

fn decode_err(key: &str, e: impl std::fmt::Display) -> BucketError {
    BucketError::Decode {
        key: key.to_string(),
        msg: e.to_string(),
    }
}

#[derive(Clone, Debug)]
pub struct Bucket {
    store: Arc<dyn ObjectStore>,
}

impl Bucket {
    pub fn new(store: Arc<dyn ObjectStore>) -> Bucket {
        Bucket { store }
    }

    pub fn memory() -> Bucket {
        Self::new(Arc::new(InMemory::new()))
    }

    /// A bucket from an `object_store` URL (`s3://bucket/prefix`, `file:///dir`,
    /// `memory://`). `env` supplies backend options: `AWS_*` names are passed on,
    /// lower-cased, as `object_store` config keys; others are ignored. A path in the
    /// URL becomes a key prefix.
    pub fn open(
        url: &str,
        env: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Bucket, BucketError> {
        let parsed = url::Url::parse(url).map_err(|e| BucketError::Decode {
            key: "bucket url".into(),
            msg: e.to_string(),
        })?;
        let opts = env
            .into_iter()
            .filter(|(k, _)| k.starts_with("AWS_"))
            .map(|(k, v)| (k.to_ascii_lowercase(), v));
        let (store, prefix) = object_store::parse_url_opts(&parsed, opts)?;
        let store: Arc<dyn ObjectStore> = if prefix.as_ref().is_empty() {
            Arc::from(store)
        } else {
            Arc::new(object_store::prefix::PrefixStore::new(store, prefix))
        };
        Ok(Bucket::new(store))
    }

    pub fn store(&self) -> &Arc<dyn ObjectStore> {
        &self.store
    }

    /// The object at `key`, or `None` if there is none.
    pub async fn get_bytes(&self, key: &str) -> Result<Option<Vec<u8>>, BucketError> {
        match self.store.get(&Path::from(key)).await {
            Ok(r) => Ok(Some(r.bytes().await?.to_vec())),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn put_bytes(&self, key: &str, bytes: Vec<u8>) -> Result<(), BucketError> {
        self.store
            .put(&Path::from(key), PutPayload::from(bytes))
            .await?;
        Ok(())
    }

    /// Create-only: `Exists` if an object is already there.
    pub async fn create_bytes(&self, key: &str, bytes: Vec<u8>) -> Result<(), BucketError> {
        let opts = PutOptions {
            mode: PutMode::Create,
            ..Default::default()
        };
        match self
            .store
            .put_opts(&Path::from(key), PutPayload::from(bytes), opts)
            .await
        {
            Ok(_) => Ok(()),
            Err(object_store::Error::AlreadyExists { .. }) => Err(BucketError::Exists),
            Err(e) => Err(e.into()),
        }
    }

    /// Delete `key`; deleting an absent object is not an error.
    pub async fn delete(&self, key: &str) -> Result<(), BucketError> {
        match self.store.delete(&Path::from(key)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// The keys under `prefix` (a directory, without a trailing slash).
    pub async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, BucketError> {
        Ok(self
            .store
            .list(Some(&Path::from(prefix)))
            .map_ok(|m| m.location.to_string())
            .try_collect::<Vec<_>>()
            .await?)
    }

    /// The keys under `prefix` with each object's last-modified time (Unix seconds,
    /// by the bucket's clock).
    pub async fn list_modified(&self, prefix: &str) -> Result<Vec<(String, u64)>, BucketError> {
        Ok(self
            .store
            .list(Some(&Path::from(prefix)))
            .map_ok(|m| {
                let secs = u64::try_from(m.last_modified.timestamp()).unwrap_or(0);
                (m.location.to_string(), secs)
            })
            .try_collect::<Vec<_>>()
            .await?)
    }

    pub async fn get_json<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, BucketError> {
        self.get_bytes(key)
            .await?
            .map(|b| serde_json::from_slice(&b).map_err(|e| decode_err(key, e)))
            .transpose()
    }

    pub async fn put_json<T: Serialize>(&self, key: &str, v: &T) -> Result<(), BucketError> {
        let bytes = serde_json::to_vec(v).map_err(|e| decode_err(key, e))?;
        self.put_bytes(key, bytes).await
    }

    pub async fn read_head(&self) -> Result<Option<Head>, BucketError> {
        self.get_json(HEAD).await
    }

    /// A plain put: the head is a cache, and the log entry is the commit point.
    pub async fn write_head(&self, head: &Head) -> Result<(), BucketError> {
        self.put_json(HEAD, head).await
    }

    /// Write `log/{e.n}` create-only. `Exists` means another writer holds `n`.
    pub async fn append_log(&self, e: &LogEntry) -> Result<(), BucketError> {
        let key = log_key(e.n);
        let bytes = to_dag_cbor(e).map_err(|err| decode_err(key.as_ref(), err))?;
        self.create_bytes(key.as_ref(), bytes).await
    }

    pub async fn get_log(&self, n: u64) -> Result<Option<LogEntry>, BucketError> {
        let key = log_key(n);
        self.get_bytes(key.as_ref())
            .await?
            .map(|b| from_dag_cbor(&b).map_err(|e| decode_err(key.as_ref(), e)))
            .transpose()
    }

    /// The first and last `n` of the contiguous run that starts at the oldest entry.
    pub async fn log_bounds(&self) -> Result<Option<(u64, u64)>, BucketError> {
        let mut ns: Vec<u64> = self
            .store
            .list(Some(&Path::from(LOG)))
            .map_ok(|m| m.location.filename().and_then(|f| f.parse::<u64>().ok()))
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .flatten()
            .collect();
        ns.sort_unstable();
        let Some(&first) = ns.first() else {
            return Ok(None);
        };
        let last = ns
            .iter()
            .zip(first..)
            .take_while(|(n, want)| **n == *want)
            .last()
            .map_or(first, |(n, _)| *n);
        Ok(Some((first, last)))
    }

    /// The `n` of the oldest entry. The log starts at 1 and nothing prunes it in
    /// production, so one HEAD usually answers; only a pruned log is listed.
    pub async fn log_first(&self) -> Result<Option<u64>, BucketError> {
        match self.store.head(&log_key(1)).await {
            Ok(_) => Ok(Some(1)),
            Err(object_store::Error::NotFound { .. }) => {
                Ok(self.log_bounds().await?.map(|(first, _)| first))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Up to `max` entries from `start`, read concurrently, cut at the first gap.
    pub async fn read_log_batch(
        &self,
        start: u64,
        max: usize,
    ) -> Result<Vec<LogEntry>, BucketError> {
        let read: Vec<Option<LogEntry>> =
            futures::stream::iter(start..start.saturating_add(max as u64))
                .map(|n| self.get_log(n))
                .buffered(max.max(1))
                .try_collect()
                .await?;
        Ok(read.into_iter().map_while(|e| e).collect())
    }

    /// The first `n` in `first..=last` whose entry has `seq > seq_exclusive`, or
    /// `last + 1` if none does: a binary search, since seqs increase with `n`.
    ///
    /// The caller guarantees `first..=last` was contiguous (A1-R6): the firehose passes
    /// the oldest entry and the writer's own `n`, and the writer only advances over a
    /// contiguous log. A search does not detect a gap inside the range; an entry
    /// missing at a probe counts as past the answer, so pruning from the front while
    /// it runs yields an `n` that is gone, which the caller's next read finds empty.
    pub async fn first_log_after(
        &self,
        first: u64,
        last: u64,
        seq_exclusive: u64,
    ) -> Result<u64, BucketError> {
        let (mut lo, mut hi) = (first, last.saturating_add(1).max(first));
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.get_log(mid).await? {
                Some(e) if e.seq <= seq_exclusive => lo = mid + 1,
                _ => hi = mid,
            }
        }
        Ok(lo)
    }

    /// Walk forward from `hint` (which exists) to the last `n` before a gap. Only
    /// `NotFound` is a gap; another error is retried, then returned, since stopping
    /// there would cut the tail short.
    pub async fn log_tail_from(&self, hint: u64) -> Result<u64, BucketError> {
        const ATTEMPTS: usize = 3;
        let mut n = hint;
        let mut failures = 0;
        loop {
            match self.store.head(&log_key(n + 1)).await {
                Ok(_) => {
                    n += 1;
                    failures = 0;
                }
                Err(object_store::Error::NotFound { .. }) => return Ok(n),
                Err(e) => {
                    failures += 1;
                    if failures == ATTEMPTS {
                        return Err(e.into());
                    }
                }
            }
        }
    }

    /// Every readable entry with `seq > seq_exclusive`, in log order.
    pub async fn read_log_from(&self, seq_exclusive: u64) -> Result<Vec<LogEntry>, BucketError> {
        let Some((first, last)) = self.log_bounds().await? else {
            return Ok(Vec::new());
        };
        self.read_log_range_after(first, last, seq_exclusive).await
    }

    /// Entries `first..=last` with `seq > seq_exclusive`, read backwards from `last` until
    /// one is at or below it (seqs increase with `n`).
    pub async fn read_log_range_after(
        &self,
        first: u64,
        last: u64,
        seq_exclusive: u64,
    ) -> Result<Vec<LogEntry>, BucketError> {
        let mut out = Vec::new();
        for n in (first..=last).rev() {
            let Some(e) = self.get_log(n).await? else {
                break;
            };
            if e.seq <= seq_exclusive {
                break;
            }
            out.push(e);
        }
        out.reverse();
        Ok(out)
    }

    /// The seq of the oldest readable entry.
    pub async fn oldest_seq(&self) -> Result<Option<u64>, BucketError> {
        match self.log_bounds().await? {
            None => Ok(None),
            Some((first, _)) => Ok(self.get_log(first).await?.map(|e| e.seq)),
        }
    }

    /// Write the full-repo CAR as of entry `n`, whose commit is `root`; returns its key.
    /// Create-only: an object already under the key is a CAR of the same commit, and
    /// is kept.
    pub async fn put_snapshot(
        &self,
        n: u64,
        root: &Cid,
        car: Vec<u8>,
    ) -> Result<String, BucketError> {
        let key = format!("snap/{n:020}-{root}.car");
        match self.create_bytes(&key, car).await {
            Ok(()) | Err(BucketError::Exists) => Ok(key),
            Err(e) => Err(e),
        }
    }

    pub async fn get_snapshot(&self, key: &str) -> Result<Vec<u8>, BucketError> {
        match self.get_bytes(key).await? {
            Some(b) => Ok(b),
            None => Err(decode_err(key, "snapshot missing")),
        }
    }

    pub async fn get_account_state(&self) -> Result<AccountState, BucketError> {
        Ok(self.get_json(ACCOUNT_STATE).await?.unwrap_or_default())
    }

    pub async fn put_account_state(&self, st: &AccountState) -> Result<(), BucketError> {
        self.put_json(ACCOUNT_STATE, st).await
    }

    /// Store a blob and its MIME type. The caller has checked that `cid` is its hash.
    /// Takes anything that becomes `Bytes` without a copy (a request body, a `Vec`).
    pub async fn put_blob(
        &self,
        cid: &Cid,
        bytes: impl Into<bytes::Bytes>,
        mime: &str,
    ) -> Result<(), BucketError> {
        self.store
            .put(
                &Path::from(format!("blobs/{cid}")),
                PutPayload::from(bytes.into()),
            )
            .await?;
        self.put_json(
            &format!("blobmeta/{cid}"),
            &BlobMeta {
                mime_type: mime.to_string(),
            },
        )
        .await
    }

    /// The CID of every stored blob, referenced by a record or not.
    pub async fn list_blobs(&self) -> Result<std::collections::BTreeSet<Cid>, BucketError> {
        Ok(self
            .store
            .list(Some(&Path::from("blobs")))
            .map_ok(|m| m.location.filename().and_then(|f| Cid::try_from(f).ok()))
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .flatten()
            .collect())
    }

    /// A blob's MIME type, size and body. The body streams from the store (HIGH-4):
    /// nothing buffers the whole blob.
    pub async fn get_blob(&self, cid: &Cid) -> Result<Option<BlobBody>, BucketError> {
        let r = match self.store.get(&Path::from(format!("blobs/{cid}"))).await {
            Ok(r) => r,
            Err(object_store::Error::NotFound { .. }) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mime = self
            .get_json::<BlobMeta>(&format!("blobmeta/{cid}"))
            .await?
            .map_or_else(|| "application/octet-stream".to_string(), |m| m.mime_type);
        Ok(Some(BlobBody {
            mime,
            size: r.meta.size,
            body: r.into_stream(),
        }))
    }

    pub async fn get_sessions(&self) -> Result<Sessions, BucketError> {
        Ok(self.get_json(SESSIONS).await?.unwrap_or_default())
    }

    pub async fn put_sessions(&self, s: &Sessions) -> Result<(), BucketError> {
        self.put_json(SESSIONS, s).await
    }

    /// The session HMAC secret, created on first read. Create-only, so two processes
    /// racing to create it agree on one.
    pub async fn session_secret(&self) -> Result<[u8; 32], BucketError> {
        self.secret(SESSION_SECRET).await
    }

    /// The OAuth secret (`secrets/oauth-hmac`), from which access-token, DPoP-nonce
    /// and CSRF keys are derived. Created on first use.
    pub async fn oauth_secret(&self) -> Result<[u8; 32], BucketError> {
        self.secret(OAUTH_SECRET).await
    }

    /// New session and OAuth secrets, overwriting the old (D4: the only overwrite
    /// either ever gets). Returns `(session, oauth)`.
    pub async fn replace_secrets(&self) -> Result<([u8; 32], [u8; 32]), BucketError> {
        let mut session = [0u8; 32];
        let mut oauth = [0u8; 32];
        OsRng.fill_bytes(&mut session);
        OsRng.fill_bytes(&mut oauth);
        self.put_bytes(SESSION_SECRET, session.to_vec()).await?;
        self.put_bytes(OAUTH_SECRET, oauth.to_vec()).await?;
        Ok((session, oauth))
    }

    /// The secrets generation: how many resets there have been (S4). Read it before
    /// the secrets, since a reset writes it after them.
    pub async fn secrets_generation(&self) -> Result<u64, BucketError> {
        Ok(self
            .list_keys(GENERATION)
            .await?
            .iter()
            .filter_map(|k| k.rsplit('/').next()?.parse::<u64>().ok())
            .max()
            .unwrap_or(0))
    }

    /// Record a reset: create the next generation's object; returns its number.
    pub async fn bump_secrets_generation(&self) -> Result<u64, BucketError> {
        loop {
            let n = self.secrets_generation().await? + 1;
            match self
                .create_bytes(&format!("{GENERATION}/{n:020}"), Vec::new())
                .await
            {
                Ok(()) => return Ok(n),
                // A concurrent reset took `n`; take the next.
                Err(BucketError::Exists) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// The 32-byte secret at `key`, created (create-only) if absent.
    async fn secret(&self, key: &str) -> Result<[u8; 32], BucketError> {
        if let Some(b) = self.get_bytes(key).await? {
            return b.try_into().map_err(|_| decode_err(key, "not 32 bytes"));
        }
        let mut s = [0u8; 32];
        OsRng.fill_bytes(&mut s);
        match self.create_bytes(key, s.to_vec()).await {
            Ok(()) => Ok(s),
            Err(BucketError::Exists) => Box::pin(self.secret(key)).await,
            Err(e) => Err(e),
        }
    }
}

/// Unix microseconds as RFC 3339 UTC with milliseconds, e.g. `2023-11-14T22:13:20.123Z`.
pub fn rfc3339(micros: u64) -> String {
    let secs = micros / 1_000_000;
    let millis = (micros % 1_000_000) / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil from days (Howard Hinnant's algorithm), for days since 1970-01-01.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

//! Permission sets: `include:` scopes resolved through Lexicon resolution (Lexicon
//! spec § Publication and Resolution): `_lexicon` TXT → DID → the authority's PDS →
//! `com.atproto.sync.getRecord` → a verified record proof.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use pdsswarm_core::crypto::PublicKey;
use pdsswarm_core::dagcbor::ipld_to_atjson;
use pdsswarm_core::sync::verify_record_proof;
use pdsswarm_core::syntax::is_valid_nsid;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::scopes::{is_atproto_did, Permission, ScopeSet};
use crate::bucket::Bucket;
use crate::identity::DidResolver;
use crate::proxy::{check_target_host, ProxyTargets};

pub const LEXICON_SCHEMA: &str = "com.atproto.lexicon.schema";
/// A cached set younger than this is used without re-resolving.
pub const FRESH_SECS: u64 = 24 * 3600;
/// A cached set older than [`FRESH_SECS`] is still used, when re-resolving fails,
/// until this age.
pub const USABLE_SECS: u64 = 90 * 24 * 3600;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LexError {
    #[error("invalid NSID {0}")]
    BadNsid(String),
    #[error("no lexicon authority for {0}")]
    NoAuthority(String),
    #[error("cannot resolve the lexicon authority: {0}")]
    Did(String),
    #[error("cannot fetch the lexicon record: {0}")]
    Fetch(String),
    #[error("invalid lexicon record proof: {0}")]
    Proof(String),
    #[error("not a valid permission set: {0}")]
    Invalid(String),
}

/// DNS TXT lookups. Each answer is one record, its character strings joined.
#[async_trait]
pub trait TxtResolver: Send + Sync {
    /// The TXT records at `name`; empty if there are none or the name doesn't exist.
    async fn txt(&self, name: &str) -> Result<Vec<String>, LexError>;
}

/// [`TxtResolver`] over the system's DNS configuration.
pub struct HickoryTxt(hickory_resolver::TokioResolver);

impl HickoryTxt {
    pub fn system() -> Result<HickoryTxt, String> {
        let r = hickory_resolver::TokioResolver::builder_tokio()
            .map_err(|e| e.to_string())?
            .build()
            .map_err(|e| e.to_string())?;
        Ok(HickoryTxt(r))
    }
}

#[async_trait]
impl TxtResolver for HickoryTxt {
    async fn txt(&self, name: &str) -> Result<Vec<String>, LexError> {
        use hickory_resolver::proto::rr::RData;
        // Fully qualified: never searched under the system's search domains.
        let fqdn = format!("{}.", name.trim_end_matches('.'));
        match self.0.txt_lookup(fqdn).await {
            Ok(l) => Ok(l
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    RData::TXT(t) => Some(
                        t.txt_data
                            .iter()
                            .map(|c| String::from_utf8_lossy(c))
                            .collect::<String>(),
                    ),
                    _ => None,
                })
                .collect()),
            Err(e) if e.is_no_records_found() || e.is_nx_domain() => Ok(Vec::new()),
            Err(e) => Err(LexError::NoAuthority(format!("{name}: {e}"))),
        }
    }
}

/// The DNS name whose TXT record names `nsid`'s authority: `_lexicon.` and the
/// NSID's authority (all but its name) reversed. Never a parent or child of it.
pub fn authority_name(nsid: &str) -> Option<String> {
    if !is_valid_nsid(nsid) {
        return None;
    }
    let mut parts: Vec<&str> = nsid.split('.').collect();
    parts.pop();
    parts.reverse();
    Some(format!("_lexicon.{}", parts.join(".")))
}

/// The DID in a `_lexicon` TXT answer: exactly one record starting `did=`.
fn authority_did(records: &[String]) -> Option<&str> {
    let mut found = records.iter().filter_map(|r| r.strip_prefix("did="));
    match (found.next(), found.next()) {
        (Some(d), None) if is_atproto_did(d) => Some(d),
        _ => None,
    }
}

/// A resolved `permission-set` lexicon. `permissions` are kept as published: an
/// entry's meaning depends on the `aud` of the `include:` that names the set.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PermissionSet {
    pub nsid: String,
    pub title: Option<String>,
    pub detail: Option<String>,
    #[serde(default)]
    pub title_lang: BTreeMap<String, String>,
    #[serde(default)]
    pub detail_lang: BTreeMap<String, String>,
    pub permissions: Vec<Value>,
}

impl PermissionSet {
    /// From a `com.atproto.lexicon.schema` record that must define `nsid`.
    pub fn from_record(nsid: &str, rec: &Value) -> Result<PermissionSet, LexError> {
        let bad = |m: &str| LexError::Invalid(format!("{nsid}: {m}"));
        if rec["$type"] != LEXICON_SCHEMA {
            return Err(bad("not a lexicon schema record"));
        }
        if rec["lexicon"] != 1 {
            return Err(bad("unsupported lexicon version"));
        }
        if rec["id"].as_str() != Some(nsid) {
            return Err(bad("the record's id does not match"));
        }
        let main = &rec["defs"]["main"];
        if main["type"] != "permission-set" {
            return Err(bad("main is not a permission-set"));
        }
        let permissions = main["permissions"]
            .as_array()
            .ok_or_else(|| bad("permissions is not an array"))?
            .clone();
        let text = |k: &str| main[k].as_str().map(str::to_string);
        let lang = |k: &str| -> BTreeMap<String, String> {
            main[k]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(l, t)| Some((l.clone(), t.as_str()?.to_string())))
                .collect()
        };
        Ok(PermissionSet {
            nsid: nsid.to_string(),
            title: text("title"),
            detail: text("detail"),
            title_lang: lang("title:lang"),
            detail_lang: lang("detail:lang"),
            permissions,
        })
    }

    /// The permissions this set grants to an `include:` with audience `aud`. Entries
    /// that are invalid, unknown, or outside the set's namespace are dropped.
    pub fn permissions(&self, aud: Option<&str>) -> Vec<Permission> {
        self.permissions
            .iter()
            .filter_map(|p| Permission::from_set_json(p, &self.nsid, aud))
            .collect()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Cached {
    set: PermissionSet,
    /// Unix seconds.
    fetched_at: u64,
}

fn cache_key(nsid: &str) -> String {
    format!("oauth/lexicons/{nsid}.json")
}

/// Resolves and caches permission sets (in memory and under `oauth/lexicons/`).
pub struct PermissionSets {
    txt: Arc<dyn TxtResolver>,
    dids: Arc<dyn DidResolver>,
    http: reqwest::Client,
    targets: ProxyTargets,
    allow_http: bool,
    bucket: Bucket,
    cache: Mutex<HashMap<String, Cached>>,
    /// S2: recent failures, `(error, at)`, so a bad include is not re-fetched.
    failed: Mutex<HashMap<String, (LexError, u64)>>,
}

/// S2: at most this many resolved sets, and as many failures, are kept in memory.
pub const CACHE_MAX: usize = 256;
/// S2: a failed resolution is answered from memory for this long.
pub const FAILURE_SECS: u64 = 300;

/// Insert into a capped map, evicting the entry with the oldest `at` when full.
fn insert_capped<V>(map: &mut HashMap<String, V>, key: &str, v: V, at: impl Fn(&V) -> u64) {
    if map.len() >= CACHE_MAX && !map.contains_key(key) {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| at(v))
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
    map.insert(key.to_string(), v);
}

impl PermissionSets {
    pub fn new(
        txt: Arc<dyn TxtResolver>,
        dids: Arc<dyn DidResolver>,
        bucket: Bucket,
        targets: ProxyTargets,
    ) -> PermissionSets {
        PermissionSets {
            txt,
            dids,
            http: super::fetch_client(targets),
            targets,
            allow_http: false,
            bucket,
            cache: Mutex::default(),
            failed: Mutex::default(),
        }
    }

    /// Accept `http://` PDS endpoints: for local mocks.
    pub fn allow_http(mut self) -> PermissionSets {
        self.allow_http = true;
        self
    }

    /// The set `nsid` names at `now` (unix seconds): cached while fresh; re-resolved
    /// when stale, falling back to the stale copy while it is usable.
    pub async fn resolve(&self, nsid: &str, now: u64) -> Result<PermissionSet, LexError> {
        let cached = self.cached(nsid).await;
        let age = |c: &Cached| now.saturating_sub(c.fetched_at);
        if let Some(c) = cached.as_ref().filter(|c| age(c) < FRESH_SECS) {
            return Ok(c.set.clone());
        }
        let recent = self
            .failures()
            .get(nsid)
            .filter(|(_, at)| now < at + FAILURE_SECS)
            .map(|(e, _)| e.clone());
        let fetched = match recent {
            Some(e) => Err(e),
            None => {
                let r = self.fetch(nsid).await;
                match &r {
                    Ok(_) => {
                        self.failures().remove(nsid);
                    }
                    Err(e) => insert_capped(&mut self.failures(), nsid, (e.clone(), now), |v| v.1),
                }
                r
            }
        };
        match fetched {
            Ok(set) => {
                let c = Cached {
                    set: set.clone(),
                    fetched_at: now,
                };
                // The bucket copy is only a cache: a failed write costs a re-fetch.
                let _ = self.bucket.put_json(&cache_key(nsid), &c).await;
                insert_capped(&mut self.lock(), nsid, c, |c| c.fetched_at);
                Ok(set)
            }
            Err(e) => match cached.filter(|c| age(c) < USABLE_SECS) {
                Some(c) => Ok(c.set),
                None => Err(e),
            },
        }
    }

    /// The permissions the `include:` values of `scopes` grant. Other values grant
    /// themselves (see [`super::scopes::Permissions::new`]).
    pub async fn expand(&self, scopes: &ScopeSet, now: u64) -> Result<Vec<Permission>, LexError> {
        let mut out = Vec::new();
        for s in scopes.includes() {
            let Some(Permission::Include { nsid, aud }) = Permission::parse(s) else {
                continue;
            };
            out.extend(self.resolve(&nsid, now).await?.permissions(aud.as_deref()));
        }
        Ok(out)
    }

    /// The in-memory entries: resolved sets, and failures.
    pub fn cache_sizes(&self) -> (usize, usize) {
        (self.lock().len(), self.failures().len())
    }

    fn failures(&self) -> std::sync::MutexGuard<'_, HashMap<String, (LexError, u64)>> {
        self.failed.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Cached>> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn cached(&self, nsid: &str) -> Option<Cached> {
        if let Some(c) = self.lock().get(nsid) {
            return Some(c.clone());
        }
        let c: Cached = self.bucket.get_json(&cache_key(nsid)).await.ok()??;
        (c.set.nsid == nsid).then_some(c)
    }

    async fn fetch(&self, nsid: &str) -> Result<PermissionSet, LexError> {
        let name = authority_name(nsid).ok_or_else(|| LexError::BadNsid(nsid.to_string()))?;
        let records = self.txt.txt(&name).await?;
        let did = authority_did(&records).ok_or_else(|| LexError::NoAuthority(name.clone()))?;
        let doc = self
            .dids
            .resolve(did)
            .await
            .map_err(|e| LexError::Did(format!("{did}: {e}")))?;
        let key = PublicKey::from_did_key(&doc.atproto_key)
            .map_err(|e| LexError::Did(format!("{did}: {e}")))?;
        let endpoint = doc
            .pds_endpoint
            .ok_or_else(|| LexError::Did(format!("{did} has no PDS")))?;
        let mut url = reqwest::Url::parse(&endpoint)
            .map_err(|e| LexError::Did(format!("{did}: bad PDS endpoint: {e}")))?;
        let scheme_ok = url.scheme() == "https" || (self.allow_http && url.scheme() == "http");
        if !scheme_ok || url.host().is_none() {
            return Err(LexError::Did(format!("{did}: unusable PDS endpoint")));
        }
        check_target_host(&url, self.targets).map_err(LexError::Did)?;
        url.set_path("/xrpc/com.atproto.sync.getRecord");
        url.query_pairs_mut()
            .clear()
            .append_pair("did", did)
            .append_pair("collection", LEXICON_SCHEMA)
            .append_pair("rkey", nsid);
        url.set_fragment(None);
        let fetch = |e: String| LexError::Fetch(format!("{nsid}: {e}"));
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| fetch(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(fetch(format!("status {}", resp.status())));
        }
        let car = super::read_capped(resp, super::MAX_FETCH_BYTES)
            .await
            .map_err(fetch)?;
        let rec = verify_record_proof(&car, did, &key, LEXICON_SCHEMA, nsid)
            .map_err(|e| LexError::Proof(format!("{nsid}: {e}")))?;
        let rec = ipld_to_atjson(&rec).map_err(|e| LexError::Invalid(format!("{nsid}: {e}")))?;
        PermissionSet::from_record(nsid, &rec)
    }
}

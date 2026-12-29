//! Service auth and proxying (spec § Keys, decided 2026-12-13; design review S7, S9, N9).
//!
//! Service-auth JWTs are signed with the repo key in [`KeySlot`](crate::keyslot::KeySlot)
//! and do **not** check the lease: an app keeps reading timelines while no lease is held.
//! A runtime with no key answers `503 KeyUnavailable`.
//!
//! The protected method set is ported from the reference PDS,
//! `bluesky-social/atproto` at `40b4a52896f013350d8da70fdd40b96bd9180924`,
//! `packages/pds/src/pipethrough.ts` (`PROTECTED_METHODS`) and
//! `packages/pds/src/api/com/atproto/server/getServiceAuth.ts`, and matched
//! case-insensitively, as there. The reference's `isPrivilegedMethod` gates app
//! passwords, which this runtime does not issue; for OAuth the chat methods follow the
//! scope instead ([`Permissions::allows_rpc`](crate::oauth::scopes::Permissions::allows_rpc)).
//!
//! The outbound `aud` is the bare service DID, as the reference proxy sends ("Phase 1"
//! of its service-auth update), because current AppViews verify that form. `did#service`
//! waits until the reference switches.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pdsswarm_core::crypto::{sign_checked, CryptoError, KeyAlg, Signer};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::error::ApiError;
use crate::identity::{DidResolver, ResolveError};
use crate::xrpc::{credentials, Credentials};
use crate::AppState;

/// The lifetime of a token minted for one proxied request, and `getServiceAuth`'s
/// default and its cap without `lxm`.
pub const PROXY_TOKEN_SECS: u64 = 60;
/// `getServiceAuth`'s cap with `lxm` (the reference's `HOUR`).
pub const MAX_SERVICE_AUTH_SECS: u64 = 3600;

/// The method a service-auth token for this PDS itself may carry (`xrpc/repo.rs`).
const UPLOAD_BLOB: &str = "com.atproto.repo.uploadBlob";

/// Reserved for direct account management: neither proxied nor service-authed.
const PROTECTED_METHODS: &[&str] = &[
    "com.atproto.admin.sendEmail",
    "com.atproto.identity.requestPlcOperationSignature",
    "com.atproto.identity.signPlcOperation",
    "com.atproto.identity.updateHandle",
    "com.atproto.server.activateAccount",
    "com.atproto.server.confirmEmail",
    "com.atproto.server.createAppPassword",
    "com.atproto.server.deactivateAccount",
    "com.atproto.server.getAccountInviteCodes",
    "com.atproto.server.getSession",
    "com.atproto.server.listAppPasswords",
    "com.atproto.server.requestAccountDelete",
    "com.atproto.server.requestEmailConfirmation",
    "com.atproto.server.requestEmailUpdate",
    "com.atproto.server.revokeAppPassword",
    "com.atproto.server.updateEmail",
];

pub fn is_protected_method(lxm: &str) -> bool {
    PROTECTED_METHODS
        .iter()
        .any(|m| m.eq_ignore_ascii_case(lxm))
}

fn jwt_alg_name(alg: KeyAlg) -> &'static str {
    match alg {
        KeyAlg::K256 => "ES256K",
        KeyAlg::P256 => "ES256",
    }
}

fn b64_json(v: &Value) -> String {
    URL_SAFE_NO_PAD.encode(v.to_string())
}

/// An inter-service JWT: `{"typ":"JWT","alg":…}`, claims `iat`, `iss`, `aud`, `exp`,
/// `lxm` (when given) and a random `jti`, signed low-S with `key` and checked before
/// it is returned.
pub fn service_auth_jwt(
    key: &dyn Signer,
    iss: &str,
    aud: &str,
    lxm: Option<&str>,
    iat: u64,
    exp: u64,
) -> Result<String, CryptoError> {
    let header = json!({"typ": "JWT", "alg": jwt_alg_name(key.public().alg())});
    let mut jti = [0u8; 16];
    OsRng.fill_bytes(&mut jti);
    let mut claims = Map::new();
    claims.insert("iat".into(), iat.into());
    claims.insert("iss".into(), iss.into());
    claims.insert("aud".into(), aud.into());
    claims.insert("exp".into(), exp.into());
    if let Some(l) = lxm {
        claims.insert("lxm".into(), l.into());
    }
    claims.insert("jti".into(), data_encoding::HEXLOWER.encode(&jti).into());
    let signing_input = format!("{}.{}", b64_json(&header), b64_json(&Value::Object(claims)));
    let sig = sign_checked(key, signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

// ---- Resolving proxy targets ----

/// Where `did#id` is served.
#[async_trait]
pub trait ServiceResolver: Send + Sync {
    async fn endpoint(&self, did: &str, id: &str) -> Result<String, ResolveError>;
}

/// The host name and port of a hostname-level `did:web`: `[A-Za-z0-9.-]+`, then
/// optionally a port of digits written `%3A`. `None` for anything else: another
/// escape, a non-ASCII or control byte, a delimiter, or a path (`did:web:host:path`
/// is not valid in atproto). The one rule for every did:web this runtime resolves
/// or mints a token for (A5-R9).
pub fn did_web_host(did: &str) -> Option<(&str, Option<&str>)> {
    let id = did.strip_prefix("did:web:")?;
    let (name, port) = match id.find('%') {
        Some(i) => {
            let (name, rest) = id.split_at(i);
            let (esc, port) = (rest.get(..3)?, rest.get(3..)?);
            let port_ok = esc.eq_ignore_ascii_case("%3a")
                && !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit());
            if !port_ok {
                return None;
            }
            (name, Some(port))
        }
        None => (id, None),
    };
    let name_ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    name_ok.then_some((name, port))
}

/// `https://{host}/.well-known/did.json` for a hostname-level `did:web`.
pub fn did_web_url(did: &str) -> Result<String, ResolveError> {
    let (name, port) = did_web_host(did)
        .ok_or_else(|| ResolveError::Malformed(format!("unsupported did:web {did}")))?;
    Ok(match port {
        Some(p) => format!("https://{name}:{p}/.well-known/did.json"),
        None => format!("https://{name}/.well-known/did.json"),
    })
}

/// The endpoint of service `id` in DID document `doc`, which must be `did`'s.
pub fn service_endpoint(doc: &Value, did: &str, id: &str) -> Result<String, ResolveError> {
    if doc["id"].as_str() != Some(did) {
        return Err(ResolveError::Malformed("document id does not match".into()));
    }
    let short = format!("#{id}");
    let full = format!("{did}#{id}");
    doc["service"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["id"].as_str().is_some_and(|i| i == short || i == full))
        .and_then(|s| s["serviceEndpoint"].as_str())
        .map(str::to_string)
        .ok_or(ResolveError::NotFound)
}

const SERVICE_CACHE_TTL: Duration = Duration::from_secs(300);
/// Default maximum byte size of a fetched `did:web` document (MED-5).
pub const MAX_DID_DOC_BYTES: usize = crate::oauth::MAX_FETCH_BYTES;
/// Default maximum number of cached `(did, service_id)` entries (MED-5).
pub const SERVICE_CACHE_MAX: usize = 1000;

/// Fetch a `did:web` document with a hard response-size cap (MED-5).
pub async fn fetch_did_doc(
    http: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<Value, ResolveError> {
    let net = |e: reqwest::Error| ResolveError::Network(e.to_string());
    let resp = http.get(url).send().await.map_err(net)?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(ResolveError::NotFound);
    }
    let resp = resp.error_for_status().map_err(net)?;
    let body = crate::oauth::read_capped(resp, max_bytes)
        .await
        .map_err(ResolveError::Malformed)?;
    serde_json::from_slice(&body).map_err(|e| ResolveError::Malformed(e.to_string()))
}

// ---- Outbound address policy (hardening H1) ----

/// Which hosts outbound requests to other services (proxying, `did:web` documents) may
/// reach. The hosts come from DID documents, which anyone can write, so by default
/// only public addresses are allowed (the reference's `isUnicastIp` and
/// `createUnicastLookup`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyTargets {
    /// Domain names only, resolving to public addresses only.
    #[default]
    PublicOnly,
    /// Anything: for tests against local mocks.
    Any,
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], len: u32) -> bool {
    let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn in_v6(ip: Ipv6Addr, net: [u16; 8], len: u32) -> bool {
    let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
    u128::from(ip) & mask == u128::from(Ipv6Addr::from(net)) & mask
}

/// IPv4 ranges that are not public unicast: ipaddr.js's special ranges.
const V4_SPECIAL: &[([u8; 4], u32)] = &[
    ([0, 0, 0, 0], 8),       // unspecified
    ([10, 0, 0, 0], 8),      // private
    ([100, 64, 0, 0], 10),   // carrier-grade NAT
    ([127, 0, 0, 0], 8),     // loopback
    ([169, 254, 0, 0], 16),  // link-local, cloud metadata
    ([172, 16, 0, 0], 12),   // private
    ([192, 0, 0, 0], 24),    // IETF protocol assignments
    ([192, 0, 2, 0], 24),    // documentation
    ([192, 31, 196, 0], 24), // AS112
    ([192, 52, 193, 0], 24), // AMT
    ([192, 88, 99, 0], 24),  // 6to4 relay
    ([192, 168, 0, 0], 16),  // private
    ([192, 175, 48, 0], 24), // AS112
    ([198, 18, 0, 0], 15),   // benchmarking
    ([198, 51, 100, 0], 24), // documentation
    ([203, 0, 113, 0], 24),  // documentation
    ([224, 0, 0, 0], 4),     // multicast
    ([240, 0, 0, 0], 4),     // reserved, broadcast
];

/// IPv6 ranges that are not public unicast: ipaddr.js's special ranges, plus the
/// deprecated IPv4-compatible block.
const V6_SPECIAL: &[([u16; 8], u32)] = &[
    ([0, 0, 0, 0, 0, 0, 0, 0], 96), // unspecified, loopback, v4-compatible
    ([0, 0, 0, 0, 0xffff, 0, 0, 0], 96), // SIIT (rfc6145)
    ([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96), // NAT64 (rfc6052)
    ([0x100, 0, 0, 0, 0, 0, 0, 0], 64), // discard
    ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23), // IETF protocol assignments (Teredo, ...)
    ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32), // documentation
    ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16), // 6to4
    ([0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 0], 48), // AS112
    ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7), // unique local
    ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10), // link-local
    ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8), // multicast
];

/// Whether `ip` is a public unicast address. IPv4-mapped IPv6 is judged as IPv4.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !V4_SPECIAL.iter().any(|(n, l)| in_v4(v4, *n, *l)),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_ip(IpAddr::V4(v4)),
            None => !V6_SPECIAL.iter().any(|(n, l)| in_v6(v6, *n, *l)),
        },
    }
}

/// A name typically used on local networks (the reference's `isLocalHostname`).
fn is_local_hostname(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let mut labels = host.rsplit('.');
    let tld = labels.next().unwrap_or_default();
    labels.next().is_none() || matches!(tld, "test" | "local" | "localhost" | "invalid" | "example")
}

/// Under [`ProxyTargets::PublicOnly`], `url`'s host must be a domain name that is not
/// local. IP literals are refused outright: no resolver sees them.
pub fn check_target_host(url: &reqwest::Url, targets: ProxyTargets) -> Result<(), String> {
    if targets == ProxyTargets::Any {
        return Ok(());
    }
    match url.host() {
        Some(url::Host::Domain(d)) if !is_local_hostname(d) => Ok(()),
        Some(url::Host::Domain(d)) => Err(format!("{d} is not a public domain")),
        Some(_) => Err("IP-literal hosts are not allowed".into()),
        None => Err("no host".into()),
    }
}

type LookupFuture = std::pin::Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>>;

/// A DNS resolver for reqwest that answers only with public addresses: a name with
/// any non-public address, or a local name, fails to resolve. Being the connector's
/// resolver, it checks the addresses actually dialled.
#[derive(Clone)]
pub struct PublicOnlyResolver {
    lookup: Arc<dyn Fn(String) -> LookupFuture + Send + Sync>,
}

impl Default for PublicOnlyResolver {
    fn default() -> Self {
        PublicOnlyResolver::with_lookup(|host: String| async move {
            Ok(tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .map(|a| a.ip())
                .collect())
        })
    }
}

impl PublicOnlyResolver {
    /// Over `lookup` (the system resolver by default).
    pub fn with_lookup<F, Fut>(lookup: F) -> PublicOnlyResolver
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'static,
    {
        PublicOnlyResolver {
            lookup: Arc::new(move |h| Box::pin(lookup(h))),
        }
    }
}

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let lookup = self.lookup.clone();
        Box::pin(async move {
            let err = |m: String| -> Box<dyn std::error::Error + Send + Sync> { m.into() };
            if is_local_hostname(&host) {
                return Err(err(format!("{host} is not a public domain")));
            }
            let ips = lookup(host.clone()).await?;
            if ips.is_empty() {
                return Err(err(format!("{host} did not resolve")));
            }
            if let Some(ip) = ips.iter().find(|ip| !is_public_ip(**ip)) {
                return Err(err(format!("{host} resolved to non-public address {ip}")));
            }
            let addrs: reqwest::dns::Addrs =
                Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// A client builder for outbound service requests under `targets`.
pub fn outbound_client(targets: ProxyTargets) -> reqwest::ClientBuilder {
    let b = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    match targets {
        ProxyTargets::PublicOnly => b.dns_resolver(Arc::new(PublicOnlyResolver::default())),
        ProxyTargets::Any => b,
    }
}

type ServiceCacheKey = (String, String);

#[derive(Default)]
struct ServiceCache {
    map: HashMap<ServiceCacheKey, (String, Instant)>,
    order: VecDeque<(ServiceCacheKey, Instant)>,
}

/// `did:plc` through the [`DidResolver`], `did:web` through its well-known document.
/// Endpoints must be `https` unless [`allow_http`](Self::allow_http) (tests only).
/// Answers are cached for five minutes, capped at [`SERVICE_CACHE_MAX`] entries by
/// default (MED-5).
pub struct DidServiceResolver {
    plc: Arc<dyn DidResolver>,
    http: reqwest::Client,
    allow_http: bool,
    targets: ProxyTargets,
    cache_cap: usize,
    cache: Mutex<ServiceCache>,
}

impl DidServiceResolver {
    pub fn new(plc: Arc<dyn DidResolver>) -> DidServiceResolver {
        DidServiceResolver {
            plc,
            http: Self::client(ProxyTargets::PublicOnly),
            allow_http: false,
            targets: ProxyTargets::PublicOnly,
            cache_cap: SERVICE_CACHE_MAX,
            cache: Mutex::default(),
        }
    }

    fn client(targets: ProxyTargets) -> reqwest::Client {
        outbound_client(targets)
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client")
    }

    /// Which hosts `did:web` documents and endpoints may name (default: public only).
    pub fn targets(mut self, targets: ProxyTargets) -> DidServiceResolver {
        self.http = Self::client(targets);
        self.targets = targets;
        self
    }

    /// Accept `http://` endpoints: for local mocks.
    pub fn allow_http(mut self) -> DidServiceResolver {
        self.allow_http = true;
        self
    }

    /// Override the maximum number of cached `(did, service_id)` entries.
    pub fn cache_cap(mut self, cap: usize) -> DidServiceResolver {
        self.cache_cap = cap;
        self
    }

    /// Test introspection: number of cached `(did, service_id)` entries.
    #[doc(hidden)]
    pub fn cache_len(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .len()
    }

    /// Test introspection: number of entries in the cache eviction queue.
    #[doc(hidden)]
    pub fn cache_queue_len(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .order
            .len()
    }

    async fn lookup(&self, did: &str, id: &str) -> Result<String, ResolveError> {
        if did.starts_with("did:plc:") {
            let d = self.plc.resolve(did).await?;
            return d
                .services
                .get(id)
                .map(|s| s.endpoint.clone())
                .ok_or(ResolveError::NotFound);
        }
        let url = did_web_url(did)?;
        if let Ok(u) = reqwest::Url::parse(&url) {
            check_target_host(&u, self.targets).map_err(ResolveError::Malformed)?;
        }
        let doc = fetch_did_doc(&self.http, &url, MAX_DID_DOC_BYTES).await?;
        service_endpoint(&doc, did, id)
    }

    fn check(&self, endpoint: String) -> Result<String, ResolveError> {
        let bad = || ResolveError::Malformed(format!("unusable service endpoint {endpoint}"));
        let url = reqwest::Url::parse(&endpoint).map_err(|_| bad())?;
        let scheme_ok = url.scheme() == "https" || (self.allow_http && url.scheme() == "http");
        if !scheme_ok || url.host().is_none() || url.query().is_some() || url.fragment().is_some() {
            return Err(bad());
        }
        check_target_host(&url, self.targets).map_err(ResolveError::Malformed)?;
        Ok(endpoint.trim_end_matches('/').to_string())
    }
}

#[async_trait]
impl ServiceResolver for DidServiceResolver {
    async fn endpoint(&self, did: &str, id: &str) -> Result<String, ResolveError> {
        let key = (did.to_string(), id.to_string());
        if let Some((e, at)) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .get(&key)
        {
            if at.elapsed() < SERVICE_CACHE_TTL {
                return Ok(e.clone());
            }
        }
        let e = self.check(self.lookup(did, id).await?)?;
        let now = Instant::now();
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        while let Some((k, at)) = cache.order.front() {
            let matches = cache.map.get(k).is_some_and(|(_, cur)| *cur == *at);
            if !matches {
                cache.order.pop_front();
                continue;
            }
            if at.elapsed() >= SERVICE_CACHE_TTL {
                let (k, _) = cache.order.pop_front().unwrap();
                cache.map.remove(&k);
                continue;
            }
            break;
        }
        if self.cache_cap == 0 {
            return Ok(e);
        }
        if !cache.map.contains_key(&key) {
            while cache.map.len() >= self.cache_cap {
                let Some((old_k, old_at)) = cache.order.pop_front() else {
                    break;
                };
                if cache.map.get(&old_k).is_some_and(|(_, cur)| *cur == old_at) {
                    cache.map.remove(&old_k);
                }
            }
        }
        cache.map.insert(key.clone(), (e.clone(), now));
        cache.order.push_back((key, now));
        if cache.order.len() > self.cache_cap.saturating_mul(2) {
            let cache = &mut *cache;
            let mut seen = HashSet::with_capacity(cache.map.len());
            cache.order.retain(|(k, at)| {
                cache.map.get(k).is_some_and(|(_, cur)| *cur == *at) && seen.insert(k.clone())
            });
        }
        Ok(e)
    }
}

// ---- Routes ----

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/xrpc/com.atproto.server.getServiceAuth",
            get(get_service_auth),
        )
        .route("/xrpc/{nsid}", any(proxy))
}

fn key_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "KeyUnavailable",
        "this runtime holds no signing key",
    )
}

fn now_secs(state: &AppState) -> u64 {
    state.clock.now_micros() / 1_000_000
}

/// A DID this runtime proxies to or mints a token for: well formed, and a did:web
/// only with a plain host ([`did_web_host`]).
fn is_target_did(s: &str) -> bool {
    is_did(s) && (!s.starts_with("did:web:") || did_web_host(s).is_some())
}

fn is_did(s: &str) -> bool {
    let mut parts = s.splitn(3, ':');
    parts.next() == Some("did")
        && parts
            .next()
            .is_some_and(|m| !m.is_empty() && m.chars().all(|c| c.is_ascii_lowercase()))
        && parts.next().is_some_and(|id| {
            !id.is_empty()
                && id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._:%-".contains(c))
                && !id.ends_with(':')
        })
}

#[derive(Deserialize)]
struct ServiceAuthParams {
    aud: Option<String>,
    lxm: Option<String>,
    exp: Option<u64>,
}

async fn get_service_auth(
    State(state): State<Arc<AppState>>,
    creds: Credentials,
    Query(p): Query<ServiceAuthParams>,
) -> Result<Json<Value>, ApiError> {
    let bad = |m: String| ApiError::bad_request("InvalidRequest", m);
    let aud = p.aud.ok_or_else(|| bad("aud is required".into()))?;
    // A5-R9: the audience is checked before any scope, so no spelling is classified.
    let aud_ok = match aud.split_once('#') {
        Some((did, id)) => is_target_did(did) && !id.is_empty(),
        None => is_target_did(&aud),
    };
    if !aud_ok {
        return Err(bad(
            "aud must be a valid atproto DID or did#serviceId reference".into(),
        ));
    }
    // N9: a method-less token is good for every method.
    let wanted = p.lxm.as_deref().filter(|l| !l.is_empty()).unwrap_or("*");
    creds.require(creds.permissions.assert_rpc(&aud, wanted))?;
    // HIGH-2b: a token for this PDS's own uploadBlob is presented without the session,
    // so the blob's type is unknown here: it needs every type.
    if aud.split('#').next() == Some(state.service_did().as_str())
        && wanted.eq_ignore_ascii_case(UPLOAD_BLOB)
    {
        creds.require(creds.permissions.assert_every_blob())?;
    }
    let now = now_secs(&state);
    let lxm = p.lxm.filter(|l| !l.is_empty());
    let exp = p.exp.unwrap_or(now + PROXY_TOKEN_SECS);
    let bad_exp = |m: &str| ApiError::bad_request("BadExpiration", m);
    if exp < now {
        return Err(bad_exp("expiration is in past"));
    }
    if exp - now > MAX_SERVICE_AUTH_SECS {
        return Err(bad_exp(
            "cannot request a token with an expiration more than an hour in the future",
        ));
    }
    if lxm.is_none() && exp - now > PROXY_TOKEN_SECS {
        return Err(bad_exp(
            "cannot request a method-less token with an expiration more than a minute in the future",
        ));
    }
    if let Some(l) = lxm.as_deref().filter(|l| is_protected_method(l)) {
        return Err(bad(format!(
            "cannot request a service auth token for the following protected method: {l}"
        )));
    }
    let key = state.keyslot.signer().ok_or_else(key_unavailable)?;
    let token = service_auth_jwt(&*key, &state.cfg.did, &aud, lxm.as_deref(), now, exp)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(json!({"token": token})))
}

/// The `did#id` a request is proxied to: its `atproto-proxy` header, else the
/// configured AppView. Also the `aud` its `rpc` permission is checked against (N10).
pub fn proxy_target(state: &AppState, headers: &HeaderMap) -> Result<(String, String), ApiError> {
    let target = match headers.get("atproto-proxy") {
        Some(h) => h
            .to_str()
            .map_err(|_| ApiError::bad_request("InvalidRequest", "invalid proxy header"))?,
        None => state.cfg.appview.as_str(),
    };
    let (did, id) = parse_proxy_target(target)?;
    Ok((did.to_string(), id.to_string()))
}

/// `did#id` from an `atproto-proxy` header (or the configured AppView).
fn parse_proxy_target(v: &str) -> Result<(&str, &str), ApiError> {
    let bad = |m: &str| ApiError::bad_request("InvalidRequest", m);
    let (did, id) = v
        .split_once('#')
        .ok_or_else(|| bad("no service id specified in proxy header"))?;
    if did.is_empty() {
        return Err(bad("no did specified in proxy header"));
    }
    if id.is_empty() {
        return Err(bad("no service id specified in proxy header"));
    }
    if id.contains('#') || v.contains(' ') || !is_target_did(did) {
        return Err(bad("invalid proxy header format"));
    }
    Ok((did, id))
}

fn is_nsid(s: &str) -> bool {
    let segs: Vec<&str> = s.split('.').collect();
    segs.len() >= 3
        && segs.iter().all(|seg| {
            !seg.is_empty() && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Request headers passed to the target, besides auth and the body's own.
const REQ_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "atproto-accept-labelers",
    "x-bsky-topics",
];
const BODY_HEADERS: &[&str] = &["content-type", "content-encoding", "content-length"];
/// Response headers passed back (the reference's `responseHeaders`).
const RES_HEADERS: &[&str] = &[
    "content-length",
    "content-encoding",
    "content-type",
    "content-language",
    "atproto-repo-rev",
    "atproto-content-labelers",
    "retry-after",
];

async fn proxy(
    State(state): State<Arc<AppState>>,
    Path(nsid): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match forward(&state, &nsid, method, &uri, &headers, body).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn forward(
    state: &AppState,
    nsid: &str,
    method: Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    if !is_nsid(nsid) {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "MethodNotImplemented",
            "Method Not Implemented",
        ));
    }
    if method != Method::GET && method != Method::HEAD && method != Method::POST {
        return Err(ApiError::bad_request(
            "InvalidRequest",
            "XRPC requests only supports GET and POST",
        ));
    }
    if is_protected_method(nsid) {
        return Err(ApiError::bad_request("InvalidToken", "Bad token method"));
    }
    // N10: the target is parsed before authorizing; it is the `rpc` audience.
    let (did, id) = proxy_target(state, headers)?;
    let creds = credentials::authenticate(state, &method, uri.path(), headers).await?;
    creds.require(creds.permissions.assert_rpc(&format!("{did}#{id}"), nsid))?;
    let (did, id) = (did.as_str(), id.as_str());
    let key = state.keyslot.signer().ok_or_else(key_unavailable)?;
    let endpoint = state.services.endpoint(did, id).await.map_err(|e| {
        ApiError::bad_request(
            "InvalidRequest",
            format!("could not resolve proxy target: {e}"),
        )
    })?;
    // Whatever resolved it, the host must pass the policy: the client's resolver never
    // sees an IP literal.
    reqwest::Url::parse(&endpoint)
        .map_err(|e| e.to_string())
        .and_then(|u| check_target_host(&u, state.proxy_targets))
        .map_err(|e| ApiError::bad_request("InvalidRequest", format!("proxy target: {e}")))?;
    let now = now_secs(state);
    let jwt = service_auth_jwt(
        &*key,
        &state.cfg.did,
        did,
        Some(nsid),
        now,
        now + PROXY_TOKEN_SECS,
    )
    .map_err(|e| ApiError::internal(e.to_string()))?;
    let path = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
    let mut out = HeaderMap::new();
    let body_headers: &[&str] = if method == Method::POST {
        BODY_HEADERS
    } else {
        &[]
    };
    for (name, v) in headers {
        let n = name.as_str();
        if REQ_HEADERS.contains(&n) || body_headers.contains(&n) || n.starts_with("x-atproto-") {
            out.append(name.clone(), v.clone());
        }
    }
    let mut req = state
        .proxy_http
        .request(method.clone(), format!("{endpoint}{path}"))
        .headers(out)
        .bearer_auth(jwt);
    if method == Method::POST {
        req = req.body(reqwest::Body::wrap_stream(body.into_data_stream()));
    }
    let upstream = req.send().await.map_err(|e| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "UpstreamFailure",
            format!("proxy request failed: {e}"),
        )
    })?;
    let mut resp = Response::builder().status(upstream.status().as_u16());
    for name in RES_HEADERS {
        for v in upstream.headers().get_all(*name) {
            resp = resp.header(*name, v.as_bytes());
        }
    }
    resp.body(Body::from_stream(upstream.bytes_stream()))
        .map_err(|e| ApiError::internal(e.to_string()))
}

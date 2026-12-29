//! OAuth clients: discoverable client metadata (fetched from the `client_id` URL),
//! virtual metadata for `http://localhost` development clients, redirect URI rules
//! and `private_key_jwt` client assertions (atproto OAuth spec § Clients).

use std::collections::HashMap;
use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::Value;

use super::dpop::jwk_thumbprint;
use super::scopes::ScopeSet;
use crate::auth::JtiCache;
use crate::proxy::{check_target_host, ProxyTargets};

/// Client metadata (and a `jwks_uri`'s keys) are reused this long.
pub const METADATA_CACHE_SECS: u64 = 600;
/// A client assertion's `iat` may be this far from now.
pub const ASSERTION_MAX_AGE_SECS: u64 = 60;
/// Maximum byte length of a client assertion's `jti` stored in the replay cache (MED-5).
pub const MAX_JTI_BYTES: usize = 256;
pub const LOOPBACK_ORIGIN: &str = "http://localhost";
pub const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const CACHE_CAP: usize = 1000;

/// The client an assertion claims to be (`iss`, when it equals `sub`), read without
/// verifying it: only to find the metadata it is then verified against (RFC 7523
/// §2.2, a request without `client_id`).
pub fn assertion_client_id(assertion: &str) -> Option<String> {
    let payload = assertion.split('.').nth(1)?;
    let b = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let v: Value = serde_json::from_slice(&b).ok()?;
    let iss = v["iss"].as_str()?;
    (v["sub"].as_str() == Some(iss)).then(|| iss.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ClientError {
    #[error("invalid client_id: {0}")]
    InvalidClientId(String),
    #[error("invalid client metadata: {0}")]
    InvalidMetadata(String),
    #[error("invalid redirect_uri: {0}")]
    InvalidRedirectUri(String),
    #[error("client authentication failed: {0}")]
    InvalidClient(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplicationType {
    Web,
    Native,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMethod {
    None,
    PrivateKeyJwt,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClientMetadata {
    pub client_id: String,
    pub application_type: ApplicationType,
    pub grant_types: Vec<String>,
    pub scope: ScopeSet,
    pub response_types: Vec<String>,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: AuthMethod,
    /// The client's public keys (`jwks`, or `jwks_uri` fetched); empty for public
    /// clients.
    pub keys: Vec<Value>,
    pub jwks_uri: Option<String>,
    pub dpop_bound_access_tokens: bool,
    pub client_name: Option<String>,
    pub client_uri: Option<String>,
    /// An `http://localhost` development client.
    pub loopback: bool,
}

impl ClientMetadata {
    pub fn is_confidential(&self) -> bool {
        self.token_endpoint_auth_method == AuthMethod::PrivateKeyJwt
    }

    /// Whether the client may use refresh tokens (S15).
    pub fn allows_refresh(&self) -> bool {
        self.grant_types.iter().any(|g| g == "refresh_token")
    }

    /// The redirect URI to use when a request names none: the only one registered.
    pub fn default_redirect_uri(&self) -> Option<&str> {
        match &self.redirect_uris[..] {
            [one] => Some(one),
            _ => None,
        }
    }
}

/// A verified client assertion.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClientAuth {
    pub kid: String,
    pub alg: String,
    /// The SHA-256 thumbprint of the key that signed it.
    pub jkt: String,
}

fn bad_md(m: impl Into<String>) -> ClientError {
    ClientError::InvalidMetadata(m.into())
}

fn bad_redirect(m: impl Into<String>) -> ClientError {
    ClientError::InvalidRedirectUri(m.into())
}

/// `localhost`, a single label, or a reserved TLD (the reference's
/// `isLocalHostname`).
fn is_local_hostname(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    let Some(tld) = parts.last().filter(|_| parts.len() >= 2) else {
        return true;
    };
    matches!(
        tld.to_ascii_lowercase().as_str(),
        "test" | "local" | "localhost" | "invalid" | "example"
    )
}

fn is_loopback_ip(u: &url::Url) -> bool {
    matches!(u.host_str(), Some("127.0.0.1") | Some("[::1]"))
}

fn reverse_domain(host: &str) -> String {
    host.split('.').rev().collect::<Vec<_>>().join(".")
}

/// A discoverable `client_id`: a canonical `https` URL with a path, no
/// credentials, fragment, port or IP host.
pub fn parse_discoverable_client_id(id: &str) -> Result<url::Url, ClientError> {
    let bad = |m: &str| ClientError::InvalidClientId(format!("{id}: {m}"));
    let u = url::Url::parse(id).map_err(|_| bad("not a URL"))?;
    if u.scheme() != "https" {
        return Err(bad("must be https"));
    }
    if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
        return Err(bad("must not have credentials or a fragment"));
    }
    if !matches!(u.host(), Some(url::Host::Domain(_))) {
        return Err(bad("the host must be a domain name"));
    }
    if u.port().is_some() {
        return Err(bad("must not have a port"));
    }
    if u.path() == "/" || u.path().ends_with('/') {
        return Err(bad("must have a path not ending in /"));
    }
    if u.as_str() != id {
        return Err(bad("must be in canonical form"));
    }
    Ok(u)
}

/// The query of a loopback `client_id` (`http://localhost[/][?…]`), or `None` if it
/// is not one.
fn loopback_query(id: &str) -> Option<&str> {
    let rest = id.strip_prefix(LOOPBACK_ORIGIN)?;
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    if rest.is_empty() {
        return Some("");
    }
    rest.strip_prefix('?')
}

/// A loopback redirect URI: `http` on `127.0.0.1` or `[::1]`.
fn check_loopback_redirect(uri: &str) -> Result<url::Url, ClientError> {
    let u = url::Url::parse(uri).map_err(|_| bad_redirect(uri))?;
    if u.scheme() != "http" || !is_loopback_ip(&u) {
        return Err(bad_redirect(format!(
            "{uri}: must be http://127.0.0.1 or http://[::1]"
        )));
    }
    Ok(u)
}

/// The virtual metadata of a loopback client (OAuth spec § Localhost Client
/// Development).
pub fn loopback_metadata(id: &str) -> Result<ClientMetadata, ClientError> {
    let bad = |m: String| ClientError::InvalidClientId(format!("{id}: {m}"));
    let query = loopback_query(id).ok_or_else(|| bad("not a loopback client id".into()))?;
    if query.contains('#') {
        return Err(bad("must not have a fragment".into()));
    }
    let mut scope = None;
    let mut redirect_uris = Vec::new();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        match &*k {
            "scope" if scope.is_none() => scope = Some(v.into_owned()),
            "redirect_uri" => {
                check_loopback_redirect(&v)?;
                redirect_uris.push(v.into_owned());
            }
            other => return Err(bad(format!("unexpected parameter {other}"))),
        }
    }
    let scope = ScopeSet::parse(scope.as_deref().unwrap_or("atproto"))
        .map_err(|e| bad(format!("scope: {e}")))?;
    if redirect_uris.is_empty() {
        redirect_uris = vec!["http://127.0.0.1/".into(), "http://[::1]/".into()];
    }
    Ok(ClientMetadata {
        client_id: id.to_string(),
        application_type: ApplicationType::Native,
        grant_types: vec!["authorization_code".into(), "refresh_token".into()],
        scope,
        response_types: vec!["code".into()],
        redirect_uris,
        token_endpoint_auth_method: AuthMethod::None,
        keys: Vec::new(),
        jwks_uri: None,
        dpop_bound_access_tokens: true,
        client_name: None,
        client_uri: None,
        loopback: true,
    })
}

fn strings(v: &Value, key: &str, default: &[&str]) -> Result<Vec<String>, ClientError> {
    let out: Vec<String> = match &v[key] {
        Value::Null => default.iter().map(|s| s.to_string()).collect(),
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_str().map(str::to_string))
            .collect::<Option<_>>()
            .ok_or_else(|| bad_md(format!("{key} must be strings")))?,
        _ => return Err(bad_md(format!("{key} must be an array"))),
    };
    if out.iter().enumerate().any(|(i, s)| out[..i].contains(s)) {
        return Err(bad_md(format!("duplicate {key}")));
    }
    Ok(out)
}

fn opt_str(v: &Value, key: &str) -> Result<Option<String>, ClientError> {
    match &v[key] {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        _ => Err(bad_md(format!("{key} must be a string"))),
    }
}

/// Validate a registered redirect URI for a client of `app` type with id `client`.
fn check_registered_redirect(
    uri: &str,
    app: ApplicationType,
    client: &url::Url,
) -> Result<(), ClientError> {
    let u = url::Url::parse(uri).map_err(|_| bad_redirect(uri))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(bad_redirect(format!("{uri}: must not have credentials")));
    }
    let native = app == ApplicationType::Native;
    match u.scheme() {
        "https" => {
            let host = u.host_str().unwrap_or("");
            if host == "localhost" || is_loopback_ip(&u) || is_local_hostname(host) {
                return Err(bad_redirect(format!("{uri}: local host")));
            }
            // The plan restricts a native client's https redirects to its own
            // origin (the reference and spec allow any https URL).
            if native && u.origin() != client.origin() {
                return Err(bad_redirect(format!(
                    "{uri}: a native client's https redirect must be on the client_id origin"
                )));
            }
            Ok(())
        }
        "http" => Err(bad_redirect(format!(
            "{uri}: http is only for loopback development clients"
        ))),
        scheme if scheme.contains('.') => {
            if !native {
                return Err(bad_redirect(format!(
                    "{uri}: custom schemes are for native clients"
                )));
            }
            let expected = reverse_domain(client.host_str().unwrap_or(""));
            if scheme != expected {
                return Err(bad_redirect(format!(
                    "{uri}: the scheme must be {expected}"
                )));
            }
            let after = &uri[scheme.len() + 1..];
            if !after.starts_with('/') || after.starts_with("//") || u.host().is_some() {
                return Err(bad_redirect(format!("{uri}: must be {scheme}:/path")));
            }
            Ok(())
        }
        _ => Err(bad_redirect(format!("{uri}: unsupported scheme"))),
    }
}

/// Validate fetched metadata for discoverable client `id`.
pub fn validate_metadata(id: &str, v: &Value) -> Result<ClientMetadata, ClientError> {
    let client = parse_discoverable_client_id(id)?;
    if !v.is_object() {
        return Err(bad_md("not an object"));
    }
    if v["client_id"].as_str() != Some(id) {
        return Err(bad_md(
            "client_id does not match the URL it was fetched from",
        ));
    }
    if !v["jwks"].is_null() && !v["jwks_uri"].is_null() {
        return Err(bad_md("jwks and jwks_uri are mutually exclusive"));
    }
    let scope = opt_str(v, "scope")?.ok_or_else(|| bad_md("scope is required"))?;
    let values: Vec<&str> = scope.split(' ').collect();
    if values
        .iter()
        .enumerate()
        .any(|(i, s)| values[..i].contains(s))
    {
        return Err(bad_md("duplicate scope"));
    }
    let scope = ScopeSet::parse(&scope).map_err(|e| bad_md(format!("scope: {e}")))?;
    let grant_types = strings(v, "grant_types", &["authorization_code"])?;
    for g in &grant_types {
        if !matches!(g.as_str(), "authorization_code" | "refresh_token") {
            return Err(bad_md(format!("unsupported grant type {g}")));
        }
    }
    let response_types = strings(v, "response_types", &["code"])?;
    if !response_types.iter().any(|r| r == "code") {
        return Err(bad_md("response_types must include code"));
    }
    if !grant_types.iter().any(|g| g == "authorization_code") {
        return Err(bad_md("grant_types must include authorization_code"));
    }
    if v["dpop_bound_access_tokens"] != true {
        return Err(bad_md("dpop_bound_access_tokens must be true"));
    }
    let application_type = match opt_str(v, "application_type")?.as_deref() {
        None | Some("web") => ApplicationType::Web,
        Some("native") => ApplicationType::Native,
        Some(o) => return Err(bad_md(format!("unknown application_type {o}"))),
    };
    let signing_alg = opt_str(v, "token_endpoint_auth_signing_alg")?;
    let jwks_uri = opt_str(v, "jwks_uri")?;
    let keys = match &v["jwks"] {
        Value::Null => Vec::new(),
        j => j["keys"]
            .as_array()
            .cloned()
            .ok_or_else(|| bad_md("jwks must have keys"))?,
    };
    let token_endpoint_auth_method = match opt_str(v, "token_endpoint_auth_method")?.as_deref() {
        Some("none") => {
            if signing_alg.is_some() {
                return Err(bad_md("auth method none takes no signing alg"));
            }
            AuthMethod::None
        }
        Some("private_key_jwt") => {
            if keys.is_empty() && jwks_uri.is_none() {
                return Err(bad_md("private_key_jwt requires jwks or jwks_uri"));
            }
            // ES256 is the only client-assertion algorithm this server verifies.
            if signing_alg.as_deref() != Some("ES256") {
                return Err(bad_md("token_endpoint_auth_signing_alg must be ES256"));
            }
            AuthMethod::PrivateKeyJwt
        }
        other => {
            return Err(bad_md(format!(
                "unsupported token_endpoint_auth_method {}",
                other.unwrap_or("(default client_secret_basic)")
            )))
        }
    };
    if application_type == ApplicationType::Native && token_endpoint_auth_method != AuthMethod::None
    {
        return Err(bad_md("native clients must use auth method none"));
    }
    let redirect_uris = strings(v, "redirect_uris", &[])?;
    if redirect_uris.is_empty() {
        return Err(bad_md("at least one redirect_uri is required"));
    }
    for r in &redirect_uris {
        check_registered_redirect(r, application_type, &client)?;
    }
    let client_uri = opt_str(v, "client_uri")?;
    if let Some(cu) = &client_uri {
        let u = url::Url::parse(cu).map_err(|_| bad_md("client_uri is not a URL"))?;
        let parent = if u.path().ends_with('/') {
            u.path().to_string()
        } else {
            format!("{}/", u.path())
        };
        if u.origin() != client.origin()
            || (u.path() != client.path() && !client.path().starts_with(&parent))
        {
            return Err(bad_md("client_uri must be a parent of the client_id"));
        }
    }
    Ok(ClientMetadata {
        client_id: id.to_string(),
        application_type,
        grant_types,
        scope,
        response_types,
        redirect_uris,
        token_endpoint_auth_method,
        keys,
        jwks_uri,
        dpop_bound_access_tokens: true,
        client_name: opt_str(v, "client_name").ok().flatten(),
        client_uri,
        loopback: false,
    })
}

/// Whether `requested` matches `registered` (RFC 8252 § 8.4): exactly, or for a
/// loopback IP in everything but the port (the spec ignores loopback ports, also
/// when the registered URI names one).
fn redirect_matches(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    let (Ok(r), Ok(q)) = (url::Url::parse(registered), url::Url::parse(requested)) else {
        return false;
    };
    is_loopback_ip(&r)
        && r.scheme() == q.scheme()
        && r.host_str() == q.host_str()
        && r.path() == q.path()
        && r.query() == q.query()
        && r.fragment() == q.fragment()
        && q.username().is_empty()
        && q.password().is_none()
}

/// `uri` is one of the client's redirect URIs.
pub fn check_redirect_uri(md: &ClientMetadata, uri: &str) -> Result<(), ClientError> {
    if md.redirect_uris.iter().any(|r| redirect_matches(r, uri)) {
        Ok(())
    } else {
        Err(bad_redirect(format!("{uri} is not registered")))
    }
}

/// Fetches, validates and caches client metadata.
pub struct Clients {
    http: reqwest::Client,
    targets: ProxyTargets,
    /// Tests only: fetch `https://{host}{path}` from `{base}/{host}{path}`.
    mock_base: Option<String>,
    cache: Mutex<HashMap<String, (ClientMetadata, u64)>>,
    jtis: JtiCache,
}

impl Clients {
    pub fn new(targets: ProxyTargets) -> Clients {
        Clients {
            http: super::fetch_client(targets),
            targets,
            mock_base: None,
            cache: Mutex::default(),
            jtis: JtiCache::default(),
        }
    }

    /// Tests only: fetch every `https://{host}{path}` from `{base}/{host}{path}`.
    pub fn via_mock(mut self, base: &str) -> Clients {
        self.mock_base = Some(base.trim_end_matches('/').to_string());
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, (ClientMetadata, u64)>> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The metadata of `client_id` at `now` (unix seconds).
    pub async fn get(&self, client_id: &str, now: u64) -> Result<ClientMetadata, ClientError> {
        if loopback_query(client_id).is_some() {
            return loopback_metadata(client_id);
        }
        if let Some((md, at)) = self.lock().get(client_id) {
            if now.saturating_sub(*at) < METADATA_CACHE_SECS {
                return Ok(md.clone());
            }
        }
        let url = parse_discoverable_client_id(client_id)?;
        let doc = self
            .fetch_json(&url)
            .await
            .map_err(|e| bad_md(format!("{client_id}: {e}")))?;
        let mut md = validate_metadata(client_id, &doc)?;
        if let Some(uri) = &md.jwks_uri {
            let u = url::Url::parse(uri)
                .ok()
                .filter(|u| u.scheme() == "https")
                .ok_or_else(|| bad_md("jwks_uri must be an https URL"))?;
            let jwks = self
                .fetch_json(&u)
                .await
                .map_err(|e| bad_md(format!("jwks_uri: {e}")))?;
            md.keys = jwks["keys"]
                .as_array()
                .cloned()
                .ok_or_else(|| bad_md("jwks_uri has no keys"))?;
        }
        let mut cache = self.lock();
        if cache.len() >= CACHE_CAP {
            cache.retain(|_, (_, at)| now.saturating_sub(*at) < METADATA_CACHE_SECS);
            if cache.len() >= CACHE_CAP {
                cache.clear();
            }
        }
        cache.insert(client_id.to_string(), (md.clone(), now));
        Ok(md)
    }

    /// GET `url` as JSON: status exactly 200, `application/json`, at most 1 MiB, no
    /// redirects.
    async fn fetch_json(&self, url: &url::Url) -> Result<Value, String> {
        let target = match &self.mock_base {
            Some(base) => url::Url::parse(&format!(
                "{base}/{}{}",
                url.host_str().unwrap_or(""),
                url.path()
            ))
            .map_err(|e| e.to_string())?,
            None => {
                check_target_host(url, self.targets)?;
                url.clone()
            }
        };
        let resp = self
            .http
            .get(target)
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err(format!("status {}", resp.status()));
        }
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let media = ct.split(';').next().unwrap_or("").trim();
        if !media.eq_ignore_ascii_case("application/json") {
            return Err(format!("content-type {ct:?}"));
        }
        let body = super::read_capped(resp, super::MAX_FETCH_BYTES).await?;
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }

    /// Verify a `private_key_jwt` assertion from `md` for this server (`issuer`) at
    /// `now`: ES256, a `kid` in the client's keys, `iss` = `sub` = `client_id`,
    /// `aud` = `issuer`, `iat` within 60 s, `exp` (if any) in the future, and a
    /// `jti` not seen before.
    pub fn verify_assertion(
        &self,
        md: &ClientMetadata,
        assertion: &str,
        issuer: &str,
        now: u64,
    ) -> Result<ClientAuth, ClientError> {
        let bad = |m: &str| ClientError::InvalidClient(m.to_string());
        if md.token_endpoint_auth_method != AuthMethod::PrivateKeyJwt {
            return Err(bad("the client does not use private_key_jwt"));
        }
        let mut parts = assertion.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad("malformed assertion"));
        };
        let json = |seg: &str| -> Result<Value, ClientError> {
            let b = URL_SAFE_NO_PAD
                .decode(seg)
                .map_err(|_| bad("malformed assertion"))?;
            serde_json::from_slice(&b).map_err(|_| bad("malformed assertion"))
        };
        let header = json(h)?;
        if header["alg"] != "ES256" {
            return Err(bad("assertion alg must be ES256"));
        }
        let kid = header["kid"]
            .as_str()
            .ok_or_else(|| bad("assertion kid required"))?;
        let jwk = md
            .keys
            .iter()
            .find(|k| k["kid"] == kid)
            .ok_or_else(|| bad("unknown kid"))?;
        let usable = jwk["kty"] == "EC"
            && jwk["crv"] == "P-256"
            && jwk.get("d").is_none()
            && (jwk["use"].is_null() || jwk["use"] == "sig")
            && (jwk["alg"].is_null() || jwk["alg"] == "ES256");
        let (Some(x), Some(y)) = (jwk["x"].as_str(), jwk["y"].as_str()) else {
            return Err(bad("unusable key"));
        };
        let coord =
            |c: &str| -> Option<[u8; 32]> { URL_SAFE_NO_PAD.decode(c).ok()?.try_into().ok() };
        let (Some(xb), Some(yb), true) = (coord(x), coord(y), usable) else {
            return Err(bad("unusable key"));
        };
        let point = p256::EncodedPoint::from_affine_coordinates(&xb.into(), &yb.into(), false);
        let key = VerifyingKey::from_encoded_point(&point).map_err(|_| bad("unusable key"))?;
        let sig = URL_SAFE_NO_PAD
            .decode(s)
            .ok()
            .and_then(|b| Signature::from_slice(&b).ok())
            .ok_or_else(|| bad("malformed signature"))?;
        key.verify(format!("{h}.{p}").as_bytes(), &sig)
            .map_err(|_| bad("bad signature"))?;
        let c = json(p)?;
        if c["iss"] != md.client_id.as_str() || c["sub"] != md.client_id.as_str() {
            return Err(bad("iss and sub must be the client_id"));
        }
        let aud_ok = match &c["aud"] {
            Value::String(a) => a == issuer,
            Value::Array(a) => a.iter().any(|x| x == issuer),
            _ => false,
        };
        if !aud_ok {
            return Err(bad("aud must be this server"));
        }
        let iat = c["iat"].as_u64().ok_or_else(|| bad("iat required"))?;
        if iat.abs_diff(now) > ASSERTION_MAX_AGE_SECS {
            return Err(bad("iat out of range"));
        }
        if let Some(exp) = c.get("exp").filter(|e| !e.is_null()) {
            if exp.as_u64().is_none_or(|e| e <= now) {
                return Err(bad("assertion expired"));
            }
        }
        let jti = c["jti"]
            .as_str()
            .filter(|j| !j.is_empty())
            .ok_or_else(|| bad("jti required"))?;
        if jti.len() > MAX_JTI_BYTES {
            return Err(bad("jti too long"));
        }
        let live_until = iat + ASSERTION_MAX_AGE_SECS + 1;
        if !self.jtis.insert(
            &format!("{}:{jti}", md.client_id),
            live_until.max(now + 1),
            now,
        ) {
            return Err(bad("assertion jti replayed"));
        }
        Ok(ClientAuth {
            kid: kid.to_string(),
            alg: "ES256".into(),
            jkt: jwk_thumbprint(x, y),
        })
    }
}

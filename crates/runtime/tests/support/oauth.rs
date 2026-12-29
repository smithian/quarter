//! OAuth test support: a mock lexicon authority (TXT records, DID documents and a PDS
//! serving signed record proofs).
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::car::write_car;
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::dagcbor::atjson_to_ipld;
use pdsswarm_core::repo::{Repo, WriteOp};
use pdsswarm_core::tid::Tid;
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::identity::{DidData, DidDocResolver, MemoryResolver};
use pdsswarm_runtime::oauth::lexicon::{LexError, PermissionSets, TxtResolver, LEXICON_SCHEMA};
use pdsswarm_runtime::proxy::ProxyTargets;
use serde::Deserialize;
use serde_json::{json, Value};

use super::T;

/// TXT records from a map.
#[derive(Default)]
pub struct MockTxt(Mutex<HashMap<String, Vec<String>>>);

impl MockTxt {
    pub fn set(&self, name: &str, records: &[&str]) {
        self.0.lock().unwrap().insert(
            name.to_string(),
            records.iter().map(|s| s.to_string()).collect(),
        );
    }
}

#[async_trait]
impl TxtResolver for MockTxt {
    async fn txt(&self, name: &str) -> Result<Vec<String>, LexError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .unwrap_or_default())
    }
}

struct Authority {
    did: String,
    key: SigningKey,
    store: MemoryBlockStore,
    repo: Repo,
    rev: u64,
    up: bool,
    tamper: bool,
    /// The `did:web` document, if the authority is a `did:web`.
    web_doc: Option<Value>,
}

type Shared = Arc<Mutex<Authority>>;

/// One lexicon authority: its DID, its PDS on a local port, the TXT records that
/// name it, and a resolver for its DID.
pub struct MockLexiconAuthority {
    pub did: String,
    pub url: String,
    pub txt: Arc<MockTxt>,
    pub plc: Arc<MemoryResolver>,
    state: Shared,
}

pub const LEX_DID: &str = "did:plc:lexauthority234567abcdef";

impl MockLexiconAuthority {
    /// A `did:plc` authority.
    pub async fn start() -> MockLexiconAuthority {
        Self::start_with(false).await
    }

    /// A `did:web:localhost%3A{port}` authority serving its own DID document.
    pub async fn start_web() -> MockLexiconAuthority {
        Self::start_with(true).await
    }

    async fn start_with(web: bool) -> MockLexiconAuthority {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://localhost:{port}");
        let did = if web {
            format!("did:web:localhost%3A{port}")
        } else {
            LEX_DID.to_string()
        };
        let key = SigningKey::generate(KeyAlg::K256, &mut rand_core::OsRng);
        let mut store = MemoryBlockStore::new();
        let repo = Repo::create(&mut store, &did, &key, Tid::from_parts(T, 0)).unwrap();
        let web_doc = web.then(|| {
            json!({
                "id": did,
                "alsoKnownAs": ["at://lexicons.test"],
                "verificationMethod": [{
                    "id": format!("{did}#atproto"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": key.public().to_did_key().strip_prefix("did:key:").unwrap(),
                }],
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": url,
                }],
            })
        });
        let plc = Arc::new(MemoryResolver::default());
        if !web {
            plc.set(DidData {
                did: did.clone(),
                rotation_keys: vec![],
                atproto_key: key.public().to_did_key(),
                handle: Some("lexicons.test".into()),
                pds_endpoint: Some(url.clone()),
                services: Default::default(),
            });
        }
        let state: Shared = Arc::new(Mutex::new(Authority {
            did: did.clone(),
            key,
            store,
            repo,
            rev: 0,
            up: true,
            tamper: false,
            web_doc,
        }));
        let app = Router::new()
            .route("/xrpc/com.atproto.sync.getRecord", get(get_record))
            .route("/.well-known/did.json", get(did_json))
            .with_state(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        MockLexiconAuthority {
            did,
            url,
            txt: Arc::default(),
            plc,
            state,
        }
    }

    /// Point `_lexicon.<authority>` at this DID.
    pub fn link(&self, txt_name: &str) {
        self.txt.set(txt_name, &[&format!("did={}", self.did)]);
    }

    /// Publish `record` as the schema record for `nsid` (create or update).
    pub fn publish_record(&self, nsid: &str, record: Value) {
        let mut a = self.state.lock().unwrap();
        a.rev += 1;
        let path = format!("{LEXICON_SCHEMA}/{nsid}");
        let exists = a.repo.mst.get(&a.store, &path).unwrap().is_some();
        let record = atjson_to_ipld(&record).unwrap();
        let (collection, rkey) = (LEXICON_SCHEMA.to_string(), nsid.to_string());
        let op = if exists {
            WriteOp::Update {
                collection,
                rkey,
                record,
            }
        } else {
            WriteOp::Create {
                collection,
                rkey,
                record,
            }
        };
        let rev = Tid::from_parts(T + a.rev, 0);
        let Authority {
            store, repo, key, ..
        } = &mut *a;
        let (next, _) = repo.apply_writes(store, &[op], key, rev).unwrap();
        a.repo = next;
    }

    /// Publish a `permission-set` lexicon `nsid` whose main def is `main`, and link
    /// its authority.
    pub fn publish_set(&self, nsid: &str, main: Value) {
        self.publish_record(
            nsid,
            json!({"$type": LEXICON_SCHEMA, "lexicon": 1, "id": nsid, "defs": {"main": main}}),
        );
        let mut parts: Vec<&str> = nsid.split('.').collect();
        parts.pop();
        parts.reverse();
        self.link(&format!("_lexicon.{}", parts.join(".")));
    }

    /// While false, the PDS answers 503.
    pub fn set_up(&self, up: bool) {
        self.state.lock().unwrap().up = up;
    }

    /// Alter one byte of the record block in every proof served.
    pub fn tamper_records(&self, on: bool) {
        self.state.lock().unwrap().tamper = on;
    }

    /// Re-sign the repo with a key the DID document does not list.
    pub fn rotate_signing_key_secretly(&self) {
        let mut a = self.state.lock().unwrap();
        a.key = SigningKey::generate(KeyAlg::K256, &mut rand_core::OsRng);
        a.rev += 1;
        let rev = Tid::from_parts(T + a.rev, 0);
        let Authority {
            store, repo, key, ..
        } = &mut *a;
        let (next, _) = repo.apply_writes(store, &[], key, rev).unwrap();
        a.repo = next;
    }

    /// A runtime's OAuth dependencies: this authority's DNS and DIDs, and client
    /// metadata from `clients`.
    pub fn oauth_deps(
        &self,
        clients: &MockClientHost,
    ) -> pdsswarm_runtime::oauth::server::OAuthDeps {
        let dids = DidDocResolver::new(self.plc.clone(), ProxyTargets::Any).allow_http();
        pdsswarm_runtime::oauth::server::OAuthDeps {
            txt: self.txt.clone(),
            lexicon_dids: Arc::new(dids),
            client_mock: Some(clients.url.clone()),
            allow_http: true,
            resolve_timeout: pdsswarm_runtime::oauth::server::RESOLVE_TIMEOUT,
        }
    }

    /// A `PermissionSets` over this authority's DNS and DID, on `bucket`.
    pub fn sets(&self, bucket: Bucket) -> PermissionSets {
        let dids = DidDocResolver::new(self.plc.clone(), ProxyTargets::Any).allow_http();
        PermissionSets::new(self.txt.clone(), Arc::new(dids), bucket, ProxyTargets::Any)
            .allow_http()
    }
}

#[derive(Deserialize)]
struct GetRecord {
    did: String,
    collection: String,
    rkey: String,
}

async fn get_record(State(s): State<Shared>, Query(q): Query<GetRecord>) -> Response {
    let a = s.lock().unwrap();
    if !a.up {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if q.did != a.did {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "RepoNotFound"})),
        )
            .into_response();
    }
    let path = format!("{}/{}", q.collection, q.rkey);
    let mut cids = a.repo.mst.covering_proof(&a.store, &path).unwrap();
    cids.insert(a.repo.head);
    let rec = a.repo.mst.get(&a.store, &path).unwrap();
    if let Some(r) = rec {
        cids.insert(r);
    }
    let blocks: Vec<_> = cids
        .into_iter()
        .map(|c| {
            let mut b = a.store.get(&c).unwrap().unwrap();
            if a.tamper && Some(c) == rec {
                let last = b.len() - 1;
                b[last] ^= 1;
            }
            (c, b)
        })
        .collect();
    (
        [("content-type", "application/vnd.ipld.car")],
        write_car(&[a.repo.head], blocks),
    )
        .into_response()
}

async fn did_json(State(s): State<Shared>) -> Response {
    match s.lock().unwrap().web_doc.clone() {
        Some(d) => Json(d).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

// ---- DPoP ----

/// A client's DPoP key.
pub struct DpopKey(pub p256::ecdsa::SigningKey);

/// The claims of one proof; `None` fields are left out.
#[derive(Clone, Debug)]
pub struct ProofClaims {
    pub htm: String,
    pub htu: String,
    pub iat: u64,
    pub jti: String,
    pub nonce: Option<String>,
    pub ath: Option<String>,
}

impl DpopKey {
    pub fn generate() -> DpopKey {
        DpopKey(p256::ecdsa::SigningKey::random(&mut rand_core::OsRng))
    }

    pub fn jwk(&self) -> Value {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let p = self.0.verifying_key().to_encoded_point(false);
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(p.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(p.y().unwrap()),
        })
    }

    pub fn jkt(&self) -> String {
        let j = self.jwk();
        pdsswarm_runtime::oauth::dpop::jwk_thumbprint(
            j["x"].as_str().unwrap(),
            j["y"].as_str().unwrap(),
        )
    }

    /// A compact JWS with `header` and `claims`, signed ES256.
    pub fn sign(&self, header: &Value, claims: &Value) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use p256::ecdsa::signature::Signer;
        let h = URL_SAFE_NO_PAD.encode(header.to_string());
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        let sig: p256::ecdsa::Signature = self.0.sign(format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    pub fn proof(&self, c: &ProofClaims) -> String {
        let mut claims = json!({"htm": c.htm, "htu": c.htu, "iat": c.iat, "jti": c.jti});
        if let Some(n) = &c.nonce {
            claims["nonce"] = json!(n);
        }
        if let Some(a) = &c.ath {
            claims["ath"] = json!(a);
        }
        self.sign(
            &json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk()}),
            &claims,
        )
    }
}

// ---- Client hosts ----

/// What the mock serves at one URL.
#[derive(Clone, Debug)]
pub struct Served {
    pub status: u16,
    pub content_type: String,
    pub body: String,
}

type Docs = Arc<Mutex<HashMap<String, Served>>>;
type Hits = Arc<Mutex<HashMap<String, usize>>>;

/// Client metadata (and JWKS) documents for any `https://{host}{path}`, served from a
/// local port as `/{host}{path}` (see `Clients::via_mock`).
pub struct MockClientHost {
    pub url: String,
    docs: Docs,
    hits: Hits,
}

pub const WEB_CLIENT: &str = "https://app.example.com/oauth-client-metadata.json";
pub const WEB_REDIRECT: &str = "https://app.example.com/callback";
pub const NATIVE_CLIENT: &str = "https://native.example.com/client-metadata.json";
pub const NATIVE_REDIRECT: &str = "com.example.native:/callback";
pub const CONFIDENTIAL_CLIENT: &str = "https://backend.example.com/client-metadata.json";
pub const CONFIDENTIAL_REDIRECT: &str = "https://backend.example.com/oauth/callback";

impl MockClientHost {
    pub async fn start() -> MockClientHost {
        let docs: Docs = Arc::default();
        let hits: Hits = Arc::default();
        let app = Router::new()
            .route("/{*path}", get(serve_doc))
            .with_state((docs.clone(), hits.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        MockClientHost { url, docs, hits }
    }

    /// How many times `https_url` has been fetched.
    pub fn hits(&self, https_url: &str) -> usize {
        let u = url::Url::parse(https_url).unwrap();
        let key = format!("/{}{}", u.host_str().unwrap(), u.path());
        self.hits.lock().unwrap().get(&key).copied().unwrap_or(0)
    }

    /// Serve `doc` at `https_url` with status `status` and `content_type`.
    pub fn serve(&self, https_url: &str, status: u16, content_type: &str, body: &str) {
        let u = url::Url::parse(https_url).unwrap();
        let key = format!("/{}{}", u.host_str().unwrap(), u.path());
        self.docs.lock().unwrap().insert(
            key,
            Served {
                status,
                content_type: content_type.into(),
                body: body.into(),
            },
        );
    }

    pub fn serve_json(&self, https_url: &str, doc: &Value) {
        self.serve(https_url, 200, "application/json", &doc.to_string());
    }

    /// Serve the standard web, native and confidential test clients, the last with
    /// `key` as its signing key (kid `k1`).
    pub fn serve_standard(&self, key: &DpopKey) {
        self.serve_json(WEB_CLIENT, &web_metadata());
        self.serve_json(NATIVE_CLIENT, &native_metadata());
        self.serve_json(CONFIDENTIAL_CLIENT, &confidential_metadata(key));
    }

    pub fn clients(&self) -> pdsswarm_runtime::oauth::client::Clients {
        pdsswarm_runtime::oauth::client::Clients::new(ProxyTargets::Any).via_mock(&self.url)
    }
}

async fn serve_doc(
    State((docs, hits)): State<(Docs, Hits)>,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> Response {
    *hits.lock().unwrap().entry(format!("/{path}")).or_default() += 1;
    let Some(s) = docs.lock().unwrap().get(&format!("/{path}")).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut resp = (
        StatusCode::from_u16(s.status).unwrap(),
        [("content-type", s.content_type)],
        s.body,
    )
        .into_response();
    if (300..400).contains(&s.status) {
        resp.headers_mut().insert(
            "location",
            "https://evil.example.com/md.json".parse().unwrap(),
        );
    }
    resp
}

pub fn web_metadata() -> Value {
    json!({
        "client_id": WEB_CLIENT,
        "client_name": "Example App",
        "client_uri": "https://app.example.com",
        "application_type": "web",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "atproto transition:generic repo:com.example.post include:com.example.authBasic",
        "redirect_uris": [WEB_REDIRECT],
        "token_endpoint_auth_method": "none",
        "dpop_bound_access_tokens": true,
    })
}

pub fn native_metadata() -> Value {
    json!({
        "client_id": NATIVE_CLIENT,
        "application_type": "native",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "atproto transition:generic",
        "redirect_uris": [NATIVE_REDIRECT],
        "token_endpoint_auth_method": "none",
        "dpop_bound_access_tokens": true,
    })
}

pub fn confidential_metadata(key: &DpopKey) -> Value {
    let mut jwk = key.jwk();
    jwk["kid"] = json!("k1");
    jwk["use"] = json!("sig");
    json!({
        "client_id": CONFIDENTIAL_CLIENT,
        "application_type": "web",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "atproto transition:generic",
        "redirect_uris": [CONFIDENTIAL_REDIRECT],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_signing_alg": "ES256",
        "jwks": {"keys": [jwk]},
        "dpop_bound_access_tokens": true,
    })
}

/// A client assertion from `key` (kid `k1`) for `client_id` to `aud`.
pub fn client_assertion(key: &DpopKey, client_id: &str, aud: &str, iat: u64, jti: &str) -> String {
    key.sign(
        &json!({"alg": "ES256", "kid": "k1"}),
        &json!({"iss": client_id, "sub": client_id, "aud": aud, "iat": iat,
                "exp": iat + 60, "jti": jti}),
    )
}

// ---- Passkeys ----

/// A soft passkey that drives the runtime's enrolment and sign-in pages as a
/// browser on `https://pds.test` would.
pub struct PasskeyDriver {
    pub authn: webauthn_authenticator_rs::softpasskey::SoftPasskey,
    pub origin: webauthn_rs::prelude::Url,
}

/// A started sign-in: the ceremony id and the server's request options.
pub struct SignIn {
    pub id: String,
    pub options: Value,
}

impl Default for PasskeyDriver {
    fn default() -> Self {
        PasskeyDriver {
            // `true`: the soft key reports user verification.
            authn: webauthn_authenticator_rs::softpasskey::SoftPasskey::new(true),
            origin: webauthn_rs::prelude::Url::parse(&format!("https://{}", super::HOST)).unwrap(),
        }
    }
}

/// The token in an enrolment link's fragment.
pub fn enrol_token(url: &str) -> String {
    url.split_once('#').unwrap().1.to_string()
}

impl PasskeyDriver {
    /// Ask for an enrolment link as `device`; returns the token.
    pub async fn link(rt: &super::TestRuntime, device: &super::TestDevice, name: &str) -> String {
        let tok = device.device_token("POST /control/v1/passkeys/enrol");
        let (s, v) = rt
            .post(
                "/control/v1/passkeys/enrol",
                &json!({"name": name}),
                Some(&tok),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        enrol_token(v["url"].as_str().unwrap())
    }

    /// Run the browser side of an enrolment with `token`.
    pub async fn enrol_with(
        &mut self,
        rt: &super::TestRuntime,
        token: &str,
    ) -> (StatusCode, Value) {
        use webauthn_authenticator_rs::WebauthnAuthenticator;
        let (s, opts) = rt
            .post(
                "/account/passkeys/enrol/options",
                &json!({"token": token}),
                None,
            )
            .await;
        if s != StatusCode::OK {
            return (s, opts);
        }
        let opts = serde_json::from_value(opts).unwrap();
        let cred = self
            .authn
            .do_registration(self.origin.clone(), opts)
            .unwrap();
        rt.post(
            "/account/passkeys/enrol/finish",
            &json!({"token": token, "credential": cred}),
            None,
        )
        .await
    }

    /// Enrol through a fresh link; returns the credential id.
    pub async fn enrol(
        &mut self,
        rt: &super::TestRuntime,
        device: &super::TestDevice,
        name: &str,
    ) -> String {
        let token = Self::link(rt, device, name).await;
        let (s, v) = self.enrol_with(rt, &token).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["id"].as_str().unwrap().to_string()
    }

    pub async fn start(rt: &super::TestRuntime) -> Result<SignIn, (StatusCode, Value)> {
        let (s, v) = rt.post("/account/signin/options", &json!({}), None).await;
        if s != StatusCode::OK {
            return Err((s, v));
        }
        Ok(SignIn {
            id: v["id"].as_str().unwrap().to_string(),
            options: v["options"].clone(),
        })
    }

    /// Sign `options` at `origin`.
    pub fn sign(&mut self, options: &Value, origin: &str) -> Value {
        use webauthn_authenticator_rs::WebauthnAuthenticator;
        let opts = serde_json::from_value(options.clone()).unwrap();
        let origin = webauthn_rs::prelude::Url::parse(origin).unwrap();
        json!(self.authn.do_authentication(origin, opts).unwrap())
    }

    /// Submit a signed assertion; on success, the session cookie's value.
    pub async fn finish(
        rt: &super::TestRuntime,
        id: &str,
        credential: &Value,
    ) -> Result<String, (StatusCode, Value)> {
        let resp = rt
            .http
            .post(format!("{}/account/signin/finish", rt.url))
            .json(&json!({"id": id, "credential": credential}))
            .send()
            .await
            .unwrap();
        let s = resp.status();
        let cookie = resp
            .headers()
            .get("set-cookie")
            .map(|v| v.to_str().unwrap().to_string());
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if s != StatusCode::OK {
            return Err((s, v));
        }
        let c = cookie.expect("a session cookie");
        let sid = c
            .split(';')
            .next()
            .unwrap()
            .strip_prefix("__Host-pdsswarm-auth=")
            .unwrap();
        Ok(sid.to_string())
    }

    /// A whole sign-in at the runtime's own origin.
    pub async fn sign_in(
        &mut self,
        rt: &super::TestRuntime,
    ) -> Result<String, (StatusCode, Value)> {
        let si = Self::start(rt).await?;
        let origin = self.origin.to_string();
        let cred = self.sign(&si.options, &origin);
        Self::finish(rt, &si.id, &cred).await
    }
}

/// Request headers carrying browser session `sid`.
pub fn cookie_headers(sid: &str) -> axum::http::HeaderMap {
    let mut h = axum::http::HeaderMap::new();
    h.insert(
        axum::http::header::COOKIE,
        format!("other=1; __Host-pdsswarm-auth={sid}")
            .parse()
            .unwrap(),
    );
    h
}

// ---- OAuth client ----

/// A response: status, headers and JSON body (`Null` if not JSON).
pub struct Resp {
    pub status: StatusCode,
    pub headers: reqwest::header::HeaderMap,
    pub body: Value,
}

/// An OAuth client driving the runtime's AS as an app would: DPoP on every call,
/// PKCE, a cookie carried by hand (N12), and no redirect following.
pub struct TestClient {
    pub client_id: String,
    pub redirect_uri: String,
    pub dpop: DpopKey,
    pub nonce: Option<String>,
    /// A confidential client's assertion key (kid `k1`).
    pub signer: Option<DpopKey>,
    pub verifier: String,
    pub clock: Arc<pdsswarm_core::clock::FakeClock>,
    pub http: reqwest::Client,
}

fn random_b64(n: usize) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rand_core::RngCore;
    let mut b = vec![0u8; n];
    rand_core::OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

/// The `name="csrf"` value on a page.
pub fn csrf_of(html: &str) -> String {
    let i = html.find("name=\"csrf\" value=\"").expect("a csrf field") + 19;
    html[i..i + html[i..].find('"').unwrap()].to_string()
}

/// The parameters of a redirect `Location`, from its query or its fragment.
pub fn redirect_params(location: &str) -> HashMap<String, String> {
    let u = url::Url::parse(location).unwrap();
    let src = u
        .fragment()
        .map_or_else(|| u.query().unwrap_or("").to_string(), str::to_string);
    url::form_urlencoded::parse(src.as_bytes())
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

impl TestClient {
    pub fn new(
        client_id: &str,
        redirect_uri: &str,
        clock: Arc<pdsswarm_core::clock::FakeClock>,
    ) -> TestClient {
        TestClient {
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            dpop: DpopKey::generate(),
            nonce: None,
            signer: None,
            verifier: random_b64(32),
            clock,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        }
    }

    pub fn web(clock: Arc<pdsswarm_core::clock::FakeClock>) -> TestClient {
        Self::new(WEB_CLIENT, WEB_REDIRECT, clock)
    }

    pub fn native(clock: Arc<pdsswarm_core::clock::FakeClock>) -> TestClient {
        Self::new(NATIVE_CLIENT, NATIVE_REDIRECT, clock)
    }

    pub fn confidential(clock: Arc<pdsswarm_core::clock::FakeClock>, key: DpopKey) -> TestClient {
        let mut c = Self::new(CONFIDENTIAL_CLIENT, CONFIDENTIAL_REDIRECT, clock);
        c.signer = Some(key);
        c
    }

    pub fn now(&self) -> u64 {
        use pdsswarm_core::clock::Clock;
        self.clock.now_micros() / 1_000_000
    }

    pub fn challenge(&self) -> String {
        pdsswarm_runtime::oauth::tokens::pkce_s256(&self.verifier)
    }

    /// A DPoP proof for `htm https://pds.test{path}`.
    pub fn proof(&self, htm: &str, path: &str, access: Option<&str>) -> String {
        self.dpop.proof(&ProofClaims {
            htm: htm.into(),
            htu: format!("https://{}{path}", super::HOST),
            iat: self.now(),
            jti: random_b64(12),
            nonce: self.nonce.clone(),
            ath: access.map(pdsswarm_runtime::oauth::dpop::ath),
        })
    }

    /// The client-authentication parameters (confidential clients only).
    pub fn auth_params(&self) -> Vec<(String, String)> {
        let mut out = vec![("client_id".to_string(), self.client_id.clone())];
        if let Some(k) = &self.signer {
            let a = client_assertion(
                k,
                &self.client_id,
                "https://pds.test",
                self.now(),
                &random_b64(12),
            );
            out.push((
                "client_assertion_type".into(),
                pdsswarm_runtime::oauth::client::JWT_BEARER.into(),
            ));
            out.push(("client_assertion".into(), a));
        }
        out
    }

    /// POST `form` to `path` with a DPoP proof (built by `proof` if given); the
    /// response's `DPoP-Nonce` is remembered.
    pub async fn post_raw(
        &mut self,
        rt: &super::TestRuntime,
        path: &str,
        form: &[(String, String)],
        proof: Option<String>,
    ) -> Resp {
        let mut req = self
            .http
            .post(format!("{}{path}", rt.url))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(
                url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(form)
                    .finish(),
            );
        if let Some(p) = proof {
            req = req.header("DPoP", p);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        if let Some(n) = headers.get("dpop-nonce") {
            self.nonce = Some(n.to_str().unwrap().to_string());
        }
        let body = resp.json().await.unwrap_or(Value::Null);
        Resp {
            status,
            headers,
            body,
        }
    }

    /// POST with a fresh proof, retrying once on `use_dpop_nonce`.
    pub async fn post(
        &mut self,
        rt: &super::TestRuntime,
        path: &str,
        form: &[(String, String)],
    ) -> Resp {
        let p = self.proof("POST", path, None);
        let r = self.post_raw(rt, path, form, Some(p)).await;
        if r.body["error"] == "use_dpop_nonce" {
            let p = self.proof("POST", path, None);
            return self.post_raw(rt, path, form, Some(p)).await;
        }
        r
    }

    /// The standard PAR parameters for `scope`, with `extra` replacing or adding.
    pub fn par_params(&self, scope: &str, extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut p = self.auth_params();
        for (k, v) in [
            ("response_type", "code"),
            ("code_challenge_method", "S256"),
            ("state", "st-123"),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("scope", scope),
        ] {
            p.push((k.into(), v.into()));
        }
        p.push(("code_challenge".into(), self.challenge()));
        for (k, v) in extra {
            p.retain(|(key, _)| key != k);
            if !v.is_empty() {
                p.push((k.to_string(), v.to_string()));
            }
        }
        p
    }

    pub async fn par(
        &mut self,
        rt: &super::TestRuntime,
        scope: &str,
        extra: &[(&str, &str)],
    ) -> Resp {
        let form = self.par_params(scope, extra);
        self.post(rt, "/oauth/par", &form).await
    }

    /// `GET /oauth/authorize` as the browser, with browser session `sid`.
    pub async fn authorize(
        &self,
        rt: &super::TestRuntime,
        request_uri: &str,
        sid: Option<&str>,
    ) -> (StatusCode, reqwest::header::HeaderMap, String) {
        let q = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &self.client_id)
            .append_pair("request_uri", request_uri)
            .finish();
        let mut req = self.http.get(format!("{}/oauth/authorize?{q}", rt.url));
        if let Some(s) = sid {
            req = req.header("cookie", format!("__Host-pdsswarm-auth={s}"));
        }
        let r = req.send().await.unwrap();
        (r.status(), r.headers().clone(), r.text().await.unwrap())
    }

    /// `POST /oauth/authorize` as the browser.
    pub async fn decide(
        &self,
        rt: &super::TestRuntime,
        sid: Option<&str>,
        form: &[(&str, &str)],
    ) -> (StatusCode, reqwest::header::HeaderMap, String) {
        let mut req = self
            .http
            .post(format!("{}/oauth/authorize", rt.url))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(
                url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(form)
                    .finish(),
            );
        if let Some(s) = sid {
            req = req.header("cookie", format!("__Host-pdsswarm-auth={s}"));
        }
        let r = req.send().await.unwrap();
        (r.status(), r.headers().clone(), r.text().await.unwrap())
    }

    /// PAR through consent with every requested scope ticked (or `ticked`); returns
    /// the redirect's parameters.
    pub async fn authorize_flow(
        &mut self,
        rt: &super::TestRuntime,
        sid: &str,
        scope: &str,
        ticked: Option<&[&str]>,
    ) -> HashMap<String, String> {
        let r = self.par(rt, scope, &[]).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
        let uri = r.body["request_uri"].as_str().unwrap().to_string();
        let (s, _, html) = self.authorize(rt, &uri, Some(sid)).await;
        assert_eq!(s, StatusCode::OK, "{html}");
        let csrf = csrf_of(&html);
        let all: Vec<&str> = scope.split(' ').filter(|s| *s != "atproto").collect();
        let ticked = ticked.unwrap_or(&all);
        let mut form = vec![
            ("request_uri", uri.as_str()),
            ("csrf", csrf.as_str()),
            ("decision", "accept"),
        ];
        for t in ticked {
            form.push(("scope", t));
        }
        let (s, h, body) = self.decide(rt, Some(sid), &form).await;
        assert_eq!(s, StatusCode::SEE_OTHER, "{body}");
        redirect_params(h["location"].to_str().unwrap())
    }

    pub async fn exchange(&mut self, rt: &super::TestRuntime, code: &str) -> Resp {
        let mut form = self.auth_params();
        form.push(("grant_type".into(), "authorization_code".into()));
        form.push(("code".into(), code.into()));
        form.push(("redirect_uri".into(), self.redirect_uri.clone()));
        form.push(("code_verifier".into(), self.verifier.clone()));
        self.post(rt, "/oauth/token", &form).await
    }

    pub async fn refresh(&mut self, rt: &super::TestRuntime, token: &str) -> Resp {
        let mut form = self.auth_params();
        form.push(("grant_type".into(), "refresh_token".into()));
        form.push(("refresh_token".into(), token.into()));
        self.post(rt, "/oauth/token", &form).await
    }

    /// One XRPC call with `Authorization: DPoP {access}` and a proof, retrying once
    /// on `use_dpop_nonce`. `body` is a content type and bytes.
    pub async fn xrpc(
        &mut self,
        rt: &super::TestRuntime,
        method: &str,
        path: &str,
        access: &str,
        body: Option<(&str, Vec<u8>)>,
        headers: &[(&str, &str)],
    ) -> Resp {
        let mut r = self
            .xrpc_once(rt, method, path, access, body.clone(), headers)
            .await;
        if r.body["error"] == "use_dpop_nonce" {
            r = self
                .xrpc_once(rt, method, path, access, body, headers)
                .await;
        }
        r
    }

    pub async fn xrpc_once(
        &mut self,
        rt: &super::TestRuntime,
        method: &str,
        path: &str,
        access: &str,
        body: Option<(&str, Vec<u8>)>,
        headers: &[(&str, &str)],
    ) -> Resp {
        let bare = path.split('?').next().unwrap();
        let proof = self.proof(method, bare, Some(access));
        let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut req = self
            .http
            .request(m, format!("{}{path}", rt.url))
            .header("authorization", format!("DPoP {access}"))
            .header("DPoP", proof);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if let Some((ct, b)) = body {
            req = req.header("content-type", ct).body(b);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        if let Some(n) = headers.get("dpop-nonce") {
            self.nonce = Some(n.to_str().unwrap().to_string());
        }
        let body = resp.json().await.unwrap_or(Value::Null);
        Resp {
            status,
            headers,
            body,
        }
    }

    /// A JSON POST through `xrpc`.
    pub async fn xpost(
        &mut self,
        rt: &super::TestRuntime,
        path: &str,
        access: &str,
        body: &Value,
    ) -> Resp {
        let b = serde_json::to_vec(body).unwrap();
        self.xrpc(rt, "POST", path, access, Some(("application/json", b)), &[])
            .await
    }

    /// The whole flow: PAR, consent and code exchange. Returns the token response.
    pub async fn login(&mut self, rt: &super::TestRuntime, sid: &str, scope: &str) -> Value {
        let p = self.authorize_flow(rt, sid, scope, None).await;
        let code = p.get("code").expect("a code").clone();
        let r = self.exchange(rt, &code).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        r.body
    }
}

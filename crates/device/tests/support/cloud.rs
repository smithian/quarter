//! Loopback mocks of the cloud services plan 4b drives: a Docker registry, Fly
//! Machines, Tigris, Cloudflare DNS and a relay. Each records what it was asked.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use pdsswarm_device::provision::sha256_digest;
use pdsswarm_runtime::bucket::Bucket;

mod dns;
mod fly;
mod relay;
mod tigris;
#[allow(unused_imports)]
pub use dns::*;
#[allow(unused_imports)]
pub use fly::*;
#[allow(unused_imports)]
pub use relay::*;
#[allow(unused_imports)]
pub use tigris::*;

/// A Tigris access key as the mock holds it.
#[derive(Clone, Debug)]
pub struct MockKey {
    pub name: String,
    pub secret: String,
    /// The `X-Tigris-Access-Key-Scope` it was created with.
    pub scope: Option<String>,
    /// The buckets its attached policies name.
    pub buckets: Vec<String>,
    /// Whether the key may list and create buckets (an admin key).
    pub admin: bool,
}

/// One DNS record in the mock zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockRecord {
    pub id: String,
    pub zone: String,
    pub kind: String,
    pub name: String,
    pub content: String,
    pub ttl: u64,
    pub proxied: bool,
}

/// What the mocks share: buckets and keys (Tigris), DNS records (Cloudflare), and the
/// runtime each Fly app's own hostname reaches (Fly).
#[derive(Default)]
pub struct Cloud {
    pub buckets: Mutex<BTreeMap<String, Bucket>>,
    pub keys: Mutex<BTreeMap<String, MockKey>>,
    pub records: Mutex<Vec<MockRecord>>,
    /// `{app}.fly.dev` → the runtime's loopback URL.
    pub hosts: Mutex<BTreeMap<String, String>>,
    /// The S3 endpoint a runtime must be given.
    pub s3_url: Mutex<Option<String>>,
}

impl Cloud {
    pub fn new() -> Arc<Cloud> {
        Arc::new(Cloud::default())
    }

    /// A bucket and a key scoped to it, as Tigris would make them: the key's id.
    pub fn add_bucket_with_key(&self, bucket: &str, key_id: &str, secret: &str) {
        self.buckets
            .lock()
            .unwrap()
            .insert(bucket.into(), Bucket::memory());
        self.keys.lock().unwrap().insert(
            key_id.into(),
            MockKey {
                name: key_id.into(),
                secret: secret.into(),
                scope: Some("no_default_allow".into()),
                buckets: vec![bucket.into()],
                admin: false,
            },
        );
    }

    /// The records named `name` (any kind), contents unquoted.
    pub fn lookup(&self, name: &str, kind: &str) -> Vec<String> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.name == name && r.kind == kind)
            .map(|r| r.content.trim_matches('"').to_string())
            .collect()
    }
}

/// Serve `router` on a loopback port: its `http://` URL and the task.
/// Whether a GET of `url` answers with a success within a second, through one pooled
/// client for the process, the body read so the connection goes back to the pool: the
/// mocks' health checks poll, and a fresh client or an unread body per poll opened a
/// new connection each time, leaving thousands of sockets in TIME_WAIT across a sweep.
pub async fn get_ok(url: &str) -> bool {
    static HTTP: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    let http = HTTP.get_or_init(reqwest::Client::new);
    match http
        .get(url)
        .timeout(std::time::Duration::from_secs(1))
        .send()
        .await
    {
        Ok(r) => {
            let ok = r.status().is_success();
            let _ = r.bytes().await;
            ok
        }
        Err(_) => false,
    }
}

pub async fn serve(router: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (url, task)
}

pub fn reply(status: u16, headers: &[(&str, String)], body: impl Into<Body>) -> Response<Body> {
    let mut r = Response::builder().status(status);
    for (k, v) in headers {
        r = r.header(*k, v);
    }
    r.body(body.into()).unwrap()
}

/// One request as a mock saw it.
#[derive(Clone, Debug)]
pub struct Call {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    /// The order calls reached any mock in, across every mock of the process.
    pub at: u64,
}

impl Call {
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

pub async fn read_call(req: Request<Body>) -> Call {
    let (parts, body) = req.into_parts();
    Call {
        method: parts.method.to_string(),
        path: parts.uri.path().to_string(),
        query: parts.uri.query().unwrap_or("").to_string(),
        headers: parts.headers,
        body: to_bytes(body, usize::MAX).await.unwrap().to_vec(),
        at: CALL_ORDER.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
    }
}

static CALL_ORDER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// What the mock registry holds and how it misbehaves.
#[derive(Default)]
pub struct RegState {
    pub blobs: HashMap<String, Vec<u8>>,
    /// `(repo, tag or digest)` → manifest bytes.
    pub manifests: HashMap<(String, String), Vec<u8>>,
    pub uploads: HashMap<String, String>,
    pub calls: Vec<Call>,
    /// The `Location` of an upload carries a query of its own.
    pub location_query: bool,
    /// The manifest PUT answers with another digest.
    pub wrong_digest: bool,
    /// The `Authorization` header every call must carry, if set.
    pub auth: Option<String>,
    /// An upload's `Location` is absolute, on this other host (storage the registry
    /// hands uploads to): see [`MockRegistry::foreign`].
    pub upload_to: Option<String>,
    /// The calls that reached the other host.
    pub foreign_calls: Vec<Call>,
}

/// A Docker v2 registry: blob uploads (POST then PUT with `digest`) and manifests.
pub struct MockRegistry {
    pub url: String,
    pub state: Arc<Mutex<RegState>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockRegistry {
    pub async fn start() -> MockRegistry {
        let state = Arc::new(Mutex::new(RegState::default()));
        let s = state.clone();
        let router = axum::Router::new().fallback(move |req: Request<Body>| {
            let s = s.clone();
            async move { registry_handle(&s, req).await }
        });
        let (url, task) = serve(router).await;
        MockRegistry { url, state, task }
    }

    pub fn calls(&self) -> Vec<Call> {
        self.state.lock().unwrap().calls.clone()
    }

    /// Another host that takes this registry's uploads, which then answer with an
    /// absolute `Location` on it. It needs no credentials and records each call in
    /// `foreign_calls`. Its server runs until the returned handle is dropped.
    pub async fn foreign(&self) -> ForeignHost {
        let s = self.state.clone();
        let router = axum::Router::new().fallback(move |req: Request<Body>| {
            let s = s.clone();
            async move {
                let call = read_call(req).await;
                let mut st = s.lock().unwrap();
                st.foreign_calls.push(call.clone());
                let digest = url::form_urlencoded::parse(call.query.as_bytes())
                    .find(|(k, _)| k == "digest")
                    .map(|(_, v)| v.to_string())
                    .unwrap_or_default();
                if call.method != "PUT" || sha256_digest(&call.body) != digest {
                    return reply(400, &[], "");
                }
                st.blobs.insert(digest, call.body.clone());
                reply(201, &[], "")
            }
        });
        let (url, task) = serve(router).await;
        self.state.lock().unwrap().upload_to = Some(url.clone());
        ForeignHost { url, task }
    }

    /// The manifest digest `repo:tag` names, if pushed.
    pub fn digest_of(&self, repo: &str, tag: &str) -> Option<String> {
        let s = self.state.lock().unwrap();
        s.manifests
            .get(&(repo.to_string(), tag.to_string()))
            .map(|m| sha256_digest(m))
    }
}

impl Drop for MockRegistry {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// See [`MockRegistry::foreign`].
pub struct ForeignHost {
    pub url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ForeignHost {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn registry_handle(s: &Arc<Mutex<RegState>>, req: Request<Body>) -> Response<Body> {
    let method = req.method().clone();
    let call = read_call(req).await;
    let mut st = s.lock().unwrap();
    st.calls.push(call.clone());
    if let Some(want) = &st.auth {
        if call.header("authorization").as_ref() != Some(want) {
            return reply(401, &[], "");
        }
    }
    let parts: Vec<&str> = call.path.trim_start_matches('/').split('/').collect();
    match (method, parts.as_slice()) {
        (Method::HEAD | Method::GET, ["v2", _repo, "blobs", digest]) => {
            match st.blobs.get(*digest) {
                Some(b) => reply(200, &[], b.clone()),
                None => reply(404, &[], ""),
            }
        }
        (Method::POST, ["v2", repo, "blobs", "uploads", ""]) => {
            let id = format!("u{}", st.uploads.len());
            st.uploads.insert(id.clone(), repo.to_string());
            let q = if st.location_query { "?_state=abc" } else { "" };
            let host = st.upload_to.clone().unwrap_or_default();
            let loc = format!("{host}/v2/{repo}/blobs/uploads/{id}{q}");
            reply(202, &[("location", loc)], "")
        }
        (Method::PUT, ["v2", _repo, "blobs", "uploads", id]) => {
            if !st.uploads.contains_key(*id) {
                return reply(404, &[], "");
            }
            if st.location_query && !call.query.contains("_state=abc") {
                return reply(400, &[], "lost state");
            }
            let digest = url::form_urlencoded::parse(call.query.as_bytes())
                .find(|(k, _)| k == "digest")
                .map(|(_, v)| v.to_string())
                .unwrap_or_default();
            if sha256_digest(&call.body) != digest {
                return reply(400, &[], "digest mismatch");
            }
            st.blobs.insert(digest, call.body.clone());
            reply(201, &[], "")
        }
        (Method::PUT, ["v2", repo, "manifests", tag]) => {
            let digest = sha256_digest(&call.body);
            st.manifests
                .insert((repo.to_string(), tag.to_string()), call.body.clone());
            st.manifests
                .insert((repo.to_string(), digest.clone()), call.body.clone());
            let answer = if st.wrong_digest {
                sha256_digest(b"other")
            } else {
                digest
            };
            reply(201, &[("docker-content-digest", answer)], "")
        }
        (Method::GET | Method::HEAD, ["v2", repo, "manifests", reference]) => {
            match st.manifests.get(&(repo.to_string(), reference.to_string())) {
                Some(m) => reply(
                    200,
                    &[("docker-content-digest", sha256_digest(m))],
                    m.clone(),
                ),
                None => reply(404, &[], ""),
            }
        }
        _ => reply(StatusCode::NOT_FOUND.as_u16(), &[], ""),
    }
}

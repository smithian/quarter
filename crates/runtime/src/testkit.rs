//! In-process runtimes for tests (feature `testkit`): the runtime's own tests and the
//! device's. Nothing here touches the network beyond 127.0.0.1.
//!
//! - [`MockPlc`]: a validating PLC directory (operations, audit log, `/data`).
//! - [`spawn`] / [`respawn`]: a runtime on a bucket, behind a TCP proxy whose address
//!   stays the same across restarts; [`TestRuntime::cut`] / [`TestRuntime::heal`]
//!   drop and restore every connection through it.
//! - [`delete_log_before`]: trim the bucket's log, as a GC would.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::plc::{
    did_for_genesis, log_status, may_override, validate_log, AuditEntry, DidStatus, PlcError,
    PlcOp, PlcState,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::bucket::{Bucket, BucketError};
use crate::identity::{DidData, DidResolver, MemoryResolver, PlcResolver};
use crate::oauth::lexicon::{LexError, TxtResolver};
use crate::oauth::server::OAuthDeps;
use crate::proxy::{DidServiceResolver, ProxyTargets};
use crate::{router, AppState, Deps};

/// The hostname every test runtime serves (tokens carry `aud = https://pds.test`).
pub const HOSTNAME: &str = "pds.test";

// ---- Mock PLC directory ----

/// The mock directory's clock starts here unless one is given.
pub const PLC_T0: u64 = 1_700_000_000_000_000;

#[derive(Default)]
struct PlcInner {
    /// Seeded documents (`set`), for DIDs with no operation log.
    docs: HashMap<String, DidData>,
    /// Operation logs, nullified entries included, in order.
    logs: HashMap<String, Vec<AuditEntry>>,
    fail_next_post: bool,
}

#[derive(Clone)]
struct PlcShared {
    inner: Arc<Mutex<PlcInner>>,
    clock: Arc<FakeClock>,
}

/// A PLC directory on a local port. `POST /{did}` validates operations as
/// did-method-plc does (a genesis must derive the DID in the path; an update must extend
/// the head, or be a permitted override within 72 h, which nullifies what it replaces)
/// and answers 400 `{message}` otherwise; a `plc_tombstone` signed by a current
/// rotation key ends the log. `GET /{did}/log/audit`, `/log/last` and `/data` serve the
/// log; `/data` answers 410 Gone for a tombstoned DID, whose audit log still ends with
/// the tombstone. [`MockPlc::set`] seeds a document directly, for DIDs that
/// need no operations.
pub struct MockPlc {
    pub url: String,
    shared: PlcShared,
    task: JoinHandle<()>,
}

impl MockPlc {
    /// A directory whose clock starts at [`PLC_T0`].
    pub async fn start() -> MockPlc {
        Self::start_with_clock(Arc::new(FakeClock::new(PLC_T0))).await
    }

    /// A directory that stamps `createdAt` and judges the 72 h window by `clock`.
    pub async fn start_with_clock(clock: Arc<FakeClock>) -> MockPlc {
        let shared = PlcShared {
            inner: Arc::default(),
            clock,
        };
        let app = Router::new()
            .route("/{did}", post(plc_post))
            .route("/{did}/data", get(plc_data))
            .route("/{did}/log/audit", get(plc_audit))
            .route("/{did}/log/last", get(plc_last))
            .with_state(shared.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        MockPlc { url, shared, task }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PlcInner> {
        self.shared.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Seed a document for a DID with no operation log.
    pub fn set(&self, d: DidData) {
        self.lock().docs.insert(d.did.clone(), d);
    }

    /// The DID's current document: from its log if it has one, else as seeded.
    pub fn get(&self, did: &str) -> Option<DidData> {
        current_data(&self.lock(), did)
    }

    /// Every operation accepted for `did`, nullified ones included.
    pub fn ops(&self, did: &str) -> Vec<AuditEntry> {
        self.lock().logs.get(did).cloned().unwrap_or_default()
    }

    /// The next `POST` is applied (if valid) and then its connection is dropped with no
    /// response: a response lost after the operation landed.
    pub fn fail_next_post(&self) {
        self.lock().fail_next_post = true;
    }

    /// Move the directory's clock forward.
    pub fn advance(&self, micros: u64) {
        self.shared.clock.advance(micros);
    }

    pub fn clock(&self) -> &Arc<FakeClock> {
        &self.shared.clock
    }
}

impl Drop for MockPlc {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn state_data(s: &PlcState) -> DidData {
    let mut services = std::collections::BTreeMap::new();
    for (id, sv) in &s.services {
        if id != "atproto_pds" {
            services.insert(
                id.clone(),
                crate::identity::Service {
                    ty: sv.kind.clone(),
                    endpoint: sv.endpoint.clone(),
                },
            );
        }
    }
    DidData {
        did: s.did.clone(),
        rotation_keys: s.rotation_keys.clone(),
        atproto_key: s
            .verification_methods
            .get("atproto")
            .cloned()
            .unwrap_or_default(),
        handle: s
            .also_known_as
            .iter()
            .find_map(|a| a.strip_prefix("at://"))
            .map(str::to_string),
        pds_endpoint: s.services.get("atproto_pds").map(|s| s.endpoint.clone()),
        services,
    }
}

fn current_data(g: &PlcInner, did: &str) -> Option<DidData> {
    match g.logs.get(did) {
        Some(log) => validate_log(did, log).ok().map(|s| state_data(&s)),
        None => g.docs.get(did).cloned(),
    }
}

/// Whether `did`'s log ends in a tombstone in force.
fn is_tombstoned(g: &PlcInner, did: &str) -> bool {
    g.logs
        .get(did)
        .is_some_and(|log| matches!(log_status(did, log), Ok(DidStatus::Tombstoned(_))))
}

type PlcReply = (StatusCode, Json<serde_json::Value>);

fn rejected(m: impl std::fmt::Display) -> PlcReply {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "message": m.to_string() })),
    )
}

/// Validate and append `body` to `did`'s log. Returns whether to drop the connection.
fn plc_apply(shared: &PlcShared, did: &str, body: &serde_json::Value) -> Result<bool, PlcReply> {
    let mut g = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
    let op = PlcOp::from_json(body).map_err(rejected)?;
    let cid = op.cid().map_err(rejected)?;
    let now = shared.clock.now_micros();
    let mut nullified = Vec::new();
    match g.logs.get(did) {
        None => {
            let genesis = op
                .operation()
                .ok_or_else(|| rejected("a tombstone cannot start a log"))?;
            let derived = did_for_genesis(genesis).map_err(rejected)?;
            if derived != did {
                return Err(rejected(format!(
                    "genesis derives did {derived}, not {did}"
                )));
            }
        }
        Some(log) => {
            nullified = may_override(log, &op, now).map_err(|e| match e {
                PlcError::LateOverride => rejected("the 72 h recovery window has passed"),
                other => rejected(other),
            })?;
        }
    }
    let log = g.logs.entry(did.to_string()).or_default();
    for e in log.iter_mut() {
        if nullified.contains(&e.cid) {
            e.nullified = true;
        }
    }
    // The directory keeps milliseconds, and createdAt strictly increases.
    let mut created_at = now / 1_000 * 1_000;
    if let Some(last) = log.iter().map(|e| e.created_at).max() {
        created_at = created_at.max(last + 1_000);
    }
    log.push(AuditEntry {
        op,
        cid,
        nullified: false,
        created_at,
    });
    Ok(std::mem::take(&mut g.fail_next_post))
}

async fn plc_post(
    State(shared): State<PlcShared>,
    Path(did): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, PlcReply> {
    if plc_apply(&shared, &did, &body)? {
        // Unwinding out of the handler drops the connection with no response;
        // `resume_unwind` skips the panic hook, so nothing is printed.
        std::panic::resume_unwind(Box::new("mock plc: response dropped"));
    }
    Ok(Json(serde_json::json!({})))
}

async fn plc_data(
    State(shared): State<PlcShared>,
    Path(did): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let g = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
    // As plc.directory answers for a tombstoned DID (from memory: the repo has no
    // fixture of it; recorded under Problems).
    if is_tombstoned(&g, &did) {
        return Err(StatusCode::GONE);
    }
    current_data(&g, &did)
        .map(|d| Json(d.to_plc_data()))
        .ok_or(StatusCode::NOT_FOUND)
}

async fn plc_audit(
    State(shared): State<PlcShared>,
    Path(did): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let g = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
    let log = g.logs.get(&did).ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(serde_json::Value::Array(
        log.iter().map(|e| e.to_json(&did)).collect(),
    )))
}

async fn plc_last(
    State(shared): State<PlcShared>,
    Path(did): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let g = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
    g.logs
        .get(&did)
        .and_then(|l| l.iter().rev().find(|e| !e.nullified))
        .map(|e| Json(e.op.to_json()))
        .ok_or(StatusCode::NOT_FOUND)
}

// ---- A cuttable TCP proxy ----

struct ProxyInner {
    target: Option<std::net::SocketAddr>,
    cut: bool,
    conns: Vec<JoinHandle<()>>,
}

/// Forwards connections to the current target. `cut` drops every open connection and
/// refuses new ones until `heal`.
struct HealthHold {
    arrived: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

pub struct Proxy {
    pub addr: std::net::SocketAddr,
    /// Requests still to fail, by path.
    faults: Arc<Mutex<HashMap<String, usize>>>,
    /// What `/xrpc/_health` reports instead of [`crate::VERSION`]: `Some(None)` for an
    /// answer with no version.
    version: Arc<Mutex<Option<Option<String>>>>,
    /// The next `/xrpc/_health` request, held: it says it arrived, then waits.
    health_hold: Arc<Mutex<Option<HealthHold>>>,
    inner: Arc<Mutex<ProxyInner>>,
    task: JoinHandle<()>,
}

impl Proxy {
    async fn start() -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let inner = Arc::new(Mutex::new(ProxyInner {
            target: None,
            cut: false,
            conns: Vec::new(),
        }));
        let state = inner.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    continue;
                };
                let mut g = state.lock().unwrap();
                g.conns.retain(|c| !c.is_finished());
                let Some(target) = g.target.filter(|_| !g.cut) else {
                    drop(client);
                    continue;
                };
                g.conns.push(tokio::spawn(pipe(client, target)));
            }
        });
        Proxy {
            addr,
            faults: Arc::default(),
            version: Arc::default(),
            health_hold: Arc::default(),
            inner,
            task,
        }
    }

    fn drop_all(g: &mut ProxyInner) {
        for c in g.conns.drain(..) {
            c.abort();
        }
    }

    /// Point at `target`, dropping connections to the old one.
    fn retarget(&self, target: std::net::SocketAddr) {
        let mut g = self.inner.lock().unwrap();
        Self::drop_all(&mut g);
        g.target = Some(target);
    }

    pub fn cut(&self) {
        let mut g = self.inner.lock().unwrap();
        g.cut = true;
        Self::drop_all(&mut g);
    }

    pub fn heal(&self) {
        self.inner.lock().unwrap().cut = false;
    }

    pub fn is_cut(&self) -> bool {
        self.inner.lock().unwrap().cut
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
        Self::drop_all(&mut self.inner.lock().unwrap());
    }
}

/// The client's side of a pipe: reset, not closed, if the pipe is aborted (the proxy
/// cut, retargeted or dropped), as a dead host's would be; closed gracefully if the pipe
/// ends on its own, so an answer the client has not read yet (a runtime's early 4xx) is
/// still delivered.
struct Downstream {
    s: TcpStream,
    ended: bool,
}

impl Drop for Downstream {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.s.set_zero_linger();
        }
    }
}

async fn pipe(client: TcpStream, target: std::net::SocketAddr) {
    let Ok(mut server) = TcpStream::connect(target).await else {
        return;
    };
    // The proxy closes both sides first whenever it is cut, retargeted or dropped, and a
    // graceful close left each socket in TIME_WAIT (the upstream's on an ephemeral
    // port): a sweep's thousands of them ran the test process out of ports. The
    // upstream is always reset (the proxy's own connection: nothing it still holds is
    // owed to a client that has gone); the client's side only when aborted.
    let _ = server.set_zero_linger();
    let mut down = Downstream {
        s: client,
        ended: false,
    };
    let _ = tokio::io::copy_bidirectional(&mut down.s, &mut server).await;
    down.ended = true;
}

// ---- Runtimes ----

/// No `_lexicon` TXT records anywhere.
struct NoTxt;

#[async_trait]
impl TxtResolver for NoTxt {
    async fn txt(&self, _name: &str) -> Result<Vec<String>, LexError> {
        Ok(Vec::new())
    }
}

/// One runtime process. `url` is the proxy's: it stays the same across [`respawn`].
pub struct TestRuntime {
    pub url: String,
    pub hostname: String,
    pub did: String,
    pub clock: Arc<FakeClock>,
    pub bucket: Bucket,
    pub state: Arc<AppState>,
    /// What the runtime resolves the DID to; `set` it to change the DID document.
    /// Not consulted by a runtime from [`spawn_resolving`], which reads its directory.
    pub resolver: Arc<MemoryResolver>,
    pub proxy: Arc<Proxy>,
    /// What the runtime actually resolves through.
    resolving: Arc<dyn DidResolver>,
    server: JoinHandle<()>,
}

impl TestRuntime {
    /// Drop every connection to this runtime and refuse new ones.
    pub fn cut(&self) {
        self.proxy.cut();
    }

    pub fn heal(&self) {
        self.proxy.heal();
    }

    /// Answer the next `n` requests for `path` (`/xrpc/<method>`) with a 503: a blip
    /// in one call, whoever else talks to the runtime. Survives [`respawn`].
    pub fn fail_next(&self, path: &str, n: usize) {
        self.proxy
            .faults
            .lock()
            .unwrap()
            .insert(path.to_string(), n);
    }

    /// Report `version` from `/xrpc/_health` (an older runtime's), or no version at all
    /// for `None`. Survives [`respawn`].
    pub fn report_version(&self, version: Option<&str>) {
        *self.proxy.version.lock().unwrap() = Some(version.map(str::to_string));
    }

    /// Hold the next `/xrpc/_health` request: the first receiver fires when it
    /// arrives, and it is answered once the sender fires (or is dropped). Lets a test
    /// change the world while a version check is in flight.
    pub fn hold_health(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (arrived_tx, arrived) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        *self.proxy.health_hold.lock().unwrap() = Some(HealthHold {
            arrived: arrived_tx,
            release: release_rx,
        });
        (arrived, release)
    }

    /// The runtime's address without the proxy.
    pub fn direct_url(&self) -> String {
        format!("http://{}", self.state_addr())
    }

    fn state_addr(&self) -> std::net::SocketAddr {
        self.proxy
            .inner
            .lock()
            .unwrap()
            .target
            .expect("a spawned runtime has a target")
    }
}

impl Drop for TestRuntime {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn test_config(did: &str) -> crate::config::Config {
    crate::config::Config::from_vars(|k| match k {
        "PDSSWARM_DID" => Some(did.to_string()),
        "PDSSWARM_HOSTNAME" => Some(HOSTNAME.into()),
        "PDSSWARM_BUCKET_URL" => Some("memory://".into()),
        "PDSSWARM_APPVIEW" => Some("did:web:appview.test#bsky_appview".into()),
        _ => None,
    })
    .expect("test config")
}

async fn start(
    cfg: crate::config::Config,
    clock: Arc<FakeClock>,
    bucket: Bucket,
    resolver: Arc<MemoryResolver>,
    resolving: Arc<dyn DidResolver>,
    proxy: Arc<Proxy>,
) -> TestRuntime {
    try_start(cfg, clock, bucket, resolver, resolving, proxy)
        .await
        .expect("test runtime boots")
}

async fn try_start(
    cfg: crate::config::Config,
    clock: Arc<FakeClock>,
    bucket: Bucket,
    resolver: Arc<MemoryResolver>,
    resolving: Arc<dyn DidResolver>,
    proxy: Arc<Proxy>,
) -> Result<TestRuntime, String> {
    let did = cfg.did.clone();
    let hostname = cfg.hostname.clone();
    let deps = Deps {
        services: Arc::new(DidServiceResolver::new(resolving.clone()).allow_http()),
        resolver: resolving.clone(),
        clock: clock.clone() as Arc<dyn Clock>,
        snapshot_every: 1000,
        proxy_targets: ProxyTargets::Any,
        oauth: OAuthDeps {
            txt: Arc::new(NoTxt),
            lexicon_dids: Arc::new(MemoryResolver::default()),
            client_mock: None,
            allow_http: true,
            resolve_timeout: crate::oauth::server::RESOLVE_TIMEOUT,
        },
    };
    let state = AppState::boot(cfg, bucket.clone(), deps)
        .await
        .map_err(|e| e.to_string())?;
    let faults = proxy.faults.clone();
    let version = proxy.version.clone();
    let health_hold = proxy.health_hold.clone();
    let app = router(state.clone())
        .layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let faults = faults.clone();
                let version = version.clone();
                let health_hold = health_hold.clone();
                async move {
                    if req.uri().path() == "/xrpc/_health" {
                        let hold = health_hold.lock().unwrap().take();
                        if let Some(h) = hold {
                            let _ = h.arrived.send(());
                            let _ = h.release.await;
                        }
                        if let Some(v) = version.lock().unwrap().clone() {
                            let body = match v {
                                Some(v) => serde_json::json!({ "version": v }),
                                None => serde_json::json!({}),
                            };
                            return axum::response::IntoResponse::into_response(axum::Json(body));
                        }
                    }
                    let fail = match faults.lock().unwrap().get_mut(req.uri().path()) {
                        Some(n) if *n > 0 => {
                            *n -= 1;
                            true
                        }
                        _ => false,
                    };
                    if fail {
                        return axum::response::IntoResponse::into_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                        );
                    }
                    next.run(req).await
                }
            },
        ))
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    proxy.retarget(addr);
    Ok(TestRuntime {
        url: format!("http://{}", proxy.addr),
        hostname,
        did,
        clock,
        bucket,
        state,
        resolver,
        proxy,
        resolving,
        server,
    })
}

/// A runtime for `did_data` on `bucket`, serving behind a fresh proxy.
pub async fn spawn(did_data: DidData, clock: Arc<FakeClock>, bucket: Bucket) -> TestRuntime {
    let proxy = Arc::new(Proxy::start().await);
    let resolver = Arc::new(MemoryResolver::default());
    resolver.set(did_data.clone());
    start(
        test_config(&did_data.did),
        clock,
        bucket,
        resolver.clone(),
        resolver,
        proxy,
    )
    .await
}

/// [`spawn`], the runtime holding leases on `lease` (accepting none longer than its
/// length plus skew), as a Machine booted with `PDSSWARM_LEASE_LENGTH_SECS` does.
pub async fn spawn_with_lease(
    did_data: DidData,
    clock: Arc<FakeClock>,
    bucket: Bucket,
    lease: pdsswarm_core::lease::LeaseConfig,
) -> TestRuntime {
    let proxy = Arc::new(Proxy::start().await);
    let resolver = Arc::new(MemoryResolver::default());
    resolver.set(did_data.clone());
    let mut cfg = test_config(&did_data.did);
    cfg.lease_cfg = lease;
    start(cfg, clock, bucket, resolver.clone(), resolver, proxy).await
}

/// A runtime for `did` on `bucket` that resolves through `plc`, as a deployed runtime
/// resolves through its directory (design review S11).
pub async fn spawn_resolving(
    plc: &MockPlc,
    did: &str,
    clock: Arc<FakeClock>,
    bucket: Bucket,
) -> TestRuntime {
    let proxy = Arc::new(Proxy::start().await);
    start(
        test_config(did),
        clock,
        bucket,
        Arc::new(MemoryResolver::default()),
        Arc::new(PlcResolver::new(&plc.url)),
        proxy,
    )
    .await
}

/// A new process on the same bucket, behind the same proxy (same URL): the old
/// process stops serving and its connections drop. The old [`TestRuntime`] should be
/// dropped by the caller.
pub async fn respawn(old: &TestRuntime) -> TestRuntime {
    old.server.abort();
    start(
        old.state.cfg.clone(),
        old.clock.clone(),
        old.bucket.clone(),
        old.resolver.clone(),
        old.resolving.clone(),
        old.proxy.clone(),
    )
    .await
}

/// A runtime booted from exactly `vars`, as the deployed binary boots from its
/// environment (design review S7): `Config::from_vars` sees nothing else. It resolves
/// through the directory `PDSSWARM_PLC_URL` names (required) and serves
/// `bucket`. A config or boot failure is the error, as a Machine that fails to start.
pub async fn spawn_env(
    vars: std::collections::BTreeMap<String, String>,
    clock: Arc<FakeClock>,
    bucket: Bucket,
) -> Result<TestRuntime, String> {
    let cfg =
        crate::config::Config::from_vars(|k| vars.get(k).cloned()).map_err(|e| e.to_string())?;
    // A test never falls back to the real directory.
    let plc_url = vars
        .get("PDSSWARM_PLC_URL")
        .cloned()
        .ok_or("PDSSWARM_PLC_URL is not set")?;
    let proxy = Arc::new(Proxy::start().await);
    try_start(
        cfg,
        clock,
        bucket,
        Arc::new(MemoryResolver::default()),
        Arc::new(PlcResolver::new(&plc_url)),
        proxy,
    )
    .await
}

/// Delete every log entry whose seq is below `seq`, as a log GC would; the firehose
/// then answers older cursors with `OutdatedCursor`.
pub async fn delete_log_before(bucket: &Bucket, seq: u64) -> Result<(), BucketError> {
    let Some((first, last)) = bucket.log_bounds().await? else {
        return Ok(());
    };
    for n in first..=last {
        match bucket.get_log(n).await? {
            Some(e) if e.seq < seq => bucket.delete(&format!("log/{n:020}")).await?,
            _ => break,
        }
    }
    Ok(())
}

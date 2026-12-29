//! A mock of the Fly Machines API and Fly's registry. A created Machine becomes a real
//! in-process runtime, booted from exactly the env and secrets it was given.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, Response};
use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_runtime::testkit::{spawn_env, TestRuntime};
use serde_json::{json, Value};

use super::{read_call, registry_handle, reply, serve, Call, Cloud, RegState};

pub const FLY_TOKEN: &str = "FlyV1 fm2_test";
pub const FLY_ORG: &str = "personal";

/// The env names a runtime Machine may carry, env and secrets together (S7).
pub const RUNTIME_VARS: &[&str] = &[
    "PDSSWARM_DID",
    "PDSSWARM_HOSTNAME",
    "PDSSWARM_BUCKET_URL",
    "PDSSWARM_PLC_URL",
    "PDSSWARM_CLIENT_IP_HEADER",
    "PDSSWARM_LEASE_LENGTH_SECS",
    "PDSSWARM_LEASE_SKEW_SECS",
    "PDSSWARM_HYDRATE_BODY_SECS",
    "PDSSWARM_MIN_DEVICE_LIST_VERSION",
    "AWS_ENDPOINT_URL_S3",
    "AWS_REGION",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
];

pub struct MockMachine {
    pub id: String,
    pub state: String,
    pub region: String,
    pub body: Value,
    pub digest: String,
    pub runtime: Option<Arc<TestRuntime>>,
    /// The runtime a kill stopped, kept so its lease is judged when the Machine is
    /// destroyed (I7).
    pub killed: Option<Arc<TestRuntime>>,
    pub boot_error: Option<String>,
}

/// A Machine destroyed (or its app deleted) while its runtime held a lease of its own,
/// unreleased, whose expiry plus skew had not passed: I7 allows it only past a repo-key
/// rotation that ended the lease.
#[derive(Clone, Debug)]
pub struct LeasedDestroy {
    pub app: String,
    pub machine: String,
    pub not_before: u64,
    pub binds_until: u64,
    pub at: u64,
    /// The repo key the runtime signs with under that lease (a `did:key`).
    pub repo_key: String,
    /// Whether the whole app went (`DELETE /v1/apps/{app}`), not one Machine of it.
    pub whole_app: bool,
    /// The device's deployment journal at the destroy, from [`FlyState::probe`].
    pub journal: Option<pdsswarm_device::store::DeployJournal>,
    /// How many operations the directory had logged for the DID at the destroy: what
    /// I7 reads the atproto key at, since the fake clocks may not move between an
    /// operation and a destroy after it.
    pub plc_ops: Option<usize>,
}

/// What I7 judges a destroy by, read at the destroy.
#[derive(Clone, Debug, Default)]
pub struct AtDestroy {
    pub journal: Option<pdsswarm_device::store::DeployJournal>,
    pub plc_ops: Option<usize>,
}

/// Reads [`AtDestroy`] from the device and the directory.
pub type DestroyProbe = Arc<dyn Fn() -> AtDestroy + Send + Sync>;

/// [`AtDestroy`] now: the probe is cloned out and run with no lock held.
fn probe(s: &Mutex<FlyState>) -> AtDestroy {
    let probe = s.lock().unwrap().probe.clone();
    probe.map(|p| p()).unwrap_or_default()
}

/// The lease the runtime last on `m` may still hold, judged at `now`.
fn leased_destroy(
    app: &str,
    m: &MockMachine,
    now: u64,
    whole_app: bool,
    seen: &AtDestroy,
) -> Option<LeasedDestroy> {
    let rt = m.runtime.as_ref().or(m.killed.as_ref())?;
    let l = rt.state.lease.lock().unwrap();
    let cur = l.current()?;
    let binds_until = cur.expires.saturating_add(l.skew_for(cur));
    (cur.holder == rt.state.holder_id && !l.released() && now < binds_until).then(|| {
        LeasedDestroy {
            app: app.to_string(),
            machine: m.id.clone(),
            not_before: cur.not_before,
            binds_until,
            at: now,
            repo_key: l.repo_key().to_string(),
            whole_app,
            journal: seen.journal.clone(),
            plc_ops: seen.plc_ops,
        }
    })
}

#[derive(Default)]
pub struct MockApp {
    pub org: String,
    pub secrets: BTreeMap<String, String>,
    pub secrets_version: u64,
    pub machines: Vec<MockMachine>,
    /// `(ip, shared)`.
    pub ips: Vec<(String, bool)>,
    pub certs: BTreeSet<String>,
}

#[derive(Default)]
pub struct FlyState {
    pub apps: BTreeMap<String, MockApp>,
    /// App names someone else holds.
    pub foreign: BTreeSet<String>,
    pub calls: Vec<Call>,
    /// `"{METHOD} {path}"` substrings whose next call fails with this status.
    pub fail_next: Vec<(String, u16)>,
    /// `"{METHOD} {path}"` substrings whose next call succeeds but whose answer is lost.
    pub crash_after: Vec<String>,
    /// Regions with no capacity.
    pub capacity: BTreeSet<String>,
    /// `(code, geo, latitude, longitude)`.
    pub regions: Vec<(String, String, f64, f64)>,
    pub nearest: String,
    /// Machines report a digest other than the pinned one.
    pub wrong_digest: bool,
    /// A ready certificate is reported as an `active` entry, not `status: "Ready"`.
    pub cert_entry_form: bool,
    /// The vars each Machine boot saw (env and secrets).
    pub boots: Vec<BTreeMap<String, String>>,
    /// The Machines API answers nothing useful (a 503 from Fly's edge) while set.
    pub api_down: bool,
    /// The next Machine delete finds it already gone: it is destroyed, and the answer
    /// is a 404.
    pub gone_on_delete: bool,
    /// Regions listed as deprecated, or as needing a paid plan.
    pub deprecated: BTreeSet<String>,
    pub paid: BTreeSet<String>,
    /// `(pattern, app)`: once a call matching the pattern is answered, `app`'s
    /// runtimes answer again (a hook for "the outage ends mid-failover").
    pub heal_after: Vec<(String, String)>,
    /// I7's record: every destroy of a runtime that may have held a lease.
    pub leased_destroys: Vec<LeasedDestroy>,
    /// Set by the stack: what is recorded with each destroy.
    pub probe: Option<DestroyProbe>,
    /// While set, every Machine booted reports this version from `_health` (`None`: no
    /// version), as an older runtime would.
    pub boot_version: Option<Option<String>>,
    /// Organization aliases → their slug: `personal` names the account's personal
    /// organization, whose apps report its own slug (the live check's
    /// `<personal-org-slug>`). An app is created in the alias's organization.
    pub aliases: BTreeMap<String, String>,
    next_id: u64,
}

impl FlyState {
    /// The slug `org` (a slug or an alias) names.
    pub fn org_slug(&self, org: &str) -> String {
        self.aliases
            .get(org)
            .cloned()
            .unwrap_or_else(|| org.to_string())
    }
}

pub struct MockFly {
    pub url: String,
    pub state: Arc<Mutex<FlyState>>,
    pub registry: Arc<Mutex<RegState>>,
    pub cloud: Arc<Cloud>,
    task: tokio::task::JoinHandle<()>,
}

impl MockFly {
    pub async fn start(cloud: Arc<Cloud>, clock: Arc<FakeClock>) -> MockFly {
        let state = Arc::new(Mutex::new(FlyState {
            regions: vec![
                ("iad".into(), "na".into(), 38.95, -77.45),
                ("ewr".into(), "na".into(), 40.69, -74.17),
                ("ord".into(), "na".into(), 41.98, -87.90),
                ("lhr".into(), "eu".into(), 51.47, -0.45),
            ],
            nearest: "iad".into(),
            ..Default::default()
        }));
        let registry = Arc::new(Mutex::new(RegState::default()));
        use base64::Engine;
        registry.lock().unwrap().auth = Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("x:{}", FLY_TOKEN.trim_start_matches("FlyV1 ")))
        ));
        let (s, r, c) = (state.clone(), registry.clone(), cloud.clone());
        let router = axum::Router::new().fallback(move |req: Request<Body>| {
            let (s, r, c, clock) = (s.clone(), r.clone(), c.clone(), clock.clone());
            async move {
                if req.uri().path().starts_with("/v2/") {
                    return registry_handle(&r, req).await;
                }
                fly_handle(&s, &r, &c, &clock, req).await
            }
        });
        let (url, task) = serve(router).await;
        MockFly {
            url,
            state,
            registry,
            cloud,
            task,
        }
    }

    pub fn calls(&self) -> Vec<Call> {
        self.state.lock().unwrap().calls.clone()
    }

    pub fn calls_to(&self, method: &str, path_has: &str) -> Vec<Call> {
        self.calls()
            .into_iter()
            .filter(|c| c.method == method && c.path.contains(path_has))
            .collect()
    }

    pub fn fail_next(&self, pattern: &str, status: u16) {
        self.state
            .lock()
            .unwrap()
            .fail_next
            .push((pattern.into(), status));
    }

    pub fn crash_after(&self, pattern: &str) {
        self.state.lock().unwrap().crash_after.push(pattern.into());
    }

    /// Heal `app`'s runtimes once a call matching `pattern` is answered.
    pub fn heal_after(&self, pattern: &str, app: &str) {
        self.state
            .lock()
            .unwrap()
            .heal_after
            .push((pattern.into(), app.into()));
    }

    /// Fly's Machines API unreachable (`true`) or back (`false`).
    pub fn set_api_down(&self, down: bool) {
        self.state.lock().unwrap().api_down = down;
    }

    /// Make `alias` name the organization `slug`, as `personal` does on Fly: every app
    /// made in it so far reports `slug` from now on.
    pub fn alias(&self, alias: &str, slug: &str) {
        let mut st = self.state.lock().unwrap();
        st.aliases.insert(alias.into(), slug.into());
        for a in st.apps.values_mut().filter(|a| a.org == alias) {
            a.org = slug.into();
        }
    }

    pub fn capacity_error(&self, region: &str) {
        self.state.lock().unwrap().capacity.insert(region.into());
    }

    pub fn apps(&self) -> Vec<String> {
        self.state.lock().unwrap().apps.keys().cloned().collect()
    }

    /// The live (not destroyed) Machines of `app`: `(id, state)`.
    pub fn machines(&self, app: &str) -> Vec<(String, String)> {
        let s = self.state.lock().unwrap();
        s.apps
            .get(app)
            .map(|a| {
                a.machines
                    .iter()
                    .filter(|m| m.state != "destroyed")
                    .map(|m| (m.id.clone(), m.state.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The runtime `app`'s live Machine runs.
    pub fn runtime(&self, app: &str) -> Option<Arc<TestRuntime>> {
        let s = self.state.lock().unwrap();
        s.apps.get(app).and_then(|a| {
            a.machines
                .iter()
                .find(|m| m.state == "started")
                .and_then(|m| m.runtime.clone())
        })
    }

    /// Every live runtime across every app.
    pub fn runtimes(&self) -> Vec<(String, Arc<TestRuntime>)> {
        let s = self.state.lock().unwrap();
        s.apps
            .iter()
            .flat_map(|(n, a)| {
                a.machines
                    .iter()
                    .filter(|m| m.state == "started")
                    .filter_map(|m| m.runtime.clone().map(|r| (n.clone(), r)))
            })
            .collect()
    }

    /// The app whose IPs include `ip`.
    pub fn app_with_ip(&self, ip: &str) -> Option<String> {
        let s = self.state.lock().unwrap();
        s.apps
            .iter()
            .find(|(_, a)| a.ips.iter().any(|(i, _)| i == ip))
            .map(|(n, _)| n.clone())
    }

    /// Whether `app` holds a ready certificate for `host`.
    pub fn cert_ready(&self, app: &str, host: &str) -> bool {
        let s = self.state.lock().unwrap();
        s.apps.get(app).is_some_and(|a| a.certs.contains(host)) && dns_ok(&self.cloud, app, host)
    }

    /// Stop `app`'s Machine as a crash would (it stays, `stopped`, and serves nothing).
    /// Cut `app`'s running runtimes off the network, leaving them running (a partition).
    pub fn cut(&self, app: &str) {
        let s = self.state.lock().unwrap();
        for m in s.apps.get(app).into_iter().flat_map(|a| a.machines.iter()) {
            if let Some(rt) = &m.runtime {
                rt.cut();
            }
        }
    }

    /// [`MockFly::cut`] as a closure that outlives a borrow of the mock.
    pub fn cutter(&self) -> impl Fn(&str) + Send + Sync + 'static {
        let state = self.state.clone();
        move |app| {
            let s = state.lock().unwrap();
            for m in s.apps.get(app).into_iter().flat_map(|a| a.machines.iter()) {
                if let Some(rt) = &m.runtime {
                    rt.cut();
                }
            }
        }
    }

    /// Undo [`MockFly::cut`]: the runtimes answer again.
    pub fn heal(&self, app: &str) {
        Self::heal_in(&self.state, app)
    }

    /// [`MockFly::heal`] on the shared state (for a hook that outlives a borrow).
    pub fn heal_in(state: &Arc<Mutex<FlyState>>, app: &str) {
        let s = state.lock().unwrap();
        for m in s.apps.get(app).into_iter().flat_map(|a| a.machines.iter()) {
            if let Some(rt) = &m.runtime {
                rt.heal();
            }
        }
    }

    pub fn kill(&self, app: &str) {
        let mut s = self.state.lock().unwrap();
        if let Some(a) = s.apps.get_mut(app) {
            for m in a.machines.iter_mut().filter(|m| m.state == "started") {
                m.state = "stopped".into();
                if let Some(rt) = m.runtime.take() {
                    rt.cut();
                    m.killed = Some(rt);
                }
            }
        }
        self.cloud
            .hosts
            .lock()
            .unwrap()
            .remove(&format!("{app}.fly.dev"));
    }
}

impl Drop for MockFly {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn acme_target(app: &str, host: &str) -> String {
    format!("{host}.{app}.flydns.net")
}

pub fn ownership_value(app: &str) -> String {
    format!("own-{app}")
}

pub fn dns_ok(cloud: &Cloud, app: &str, host: &str) -> bool {
    cloud
        .lookup(&format!("_acme-challenge.{host}"), "CNAME")
        .contains(&acme_target(app, host))
        && cloud
            .lookup(&format!("_fly-ownership.{host}"), "TXT")
            .contains(&ownership_value(app))
}

fn cert_json(st: &FlyState, cloud: &Cloud, app: &str, host: &str) -> Value {
    let ready = dns_ok(cloud, app, host);
    let a = &st.apps[app];
    let ips = |shared: bool| -> Vec<String> {
        a.ips
            .iter()
            .filter(|(ip, s)| *s == shared && (shared || ip.contains(':')))
            .map(|(ip, _)| ip.clone())
            .collect()
    };
    let (status, entries) = match (ready, st.cert_entry_form) {
        (true, false) => ("Ready", json!([])),
        (true, true) => (
            "Awaiting certificates",
            json!([{"source": "fly", "status": "active"}]),
        ),
        (false, _) => (
            "Awaiting configuration",
            json!([{"source": "fly", "status": "pending_validation"}]),
        ),
    };
    json!({
        "hostname": host,
        "configured": ready,
        "status": status,
        "certificates": entries,
        "dns_requirements": {
            "a": ips(true),
            "aaaa": ips(false),
            "cname": format!("{app}.fly.dev"),
            "acme_challenge": {"name": format!("_acme-challenge.{host}"), "target": acme_target(app, host)},
            "ownership": {"name": format!("_fly-ownership.{host}"), "app_value": ownership_value(app), "org_value": "org-own"},
        },
        "validation_errors": [],
    })
}

fn machine_json(app: &str, m: &MockMachine) -> Value {
    json!({
        "id": m.id,
        "name": m.body["name"],
        "state": m.state,
        "region": m.region,
        "config": m.body["config"],
        "image_ref": {"registry": "mock", "repository": app, "digest": m.digest},
    })
}

fn err(status: u16, code: &str, msg: &str) -> Response<Body> {
    reply(
        status,
        &[("content-type", "application/json".into())],
        json!({"error": msg, "status": code}).to_string(),
    )
}

fn ok(v: Value) -> Response<Body> {
    reply(
        200,
        &[("content-type", "application/json".into())],
        v.to_string(),
    )
}

/// An answer whose body breaks off: the call happened, the caller never learns it.
fn lost() -> Response<Body> {
    let stream = futures::stream::once(async {
        Err::<axum::body::Bytes, std::io::Error>(std::io::Error::other("connection lost"))
    });
    Response::builder()
        .status(200)
        .header("content-length", "100")
        .body(Body::from_stream(stream))
        .unwrap()
}

/// Boot a runtime from exactly `vars`, as the Machine would.
async fn boot(
    cloud: &Cloud,
    clock: &Arc<FakeClock>,
    vars: BTreeMap<String, String>,
) -> Result<TestRuntime, String> {
    if let Some(bad) = vars.keys().find(|k| !RUNTIME_VARS.contains(&k.as_str())) {
        return Err(format!("unknown variable {bad}"));
    }
    let get = |k: &str| vars.get(k).cloned().ok_or(format!("{k} missing"));
    if get("AWS_REGION")? != "auto" {
        return Err("AWS_REGION is not auto".into());
    }
    let endpoint = get("AWS_ENDPOINT_URL_S3")?;
    if let Some(want) = cloud.s3_url.lock().unwrap().clone() {
        if endpoint != want {
            return Err(format!("AWS_ENDPOINT_URL_S3 {endpoint} is not {want}"));
        }
    }
    let bucket_name = get("PDSSWARM_BUCKET_URL")?
        .strip_prefix("s3://")
        .ok_or("PDSSWARM_BUCKET_URL is not s3://")?
        .to_string();
    let id = get("AWS_ACCESS_KEY_ID")?;
    let secret = get("AWS_SECRET_ACCESS_KEY")?;
    let key = cloud.keys.lock().unwrap().get(&id).cloned();
    match key {
        Some(k) if k.secret == secret && k.buckets.contains(&bucket_name) => {}
        _ => return Err(format!("AccessDenied: key {id} on {bucket_name}")),
    }
    let bucket = cloud
        .buckets
        .lock()
        .unwrap()
        .get(&bucket_name)
        .cloned()
        .ok_or(format!("NoSuchBucket {bucket_name}"))?;
    spawn_env(vars, clock.clone(), bucket).await
}

async fn fly_handle(
    s: &Arc<Mutex<FlyState>>,
    reg: &Arc<Mutex<RegState>>,
    cloud: &Arc<Cloud>,
    clock: &Arc<FakeClock>,
    req: Request<Body>,
) -> Response<Body> {
    let method = req.method().clone();
    let call = read_call(req).await;
    let key = format!("{} {}", call.method, call.path);
    let crash = {
        let mut st = s.lock().unwrap();
        st.calls.push(call.clone());
        if call.header("authorization").as_deref() != Some(FLY_TOKEN)
            && call.header("authorization") != Some(format!("Bearer {FLY_TOKEN}"))
            && call.path != "/v1/platform/regions"
        {
            return err(401, "unauthorized", "bad token");
        }
        if st.api_down && call.path.starts_with("/v1/") {
            return err(503, "unavailable", "Fly's API is unreachable");
        }
        if let Some(i) = st.fail_next.iter().position(|(p, _)| pattern_hits(&key, p)) {
            let (_, status) = st.fail_next.remove(i);
            return err(status, "injected", "injected failure");
        }
        match st.crash_after.iter().position(|p| pattern_hits(&key, p)) {
            Some(i) => {
                st.crash_after.remove(i);
                true
            }
            None => false,
        }
    };
    let key = format!("{method} {}", call.path);
    let resp = route(s, reg, cloud, clock, method, &call).await;
    let heal = {
        let mut st = s.lock().unwrap();
        st.heal_after
            .iter()
            .position(|(p, _)| pattern_hits(&key, p))
            .map(|i| st.heal_after.remove(i).1)
    };
    if let Some(app) = heal {
        MockFly::heal_in(s, &app);
    }
    if crash {
        return lost();
    }
    resp
}

async fn route(
    s: &Arc<Mutex<FlyState>>,
    reg: &Arc<Mutex<RegState>>,
    cloud: &Arc<Cloud>,
    clock: &Arc<FakeClock>,
    method: Method,
    call: &Call,
) -> Response<Body> {
    let parts: Vec<String> = call
        .path
        .trim_start_matches('/')
        .split('/')
        .map(str::to_string)
        .collect();
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    let body = call.json();
    match (method, p.as_slice()) {
        // Fly's GraphQL API, as far as the adapter asks it: one organization by slug
        // or alias, with `slug` as given for an alias and `rawSlug` its own.
        (Method::POST, ["graphql"]) => {
            let st = s.lock().unwrap();
            let asked = body["variables"]["slug"].as_str().unwrap_or_default();
            if !body["query"]
                .as_str()
                .unwrap_or_default()
                .contains("organization(slug: $slug)")
            {
                return err(400, "bad_request", "unexpected query");
            }
            ok(json!({"data": {"organization": {"slug": asked, "rawSlug": st.org_slug(asked)}}}))
        }
        (Method::GET, ["v1", "platform", "regions"]) => {
            let st = s.lock().unwrap();
            let regions: Vec<Value> = st
                .regions
                .iter()
                .map(|(c, g, lat, lon)| json!({"code": c, "name": c, "geo_region": g, "latitude": lat, "longitude": lon, "deprecated": st.deprecated.contains(c), "requires_paid_plan": st.paid.contains(c)}))
                .collect();
            ok(json!({"Regions": regions, "nearest": st.nearest}))
        }
        (Method::GET, ["v1", "apps"]) => {
            let st = s.lock().unwrap();
            let apps: Vec<Value> = st.apps.keys().map(|n| json!({"name": n})).collect();
            ok(json!({"apps": apps, "total_apps": apps.len()}))
        }
        (Method::POST, ["v1", "apps"]) => {
            let mut st = s.lock().unwrap();
            let name = body["name"].as_str().unwrap_or_default().to_string();
            if st.foreign.contains(&name) || st.apps.contains_key(&name) {
                return err(422, "name_taken", "name has already been taken");
            }
            let org = st.org_slug(body["org_slug"].as_str().unwrap_or_default());
            st.apps.insert(
                name.clone(),
                MockApp {
                    org,
                    ..Default::default()
                },
            );
            reply(
                201,
                &[("content-type", "application/json".into())],
                json!({"id": name, "created_at": 0}).to_string(),
            )
        }
        (Method::GET, ["v1", "apps", app]) => {
            let st = s.lock().unwrap();
            match st.apps.get(*app) {
                Some(a) => ok(json!({"name": app, "organization": {"slug": a.org}})),
                None => err(404, "not_found", "app not found"),
            }
        }
        (Method::DELETE, ["v1", "apps", app]) => {
            let seen = probe(s);
            let mut st = s.lock().unwrap();
            if let Some(a) = st.apps.remove(*app) {
                let now = clock.now_micros();
                let leased: Vec<_> = a
                    .machines
                    .iter()
                    .filter(|m| m.state != "destroyed")
                    .filter_map(|m| leased_destroy(app, m, now, true, &seen))
                    .collect();
                st.leased_destroys.extend(leased);
                drop(a);
                cloud
                    .hosts
                    .lock()
                    .unwrap()
                    .remove(&format!("{app}.fly.dev"));
                ok(json!({}))
            } else {
                err(404, "not_found", "app not found")
            }
        }
        (Method::POST, ["v1", "apps", app, "secrets"]) => {
            let mut st = s.lock().unwrap();
            let Some(a) = st.apps.get_mut(*app) else {
                return err(404, "not_found", "app not found");
            };
            for (k, v) in body["values"].as_object().cloned().unwrap_or_default() {
                match v.as_str() {
                    Some(v) => a.secrets.insert(k, v.to_string()),
                    None => a.secrets.remove(&k),
                };
            }
            a.secrets_version += 1;
            ok(json!({"version": a.secrets_version}))
        }
        (Method::GET, ["v1", "apps", app, "machines"]) => {
            let listed: Vec<(Value, Option<Arc<TestRuntime>>)> = {
                let st = s.lock().unwrap();
                let Some(a) = st.apps.get(*app) else {
                    return err(404, "not_found", "app not found");
                };
                a.machines
                    .iter()
                    .filter(|m| m.state != "destroyed")
                    .map(|m| (machine_json(app, m), m.runtime.clone()))
                    .collect()
            };
            // Each service check is run as Fly runs it: against the Machine's runtime,
            // not through the device's network.
            let mut ms = Vec::new();
            for (mut v, rt) in listed {
                let checks = v["config"]["services"][0]["checks"].as_array().cloned();
                if let (Some(checks), "started") = (checks, v["state"].as_str().unwrap_or("")) {
                    let mut out = Vec::new();
                    for (i, c) in checks.iter().enumerate() {
                        let path = c["path"].as_str().unwrap_or("/");
                        let passing = match &rt {
                            Some(rt) => super::get_ok(&format!("{}{path}", rt.url)).await,
                            None => false,
                        };
                        out.push(json!({
                            "name": format!("servicecheck-{i:02}-http-2583"),
                            "status": if passing { "passing" } else { "critical" },
                            "output": if passing { "200 OK" } else { "connection refused" },
                        }));
                    }
                    v["checks"] = json!(out);
                }
                ms.push(v);
            }
            ok(json!(ms))
        }
        (Method::POST, ["v1", "apps", app, "machines"]) => {
            create_machine(s, reg, cloud, clock, app, &body).await
        }
        (Method::DELETE, ["v1", "apps", app, "machines", id]) => {
            let seen = probe(s);
            let mut st = s.lock().unwrap();
            let gone = std::mem::take(&mut st.gone_on_delete);
            let FlyState {
                apps,
                leased_destroys,
                ..
            } = &mut *st;
            let Some(a) = apps.get_mut(*app) else {
                return err(404, "not_found", "app not found");
            };
            let Some(m) = a.machines.iter_mut().find(|m| m.id == *id) else {
                return err(404, "not_found", "machine not found");
            };
            let refused = !gone && m.state == "started" && !call.query.contains("force=true");
            if m.state != "destroyed" && !refused {
                leased_destroys.extend(leased_destroy(app, m, clock.now_micros(), false, &seen));
            }
            if gone {
                m.state = "destroyed".into();
                if let Some(rt) = m.runtime.take() {
                    rt.cut();
                }
                return err(404, "not_found", "machine not found");
            }
            if m.state == "started" && !call.query.contains("force=true") {
                return err(412, "failed_precondition", "machine is started");
            }
            m.state = "destroyed".into();
            if let Some(rt) = m.runtime.take() {
                rt.cut();
            }
            cloud
                .hosts
                .lock()
                .unwrap()
                .remove(&format!("{app}.fly.dev"));
            ok(json!({"ok": true}))
        }
        (Method::GET, ["v1", "apps", app, "machines", id, "wait"]) => {
            let st = s.lock().unwrap();
            let want = url::form_urlencoded::parse(call.query.as_bytes())
                .find(|(k, _)| k == "state")
                .map(|(_, v)| v.to_string())
                .unwrap_or_default();
            let state = st
                .apps
                .get(*app)
                .and_then(|a| a.machines.iter().find(|m| m.id == *id))
                .map(|m| m.state.clone());
            match state {
                Some(st) if st == want => ok(json!({"ok": true})),
                Some(_) => err(408, "deadline_exceeded", "timeout"),
                None => err(404, "not_found", "machine not found"),
            }
        }
        (Method::GET, ["v1", "apps", app, "ip_assignments"]) => {
            let st = s.lock().unwrap();
            let Some(a) = st.apps.get(*app) else {
                return err(404, "not_found", "app not found");
            };
            let ips: Vec<Value> = a
                .ips
                .iter()
                .map(|(ip, shared)| json!({"ip": ip, "shared": shared, "region": "global"}))
                .collect();
            ok(json!({"ips": ips}))
        }
        (Method::POST, ["v1", "apps", app, "ip_assignments"]) => {
            let mut st = s.lock().unwrap();
            st.next_id += 1;
            let n = st.next_id;
            let Some(a) = st.apps.get_mut(*app) else {
                return err(404, "not_found", "app not found");
            };
            let ip = match body["type"].as_str() {
                Some("shared_v4") => (format!("203.0.113.{}", n % 250), true),
                Some("v6") => (format!("2001:db8::{n:x}"), false),
                _ => return err(400, "bad_request", "unsupported type"),
            };
            a.ips.push(ip.clone());
            ok(json!({"ip": ip.0, "shared": ip.1}))
        }
        (Method::POST, ["v1", "apps", app, "certificates", "acme"]) => {
            let mut st = s.lock().unwrap();
            let host = body["hostname"].as_str().unwrap_or_default().to_string();
            let Some(a) = st.apps.get_mut(*app) else {
                return err(404, "not_found", "app not found");
            };
            a.certs.insert(host.clone());
            ok(cert_json(&st, cloud, app, &host))
        }
        (Method::GET, ["v1", "apps", app, "certificates", host]) => {
            let st = s.lock().unwrap();
            match st.apps.get(*app) {
                Some(a) if a.certs.contains(*host) => ok(cert_json(&st, cloud, app, host)),
                _ => err(404, "not_found", "certificate not found"),
            }
        }
        _ => err(404, "not_found", &format!("no route {}", call.path)),
    }
}

async fn create_machine(
    s: &Arc<Mutex<FlyState>>,
    reg: &Arc<Mutex<RegState>>,
    cloud: &Arc<Cloud>,
    clock: &Arc<FakeClock>,
    app: &str,
    body: &Value,
) -> Response<Body> {
    let (id, vars, digest) = {
        let mut st = s.lock().unwrap();
        let region = body["region"].as_str().unwrap_or_default().to_string();
        if st.capacity.contains(&region) {
            return err(412, "insufficient_capacity", "insufficient resources");
        }
        // Fly's own answer, body and all (the live check, 2026-12-27): no `status`.
        if st.deprecated.contains(&region) {
            return reply(
                400,
                &[("content-type", "application/json".into())],
                json!({"error": format!(
                    "Region {region} is deprecated and cannot have new resources \
                     provisioned. Please consider using an alternate region such as iad"
                )})
                .to_string(),
            );
        }
        let image = body["config"]["image"].as_str().unwrap_or_default();
        // The image must be in this app's repository, and the pin must be its digest.
        let Some((repo, tag)) = image
            .split_once('/')
            .and_then(|(_, rest)| rest.split_once(':'))
        else {
            return err(400, "bad_request", "image reference");
        };
        if repo != app {
            return err(400, "bad_request", "image from another app");
        }
        let pushed = reg
            .lock()
            .unwrap()
            .manifests
            .get(&(repo.to_string(), tag.to_string()))
            .map(|m| pdsswarm_device::provision::sha256_digest(m));
        let Some(pushed) = pushed else {
            return err(400, "bad_request", "image not found");
        };
        if body["image_pins"][image].as_str() != Some(pushed.as_str()) {
            return err(400, "bad_request", "image pin does not match");
        }
        let digest = if st.wrong_digest {
            pdsswarm_device::provision::sha256_digest(b"someone else's image")
        } else {
            pushed
        };
        st.next_id += 1;
        let id = format!("m{:04}", st.next_id);
        let Some(a) = st.apps.get_mut(app) else {
            return err(404, "not_found", "app not found");
        };
        if body["min_secrets_version"].as_u64().unwrap_or(0) > a.secrets_version {
            return err(400, "bad_request", "secrets version not reached");
        }
        let mut vars: BTreeMap<String, String> = body["config"]["env"]
            .as_object()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| (k, v.as_str().unwrap_or_default().to_string()))
            .collect();
        for (k, v) in &a.secrets {
            vars.insert(k.clone(), v.clone());
        }
        a.machines.push(MockMachine {
            id: id.clone(),
            state: "created".into(),
            region,
            body: body.clone(),
            digest: digest.clone(),
            runtime: None,
            killed: None,
            boot_error: None,
        });
        st.boots.push(vars.clone());
        (id, vars, digest)
    };
    let booted = boot(cloud, clock, vars).await;
    let mut st = s.lock().unwrap();
    let boot_version = st.boot_version.clone();
    let Some(m) = st
        .apps
        .get_mut(app)
        .and_then(|a| a.machines.iter_mut().find(|m| m.id == id))
    else {
        return err(404, "not_found", "app gone");
    };
    match booted {
        Ok(rt) => {
            if let Some(v) = &boot_version {
                rt.report_version(v.as_deref());
            }
            cloud
                .hosts
                .lock()
                .unwrap()
                .insert(format!("{app}.fly.dev"), rt.url.clone());
            m.runtime = Some(Arc::new(rt));
            m.state = "started".into();
        }
        Err(e) => {
            m.boot_error = Some(e);
            m.state = "failed".into();
        }
    }
    let _ = digest;
    ok(machine_json(app, m))
}

/// Whether `pattern` occurs in `"{METHOD} {path}"`: `*` stands for one path segment
/// (no `/`), and a trailing `$` anchors the pattern at the end.
fn pattern_hits(key: &str, pattern: &str) -> bool {
    let (pattern, anchored) = match pattern.strip_suffix('$') {
        Some(p) => (p, true),
        None => (pattern, false),
    };
    (0..=key.len()).any(|i| key.is_char_boundary(i) && glob_at(&key[i..], pattern, anchored))
}

fn glob_at(key: &str, pattern: &str, anchored: bool) -> bool {
    match pattern.chars().next() {
        None => !anchored || key.is_empty(),
        Some('*') => {
            let seg = key.find('/').unwrap_or(key.len());
            (0..=seg).any(|n| glob_at(&key[n..], &pattern[1..], anchored))
        }
        Some(c) => {
            key.starts_with(c) && glob_at(&key[c.len_utf8()..], &pattern[c.len_utf8()..], anchored)
        }
    }
}

//! The rebuild drill (plan 4b, Task 9) against the loopback cloud mocks.

mod support;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use pdsswarm_core::clock::Clock;
use pdsswarm_core::dagcbor::cid_for_raw;
use pdsswarm_device::provision::auto::{Auto, InstantAwake};
use pdsswarm_device::provision::drill;
use pdsswarm_device::provision::ProviderConfig;
use pdsswarm_device::store::DrillReport;
use support::deploy::*;
use support::invariants::{at_rest, RestView};
use support::sweep::{text, Sweep};

/// A provisioned stack whose replica holds one blob.
async fn rig() -> (Stack, pdsswarm_core::Cid) {
    let s = Stack::provisioned().await;
    let bytes = b"\x89PNG drill".to_vec();
    let cid = cid_for_raw(&bytes);
    s.w.store
        .lock()
        .unwrap()
        .put_blob(&cid, "image/png", &bytes)
        .unwrap();
    (s, cid)
}

/// Only the production deployment's resources remain.
fn only_production(s: &Stack) {
    let dep = s.deployment().unwrap();
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    assert_eq!(s.tigris.buckets(), vec![dep.bucket.clone()]);
    let keys: Vec<String> = s.tigris.keys().into_iter().map(|(id, _)| id).collect();
    assert_eq!(keys, vec![dep.key_id.clone()]);
    assert!(s.cf.records().iter().all(|r| !r.name.contains("drill-")));
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
}

fn check(r: &DrillReport, name: &str) -> bool {
    r.checks
        .iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("no check {name}: {r:?}"))
        .1
}

/// A value of the drill journal, read when the hook runs.
fn journal(s: &Stack, key: &str) -> String {
    s.w.store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .unwrap()
        .data[key]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn drill_passes_on_a_healthy_replica() {
    let (s, _) = rig().await;
    let r = drill::run(&s.deployer(), ZONE).await.unwrap();
    assert!(r.ok, "{r:?}");
    for name in [
        "head",
        "blobs",
        "account_state",
        "no_password",
        "blob_over_hostname",
        "never_leased",
    ] {
        assert!(check(&r, name), "{name}: {r:?}");
    }
    only_production(&s);
    assert_eq!(s.w.store.lock().unwrap().last_drill().unwrap(), Some(r));
}

/// B1, bug 4. The drill's new name shows at the zone's nameservers only after a few
/// stale answers, and a system lookup before then caches the NXDOMAIN past the
/// verify timeout (the live check's stall). The drill asks the nameservers first and
/// makes no system lookup of the name until they answer it.
#[tokio::test]
async fn drill_waits_for_the_nameservers_before_resolving_its_name() {
    let (s, _) = rig().await;
    s.net.answer_late("drill-", 3);
    let r = drill::run(&s.deployer(), ZONE).await.unwrap();
    assert!(r.ok, "{r:?}");
    assert!(check(&r, "blob_over_hostname"), "{r:?}");
    assert!(s.net.poisoned.lock().unwrap().is_empty());
    let log = s.net.log.lock().unwrap().clone();
    let first_lookup = log.iter().position(|l| l.starts_with("lookup "));
    let last_stale = log.iter().rposition(|l| l.ends_with(" false"));
    assert!(
        last_stale.is_some() && first_lookup > last_stale,
        "the nameservers were asked until they answered, before any lookup: {log:?}"
    );
    only_production(&s);
}

#[tokio::test]
async fn drill_never_leases() {
    let (s, _) = rig().await;
    let before = serde_json::to_value(s.w.store.lock().unwrap().issuer_state().unwrap()).unwrap();
    let issued = s.daemon().issued().await;
    let r = drill::run(&s.deployer(), ZONE).await.unwrap();
    assert!(check(&r, "never_leased"), "{r:?}");
    assert_eq!(
        serde_json::to_value(s.w.store.lock().unwrap().issuer_state().unwrap()).unwrap(),
        before
    );
    assert_eq!(s.daemon().issued().await, issued);
    assert!(s.leased().await, "production keeps its lease");
}

#[tokio::test]
async fn drill_runtime_has_no_password() {
    let (s, _) = rig().await;
    let status = Arc::new(Mutex::new(None));
    let (st, store) = (status.clone(), s.w.store.clone());
    let did = s.w.did.clone();
    *s.dns.on_acme.lock().unwrap() = Some(Box::pin(async move {
        let base = store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .unwrap()
            .data["base_url"]
            .as_str()
            .unwrap()
            .to_string();
        let (code, _) = support::App {
            http: reqwest::Client::new(),
            url: base,
        }
        .post(
            "/xrpc/com.atproto.server.createSession",
            &serde_json::json!({"identifier": did, "password": support::PASSWORD}),
            None,
        )
        .await;
        *st.lock().unwrap() = Some(code);
    }));
    let r = drill::run(&s.deployer(), ZONE).await.unwrap();
    assert!(check(&r, "no_password"), "{r:?}");
    let code = status.lock().unwrap().expect("the hook ran");
    assert_ne!(
        code, 200,
        "the password must not sign in on a drill runtime"
    );
}

#[tokio::test]
async fn drill_detects_missing_blob() {
    let (s, cid) = rig().await;
    let (store, cloud) = (s.w.store.clone(), s.cloud.clone());
    *s.dns.on_acme.lock().unwrap() = Some(Box::pin(async move {
        let bucket = store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .unwrap()
            .data["bucket"]
            .as_str()
            .unwrap()
            .to_string();
        let b = cloud.buckets.lock().unwrap().get(&bucket).cloned().unwrap();
        b.delete(&format!("blobs/{cid}")).await.unwrap();
    }));
    let r = drill::run(&s.deployer(), ZONE).await.unwrap();
    assert!(!r.ok);
    assert!(!check(&r, "blobs"), "{r:?}");
    only_production(&s);
}

#[tokio::test]
async fn drill_cleans_up_after_failure() {
    let (s, _) = rig().await;
    s.dns.drop_ownership.store(true, Ordering::SeqCst);
    let r = drill::run(&s.deployer(), ZONE).await.unwrap();
    assert!(!r.ok);
    assert!(r.error.as_deref().unwrap().contains("certificate"), "{r:?}");
    s.dns.drop_ownership.store(false, Ordering::SeqCst);
    only_production(&s);
    assert_eq!(s.w.store.lock().unwrap().last_drill().unwrap(), Some(r));
}

#[tokio::test]
async fn drill_crash_resumes_to_cleanup() {
    let (s, _) = rig().await;
    s.fly.crash_after("DELETE /v1/apps/*$");
    assert!(drill::run(&s.deployer(), ZONE).await.is_err());
    let app = journal(&s, "app");
    assert!(s.w.store.lock().unwrap().last_drill().unwrap().is_none());
    let r = drill::run(&s.deployer(), ZONE).await.unwrap();
    assert!(r.ok, "the checks passed before the crash: {r:?}");
    assert!(!s.fly.apps().contains(&app));
    only_production(&s);
}

#[tokio::test]
async fn drill_needs_no_touch_id() {
    let (s, _) = rig().await;
    s.w.dev.hw.cancel_presence(true);
    let r = drill::run(&s.deployer(), ZONE).await.unwrap();
    assert!(r.ok, "{r:?}");
}

#[tokio::test]
async fn drill_schedule() {
    let (s, _) = rig().await;
    let cfg = ProviderConfig {
        fly_org: "personal".into(),
        region: None,
        zone: ZONE.into(),
        relays: None,
        auto_failover_after_secs: 1800,
        drill_every_days: 7,
    };
    let auto = Auto::new(s.deployer(), cfg.clone(), Arc::new(InstantAwake::default()));
    assert!(auto.maybe_drill().await.unwrap().unwrap().ok);
    assert!(auto.maybe_drill().await.is_none(), "not due yet");
    s.w.clock
        .advance(7 * 24 * 3600 * support::SEC - support::SEC);
    assert!(auto.maybe_drill().await.is_none(), "a second short of due");
    s.w.clock.advance(support::SEC);
    assert!(auto.maybe_drill().await.unwrap().unwrap().ok);
    only_production(&s);

    let off = Auto::new(
        s.deployer(),
        ProviderConfig {
            drill_every_days: 0,
            ..cfg
        },
        Arc::new(InstantAwake::default()),
    );
    s.w.clock.advance(30 * 24 * 3600 * support::SEC);
    assert!(off.maybe_drill().await.is_none());
}

// ---------------------------------------------------------------------------
// Mutant survivors (fd05e72).
// ---------------------------------------------------------------------------

/// A drill never runs over another deployment operation's journal.
#[tokio::test]
async fn drill_refuses_another_operation() {
    use pdsswarm_device::store::{DeployJournal, DeployKind};
    let (s, _) = rig().await;
    let j = DeployJournal {
        kind: DeployKind::MoveHostname,
        stage: 0,
        data: serde_json::json!({}),
        waiting: false,
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&j))
        .unwrap();
    let e = drill::run(&s.deployer(), ZONE).await.unwrap_err();
    assert!(e.to_string().contains("in progress"), "{e}");
    assert_eq!(s.fly.apps().len(), 1);
}

/// A drill resumed in its cleanup keeps the error it stopped on, and its duration
/// counts from its start.
#[tokio::test]
async fn drill_resumed_in_cleanup_keeps_error_and_duration() {
    use pdsswarm_device::store::{DeployJournal, DeployKind};
    let (s, _) = rig().await;
    let started = s.w.clock.now_micros();
    let j = DeployJournal {
        kind: DeployKind::Drill,
        stage: 4,
        data: serde_json::json!({
            "hostname": format!("drill-gone.{ZONE}"),
            "started": started,
            "error": "boom",
        }),
        waiting: false,
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&j))
        .unwrap();
    s.w.clock.advance(5 * support::SEC + 999_999);
    let r = drill::run(&s.deployer(), ZONE).await.unwrap();
    assert_eq!(r.error.as_deref(), Some("boom"), "{r:?}");
    assert_eq!(r.duration_secs, 5);
    assert!(!r.ok);
    only_production(&s);
}

/// The runtime's blobs are read over every page of `listBlobs`.
#[tokio::test]
async fn drill_reads_every_page_of_blobs() {
    let (s, _) = rig().await;
    {
        let st = s.w.store.lock().unwrap();
        for i in 0..501u32 {
            let bytes = format!("blob {i}").into_bytes();
            st.put_blob(&cid_for_raw(&bytes), "text/plain", &bytes)
                .unwrap();
        }
    }
    let r = drill::run(&s.deployer(), ZONE).await.unwrap();
    assert!(check(&r, "blobs"), "{r:?}");
    assert!(r.ok, "{r:?}");
}

/// A device that holds no account state (a store from before it was kept) has nothing
/// to compare.
#[tokio::test]
async fn drill_with_no_account_state() {
    let (s, _) = rig().await;
    let db = s.w.dev.dir.path().join("state").join("state.sqlite");
    rusqlite::Connection::open(db)
        .unwrap()
        .execute("DELETE FROM kv WHERE key = 'account_state'", [])
        .unwrap();
    assert!(s.w.store.lock().unwrap().account_state().unwrap().is_none());
    let r = drill::run(&s.deployer(), ZONE).await.unwrap();
    assert!(check(&r, "account_state"), "{r:?}");
}

/// The internet, except that a drill hostname's `getBlob` answers 500 (with the
/// blob's bytes).
struct BlobFails {
    inner: Arc<dyn pdsswarm_device::provision::Net>,
    proxy: String,
    to: Arc<Mutex<String>>,
}

#[async_trait::async_trait]
impl pdsswarm_device::provision::Net for BlobFails {
    async fn url_for(&self, host: &str) -> Result<String, pdsswarm_device::provision::CloudError> {
        let real = self.inner.url_for(host).await?;
        if !host.starts_with("drill-") {
            return Ok(real);
        }
        *self.to.lock().unwrap() = real;
        Ok(self.proxy.clone())
    }

    async fn authoritative(
        &self,
        zone: &pdsswarm_device::provision::Zone,
        name: &str,
        kind: pdsswarm_device::provision::RecordKind,
        content: &str,
    ) -> Result<bool, pdsswarm_device::provision::CloudError> {
        self.inner.authoritative(zone, name, kind, content).await
    }
}

/// The blob read over the hostname counts only with a success status.
#[tokio::test]
async fn drill_blob_over_hostname_needs_success() {
    let (s, _) = rig().await;
    let to = Arc::new(Mutex::new(String::new()));
    let blob_calls = Arc::new(Mutex::new(0u32));
    let (to2, calls2) = (to.clone(), blob_calls.clone());
    let router = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let (to, calls) = (to2.clone(), calls2.clone());
        async move {
            let base = to.lock().unwrap().clone();
            let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
            let resp = reqwest::get(format!("{base}{pq}")).await.unwrap();
            let mut status = resp.status().as_u16();
            let ct = resp.headers().get("content-type").cloned();
            let body = resp.bytes().await.unwrap();
            if uri.path().ends_with("getBlob") {
                *calls.lock().unwrap() += 1;
                status = 500;
            }
            let mut r = axum::http::Response::builder().status(status);
            if let Some(ct) = ct {
                r = r.header("content-type", ct);
            }
            r.body(axum::body::Body::from(body)).unwrap()
        }
    });
    let (proxy, _task) = support::cloud::serve(router).await;
    let mut d = s.deployer();
    d.p.net = Arc::new(BlobFails {
        inner: d.p.net.clone(),
        proxy,
        to,
    });
    let r = drill::run(&d, ZONE).await.unwrap();
    assert_eq!(*blob_calls.lock().unwrap(), 1);
    assert!(!check(&r, "blob_over_hostname"), "{r:?}");
    assert!(check(&r, "blobs"), "{r:?}");
    assert!(!r.ok);
    only_production(&s);
}

// ---- crash sweeps ----

struct DRig {
    s: Stack,
}

async fn drig() -> DRig {
    DRig { s: rig().await.0 }
}

async fn drill_run(d: &DRig) -> Result<(), String> {
    text(drill::run(&d.s.deployer(), ZONE).await)
}

/// The next run: the drill again while its journal is left (it finishes it), or after
/// a report of failure (a cut write fails the drill, and says so), unless it reported
/// a pass.
async fn drill_next(d: &DRig) -> Result<(), String> {
    let journal = d.s.w.store.lock().unwrap().deploy_journal().unwrap();
    let passed =
        d.s.w
            .store
            .lock()
            .unwrap()
            .last_drill()
            .unwrap()
            .is_some_and(|r| r.ok);
    if journal.is_none() && passed {
        return Ok(());
    }
    drill_run(d).await
}

fn drill_check(d: &DRig) {
    let s = &d.s;
    at_rest(&s.w.store, &s.w.plc, &s.w.did, &RestView::of_stack(s));
    only_production(s);
    let report = s.w.store.lock().unwrap().last_drill().unwrap();
    let report = report.expect("the drill reported");
    assert!(report.ok, "{report:?}");
}

#[tokio::test]
async fn sweep_drill() {
    sweep_drilling("drill", false).await;
}

#[tokio::test]
#[ignore = "deep sweep (a full drill after every cut, over 5 min): a large build host"]
async fn sweep_drill_double() {
    sweep_drilling("drill double", true).await;
}

async fn sweep_drilling(name: &str, double: bool) {
    let swept = Sweep::new(name, double)
        .run(
            drig,
            |d: &DRig| d.s.w.store.clone(),
            |d| Box::pin(drill_run(d)),
            |d| Box::pin(drill_next(d)),
            |d, _| drill_check(d),
        )
        .await;
    eprintln!("sweep {name}: {swept:?}");
}

// ---- B1-R4: the nameserver gate is bounded, and an empty answer is not settled ----

use pdsswarm_device::provision::{CloudError, Dns, Net, Record, RecordKind, RecordSpec, Zone};

/// The DNS provider, but its first `n` reads of a `drill-` name come back empty: the
/// record lags the provider's read.
struct LagDns {
    inner: Arc<dyn Dns>,
    n: Mutex<u32>,
}

#[async_trait::async_trait]
impl Dns for LagDns {
    async fn zone(&self, hostname: &str) -> Result<Zone, CloudError> {
        self.inner.zone(hostname).await
    }
    async fn records(&self, zone: &str, name: &str) -> Result<Vec<Record>, CloudError> {
        if name.starts_with("drill-") {
            let mut n = self.n.lock().unwrap();
            if *n > 0 {
                *n -= 1;
                return Ok(Vec::new());
            }
        }
        self.inner.records(zone, name).await
    }
    async fn upsert(&self, zone: &str, spec: &RecordSpec) -> Result<Record, CloudError> {
        self.inner.upsert(zone, spec).await
    }
    async fn delete(&self, zone: &str, name: &str, kind: RecordKind) -> Result<(), CloudError> {
        self.inner.delete(zone, name, kind).await
    }
    async fn delete_record(&self, zone: &str, id: &str) -> Result<(), CloudError> {
        self.inner.delete_record(zone, id).await
    }
    async fn check_token(&self) -> Result<(), CloudError> {
        self.inner.check_token().await
    }
}

/// A provider read that shows no record yet is not a settled name: the drill reads
/// again, and asks the nameservers, before any system lookup.
#[tokio::test]
async fn drill_waits_while_the_provider_shows_no_record() {
    let (s, _) = rig().await;
    s.net.answer_late("drill-", 3);
    let mut d = s.deployer();
    d.p.dns = Arc::new(LagDns {
        inner: d.p.dns.clone(),
        n: Mutex::new(2),
    });
    let r = drill::run(&d, ZONE).await.unwrap();
    assert!(s.net.poisoned.lock().unwrap().is_empty(), "{r:?}");
    assert!(r.ok, "{r:?}");
    only_production(&s);
}

/// Nameservers that answer slowly, or never.
struct SlowNs {
    inner: Arc<dyn Net>,
    /// How long a `drill-` question takes; `None` is never.
    takes: Option<std::time::Duration>,
}

#[async_trait::async_trait]
impl Net for SlowNs {
    async fn url_for(&self, host: &str) -> Result<String, CloudError> {
        if host.starts_with("drill-") {
            return Err(CloudError::Unreachable("dns", "unresolved".into()));
        }
        self.inner.url_for(host).await
    }

    async fn authoritative(
        &self,
        zone: &Zone,
        name: &str,
        kind: RecordKind,
        content: &str,
    ) -> Result<bool, CloudError> {
        if name.starts_with("drill-") {
            match self.takes {
                Some(t) => tokio::time::sleep(t).await,
                None => futures::future::pending::<()>().await,
            }
        }
        self.inner.authoritative(zone, name, kind, content).await
    }
}

/// The verify timeout bounds the whole wait, the nameservers' and the hostname's
/// together, and each question in it: a hung nameserver does not hang the drill.
#[tokio::test]
async fn drill_verify_is_bounded_by_its_timeout() {
    for takes in [None, Some(std::time::Duration::from_millis(4_500))] {
        let (s, _) = rig().await;
        let mut d = s.deployer();
        let verify = d.timing.verify;
        d.p.net = Arc::new(SlowNs {
            inner: d.p.net.clone(),
            takes,
        });
        let t0 = std::time::Instant::now();
        let r = tokio::time::timeout(verify * 3, drill::run(&d, ZONE))
            .await
            .unwrap_or_else(|_| panic!("{takes:?}: the drill hung"))
            .unwrap();
        let took = t0.elapsed();
        assert!(!r.ok, "{r:?}");
        assert!(
            took < verify + std::time::Duration::from_secs(3),
            "{takes:?}: {took:?} against a verify timeout of {verify:?}"
        );
        only_production(&s);
    }
}

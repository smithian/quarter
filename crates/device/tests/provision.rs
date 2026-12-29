//! First provisioning (plan 4b, Task 5) against the loopback cloud mocks.

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use pdsswarm_device::commands::Local;
use pdsswarm_device::daemon::Config;
use pdsswarm_device::provision::provision::{handle_txt, provision, resume, HandleTxt};
use pdsswarm_device::provision::steps::DeployError;
use pdsswarm_device::provision::ProviderConfig;
use pdsswarm_device::recovery::RecoveryKey;
use pdsswarm_device::store::{IdentityKind, Journal, Stage};
use pdsswarm_device::tty::ScriptedTty;
use serde_json::json;
use support::cloud::RUNTIME_VARS;
use support::deploy::*;
use support::invariants::{at_rest, RestView};
use support::sweep::{block, text, Sweep};
use support::{cheap_hash, PASSWORD};

fn account() -> Option<serde_json::Value> {
    Some(json!({"password_hash": cheap_hash(PASSWORD)}))
}

#[tokio::test]
async fn provision_new_account_end_to_end() {
    let s = Stack::new().await;
    let d = s.deployer();
    let out = provision(&d, &*s.switch, HOSTNAME, account())
        .await
        .unwrap();

    let dep = s.deployment().expect("the deployment is recorded");
    assert_eq!(out["app"], dep.app);
    assert_eq!(dep.hostname, HOSTNAME);
    assert!(
        dep.app.starts_with("pds-") && dep.app.len() == 14,
        "{}",
        dep.app
    );
    assert_eq!(dep.image_digest, s.image.meta.manifest_digest);
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());

    // One app, one Machine, the hostname pointing at it with a ready certificate.
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    assert_eq!(s.fly.machines(&dep.app).len(), 1);
    assert!(s.fly.cert_ready(&dep.app, HOSTNAME));
    assert_eq!(s.hostname_app().as_deref(), Some(dep.app.as_str()));

    // The daemon was started on the new runtime and the created-genesis marker leases
    // at once.
    let daemon = s.switch.daemon().expect("the switch started the daemon");
    assert_eq!(
        daemon.runtime_target().await,
        (dep.base_url.clone(), HOSTNAME.to_string())
    );
    daemon.lease_tick().await.unwrap();
    assert!(
        daemon.issued().await.is_some(),
        "the lease is issued at once"
    );

    // The relay was asked to crawl, and a post through the hostname reaches it.
    assert_eq!(s.relay.crawls(), vec![HOSTNAME.to_string()]);
    s.app_post(PASSWORD, "first").await;
}

#[tokio::test]
async fn hostname_moves_only_after_cert_ready() {
    let s = Stack::new().await;
    s.dns.drop_ownership.store(true, Ordering::SeqCst);
    let d = s.deployer();
    let e = provision(&d, &*s.switch, HOSTNAME, account())
        .await
        .unwrap_err();
    assert!(matches!(e, DeployError::Timeout(_)), "{e}");
    // The runtime is attached, but no hostname record exists.
    let dep = s.deployment().unwrap();
    assert!(s.cf.records().iter().all(|r| r.name != HOSTNAME));
    assert_eq!(s.hostname_app(), None);

    // Once the ownership record lands, a resume issues the certificate and points the
    // hostname.
    s.dns.drop_ownership.store(false, Ordering::SeqCst);
    // Resuming re-runs issue_cert, which re-sets the challenge records.
    resume(&d, &*s.switch, None).await.unwrap().unwrap();
    assert_eq!(s.hostname_app().as_deref(), Some(dep.app.as_str()));
    assert_eq!(s.fly.machines(&dep.app).len(), 1);
}

#[tokio::test]
async fn runtime_gets_only_scoped_key() {
    let s = Stack::new().await;
    let d = s.deployer();
    provision(&d, &*s.switch, HOSTNAME, account())
        .await
        .unwrap();
    let dep = s.deployment().unwrap();

    let boots = s.fly.state.lock().unwrap().boots.clone();
    assert_eq!(boots.len(), 1);
    let vars = &boots[0];
    for k in vars.keys() {
        assert!(RUNTIME_VARS.contains(&k.as_str()), "unexpected var {k}");
    }
    assert_eq!(vars["AWS_ACCESS_KEY_ID"], dep.key_id);
    assert_ne!(vars["AWS_ACCESS_KEY_ID"], support::cloud::TIGRIS_ADMIN_ID);
    assert!(vars
        .values()
        .all(|v| v != support::cloud::TIGRIS_ADMIN_SECRET));
    assert!(vars
        .values()
        .all(|v| !v.contains("fm2_") && v != support::cloud::CF_TOKEN));

    // The key's secret went to Fly secrets, not the Machine's env.
    let st = s.fly.state.lock().unwrap();
    let app = &st.apps[&dep.app];
    assert!(app.secrets.contains_key("AWS_SECRET_ACCESS_KEY"));
    let m = &app.machines[0];
    let env = &m.body["config"]["env"];
    assert!(env.get("AWS_SECRET_ACCESS_KEY").is_none());
    assert!(env.get("AWS_ACCESS_KEY_ID").is_none());
    drop(st);

    // The key is scoped to this bucket only; the device keeps no secret.
    let keys = s.tigris.keys();
    let (_, k) = keys.iter().find(|(_, k)| k.name == dep.app).unwrap();
    assert_eq!(k.buckets, vec![dep.bucket.clone()]);
    let state =
        std::fs::read_to_string(s.w.dev.dir.path().join("state").join("config.toml")).unwrap();
    assert!(!state.contains(&k.secret));
}

#[tokio::test]
async fn start_runtime_resume_makes_one_machine() {
    let s = Stack::new().await;
    // The create succeeds but its answer is lost.
    s.fly.crash_after("POST /v1/apps/*/machines$");
    let d = s.deployer();
    let e = provision(&d, &*s.switch, HOSTNAME, account()).await;
    assert!(e.is_err());
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    let app = j.data["app"].as_str().unwrap().to_string();

    resume(&d, &*s.switch, account()).await.unwrap().unwrap();
    assert_eq!(s.fly.machines(&app).len(), 1);
    assert_eq!(
        s.fly
            .calls_to("POST", &format!("/v1/apps/{app}/machines"))
            .len(),
        1
    );
    assert_eq!(s.fly.state.lock().unwrap().boots.len(), 1);
}

/// Every crash point resumes to one app, one bucket, one key, one Machine and a live
/// lease.
#[tokio::test]
async fn provision_crash_points_resume() {
    for point in [
        "fly:POST /v1/apps$",
        "fly:POST /v1/apps/*/ip_assignments",
        "tigris:PUT /pds-",
        "tigris:CreateAccessKey",
        "tigris:AttachUserPolicy",
        "fly:POST /v1/apps/*/secrets",
        "fly:POST /v1/apps/*/machines$",
        "fly:POST /v1/apps/*/certificates/acme",
        "switch",
    ] {
        let s = Stack::new().await;
        match point.split_once(':') {
            Some(("fly", p)) => s.fly.crash_after(p),
            Some(("tigris", p)) => s.tigris.crash_after(p),
            _ => s.switch.fail.store(1, Ordering::SeqCst),
        }
        let d = s.deployer();
        let first = provision(&d, &*s.switch, HOSTNAME, account()).await;
        assert!(first.is_err(), "{point}: the crash fails the run");
        // A second provision for the same hostname continues the journal.
        provision(&d, &*s.switch, HOSTNAME, account())
            .await
            .unwrap_or_else(|e| panic!("{point}: {e}"));

        let dep = s.deployment().unwrap();
        assert_eq!(s.fly.apps(), vec![dep.app.clone()], "{point}");
        assert_eq!(s.fly.machines(&dep.app).len(), 1, "{point}");
        assert_eq!(s.tigris.buckets(), vec![dep.bucket.clone()], "{point}");
        let keys = s.tigris.keys();
        assert_eq!(keys.len(), 1, "{point}: {keys:?}");
        assert_eq!(keys[0].0, dep.key_id, "{point}");
        assert_eq!(
            s.hostname_app().as_deref(),
            Some(dep.app.as_str()),
            "{point}"
        );
        let daemon = s.switch.daemon().unwrap();
        daemon.lease_tick().await.unwrap();
        assert!(daemon.issued().await.is_some(), "{point}");
    }
}

#[tokio::test]
async fn provision_refused_for_hand_attached_runtime() {
    let s = Stack::new().await;
    // A plan 3 attach to a runtime the device did not provision.
    let rt = s.w.runtime().await;
    let client = s.w.client(&rt);
    pdsswarm_device::attach::attach(
        &s.w.vault,
        &s.w.store,
        &client,
        &s.w.info(),
        support::DEVICE_ID,
        &*s.w.clock,
        Default::default(),
        account(),
    )
    .await
    .unwrap();

    let d = s.deployer();
    let e = provision(&d, &*s.switch, HOSTNAME, account())
        .await
        .unwrap_err();
    assert!(
        matches!(e, DeployError::Refused(ref m) if m.contains("failover")),
        "{e}"
    );
    assert!(s.fly.apps().is_empty());
    assert!(s.tigris.buckets().is_empty());
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
}

/// A DNS whose first read of `_atproto.*` lets another writer add a record of its own
/// right after: what `drop_handle_txt` checked is not what is there when it deletes.
struct RacingDns {
    inner: Arc<dyn pdsswarm_device::provision::Dns>,
    cloud: Arc<support::cloud::Cloud>,
    raced: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl pdsswarm_device::provision::Dns for RacingDns {
    async fn zone(
        &self,
        hostname: &str,
    ) -> Result<pdsswarm_device::provision::Zone, pdsswarm_device::provision::CloudError> {
        self.inner.zone(hostname).await
    }
    async fn records(
        &self,
        zone: &str,
        name: &str,
    ) -> Result<Vec<pdsswarm_device::provision::Record>, pdsswarm_device::provision::CloudError>
    {
        let r = self.inner.records(zone, name).await;
        if name.starts_with("_atproto.") && !self.raced.swap(true, Ordering::SeqCst) {
            self.cloud
                .records
                .lock()
                .unwrap()
                .push(support::cloud::MockRecord {
                    id: "foreign-1".into(),
                    zone: zone.into(),
                    kind: "TXT".into(),
                    name: name.into(),
                    content: "\"did=did:plc:someoneelse\"".into(),
                    ttl: 300,
                    proxied: false,
                });
        }
        r
    }
    async fn upsert(
        &self,
        zone: &str,
        spec: &pdsswarm_device::provision::RecordSpec,
    ) -> Result<pdsswarm_device::provision::Record, pdsswarm_device::provision::CloudError> {
        self.inner.upsert(zone, spec).await
    }
    async fn delete(
        &self,
        zone: &str,
        name: &str,
        kind: pdsswarm_device::provision::RecordKind,
    ) -> Result<(), pdsswarm_device::provision::CloudError> {
        self.inner.delete(zone, name, kind).await
    }
    async fn delete_record(
        &self,
        zone: &str,
        id: &str,
    ) -> Result<(), pdsswarm_device::provision::CloudError> {
        self.inner.delete_record(zone, id).await
    }
    async fn check_token(&self) -> Result<(), pdsswarm_device::provision::CloudError> {
        self.inner.check_token().await
    }
}

/// `drop_handle_txt` deletes exactly the record it checked: one another writer adds
/// meanwhile stays (A3-R10).
#[tokio::test]
async fn drop_handle_txt_deletes_only_the_record_it_checked() {
    use pdsswarm_device::provision::provision::drop_handle_txt;
    let s = Stack::new().await;
    let mut p = s.providers();
    assert_eq!(
        handle_txt(&p, ZONE, HANDLE_IN_ZONE, &s.w.did)
            .await
            .unwrap(),
        HandleTxt::Set
    );
    p.dns = Arc::new(RacingDns {
        inner: p.dns.clone(),
        cloud: s.cloud.clone(),
        raced: Default::default(),
    });
    assert!(drop_handle_txt(&p, ZONE, HANDLE_IN_ZONE, &s.w.did)
        .await
        .unwrap());
    assert_eq!(
        s.cloud.lookup(&format!("_atproto.{HANDLE_IN_ZONE}"), "TXT"),
        vec!["did=did:plc:someoneelse".to_string()]
    );
}

#[tokio::test]
async fn handle_txt_set_in_zone() {
    let s = Stack::new().await;
    let p = s.providers();
    assert_eq!(
        handle_txt(&p, ZONE, HANDLE_IN_ZONE, &s.w.did)
            .await
            .unwrap(),
        HandleTxt::Set
    );
    assert_eq!(
        s.cloud.lookup(&format!("_atproto.{HANDLE_IN_ZONE}"), "TXT"),
        vec![format!("did={}", s.w.did)]
    );
    // Updated in place, not duplicated.
    assert_eq!(
        handle_txt(&p, ZONE, HANDLE_IN_ZONE, &s.w.did)
            .await
            .unwrap(),
        HandleTxt::Set
    );
    assert_eq!(
        s.cloud
            .lookup(&format!("_atproto.{HANDLE_IN_ZONE}"), "TXT")
            .len(),
        1
    );
    // A handle outside the zone is left alone.
    assert_eq!(
        handle_txt(&p, ZONE, "bob.elsewhere.org", &s.w.did)
            .await
            .unwrap(),
        HandleTxt::NotInZone
    );
    assert!(s
        .cloud
        .lookup("_atproto.bob.elsewhere.org", "TXT")
        .is_empty());
}

// ---------------------------------------------------------------------------
// Mutant survivors (fd05e72).
// ---------------------------------------------------------------------------

/// The hostname is polled until it answers, not given up on at the first miss.
#[tokio::test]
async fn hostname_verified_once_it_answers() {
    let s = Stack::new().await;
    s.net.set_down(HOSTNAME, true);
    let (net, store) = (s.net.clone(), s.w.store.clone());
    tokio::spawn(async move {
        loop {
            let stage = store
                .lock()
                .unwrap()
                .deploy_journal()
                .unwrap()
                .map(|j| j.stage);
            if stage == Some(8) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        net.set_down(HOSTNAME, false);
    });
    provision(&s.deployer(), &*s.switch, HOSTNAME, account())
        .await
        .unwrap();
}

/// Each relay's crawl and status are reported, and a failure of either is a warning.
#[tokio::test]
async fn crawl_reports_and_warns() {
    let s = Stack::new().await;
    let out = provision(&s.deployer(), &*s.switch, HOSTNAME, account())
        .await
        .unwrap();
    assert_eq!(out["relays"][0]["crawl"], "ok", "{out}");
    assert_eq!(out["relays"][0]["status"], "active", "{out}");
    assert_eq!(out["warnings"], json!([]), "{out}");

    for (path, warning) in [
        ("requestCrawl", "requestCrawl failed"),
        ("getHostStatus", "getHostStatus failed"),
    ] {
        let s = Stack::new().await;
        s.relay.fail_next(path);
        let out = provision(&s.deployer(), &*s.switch, HOSTNAME, account())
            .await
            .unwrap();
        assert!(out["warnings"].to_string().contains(warning), "{out}");
    }
}

/// A provisioning resumed after its attach's transaction (the stage not yet
/// recorded) does not attach again.
#[tokio::test]
async fn provision_resumed_after_attach_does_not_attach_again() {
    let s = Stack::new().await;
    s.switch.fail.store(1, Ordering::SeqCst);
    let d = s.deployer();
    provision(&d, &*s.switch, HOSTNAME, account())
        .await
        .unwrap_err();
    let mut j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.stage, 5);
    j.stage = 4;
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&j))
        .unwrap();
    let out = resume(&d, &*s.switch, account()).await.unwrap().unwrap();
    assert_eq!(out["app"], s.deployment().unwrap().app);
}

// ---- crash sweeps ----

async fn provision_run(s: &Stack) -> Result<(), String> {
    text(provision(&s.deployer(), &*s.switch, HOSTNAME, account()).await)
}

/// The next run: the journal's resume, or the command again unless it finished.
///
/// A run that meets a hydrated runtime after a heal refuses, naming the command (review
/// S2): the next run is that command, and must finish. Each run makes at most one app.
async fn provision_next(s: &Stack) -> Result<(), String> {
    match provision_next_once(s).await {
        Err(e) if e.contains("as the one set aside before it did") => provision_next_once(s).await,
        r => r,
    }
}

async fn provision_next_once(s: &Stack) -> Result<(), String> {
    let made = || {
        s.fly
            .calls()
            .iter()
            .filter(|c| c.method == "POST" && c.path == "/v1/apps")
            .count()
    };
    let before = made();
    let r = provision_next_inner(s).await;
    assert!(made() - before <= 1, "a run made more than one app");
    r
}

async fn provision_next_inner(s: &Stack) -> Result<(), String> {
    let journal = s.w.store.lock().unwrap().deploy_journal().unwrap();
    if journal.is_some() {
        return match resume(&s.deployer(), &*s.switch, account()).await {
            Ok(Some(_)) => Ok(()),
            other => Err(format!("{other:?}")),
        };
    }
    if s.deployment().is_some() {
        return Ok(());
    }
    provision_run(s).await
}

fn provision_check(s: &Stack) {
    at_rest(&s.w.store, &s.w.plc, &s.w.did, &RestView::of_stack(s));
    let dep = s.deployment().unwrap();
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    assert_eq!(s.fly.machines(&dep.app).len(), 1);
    assert_eq!(s.tigris.buckets(), vec![dep.bucket.clone()]);
    let keys = s.tigris.keys();
    assert_eq!(keys.len(), 1, "{keys:?}");
    assert_eq!(keys[0].0, dep.key_id);
    assert_eq!(s.hostname_app().as_deref(), Some(dep.app.as_str()));
    block(async {
        let daemon = s.switch.daemon().unwrap();
        daemon.lease_tick().await.unwrap();
        assert!(
            daemon.issued().await.is_some(),
            "the new runtime is granted"
        );
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_provision() {
    sweep_provisioning("provision", false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (thousands of stacks; a Mac runs out of ephemeral ports): a large build host"]
async fn sweep_provision_double() {
    sweep_provisioning("provision double", true).await;
}

async fn sweep_provisioning(name: &str, double: bool) {
    let swept = Sweep::new(name, double)
        .run(
            Stack::new,
            |s: &Stack| s.w.store.clone(),
            |s| Box::pin(provision_run(s)),
            |s| Box::pin(provision_next(s)),
            |s, _| provision_check(s),
        )
        .await;
    eprintln!("sweep {name}: {swept:?}");
}

/// Review S2: the daemon's resume (unattended) of a provision cut after its hydrate
/// names the command and changes nothing; the command then heals it.
#[tokio::test(flavor = "multi_thread")]
async fn an_unattended_resume_after_the_hydrate_cut_names_the_command() {
    let s = Stack::new().await;
    // The attach write, after the runtime hydrated (`sweep_provision`'s k 28).
    s.w.store.lock().unwrap().fail_after(28);
    provision(&s.deployer(), &*s.switch, HOSTNAME, account())
        .await
        .unwrap_err();
    assert!(!s.w.store.lock().unwrap().faults_pending());
    s.w.store.lock().unwrap().clear_faults();
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.stage, 4, "{}", j.data);
    let hydrated = j.data["app"].as_str().unwrap().to_string();
    let (apps, buckets) = (s.fly.apps(), s.tigris.buckets());
    for _ in 0..2 {
        let out =
            pdsswarm_device::provision::provision::resume_unattended(&s.deployer(), &*s.switch)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(
            out["needs"],
            format!("pdsswarm provision --hostname {HOSTNAME}"),
            "{out}"
        );
        assert_eq!(s.fly.apps(), apps, "nothing destroyed or created");
        assert_eq!(s.tigris.buckets(), buckets);
        let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
        assert_eq!(
            (j.stage, j.data["app"].as_str()),
            (4, Some(hydrated.as_str()))
        );
        assert!(j.data.get("dead").is_none(), "{}", j.data);
    }
    let out = resume(&s.deployer(), &*s.switch, account())
        .await
        .unwrap()
        .unwrap();
    assert_ne!(out["app"], hydrated.as_str());
    assert_eq!(s.fly.apps(), vec![out["app"].as_str().unwrap().to_string()]);
}

// ---- `create --provision` (CRIT-2) ----

/// `create --provision` over a bare stack: the DID made with the world's recovery key.
/// Each phrase shown and each password asked for is counted, and a phrase is never
/// shown while the store holds an identity (a DID made already).
struct Creating {
    s: Stack,
    /// Where `config.toml` goes.
    dir: std::path::PathBuf,
    tty: Arc<ScriptedTty>,
    phrases: AtomicUsize,
    passwords: AtomicUsize,
}

fn provider_config() -> ProviderConfig {
    ProviderConfig {
        fly_org: support::cloud::FLY_ORG.into(),
        region: None,
        zone: ZONE.into(),
        relays: None,
        auto_failover_after_secs: 1800,
        drill_every_days: 7,
    }
}

impl Creating {
    async fn new() -> Creating {
        let s = Stack::bare().await;
        let dir = s.w.dev.dir.path().join("state");
        Creating::with_dir(s, dir)
    }

    fn with_dir(s: Stack, dir: std::path::PathBuf) -> Creating {
        Creating {
            s,
            dir,
            tty: Arc::new(ScriptedTty::new(Vec::<String>::new())),
            phrases: AtomicUsize::new(0),
            passwords: AtomicUsize::new(0),
        }
    }

    fn local(&self) -> Local {
        Local {
            dir: self.dir.clone(),
            vault: self.s.w.vault.clone(),
            store: self.s.w.store.clone(),
            tty: self.tty.clone(),
            txt: self.s.w.txt.clone(),
            clock: self.s.w.clock.clone(),
            device_id: support::DEVICE_ID.into(),
        }
    }

    async fn run(&self) -> Result<serde_json::Value, String> {
        self.run_with(provider_config()).await
    }

    async fn run_with(&self, provider: ProviderConfig) -> Result<serde_json::Value, String> {
        let store = self.s.w.store.clone();
        let compute = self.s.providers().compute;
        let region = provider.region.clone();
        let precheck = async move {
            compute
                .check_region(region.as_deref())
                .await
                .map_err(|e| e.to_string())
        };
        self.local()
            .create_provisioned_with(
                &self.s.w.plc.url,
                HOSTNAME,
                HANDLE_IN_ZONE,
                |_| {
                    let s = store.lock().unwrap();
                    assert!(
                        s.identity_state().unwrap().is_none(),
                        "a phrase shown while the store holds a DID"
                    );
                    self.phrases.fetch_add(1, Ordering::SeqCst);
                    Ok(&self.s.w.recovery)
                },
                |_| {
                    self.passwords.fetch_add(1, Ordering::SeqCst);
                    Ok(cheap_hash(PASSWORD))
                },
                provider,
                precheck,
                |cfg| Ok(self.s.deployer_for(&cfg.did)),
            )
            .await
    }

    fn did(&self) -> String {
        self.s.w.identity().unwrap().did
    }
}

/// Provisioned for the DID made, with `config.toml` naming the deployment's runtime.
fn created_check(c: &Creating) {
    let s = &c.s;
    let did = c.did();
    at_rest(&s.w.store, &s.w.plc, &did, &RestView::of_stack(s));
    let dep = s.deployment().expect("the deployment is recorded");
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    assert_eq!(s.fly.machines(&dep.app).len(), 1);
    assert_eq!(s.tigris.buckets(), vec![dep.bucket.clone()]);
    assert_eq!(s.tigris.keys().len(), 1);
    assert_eq!(s.hostname_app().as_deref(), Some(dep.app.as_str()));
    let cfg = Config::load(&c.dir).expect("config.toml is written");
    assert_eq!(cfg.did, did);
    assert_eq!(cfg.runtime, dep.base_url);
    assert_eq!(cfg.hostname, HOSTNAME);
    assert_eq!(cfg.provider, Some(provider_config()));
    // The handle is in the zone: its `_atproto` TXT names the DID (HIGH-13.2).
    assert_eq!(
        s.cloud.lookup(&format!("_atproto.{HANDLE_IN_ZONE}"), "TXT"),
        vec![format!("did={did}")]
    );
    // A phrase shown before the genesis was journalled made nothing; one more is
    // shown by the run that makes the DID, and none after.
    assert!(c.phrases.load(Ordering::SeqCst) <= 2);
    assert_eq!(
        s.w.plc.get(&did).unwrap().rotation_keys[1],
        s.w.recovery.did_key()
    );
}

/// Cut off between the attach (stage 4) and the switch that writes `config.toml`
/// (stage 5): the same command resumes the provisioning, with no new phrase and no
/// new password, and writes `config.toml`.
#[tokio::test]
async fn create_provisioned_cut_before_config_resumes() {
    let s = Stack::bare().await;
    // `config.toml` cannot be written until the directory exists: the switch fails.
    let dir = s.w.dev.dir.path().join("config");
    let c = Creating::with_dir(s, dir.clone());
    let e = c.run().await.unwrap_err();
    assert!(e.contains("run the same command again"), "{e}");
    let j =
        c.s.w
            .store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .unwrap();
    assert_eq!(j.stage, 5, "attached, not switched: {}", j.data);
    assert!(Config::load(&dir).is_err());

    std::fs::create_dir_all(&dir).unwrap();
    let out = c.run().await.unwrap();
    assert_eq!(out["created"], c.did(), "{out}");
    assert_eq!(c.phrases.load(Ordering::SeqCst), 1);
    assert_eq!(c.passwords.load(Ordering::SeqCst), 1);
    created_check(&c);
    // Run again once finished: refused, and still no phrase.
    let e = c.run().await.unwrap_err();
    assert!(e.contains("already holds"), "{e}");
    assert_eq!(c.phrases.load(Ordering::SeqCst), 1);
}

/// Cut off after the attach: plain `create` against the new runtime does not finish
/// it (it would save no providers), and a `config.toml` this DID has already keeps its
/// settings when `create --provision` does (A3-R7).
#[tokio::test]
async fn a_cut_off_provisioning_is_finished_by_its_own_command() {
    let s = Stack::bare().await;
    let dir = s.w.dev.dir.path().join("config");
    let c = Creating::with_dir(s, dir.clone());
    c.run().await.unwrap_err();
    let dep = c.s.deployment().expect("attached");
    std::fs::create_dir_all(&dir).unwrap();

    let e = c
        .local()
        .create(
            &c.s.w.plc.url,
            &dep.base_url,
            HOSTNAME,
            HANDLE_IN_ZONE,
            |_: &dyn pdsswarm_device::tty::Tty| -> Result<pdsswarm_device::recovery::PhraseKey, String> { panic!("a phrase") },
            |_| panic!("a password"),
        )
        .await
        .unwrap_err();
    assert!(e.contains("create --provision"), "{e}");
    assert!(Config::load(&dir).is_err());

    let mine = Config {
        did: c.did(),
        rotation_keys: vec![],
        atproto_key: String::new(),
        runtime: "https://old.example.com".into(),
        hostname: "old.example.com".into(),
        device_id: support::DEVICE_ID.into(),
        always_on: true,
        plc: Some(c.s.w.plc.url.clone()),
        provider: None,
    };
    mine.save(&dir).unwrap();
    c.run().await.unwrap();
    let cfg = Config::load(&dir).unwrap();
    assert!(cfg.always_on, "kept");
    assert_eq!(cfg.hostname, HOSTNAME);
    assert_eq!(cfg.runtime, dep.base_url);
    assert_eq!(cfg.provider, Some(provider_config()));
    assert_eq!(cfg.rotation_keys, c.s.w.identity().unwrap().rotation_keys);
}

/// A deprecated `--region` (B1, bug 1) is refused before the DID is made: no phrase,
/// no genesis, nothing on Fly.
#[tokio::test]
async fn create_provisioned_refuses_a_deprecated_region_before_the_did() {
    let c = Creating::new().await;
    c.s.fly
        .state
        .lock()
        .unwrap()
        .deprecated
        .insert("ewr".into());
    let e = c
        .run_with(ProviderConfig {
            region: Some("ewr".into()),
            ..provider_config()
        })
        .await
        .unwrap_err();
    assert!(e.contains("ewr is deprecated"), "{e}");
    assert_eq!(c.phrases.load(Ordering::SeqCst), 0);
    assert!(c.s.w.identity().is_none(), "no DID made");
    assert!(c.s.fly.apps().is_empty());
    assert!(c.s.tigris.buckets().is_empty());
}

/// A provisioning whose region is deprecated is refused before its app is made.
#[tokio::test]
async fn provision_refuses_a_deprecated_region_before_the_app() {
    let s = Stack::new().await;
    s.fly.state.lock().unwrap().deprecated.insert("ewr".into());
    let mut d = s.deployer();
    d.region = Some("ewr".into());
    let e = provision(&d, &*s.switch, HOSTNAME, account())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("ewr is deprecated"), "{e}");
    assert!(s.fly.apps().is_empty());
    assert!(s.tigris.buckets().is_empty());
    // Refused before it journals (B1-R1): there is nothing to resume or abort.
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap();
    assert!(j.is_none(), "{j:?}");
}

/// A provisioning for another hostname in progress is named, not replaced, and
/// nothing is asked for.
#[tokio::test]
async fn create_provisioned_names_another_hostnames_provisioning() {
    let s = Stack::new().await;
    let j = pdsswarm_device::store::DeployJournal {
        kind: pdsswarm_device::store::DeployKind::Provision,
        stage: 0,
        data: json!({"hostname": "pds2.example.com"}),
        waiting: false,
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&j))
        .unwrap();
    let dir = s.w.dev.dir.path().join("state");
    let c = Creating::with_dir(s, dir);
    let e = c.run().await.unwrap_err();
    assert!(e.contains("pds2.example.com"), "{e}");
    assert_eq!(c.phrases.load(Ordering::SeqCst), 0);
    assert_eq!(c.passwords.load(Ordering::SeqCst), 0);
}

/// Journal `op` as a signed, unsent identity operation of `kind` on `s`'s DID.
fn pending(
    s: &Stack,
    kind: IdentityKind,
    op: impl Into<pdsswarm_core::plc::PlcOp>,
    data: serde_json::Value,
) {
    let j = Journal {
        kind,
        did: Some(s.w.did.clone()),
        op: op.into(),
        stage: Stage::Signed,
        data,
        plc: Some(s.w.plc_client().base().to_string()),
        confirmed: None,
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_journal(&j))
        .unwrap();
}

/// A pending tombstone on the vault is left as it is by `create --provision`: nothing
/// is sent, the DID does not end, and no phrase is shown (A3-R2).
#[tokio::test]
async fn create_provisioned_leaves_a_pending_tombstone() {
    let s = Stack::new().await;
    let state = s.w.plc_client().state(&s.w.did).await.unwrap();
    let t = pdsswarm_core::plc::sign_tombstone(
        &state.head.to_string(),
        &*s.w.vault.rotation_signer("test tombstone"),
    )
    .unwrap();
    pending(
        &s,
        IdentityKind::Tombstone,
        t,
        json!({"typed_did": s.w.did, "signer": s.w.vault.public_keys().rotation, "rank": 0}),
    );
    let ops = s.w.plc.ops(&s.w.did).len();
    let dir = s.w.dev.dir.path().join("state");
    let c = Creating::with_dir(s, dir);
    let e = c.run().await.unwrap_err();
    assert!(e.contains("in progress"), "{e}");
    assert_eq!(c.s.w.plc.ops(&c.s.w.did).len(), ops, "nothing sent");
    let st = c.s.w.store.lock().unwrap();
    assert!(st.tombstoned().unwrap().is_none());
    assert_eq!(st.journal().unwrap().unwrap().kind, IdentityKind::Tombstone);
    drop(st);
    assert_eq!(c.phrases.load(Ordering::SeqCst), 0);
}

/// A pending handle change is left as it is by `create`: not sent, not cleared
/// (A3-R2).
#[tokio::test]
async fn create_leaves_a_pending_handle_change() {
    let s = Stack::new().await;
    let state = s.w.plc_client().state(&s.w.did).await.unwrap();
    let mut op = pdsswarm_core::plc::update_from(&state);
    op.also_known_as = vec!["at://bob.test".into()];
    let op = pdsswarm_core::plc::sign_op(op, &*s.w.vault.rotation_signer("t")).unwrap();
    pending(&s, IdentityKind::Handle, op, json!({"handle": "bob.test"}));
    let ops = s.w.plc.ops(&s.w.did).len();
    let dir = s.w.dev.dir.path().join("state");
    let c = Creating::with_dir(s, dir);
    let e = c
        .local()
        .create_did(&c.s.w.plc.url, HOSTNAME, HANDLE_IN_ZONE, |_| {
            panic!("a phrase shown");
            #[allow(unreachable_code)]
            Ok(&c.s.w.recovery)
        })
        .await
        .unwrap_err();
    assert!(e.contains("in progress"), "{e}");
    assert_eq!(c.s.w.plc.ops(&c.s.w.did).len(), ops, "nothing sent");
    let j = c.s.w.store.lock().unwrap().journal().unwrap().unwrap();
    assert_eq!(j.kind, IdentityKind::Handle);
}

/// Cut off at each store write of `create --provision` (the genesis, every stage of
/// the provisioning): the same command finishes it, never showing a phrase for a DID
/// made already.
#[tokio::test(flavor = "multi_thread")]
async fn sweep_create_provisioned() {
    let swept = Sweep::new("create provisioned", false)
        .run(
            Creating::new,
            |c: &Creating| c.s.w.store.clone(),
            |c| Box::pin(async move { c.run().await.map(|_| ()) }),
            |c| Box::pin(async move { c.run().await.map(|_| ()) }),
            |c, _| created_check(c),
        )
        .await;
    eprintln!("sweep create provisioned: {swept:?}");
}

/// A handle outside the hostname's zone gets no TXT record from provisioning: the
/// result warns that the user must set it.
#[tokio::test]
async fn a_handle_outside_the_zone_is_warned_about() {
    let s = Stack::with_handle(support::identity::HANDLE).await;
    let out = provision(&s.deployer(), &*s.switch, HOSTNAME, account())
        .await
        .unwrap();
    let name = format!("_atproto.{}", support::identity::HANDLE);
    assert!(s.cloud.lookup(&name, "TXT").is_empty());
    let warnings = out["warnings"].as_array().unwrap();
    assert_eq!(
        warnings
            .iter()
            .filter(|w| w.as_str().unwrap().contains(&name))
            .count(),
        1,
        "{out}"
    );
}

// ---- the zone apex (HIGH-13.1) ----

/// The records named `name`, as `KIND content`.
fn records_at(s: &Stack, name: &str) -> Vec<String> {
    let mut v: Vec<String> =
        s.cf.records()
            .iter()
            .filter(|r| r.name == name)
            .map(|r| format!("{} {}", r.kind, r.content))
            .collect();
    v.sort();
    v
}

/// A hostname that is its zone's apex gets A and AAAA records to the app's IPs, not a
/// CNAME; a subdomain gets the CNAME.
#[tokio::test]
async fn the_zone_apex_gets_a_and_aaaa() {
    let s = Stack::new().await;
    provision(&s.deployer(), &*s.switch, ZONE, account())
        .await
        .unwrap();
    let dep = s.deployment().unwrap();
    let at = records_at(&s, ZONE);
    assert_eq!(at.len(), 2, "{at:?}");
    assert!(at[0].starts_with("A "), "{at:?}");
    assert!(at[1].starts_with("AAAA "), "{at:?}");
    assert_eq!(s.net.app_for(ZONE).as_deref(), Some(dep.app.as_str()));

    let s = Stack::new().await;
    provision(&s.deployer(), &*s.switch, HOSTNAME, account())
        .await
        .unwrap();
    let at = records_at(&s, HOSTNAME);
    assert_eq!(at.len(), 1, "{at:?}");
    assert!(at[0].starts_with("CNAME "), "{at:?}");
}

/// An apex holding a CNAME (Cloudflare flattens one at the apex: what the apex got
/// before HIGH-13.1, and a CNAME stands alone at its name) has it replaced by the A and
/// AAAA records.
#[tokio::test]
async fn an_apex_cname_is_replaced_by_a_and_aaaa() {
    use pdsswarm_device::provision::{Dns, RecordKind, RecordSpec};
    let s = Stack::new().await;
    let zone = s.cf.zone_id(ZONE);
    s.dns
        .upsert(
            &zone,
            &RecordSpec {
                kind: RecordKind::Cname,
                name: ZONE.into(),
                content: "pds-old.fly.dev".into(),
                ttl: 60,
            },
        )
        .await
        .unwrap();
    provision(&s.deployer(), &*s.switch, ZONE, account())
        .await
        .unwrap();
    let at = records_at(&s, ZONE);
    assert_eq!(at.len(), 2, "{at:?}");
    assert!(at.iter().all(|r| !r.starts_with("CNAME")), "{at:?}");
}

// ---- the Fly organization `provider set fly` checks (HIGH-13.3) ----

/// The organization a Fly token is checked against: `--fly-org`, else `config.toml`'s
/// `[provider]`, else an error naming `--fly-org`; never a fixed slug.
#[test]
fn the_fly_org_comes_from_the_flag_or_the_config() {
    use pdsswarm_device::provision::fly_org;
    let dir = tempfile::tempdir().unwrap();
    let e = fly_org(None, Some(dir.path())).unwrap_err();
    assert!(e.contains("--fly-org"), "{e}");
    assert_eq!(fly_org(Some("acme"), Some(dir.path())).unwrap(), "acme");

    let mut provider = provider_config();
    provider.fly_org = "from-config".into();
    Config {
        did: "did:plc:x".into(),
        rotation_keys: vec![],
        atproto_key: String::new(),
        runtime: String::new(),
        hostname: HOSTNAME.into(),
        device_id: "mac".into(),
        always_on: false,
        plc: None,
        provider: Some(provider),
    }
    .save(dir.path())
    .unwrap();
    assert_eq!(fly_org(None, Some(dir.path())).unwrap(), "from-config");
    assert_eq!(fly_org(Some("acme"), Some(dir.path())).unwrap(), "acme");
    assert!(fly_org(Some(""), Some(dir.path())).is_err());
}

/// A provisioning journal at stage 0 with `data`, as a run cut off before it made
/// anything left it.
fn journal_provision(s: &Stack, data: serde_json::Value) {
    let j = pdsswarm_device::store::DeployJournal {
        kind: pdsswarm_device::store::DeployKind::Provision,
        stage: 0,
        data,
        waiting: false,
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&j))
        .unwrap();
}

/// B1-R1-3. A provisioning journalled before regions were settled names none: its
/// resume settles the configured one first, and a region closed since is refused
/// before anything is made.
#[tokio::test]
async fn a_legacy_provisioning_settles_its_region_before_anything_is_made() {
    let s = Stack::new().await;
    journal_provision(&s, json!({"hostname": HOSTNAME}));
    s.fly.state.lock().unwrap().deprecated.insert("ewr".into());
    let mut d = s.deployer();
    d.region = Some("ewr".into());
    let e = resume(&d, &*s.switch, account()).await.unwrap_err();
    assert!(e.to_string().contains("ewr is deprecated"), "{e}");
    assert!(s.fly.apps().is_empty());
    assert!(s.tigris.buckets().is_empty());
    // Open again, it settles there, and the Machine starts there.
    s.fly.state.lock().unwrap().deprecated.clear();
    resume(&d, &*s.switch, account()).await.unwrap().unwrap();
    assert_eq!(s.deployment().unwrap().region, "ewr");
}

/// B1-R1-3. The region a run settled is asked again before its app is made: one
/// closed since the run began is refused, with nothing made.
#[tokio::test]
async fn a_stage_0_resume_refuses_a_region_closed_since_it_settled() {
    let s = Stack::new().await;
    journal_provision(&s, json!({"hostname": HOSTNAME, "start_region": "lhr"}));
    s.fly.state.lock().unwrap().deprecated.insert("lhr".into());
    let e = resume(&s.deployer(), &*s.switch, account())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("lhr is deprecated"), "{e}");
    assert!(s.fly.apps().is_empty());
    assert!(s.tigris.buckets().is_empty());
}

/// B1-R3-3. A provisioning whose settled region closed before its Machine started
/// is not wedged: the refusal names the command that goes on (`pdsswarm provision
/// --hostname H --region`), the configured region does not silently replace the
/// settled one, and `--region` with an open region finishes it there. A closed one
/// asked for is refused with the journal unchanged.
#[tokio::test]
async fn a_provisioning_whose_region_closed_goes_on_with_region() {
    use pdsswarm_device::provision::provision::provision_in;
    let s = Stack::new().await;
    journal_provision(&s, json!({"hostname": HOSTNAME, "start_region": "lhr"}));
    s.fly
        .state
        .lock()
        .unwrap()
        .deprecated
        .extend(["lhr".into(), "ord".into()]);
    let mut d = s.deployer();
    d.region = Some("ewr".into());
    let e = resume(&d, &*s.switch, account()).await.unwrap_err();
    let want = format!("pdsswarm provision --hostname {HOSTNAME} --region");
    assert!(e.to_string().contains("lhr is deprecated"), "{e}");
    assert!(e.to_string().contains(&want), "{e}");
    assert!(s.fly.apps().is_empty());
    let before = s.w.store.lock().unwrap().deploy_journal().unwrap();
    let e = provision_in(&d, &*s.switch, HOSTNAME, account(), Some("ord"))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("ord is deprecated"), "{e}");
    // A closed `--region` names the run's command too, not the configuration (B1-R4-2).
    assert!(e.to_string().contains(&want), "{e}");
    assert!(!e.to_string().contains("configure another region"), "{e}");
    assert_eq!(s.w.store.lock().unwrap().deploy_journal().unwrap(), before);
    provision_in(&d, &*s.switch, HOSTNAME, account(), Some("ewr"))
        .await
        .unwrap();
    assert_eq!(s.deployment().unwrap().region, "ewr");
}

/// B1-R3-3. `pdsswarm provision --region` on a new provisioning starts there.
#[tokio::test]
async fn provision_starts_in_the_region_asked_for() {
    use pdsswarm_device::provision::provision::provision_in;
    let s = Stack::new().await;
    provision_in(&s.deployer(), &*s.switch, HOSTNAME, account(), Some("lhr"))
        .await
        .unwrap();
    assert_eq!(s.deployment().unwrap().region, "lhr");
}

/// B1-R4-2. A provisioning settled on Fly's nearest (`start_region: null`) whose geo
/// has closed since names its own command with `--region`: the configuration does not
/// change a settled run.
#[tokio::test]
async fn a_provisioning_on_a_closed_nearest_geo_names_its_own_command() {
    let s = Stack::new().await;
    journal_provision(&s, json!({"hostname": HOSTNAME, "start_region": null}));
    s.fly
        .state
        .lock()
        .unwrap()
        .deprecated
        .extend(["iad".into(), "ewr".into(), "ord".into()]);
    let e = resume(&s.deployer(), &*s.switch, account())
        .await
        .unwrap_err();
    let want = format!("pdsswarm provision --hostname {HOSTNAME} --region");
    assert!(e.to_string().contains(&want), "{e}");
    assert!(!e.to_string().contains("configure a region"), "{e}");
    assert!(s.fly.apps().is_empty());
}

/// B1-R4-1. `create --provision` cut off before its Machine started, whose settled
/// region closed since: the same command with an open `--region` goes on there (no
/// `config.toml` yet, so `pdsswarm provision` and its daemon cannot).
#[tokio::test]
async fn a_created_provisioning_whose_region_closed_goes_on_with_region() {
    let c = Creating::new().await;
    c.local()
        .create_did(&c.s.w.plc.url, HOSTNAME, HANDLE_IN_ZONE, |_| {
            Ok(&c.s.w.recovery)
        })
        .await
        .unwrap();
    journal_provision(&c.s, json!({"hostname": HOSTNAME, "start_region": "lhr"}));
    c.s.fly
        .state
        .lock()
        .unwrap()
        .deprecated
        .insert("lhr".into());
    assert!(Config::load(&c.dir).is_err());
    // The journal has no `by_create` (one begun before it was journalled): the
    // command that resumes it names itself all the same (B1-R5-2).
    let e = c.run().await.unwrap_err();
    assert!(e.contains("pdsswarm create --provision"), "{e}");
    assert!(!e.contains("pdsswarm provision"), "{e}");
    assert!(!e.contains("run the same command again"), "{e}");
    c.run_with(ProviderConfig {
        region: Some("ewr".into()),
        ..provider_config()
    })
    .await
    .unwrap();
    assert_eq!(c.s.deployment().unwrap().region, "ewr");
}

/// B1-R4-1. A closed region on a provisioning `create --provision` began names that
/// command, not the daemon's `pdsswarm provision`.
#[tokio::test]
async fn a_created_provisioning_whose_region_closed_names_create() {
    let c = Creating::new().await;
    let lhr = || ProviderConfig {
        region: Some("lhr".into()),
        ..provider_config()
    };
    for _ in 0..5 {
        c.s.fly.fail_next("POST /v1/apps$", 500);
    }
    let e = c.run_with(lhr()).await.unwrap_err();
    assert!(e.contains("run the same command again"), "{e}");
    assert!(c.s.fly.apps().is_empty());
    {
        let mut st = c.s.fly.state.lock().unwrap();
        st.fail_next.clear();
        st.deprecated.insert("lhr".into());
    }
    let e = c.run_with(lhr()).await.unwrap_err();
    assert!(e.contains("lhr is deprecated"), "{e}");
    assert!(e.contains("pdsswarm create --provision"), "{e}");
    assert!(!e.contains("pdsswarm provision"), "{e}");
    assert!(!e.contains("run the same command again"), "{e}");
    c.run_with(ProviderConfig {
        region: Some("ewr".into()),
        ..provider_config()
    })
    .await
    .unwrap();
    assert_eq!(c.s.deployment().unwrap().region, "ewr");
    assert_eq!(
        Config::load(&c.dir)
            .unwrap()
            .provider
            .unwrap()
            .region
            .as_deref(),
        Some("ewr")
    );
}

/// B1-R4-1. `create --provision` cut off after its Machine started (before
/// `config.toml`), run again with another `--region`: refused, nothing saved, rather
/// than the other region saved to `config.toml` while the Machine runs where it
/// started.
#[tokio::test]
async fn a_created_provisioning_refuses_another_region_once_started() {
    let s = Stack::bare().await;
    // `config.toml` cannot be written until the directory exists: the switch fails.
    let dir = s.w.dev.dir.path().join("config");
    let c = Creating::with_dir(s, dir.clone());
    let at = |r: &str| ProviderConfig {
        region: Some(r.into()),
        ..provider_config()
    };
    let e = c.run_with(at("ewr")).await.unwrap_err();
    assert!(e.contains("run the same command again"), "{e}");
    std::fs::create_dir_all(&dir).unwrap();
    let before = c.s.w.store.lock().unwrap().deploy_journal().unwrap();
    assert_eq!(before.as_ref().unwrap().stage, 5);
    let e = c.run_with(at("lhr")).await.unwrap_err();
    assert!(e.contains("already started in ewr"), "{e}");
    // It says to run without --region: not "the same command again" (B1-R5-1).
    assert!(!e.contains("run the same command again"), "{e}");
    assert!(Config::load(&dir).is_err());
    assert_eq!(
        c.s.w.store.lock().unwrap().deploy_journal().unwrap(),
        before
    );
    c.run_with(at("ewr")).await.unwrap();
    assert_eq!(c.s.deployment().unwrap().region, "ewr");
    assert_eq!(
        Config::load(&dir)
            .unwrap()
            .provider
            .unwrap()
            .region
            .as_deref(),
        Some("ewr")
    );
}

/// B1-R5-1. The region `create --provision` asked for closes after its check, before
/// the provisioning is journalled: the refusal names `create --provision` with
/// `--region`, not the configuration, and not the same command again.
#[tokio::test]
async fn a_region_closed_before_the_created_provisioning_names_create() {
    let c = Creating::new().await;
    let e = c
        .local()
        .create_provisioned_with(
            &c.s.w.plc.url,
            HOSTNAME,
            HANDLE_IN_ZONE,
            |_| Ok(&c.s.w.recovery),
            |_| {
                c.s.fly
                    .state
                    .lock()
                    .unwrap()
                    .deprecated
                    .insert("lhr".into());
                Ok(cheap_hash(PASSWORD))
            },
            ProviderConfig {
                region: Some("lhr".into()),
                ..provider_config()
            },
            async { Ok(()) },
            |cfg| Ok(c.s.deployer_for(&cfg.did)),
        )
        .await
        .unwrap_err();
    assert!(e.contains("lhr is deprecated"), "{e}");
    assert!(e.contains("pdsswarm create --provision"), "{e}");
    assert!(!e.contains("run the same command again"), "{e}");
    assert!(!e.contains("configure another region"), "{e}");
    assert!(c
        .s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
}

/// Mutants (B1 round 6, `Local::create_provisioned`): `create --provision` builds its
/// providers from the keychain and asks them whether a Machine can start in the region
/// before it makes a DID (B1, bug 1): a deprecated region is refused with no DID made
/// and no phrase shown.
#[tokio::test]
async fn create_provisioned_checks_the_region_with_the_keychains_providers() {
    use pdsswarm_device::provision::{
        Endpoints, CLOUDFLARE_ACCOUNT, FLY_ACCOUNT, TIGRIS_ID_ACCOUNT, TIGRIS_SECRET_ACCOUNT,
    };
    use pdsswarm_device::vault::{MemorySecretStore, SecretStore};
    use support::cloud::{FLY_TOKEN, TIGRIS_ADMIN_ID, TIGRIS_ADMIN_SECRET};
    let c = Creating::new().await;
    c.s.fly
        .state
        .lock()
        .unwrap()
        .deprecated
        .insert("lhr".into());
    let secrets = MemorySecretStore::default();
    for (account, value) in [
        (FLY_ACCOUNT, FLY_TOKEN),
        (TIGRIS_ID_ACCOUNT, TIGRIS_ADMIN_ID),
        (TIGRIS_SECRET_ACCOUNT, TIGRIS_ADMIN_SECRET),
        (CLOUDFLARE_ACCOUNT, "unused"),
    ] {
        secrets.put(account, value.as_bytes()).unwrap();
    }
    let endpoints = Endpoints {
        fly_api: c.s.fly.url.clone(),
        fly_graphql: format!("{}/graphql", c.s.fly.url),
        fly_registry: c.s.fly.url.clone(),
        tigris_s3: c.s.tigris.s3_url.clone(),
        tigris_iam: c.s.tigris.iam_url.clone(),
        cloudflare: "http://127.0.0.1:9".into(),
        fly_poll: std::time::Duration::from_millis(10),
    };
    let e = c
        .local()
        .create_provisioned(
            &c.s.w.plc.url,
            HOSTNAME,
            HANDLE_IN_ZONE,
            |_| {
                c.phrases.fetch_add(1, Ordering::SeqCst);
                Ok(&c.s.w.recovery)
            },
            |_| Ok(cheap_hash(PASSWORD)),
            ProviderConfig {
                region: Some("lhr".into()),
                ..provider_config()
            },
            &secrets,
            &endpoints,
        )
        .await
        .unwrap_err();
    assert!(e.contains("lhr is deprecated"), "{e}");
    assert_eq!(c.phrases.load(Ordering::SeqCst), 0);
    assert!(c
        .s
        .w
        .store
        .lock()
        .unwrap()
        .identity_state()
        .unwrap()
        .is_none());
}

// ---------------------------------------------------------------------------
// Mutant survivors (B1 round 7).
// ---------------------------------------------------------------------------

/// B1-R4-1. A provisioning `create --provision` began (`by_create`) whose region has
/// closed names that command, whichever entry point resumed it: it alone goes on.
#[tokio::test]
async fn a_created_provisionings_closed_region_names_create_on_any_resume() {
    let s = Stack::new().await;
    journal_provision(
        &s,
        json!({"hostname": HOSTNAME, "start_region": "lhr", "by_create": true}),
    );
    s.fly.state.lock().unwrap().deprecated.insert("lhr".into());
    let e = resume(&s.deployer(), &*s.switch, account())
        .await
        .unwrap_err()
        .to_string();
    let want = format!("pdsswarm create --provision --hostname {HOSTNAME}");
    assert!(e.contains(&want), "{e}");
    assert!(!e.contains("pdsswarm provision"), "{e}");
}

/// B1-R1-3. A legacy provisioning settles its region the first time it resumes, and
/// keeps it: the configured region changed since does not move it.
#[tokio::test]
async fn a_legacy_provisioning_keeps_the_region_it_settled() {
    let s = Stack::new().await;
    journal_provision(&s, json!({"hostname": HOSTNAME}));
    for _ in 0..5 {
        s.fly.fail_next("POST /v1/apps$", 500);
    }
    let mut d = s.deployer();
    d.region = Some("ewr".into());
    assert!(resume(&d, &*s.switch, account()).await.is_err());
    assert!(s.fly.apps().is_empty());
    s.fly.state.lock().unwrap().fail_next.clear();
    d.region = Some("lhr".into());
    resume(&d, &*s.switch, account()).await.unwrap().unwrap();
    assert_eq!(s.deployment().unwrap().region, "ewr");
}

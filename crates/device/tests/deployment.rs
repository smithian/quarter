//! Providers, the deployment record, nested journals and the runtime switch (plan 4b,
//! Task 4).

mod support;

use std::sync::Arc;
use std::time::Duration;

use pdsswarm_core::clock::Clock;
use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_device::attach::{attach, rebuild_with, DidInfo};
use pdsswarm_device::client::RuntimeClient;
use pdsswarm_device::daemon::{Config, Daemon, Intervals, SwitchRuntime};
use pdsswarm_device::identity::{self, Ctx, IdentityError};
use pdsswarm_device::lease_driver::{LeaseDriver, Tick};
use pdsswarm_device::plc::{Gate, PlcClient};
use pdsswarm_device::provision::{
    Endpoints, ProviderConfig, ProviderError, Providers, CLOUDFLARE_ACCOUNT, FLY_ACCOUNT,
    TIGRIS_ID_ACCOUNT, TIGRIS_SECRET_ACCOUNT,
};
use pdsswarm_device::replica::Replica;
use pdsswarm_device::store::{
    DeployJournal, DeployKind, Deployment, PreviousApp, Retired, Store, Unmanaged,
};
use pdsswarm_device::vault::{MemorySecretStore, SecretStore, Vault};
use pdsswarm_runtime::testkit;
use serde_json::json;
use support::identity::{World, HANDLE};
use support::*;

const ACCOUNTS: [&str; 4] = [
    FLY_ACCOUNT,
    TIGRIS_ID_ACCOUNT,
    TIGRIS_SECRET_ACCOUNT,
    CLOUDFLARE_ACCOUNT,
];

fn provider_cfg() -> ProviderConfig {
    toml::from_str("fly_org = \"personal\"\nzone = \"example.com\"\n").unwrap()
}

fn loopback_endpoints() -> Endpoints {
    Endpoints {
        fly_api: "http://127.0.0.1:9".into(),
        fly_graphql: "http://127.0.0.1:9/graphql".into(),
        fly_registry: "http://127.0.0.1:9".into(),
        tigris_s3: "http://127.0.0.1:9".into(),
        tigris_iam: "http://127.0.0.1:9".into(),
        cloudflare: "http://127.0.0.1:9".into(),
        fly_poll: Duration::from_millis(10),
    }
}

#[test]
fn providers_need_every_credential() {
    let cfg = provider_cfg();
    assert_eq!(cfg.auto_failover_after_secs, 1800);
    assert_eq!(cfg.drill_every_days, 7);
    assert_eq!(cfg.region, None);
    assert_eq!(cfg.relays, None);

    let full = || {
        let s = MemorySecretStore::default();
        for a in ACCOUNTS {
            s.put(a, format!("secret-for-{a}").as_bytes()).unwrap();
        }
        s
    };
    let relays = ProviderConfig {
        relays: Some(vec!["http://127.0.0.1:9".into()]),
        ..cfg.clone()
    };
    assert!(Providers::from_keychain(&full(), &relays, &loopback_endpoints()).is_ok());

    for missing in ACCOUNTS {
        let s = full();
        s.delete(missing).unwrap();
        match Providers::from_keychain(&s, &relays, &loopback_endpoints()) {
            Err(ProviderError::Missing(m)) => assert_eq!(m, vec![missing]),
            Err(e) => panic!("{missing}: {e}"),
            Ok(_) => panic!("{missing}: made without it"),
        }
    }
    match Providers::from_keychain(&MemorySecretStore::default(), &cfg, &loopback_endpoints()) {
        Err(ProviderError::Missing(m)) => assert_eq!(m, ACCOUNTS.to_vec()),
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("made with no credentials"),
    }
    // Plain http goes only to loopback.
    let mut far = loopback_endpoints();
    far.fly_api = "http://api.example.com".into();
    assert!(Providers::from_keychain(&full(), &relays, &far).is_err());
}

fn deployment(app: &str, base_url: &str, hostname: &str) -> Deployment {
    Deployment {
        app: app.into(),
        bucket: format!("{app}-bucket"),
        key_id: format!("tid_{app}"),
        policy_arn: format!("arn:aws:iam::policy/{app}"),
        base_url: base_url.into(),
        hostname: hostname.into(),
        region: "iad".into(),
        image_digest: "sha256:00".into(),
        previous: None,
        created_at: 7,
    }
}

#[test]
fn deployment_roundtrip_retire_unmanaged() {
    let dir = tempfile::tempdir().unwrap();
    let mut d = deployment("pds-a", "https://pds-a.fly.dev", "pds.example.com");
    d.previous = Some(PreviousApp {
        app: "pds-old".into(),
        key_id: Some("tid_old".into()),
        policy_arn: None,
    });
    {
        let mut s = Store::open(dir.path()).unwrap();
        assert_eq!(s.current_deployment().unwrap(), None);
        assert!(s.retired().unwrap().is_empty());
        assert!(s.unmanaged().unwrap().is_empty());
        assert_eq!(s.deploy_journal().unwrap(), None);
        s.transaction(|tx| {
            tx.set_deployment(&d)?;
            tx.retire_bucket("old-bucket", 1)?;
            tx.retire_bucket("old-bucket", 2)?;
            tx.retire_bucket("older-bucket", 3)?;
            tx.add_unmanaged("pds-old", "not found", 4, None)?;
            tx.add_unmanaged("pds-old", "again", 5, None)?;
            tx.set_deploy_journal(&DeployJournal {
                kind: DeployKind::Failover,
                stage: 3,
                data: json!({"app": "pds-b"}),
                waiting: true,
            })
        })
        .unwrap();
    }
    let mut s = Store::open(dir.path()).unwrap();
    assert_eq!(s.current_deployment().unwrap(), Some(d));
    assert_eq!(
        s.retired().unwrap(),
        vec![
            Retired {
                bucket: "old-bucket".into(),
                at: 1
            },
            Retired {
                bucket: "older-bucket".into(),
                at: 3
            },
        ]
    );
    assert_eq!(
        s.unmanaged().unwrap(),
        vec![Unmanaged {
            app: "pds-old".into(),
            reason: "not found".into(),
            at: 4,
            seen: false,
            seen_org: None,
        }]
    );
    // A later sighting marks the entry seen; it is still recorded once (B1, bug 7).
    s.transaction(|tx| tx.add_unmanaged("pds-old", "seen", 6, Some("org")))
        .unwrap();
    let u = s.unmanaged().unwrap();
    assert_eq!(
        (
            u.len(),
            u[0].reason.as_str(),
            u[0].seen,
            u[0].seen_org.as_deref()
        ),
        (1, "not found", true, Some("org"))
    );
    // An entry written before `seen` existed reads as not seen.
    let legacy: Unmanaged =
        serde_json::from_value(json!({"app": "pds-x", "reason": "gone", "at": 1})).unwrap();
    assert!(!legacy.seen);
    let j = s.deploy_journal().unwrap().unwrap();
    assert_eq!(
        (j.kind, j.stage, j.waiting),
        (DeployKind::Failover, 3, true)
    );

    s.transaction(|tx| {
        tx.unretire_bucket("old-bucket")?;
        tx.clear_deploy_journal()
    })
    .unwrap();
    assert_eq!(s.retired().unwrap().len(), 1);
    assert_eq!(s.retired().unwrap()[0].bucket, "older-bucket");
    assert_eq!(s.deploy_journal().unwrap(), None);
}

/// A daemon over `a`'s store with `config.toml` naming `runtime` at `hostname`.
fn daemon_for(a: &Attached, runtime: &str, hostname: &str) -> Arc<Daemon> {
    let vault = Arc::new(
        Vault::open(
            &a.dev.dir.path().join("vault"),
            a.dev.secrets.clone(),
            a.dev.hw.clone(),
        )
        .unwrap(),
    );
    let info = did_info(&a.dev);
    let cfg = Config {
        did: info.did,
        rotation_keys: info.rotation_keys,
        atproto_key: info.atproto_key,
        runtime: runtime.into(),
        hostname: hostname.into(),
        device_id: DEVICE_ID.into(),
        always_on: false,
        plc: None,
        provider: None,
    };
    Daemon::new(
        vault,
        a.store.clone(),
        a.dev.clock.clone(),
        &a.dev.dir.path().join("state"),
        cfg,
        Intervals::default(),
    )
    .unwrap()
}

#[tokio::test]
async fn daemon_client_from_deployment_base_and_hostname() {
    let a = Attached::ungranted().await;
    // No deployment: config.toml names the runtime.
    let d = daemon_for(&a, &a.rt.url, &a.rt.hostname);
    assert_eq!(
        d.runtime_target().await,
        (a.rt.url.clone(), a.rt.hostname.clone())
    );
    drop(d);

    // A deployment: its base URL and hostname win over a stale config.toml (S8).
    let dep = deployment("pds-a", &a.rt.url, &a.rt.hostname);
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deployment(&dep))
        .unwrap();
    let d = daemon_for(&a, "http://127.0.0.1:9", "stale.example.com");
    assert_eq!(
        d.runtime_target().await,
        (a.rt.url.clone(), a.rt.hostname.clone())
    );
    // The control token's audience is the deployment's hostname: the runtime leases.
    let tick = d.lease_tick().await.unwrap();
    assert!(matches!(tick, Tick::Renewed { .. }), "{tick:?}");
}

#[tokio::test]
async fn switch_runtime_carries_issued() {
    let a = Attached::ungranted().await;
    let d = daemon_for(&a, &a.rt.url, &a.rt.hostname);
    let tick = d.lease_tick().await.unwrap();
    assert!(matches!(tick, Tick::Renewed { .. }), "{tick:?}");
    let issued = d.issued().await;
    assert!(issued.is_some());

    // A new runtime, rebuilt with the deployment in the attach transaction (B4).
    let rt2 = a.dev.runtime().await;
    let client2 = a.client_at(&rt2.url);
    let dep = deployment("pds-b", &rt2.url, &rt2.hostname);
    let vault = Vault::open(
        &a.dev.dir.path().join("vault"),
        a.dev.secrets.clone(),
        a.dev.hw.clone(),
    )
    .unwrap();
    rebuild_with(
        &vault,
        &a.store,
        &client2,
        &did_info(&a.dev),
        DEVICE_ID,
        &*a.dev.clock,
        LeaseConfig::default(),
        |tx| tx.set_deployment(&dep),
    )
    .await
    .unwrap();
    assert_eq!(
        a.store.lock().unwrap().current_deployment().unwrap(),
        Some(dep.clone())
    );

    d.switch(&dep).await.unwrap();
    assert_eq!(
        d.runtime_target().await,
        (rt2.url.clone(), rt2.hostname.clone())
    );
    // The old runtime's lease binds the new holder from when this process issued it.
    assert_eq!(d.issued().await, issued);
    // The old runtime is gone: ticks go to the new one.
    a.rt.cut();
    let tick = d.lease_tick().await.unwrap();
    assert!(
        !matches!(tick, Tick::Unreachable | Tick::WrongRuntime),
        "{tick:?}"
    );
}

fn endpoint() -> reqwest::Url {
    format!("https://{}", testkit::HOSTNAME).parse().unwrap()
}

fn info(w: &World) -> DidInfo {
    let id = w.identity().unwrap();
    DidInfo {
        did: id.did,
        rotation_keys: id.rotation_keys,
        atproto_key: id.atproto_key,
    }
}

/// A DID this device made, attached to a runtime that resolves it from the mock
/// directory, and leased; a lease driver as the daemon makes it.
struct Rig {
    w: World,
    _rt: testkit::TestRuntime,
    driver: Arc<LeaseDriver>,
}

impl Rig {
    async fn new() -> Rig {
        let mut w = World::bare().await;
        w.did = identity::create(&w.ctx(None), &w.recovery, HANDLE, &endpoint())
            .await
            .unwrap();
        let rt = w.runtime().await;
        attach(
            &w.vault,
            &w.store,
            &w.client(&rt),
            &info(&w),
            DEVICE_ID,
            &*w.clock,
            LeaseConfig::default(),
            Some(json!({"password_hash": cheap_hash(PASSWORD)})),
        )
        .await
        .unwrap();
        let client: Arc<RuntimeClient> = w.client(&rt);
        let plc = PlcClient::new(w.plc.url.parse().unwrap(), Gate::ReadOnly).unwrap();
        let replica = Arc::new(
            Replica::new(
                w.store.clone(),
                client.clone(),
                w.vault.repo_signer().public(),
                w.clock.clone(),
            )
            .with_directory(plc, w.vault.clone()),
        );
        let driver = Arc::new(
            LeaseDriver::new(
                w.vault.clone(),
                w.store.clone(),
                client,
                replica,
                w.clock.clone(),
                LeaseConfig::default(),
                DEVICE_ID,
                info(&w).rotation_keys,
            )
            .unwrap(),
        );
        assert!(matches!(driver.tick().await.unwrap(), Tick::Renewed { .. }));
        Rig { w, _rt: rt, driver }
    }

    fn ctx(&self) -> Ctx {
        let mut c = self.w.ctx(Some(self.driver.client().clone()));
        c.lease = Some(self.driver.clone());
        c
    }

    fn deploying(&self, waiting: bool) {
        self.w
            .store
            .lock()
            .unwrap()
            .transaction(|tx| {
                tx.set_deploy_journal(&DeployJournal {
                    kind: DeployKind::Failover,
                    stage: 2,
                    data: json!({}),
                    waiting,
                })
            })
            .unwrap();
    }

    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.w.store.lock().unwrap()
    }

    fn plc_atproto_key(&self) -> String {
        self.w.plc.get(&self.w.did).unwrap().atproto_key
    }
}

#[tokio::test]
async fn deploy_journal_nests_one_identity_op() {
    let r = Rig::new().await;
    r.deploying(false);
    let old = r.plc_atproto_key();

    // The deployment run holds the identity lock and runs its one nested operation.
    let lock = r.store().identity_lock();
    let held = lock.lock_owned().await;
    let done = identity::rotate_repo_key_held(&r.ctx(), true)
        .await
        .unwrap();
    let new = r.w.vault.public_keys().repo;
    assert_ne!(new, old);
    assert_eq!(r.plc_atproto_key(), new);
    assert_eq!(done.did, r.w.did);
    // The nested journal is finished; the deployment's stays for its own steps.
    assert_eq!(r.store().journal().unwrap(), None);
    assert!(r.store().deploy_journal().unwrap().is_some());
    drop(held);
    // Outside the deployment run, the same operation is refused.
    let e = identity::rotate_repo_key(&r.ctx(), true).await.unwrap_err();
    assert!(matches!(e, IdentityError::Deploying(_)), "{e}");
}

#[tokio::test]
async fn unrelated_identity_op_refused_while_deploying() {
    let r = Rig::new().await;
    r.deploying(false);
    let old = r.plc_atproto_key();
    let e = identity::set_handle(&r.ctx(), "bob.test")
        .await
        .unwrap_err();
    assert!(
        matches!(e, IdentityError::Deploying(ref k) if k == "failover"),
        "{e}"
    );
    let e = identity::rotate_repo_key(&r.ctx(), true).await.unwrap_err();
    assert!(matches!(e, IdentityError::Deploying(_)), "{e}");
    // Nothing was journalled or sent.
    assert_eq!(r.store().journal().unwrap(), None);
    assert_eq!(r.plc_atproto_key(), old);
    assert_eq!(r.store().grants_held().unwrap(), None);
}

#[tokio::test]
async fn waiting_journal_allows_escalation() {
    let r = Rig::new().await;
    // A failover that only waits for a lease (S13): `rotate-repo-key --failover`
    // escalates it.
    r.deploying(true);
    let old = r.plc_atproto_key();
    identity::rotate_repo_key(&r.ctx(), true).await.unwrap();
    assert_ne!(r.plc_atproto_key(), old);
    assert!(r.store().deploy_journal().unwrap().unwrap().waiting);
}

/// The daemon after a restart, with `rt` leased by the process before it (if `prior`)
/// or by another issuer this state never saw (if not); and a new runtime rebuilt from
/// the device with its deployment, to switch to.
async fn restarted_with_a_rebuilt_runtime(
    a: &Attached,
    prior: bool,
) -> (Arc<Daemon>, testkit::TestRuntime, Deployment) {
    if prior {
        let before = a.driver(a.replica());
        let tick = before.tick().await.unwrap();
        assert!(matches!(tick, Tick::Renewed { .. }), "{tick:?}");
    } else {
        let mut other = a.issuer.clone();
        a.dev.clock.advance(SEC);
        a.dev.grant(&a.rt, &mut other).await;
    }
    let d = daemon_for(a, &a.rt.url, &a.rt.hostname);
    let rt2 = a.dev.runtime().await;
    let client2 = a.client_at(&rt2.url);
    let dep = deployment("pds-b", &rt2.url, &rt2.hostname);
    let vault = Vault::open(
        &a.dev.dir.path().join("vault"),
        a.dev.secrets.clone(),
        a.dev.hw.clone(),
    )
    .unwrap();
    rebuild_with(
        &vault,
        &a.store,
        &client2,
        &did_info(&a.dev),
        DEVICE_ID,
        &*a.dev.clock,
        LeaseConfig::default(),
        |tx| tx.set_deployment(&dep),
    )
    .await
    .unwrap();
    (d, rt2, dep)
}

/// A4-R2: a switch replaces the driver, not the process. The lease an earlier process
/// issued binds the new holder for one full window from when this process started,
/// not from the switch.
#[tokio::test]
async fn switch_keeps_the_restart_wait_from_the_process_start() {
    let a = Attached::ungranted().await;
    let start = a.dev.clock.now_micros();
    let (d, rt2, dep) = restarted_with_a_rebuilt_runtime(&a, true).await;
    let end =
        start + LeaseConfig::default().length_micros + LeaseConfig::default().skew_margin_micros;
    // The old runtime still holds its lease: nothing to wait for there.
    assert_eq!(d.lease_tick().await.unwrap(), Tick::Held);
    a.dev.clock.advance(3600 * SEC);
    a.rt.cut();
    d.switch(&dep).await.unwrap();
    assert_eq!(d.lease_tick().await.unwrap(), Tick::Waiting { until: end });
    let now = a.dev.clock.now_micros();
    a.dev.clock.advance(end - now);
    let tick = d.lease_tick().await.unwrap();
    assert!(matches!(tick, Tick::Renewed { .. }), "{tick:?}");
    assert!(!a.dev.client(&rt2).identity().await.unwrap().needs_lease);
}

/// A4-R2: a switch while a recovered window runs keeps it on the monotonic clock: a
/// wall clock stepped past it before the switch does not let the new runtime lease.
#[tokio::test]
async fn switch_keeps_a_recovered_window_on_the_monotonic_clock() {
    let a = Attached::ungranted().await;
    // The runtime holds an epoch this state never issued: the daemon recovers. This
    // state issued no lease itself, so only the recovered window binds the new runtime.
    let (d, rt2, dep) = restarted_with_a_rebuilt_runtime(&a, false).await;
    let tick = d.lease_tick().await.unwrap();
    assert!(matches!(tick, Tick::Waiting { .. }), "{tick:?}");
    let st = a.store.lock().unwrap().issuer_state().unwrap().unwrap();
    assert!(st.recovered_until().is_some());
    let length = LeaseConfig::default().length_micros;
    a.dev.clock.step_wall((2 * length) as i64);
    a.rt.cut();
    d.switch(&dep).await.unwrap();
    assert!(matches!(
        d.lease_tick().await.unwrap(),
        Tick::Waiting { .. }
    ));
    assert!(a.dev.client(&rt2).identity().await.unwrap().needs_lease);
}

/// A4-R11: a switch after the recovered window has run out on both clocks (the old
/// runtime dead meanwhile, so nothing was issued to end it) leases the new runtime at
/// once: the window is kept as it was, not started again.
#[tokio::test]
async fn switch_after_a_recovered_window_ran_out_leases_at_once() {
    let a = Attached::ungranted().await;
    let (d, rt2, dep) = restarted_with_a_rebuilt_runtime(&a, false).await;
    let tick = d.lease_tick().await.unwrap();
    assert!(matches!(tick, Tick::Waiting { .. }), "{tick:?}");
    let cfg = LeaseConfig::default();
    a.rt.cut();
    a.dev
        .clock
        .advance(cfg.length_micros + cfg.skew_margin_micros + SEC);
    d.switch(&dep).await.unwrap();
    let tick = d.lease_tick().await.unwrap();
    assert!(matches!(tick, Tick::Renewed { .. }), "{tick:?}");
    assert!(!a.dev.client(&rt2).identity().await.unwrap().needs_lease);
}

/// A4-R11: a wall clock stepped back before the switch (NTP correcting a fast clock)
/// does not move the process start the restart wait runs from: the new runtime is
/// leased when the window from the real start ends, not an hour later.
#[tokio::test]
async fn switch_after_a_wall_step_back_keeps_the_process_start() {
    let a = Attached::ungranted().await;
    let start = a.dev.clock.now_micros();
    let (d, rt2, dep) = restarted_with_a_rebuilt_runtime(&a, true).await;
    let cfg = LeaseConfig::default();
    let end = start + cfg.length_micros + cfg.skew_margin_micros;
    assert_eq!(d.lease_tick().await.unwrap(), Tick::Held);
    a.dev.clock.advance(3600 * SEC);
    a.dev.clock.step_wall(-2 * 3600 * SEC as i64);
    a.rt.cut();
    d.switch(&dep).await.unwrap();
    a.dev.clock.step_wall(2 * 3600 * SEC as i64);
    let now = a.dev.clock.now_micros();
    a.dev.clock.advance(end - now);
    let tick = d.lease_tick().await.unwrap();
    assert!(matches!(tick, Tick::Renewed { .. }), "{tick:?}");
    assert!(!a.dev.client(&rt2).identity().await.unwrap().needs_lease);
}

/// A4-R14: a wall clock stepped back before a switch inside a recovered window does
/// not move the window's monotonic floor out: once the window from the real start has
/// run on both clocks, the new runtime is leased, not an hour later.
#[tokio::test]
async fn switch_after_a_wall_step_back_keeps_the_recovered_window_floor() {
    let a = Attached::ungranted().await;
    let start = a.dev.clock.now_micros();
    let (d, rt2, dep) = restarted_with_a_rebuilt_runtime(&a, false).await;
    let cfg = LeaseConfig::default();
    // The daemon starts a second in, past the other issuer's grant.
    let end = start + SEC + cfg.length_micros + cfg.skew_margin_micros;
    let tick = d.lease_tick().await.unwrap();
    assert!(matches!(tick, Tick::Waiting { .. }), "{tick:?}");
    a.dev.clock.advance(3600 * SEC);
    a.dev.clock.step_wall(-2 * 3600 * SEC as i64);
    a.rt.cut();
    d.switch(&dep).await.unwrap();
    a.dev.clock.step_wall(2 * 3600 * SEC as i64);
    let now = a.dev.clock.now_micros();
    a.dev.clock.advance(end - now);
    let tick = d.lease_tick().await.unwrap();
    assert!(matches!(tick, Tick::Renewed { .. }), "{tick:?}");
    assert!(!a.dev.client(&rt2).identity().await.unwrap().needs_lease);
}

/// B1-R6-1. An entry marked seen before `seen_org` existed takes the org of its next
/// sighting: otherwise it could never be pruned.
#[test]
fn a_legacy_seen_entry_takes_the_org_of_its_next_sighting() {
    let dir = tempfile::tempdir().unwrap();
    drop(Store::open(dir.path()).unwrap());
    rusqlite::Connection::open(dir.path().join("state.sqlite"))
        .unwrap()
        .execute(
            "INSERT INTO kv (key, value) VALUES ('unmanaged', ?1)",
            [r#"[{"app":"pds-old","reason":"left","at":1,"seen":true}]"#],
        )
        .unwrap();
    let mut s = Store::open(dir.path()).unwrap();
    assert_eq!(s.unmanaged().unwrap()[0].seen_org, None);
    s.transaction(|tx| tx.add_unmanaged("pds-old", "again", 2, Some("org-a")))
        .unwrap();
    let u = s.unmanaged().unwrap();
    assert_eq!(
        (u.len(), u[0].reason.as_str(), u[0].seen_org.as_deref()),
        (1, "left", Some("org-a"))
    );
    // A recorded org is kept: the first sighting's stands.
    s.transaction(|tx| tx.add_unmanaged("pds-old", "again", 3, Some("org-b")))
        .unwrap();
    assert_eq!(s.unmanaged().unwrap()[0].seen_org.as_deref(), Some("org-a"));
}

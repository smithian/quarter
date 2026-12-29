//! Failover (plan 4b, Task 6) against the loopback cloud mocks.

mod support;

use std::sync::atomic::Ordering;
use std::sync::Arc;

use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_device::ipc::Handler;
use pdsswarm_device::provision::cloudflare::Cloudflare;
use pdsswarm_device::provision::failover::{self, cleanup, FailoverOpts};
use pdsswarm_device::provision::fly::Fly;
use pdsswarm_device::provision::relay::RelayList;
use pdsswarm_device::provision::steps::DeployError;
use pdsswarm_device::provision::tigris::Tigris;
use pdsswarm_device::provision::Providers;
use serde_json::{json, Value};
use support::cloud::*;
use support::deploy::*;
use support::invariants::{at_rest, RestView};
use support::sweep::{block, Sweep};
use zeroize::Zeroizing;

fn opts() -> FailoverOpts {
    FailoverOpts::default()
}

fn from_device() -> FailoverOpts {
    FailoverOpts {
        from_device: true,
        ..opts()
    }
}

fn fast() -> FailoverOpts {
    FailoverOpts {
        fast: true,
        ..opts()
    }
}

/// Past every lease the old runtime could hold.
fn wait_out_lease(s: &Stack) {
    let c = LeaseConfig::default();
    s.w.clock
        .advance(c.length_micros + c.skew_margin_micros + support::SEC);
}

async fn run(s: &Stack, o: FailoverOpts) -> Result<Value, DeployError> {
    failover::run(&s.deployer(), &*s.switch, o).await
}

fn journal_waiting(s: &Stack) -> bool {
    s.w.store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_some_and(|j| j.waiting)
}

#[tokio::test]
async fn graceful_failover_keeps_hostname_and_sessions() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let access = s.session().await;
    assert_eq!(s.post_with(&access, "before").await.0, 200);

    let out = run(&s, opts()).await.unwrap();
    assert_eq!(out["path"], "graceful");
    let dep = s.deployment().unwrap();
    assert_ne!(dep.app, old.app);
    assert_eq!(dep.bucket, old.bucket, "the bucket is reused");
    assert_eq!(dep.hostname, HOSTNAME);
    assert_eq!(dep.previous, None);
    assert!(s.leased().await, "leased at once");
    assert_eq!(s.hostname_app().as_deref(), Some(dep.app.as_str()));
    assert_eq!(s.fly.apps(), vec![dep.app.clone()], "the old app is gone");
    assert!(s.has_post("before").await);
    // The session made on the old runtime still works on the new one.
    assert_eq!(s.post_with(&access, "after").await.0, 200);
    assert!(s.w.store.lock().unwrap().grants_held().unwrap().is_none());
}

/// The live check's account (B1, bug 2): the configured organization is the alias
/// `personal`, and Fly reports each app's organization by its own slug. The failover
/// still knows the old app as its own and destroys it, with its key, and leaves
/// nothing unmanaged.
#[tokio::test]
async fn failover_destroys_the_old_app_when_the_org_is_an_alias() {
    let s = Stack::provisioned().await;
    s.fly.alias(FLY_ORG, "personal-org-1234");
    let old = s.deployment().unwrap();
    let out = run(&s, opts()).await.unwrap();
    assert_eq!(out["path"], "graceful", "{out}");
    let dep = s.deployment().unwrap();
    assert_eq!(s.fly.apps(), vec![dep.app.clone()], "the old app is gone");
    let keys: Vec<String> = s.tigris.keys().into_iter().map(|(id, _)| id).collect();
    assert_eq!(keys, vec![dep.key_id.clone()]);
    assert!(s.w.store.lock().unwrap().unmanaged().unwrap().is_empty());
    assert!(!s.fly.apps().contains(&old.app));
}

/// The live check's stage 5 (B1, bug 3): a keep-alive connection to the hostname,
/// pooled while it reached the old app (as the daemon's traffic keeps one), stays on
/// the old app's address after the hostname moves. The verification resolves the
/// hostname afresh, so it finds the new runtime and the failover finishes.
#[tokio::test]
async fn failover_verifies_the_hostname_past_a_pooled_connection() {
    use pdsswarm_device::provision::steps::describes;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let edge = MockEdge::start(s.net.clone(), HOSTNAME).await;
    let mut d = s.deployer();
    d.p.net = Arc::new(EdgeNet {
        edge: edge.clone(),
        inner: s.net.clone(),
    });
    // Pooled connections to the old app, in each client a verification could use.
    assert!(describes(&edge.url).await);
    let id = d.client(&edge.url, HOSTNAME).identity().await.unwrap();
    let old_id = d.client(&old.base_url, HOSTNAME).identity().await.unwrap();
    assert_eq!(id.instance_id, old_id.instance_id);

    let out = failover::run(&d, &*s.switch, opts()).await.unwrap();
    assert_eq!(out["path"], "graceful", "{out}");
    let dep = s.deployment().unwrap();
    assert_ne!(dep.app, old.app);
    assert_eq!(s.hostname_app().as_deref(), Some(dep.app.as_str()));
}

#[tokio::test]
async fn waiting_failover_reuses_bucket_and_leases_at_once() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let access = s.session().await;
    assert_eq!(s.post_with(&access, "accepted").await.0, 200);
    s.fly.kill(&old.app);

    let out = run(&s, opts()).await.unwrap();
    assert_eq!(out["path"], "waiting");
    let dep = s.deployment().unwrap();
    assert_eq!(dep.bucket, old.bucket);
    assert!(s.leased().await, "the same holder is leased at once");
    assert!(s.fly.machines(&old.app).is_empty());
    assert!(!s.fly.apps().contains(&old.app));
    // Nothing the old runtime accepted is lost.
    assert!(s.has_post("accepted").await);
}

/// Decision 5 and B2-P1: a list the device signed while the runtime was down is
/// in the store, not the bucket. The new runtime, floored at the store's version,
/// ignores the bucket's older list, and the adopt registers the store's, so the
/// failover finishes leased with the follower served.
#[tokio::test]
async fn a_reused_bucket_failover_registers_the_newer_device_list() {
    use pdsswarm_core::devices::DeviceList;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let newer = {
        let st = s.w.store.lock().unwrap();
        let mut body = st.device_list().unwrap().unwrap().body;
        body.version += 1;
        DeviceList::sign(body, &*s.w.vault.rotation_signer("test")).unwrap()
    };
    let v = newer.body.version;
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_device_list(&newer))
        .unwrap();

    let out = run(&s, opts()).await.unwrap();
    assert_eq!(out["path"], "waiting");
    assert!(s.leased().await, "leased at once");
    let dep = s.deployment().unwrap();
    let boot = s.fly.state.lock().unwrap().boots.last().cloned().unwrap();
    assert_eq!(
        boot.get("PDSSWARM_MIN_DEVICE_LIST_VERSION"),
        Some(&v.to_string())
    );
    let rt = s.fly.runtime(&dep.app).unwrap();
    assert_eq!(rt.state.device_list().map(|l| l.body.version), Some(v));
}

#[tokio::test]
async fn reuse_waits_for_destroyed() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    s.fly.fail_next("DELETE /v1/apps/*/machines/*", 500);

    let e = run(&s, opts()).await.unwrap_err();
    assert!(e.to_string().contains("--from-device"), "{e}");
    assert!(e.to_string().contains("--failover"), "{e}");
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    let app = j.data["app"].as_str().unwrap().to_string();
    assert!(
        s.fly.machines(&app).is_empty(),
        "nothing started on the old bucket"
    );
    assert!(s.fly.state.lock().unwrap().boots.len() == 1);
    assert!(s.w.store.lock().unwrap().grants_held().unwrap().is_some());
    assert_eq!(s.deployment().unwrap().app, old.app);
}

#[tokio::test]
async fn fast_failover_rotates_and_leases_at_once() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let old_key = s.w.vault.public_keys().repo;
    s.fly.kill(&old.app);

    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["path"], "fast");
    let dep = s.deployment().unwrap();
    assert_ne!(dep.bucket, old.bucket, "a fresh bucket");
    assert_ne!(
        s.w.vault.public_keys().repo,
        old_key,
        "the repo key rotated"
    );
    assert!(s.leased().await, "leased at once");
    let retired = s.w.store.lock().unwrap().retired().unwrap();
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].bucket, old.bucket);
    assert_eq!(s.hostname_app().as_deref(), Some(dep.app.as_str()));
}

#[tokio::test]
async fn auto_refuses_a_healthy_runtime() {
    let s = Stack::provisioned().await;
    let e = run(
        &s,
        FailoverOpts {
            auto: true,
            ..opts()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(e, DeployError::Refused(_)), "{e}");
    assert_eq!(s.fly.apps().len(), 1);
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn from_device_failover_waits_and_reports_loss() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);

    let out = run(&s, from_device()).await.unwrap();
    assert_eq!(out["path"], "from_device");
    assert_eq!(out["waiting"], true);
    assert!(out["warnings"].to_string().contains("lost"), "{out}");
    assert!(journal_waiting(&s));
    assert!(!s.leased().await, "the old lease is waited out");

    wait_out_lease(&s);
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out["done"], true, "{out}");
    assert!(s.leased().await);
    assert!(!s.fly.apps().contains(&old.app));
}

/// A2-R3: a failover from the device stops the old follower before it rebuilds the new
/// runtime from the replica, not only at the switch after: a follower held in a blob
/// fetch is stopped there by the time the switch comes.
#[tokio::test]
async fn from_device_failover_stops_the_old_follower_before_the_rebuild() {
    use std::sync::atomic::AtomicBool;
    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let daemon = s.switch.daemon().unwrap();
    let driver = daemon.driver().await;
    let (entered, dropped) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let (e, d) = (entered.clone(), dropped.clone());
    driver.replica().set_before_fetch(Arc::new(move || {
        let (e, d) = (e.clone(), d.clone());
        Box::pin(async move {
            let _guard = Dropped(d);
            e.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await;
        })
    }));
    s.w.clock.advance(support::SEC);
    driver
        .client()
        .write(&[support::post("held")], None)
        .await
        .unwrap();
    support::until("the old follower is held in a blob fetch", || {
        entered.load(Ordering::SeqCst)
    })
    .await;
    let at_switch = Arc::new(std::sync::Mutex::new(None));
    let (a, d) = (at_switch.clone(), dropped.clone());
    *s.switch.on_switch.lock().unwrap() = Some(Box::pin(async move {
        *a.lock().unwrap() = Some(d.load(Ordering::SeqCst));
    }));
    s.fly.kill(&old.app);
    run(&s, from_device()).await.unwrap();
    assert_eq!(
        *at_switch.lock().unwrap(),
        Some(true),
        "the old follower still ran when the new runtime was built"
    );
}

#[tokio::test]
async fn waiting_from_device_escalates_to_fast() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let old_key = s.w.vault.public_keys().repo;
    s.fly.kill(&old.app);
    run(&s, from_device()).await.unwrap();
    assert!(journal_waiting(&s));

    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["done"], true, "{out}");
    assert_ne!(s.w.vault.public_keys().repo, old_key);
    assert!(s.leased().await, "leased without waiting out the old lease");
    assert!(!s.fly.apps().contains(&old.app));
}

#[tokio::test]
async fn failover_to_fresh_account() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    // A new Fly and Tigris account; the old ones are not asked again.
    let fly2 = MockFly::start(s.cloud.clone(), s.w.clock.clone()).await;
    let tigris2 = MockTigris::start(s.cloud.clone()).await;
    let net2 = MockInternet::new(s.cloud.clone(), fly2.state.clone());
    let mut d = s.deployer();
    d.p = Providers {
        compute: Arc::new(
            Fly::new(
                &fly2.url,
                &format!("{}/graphql", fly2.url),
                &fly2.url,
                FLY_ORG,
                Zeroizing::new(FLY_TOKEN.into()),
            )
            .unwrap()
            .with_poll(std::time::Duration::from_millis(10)),
        ),
        storage: Arc::new(
            Tigris::new(
                &tigris2.s3_url,
                &tigris2.iam_url,
                TIGRIS_ADMIN_ID,
                Zeroizing::new(TIGRIS_ADMIN_SECRET.into()),
            )
            .unwrap(),
        ),
        dns: Arc::new(Cloudflare::new(&s.cf.url, Zeroizing::new(CF_TOKEN.into())).unwrap()),
        relays: Arc::new(RelayList::new(std::slice::from_ref(&s.relay.url)).unwrap()),
        net: net2.clone(),
    };
    let before = s.fly.calls().len();

    let out = failover::run(&d, &*s.switch, from_device()).await.unwrap();
    assert_eq!(out["waiting"], true);
    wait_out_lease(&s);
    let out = failover::resume(&d, &*s.switch).await.unwrap().unwrap();
    assert_eq!(out["done"], true, "{out}");

    let dep = s.deployment().unwrap();
    assert_eq!(fly2.apps(), vec![dep.app.clone()]);
    assert_eq!(net2.app_for(HOSTNAME).as_deref(), Some(dep.app.as_str()));
    assert!(s.leased().await);
    let unmanaged = s.w.store.lock().unwrap().unmanaged().unwrap();
    assert_eq!(unmanaged.len(), 1);
    assert_eq!(unmanaged[0].app, old.app);
    assert_eq!(s.fly.calls().len(), before, "the old account is not asked");
    let retired = s.w.store.lock().unwrap().retired().unwrap();
    assert_eq!(retired[0].bucket, old.bucket);
}

/// Every crash point of the graceful, waiting and fast paths resumes to one app
/// serving the hostname, leased, the old app and key gone, nothing created untracked.
#[tokio::test]
async fn failover_crash_points_resume() {
    const SHARED: &[&str] = &[
        "fly:POST /v1/apps$",
        "fly:POST /v1/apps/*/certificates/acme",
        "tigris:CreateAccessKey",
        "fly:POST /v1/apps/*/secrets",
        "fly:POST /v1/apps/*/machines$",
        "switch",
        "fly:DELETE /v1/apps/*$",
    ];
    let reuse: Vec<&str> = [SHARED, &["fly:DELETE /v1/apps/*/machines/*"]].concat();
    let fresh: Vec<&str> = [SHARED, &["tigris:PUT /pds-"]].concat();
    for (path, o, kill, points) in [
        ("graceful", opts(), false, &reuse),
        ("waiting", opts(), true, &reuse),
        ("fast", fast(), true, &fresh),
    ] {
        for point in points.iter().copied() {
            crash_and_resume(path, o.clone(), kill, point).await;
        }
    }
}

async fn crash_and_resume(path: &str, o: FailoverOpts, kill: bool, point: &str) {
    let point = format!("{path} {point}");
    {
        let s = Stack::provisioned().await;
        let old = s.deployment().unwrap();
        if kill {
            s.fly.kill(&old.app);
        }
        match point.split_once(' ').unwrap().1.split_once(':') {
            Some(("fly", p)) => s.fly.crash_after(p),
            Some(("tigris", p)) => s.tigris.crash_after(p),
            _ => s.switch.fail.store(1, Ordering::SeqCst),
        }
        assert!(
            run(&s, o.clone()).await.is_err(),
            "{point}: the crash fails the run"
        );
        let out = run(&s, o).await.unwrap_or_else(|e| panic!("{point}: {e}"));
        assert_eq!(out["done"], true, "{point}: {out}");
        assert_eq!(out["path"], path, "{point}: {out}");

        let dep = s.deployment().unwrap();
        assert_eq!(s.fly.apps(), vec![dep.app.clone()], "{point}");
        assert_eq!(s.fly.machines(&dep.app).len(), 1, "{point}");
        assert_eq!(
            s.hostname_app().as_deref(),
            Some(dep.app.as_str()),
            "{point}"
        );
        let keys = s.tigris.keys();
        assert_eq!(keys.len(), 1, "{point}: {keys:?}");
        assert_eq!(keys[0].0, dep.key_id, "{point}");
        // A fresh bucket leaves the old one retired, for `cleanup`.
        let mut buckets = vec![dep.bucket.clone()];
        buckets.extend(
            s.w.store
                .lock()
                .unwrap()
                .retired()
                .unwrap()
                .into_iter()
                .map(|r| r.bucket),
        );
        buckets.sort();
        let mut have = s.tigris.buckets();
        have.sort();
        assert_eq!(have, buckets, "{point}");
        assert_eq!(dep.bucket == old.bucket, path != "fast", "{point}");
        assert!(s.leased().await, "{point}");
        assert!(s
            .w
            .store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .is_none());
        let daemon = s.daemon();
        assert_eq!(daemon.runtime_target().await.0, dep.base_url, "{point}");
        assert!(
            s.w.store.lock().unwrap().grants_held().unwrap().is_none(),
            "{point}"
        );
    }
}

/// The old runtime answers again while the fast path rotates the repo key: the
/// failover's grant hold stays from before the rotation until the switch, so the old
/// runtime's driver grants nothing (no sealed key under the new repo key), even when
/// the daemon's lease timer fires in the window.
#[tokio::test]
async fn fast_failover_never_grants_old_runtime() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let daemon = s.daemon();
    let before = daemon.issued().await;
    assert!(before.is_some());
    // Partitioned, not stopped: the failover sees it down and takes the fast path.
    s.fly.cut(&old.app);
    let (state, app) = (s.fly.state.clone(), old.app.clone());
    *s.switch.on_op_ctx.lock().unwrap() = Some(Box::new(move || {
        MockFly::heal_in(&state, &app);
    }));
    let (d, store) = (daemon.clone(), s.w.store.clone());
    let old_client = s.deployer().client(&old.base_url, HOSTNAME);
    let checked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = checked.clone();
    *s.switch.on_switch.lock().unwrap() = Some(Box::pin(async move {
        assert!(
            old_client.identity().await.is_ok(),
            "the old runtime answers in the window"
        );
        assert!(
            store.lock().unwrap().grants_held().unwrap().is_some(),
            "grants stay held until the switch"
        );
        // The daemon's lease timer fires while it still follows the old runtime.
        let _ = d.lease_tick().await;
        // The device may lease itself (the rotation's self-lease); no runtime is
        // issued anything past the lease it held before.
        let after = d.issued().await;
        assert!(
            after == before || after.as_ref().unwrap().body().holder == support::DEVICE_ID,
            "the old runtime's driver issued a runtime lease: {after:?}"
        );
        c.store(true, Ordering::SeqCst);
    }));

    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["path"], "fast", "{out}");
    assert!(checked.load(Ordering::SeqCst), "the switch hook ran");
    assert!(s.leased().await, "the new runtime is leased");
    assert!(s.w.store.lock().unwrap().grants_held().unwrap().is_none());
}

#[tokio::test]
async fn old_app_destroyed_only_after_lease() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    run(&s, from_device()).await.unwrap();
    assert!(!s.leased().await);
    assert!(
        s.fly.apps().contains(&old.app),
        "kept until the new runtime is leased"
    );
    assert!(s.tigris.keys().iter().any(|(id, _)| *id == old.key_id));
    assert_eq!(
        s.deployment().unwrap().previous.map(|p| p.app),
        Some(old.app.clone())
    );

    wait_out_lease(&s);
    failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert!(!s.fly.apps().contains(&old.app));
}

#[tokio::test]
async fn old_scoped_key_deleted_with_app() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    run(&s, opts()).await.unwrap();
    let dep = s.deployment().unwrap();
    let keys: Vec<String> = s.tigris.keys().into_iter().map(|(id, _)| id).collect();
    assert_eq!(keys, vec![dep.key_id.clone()]);
    assert_ne!(dep.key_id, old.key_id);
}

#[tokio::test]
async fn cleanup_deletes_retired_after_confirmation() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    run(&s, fast()).await.unwrap();
    let d = s.deployer();

    assert!(cleanup(&d, "yes").await.is_err());
    assert!(s.tigris.buckets().contains(&old.bucket));
    assert_eq!(
        cleanup(&d, "delete").await.unwrap(),
        vec![old.bucket.clone()]
    );
    assert!(!s.tigris.buckets().contains(&old.bucket));
    assert!(s.w.store.lock().unwrap().retired().unwrap().is_empty());
    assert!(s.tigris.buckets().contains(&s.deployment().unwrap().bucket));
}

// ---------------------------------------------------------------------------
// Final review (2026-12-23): tests that fail on 604cd17.
// ---------------------------------------------------------------------------

/// REVIEW B2. The refusal at "Fly did not confirm every Machine destroyed" tells the
/// user to use `--from-device` or `--failover`. Neither does anything: the journalled
/// path is fixed, and nothing drops the journal.
#[tokio::test]
async fn review_refused_reuse_can_take_from_device() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    s.fly.fail_next("DELETE /v1/apps/*/machines/*", 500);
    let e = run(&s, opts()).await.unwrap_err();
    assert!(e.to_string().contains("--from-device"), "{e}");

    // Fly still cannot confirm; the user does what the error said.
    s.fly.fail_next("DELETE /v1/apps/*/machines/*", 500);
    let out = run(&s, from_device())
        .await
        .expect("--from-device, as the refusal advised");
    assert_eq!(out["path"], "from_device", "{out}");
}

/// S6. A 404 on the old app's Machines list (an app this token cannot see) confirms
/// nothing: the reuse path refuses, naming `--from-device`, and destroys nothing.
#[tokio::test]
async fn machines_list_404_is_not_destroyed() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    // Every list of it: Fly will not show this token the app's Machines.
    for _ in 0..3 {
        s.fly.fail_next("GET /v1/apps/*/machines$", 404);
    }
    let e = run(&s, opts()).await.unwrap_err();
    assert!(e.to_string().contains("--from-device"), "{e}");
    assert!(s
        .fly
        .calls()
        .iter()
        .all(|c| !(c.method == "DELETE" && c.path.contains("/machines/"))));
    assert_eq!(s.fly.machines(&old.app).len(), 1);
    assert_eq!(s.deployment().unwrap().app, old.app);
}

/// REVIEW B3. The runtime is silent, the device signs a queued write under its own
/// lease (plan 3's offline path), and then a waiting failover (the automatic one too)
/// runs: the old Machines are destroyed, and `adopt` refuses the new runtime because
/// the issuer's current lease names the device, not the bucket's holder.
#[tokio::test]
async fn review_waiting_failover_after_device_took_the_lease() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let driver = s.daemon().driver().await;
    driver.write(vec![support::post("offline")]).await.unwrap();
    wait_out_lease(&s);
    let t = s.daemon().lease_tick().await.unwrap();
    assert!(
        matches!(
            t,
            pdsswarm_device::lease_driver::Tick::Signed { commits: 1 }
        ),
        "the device signed the queued write under its own lease: {t:?}"
    );

    // Decided 2026-12-24 (QA, correcting B2): a plain failover never chooses
    // from-device by itself. It refuses before anything is made or destroyed, naming
    // the command; that command then builds from the device.
    let machines = s.fly.machines(&old.app).len();
    let e = run(&s, opts()).await.unwrap_err().to_string();
    assert!(e.contains(failover::FROM_DEVICE_COMMAND), "{e}");
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
    assert_eq!(
        s.fly.machines(&old.app).len(),
        machines,
        "nothing destroyed"
    );
    let out = run(&s, from_device()).await.unwrap();
    assert_eq!(out["path"], "from_device", "{out}");
    assert!(s.has_post("offline").await, "the offline write is served");
}

/// A `Following` whose `op_ctx` fails: the Touch ID prompt cancelled, or any failure
/// before the nested identity operation is journalled.
struct NoCtx(Arc<Switcher>);

#[async_trait::async_trait]
impl pdsswarm_device::daemon::SwitchRuntime for NoCtx {
    async fn switch(
        &self,
        d: &pdsswarm_device::store::Deployment,
    ) -> Result<(), pdsswarm_device::daemon::DaemonError> {
        self.0.switch(d).await
    }
    async fn pause_following(&self) {
        self.0.pause_following().await
    }
    fn resume_following(&self) {
        self.0.resume_following()
    }
}

#[async_trait::async_trait]
impl pdsswarm_device::daemon::Following for NoCtx {
    async fn driver(&self) -> Arc<pdsswarm_device::lease_driver::LeaseDriver> {
        pdsswarm_device::daemon::Following::driver(&*self.0).await
    }
    async fn op_ctx(&self) -> Result<pdsswarm_device::identity::Ctx, String> {
        Err("test: the rotation did not start".into())
    }
    async fn lease_tick(
        &self,
    ) -> Result<pdsswarm_device::lease_driver::Tick, pdsswarm_device::lease_driver::DriverError>
    {
        pdsswarm_device::daemon::Following::lease_tick(&*self.0).await
    }
    async fn runtime_target(&self) -> (String, String) {
        pdsswarm_device::daemon::Following::runtime_target(&*self.0).await
    }
}

/// REVIEW S1. The nested rotation finished (the daemon's start resumes identity
/// journals first, or a crash fell between the rotation's last step and the failover
/// journalling `rotated`): the resumed failover must see that in the directory, not
/// rotate the repo key a second time.
#[tokio::test]
async fn review_fast_failover_rotates_once() {
    use pdsswarm_device::daemon::Following;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    // Stops at stage 4, before the rotation starts.
    assert!(
        failover::run(&s.deployer(), &NoCtx(s.switch.clone()), fast())
            .await
            .is_err()
    );
    // The nested rotation runs to its end; the failover journal does not yet say so.
    let ctx = s.switch.op_ctx().await.unwrap();
    pdsswarm_device::identity::rotate_repo_key_held(&ctx, true)
        .await
        .unwrap();
    let rotated_to = s.w.vault.public_keys().repo;
    // Recorded in the rotation's own closing transaction, not left to the directory.
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.data["rotated"], true, "{}", j.data);

    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["done"], true, "{out}");
    assert_eq!(
        s.w.vault.public_keys().repo,
        rotated_to,
        "the resumed failover signed and sent a second repo-key rotation"
    );
}

/// REVIEW S3. `pdsswarm image install` replaces the image while the daemon (which
/// opened the image once, at start) runs. A graceful failover of a healthy runtime
/// must find that out before it releases and destroys that runtime, not after.
#[tokio::test]
async fn review_bad_image_found_before_the_old_runtime_is_destroyed() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let d = s.deployer();
    // A newer image installed over the one this deployer opened.
    let src = tempfile::tempdir().unwrap();
    std::fs::write(src.path().join("bin"), b"\x7fELF a newer runtime").unwrap();
    std::fs::write(src.path().join("ca.pem"), b"-----BEGIN CERTIFICATE-----\n").unwrap();
    pdsswarm_device::provision::image::pack(
        &src.path().join("bin"),
        &src.path().join("ca.pem"),
        Some(pdsswarm_device::provision::image::MIN_RUNTIME_VERSION),
        &d.image.dir,
    )
    .unwrap();

    let r = failover::run(&d, &*s.switch, opts()).await;
    if let Err(e) = r {
        assert_eq!(
            s.fly.machines(&old.app).len(),
            1,
            "the healthy runtime was destroyed before the image was checked: {e}"
        );
    }
}

// ---------------------------------------------------------------------------
// Mutant survivors (604cd17).
// ---------------------------------------------------------------------------

fn auto(o: FailoverOpts) -> FailoverOpts {
    FailoverOpts { auto: true, ..o }
}

/// An automatic failover refuses a runtime that answers, and never takes the fast or
/// the from-device path, before anything is made.
#[tokio::test]
async fn auto_failover_refuses_beyond_the_waiting_path() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let e = run(&s, auto(opts())).await.unwrap_err();
    assert!(e.to_string().contains("healthy runtime"), "{e}");
    s.fly.kill(&old.app);
    let e = run(&s, auto(fast())).await.unwrap_err();
    assert!(e.to_string().contains("never rotates"), "{e}");
    let e = run(&s, auto(from_device())).await.unwrap_err();
    assert!(e.to_string().contains("never builds"), "{e}");
    assert_eq!(s.fly.apps(), vec![old.app]);
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
}

/// Graceful: the old runtime is released (journalled) before its Machines go.
#[tokio::test]
async fn graceful_failover_releases_before_destroying() {
    let s = Stack::provisioned().await;
    s.fly.fail_next("DELETE /v1/apps/*/machines/*", 500);
    run(&s, opts()).await.unwrap_err();
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.data["path"], "graceful", "{}", j.data);
    assert_eq!(j.data["releasing"], true, "{}", j.data);
}

/// A plain run again on an unfinished journal does not escalate it.
#[tokio::test]
async fn rerun_without_failover_does_not_escalate() {
    let s = Stack::provisioned().await;
    s.fly.kill(&s.deployment().unwrap().app);
    s.fly.fail_next("DELETE /v1/apps/*/machines/*", 500);
    run(&s, opts()).await.unwrap_err();
    s.fly.fail_next("DELETE /v1/apps/*/machines/*", 500);
    run(&s, opts()).await.unwrap_err();
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert!(j.data.get("escalate").is_none(), "{}", j.data);
}

/// The new runtime starts in the region asked for, not the deployer's default.
#[tokio::test]
async fn failover_starts_in_the_region_asked_for() {
    let s = Stack::provisioned().await;
    s.fly.kill(&s.deployment().unwrap().app);
    let out = run(
        &s,
        FailoverOpts {
            region: Some("lhr".into()),
            ..from_device()
        },
    )
    .await
    .unwrap();
    let app = out["app"].as_str().unwrap().to_string();
    let posted: Vec<String> = s
        .fly
        .calls()
        .iter()
        .filter(|c| c.method == "POST" && c.path == format!("/v1/apps/{app}/machines"))
        .map(|c| c.json()["region"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(posted, ["lhr"]);
}

/// An old app the provider will not let us destroy is left, recorded and reported.
#[tokio::test]
async fn failover_leaves_an_app_it_may_not_destroy() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap().app;
    s.fly.fail_next("DELETE /v1/apps/*$", 403);
    let out = run(&s, opts()).await.unwrap();
    assert!(
        out["warnings"]
            .to_string()
            .contains("could not be destroyed"),
        "{out}"
    );
    let un = s.w.store.lock().unwrap().unmanaged().unwrap();
    assert_eq!(un.len(), 1, "{un:?}");
    assert_eq!(un[0].app, old);
}

// ---------------------------------------------------------------------------
// Re-check at 6b8e313: tests that fail there.
// ---------------------------------------------------------------------------

/// RECHECK R1. A fast failover stops at stage 4 (Touch ID cancelled) with its new
/// Machine already running on the fresh bucket. The user re-plans with
/// `--from-device`. The re-plan forgets the key and the Machine without destroying
/// the Machine, so the scoped-key step deletes the key that Machine booted with and
/// makes another, which only the app's secrets (not the running Machine) get.
#[tokio::test]
async fn recheck_replan_keeps_the_running_machines_key() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    assert!(
        failover::run(&s.deployer(), &NoCtx(s.switch.clone()), fast())
            .await
            .is_err()
    );
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.stage, 4, "{}", j.data);
    let app = j.data["app"].as_str().unwrap().to_string();
    assert_eq!(s.fly.machines(&app).len(), 1);

    let r = run(&s, from_device()).await.map(|v| v["path"].clone());
    let booted_with =
        s.fly.state.lock().unwrap().boots.last().unwrap()["AWS_ACCESS_KEY_ID"].clone();
    let keys: Vec<String> = s.tigris.keys().into_iter().map(|k| k.0).collect();
    assert!(
        keys.contains(&booted_with),
        "{app}'s Machine runs with key {booted_with}, which the re-plan deleted (keys now \
         {keys:?}); the run: {r:?}"
    );
}

/// RECHECK R2. A fast failover's rotation is signed and waits for its terminal
/// confirmation (the normal state under the daemon on a public directory). The user
/// re-plans with `--from-device`. The failover goes on and lifts its hold, and the
/// signed rotation stays journalled, marked as running under its caller's hold.
#[tokio::test]
async fn recheck_replan_leaves_no_signed_rotation_behind() {
    use pdsswarm_device::daemon::Following;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    assert!(
        failover::run(&s.deployer(), &NoCtx(s.switch.clone()), fast())
            .await
            .is_err()
    );
    let mut ctx = s.switch.op_ctx().await.unwrap();
    ctx.plc = ctx.plc.strict();
    ctx.tty = None;
    let e = pdsswarm_device::identity::rotate_repo_key_held(&ctx, true)
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            pdsswarm_device::identity::IdentityError::NeedsConfirmation { .. }
        ),
        "{e}"
    );

    let r = run(&s, from_device()).await.map(|v| v.to_string());
    let st = s.w.store.lock().unwrap();
    let pending = st.journal().unwrap();
    let held = st.grants_held().unwrap();
    assert!(
        r.is_err() || pending.is_none(),
        "the re-planned failover ran ({r:?}) and left the signed rotation journalled \
         ({:?}), grants held: {held:?}",
        pending.map(|j| j.data)
    );
}

/// RECHECK R3. The B2 choice is made once, in `begin`, and the grant hold starts at
/// stage 1. A failover that stops in stage 0 (or is still waiting for its certificate)
/// leaves the device free to lease itself and sign a queued write. The re-run keeps
/// the journalled waiting path, destroys the old Machines, and `adopt` refuses.
#[tokio::test]
async fn recheck_device_takes_the_lease_after_the_failover_began() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    s.fly.fail_next("POST /v1/apps$", 500);
    let _ = run(&s, opts()).await;
    assert!(s.w.store.lock().unwrap().grants_held().unwrap().is_none());

    let driver = s.daemon().driver().await;
    driver.write(vec![support::post("offline")]).await.unwrap();
    wait_out_lease(&s);
    let t = s.daemon().lease_tick().await.unwrap();
    assert!(
        matches!(
            t,
            pdsswarm_device::lease_driver::Tick::Signed { commits: 1 }
        ),
        "{t:?}"
    );

    // Decided 2026-12-24 (QA, RS1): asked again under the hold, before anything is
    // destroyed, the run stops naming `--from-device`; the hold stays, and that command
    // re-plans from there.
    let machines = s.fly.machines(&old.app).len();
    let out = run(&s, opts()).await.unwrap();
    assert_eq!(out["needs"], failover::FROM_DEVICE_COMMAND, "{out}");
    assert_eq!(
        s.fly.machines(&old.app).len(),
        machines,
        "nothing destroyed"
    );
    assert!(s.w.store.lock().unwrap().grants_held().unwrap().is_some());
    let out = run(&s, from_device()).await.unwrap();
    assert_eq!(out["path"], "from_device", "{out}");
    assert!(s.has_post("offline").await, "the offline write is served");
}

/// RECHECK R7. A failover waits out the old lease; `--failover` escalates it, and the
/// rotation stops before it is signed. The rotation is then finished outside the
/// failover run (the daemon's identity retry, or `identity confirm`). With no grant
/// hold at stage 7 the rotation is not marked `caller_holds`, so its finish does not
/// journal `rotated`, and the unattended resume reads only the journal: it asks for
/// `pdsswarm failover --failover` again instead of reading the directory.
#[tokio::test]
async fn recheck_escalated_rotation_finished_elsewhere_is_seen() {
    use pdsswarm_device::daemon::Following;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let out = run(&s, from_device()).await.unwrap();
    assert_eq!(out["waiting"], true, "{out}");
    let _ = failover::run(&s.deployer(), &NoCtx(s.switch.clone()), fast()).await;
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.data["escalate"], true, "{}", j.data);
    let before = s.w.vault.public_keys().repo;
    let ctx = s.switch.op_ctx().await.unwrap();
    pdsswarm_device::identity::rotate_repo_key_held(&ctx, true)
        .await
        .unwrap();
    assert_ne!(s.w.vault.public_keys().repo, before, "rotated");

    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        out["done"], true,
        "the repo key is rotated and the directory says so, but the daemon's resume \
         stops: {out}"
    );
}

// ---------------------------------------------------------------------------
// Re-check decisions (2026-12-24): tests added with the fixes.
// ---------------------------------------------------------------------------

/// N1 and N5, as decided again (QC, 2026-12-24). Just before the old Machines go, Fly
/// cannot be asked (Unknown): the automatic failover waits, keeping its journal at
/// stage 2 and the hold, with nothing destroyed and the new app kept. Asked again once
/// the old runtime is back (Healthy), it aborts, and the challenge records it pointed
/// at its own new app point at the old app again.
#[tokio::test]
async fn recheck_unknown_health_before_destroy_waits() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.cut(&old.app);
    s.fly
        .fail_next(&format!("GET /v1/apps/{}/machines$", old.app), 500);
    let e = run(&s, auto(opts())).await.unwrap_err().to_string();
    assert!(e.contains("could not confirm"), "{e}");
    let no_old_deletes = |s: &Stack| {
        s.fly
            .calls()
            .iter()
            .all(|c| !(c.method == "DELETE" && c.path.contains(&old.app)))
    };
    assert!(no_old_deletes(&s));
    assert_eq!(s.fly.machines(&old.app).len(), 1);
    let new_app = {
        let st = s.w.store.lock().unwrap();
        let j = st.deploy_journal().unwrap().expect("the journal stays");
        assert_eq!(j.stage, 2, "{}", j.data);
        assert!(st.grants_held().unwrap().is_some(), "the hold stays");
        j.data["app"].as_str().unwrap().to_string()
    };
    assert!(s.fly.apps().contains(&new_app), "the new app stays");
    let acme_now: Vec<String> =
        s.cf.records()
            .into_iter()
            .filter(|r| r.name == format!("_acme-challenge.{}", old.hostname))
            .map(|r| r.content)
            .collect();
    assert_eq!(acme_now, vec![acme_target(&new_app, &old.hostname)]);

    // The outage ends before the retry: Fly reports the old runtime healthy, so the
    // retry aborts.
    s.fly.heal(&old.app);
    let e = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("healthy again"), "{e}");
    assert!(no_old_deletes(&s));
    assert_eq!(s.fly.machines(&old.app).len(), 1);
    assert_eq!(s.fly.apps(), vec![old.app.clone()], "the new app is gone");
    {
        let st = s.w.store.lock().unwrap();
        assert!(st.deploy_journal().unwrap().is_none());
        assert_eq!(st.grants_held().unwrap(), None);
    }
    let left: Vec<String> =
        s.cf.records()
            .into_iter()
            .filter(|r| {
                r.name == format!("_acme-challenge.{}", old.hostname)
                    || r.name == format!("_fly-ownership.{}", old.hostname)
            })
            .map(|r| format!("{} {}", r.name, r.content))
            .collect();
    // N5 (decided 2026-12-24): the old app's certificate stays renewable: its records
    // point at the old app again, updated in place.
    let acme: Vec<String> =
        s.cf.records()
            .into_iter()
            .filter(|r| r.name == format!("_acme-challenge.{}", old.hostname))
            .map(|r| r.content)
            .collect();
    assert_eq!(acme, vec![acme_target(&old.app, &old.hostname)], "{left:?}");
    let own: Vec<String> =
        s.cf.records()
            .into_iter()
            .filter(|r| r.name == format!("_fly-ownership.{}", old.hostname))
            .map(|r| r.content.trim_matches('"').to_string())
            .collect();
    assert_eq!(own, vec![ownership_value(&old.app)], "{left:?}");
    assert!(
        s.cf.records().iter().any(|r| r.name == old.hostname),
        "the hostname's own record stays"
    );
}

/// N2. An unattended resume that would rebuild onto a fresh bucket with a device list
/// that needs signing stops with `needs`, and never reaches the rotation key (the soft
/// signer panics if it does). The command then finishes it.
#[tokio::test]
async fn recheck_unattended_resume_never_signs_a_device_list() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    s.fly.fail_next("POST /v1/apps/*/machines$", 500);
    assert!(run(&s, from_device()).await.is_err());
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert!(j.stage < 4, "{} {}", j.stage, j.data);
    rusqlite::Connection::open(s.w.dev.dir.path().join("state").join("state.sqlite"))
        .unwrap()
        .execute("DELETE FROM kv WHERE key = 'device_list'", [])
        .unwrap();

    s.w.dev.hw.forbid_presence(true);
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out["needs"], failover::RESUME_COMMAND, "{out}");
    assert_eq!(s.deployment().unwrap().app, old.app, "nothing followed yet");
    s.w.dev.hw.forbid_presence(false);

    let out = run(&s, from_device()).await.unwrap();
    assert_eq!(out["path"], "from_device", "{out}");
    assert!(s.w.store.lock().unwrap().device_list().unwrap().is_some());
}

/// N9. `--failover` with `--from-device` is refused on a journalled failover too, and
/// the journal keeps its path.
#[tokio::test]
async fn recheck_both_paths_refused_on_a_journal() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    assert!(
        failover::run(&s.deployer(), &NoCtx(s.switch.clone()), fast())
            .await
            .is_err()
    );
    let both = FailoverOpts {
        fast: true,
        from_device: true,
        ..opts()
    };
    let e = run(&s, both).await.unwrap_err().to_string();
    assert!(e.contains("choose one"), "{e}");
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.data["path"], "fast", "{}", j.data);
}

/// N5, when Fly's certificate for the old app cannot be read at the abort: the
/// challenge records are left alone (still the new app's) and the abort warns. (The
/// abort is on Healthy since QC; Unknown now waits.)
#[tokio::test]
async fn recheck_abort_leaves_unreadable_challenge_records_with_a_warning() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.cut(&old.app);
    s.fly.heal_after("POST /v1/apps/*/certificates", &old.app);
    s.fly.fail_next(
        &format!("GET /v1/apps/{}/certificates/{}$", old.app, old.hostname),
        500,
    );
    let e = run(&s, auto(opts())).await.unwrap_err().to_string();
    assert!(e.contains("healthy again"), "{e}");
    assert!(
        e.contains("warning") && e.contains("left as they are"),
        "{e}"
    );
    let acme: Vec<String> =
        s.cf.records()
            .into_iter()
            .filter(|r| r.name == format!("_acme-challenge.{}", old.hostname))
            .map(|r| r.content)
            .collect();
    assert_eq!(acme.len(), 1, "{acme:?}");
    assert_ne!(acme[0], acme_target(&old.app, &old.hostname), "left alone");
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
}

// ---------------------------------------------------------------------------
// Re-check at 0767020: tests that fail there.
// ---------------------------------------------------------------------------

/// RECHECK2 D (N5's restore). The pre-destroy abort has destroyed the new app when the
/// DNS provider fails one record write of the restore: the old runtime is healthy and
/// nothing else is left to undo, but the grant hold stays until a retry has made the
/// app and its certificate again.
#[tokio::test]
async fn recheck2_abort_lifts_the_hold_though_dns_fails() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.cut(&old.app);
    s.fly.heal_after("POST /v1/apps/*/certificates", &old.app);
    s.fly.fail_next("DELETE /v1/apps/*$", 500);
    assert!(run(&s, auto(opts())).await.is_err());
    s.cf.fail_next("PUT /zones/", 500, false);
    let e = run(&s, auto(opts())).await.unwrap_err().to_string();
    let st = s.w.store.lock().unwrap();
    assert!(
        st.grants_held().unwrap().is_none(),
        "apps {:?} (old {}), journal stage {:?}, grants held {:?}; the run: {e}",
        s.fly.apps(),
        old.app,
        st.deploy_journal().unwrap().map(|j| j.stage),
        st.grants_held().unwrap(),
    );
}

// ---------------------------------------------------------------------------
// Mutants at 0767020 (mut11).
// ---------------------------------------------------------------------------

/// The repo key the directory names for this DID.
async fn directory_repo_key(s: &Stack) -> Option<String> {
    s.w.plc_client()
        .state(&s.w.did)
        .await
        .unwrap()
        .verification_methods
        .get("atproto")
        .cloned()
}

/// A fast failover stopped at stage 4 before its rotation, journalled as if the
/// rotation had started from another key: the directory already names the vault's
/// current key, which is not `rotate_from`, so the rotation landed earlier.
async fn fast_stopped_as_already_rotated(s: &Stack) {
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    assert!(
        failover::run(&s.deployer(), &NoCtx(s.switch.clone()), fast())
            .await
            .is_err()
    );
    let mut j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.stage, 4, "{}", j.data);
    assert_eq!(
        j.data["rotate_from"],
        s.w.vault.public_keys().repo,
        "{}",
        j.data
    );
    assert!(j.data.get("rotated").is_none(), "{}", j.data);
    j.data["rotate_from"] = serde_json::json!(s.w.recovery_key.public().to_did_key());
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&j))
        .unwrap();
    assert_eq!(
        directory_repo_key(s).await,
        Some(s.w.vault.public_keys().repo)
    );
}

fn past_stage_4(s: &Stack) -> bool {
    s.w.store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none_or(|j| j.stage > 4)
}

/// Already rotated (the directory names the vault's current key, not the one the
/// rotation started from): the manual run signs nothing more and finishes.
#[tokio::test]
async fn already_rotated_is_not_signed_again() {
    let s = Stack::provisioned().await;
    fast_stopped_as_already_rotated(&s).await;
    let key = s.w.vault.public_keys().repo;
    let ops = s.w.plc.ops(&s.w.did).len();
    let out = run(&s, fast()).await.unwrap();
    // Past the rotation and the follow; the old lease (never superseded here) is then
    // waited out.
    assert!(past_stage_4(&s), "{out}");
    assert_eq!(s.w.plc.ops(&s.w.did).len(), ops, "nothing signed or sent");
    assert_eq!(s.w.vault.public_keys().repo, key);
}

/// The same, unattended: the directory shows the rotation, so the resume goes on
/// without asking for `--failover`, and signs nothing.
#[tokio::test]
async fn already_rotated_goes_on_unattended() {
    let s = Stack::provisioned().await;
    fast_stopped_as_already_rotated(&s).await;
    let key = s.w.vault.public_keys().repo;
    let ops = s.w.plc.ops(&s.w.did).len();
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert!(out.get("needs").is_none(), "{out}");
    assert!(past_stage_4(&s), "{out}");
    assert_eq!(s.w.plc.ops(&s.w.did).len(), ops, "nothing signed or sent");
    assert_eq!(s.w.vault.public_keys().repo, key);
}

/// Not rotated, unattended: the directory still names `rotate_from`, nothing is
/// signed, so the resume stops naming `--failover` and signs nothing.
#[tokio::test]
async fn not_rotated_waits_for_the_command_unattended() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    assert!(
        failover::run(&s.deployer(), &NoCtx(s.switch.clone()), fast())
            .await
            .is_err()
    );
    let key = s.w.vault.public_keys().repo;
    let ops = s.w.plc.ops(&s.w.did).len();
    s.w.dev.hw.forbid_presence(true);
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    s.w.dev.hw.forbid_presence(false);
    assert_eq!(out["needs"], "pdsswarm failover --failover", "{out}");
    assert_eq!(s.w.plc.ops(&s.w.did).len(), ops);
    assert_eq!(s.w.vault.public_keys().repo, key);
    assert_eq!(directory_repo_key(&s).await, Some(key));
}

/// Signed and not sent (the terminal confirmation never came): the unattended resume
/// sends that same operation, signing nothing new, and goes on.
#[tokio::test]
async fn signed_rotation_is_sent_unattended_not_signed_again() {
    use pdsswarm_device::daemon::Following;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    assert!(
        failover::run(&s.deployer(), &NoCtx(s.switch.clone()), fast())
            .await
            .is_err()
    );
    let from = s.w.vault.public_keys().repo;
    let mut ctx = s.switch.op_ctx().await.unwrap();
    ctx.plc = ctx.plc.strict();
    ctx.tty = None;
    let e = pdsswarm_device::identity::rotate_repo_key_held(&ctx, true)
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            pdsswarm_device::identity::IdentityError::NeedsConfirmation { .. }
        ),
        "{e}"
    );
    let pending = s.w.store.lock().unwrap().journal().unwrap().unwrap();
    let signed = pending.op.cid().unwrap();
    let ops = s.w.plc.ops(&s.w.did).len();

    s.w.dev.hw.forbid_presence(true);
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    s.w.dev.hw.forbid_presence(false);
    assert!(out.get("needs").is_none(), "{out}");
    let log = s.w.plc.ops(&s.w.did);
    assert_eq!(log.len(), ops + 1, "sent once");
    assert_eq!(
        log.last().unwrap().cid,
        signed,
        "the signed operation, not a new one"
    );
    assert!(s.w.store.lock().unwrap().journal().unwrap().is_none());
    let now = s.w.vault.public_keys().repo;
    assert_ne!(now, from);
    assert_eq!(directory_repo_key(&s).await, Some(now));
}

/// A device that leased itself is ahead of the old bucket even with no provisional
/// commit left: either is enough for the refusal.
#[tokio::test]
async fn device_lease_alone_is_ahead() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let driver = s.daemon().driver().await;
    driver.write(vec![support::post("offline")]).await.unwrap();
    wait_out_lease(&s);
    let t = s.daemon().lease_tick().await.unwrap();
    assert!(
        matches!(
            t,
            pdsswarm_device::lease_driver::Tick::Signed { commits: 1 }
        ),
        "{t:?}"
    );
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.clear_provisional())
        .unwrap();
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .provisional_head()
        .unwrap()
        .is_none());
    let e = run(&s, opts()).await.unwrap_err().to_string();
    assert!(e.contains(failover::FROM_DEVICE_COMMAND), "{e}");
    assert_eq!(s.fly.machines(&old.app).len(), 1, "nothing destroyed");
}

/// A `needs` stop is cleared once a run gets past it: by the command it names, and by
/// an unattended resume that no longer needs the user (the stop's reason is gone), so
/// `status` never names a stale command.
#[tokio::test]
async fn a_passed_stop_clears_its_needs() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    s.fly.fail_next("POST /v1/apps/*/machines$", 500);
    assert!(run(&s, from_device()).await.is_err());
    let list = s.w.store.lock().unwrap().device_list().unwrap().unwrap();
    rusqlite::Connection::open(s.w.dev.dir.path().join("state").join("state.sqlite"))
        .unwrap()
        .execute("DELETE FROM kv WHERE key = 'device_list'", [])
        .unwrap();
    let needs = |s: &Stack| {
        s.w.store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .map(|j| j.data["needs"].clone())
    };
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out["needs"], failover::RESUME_COMMAND, "{out}");
    assert_eq!(needs(&s), Some(serde_json::json!(failover::RESUME_COMMAND)));

    // The list is back: the unattended resume goes on, waits out the old lease, and
    // names no command.
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_device_list(&list))
        .unwrap();
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out["waiting"], true, "{out}");
    assert_eq!(needs(&s), Some(Value::Null), "{out}");

    // The manual command clears a stop it runs past too.
    let mut j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    j.data["needs"] = serde_json::json!(failover::RESUME_COMMAND);
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&j))
        .unwrap();
    let out = run(&s, from_device()).await.unwrap();
    assert_eq!(out["waiting"], true, "{out}");
    assert_eq!(needs(&s), Some(Value::Null), "{out}");
}

/// A hold the failover did not place stays in force (R1): with grants held for an
/// overridden recovery, as an operation's hold or as the override's, a failover
/// refuses before it starts anything, and neither replaces nor lifts the hold.
#[tokio::test]
async fn a_foreign_hold_refuses_and_stays() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.cut(&old.app);
    let why = "recovery overridden by did:key:zX";
    for set in [0, 1] {
        s.w.store
            .lock()
            .unwrap()
            .transaction(|tx| {
                tx.clear_grants_held()?;
                tx.clear_override_hold()?;
                match set {
                    0 => tx.set_grants_held(why),
                    _ => tx.set_override_hold(why),
                }
            })
            .unwrap();
        for o in [opts(), from_device(), fast()] {
            let e = run(&s, o).await.unwrap_err().to_string();
            assert!(e.contains(why), "{e}");
            let st = s.w.store.lock().unwrap();
            assert_eq!(st.grants_held().unwrap().as_deref(), Some(why));
            assert!(st.deploy_journal().unwrap().is_none());
        }
        assert_eq!(s.fly.apps(), vec![old.app.clone()], "nothing started");
    }
}

/// Survey item 6a (claimed, not reproduced): the old app destroyed, then the run cut
/// off before it recorded that (the provider's answer lost). The resume is not labelled
/// "unmanaged / left to you": the Fly adapter's `destroy_app` reads a 404 on the app as
/// done (`fly.rs` `get_opt`, and a 404 on the DELETE), so no 404 reaches
/// `steps::destroy_app` for an app that is gone. Kept as a regression guard.
#[tokio::test]
async fn survey_6a_an_app_destroyed_before_a_cut_off_is_not_left_to_you() {
    for (o, kill) in [(opts(), false), (fast(), true)] {
        let s = Stack::provisioned().await;
        let old = s.deployment().unwrap();
        if kill {
            s.fly.kill(&old.app);
        }
        s.fly.crash_after("DELETE /v1/apps/*$");
        assert!(run(&s, o.clone()).await.is_err());
        assert!(!s.fly.apps().contains(&old.app), "destroyed before the cut");
        let out = run(&s, o).await.unwrap();
        assert_eq!(out["done"], true, "{out}");
        assert!(
            !out["warnings"].to_string().contains("left to you"),
            "{out}"
        );
        assert!(s.w.store.lock().unwrap().unmanaged().unwrap().is_empty());
    }
}

// ---------------------------------------------------------------------------
// Crash sweeps (verification phase 0, Task 6): each path cut at every store write.
// ---------------------------------------------------------------------------

/// A provisioned stack, the failover's options, and the deployment it started on.
struct FRig {
    s: Stack,
    o: FailoverOpts,
    old: pdsswarm_device::store::Deployment,
}

async fn frig(o: FailoverOpts, kill: bool) -> FRig {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    if kill {
        s.fly.kill(&old.app);
    }
    FRig { s, o, old }
}

/// The failover, and for a path that waits out the old lease, the wait and the
/// daemon's resume that finishes it.
async fn failover_run(f: &FRig) -> Result<(), String> {
    run(&f.s, f.o.clone()).await.map_err(|e| e.to_string())?;
    finish_waiting(f).await
}

async fn finish_waiting(f: &FRig) -> Result<(), String> {
    if !journal_waiting(&f.s) {
        return Ok(());
    }
    wait_out_lease(&f.s);
    match failover::resume(&f.s.deployer(), &*f.s.switch).await {
        Ok(Some(out)) if out["done"] == true => Ok(()),
        other => Err(format!("the waiting failover did not finish: {other:?}")),
    }
}

/// The next run: the command again while a journal is left (it continues it), unless
/// the failover finished.
///
/// A run that meets a hydrated runtime after a heal (the heal's own run cut after its
/// hydrate) sets it aside and refuses, naming the command (review S2): the next run is
/// that command, and must finish. Each run makes at most one new app.
async fn failover_next(f: &FRig) -> Result<(), String> {
    match failover_next_once(f).await {
        Err(e) if e.contains(REFUSED_AFTER_A_HEAL) => failover_next_once(f).await,
        r => r,
    }
}

/// The refusal of a second set-aside in a row.
const REFUSED_AFTER_A_HEAL: &str = "as the one set aside before it did";

async fn failover_next_once(f: &FRig) -> Result<(), String> {
    let made = apps_made(&f.s);
    f.s.w.clock.advance(11 * support::SEC);
    let journal = f.s.w.store.lock().unwrap().deploy_journal().unwrap();
    let r = match journal {
        Some(j) if j.waiting => finish_waiting(f).await,
        None if f.s.deployment().unwrap().app != f.old.app => Ok(()),
        _ => failover_run(f).await,
    };
    assert!(apps_made(&f.s) - made <= 1, "a run made more than one app");
    r
}

/// Apps created at Fly so far.
fn apps_made(s: &Stack) -> usize {
    s.fly
        .calls()
        .iter()
        .filter(|c| c.method == "POST" && c.path == "/v1/apps")
        .count()
}

fn failover_check(f: &FRig) {
    let s = &f.s;
    at_rest(&s.w.store, &s.w.plc, &s.w.did, &RestView::of_stack(s));
    let dep = s.deployment().unwrap();
    assert_ne!(dep.app, f.old.app, "on a new runtime");
    assert_eq!(s.fly.apps(), vec![dep.app.clone()], "the old app is gone");
    // Graceful and waiting reuse the old bucket; fast and from-device keep it, retired
    // for `cleanup`. Nothing else is left: no set-aside bucket, nothing unmanaged.
    let reused = !f.o.fast && !f.o.from_device;
    let mut want = vec![dep.bucket.clone()];
    if reused {
        assert_eq!(dep.bucket, f.old.bucket, "the old bucket reused");
    } else {
        want.push(f.old.bucket.clone());
    }
    want.sort();
    let mut buckets = s.tigris.buckets();
    buckets.sort();
    assert_eq!(buckets, want);
    let st = s.w.store.lock().unwrap();
    let retired: Vec<String> = st
        .retired()
        .unwrap()
        .into_iter()
        .map(|r| r.bucket)
        .collect();
    let want_retired = if reused {
        vec![]
    } else {
        vec![f.old.bucket.clone()]
    };
    assert_eq!(retired, want_retired);
    assert!(st.unmanaged().unwrap().is_empty(), "{:?}", st.unmanaged());
    drop(st);
    let keys = s.tigris.keys();
    assert_eq!(keys.len(), 1, "{keys:?}");
    assert_eq!(keys[0].0, dep.key_id);
    assert_eq!(s.hostname_app().as_deref(), Some(dep.app.as_str()));
    s.w.clock.advance(11 * support::SEC);
    block(async {
        s.daemon().lease_tick().await.unwrap();
        assert!(s.leased().await, "the new runtime is granted");
    });
}

async fn sweep_failover(name: &str, o: FailoverOpts, kill: bool, double: bool) {
    let swept = Sweep::new(name, double)
        .run(
            || frig(o.clone(), kill),
            |f: &FRig| f.s.w.store.clone(),
            |f| Box::pin(failover_run(f)),
            |f| Box::pin(failover_next(f)),
            |f, _| failover_check(f),
        )
        .await;
    eprintln!("sweep {name}: {swept:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_failover_graceful() {
    sweep_failover("failover graceful", opts(), false, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (thousands of stacks; a Mac runs out of ephemeral ports): a large build host"]
async fn sweep_failover_graceful_double() {
    sweep_failover("failover graceful double", opts(), false, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_failover_waiting() {
    sweep_failover("failover waiting", opts(), true, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (thousands of stacks; a Mac runs out of ephemeral ports): a large build host"]
async fn sweep_failover_waiting_double() {
    sweep_failover("failover waiting double", opts(), true, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_failover_fast() {
    sweep_failover("failover fast", fast(), true, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (thousands of stacks; a Mac runs out of ephemeral ports): a large build host"]
async fn sweep_failover_fast_double() {
    sweep_failover("failover fast double", fast(), true, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_failover_from_device() {
    sweep_failover("failover from_device", from_device(), true, false).await;
}

/// The failover cut at a store write, its new runtime then dead (HIGH-12.1, D1): from
/// the switch until the lease is recorded, the runtime the journal names is killed.
async fn failover_then_new_dies(f: &FRig) -> Result<(), String> {
    let r = failover_run(f).await;
    let fired = !f.s.w.store.lock().unwrap().faults_pending();
    let j = f.s.w.store.lock().unwrap().deploy_journal().unwrap();
    if let Some(j) = j.filter(|j| fired && (5..=7).contains(&j.stage)) {
        if let Some(app) = j.data["app"].as_str() {
            f.s.fly.kill(app);
        }
    }
    r
}

/// The next runs of a failover whose new runtime died: each waits out what the journal
/// says it waits for (a dead runtime's lease, `heal_after`, or the old one's), then
/// runs the command again, until it finishes.
async fn failover_heal_next(f: &FRig) -> Result<(), String> {
    use pdsswarm_core::clock::Clock;
    let mut last = Ok(());
    for _ in 0..6 {
        f.s.w.clock.advance(11 * support::SEC);
        let j = f.s.w.store.lock().unwrap().deploy_journal().unwrap();
        match j {
            None if f.s.deployment().unwrap().app != f.old.app => break,
            None => {}
            Some(j) => {
                if let Some(until) = j.data["heal_after"].as_u64() {
                    HEAL_WAITS[f.o.fast as usize].fetch_add(1, Ordering::SeqCst);
                    let now = f.s.w.clock.now_micros();
                    f.s.w
                        .clock
                        .advance(until.saturating_sub(now) + support::SEC);
                } else if j.waiting {
                    wait_out_lease(&f.s);
                }
            }
        }
        let made = apps_made(&f.s);
        last = run(&f.s, f.o.clone())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string());
        assert!(apps_made(&f.s) - made <= 1, "a run made more than one app");
    }
    last
}

fn healed_failover_check(f: &FRig) {
    let s = &f.s;
    at_rest(&s.w.store, &s.w.plc, &s.w.did, &RestView::of_stack(s));
    let dep = s.deployment().unwrap();
    assert_ne!(dep.app, f.old.app, "on a new runtime");
    assert_eq!(
        s.fly.apps(),
        vec![dep.app.clone()],
        "only the new app is left"
    );
    assert_eq!(s.hostname_app().as_deref(), Some(dep.app.as_str()));
    s.w.clock.advance(11 * support::SEC);
    block(async {
        s.daemon().lease_tick().await.unwrap();
        assert!(s.leased().await, "the new runtime is granted");
    });
}

async fn sweep_failover_new_dies(name: &str, o: FailoverOpts) {
    let swept = Sweep::new(name, false)
        .run(
            || frig(o.clone(), true),
            |f: &FRig| f.s.w.store.clone(),
            |f| Box::pin(failover_then_new_dies(f)),
            |f| Box::pin(failover_heal_next(f)),
            |f, _| healed_failover_check(f),
        )
        .await;
    eprintln!("sweep {name}: {swept:?}");
    assert!(
        HEAL_WAITS[o.fast as usize].load(Ordering::SeqCst) > 0,
        "sweep {name}: no cut left a leased runtime to wait out"
    );
}

/// Runs of the `new_dies` sweeps that waited out a dead runtime's lease, by path
/// (`[waiting, fast]`).
static HEAL_WAITS: [std::sync::atomic::AtomicUsize; 2] = [
    std::sync::atomic::AtomicUsize::new(0),
    std::sync::atomic::AtomicUsize::new(0),
];

/// HIGH-12.1 (D1): each path cut at each store write, then its new runtime dead. No
/// runtime that may hold an unexpired lease is set aside (I7), and the runs after heal
/// it.
#[tokio::test(flavor = "multi_thread")]
async fn sweep_failover_fast_new_dies_after_the_cut() {
    sweep_failover_new_dies("failover fast new_dies", fast()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_failover_waiting_new_dies_after_the_cut() {
    sweep_failover_new_dies("failover waiting new_dies", opts()).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (thousands of stacks; a Mac runs out of ephemeral ports): a large build host"]
async fn sweep_failover_from_device_double() {
    sweep_failover("failover from_device double", from_device(), true, true).await;
}

// ---------------------------------------------------------------------------
// The heal of a failover cut after its hydrate (F1; review S1–S3).
// ---------------------------------------------------------------------------

/// The from-device failover's store write that records the rebuild, after the runtime
/// hydrated (`sweep_failover_from_device`'s k 30).
const AFTER_HYDRATE: u64 = 30;

/// A from-device failover with `o`'s extras, cut at `k`: the error, and the app it
/// left (journal at stage 4, nothing set aside yet).
async fn cut_after_hydrate(s: &Stack, o: FailoverOpts, k: u64) -> String {
    s.w.store.lock().unwrap().fail_after(k);
    let e = run(s, o).await.unwrap_err();
    assert!(!s.w.store.lock().unwrap().faults_pending(), "{e}");
    s.w.store.lock().unwrap().clear_faults();
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.stage, 4, "{}", j.data);
    assert!(j.data.get("dead").is_none(), "{}", j.data);
    j.data["app"].as_str().unwrap().to_string()
}

fn dead_count(s: &Stack) -> usize {
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap();
    j.map_or(0, |j| j.data["dead"].as_array().map_or(0, Vec::len))
}

/// Review S1: the set-aside drops the dead Machine's keys but not the region the
/// failover was asked for; the fresh app starts there.
#[tokio::test]
async fn a_failover_heal_keeps_the_region_asked_for() {
    let s = Stack::provisioned().await;
    s.fly.kill(&s.deployment().unwrap().app);
    let o = FailoverOpts {
        region: Some("lhr".into()),
        ..from_device()
    };
    let hydrated = cut_after_hydrate(&s, o.clone(), AFTER_HYDRATE).await;
    let out = run(&s, o).await.unwrap();
    assert!(out["warnings"].to_string().contains("set aside"), "{out}");
    let app = out["app"].as_str().unwrap().to_string();
    assert_ne!(app, hydrated);
    let posted: Vec<String> = s
        .fly
        .calls()
        .iter()
        .filter(|c| c.method == "POST" && c.path == format!("/v1/apps/{app}/machines"))
        .map(|c| c.json()["region"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(posted, ["lhr"]);
}

/// Review S2: the daemon's resume (unattended) meets the hydrated runtime and names the
/// command; it sets nothing aside, destroys and creates nothing, and keeps the journal
/// and the hold. The next start names it again.
#[tokio::test]
async fn an_unattended_resume_after_the_hydrate_cut_names_the_command() {
    let s = Stack::provisioned().await;
    s.fly.kill(&s.deployment().unwrap().app);
    let hydrated = cut_after_hydrate(&s, from_device(), AFTER_HYDRATE).await;
    let apps = s.fly.apps();
    let buckets = s.tigris.buckets();
    assert!(apps.contains(&hydrated));
    for _ in 0..2 {
        let out = failover::resume(&s.deployer(), &*s.switch)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out["needs"], failover::RESUME_COMMAND, "{out}");
        assert_eq!(s.fly.apps(), apps, "nothing destroyed or created");
        assert_eq!(s.tigris.buckets(), buckets);
        let st = s.w.store.lock().unwrap();
        let j = st.deploy_journal().unwrap().unwrap();
        assert_eq!(j.stage, 4);
        assert_eq!(j.data["app"], hydrated.as_str());
        assert!(j.data.get("dead").is_none(), "{}", j.data);
        assert!(st.grants_held().unwrap().is_some(), "the hold is kept");
    }
    // The command then heals it.
    let out = run(&s, from_device()).await.unwrap();
    assert_ne!(out["app"], hydrated.as_str());
}

/// Review S2: a run makes at most one fresh runtime. A run that starts from a journal
/// with a runtime set aside already, and meets a hydrated runtime again, sets it aside
/// and refuses, naming the problem, with no new app made.
#[tokio::test]
async fn a_second_heal_in_a_row_is_refused() {
    // The healed run cut after its own hydrate: found by cutting it at each write in
    // turn, as the sweep does.
    for n in 0..200 {
        let s = Stack::provisioned().await;
        let old = s.deployment().unwrap().app;
        s.fly.kill(&old);
        let first = cut_after_hydrate(&s, from_device(), AFTER_HYDRATE).await;
        s.w.store.lock().unwrap().fail_after(n);
        let healing = run(&s, from_device()).await;
        let fired = !s.w.store.lock().unwrap().faults_pending();
        s.w.store.lock().unwrap().clear_faults();
        assert!(
            fired,
            "the healed run finished before a cut after its hydrate"
        );
        // A cut some step reads as best effort: not this point.
        if healing.is_ok() {
            continue;
        }
        let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
        if j.stage != 4 || dead_count(&s) != 1 {
            continue;
        }
        let second = j.data["app"].as_str().unwrap().to_string();
        let made = s.fly.calls_to("POST", "/v1/apps").len();
        match run(&s, from_device()).await {
            // Cut before its hydrate: this run finishes as usual.
            Ok(_) => continue,
            Err(e) => {
                let e = e.to_string();
                assert!(e.contains("as the one set aside before it did"), "{e}");
                assert!(e.contains("nothing was adopted"), "{e}");
                assert_eq!(dead_count(&s), 2);
                let apps = s.fly.apps();
                assert!(
                    !apps.contains(&first) && !apps.contains(&second),
                    "{apps:?}"
                );
                assert_eq!(s.fly.calls_to("POST", "/v1/apps").len(), made, "no new app");
                // The next run makes one fresh runtime and finishes (once the old
                // lease is waited out).
                let out = run(&s, from_device()).await.unwrap();
                assert_eq!(out["waiting"], true, "{out}");
                wait_out_lease(&s);
                let out = failover::resume(&s.deployer(), &*s.switch).await;
                assert_eq!(out.unwrap().unwrap()["done"], true);
                assert!(s
                    .w
                    .store
                    .lock()
                    .unwrap()
                    .deploy_journal()
                    .unwrap()
                    .is_none());
                return;
            }
        }
    }
    panic!("no cut after the healed run's hydrate");
}

/// Review S3: a set-aside app that will not go (a transient 500, at the set-aside and
/// again at the end) fails the last stage and keeps the journal; a later run destroys
/// it.
#[tokio::test]
async fn a_set_aside_app_that_will_not_go_keeps_the_journal() {
    let s = Stack::provisioned().await;
    s.fly.kill(&s.deployment().unwrap().app);
    let hydrated = cut_after_hydrate(&s, from_device(), AFTER_HYDRATE).await;
    let delete = format!("DELETE /v1/apps/{hydrated}$");
    s.fly.fail_next(&delete, 500);
    s.fly.fail_next(&delete, 500);
    let out = run(&s, from_device()).await.unwrap();
    assert_eq!(out["waiting"], true, "{out}");
    wait_out_lease(&s);
    let e = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("500"), "{e}");
    assert!(s.fly.apps().contains(&hydrated));
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.stage, 8, "{}", j.data);
    let out = failover::resume(&s.deployer(), &*s.switch).await;
    let out = out.unwrap().unwrap();
    assert_eq!(out["done"], true, "{out}");
    assert!(!s.fly.apps().contains(&hydrated));
    let st = s.w.store.lock().unwrap();
    assert!(st.deploy_journal().unwrap().is_none());
    assert!(st.unmanaged().unwrap().is_empty());
}

/// Review R3: an operation refused because another is journalled names the command that
/// finishes that one (a provisioning stuck at its finish named none).
#[tokio::test]
async fn a_journalled_operation_names_the_command_that_finishes_it() {
    use pdsswarm_device::store::{DeployJournal, DeployKind};
    let s = Stack::provisioned().await;
    let journal = |kind, stage| {
        let j = DeployJournal {
            kind,
            stage,
            data: serde_json::json!({"hostname": HOSTNAME}),
            waiting: false,
        };
        s.w.store
            .lock()
            .unwrap()
            .transaction(|tx| tx.set_deploy_journal(&j))
            .unwrap();
    };
    for (kind, stage, command) in [
        (
            DeployKind::Provision,
            9,
            format!("run `pdsswarm provision --hostname {HOSTNAME}` to finish it"),
        ),
        (
            DeployKind::Teardown,
            0,
            "run `pdsswarm teardown` to finish it".into(),
        ),
    ] {
        journal(kind, stage);
        let e = run(&s, from_device()).await.unwrap_err().to_string();
        assert!(e.contains(&command), "{kind:?}: {e}");
    }
    // A failover takes a drill over; a teardown is refused, as by a failover.
    for (kind, stage, command) in [
        (DeployKind::Drill, 0, "run `pdsswarm drill` to finish it"),
        (
            DeployKind::Failover,
            4,
            "run `pdsswarm failover` to finish it",
        ),
    ] {
        journal(kind, stage);
        let d = s.deployer();
        let e = pdsswarm_device::provision::teardown::teardown(&d, &*s.switch, HOSTNAME).await;
        let e = e.unwrap_err().to_string();
        assert!(e.contains(command), "{kind:?}: {e}");
    }
}

// ---------------------------------------------------------------------------
// HIGH-12.1 (decided 2026-12-26, D1): a new runtime dead after the switch.
// ---------------------------------------------------------------------------

/// A failover on `o` (the old runtime killed first) cut at the first store write after
/// which `at` holds, found by cutting at each write in turn: the stack and the new app
/// the journal names, which is then killed.
async fn cut_then_new_dies(
    o: &FailoverOpts,
    at: impl Fn(&Stack, &pdsswarm_device::store::DeployJournal) -> bool,
) -> (Stack, String) {
    let (s, app) = cut_at(o, at).await;
    s.fly.kill(&app);
    (s, app)
}

/// [`cut_then_new_dies`], the new app left running.
async fn cut_at(
    o: &FailoverOpts,
    at: impl Fn(&Stack, &pdsswarm_device::store::DeployJournal) -> bool,
) -> (Stack, String) {
    for k in 0..300 {
        let s = Stack::provisioned().await;
        s.fly.kill(&s.deployment().unwrap().app);
        s.w.store.lock().unwrap().fail_after(k);
        let first = run(&s, o.clone()).await;
        let fired = !s.w.store.lock().unwrap().faults_pending();
        s.w.store.lock().unwrap().clear_faults();
        assert!(fired, "no such cut: {first:?}");
        let j = s.w.store.lock().unwrap().deploy_journal().unwrap();
        if let Some(j) = j.filter(|j| at(&s, j)) {
            let app = j.data["app"].as_str().unwrap().to_string();
            return (s, app);
        }
    }
    unreachable!()
}

fn held(s: &Stack) -> bool {
    s.w.store.lock().unwrap().grants_held().unwrap().is_some()
}

/// The device's lease in force names the runtime of `app`, unreleased.
fn new_runtime_leased(s: &Stack, app: &str) -> bool {
    let Some(rt) = s.fly.runtime(app) else {
        return false;
    };
    let st = s.w.store.lock().unwrap();
    st.issuer_state().unwrap().is_some_and(|l| {
        l.current().is_some_and(|c| c.holder == rt.state.holder_id) && !l.released()
    })
}

/// I7 as `at_rest` judges it: a destroy of a leased runtime is allowed only past a
/// repo-key rotation that ended its lease (a fast failover's old app at its cleanup).
fn no_leased_destroys(s: &Stack) {
    let log = s.w.plc.ops(&s.w.did);
    let destroys: Vec<_> = support::invariants::leased_set_asides(s)
        .into_iter()
        .filter(|d| !support::invariants::rotated_past(&log, d))
        .collect();
    assert!(destroys.is_empty(), "I7: {destroys:?}");
}

/// Whether `at_rest` fails I7 on `s`, its journal cleared (as at the end of a run) and
/// the deleted app still counted as the deployment's, so only I7 can fail.
fn i7_fails(s: &Stack) -> bool {
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.clear_deploy_journal())
        .unwrap();
    let mut view = RestView::of_stack(s);
    view.fly_apps.push(s.deployment().unwrap().app);
    let hit = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        at_rest(&s.w.store, &s.w.plc, &s.w.did, &view)
    }));
    match hit {
        Ok(()) => false,
        Err(e) => {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|m| m.to_string()))
                .unwrap_or_default();
            assert!(msg.starts_with("I7:"), "{msg}");
            true
        }
    }
}

/// A4-R8: a runtime leased after the fast failover's repo-key rotation, its app
/// deleted 11 s later with a day of lease left, fails I7: the rotation came before
/// the lease, under the key the runtime still signs with, so it ended nothing.
#[tokio::test]
async fn i7_catches_a_runtime_leased_after_the_rotation_and_deleted() {
    let (s, dead) = leased_then_dead().await;
    s.w.clock.advance(11 * support::SEC);
    s.providers().compute.destroy_app(&dead).await.unwrap();
    assert!(i7_fails(&s));
}

/// A fast failover cut after it leased its new runtime (stage 7), that runtime then
/// dead.
async fn leased_then_dead() -> (Stack, String) {
    let (s, app) = leased_then_cut().await;
    s.fly.kill(&app);
    (s, app)
}

/// [`leased_then_dead`], the runtime cut off the network instead (a partition), and the
/// failover's re-run waiting out its lease, then past it.
async fn leased_then_cut() -> (Stack, String) {
    cut_at(&fast(), |s, j| {
        j.stage == 7
            && !held(s)
            && new_runtime_leased(s, j.data["app"].as_str().unwrap_or_default())
    })
    .await
}

/// [`leased_then_cut`], partitioned, with the re-run's wait for its lease passed.
async fn leased_then_cut_past_the_lease() -> (Stack, String) {
    use pdsswarm_core::clock::Clock;
    let (s, app) = leased_then_cut().await;
    s.fly.cut(&app);
    s.w.clock.advance(11 * support::SEC);
    let out = run(&s, fast()).await.unwrap();
    let until = out["heal_after"]
        .as_u64()
        .unwrap_or_else(|| panic!("{out}"));
    let now = s.w.clock.now_micros();
    s.w.clock.advance(until - now + support::SEC);
    (s, app)
}

/// A4-R5: the runtime answers again for a moment just after the re-run found its
/// lease expired, and the daemon's tick leases it before the run holds the grants.
/// The run sees that lease under the hold's lock: it waits, and destroys nothing.
#[tokio::test]
async fn a_lease_granted_between_the_wait_and_the_hold_is_waited_out() {
    let (s, app) = leased_then_cut_past_the_lease().await;
    let fly = s.fly.state.clone();
    let switch = s.switch.clone();
    let healed = app.clone();
    // `wait_out_lease` asks for the driver first; the hold asks next.
    *s.switch.on_driver.lock().unwrap() = Some((
        1,
        Box::pin(async move {
            MockFly::heal_in(&fly, &healed);
            let tick = switch.daemon().unwrap().lease_tick().await.unwrap();
            assert!(
                matches!(tick, pdsswarm_device::lease_driver::Tick::Renewed { .. }),
                "{tick:?}"
            );
        }),
    ));
    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["done"], false, "{out}");
    assert!(out["heal_after"].as_u64().is_some(), "{out}");
    assert!(
        s.w.store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .unwrap()
            .waiting,
        "a failover's wait is resumed"
    );
    assert!(s.fly.apps().contains(&app), "set aside");
    assert!(!held(&s));
    no_leased_destroys(&s);
    // It answers: the next run finishes onto it.
    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["done"], true, "{out}");
    assert_eq!(s.deployment().unwrap().app, app);
}

/// A4-R6: a run that took the grants back to set a dead leased runtime aside, cut off
/// before it did, leaves its hold. When the runtime answers again, the next run lifts
/// that hold and finishes onto it, rather than waiting on its own hold for ever.
#[tokio::test]
async fn a_failover_cut_after_it_held_the_grants_again_finishes_when_the_runtime_answers() {
    let (s, app) = leased_then_cut_past_the_lease().await;
    let mut found = false;
    for k in 0..30 {
        s.w.store.lock().unwrap().fail_after(k);
        let out = run(&s, fast()).await;
        s.w.store.lock().unwrap().clear_faults();
        let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
        if j.data["granted"] == true && held(&s) && j.data["app"] == app.as_str() {
            assert!(out.is_err(), "{out:?}");
            assert!(j.data.get("heal_after").is_none(), "{:?}", j.data);
            assert!(j.data.get("heal_why").is_none(), "{:?}", j.data);
            assert!(!j.waiting, "the wait was cleared");
            found = true;
            break;
        }
        assert!(out.is_err(), "set aside with no cut between: {out:?}");
    }
    assert!(found, "no cut between the hold and the set-aside");
    s.fly.heal(&app);
    s.w.clock.advance(11 * support::SEC);
    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["done"], true, "{out}");
    assert_eq!(s.deployment().unwrap().app, app);
    assert!(!held(&s));
    s.w.clock.advance(11 * support::SEC);
    s.daemon().lease_tick().await.unwrap();
    assert!(s.leased().await);
}

/// HIGH-12.1: a fast failover cut after it leased its new runtime, the runtime then
/// dead. A re-run sets nothing aside while that lease may bind: it waits, naming when
/// (in its report and in `status`). Just before, it still waits; after, it heals onto a
/// fresh app and finishes.
#[tokio::test]
async fn a_failover_cut_after_the_lease_heals_only_after_it() {
    use pdsswarm_core::clock::Clock;
    let (s, dead) = leased_then_dead().await;
    let dead_bucket =
        s.w.store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .unwrap()
            .data["bucket"]
            .as_str()
            .unwrap()
            .to_string();
    s.w.clock.advance(11 * support::SEC);
    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["done"], false, "{out}");
    let until = out["heal_after"]
        .as_u64()
        .unwrap_or_else(|| panic!("{out}"));
    let cfg = LeaseConfig::default();
    assert!(
        until > s.w.clock.now_micros() + cfg.skew_margin_micros,
        "{out}"
    );
    assert!(s.fly.apps().contains(&dead), "nothing set aside");
    let st = s.daemon().status().await.unwrap();
    assert_eq!(st["deployment_operation"]["heal_after"], until, "{st}");
    assert!(
        s.w.store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .unwrap()
            .waiting,
        "a failover's wait is resumed"
    );
    let now = s.w.clock.now_micros();
    s.w.clock.advance(until - now - support::SEC);
    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["heal_after"], until, "{out}");
    assert!(s.fly.apps().contains(&dead), "nothing set aside");
    s.w.clock.advance(2 * support::SEC);
    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["done"], true, "{out}");
    let dep = s.deployment().unwrap();
    assert_ne!(dep.app, dead);
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    assert!(out["warnings"].to_string().contains("set aside"), "{out}");
    no_leased_destroys(&s);
    // A4-R4: the leased runtime's bucket may hold writes the replica never followed:
    // it is kept, retired for `pdsswarm cleanup`, not deleted at the end.
    assert!(
        s.tigris.buckets().contains(&dead_bucket),
        "{dead_bucket} deleted"
    );
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .retired()
        .unwrap()
        .iter()
        .any(|r| r.bucket == dead_bucket));
    s.w.clock.advance(11 * support::SEC);
    s.daemon().lease_tick().await.unwrap();
    assert!(s.leased().await);
}

/// HIGH-12.1: unattended, the daemon's resume waits the lease out the same way, and
/// after it names the command and makes nothing.
#[tokio::test]
async fn an_unattended_failover_resume_waits_then_names_the_command() {
    use pdsswarm_core::clock::Clock;
    let (s, _) = leased_then_dead().await;
    let apps = s.fly.apps();
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    let until = out["heal_after"]
        .as_u64()
        .unwrap_or_else(|| panic!("{out}"));
    assert_eq!(s.fly.apps(), apps);
    let now = s.w.clock.now_micros();
    s.w.clock.advance(until - now + support::SEC);
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out["needs"], failover::RESUME_COMMAND, "{out}");
    assert_eq!(s.fly.apps(), apps, "nothing made or destroyed unattended");
}

/// HIGH-12.1: cut at the switch while the grants are still held (stage 5), the new
/// runtime then dead: never leased, so it is set aside at once, its own bucket with it,
/// and the run finishes on a fresh app.
#[tokio::test]
async fn a_failover_cut_before_the_release_heals_at_once() {
    let (s, dead) = cut_then_new_dies(&fast(), |s, j| j.stage == 5 && held(s)).await;
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    let dead_bucket = j.data["bucket"].as_str().unwrap().to_string();
    s.w.clock.advance(11 * support::SEC);
    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["done"], true, "{out}");
    let dep = s.deployment().unwrap();
    assert_ne!(dep.app, dead);
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    assert!(
        !s.tigris.buckets().contains(&dead_bucket),
        "its own bucket destroyed"
    );
    no_leased_destroys(&s);
}

/// HIGH-12.1 on a reused bucket: the waiting path cut at the switch (stage 5, grants
/// held), its new runtime dead. Set aside at once, its Machines destroyed first, the old
/// bucket kept, and the failover finishes on a fresh app over it.
#[tokio::test]
async fn a_waiting_failover_cut_before_the_release_keeps_the_old_bucket() {
    let (s, dead) = cut_then_new_dies(&opts(), |s, j| j.stage == 5 && held(s)).await;
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    let old_bucket = j.data["old_bucket"].as_str().unwrap().to_string();
    s.w.clock.advance(11 * support::SEC);
    let out = run(&s, opts()).await.unwrap();
    let f = FRig {
        o: opts(),
        old: s.deployment().unwrap(),
        s,
    };
    finish_waiting(&f)
        .await
        .unwrap_or_else(|e| panic!("{e}: {out}"));
    let s = &f.s;
    let dep = s.deployment().unwrap();
    assert_ne!(dep.app, dead);
    assert_eq!(dep.bucket, old_bucket);
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    let machines = format!("/v1/apps/{dead}/machines/");
    assert!(s
        .fly
        .calls()
        .iter()
        .any(|c| c.method == "DELETE" && c.path.starts_with(&machines)));
    no_leased_destroys(s);
}

/// A4-R12: a run that sets a dead leased runtime aside, cut at each store write, and
/// the runtime then answering again: wherever the next run finishes onto it, its
/// bucket (the deployment's now) is not retired, so `pdsswarm cleanup` never deletes
/// it.
#[tokio::test]
async fn a_failover_cut_around_the_set_aside_never_retires_a_live_bucket() {
    let mut onto_it = 0;
    // The writes before 7 are the run's checks before the hold (`granted` is 7).
    for k in 7..14 {
        let (s, app) = leased_then_cut_past_the_lease().await;
        let bucket =
            s.w.store
                .lock()
                .unwrap()
                .deploy_journal()
                .unwrap()
                .unwrap()
                .data["bucket"]
                .as_str()
                .unwrap()
                .to_string();
        s.w.store.lock().unwrap().fail_after(k);
        let out = run(&s, fast()).await;
        s.w.store.lock().unwrap().clear_faults();
        let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
        if out.is_ok() || j.data["app"] != app.as_str() {
            continue;
        }
        s.fly.heal(&app);
        s.w.clock.advance(11 * support::SEC);
        let out = run(&s, fast()).await.unwrap();
        assert_eq!(out["done"], true, "k {k}: {out}");
        assert_eq!(s.deployment().unwrap().app, app);
        onto_it += 1;
        let retired = s.w.store.lock().unwrap().retired().unwrap();
        assert!(
            !retired.iter().any(|r| r.bucket == bucket),
            "k {k}: the live bucket {bucket} is retired"
        );
        if onto_it == 1 {
            // And `cleanup` never deletes the deployment's bucket, however retired.
            use pdsswarm_core::clock::Clock;
            let now = s.w.clock.now_micros();
            s.w.store
                .lock()
                .unwrap()
                .transaction(|tx| tx.retire_bucket(&bucket, now))
                .unwrap();
            cleanup(&s.deployer(), "delete").await.unwrap();
            assert!(s.tigris.buckets().contains(&bucket));
        }
    }
    assert!(onto_it > 0, "no cut left the runtime to heal onto");
}

/// A4-R12: a run that sets a dead leased runtime aside, cut at each store write and
/// never run again: wherever the set-aside is written, the runtime's bucket is retired
/// with it, so `pdsswarm cleanup` finds it. No later write is needed to track it.
#[tokio::test]
async fn a_set_aside_leased_bucket_is_retired_by_the_set_aside_itself() {
    let mut set_aside = 0;
    for k in 7..14 {
        let (s, app) = leased_then_cut_past_the_lease().await;
        let bucket =
            s.w.store
                .lock()
                .unwrap()
                .deploy_journal()
                .unwrap()
                .unwrap()
                .data["bucket"]
                .as_str()
                .unwrap()
                .to_string();
        s.w.store.lock().unwrap().fail_after(k);
        let out = run(&s, fast()).await;
        s.w.store.lock().unwrap().clear_faults();
        let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
        if out.is_ok() || j.data["app"] == app.as_str() {
            continue;
        }
        set_aside += 1;
        let retired = s.w.store.lock().unwrap().retired().unwrap();
        assert!(
            retired.iter().any(|r| r.bucket == bucket),
            "k {k}: the set-aside runtime's bucket {bucket} is not retired"
        );
    }
    assert!(set_aside > 0, "no cut came after the set-aside");
}

/// HIGH-12.1 on a reused bucket, Fly failing to list the dead runtime's Machines: no
/// confirmation that none runs, so nothing is set aside and nothing starts on the old
/// bucket; the run refuses, naming the retry.
#[tokio::test]
async fn a_dead_runtime_on_a_reused_bucket_is_not_set_aside_unconfirmed() {
    let (s, dead) = cut_then_new_dies(&opts(), |s, j| j.stage == 5 && held(s)).await;
    s.w.clock.advance(11 * support::SEC);
    s.fly
        .fail_next(&format!("GET /v1/apps/{dead}/machines$"), 500);
    let e = run(&s, opts()).await.unwrap_err();
    assert!(e.to_string().contains("did not confirm"), "{e}");
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.data["app"], dead.as_str(), "not set aside");
}

/// HIGH-12.1 on a reused bucket: a 404 on the dead runtime's Machines (the app this
/// run made is gone) confirms none runs: it is set aside and the run goes on.
#[tokio::test]
async fn a_dead_runtime_on_a_reused_bucket_whose_app_is_gone_is_set_aside() {
    let (s, dead) = cut_then_new_dies(&opts(), |s, j| j.stage == 5 && held(s)).await;
    s.w.clock.advance(11 * support::SEC);
    s.fly
        .fail_next(&format!("GET /v1/apps/{dead}/machines$"), 404);
    let out = run(&s, opts()).await.unwrap_or_else(|e| panic!("{e}"));
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap();
    assert!(
        j.is_none_or(|j| j.data["app"] != dead.as_str()),
        "set aside: {out}"
    );
}

/// A6-R1: a fast failover checks the new runtime's version before it rotates the repo
/// key: an older one (or one naming none) is refused with nothing signed or sent to the
/// directory, and the vault's repo key unchanged.
#[tokio::test]
async fn fast_failover_refuses_an_old_new_runtime_before_rotating() {
    for v in [Some("0.2.0"), None] {
        let s = Stack::provisioned().await;
        let old = s.deployment().unwrap();
        let old_key = s.w.vault.public_keys().repo;
        let ops = s.w.plc.ops(&s.w.did).len();
        s.fly.kill(&old.app);
        s.fly.state.lock().unwrap().boot_version = Some(v.map(str::to_string));
        let e = run(&s, fast()).await.unwrap_err().to_string();
        assert!(e.contains("older than this device needs"), "{v:?}: {e}");
        assert_eq!(s.w.plc.ops(&s.w.did).len(), ops, "{v:?}: nothing sent");
        assert_eq!(s.w.vault.public_keys().repo, old_key, "{v:?}: not rotated");
        assert_eq!(s.deployment().unwrap().app, old.app, "{v:?}: not switched");
    }
}

/// A6-R1: a runtime that reports an older version once the rotation is done (replaced
/// under a cut-off run) is refused before the device sends it a signed request.
#[tokio::test]
async fn fast_failover_rechecks_the_new_runtime_after_rotating() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let (state, old_app) = (s.fly.state.clone(), old.app.clone());
    *s.switch.on_op_ctx.lock().unwrap() = Some(Box::new(move || {
        let st = state.lock().unwrap();
        for (app, a) in &st.apps {
            if *app == old_app {
                continue;
            }
            for rt in a.machines.iter().filter_map(|m| m.runtime.as_ref()) {
                rt.report_version(Some("0.2.0"));
                // Reached only if the version is not checked first.
                rt.fail_next("/control/v1/refresh-identity", 1);
            }
        }
    }));
    let e = run(&s, fast()).await.unwrap_err().to_string();
    assert!(e.contains("older than this device needs"), "{e}");
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.data["rotated"], json!(true), "{}", j.data);
    assert_eq!(s.deployment().unwrap().app, old.app, "not switched");
}

/// A signed, unsent identity operation of `kind` in the store (a handle change's
/// operation; only the kind is read by the refusals).
async fn pending_identity(s: &Stack, kind: pdsswarm_device::store::IdentityKind) {
    use pdsswarm_device::store::{Journal, Stage};
    let w = &s.w;
    let state = w.plc_client().state(&w.did).await.unwrap();
    let mut op = pdsswarm_core::plc::update_from(&state);
    op.also_known_as = vec!["at://bob.test".into()];
    let op = pdsswarm_core::plc::sign_op(op, &*w.vault.rotation_signer("t")).unwrap();
    let j = Journal {
        kind,
        did: Some(w.did.clone()),
        op: op.into(),
        stage: Stage::Signed,
        data: json!({"handle": "bob.test"}),
        plc: Some(w.plc_client().base().to_string()),
        confirmed: None,
    };
    w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_journal(&j))
        .unwrap();
}

/// A6-R4: every refusal of a pending identity operation names the command that owns
/// it: `identity.set_handle` (the identity engine's busy refusal), a deployment's start
/// gate, and `status`'s next step.
#[tokio::test]
async fn a_pending_identity_operation_is_refused_with_its_owning_command() {
    use pdsswarm_device::store::IdentityKind;
    let cases = [
        (IdentityKind::Endpoint, "`pdsswarm move-hostname"),
        (IdentityKind::Join, "`pdsswarm join`"),
        (IdentityKind::Create, "`pdsswarm create`"),
        (IdentityKind::Recover, "`pdsswarm recover`"),
        // Signed and unconfirmed: `identity confirm` finishes it (status), or `identity resume`.
        (IdentityKind::Handle, "`pdsswarm identity "),
    ];
    for (kind, owner) in cases {
        let s = Stack::provisioned().await;
        pending_identity(&s, kind).await;
        let busy = s
            .daemon()
            .handle(
                "identity.set_handle".into(),
                json!({"handle": "carol.example.com"}),
            )
            .await
            .unwrap_err();
        let gate = run(&s, opts()).await.unwrap_err().to_string();
        let st = s.daemon().status().await.unwrap();
        let next = st["identity_pending"]["next"].as_str().unwrap().to_string();
        for (what, e) in [("busy", busy), ("gate", gate), ("status", next)] {
            assert!(e.contains(owner), "{kind:?} {what}: {e}");
            // Named in words, not as the Rust variant (A6-R2-4).
            assert!(!e.contains(&format!("{kind:?}")), "{kind:?} {what}: {e}");
            if kind != IdentityKind::Handle {
                assert!(
                    !e.contains("identity confirm") && !e.contains("identity resume"),
                    "{kind:?} {what}: {e}"
                );
            }
        }
    }
}

/// A6-R4: a failover meeting a pending identity operation it cannot finish names that
/// operation's command, not `--failover`: asked to change path (replan), and escalated
/// to the rotation.
#[tokio::test]
async fn failover_names_the_command_that_owns_the_pending_operation() {
    use pdsswarm_device::store::IdentityKind;
    // Replan: a graceful run stopped at its Machines delete, then `--from-device`.
    let s = Stack::provisioned().await;
    s.fly.fail_next("DELETE /v1/apps/*/machines/*", 500);
    run(&s, opts()).await.unwrap_err();
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.data["path"], "graceful", "{}", j.data);
    assert!(j.stage <= 4, "{}", j.stage);
    pending_identity(&s, IdentityKind::Handle).await;
    let e = run(&s, from_device()).await.unwrap_err().to_string();
    assert!(e.contains("`pdsswarm identity resume`"), "{e}");
    assert!(!e.contains(failover::ESCALATE_COMMAND), "{e}");

    // The rotation: a waiting from-device run escalated.
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    run(&s, from_device()).await.unwrap();
    assert!(journal_waiting(&s));
    pending_identity(&s, IdentityKind::Join).await;
    let e = run(&s, fast()).await.unwrap_err().to_string();
    assert!(e.contains("`pdsswarm join`"), "{e}");
    assert!(!e.contains("identity resume"), "{e}");
}

/// A6-R2-2: an unattended resume stopped at stage 4 for a command (an unsigned fast
/// rotation, a from-device rebuild whose device list needs signing) stops the same way
/// again with the new runtime unreachable: the version check comes after those stops,
/// and the journal keeps naming the command.
#[tokio::test]
async fn unattended_stops_survive_an_unreachable_new_runtime() {
    let needs = |s: &Stack| {
        s.w.store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .unwrap()
            .data["needs"]
            .clone()
    };
    let new_app = |s: &Stack| {
        let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
        j.data["app"].as_str().unwrap().to_string()
    };

    // Fast, not rotated.
    let s = Stack::provisioned().await;
    s.fly.kill(&s.deployment().unwrap().app);
    assert!(
        failover::run(&s.deployer(), &NoCtx(s.switch.clone()), fast())
            .await
            .is_err()
    );
    s.w.dev.hw.forbid_presence(true);
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out["needs"], failover::ESCALATE_COMMAND, "{out}");
    s.fly.cut(&new_app(&s));
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out["needs"], failover::ESCALATE_COMMAND, "{out}");
    assert_eq!(needs(&s), json!(failover::ESCALATE_COMMAND));
    s.w.dev.hw.forbid_presence(false);

    // From the device, the device list to sign.
    let s = Stack::provisioned().await;
    s.fly.kill(&s.deployment().unwrap().app);
    s.fly.fail_next("POST /v1/apps/*/machines$", 500);
    assert!(run(&s, from_device()).await.is_err());
    rusqlite::Connection::open(s.w.dev.dir.path().join("state").join("state.sqlite"))
        .unwrap()
        .execute("DELETE FROM kv WHERE key = 'device_list'", [])
        .unwrap();
    s.w.dev.hw.forbid_presence(true);
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out["needs"], failover::RESUME_COMMAND, "{out}");
    s.fly.cut(&new_app(&s));
    let out = failover::resume(&s.deployer(), &*s.switch)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out["needs"], failover::RESUME_COMMAND, "{out}");
    assert_eq!(needs(&s), json!(failover::RESUME_COMMAND));
    s.w.dev.hw.forbid_presence(false);
}

/// A run cut off after the store took the new runtime but before the switch finished:
/// run again, it only switches to that runtime (`attached_to_new`). It neither attaches
/// it a second time nor sets it aside as hydrated by a cut-off run and starts another.
#[tokio::test]
async fn a_run_cut_at_the_switch_finishes_on_the_runtime_it_attached() {
    for (path, o, kill) in [("graceful", opts(), false), ("fast", fast(), true)] {
        let s = Stack::provisioned().await;
        let old = s.deployment().unwrap();
        if kill {
            s.fly.kill(&old.app);
        }
        s.switch.fail.store(1, Ordering::SeqCst);
        assert!(run(&s, o.clone()).await.is_err(), "{path}");
        let attached = s.deployment().unwrap();
        assert_ne!(
            attached.app, old.app,
            "{path}: the store follows the new app"
        );
        let out = run(&s, o).await.unwrap();
        assert_eq!(out["done"], true, "{path}: {out}");
        assert_eq!(s.deployment().unwrap().app, attached.app, "{path}: {out}");
        assert!(
            !out.to_string().contains("set aside"),
            "{path}: nothing set aside: {out}"
        );
    }
}

/// Decision 8 (2026-12-28): I7 exempts the destroy of the first app's Machines only
/// where a waiting failover reuses its bucket (stage 2, the old app its own and that
/// app): any other destroy of a leased runtime is caught, a graceful one included
/// (its old runtime was released first, B2-P6).
#[tokio::test]
async fn i7_exempts_only_a_reusing_failovers_destroy() {
    use pdsswarm_device::store::{DeployJournal, DeployKind};
    let failover = |path: &str, stage: u8, old_app: &str| {
        Some(DeployJournal {
            kind: DeployKind::Failover,
            stage,
            data: json!({"path": path, "old_app": old_app, "old_app_ours": true}),
            waiting: false,
        })
    };
    let drill = |_: &str| {
        Some(DeployJournal {
            kind: DeployKind::Drill,
            stage: 2,
            data: json!({}),
            waiting: false,
        })
    };
    type Case = (
        &'static str,
        Box<dyn Fn(&str) -> Option<DeployJournal>>,
        bool,
    );
    let cases: Vec<Case> = vec![
        ("no journal", Box::new(|_: &str| None), false),
        (
            "a waiting failover at stage 2",
            Box::new(move |a: &str| failover("waiting", 2, a)),
            true,
        ),
        (
            "the same at stage 4",
            Box::new(move |a: &str| failover("waiting", 4, a)),
            false,
        ),
        (
            "naming another old app",
            Box::new(move |_: &str| failover("waiting", 2, "pds-someone-else")),
            false,
        ),
        (
            "a graceful failover at stage 2",
            Box::new(move |a: &str| failover("graceful", 2, a)),
            false,
        ),
        (
            "a fast failover at stage 2",
            Box::new(move |a: &str| failover("fast", 2, a)),
            false,
        ),
        ("a drill", Box::new(drill), false),
    ];
    for (what, journal, exempt) in cases {
        let s = Stack::provisioned().await;
        let first = s.deployment().unwrap().app;
        if let Some(j) = journal(&first) {
            s.w.store
                .lock()
                .unwrap()
                .transaction(|tx| tx.set_deploy_journal(&j))
                .unwrap();
        }
        s.providers()
            .compute
            .destroy_machines(&first)
            .await
            .unwrap();
        let caught = support::invariants::leased_set_asides(&s);
        assert_eq!(caught.is_empty(), exempt, "{what}: {caught:?}");
        s.w.store
            .lock()
            .unwrap()
            .transaction(|tx| tx.clear_deploy_journal())
            .unwrap();
    }
}

/// B2-R3: I7's exemption follows the journal's `old_app`, not the first app: a second
/// waiting failover destroys the second app's Machines at its stage 2, as the first
/// one did the first app's.
#[tokio::test]
async fn i7_exempts_a_second_waiting_failovers_destroy() {
    let s = Stack::provisioned().await;
    let app1 = s.deployment().unwrap().app;
    s.fly.kill(&app1);
    let out = run(&s, opts()).await.unwrap();
    assert_eq!(out["path"], "waiting", "{out}");
    let app2 = s.deployment().unwrap().app;
    assert_ne!(app2, app1);
    s.fly.kill(&app2);
    let out = run(&s, opts()).await.unwrap();
    assert_eq!(out["path"], "waiting", "{out}");
    assert_ne!(s.deployment().unwrap().app, app2);
    no_leased_destroys(&s);
}

/// B2-P1: only a stale list is fine at the adopt. A list the new runtime refuses for
/// anything else (here, signed by no rotation key) fails the failover before the
/// deployment is switched.
#[tokio::test]
async fn a_device_list_the_runtime_refuses_fails_the_adopt() {
    use pdsswarm_core::crypto::{KeyAlg, SigningKey};
    use pdsswarm_core::devices::DeviceList;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let forged = {
        let st = s.w.store.lock().unwrap();
        let mut body = st.device_list().unwrap().unwrap().body;
        body.version += 1;
        let stranger = SigningKey::generate(KeyAlg::P256, &mut rand_core::OsRng);
        body.issuer = stranger.public().to_did_key();
        DeviceList::sign(body, &stranger).unwrap()
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_device_list(&forged))
        .unwrap();

    let e = run(&s, opts()).await.unwrap_err();
    assert!(e.to_string().contains("InvalidDeviceList"), "{e}");
    assert_eq!(s.deployment().unwrap().app, old.app, "not switched");
}

/// The regions the new Machines were asked for.
fn machine_regions(s: &Stack) -> Vec<String> {
    s.fly
        .calls()
        .iter()
        .filter(|c| c.method == "POST" && c.path.ends_with("/machines"))
        .map(|c| c.json()["region"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// B1-R1. A `--region` no Machine can start in is refused before the failover
/// journals: nothing is made, held or destroyed.
#[tokio::test]
async fn a_closed_region_asked_for_is_refused_before_anything() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    s.fly.state.lock().unwrap().deprecated.insert("lhr".into());
    let before = s.fly.calls().len();
    let e = run(
        &s,
        FailoverOpts {
            region: Some("lhr".into()),
            ..from_device()
        },
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("lhr is deprecated"), "{e}");
    let st = s.w.store.lock().unwrap();
    assert!(st.deploy_journal().unwrap().is_none(), "nothing journalled");
    assert!(st.grants_held().unwrap().is_none(), "no grant held");
    drop(st);
    let writes: Vec<_> = s.fly.calls()[before..]
        .iter()
        .filter(|c| c.method != "GET")
        .map(|c| format!("{} {}", c.method, c.path))
        .collect();
    assert!(writes.is_empty(), "{writes:?}");
    assert_eq!(s.fly.apps(), vec![old.app.clone()]);
    assert_eq!(s.tigris.buckets(), vec![old.bucket.clone()]);
    assert_eq!(s.deployment().unwrap(), old);
}

/// B1-R1. With no region asked for, the failover starts where the old deployment ran;
/// a region closed since falls back to the nearest open region of its geo, settled
/// and journalled before anything is made.
#[tokio::test]
async fn a_failover_leaves_a_region_closed_since_for_its_geos_nearest() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    assert_eq!(old.region, "iad");
    s.fly.state.lock().unwrap().deprecated.insert("iad".into());
    let out = run(&s, opts()).await.unwrap();
    assert_eq!(
        (&out["path"], &out["done"]),
        (&json!("graceful"), &json!(true)),
        "{out}"
    );
    assert_eq!(machine_regions(&s), ["iad", "ewr"]);
    assert_eq!(s.deployment().unwrap().region, "ewr");
}

/// A failover (its old runtime dead) cut off once its app is made, before its
/// Machine started.
async fn stopped_before_the_machine() -> Stack {
    let (s, _) = cut_at(&opts(), |_, j| {
        j.stage >= 1 && j.stage < 3 && j.data.get("machine").is_none()
    })
    .await;
    s
}

/// B1-R1-3. A failover journalled before regions were settled, with `"region": null`
/// (no `--region`, no deployment), resumes in the configured region, as it did.
#[tokio::test]
async fn a_legacy_failover_with_no_region_resumes_in_the_configured_one() {
    let s = stopped_before_the_machine().await;
    {
        let mut st = s.w.store.lock().unwrap();
        let mut j = st.deploy_journal().unwrap().unwrap();
        let m = j.data.as_object_mut().unwrap();
        m.remove("start_region");
        m.insert("region".into(), json!(null));
        st.transaction(|tx| tx.set_deploy_journal(&j)).unwrap();
    }
    let mut d = s.deployer();
    d.region = Some("ewr".into());
    failover::run(&d, &*s.switch, opts()).await.unwrap();
    assert_eq!(machine_regions(&s).last().unwrap(), "ewr");
}

/// B1-R1-2. `--region` on a failover resumed before its Machine started is settled,
/// checked and journalled: the Machine starts there.
#[tokio::test]
async fn a_region_asked_on_resume_is_where_the_machine_starts() {
    let s = stopped_before_the_machine().await;
    let region = |r: &str| FailoverOpts {
        region: Some(r.into()),
        ..opts()
    };
    s.fly.state.lock().unwrap().deprecated.insert("ord".into());
    let e = run(&s, region("ord")).await.unwrap_err();
    assert!(e.to_string().contains("ord is deprecated"), "{e}");
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(j.data["start_region"], json!("iad"), "unchanged: {j:?}");
    let out = run(&s, region("lhr")).await.unwrap();
    assert_eq!(out["done"], json!(true), "{out}");
    assert_eq!(machine_regions(&s).last().unwrap(), "lhr");
    assert_eq!(s.deployment().unwrap().region, "lhr");
}

/// B1-R1-2. Once its Machine started, a failover's region is where it runs: another
/// one asked for is refused, not silently dropped; the same one is no change.
#[tokio::test]
async fn a_region_asked_after_the_machine_started_is_refused() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let out = run(&s, from_device()).await.unwrap();
    assert_eq!(out["done"], json!(false), "{out}");
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert!(j.data.get("machine").is_some(), "{j:?}");
    let e = run(
        &s,
        FailoverOpts {
            region: Some("lhr".into()),
            ..from_device()
        },
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("already"), "{e}");
    run(
        &s,
        FailoverOpts {
            region: Some("iad".into()),
            ..from_device()
        },
    )
    .await
    .unwrap();
}

/// B1-R3-1. A `--region` whose Machine fell back to another region of its geo (no
/// capacity) is still the run's own: the same command run again goes on, rather than
/// being refused for naming the region it asked for.
#[tokio::test]
async fn the_same_region_asked_again_after_a_capacity_fallback_goes_on() {
    let s = Stack::provisioned().await;
    s.fly.kill(&s.deployment().unwrap().app);
    s.fly.capacity_error("iad");
    let iad = || FailoverOpts {
        region: Some("iad".into()),
        ..from_device()
    };
    let out = run(&s, iad()).await.unwrap();
    assert_eq!(out["done"], json!(false), "{out}");
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(
        (&j.data["start_region"], &j.data["region"]),
        (&json!("iad"), &json!("ewr")),
        "{j:?}"
    );
    wait_out_lease(&s);
    let out = run(&s, iad()).await.unwrap();
    assert_eq!(out["done"], json!(true), "{out}");
    assert_eq!(s.deployment().unwrap().region, "ewr");
}

fn the_journal(s: &Stack) -> pdsswarm_device::store::DeployJournal {
    s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap()
}

/// Fly's and Tigris's writes since `fly` and `tigris` calls.
fn writes_since(s: &Stack, fly: usize, tigris: usize) -> Vec<String> {
    let f = s.fly.calls()[fly..]
        .iter()
        .filter(|c| c.method != "GET")
        .map(|c| format!("fly {} {}", c.method, c.path))
        .collect::<Vec<_>>();
    let t = s.tigris.actions()[tigris..]
        .iter()
        .filter(|a| !a.starts_with("Get") && !a.starts_with("List") && !a.starts_with("Head"))
        .map(|a| format!("tigris {a}"))
        .collect::<Vec<_>>();
    [f, t].concat()
}

/// B1-R3-2. A `--region` that is refused refuses the whole command, before the path
/// changes or the escalation is journalled: a waiting failover asked `--failover
/// --region lhr` (its Machine runs in iad) is left exactly as it was, so a later
/// plain `pdsswarm failover` rotates nothing it was not asked to.
#[tokio::test]
async fn a_refused_region_leaves_a_waiting_failover_as_it_was() {
    let s = Stack::provisioned().await;
    s.fly.kill(&s.deployment().unwrap().app);
    let out = run(&s, from_device()).await.unwrap();
    assert_eq!(out["done"], json!(false), "{out}");
    let before = the_journal(&s);
    assert!(before.waiting, "{before:?}");
    let (f, t) = (s.fly.calls().len(), s.tigris.actions().len());
    let e = run(
        &s,
        FailoverOpts {
            fast: true,
            region: Some("lhr".into()),
            ..opts()
        },
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("already"), "{e}");
    assert_eq!(the_journal(&s), before);
    assert_eq!(writes_since(&s, f, t), Vec::<String>::new());
}

/// B1-R3-2. A closed `--region` on a replan that would destroy the Machine (a
/// reused-bucket path, its Machine started, not yet switched to, asked
/// `--from-device`) is refused before the replan: no Machine destroyed, no key
/// deleted, the journal byte-for-byte as it was.
#[tokio::test]
async fn a_closed_region_is_refused_before_a_replan_destroys_anything() {
    let (s, app) = cut_at(&opts(), |s, j| {
        j.stage == 4
            && j.data.get("machine").is_some()
            && s.deployment()
                .is_some_and(|d| Some(d.app.as_str()) != j.data["app"].as_str())
    })
    .await;
    let before = the_journal(&s);
    assert_ne!(before.data["path"], json!("from_device"), "{before:?}");
    s.fly.state.lock().unwrap().deprecated.insert("ord".into());
    let (f, t) = (s.fly.calls().len(), s.tigris.actions().len());
    let e = run(
        &s,
        FailoverOpts {
            region: Some("ord".into()),
            ..from_device()
        },
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("ord is deprecated"), "{e}");
    assert_eq!(the_journal(&s), before);
    assert_eq!(writes_since(&s, f, t), Vec::<String>::new());
    assert!(s.fly.apps().contains(&app));
}

/// B1-R3-2. The same replan with an open `--region`: the Machine it destroys is
/// replaced by one in the region asked for.
#[tokio::test]
async fn a_replan_onto_a_fresh_bucket_starts_where_the_region_asks() {
    let (s, _) = cut_at(&opts(), |s, j| {
        j.stage == 4
            && j.data.get("machine").is_some()
            && s.deployment()
                .is_some_and(|d| Some(d.app.as_str()) != j.data["app"].as_str())
    })
    .await;
    run(
        &s,
        FailoverOpts {
            region: Some("lhr".into()),
            ..from_device()
        },
    )
    .await
    .unwrap();
    assert_eq!(machine_regions(&s).last().unwrap(), "lhr");
    assert_eq!(the_journal(&s).data["start_region"], json!("lhr"));
}

/// B1-R3-3. A failover whose settled region closed before its Machine started says
/// how to go on: `pdsswarm failover --region`, not a configuration change that would
/// not apply to it.
#[tokio::test]
async fn a_failover_whose_region_closed_names_its_own_command() {
    let s = stopped_before_the_machine().await;
    assert_eq!(the_journal(&s).data["start_region"], json!("iad"));
    s.fly.state.lock().unwrap().deprecated.insert("iad".into());
    let e = run(&s, opts()).await.unwrap_err();
    assert!(e.to_string().contains("iad is deprecated"), "{e}");
    assert!(e.to_string().contains("pdsswarm failover --region"), "{e}");
    assert!(!e.to_string().contains("configure another region"), "{e}");
}

/// Mutants (B1 round 6): `--failover` on a journal of another path, not yet switched
/// to its new runtime, replans onto the fast path.
#[tokio::test]
async fn failover_flag_replans_an_unswitched_run_onto_the_fast_path() {
    let (s, _) = cut_at(&opts(), |s, j| {
        j.stage == 4
            && j.data.get("machine").is_some()
            && s.deployment()
                .is_some_and(|d| Some(d.app.as_str()) != j.data["app"].as_str())
    })
    .await;
    assert_ne!(the_journal(&s).data["path"], json!("fast"));
    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["path"], "fast", "{out}");
}

/// Mutants (B1 round 6): a run cut off at stage 4 after it switched to its new
/// runtime (the attach recorded, the stage not yet advanced) is past replanning: asked
/// for another path, it keeps its own and finishes on the runtime it switched to.
#[tokio::test]
async fn a_switched_run_at_stage_four_is_not_replanned() {
    let (s, app) = cut_at(&opts(), |s, j| {
        j.stage == 4
            && s.deployment()
                .is_some_and(|d| Some(d.app.as_str()) == j.data["app"].as_str())
    })
    .await;
    let path = the_journal(&s).data["path"].clone();
    assert_ne!(path, json!("from_device"));
    let out = run(&s, from_device()).await.unwrap();
    assert_eq!(out["path"], path, "{out}");
    assert_eq!(s.deployment().unwrap().app, app);
    assert!(s.fly.apps().contains(&app));
}

/// Mutants (B1 round 6): resumed on its own path, a run is not replanned: its journal
/// records no replan.
#[tokio::test]
async fn a_run_resumed_on_its_own_path_is_not_replanned() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let (d, ctx) = (s.deployer(), NoCtx(s.switch.clone()));
    assert!(failover::run(&d, &ctx, fast()).await.is_err());
    assert_eq!(the_journal(&s).stage, 4);
    assert!(failover::run(&d, &ctx, fast()).await.is_err());
    let j = the_journal(&s);
    assert_eq!(j.data["path"], json!("fast"), "{}", j.data);
    assert!(j.data.get("replanned_from").is_none(), "{}", j.data);
}

/// B1-R3-1. Once the Machine has started in the region it fell back to (no capacity
/// in the one asked for), asking for that region is accepted and changes nothing: the
/// region the run settled stays.
#[tokio::test]
async fn the_fallback_region_asked_once_started_changes_nothing() {
    let s = Stack::provisioned().await;
    s.fly.kill(&s.deployment().unwrap().app);
    s.fly.capacity_error("iad");
    let at = |r: &str| FailoverOpts {
        region: Some(r.into()),
        ..from_device()
    };
    let out = run(&s, at("iad")).await.unwrap();
    assert_eq!(out["done"], json!(false), "{out}");
    let out = run(&s, at("ewr")).await.unwrap();
    assert_eq!(out["done"], json!(false), "{out}");
    let j = the_journal(&s);
    assert_eq!(
        (&j.data["start_region"], &j.data["region"]),
        (&json!("iad"), &json!("ewr")),
        "{j:?}"
    );
}

/// Mutants (B1 round 7): a from-device run is on a fresh bucket already. Replanned
/// onto the fast path, with the old app ours, only its path changes: the bucket it
/// made stays and is the one the deployment uses.
#[tokio::test]
async fn a_from_device_run_replanned_onto_fast_keeps_its_bucket() {
    let (s, _) = cut_at(&from_device(), |s, j| {
        j.stage <= 4
            && j.data.get("bucket").is_some()
            && s.deployment()
                .is_some_and(|d| Some(d.app.as_str()) != j.data["app"].as_str())
    })
    .await;
    let j = the_journal(&s);
    assert_eq!(j.data["path"], json!("from_device"), "{j:?}");
    assert_eq!(j.data["old_app_ours"], json!(true), "{j:?}");
    let bucket = j.data["bucket"].as_str().unwrap().to_string();
    let out = run(&s, fast()).await.unwrap();
    assert_eq!(out["path"], "fast", "{out}");
    assert_eq!(s.deployment().unwrap().bucket, bucket);
}

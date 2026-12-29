//! Repo-key rotation: the identity side of fast failover (plan 4a, Task 6).

mod support;

use std::sync::{Arc, Mutex};

use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::car::read_car;
use pdsswarm_core::clock::Clock;
use pdsswarm_core::crypto::{KeyAlg, PublicKey, SigningKey};
use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_core::plc::{sign_op, update_from};
use pdsswarm_core::repo::{verify_commit, Repo};
use pdsswarm_core::Cid;
use pdsswarm_device::attach::{attach, rebuild, DidInfo};
use pdsswarm_device::client::RuntimeClient;
use pdsswarm_device::daemon::{Config, Daemon, Intervals, FREE_RETRIES, RETRY_EVERY};
use pdsswarm_device::identity::{self, Ctx, IdentityError};
use pdsswarm_device::lease_driver::{LeaseDriver, Tick, WriteOutcome};
use pdsswarm_device::plc::{Gate, PlcClient};
use pdsswarm_device::replica::{Replica, FOREIGN_KEY_HALT, IDENTITY_UNREADABLE_HALT};
use pdsswarm_device::store::{Stage, Store};
use pdsswarm_device::tty::{ScriptedTty, Tty};
use pdsswarm_device::vault::Vault;
use pdsswarm_runtime::testkit::{self, TestRuntime};
use serde_json::json;
use support::identity::{World, HANDLE};
use support::invariants::{at_rest, grants_next_tick, RecordingTty, RestView};
use support::sweep::{text, Sweep};
use support::*;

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

/// A lease driver and follower over `w`'s store for the runtime behind `client`, as
/// the daemon makes them; the follower checks `#identity` in the mock directory.
fn driver_for(w: &World, client: Arc<RuntimeClient>) -> Arc<LeaseDriver> {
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
    Arc::new(
        LeaseDriver::new(
            w.vault.clone(),
            w.store.clone(),
            client,
            replica,
            w.clock.clone(),
            LeaseConfig::default(),
            DEVICE_ID,
            info(w).rotation_keys,
        )
        .unwrap(),
    )
}

/// A DID this device made, attached to a runtime that resolves it from the mock
/// directory, and leased.
struct Rig {
    w: World,
    rt: TestRuntime,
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
        let driver = driver_for(&w, w.client(&rt));
        assert!(matches!(driver.tick().await.unwrap(), Tick::Renewed { .. }));
        Rig { w, rt, driver }
    }

    fn ctx(&self) -> Ctx {
        let mut c = self.w.ctx(Some(self.driver.client().clone()));
        c.lease = Some(self.driver.clone());
        c
    }

    /// A new process: the vault and the store read again from disk, a new driver.
    fn restart(&mut self) {
        let client = self.driver.client().clone();
        self.w.vault = Arc::new(
            Vault::open(
                &self.w.dev.dir.path().join("vault"),
                self.w.dev.secrets.clone(),
                self.w.dev.hw.clone(),
            )
            .unwrap(),
        );
        self.w.store = Arc::new(Mutex::new(
            Store::open(&self.w.dev.dir.path().join("state")).unwrap(),
        ));
        self.driver = driver_for(&self.w, client);
    }

    fn head(&self) -> (Cid, pdsswarm_core::tid::Tid) {
        self.w
            .store
            .lock()
            .unwrap()
            .replica_head()
            .unwrap()
            .unwrap()
    }

    fn halt(&self) -> Option<String> {
        self.w.store.lock().unwrap().halt().unwrap()
    }

    fn plc_atproto_key(&self) -> String {
        self.w.plc.get(&self.w.did).unwrap().atproto_key
    }
}

/// The repo `client`'s runtime serves, from `getRepo`.
async fn runtime_repo(client: &RuntimeClient) -> (MemoryBlockStore, Repo) {
    let car = client.get_repo(None).await.unwrap();
    let (roots, blocks) = read_car(&car).unwrap();
    let mut store = MemoryBlockStore::new();
    store.put_many(blocks).unwrap();
    let repo = Repo::load(&store, roots[0]).unwrap();
    (store, repo)
}

/// The runtime serves a head signed with `key`, and holds a granted lease.
async fn serves_under(client: &RuntimeClient, key: &str) {
    let (store, repo) = runtime_repo(client).await;
    verify_commit(&store, &repo.head, &PublicKey::from_did_key(key).unwrap())
        .expect("the runtime's head verifies under the key");
    assert!(!client.identity().await.unwrap().needs_lease);
}

#[tokio::test]
async fn rotate_with_reachable_runtime() {
    let r = Rig::new().await;
    let old = r.w.vault.public_keys().repo;
    // A post before the rotation, followed.
    let f = Following::start(r.driver.replica().clone());
    let out = r.driver.write(vec![post("before")]).await.unwrap();
    let WriteOutcome::Written(h) = out else {
        panic!("{out:?}")
    };
    until("the follower has the post", || r.head().0 == h.commit).await;
    f.stop().await;
    let epoch = r.client_epoch().await;

    // Stop the rotation after the runtime released and the op was sent, before the
    // journal records it: fault points 0-1 journal, 2-3 the hold, 4-5 the release
    // asked for, 6-7 the release, 8-9 the release journalled, 10 the move to Submitted.
    r.w.store.lock().unwrap().fail_after(10);
    assert!(identity::rotate_repo_key(&r.ctx(), false).await.is_err());
    r.w.store.lock().unwrap().clear_faults();
    assert_eq!(r.w.journal().unwrap().stage, Stage::Signed);
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_some());
    // Ticks grant nothing meanwhile, the old key least of all.
    for _ in 0..3 {
        r.w.clock.advance(30 * SEC);
        assert!(matches!(
            r.driver.tick().await.unwrap(),
            Tick::GrantsHeld(_)
        ));
    }
    let id = r.driver.client().identity().await.unwrap();
    assert!(id.needs_lease, "released, and not granted again");
    assert_eq!(id.holder_epoch, Some(epoch));

    let f = Following::start(r.driver.replica().clone());
    let done = identity::resume(&r.ctx()).await.unwrap().unwrap();
    assert!(done.warnings.is_empty(), "{:?}", done.warnings);
    let new = r.w.vault.public_keys().repo;
    assert_ne!(new, old);
    assert_eq!(r.plc_atproto_key(), new);
    assert_eq!(r.w.identity().unwrap().atproto_key, new);
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 2, "one rotation op");
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_none());
    serves_under(r.driver.client(), &new).await;

    // App writes after it: signed by the runtime with the new key, and followed.
    r.w.clock.advance(SEC);
    let out = r.driver.write(vec![post("after")]).await.unwrap();
    let WriteOutcome::Written(h) = out else {
        panic!("{out:?}")
    };
    until("the follower has the new-key post", || {
        r.head().0 == h.commit
    })
    .await;
    assert_eq!(r.halt(), None);
    serves_under(r.driver.client(), &new).await;
    drop(f);
}

impl Rig {
    async fn client_epoch(&self) -> u64 {
        self.driver
            .client()
            .identity()
            .await
            .unwrap()
            .holder_epoch
            .unwrap()
    }
}

#[tokio::test]
async fn fast_failover_leases_new_runtime_at_once() {
    let r = Rig::new().await;
    let h = r.head();
    let old = r.w.vault.public_keys().repo;
    // Cut off; the old runtime still holds its lease and signs with the old key.
    r.rt.cut();
    let direct = Arc::new(RuntimeClient::new(
        &r.rt.direct_url(),
        &r.rt.hostname,
        &r.w.did,
        DEVICE_ID,
        r.w.vault.control_signer().into(),
        r.w.clock.clone() as Arc<dyn Clock>,
    ));
    direct.write(&[post("while-cut")], None).await.unwrap();

    let done = identity::rotate_repo_key(&r.ctx(), true).await.unwrap();
    // Unreachable is expected here, not a failure worth a warning.
    assert!(
        !done.warnings.iter().any(|w| w.contains("did not re-read")),
        "{:?}",
        done.warnings
    );
    let new = r.w.vault.public_keys().repo;
    assert_ne!(new, old);
    assert_eq!(r.plc_atproto_key(), new);

    // Rebuild onto a new runtime: leased at the first tick, with no wait.
    let rt2 = r.w.runtime().await;
    let c2 = r.w.client(&rt2);
    rebuild(
        &r.w.vault,
        &r.w.store,
        &c2,
        &info(&r.w),
        DEVICE_ID,
        &*r.w.clock,
        LeaseConfig::default(),
    )
    .await
    .unwrap();
    let d2 = driver_for(&r.w, c2.clone());
    let t = d2.tick().await.unwrap();
    assert!(matches!(t, Tick::HandedBack { .. }), "{t:?}");
    serves_under(&c2, &new).await;
    let out = d2.write(vec![post("on-new")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Written(_)), "{out:?}");

    // The old runtime, healed, re-reads PLC: its key slot is empty.
    r.rt.heal();
    r.w.clock.advance(11 * SEC);
    direct.refresh_identity().await.unwrap();
    assert!(direct.identity().await.unwrap().needs_lease);

    // Its commit signed with the old key halts a follower that verifies under the new.
    let dir = tempfile::tempdir().unwrap();
    let mut s2 = Store::open(dir.path()).unwrap();
    {
        let s = r.w.store.lock().unwrap();
        let repo = Repo::load(&*s, h.0).unwrap();
        let (_, blocks) = read_car(&repo.export_car(&*s).unwrap()).unwrap();
        s2.transaction(|tx| {
            tx.put_many(blocks)?;
            tx.set_replica_head(&h.0, &h.1)?;
            tx.set_snapshot_rev(&h.1)
        })
        .unwrap();
    }
    let s2 = Arc::new(Mutex::new(s2));
    let follower = Arc::new(Replica::new(
        s2.clone(),
        direct,
        PublicKey::from_did_key(&new).unwrap(),
        r.w.clock.clone(),
    ));
    Following::start(follower).ended().await;
    let halt = s2.lock().unwrap().halt().unwrap().unwrap();
    assert!(halt.contains("signature"), "{halt}");
}

#[tokio::test]
async fn rotation_with_provisional_commits_keeps_them() {
    let r = Rig::new().await;
    // Cut off, the runtime's lease runs out, and the device signs two posts.
    let expires = r.driver.status().await.unwrap().expires.unwrap();
    r.rt.cut();
    let now = r.w.clock.now_micros();
    r.w.clock.advance(expires + 60 * SEC - now);
    for k in ["p1", "p2"] {
        r.w.clock.advance(SEC);
        let out = r.driver.write(vec![post(k)]).await.unwrap();
        assert!(matches!(out, WriteOutcome::Provisional { .. }), "{out:?}");
    }

    // Cut off: only a failover rotates (decided 2026-12-22, D3).
    identity::rotate_repo_key(&r.ctx(), true).await.unwrap();
    let head = r.head().0;
    let new = PublicKey::from_did_key(&r.w.vault.public_keys().repo).unwrap();
    {
        let s = r.w.store.lock().unwrap();
        let (commits, _) = s.provisional().unwrap();
        assert_eq!(commits.len(), 2, "both kept");
        let p = s.provisional_head().unwrap().unwrap();
        let top = verify_commit(&*s, &p, &new).expect("rebased with the new key");
        let mid = verify_commit(&*s, &top.prev.unwrap(), &new).unwrap();
        assert_eq!(mid.prev, Some(head), "on the re-signed head");
        verify_commit(&*s, &head, &new).expect("the head is re-signed");
    }

    // Rebuilt elsewhere: the posts are pushed under the new key, and it is leased.
    let rt2 = r.w.runtime().await;
    let c2 = r.w.client(&rt2);
    rebuild(
        &r.w.vault,
        &r.w.store,
        &c2,
        &info(&r.w),
        DEVICE_ID,
        &*r.w.clock,
        LeaseConfig::default(),
    )
    .await
    .unwrap();
    let d2 = driver_for(&r.w, c2.clone());
    let t = d2.tick().await.unwrap();
    assert!(matches!(t, Tick::HandedBack { .. }), "{t:?}");
    let (store, repo) = runtime_repo(&c2).await;
    for k in ["p1", "p2"] {
        assert!(repo
            .mst
            .get(&store, &format!("{POST}/{k}"))
            .unwrap()
            .is_some());
    }
    serves_under(&c2, &new.to_did_key()).await;
}

/// Crash after every store write and commit of a rotation, and inside the vault's
/// promotion: each run resumes in a new process to one confirmed op, a vault that
/// opens with the new key, and a runtime leased under it.
#[tokio::test]
async fn rotation_crash_points_resume() {
    let mut n = 0;
    loop {
        let mut r = Rig::new().await;
        r.w.store.lock().unwrap().fail_after(n);
        let first = identity::rotate_repo_key(&r.ctx(), false).await;
        let fired = !r.w.store.lock().unwrap().faults_pending();
        r.w.store.lock().unwrap().clear_faults();
        if first.is_ok() && !fired {
            break; // past the last fault point
        }
        finish_after_crash(&mut r).await;
        n += 1;
        assert!(n < 200, "the rotation never ran past every fault point");
    }
    assert!(n > 10, "only {n} fault points");

    // Inside the promotion: the secret store holds the new key, vault.json not yet.
    let mut r = Rig::new().await;
    r.w.vault.fail_next_promote();
    assert!(identity::rotate_repo_key(&r.ctx(), false).await.is_err());
    assert!(matches!(r.w.journal().unwrap().stage, Stage::Applying(0)));
    finish_after_crash(&mut r).await;
}

/// Restart (as often as it takes) and resume; then the end state of one rotation.
async fn finish_after_crash(r: &mut Rig) {
    let old = r.w.vault.public_keys().repo;
    let genesis_key = r.w.plc.ops(&r.w.did)[0]
        .op
        .operation()
        .unwrap()
        .op
        .verification_methods["atproto"]
        .clone();
    let mut tries = 0;
    loop {
        tries += 1;
        assert!(tries < 5, "resume does not finish");
        r.restart();
        r.w.clock.advance(11 * SEC);
        let ctx = r.ctx();
        match identity::resume(&ctx).await {
            Ok(Some(_)) => break,
            Ok(None) if r.w.plc.ops(&r.w.did).len() == 1 => {
                // The crash came before the journal: start again.
                if identity::rotate_repo_key(&ctx, false).await.is_ok() {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => eprintln!("resume: {e}"),
        }
    }
    r.restart();
    let new = r.w.vault.public_keys().repo;
    assert_ne!(new, genesis_key, "promoted (was {old})");
    assert_eq!(r.plc_atproto_key(), new);
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 2, "exactly one rotation op");
    assert!(r.w.journal().is_none());
    // The lease under the new key: a tick finishes any hand-back a crash cut short.
    let mut t = r.driver.tick().await.unwrap();
    for _ in 0..3 {
        if matches!(
            t,
            Tick::Held | Tick::HandedBack { .. } | Tick::Renewed { .. }
        ) {
            break;
        }
        r.w.clock.advance(SEC);
        t = r.driver.tick().await.unwrap();
    }
    assert!(
        matches!(
            t,
            Tick::Held | Tick::HandedBack { .. } | Tick::Renewed { .. }
        ),
        "{t:?}"
    );
    serves_under(r.driver.client(), &new).await;
}

#[tokio::test]
async fn cancelled_touch_id_leaves_runtime_serving() {
    let r = Rig::new().await;
    let old = r.w.vault.public_keys().repo;
    r.w.dev.hw.cancel_presence(true);
    assert!(identity::rotate_repo_key(&r.ctx(), false).await.is_err());
    r.w.dev.hw.cancel_presence(false);
    assert!(r.w.journal().is_none());
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_none());
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 1);
    assert_eq!(r.w.vault.public_keys().repo, old);
    // The runtime was never released: it signs, and stays leased.
    let out = r.driver.write(vec![post("still")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Written(_)), "{out:?}");
    assert_eq!(r.driver.tick().await.unwrap(), Tick::Held);
    serves_under(r.driver.client(), &old).await;
}

#[tokio::test]
async fn foreign_key_change_halts_replica() {
    let r = Rig::new().await;
    let f = Following::start(r.driver.replica().clone());
    // The recovery key (another key holder) points the DID at a key no vault here holds.
    let state = r.w.plc_client().state(&r.w.did).await.unwrap();
    let mut op = update_from(&state);
    let foreign = SigningKey::from_bytes(KeyAlg::K256, &[42u8; 32]).unwrap();
    op.verification_methods
        .insert("atproto".into(), foreign.public().to_did_key());
    let signed = sign_op(op, &r.w.recovery_key).unwrap();
    r.w.plc_client().submit(&r.w.did, &signed).await.unwrap();
    r.w.clock.advance(11 * SEC);
    r.driver.client().refresh_identity().await.unwrap();
    until("the follower halts", || r.halt().is_some()).await;
    let halt = r.halt().unwrap();
    assert!(halt.starts_with(FOREIGN_KEY_HALT), "{halt}");
    f.ended().await;
}

/// A follower that checks `#identity` against the directory behind `plc` (a [`Fake`]
/// in front of the rig's).
fn checking_follower(r: &Rig, plc: &Fake) -> Following {
    let replica = Arc::new(
        Replica::new(
            r.w.store.clone(),
            r.driver.client().clone(),
            r.w.vault.repo_signer().public(),
            r.w.clock.clone(),
        )
        .with_directory(
            PlcClient::new(plc.url.parse().unwrap(), Gate::ReadOnly).unwrap(),
            r.w.vault.clone(),
        ),
    );
    Following::start(replica)
}

/// Another key holder (the recovery key) sets a foreign atproto key, and the runtime
/// announces it with `#identity`.
async fn foreign_key_change(r: &Rig) {
    let state = r.w.plc_client().state(&r.w.did).await.unwrap();
    let mut op = update_from(&state);
    let foreign = SigningKey::from_bytes(KeyAlg::K256, &[42u8; 32]).unwrap();
    op.verification_methods
        .insert("atproto".into(), foreign.public().to_did_key());
    let signed = sign_op(op, &r.w.recovery_key).unwrap();
    r.w.plc_client().submit(&r.w.did, &signed).await.unwrap();
    r.w.clock.advance(11 * SEC);
    r.driver.client().refresh_identity().await.unwrap();
}

/// HIGH-11: a directory that fails on `#identity` is not taken as an answer. The
/// follower leaves its cursor short of the frame and reads it again, so a foreign key
/// change still halts it, as `FOREIGN_KEY_HALT`, once the directory answers. A2-R2:
/// meanwhile its lag grows: a reconnect that only replays the unread frame is not
/// contact.
#[tokio::test]
async fn identity_check_failure_is_retried_until_the_directory_answers() {
    let r = Rig::new().await;
    let audit = format!("/{}/log/audit", r.w.did);
    let plc = Fake::start(&[
        ("*", Reply::Forward(r.w.plc.url.clone())),
        (
            &audit,
            Reply::Json(
                500,
                json!({"error": "InternalServerError", "message": "down"}),
            ),
        ),
    ])
    .await;
    let f = checking_follower(&r, &plc);
    foreign_key_change(&r).await;
    until("the follower reads the directory", || {
        plc.calls(&audit) >= 1
    })
    .await;
    // Read again and again while the directory fails (more often than the runtime
    // announced), deciding nothing; ten minutes on, the lag says so.
    r.w.clock.advance(600 * SEC);
    let reads = plc.calls(&audit);
    until("the follower reads the directory again", || {
        plc.calls(&audit) >= reads + 2
    })
    .await;
    assert_eq!(r.halt(), None, "a failed read decides nothing");
    let lag = f.replica.health().lag_micros;
    assert!(lag >= 600 * SEC, "lag {lag} while stuck behind #identity");
    plc.unset(&audit);
    until("the follower halts", || r.halt().is_some()).await;
    let halt = r.halt().unwrap();
    assert!(halt.starts_with(FOREIGN_KEY_HALT), "{halt}");
    f.ended().await;
}

/// A2-R2: a directory answer that will not change on a retry (no log for the DID, a
/// redirect) halts the follower on `#identity`, with why, rather than reading forever.
#[tokio::test]
async fn identity_check_permanent_answer_halts() {
    for (reply, why) in [
        (Reply::Json(404, json!({"error": "NotFound"})), "no log"),
        (
            Reply::Redirect(302, "http://127.0.0.1:1/elsewhere".into()),
            "redirect",
        ),
    ] {
        let r = Rig::new().await;
        let audit = format!("/{}/log/audit", r.w.did);
        let plc = Fake::start(&[("*", Reply::Forward(r.w.plc.url.clone()))]).await;
        plc.set(&audit, reply);
        let f = checking_follower(&r, &plc);
        foreign_key_change(&r).await;
        until("the follower halts", || r.halt().is_some()).await;
        let halt = r.halt().unwrap();
        assert!(halt.contains(IDENTITY_UNREADABLE_HALT), "{halt}");
        assert!(halt.contains(why), "{halt}");
        f.ended().await;
    }
}

/// A routine rotation (decided 2026-12-22): a runtime that is cut off, or that holds no
/// lease to release, stops it with nothing changed; `--failover` cuts it off instead.
#[tokio::test]
async fn routine_rotation_needs_a_runtime_that_releases() {
    let r = Rig::new().await;
    let old = r.w.vault.public_keys().repo;
    let unchanged = |r: &Rig| {
        assert!(r.w.journal().is_none());
        assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_none());
        assert_eq!(r.w.plc.ops(&r.w.did).len(), 1);
        assert_eq!(r.w.vault.public_keys().repo, old);
    };
    r.rt.cut();
    let e = identity::rotate_repo_key(&r.ctx(), false)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("--failover"), "{e}");
    unchanged(&r);
    r.rt.heal();
    // Reachable, but it holds no lease to release: NotHolder.
    let fake = Fake::start(&[(
        "/control/v1/release",
        Reply::Json(
            409,
            json!({"error": "NotHolder", "message": "this runtime holds no key"}),
        ),
    )])
    .await;
    let mut c = r.ctx();
    c.lease = Some(driver_for(
        &r.w,
        Arc::new(RuntimeClient::new(
            &fake.url,
            &r.rt.hostname,
            &r.w.did,
            DEVICE_ID,
            r.w.vault.control_signer().into(),
            r.w.clock.clone() as Arc<dyn Clock>,
        )),
    ));
    let e = identity::rotate_repo_key(&c, false).await.unwrap_err();
    assert!(e.to_string().contains("--failover"), "{e}");
    assert_eq!(fake.calls("/control/v1/release"), 1);
    unchanged(&r);
    // Any other refusal is an error, not a cut-off: no "--failover" offered.
    let fake = Fake::start(&[(
        "/control/v1/release",
        Reply::Json(500, json!({"error": "InternalError", "message": "boom"})),
    )])
    .await;
    c.lease = Some(driver_for(
        &r.w,
        Arc::new(RuntimeClient::new(
            &fake.url,
            &r.rt.hostname,
            &r.w.did,
            DEVICE_ID,
            r.w.vault.control_signer().into(),
            r.w.clock.clone() as Arc<dyn Clock>,
        )),
    ));
    let e = identity::rotate_repo_key(&c, false).await.unwrap_err();
    assert!(!e.to_string().contains("--failover"), "{e}");
    assert!(e.to_string().contains("boom"), "{e}");
    // Kept to retry (resume) or drop (abort); nothing was sent.
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 1);
    identity::abort(&c).await.unwrap();
    unchanged(&r);
    // The failover goes ahead.
    identity::rotate_repo_key(&r.ctx(), true).await.unwrap();
    let new = r.w.vault.public_keys().repo;
    assert_ne!(new, old);
    assert_eq!(r.plc_atproto_key(), new);
}

/// The terminal confirmation comes before anything is held or released, and the
/// journal keeps it: a crash after it resumes in a process with no terminal (decided
/// 2026-12-22).
#[tokio::test]
async fn rotation_confirmed_before_the_hold() {
    let mut r = Rig::new().await;
    let strict = |r: &Rig| {
        let mut c = r.ctx();
        c.plc = r.w.plc_client().strict();
        c
    };
    let e = identity::rotate_repo_key(&strict(&r), false)
        .await
        .unwrap_err();
    assert!(matches!(e, IdentityError::NeedsConfirmation { .. }), "{e}");
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_none());
    assert_eq!(r.driver.tick().await.unwrap(), Tick::Held);
    assert!(!r.driver.client().identity().await.unwrap().needs_lease);
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 1);

    // Confirmed on a terminal; the process stops at the hold.
    let mut c = strict(&r);
    c.tty = Some(Arc::new(ScriptedTty::new([r.w.did.clone()])));
    r.w.store.lock().unwrap().fail_after(2);
    assert!(identity::resume(&c).await.is_err());
    r.w.store.lock().unwrap().clear_faults();
    assert!(r.w.journal().unwrap().confirmed.is_some());
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_none());

    // A new process with no terminal finishes it.
    r.restart();
    identity::resume(&strict(&r)).await.unwrap().unwrap();
    let new = r.w.vault.public_keys().repo;
    assert_eq!(r.plc_atproto_key(), new);
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 2);
}

/// Stop a rotation after the runtime released (fault points 0-1 journal, 2-3 the
/// hold, 4-5 the release asked for, 6-7 the release): signed, held, not sent.
async fn stopped_after_release(r: &Rig) {
    r.w.store.lock().unwrap().fail_after(6);
    assert!(identity::rotate_repo_key(&r.ctx(), false).await.is_err());
    r.w.store.lock().unwrap().clear_faults();
    assert_eq!(r.w.journal().unwrap().stage, Stage::Signed);
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_some());
    assert!(r.driver.client().identity().await.unwrap().needs_lease);
}

/// An abort of a rotation that was never sent lifts the hold, and the old key is
/// granted again; one that was sent cannot be aborted.
#[tokio::test]
async fn abort_lifts_the_hold_only_if_unsent() {
    let r = Rig::new().await;
    let old = r.w.vault.public_keys().repo;
    stopped_after_release(&r).await;
    identity::abort(&r.ctx()).await.unwrap();
    assert!(r.w.journal().is_none());
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_none());
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 1);
    r.w.clock.advance(SEC);
    let t = r.driver.tick().await.unwrap();
    assert!(
        matches!(t, Tick::Renewed { .. } | Tick::HandedBack { .. }),
        "{t:?}"
    );
    serves_under(r.driver.client(), &old).await;
    assert!(identity::abort(&r.ctx()).await.is_err(), "nothing to abort");

    // Sent, and stopped before the journal says so: no abort, and resume finishes.
    r.w.store.lock().unwrap().fail_after(10);
    assert!(identity::rotate_repo_key(&r.ctx(), false).await.is_err());
    r.w.store.lock().unwrap().clear_faults();
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 2);
    let e = identity::abort(&r.ctx()).await.unwrap_err();
    assert!(e.to_string().contains("sent"), "{e}");
    assert!(r.w.journal().is_some());
    identity::resume(&r.ctx()).await.unwrap().unwrap();
    assert_eq!(r.plc_atproto_key(), r.w.vault.public_keys().repo);
}

/// A rotation dropped by a process with no lease driver (no daemon) still lifts its
/// hold.
#[tokio::test]
async fn dropped_rotation_without_the_daemon_lifts_the_hold() {
    let r = Rig::new().await;
    stopped_after_release(&r).await;
    // Another operation by this vault's key moves the head: the rotation is dropped.
    let state = r.w.plc_client().state(&r.w.did).await.unwrap();
    let mut op = update_from(&state);
    op.also_known_as = vec!["at://moved.test".into()];
    let signed = sign_op(op, &*r.w.vault.rotation_signer("test")).unwrap();
    r.w.plc_client().submit(&r.w.did, &signed).await.unwrap();
    let ctx = r.w.ctx(Some(r.driver.client().clone()));
    let e = identity::resume(&ctx).await.unwrap_err();
    assert!(matches!(e, IdentityError::Foreign { .. }), "{e}");
    assert!(r.w.journal().is_none());
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_none());
}

/// A runtime that refuses to re-read the directory (here, a 503) is reported, and the
/// hand-back is still tried; only an unreachable one is skipped quietly. (It was a
/// rate limit until the device's refresh carried its token, LOW-6.)
#[tokio::test]
async fn refused_refresh_is_reported() {
    let r = Rig::new().await;
    r.rt.fail_next("/control/v1/refresh-identity", 1);
    let f = Following::start(r.driver.replica().clone());
    let done = identity::rotate_repo_key(&r.ctx(), false).await.unwrap();
    f.stop().await;
    assert!(
        done.warnings.iter().any(|w| w.contains("did not re-read")),
        "{:?}",
        done.warnings
    );
    // The hand-back's push is refused under the unknown key; the driver has the
    // runtime re-read the directory once and pushes again. That refresh carries the
    // device token, so no rate limit delays it: the hand-back is already done.
    assert!(
        !done.warnings.iter().any(|w| w.contains("not leased")),
        "{:?}",
        done.warnings
    );
    let t = r.driver.tick().await.unwrap();
    assert_eq!(t, Tick::Held);
    serves_under(r.driver.client(), &r.w.vault.public_keys().repo).await;
}

/// While grants are held, a write while cut off is only queued: nothing is signed
/// offline (mutants at 2e47195).
#[tokio::test]
async fn held_grants_queue_writes_unsigned() {
    let r = Rig::new().await;
    r.driver.hold_grants("a test hold").await.unwrap();
    r.rt.cut();
    // Long past the runtime's lease: unheld, the device would lease itself and sign.
    r.w.clock.advance(3 * 86_400 * SEC);
    let before = r.head();
    let out = r.driver.write(vec![post("held")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Queued), "{out:?}");
    assert_eq!(r.head(), before);
    assert!(r
        .w
        .store
        .lock()
        .unwrap()
        .provisional_head()
        .unwrap()
        .is_none());
}

/// The released head must reach the replica before the operation is sent: a follower
/// that is behind stops the rotation (resumable), and nothing is sent.
#[tokio::test]
async fn rotation_waits_for_the_replica() {
    let r = Rig::new().await;
    let out = r.driver.write(vec![post("unfollowed")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Written(_)), "{out:?}");
    // No follower runs: the replica never sees the post.
    let e = identity::rotate_repo_key(&r.ctx(), false)
        .await
        .unwrap_err();
    assert!(matches!(e, IdentityError::CatchingUp), "{e}");
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 1);
    assert_eq!(r.w.journal().unwrap().stage, Stage::Signed);
    let f = Following::start(r.driver.replica().clone());
    identity::resume(&r.ctx()).await.unwrap().unwrap();
    f.stop().await;
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 2);
}

/// An #identity naming this vault's pending key (its own rotation, seen before the
/// follower switched) switches the follower's key; it does not halt.
#[tokio::test]
async fn own_pending_key_switches_the_replica() {
    let r = Rig::new().await;
    let f = Following::start(r.driver.replica().clone());
    let pending = r.w.vault.begin_repo_rotation().unwrap();
    let state = r.w.plc_client().state(&r.w.did).await.unwrap();
    let mut op = update_from(&state);
    op.verification_methods
        .insert("atproto".into(), pending.clone());
    let signed = sign_op(op, &r.w.recovery_key).unwrap();
    r.w.plc_client().submit(&r.w.did, &signed).await.unwrap();
    r.w.clock.advance(11 * SEC);
    r.driver.client().refresh_identity().await.unwrap();
    until("the follower switches key", || {
        r.driver.replica().key().to_did_key() == pending
    })
    .await;
    f.stop().await;
    assert!(r.halt().is_none(), "{:?}", r.halt());
}

// ---- re-check at 37d56e7 (reviewer scratch tests) ----

fn review2_strict(r: &Rig) -> Ctx {
    let mut c = r.ctx();
    c.plc = r.w.plc_client().strict();
    c
}

/// Two resumes of one confirmed rotation at once (the daemon's start-up resume and
/// `identity resume`, or a CLI retried while the first call still runs).
#[tokio::test]
async fn review2_concurrent_resumes_of_one_rotation() {
    let r = Rig::new().await;
    let e = identity::rotate_repo_key(&review2_strict(&r), false)
        .await
        .unwrap_err();
    assert!(matches!(e, IdentityError::NeedsConfirmation { .. }), "{e}");
    let cid = r.w.journal().unwrap().op.cid().unwrap().to_string();
    identity::record_confirmation(&r.w.store, &cid).unwrap();
    let (c1, c2) = (review2_strict(&r), review2_strict(&r));
    let (a, b) = tokio::join!(identity::resume(&c1), identity::resume(&c2));
    let ops = r.w.plc.ops(&r.w.did).len();
    let show = |x: &Result<Option<identity::Done>, IdentityError>| match x {
        Ok(_) => "Ok".to_string(),
        Err(e) => format!("Err({e})"),
    };
    eprintln!(
        "REVIEW2 a={} b={} ops={ops} journal={:?} held={:?}",
        show(&a),
        show(&b),
        r.w.journal().map(|j| j.stage),
        r.w.store.lock().unwrap().grants_held().unwrap()
    );
    for x in [&a, &b] {
        if let Err(e) = x {
            assert!(
                !(ops == 2 && e.to_string().contains("nothing changed")),
                "a resume said nothing changed, and the rotation is in the directory: {e}"
            );
        }
    }
}

/// An abort while a resume of the same rotation is running.
#[tokio::test]
async fn review2_abort_during_a_running_resume() {
    let r = Rig::new().await;
    let e = identity::rotate_repo_key(&review2_strict(&r), false)
        .await
        .unwrap_err();
    assert!(matches!(e, IdentityError::NeedsConfirmation { .. }), "{e}");
    let cid = r.w.journal().unwrap().op.cid().unwrap().to_string();
    identity::record_confirmation(&r.w.store, &cid).unwrap();
    let (c1, c2) = (review2_strict(&r), review2_strict(&r));
    let (a, b) = tokio::join!(identity::resume(&c1), identity::abort(&c2));
    let ops = r.w.plc.ops(&r.w.did).len();
    eprintln!(
        "REVIEW2 resume={:?} abort={:?} ops={ops} journal={:?}",
        a.as_ref().map(|_| ()).map_err(|e| e.to_string()),
        b.as_ref().map_err(|e| e.to_string()),
        r.w.journal().map(|j| j.stage),
    );
    assert!(
        !(b.is_ok() && ops == 2),
        "the abort succeeded, and the rotation went to the directory anyway"
    );
}

/// push_resigned's stale check (lease_driver.rs, `prev == Some(remote) && rev <
/// not_before`): after a failover rotation and a restart, a runtime whose head is a
/// commit behind the one the re-signed head extends (restored from a stale bucket) is
/// refused; the replica head is not moved back onto it.
#[tokio::test]
async fn review2_resigned_head_is_not_moved_back_onto_a_stale_runtime_head() {
    let mut r = Rig::new().await;
    let http = reqwest::Client::new();
    let get = |path: String| {
        let http = http.clone();
        async move {
            http.get(path)
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()
        }
    };
    let base = r.rt.direct_url();
    let identity_json = get(format!("{base}/control/v1/identity")).await;
    let stale_head = get(format!(
        "{base}/xrpc/com.atproto.sync.getLatestCommit?did={}",
        r.w.did
    ))
    .await;
    let h0 = r.head().0;
    // A post, followed: the replica is one commit past h0.
    let f = Following::start(r.driver.replica().clone());
    let out = r.driver.write(vec![post("kept")]).await.unwrap();
    let WriteOutcome::Written(h) = out else {
        panic!("{out:?}")
    };
    until("the follower has the post", || r.head().0 == h.commit).await;
    f.stop().await;
    assert_ne!(h.commit, h0);
    // Failover: cut off, the replica head re-signed under the new key.
    r.rt.cut();
    identity::rotate_repo_key(&r.ctx(), true).await.unwrap();
    let resigned = r.w.store.lock().unwrap().resigned().unwrap().unwrap();
    assert_eq!(r.head().0, resigned);
    // A runtime that answers with the head before the post.
    let fake = Fake::start(&[
        ("/control/v1/identity", Reply::Json(200, identity_json)),
        (
            "/xrpc/com.atproto.sync.getLatestCommit",
            Reply::Json(200, stale_head),
        ),
    ])
    .await;
    r.restart();
    // The device's own lease ran out since: the next one starts after the re-signed
    // head's rev.
    r.w.clock.advance(3600 * SEC);
    let d = driver_for(
        &r.w,
        Arc::new(RuntimeClient::new(
            &fake.url,
            &r.rt.hostname,
            &r.w.did,
            DEVICE_ID,
            r.w.vault.control_signer().into(),
            r.w.clock.clone() as Arc<dyn Clock>,
        )),
    );
    let mut t = d.tick().await.unwrap();
    for _ in 0..5 {
        if !matches!(t, Tick::Waiting { .. }) {
            break;
        }
        r.w.clock.advance(60 * SEC);
        t = d.tick().await.unwrap();
    }
    eprintln!("REVIEW2 tick={t:?}");
    assert!(
        matches!(&t, Tick::PushRefused(m) if m.contains("rebuild the runtime")),
        "{t:?}"
    );
    assert_eq!(r.head().0, resigned, "the replica head stays");
    assert_eq!(
        r.w.store.lock().unwrap().resigned().unwrap(),
        Some(resigned)
    );
}

/// Decided 2026-12-22: a routine rotation whose runtime does not answer changes
/// nothing; only --failover drops the runtime's unfollowed writes. Here the device
/// already holds the lease itself (the runtime is cut off and its lease ran out) and
/// the runtime signed a commit the device never followed.
#[tokio::test]
async fn review2_routine_rotation_while_self_held_and_cut_off() {
    let r = Rig::new().await;
    let old = r.w.vault.public_keys().repo;
    let expires = r.driver.status().await.unwrap().expires.unwrap();
    r.rt.cut();
    let direct = Arc::new(RuntimeClient::new(
        &r.rt.direct_url(),
        &r.rt.hostname,
        &r.w.did,
        DEVICE_ID,
        r.w.vault.control_signer().into(),
        r.w.clock.clone() as Arc<dyn Clock>,
    ));
    direct.write(&[post("while-cut")], None).await.unwrap();
    let now = r.w.clock.now_micros();
    r.w.clock.advance(expires + 60 * SEC - now);
    r.w.clock.advance(SEC);
    let out = r.driver.write(vec![post("p1")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Provisional { .. }), "{out:?}");
    let res = identity::rotate_repo_key(&r.ctx(), false).await;
    eprintln!(
        "REVIEW2 routine rotation: {:?}; ops={}",
        res.as_ref().map(|_| ()).map_err(|e| e.to_string()),
        r.w.plc.ops(&r.w.did).len()
    );
    if res.is_ok() {
        // What becomes of the runtime's commit once it is back.
        r.rt.heal();
        r.w.clock.advance(11 * SEC);
        let _ = r.driver.client().refresh_identity().await;
        let t = r.driver.tick().await;
        eprintln!("REVIEW2 tick after heal: {t:?}");
    }
    assert!(
        res.is_err() && r.w.vault.public_keys().repo == old,
        "a routine rotation (no --failover) went through with the runtime cut off"
    );
}

/// A release that fails with a 500 (not unreachable, not NotHolder) keeps the journal
/// and the hold. The daemon's ticks retry it (review R2): at every tick at first, then
/// once a minute; once the runtime answers again the rotation completes and the
/// runtime is granted under the new key, with no command run.
#[tokio::test]
async fn review2_transient_release_error_leaves_the_hold() {
    let r = Rig::new().await;
    let old = r.w.vault.public_keys().repo;
    let fake = Fake::start(&[
        ("*", Reply::Forward(r.rt.url.clone())),
        (
            "/control/v1/release",
            Reply::Json(500, json!({"error": "InternalError", "message": "boom"})),
        ),
    ])
    .await;
    let mut c = r.ctx();
    c.lease = Some(driver_for(
        &r.w,
        Arc::new(RuntimeClient::new(
            &fake.url,
            &r.rt.hostname,
            &r.w.did,
            DEVICE_ID,
            r.w.vault.control_signer().into(),
            r.w.clock.clone() as Arc<dyn Clock>,
        )),
    ));
    let e = identity::rotate_repo_key(&c, false).await.unwrap_err();
    assert!(e.to_string().contains("boom"), "{e}");
    assert_eq!(r.w.journal().unwrap().stage, Stage::Signed);
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_some());

    // The daemon, its runtime behind the same fake.
    let daemon = rig_daemon(&r, &fake.url);
    let releases = || fake.calls("/control/v1/release");
    assert_eq!(releases(), 1);
    for n in 0..FREE_RETRIES as usize {
        let t = daemon.lease_tick().await.unwrap();
        assert!(matches!(t, Tick::GrantsHeld(_)), "{t:?}");
        assert_eq!(releases(), 2 + n, "retried at every tick at first");
    }
    // Backed off: nothing more within the minute, one try once it is up.
    daemon.lease_tick().await.unwrap();
    assert_eq!(releases(), 1 + FREE_RETRIES as usize);
    r.w.clock.advance(RETRY_EVERY.as_micros() as u64 - 1);
    daemon.lease_tick().await.unwrap();
    assert_eq!(
        releases(),
        1 + FREE_RETRIES as usize,
        "not before the minute"
    );
    r.w.clock.advance(1);
    daemon.lease_tick().await.unwrap();
    assert_eq!(releases(), 2 + FREE_RETRIES as usize);
    daemon.lease_tick().await.unwrap();
    assert_eq!(releases(), 2 + FREE_RETRIES as usize, "backed off again");
    assert!(r.w.journal().is_some());

    // The runtime answers again.
    fake.unset("/control/v1/release");
    r.w.clock.advance(RETRY_EVERY.as_micros() as u64 + SEC);
    daemon.lease_tick().await.unwrap();
    assert!(r.w.journal().is_none(), "the rotation completed");
    let new = r.w.vault.public_keys().repo;
    assert_ne!(new, old);
    assert_eq!(r.plc_atproto_key(), new);
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_none());
    serves_under(r.driver.client(), &new).await;

    // The next operation starts with its free retries again, after a success ...
    fake.set(
        "/control/v1/release",
        Reply::Json(500, json!({"error": "InternalError", "message": "boom"})),
    );
    let free_retries = || async {
        r.w.clock.advance(11 * SEC);
        let e = identity::rotate_repo_key(&c, false).await.unwrap_err();
        assert!(e.to_string().contains("boom"), "{e}");
        let before = releases();
        for n in 0..FREE_RETRIES as usize {
            daemon.lease_tick().await.unwrap();
            assert_eq!(releases(), before + 1 + n, "a free retry");
        }
        daemon.lease_tick().await.unwrap();
        assert_eq!(releases(), before + FREE_RETRIES as usize, "backed off");
    };
    free_retries().await;
    // ... and after one dropped while backed off.
    identity::abort(&c).await.unwrap();
    let driver = c.lease.clone().unwrap();
    driver.hold_grants("a test hold").await.unwrap();
    assert!(matches!(
        daemon.lease_tick().await.unwrap(),
        Tick::GrantsHeld(_)
    ));
    driver.release_grants("a test hold").await.unwrap();
    free_retries().await;
}

/// A confirmation is recorded only for the operation waiting for one, and not while a
/// run holds the identity lock (review R1; mutants at 37d56e7).
#[tokio::test]
async fn confirmation_recorded_only_for_the_waiting_operation() {
    let r = Rig::new().await;
    let e = identity::rotate_repo_key(&review2_strict(&r), false)
        .await
        .unwrap_err();
    assert!(matches!(e, IdentityError::NeedsConfirmation { .. }), "{e}");
    let cid = r.w.journal().unwrap().op.cid().unwrap().to_string();
    let lock = r.w.store.lock().unwrap().identity_lock();
    let held = lock.try_lock().unwrap();
    let e = identity::record_confirmation(&r.w.store, &cid).unwrap_err();
    assert!(matches!(e, IdentityError::Running), "{e}");
    drop(held);
    let other = r.w.plc.ops(&r.w.did)[0].cid.to_string();
    assert!(identity::record_confirmation(&r.w.store, &other).is_err());
    assert_eq!(r.w.journal().unwrap().confirmed, None);
    identity::record_confirmation(&r.w.store, &cid).unwrap();
    assert_eq!(r.w.journal().unwrap().confirmed, Some(cid));
}

/// Two resumes of one confirmed rotation at once run one after the other (review R1):
/// the first finishes it, the second finds nothing pending. Neither drops the journal
/// or lifts the hold while the other is in its steps.
#[tokio::test]
async fn concurrent_resumes_run_one_after_another() {
    let r = Rig::new().await;
    let e = identity::rotate_repo_key(&review2_strict(&r), false)
        .await
        .unwrap_err();
    assert!(matches!(e, IdentityError::NeedsConfirmation { .. }), "{e}");
    let cid = r.w.journal().unwrap().op.cid().unwrap().to_string();
    identity::record_confirmation(&r.w.store, &cid).unwrap();
    let (c1, c2) = (review2_strict(&r), review2_strict(&r));
    let (a, b) = tokio::join!(identity::resume(&c1), identity::resume(&c2));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(
        a.is_some() as u8 + b.is_some() as u8,
        1,
        "one finished it: {a:?} {b:?}"
    );
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 2);
    assert!(r.w.journal().is_none());
}

/// The device holds the lease and the runtime answers: a routine rotation goes ahead
/// (D3 only stops it when the runtime does not answer).
#[tokio::test]
async fn routine_rotation_while_self_held_and_reachable() {
    let r = Rig::new().await;
    let old = r.w.vault.public_keys().repo;
    let expires = r.driver.status().await.unwrap().expires.unwrap();
    r.rt.cut();
    let now = r.w.clock.now_micros();
    r.w.clock.advance(expires + 60 * SEC - now);
    r.w.clock.advance(SEC);
    let out = r.driver.write(vec![post("p1")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Provisional { .. }), "{out:?}");
    r.rt.heal();
    identity::rotate_repo_key(&r.ctx(), false).await.unwrap();
    assert_ne!(r.w.vault.public_keys().repo, old);
    assert_eq!(r.plc_atproto_key(), r.w.vault.public_keys().repo);
}

/// The device holds the lease (the runtime's ran out while it was cut off) and has
/// signed a provisional commit.
async fn self_held(r: &Rig) {
    let expires = r.driver.status().await.unwrap().expires.unwrap();
    r.rt.cut();
    let now = r.w.clock.now_micros();
    r.w.clock.advance(expires + 60 * SEC - now);
    r.w.clock.advance(SEC);
    let out = r.driver.write(vec![post("p1")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Provisional { .. }), "{out:?}");
}

/// Self-held with the runtime unreachable, a routine rotation stops with nothing
/// changed (D3): no operation, no journal, no hold, and once the runtime is back the
/// next tick grants it as usual (mutants at c40c4f1).
#[tokio::test]
async fn routine_rotation_self_held_and_unreachable_changes_nothing() {
    let r = Rig::new().await;
    let old = r.w.vault.public_keys().repo;
    self_held(&r).await;
    let e = identity::rotate_repo_key(&r.ctx(), false)
        .await
        .unwrap_err();
    let msg = e.to_string();
    assert!(
        msg.contains("the runtime is unreachable") && msg.contains("--failover"),
        "{msg}"
    );
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 1);
    assert!(r.w.journal().is_none());
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_none());
    assert_eq!(r.w.vault.public_keys().repo, old);
    r.rt.heal();
    r.w.clock.advance(SEC);
    let t = r.driver.tick().await.unwrap();
    assert!(
        matches!(t, Tick::HandedBack { .. } | Tick::Renewed { .. }),
        "{t:?}"
    );
    serves_under(r.driver.client(), &old).await;
}

/// Self-held with a runtime that answers its identity with an error: the same, and the
/// error does not call the runtime unreachable (mutants at c40c4f1).
#[tokio::test]
async fn routine_rotation_self_held_and_runtime_error_changes_nothing() {
    let r = Rig::new().await;
    let old = r.w.vault.public_keys().repo;
    self_held(&r).await;
    r.rt.heal();
    let fake = Fake::start(&[
        ("*", Reply::Forward(r.rt.url.clone())),
        (
            "/control/v1/identity",
            Reply::Json(500, json!({"error": "InternalError", "message": "boom"})),
        ),
    ])
    .await;
    let mut c = r.ctx();
    c.lease = Some(driver_via(&r, &fake.url));
    let e = identity::rotate_repo_key(&c, false).await.unwrap_err();
    let msg = e.to_string();
    assert!(
        msg.contains("boom") && !msg.contains("unreachable"),
        "{msg}"
    );
    assert!(fake.calls("/control/v1/identity") > 0);
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 1);
    assert!(r.w.journal().is_none());
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_none());
    assert_eq!(r.w.vault.public_keys().repo, old);
}

/// A daemon over the rig's vault and store, its runtime at `runtime` (not started:
/// tests run its ticks).
fn rig_daemon(r: &Rig, runtime: &str) -> Arc<Daemon> {
    rig_daemon_with(r, runtime, &r.w.plc.url)
}

fn rig_daemon_with(r: &Rig, runtime: &str, plc: &str) -> Arc<Daemon> {
    rig_daemon_every(r, runtime, plc, Intervals::default())
}

fn rig_daemon_every(r: &Rig, runtime: &str, plc: &str, intervals: Intervals) -> Arc<Daemon> {
    let daemon = Daemon::new(
        r.w.vault.clone(),
        r.w.store.clone(),
        r.w.clock.clone(),
        &r.w.dev.dir.path().join("state"),
        Config {
            did: r.w.did.clone(),
            rotation_keys: info(&r.w).rotation_keys,
            atproto_key: r.w.vault.public_keys().repo,
            runtime: runtime.into(),
            hostname: r.rt.hostname.clone(),
            device_id: DEVICE_ID.into(),
            always_on: false,
            plc: Some(plc.to_string()),
            provider: None,
        },
        intervals,
    )
    .unwrap();
    daemon.set_txt(r.w.txt.clone());
    daemon
}

/// MED-7c: two resumes of one confirmed operation at once (the daemon's start, the
/// lease ticker, a CLI call) against a slow directory: the one that comes second finds
/// the journal cleared and answers `{pending: null}`; nothing panics, and the lease
/// ticker keeps ticking.
#[tokio::test]
async fn concurrent_resumes_of_one_operation_do_not_panic() {
    use std::time::Duration;
    let r = Rig::new().await;
    let plc = Fake::start(&[("*", Reply::Forward(r.w.plc.url.clone()))]).await;
    let mut c = r.ctx();
    c.plc = PlcClient::new(plc.url.parse().unwrap(), Gate::Loopback)
        .unwrap()
        .strict();
    let e = identity::rotate_repo_key(&c, false).await.unwrap_err();
    assert!(matches!(e, IdentityError::NeedsConfirmation { .. }), "{e}");
    let cid = r.w.journal().unwrap().op.cid().unwrap().to_string();
    identity::record_confirmation(&r.w.store, &cid).unwrap();
    // Every directory call now takes a while.
    plc.set(
        "*",
        Reply::Slow(
            Duration::from_millis(300),
            Box::new(Reply::Forward(r.w.plc.url.clone())),
        ),
    );
    // The runtime behind a fake that counts the lease ticker's identity reads.
    let rt = Fake::start(&[("*", Reply::Forward(r.rt.url.clone()))]).await;
    let daemon = rig_daemon_every(
        &r,
        &rt.url,
        &plc.url,
        Intervals {
            lease_tick: Duration::from_millis(50),
            ..Intervals::default()
        },
    );
    let tasks = daemon.start();
    let resumes: Vec<_> = (0..2)
        .map(|_| {
            let d = daemon.clone();
            tokio::spawn(async move { d.resume_identity().await })
        })
        .collect();
    let mut answers = Vec::new();
    for t in resumes {
        answers.push(t.await.expect("a resume does not panic").unwrap());
    }
    assert!(r.w.journal().is_none(), "the operation finished");
    assert!(
        answers.iter().any(|v| v == &json!({"pending": null})),
        "{answers:?}"
    );
    let ticks = rt.calls("/control/v1/identity");
    until("the lease ticker keeps ticking", || {
        rt.calls("/control/v1/identity") >= ticks + 3
    })
    .await;
    daemon.shutdown();
    for t in tasks {
        assert!(
            !t.await.is_err_and(|e| e.is_panic()),
            "a background task panicked"
        );
    }
}

/// An operation never confirmed is not retried by the daemon, even with grants held:
/// status says it waits, and what clears it (review R2).
#[tokio::test]
async fn unconfirmed_operation_is_reported_not_retried() {
    let r = Rig::new().await;
    // The directory behind a fake that counts its reads.
    let plc = Fake::start(&[("*", Reply::Forward(r.w.plc.url.clone()))]).await;
    let mut c = r.ctx();
    c.plc = PlcClient::new(plc.url.parse().unwrap(), Gate::Loopback)
        .unwrap()
        .strict();
    let e = identity::rotate_repo_key(&c, false).await.unwrap_err();
    assert!(matches!(e, IdentityError::NeedsConfirmation { .. }), "{e}");
    // Grants held meanwhile (here by hand: the rotation holds only once confirmed).
    r.driver.hold_grants(identity::ROTATION_HOLD).await.unwrap();
    let daemon = rig_daemon_with(&r, &r.rt.url, &plc.url);
    daemon.treat_directory_as_public();
    let audit = format!("/{}/log/audit", r.w.did);
    let reads = plc.calls(&audit);
    for _ in 0..3 {
        let t = daemon.lease_tick().await.unwrap();
        assert!(matches!(t, Tick::GrantsHeld(_)), "{t:?}");
    }
    assert_eq!(plc.calls(&audit), reads, "not retried, not even read");
    assert_eq!(r.w.journal().unwrap().stage, Stage::Signed);
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 1);
    let st = daemon.status().await.unwrap();
    let p = &st["identity_pending"];
    assert_eq!(p["waits_for_confirmation"], json!(true), "{st}");
    let next = p["next"].as_str().unwrap();
    assert!(
        next.contains("identity confirm") && next.contains("identity abort"),
        "{next}"
    );
    let busy = identity::set_handle(&r.ctx(), "carol.test")
        .await
        .unwrap_err();
    assert!(
        busy.to_string().contains("identity confirm")
            && busy.to_string().contains("identity abort"),
        "{busy}"
    );

    // Confirmed (as the CLI's `identity confirm` records it): nothing waits for a
    // terminal now, status says the daemon retries it, and the next tick finishes it.
    let cid = r.w.journal().unwrap().op.cid().unwrap().to_string();
    assert!(identity::pending_confirmation(&r.w.store)
        .unwrap()
        .is_some());
    identity::record_confirmation(&r.w.store, &cid).unwrap();
    assert!(identity::pending_confirmation(&r.w.store)
        .unwrap()
        .is_none());
    let st = daemon.status().await.unwrap();
    let p = &st["identity_pending"];
    assert_eq!(p["waits_for_confirmation"], json!(false), "{st}");
    assert!(
        p["next"]
            .as_str()
            .unwrap()
            .contains("the daemon retries it"),
        "{st}"
    );
    daemon.lease_tick().await.unwrap();
    assert!(
        r.w.journal().is_none(),
        "the confirmed rotation was retried"
    );
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 2);
    assert!(daemon.status().await.unwrap()["identity_pending"].is_null());
}

/// A lease driver for `r`'s world over a client for `url` (a fake in front of the
/// runtime).
fn driver_via(r: &Rig, url: &str) -> Arc<LeaseDriver> {
    driver_for(
        &r.w,
        Arc::new(RuntimeClient::new(
            url,
            &r.rt.hostname,
            &r.w.did,
            DEVICE_ID,
            r.w.vault.control_signer().into(),
            r.w.clock.clone() as Arc<dyn Clock>,
        )),
    )
}

/// A fake in front of `r`'s runtime whose release answers NotHolder, as a runtime that
/// released before a restart and lost its lease state may.
async fn not_holder_fake(r: &Rig) -> Fake {
    Fake::start(&[
        ("*", Reply::Forward(r.rt.url.clone())),
        (
            "/control/v1/release",
            Reply::Json(
                409,
                json!({"error": "NotHolder", "message": "no lease to release"}),
            ),
        ),
    ])
    .await
}

/// Stopped after the runtime released, a routine rotation resumes to the end even
/// when the runtime now answers NotHolder: the journal says the release was this
/// rotation's own, so the runtime's latest commit is the head (mutants at 37d56e7).
#[tokio::test]
async fn resume_after_the_release_finishes_a_routine_rotation() {
    let r = Rig::new().await;
    stopped_after_release(&r).await;
    let fake = not_holder_fake(&r).await;
    let mut c = r.ctx();
    c.lease = Some(driver_via(&r, &fake.url));
    identity::resume(&c).await.unwrap().unwrap();
    assert_eq!(fake.calls("/control/v1/release"), 1);
    assert_eq!(r.plc_atproto_key(), r.w.vault.public_keys().repo);
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 2);
}

/// Stopped after the runtime released, and the runtime is then unreachable: a routine
/// rotation stops with nothing sent and its hold lifted (mutants at 37d56e7).
#[tokio::test]
async fn resume_after_the_release_with_the_runtime_gone_stops() {
    let r = Rig::new().await;
    stopped_after_release(&r).await;
    r.rt.cut();
    let e = identity::resume(&r.ctx()).await.unwrap_err();
    assert!(e.to_string().contains("nothing changed"), "{e}");
    assert!(r.w.journal().is_none());
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_none());
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 1);
}

/// Stopped after the runtime released, and the runtime then fails to give its latest
/// commit (it answers, with an error): the rotation stays for a resume, held, and
/// finishes once the runtime answers (mutants at 37d56e7).
#[tokio::test]
async fn resume_after_the_release_keeps_the_rotation_on_a_runtime_error() {
    let r = Rig::new().await;
    stopped_after_release(&r).await;
    let fake = not_holder_fake(&r).await;
    fake.set(
        "/xrpc/com.atproto.sync.getLatestCommit",
        Reply::Json(500, json!({"error": "InternalError", "message": "boom"})),
    );
    let mut c = r.ctx();
    c.lease = Some(driver_via(&r, &fake.url));
    let e = identity::resume(&c).await.unwrap_err();
    assert!(e.to_string().contains("boom"), "{e}");
    assert_eq!(r.w.journal().unwrap().stage, Stage::Signed);
    assert!(r.w.store.lock().unwrap().grants_held().unwrap().is_some());
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 1);
    fake.unset("/xrpc/com.atproto.sync.getLatestCommit");
    identity::resume(&c).await.unwrap().unwrap();
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 2);
}

/// After a failover, the re-signed head's push to a runtime that is unreachable just
/// then is a tick that waits, not an error; the next tick hands back (mutants at
/// 37d56e7).
#[tokio::test]
async fn unreachable_push_of_the_resigned_head_waits() {
    let mut r = Rig::new().await;
    r.rt.cut();
    identity::rotate_repo_key(&r.ctx(), true).await.unwrap();
    assert!(r.w.store.lock().unwrap().resigned().unwrap().is_some());
    r.rt.heal();
    let fake = Fake::start(&[
        ("*", Reply::Forward(r.rt.url.clone())),
        ("/control/v1/push", Reply::Drop),
    ])
    .await;
    r.restart();
    r.w.clock.advance(11 * SEC);
    let d = driver_via(&r, &fake.url);
    let t = d.tick().await.unwrap();
    assert!(matches!(t, Tick::Unreachable), "{t:?}");
    assert!(fake.calls("/control/v1/push") > 0);
    assert!(r.w.store.lock().unwrap().resigned().unwrap().is_some());
    fake.unset("/control/v1/push");
    r.w.clock.advance(11 * SEC);
    let t = d.tick().await.unwrap();
    assert!(matches!(t, Tick::HandedBack { .. }), "{t:?}");
    assert!(r.w.store.lock().unwrap().resigned().unwrap().is_none());
    serves_under(d.client(), &r.w.vault.public_keys().repo).await;
}

/// The rotation's hold and its journal, as one: held exactly while journalled.
fn hold_follows_journal(r: &Rig, at: &str) {
    let journal = r.w.journal().is_some();
    let held = r.w.store.lock().unwrap().grants_held().unwrap();
    assert_eq!(
        held.as_deref(),
        journal.then_some(identity::ROTATION_HOLD),
        "{at}: journal {journal}, hold {held:?}"
    );
}

/// An abort of a held, unsent rotation cut off at each store write (final re-check
/// H1): the journal and the hold go together or not at all, and the next abort ends
/// both. Never a hold left with no journal.
#[tokio::test]
async fn abort_cut_off_at_every_store_write_never_strands_the_hold() {
    let swept = Sweep::new("abort", false)
        .min_points(2)
        .run(
            || async {
                let r = Rig::new().await;
                stopped_after_release(&r).await;
                r
            },
            |r: &Rig| r.w.store.clone(),
            |r| Box::pin(abort_checked(r)),
            |r| Box::pin(abort_checked(r)),
            |r, _| {
                assert!(r.w.journal().is_none());
                at_rest(&r.w.store, &r.w.plc, &r.w.did, &RestView::of_world(&r.w));
            },
        )
        .await;
    assert_eq!(swept.points, 3);
}

/// A sent rotation that a higher key nullifies is dropped with its hold, at each store
/// write the drop makes (H1, the Nullified path).
#[tokio::test]
async fn nullified_rotation_cut_off_at_every_store_write_never_strands_the_hold() {
    let swept = Sweep::new("nullified rotation", false)
        .min_points(2)
        .run(
            nullified_rig,
            |r: &Rig| r.w.store.clone(),
            |r| Box::pin(resume_nullified(r)),
            |r| Box::pin(resume_nullified(r)),
            |r, _| {
                assert!(r.w.journal().is_none());
                at_rest(&r.w.store, &r.w.plc, &r.w.did, &RestView::of_world(&r.w));
            },
        )
        .await;
    assert_eq!(swept.points, 3);
}

/// An abort, after which the hold and the journal agree.
async fn abort_checked(r: &Rig) -> Result<(), String> {
    let got = identity::abort(&r.ctx()).await;
    hold_follows_journal(r, "after an abort");
    got.map_err(|e| e.to_string())
}

/// A resume that ends in `Nullified`, which is the operation finishing; after it the
/// hold and the journal agree.
async fn resume_nullified(r: &Rig) -> Result<(), String> {
    let got = identity::resume(&r.ctx()).await;
    hold_follows_journal(r, "after a resume");
    match got {
        Err(IdentityError::Nullified { .. }) => Ok(()),
        other => Err(format!("{other:?}")),
    }
}

/// A sent rotation, held, that a higher key's op has just nullified.
async fn nullified_rig() -> Rig {
    let r = Rig::new().await;
    stopped_after_release(&r).await;
    // A higher key than the device's, then the journalled rotation re-signed over
    // the new head so that it can be sent and nullified (signed while the device is
    // primary, nothing could nullify it).
    let stranger = SigningKey::from_bytes(KeyAlg::P256, &[42u8; 32]).unwrap();
    let state = r.w.plc_client().state(&r.w.did).await.unwrap();
    let mut op = update_from(&state);
    op.rotation_keys.insert(0, stranger.public().to_did_key());
    let demote = sign_op(op, &*r.w.vault.rotation_signer("demote")).unwrap();
    r.w.clock.advance(10 * SEC);
    r.w.plc_client().submit(&r.w.did, &demote).await.unwrap();
    r.w.clock.advance(10 * SEC);
    let mut j = r.w.journal().unwrap();
    let before = r.w.plc_client().state(&r.w.did).await.unwrap();
    let mut op = update_from(&before);
    op.verification_methods = j.op.operation().unwrap().op.verification_methods.clone();
    let mine = sign_op(op, &*r.w.vault.rotation_signer("rotate")).unwrap();
    r.w.plc_client().submit(&r.w.did, &mine).await.unwrap();
    j.op = mine.into();
    j.stage = Stage::Submitted;
    r.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_journal(&j))
        .unwrap();
    r.w.clock.advance(10 * SEC);
    let over = sign_op(update_from(&before), &stranger).unwrap();
    r.w.plc_client().submit(&r.w.did, &over).await.unwrap();
    hold_follows_journal(&r, "before");
    r
}

/// An operation's hold whose owner has no journal is stale: the next tick lifts it
/// (H1, the second line). A hold with its journal, an overridden recovery's, and one
/// for a reason no owner gives stay.
#[tokio::test]
async fn stale_holds_are_lifted_and_live_ones_stay() {
    use pdsswarm_device::provision::{failover, teardown};
    use pdsswarm_device::store::{DeployJournal, DeployKind};
    let r = Rig::new().await;
    let held = || r.w.store.lock().unwrap().grants_held().unwrap();
    let set = |reason: &str| {
        r.w.store
            .lock()
            .unwrap()
            .transaction(|tx| tx.set_grants_held(reason))
            .unwrap()
    };
    let lifted = |t: Tick| !matches!(t, Tick::GrantsHeld(_));

    // Stale: no journal names the owner.
    for reason in [
        identity::ROTATION_HOLD,
        failover::HOLD_REASON,
        teardown::HOLD_REASON,
    ] {
        set(reason);
        let t = r.driver.tick().await.unwrap();
        assert!(lifted(t), "{reason}");
        assert_eq!(held(), None, "{reason}");
    }
    // The next operation lifts one too, before it holds.
    set(identity::ROTATION_HOLD);
    r.driver.hold_grants("a test hold").await.unwrap();
    assert_eq!(held().as_deref(), Some("a test hold"));

    // A reason no owner gives stays (here the test's own).
    let t = r.driver.tick().await.unwrap();
    assert!(matches!(t, Tick::GrantsHeld(_)), "{t:?}");
    r.driver.release_grants("a test hold").await.unwrap();

    // An overridden recovery's hold is never lifted this way.
    let why = "recovery overridden by did:key:zX";
    r.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_override_hold(why))
        .unwrap();
    let t = r.driver.tick().await.unwrap();
    assert!(matches!(t, Tick::GrantsHeld(_)), "{t:?}");
    assert_eq!(held().as_deref(), Some(why));
    r.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.clear_override_hold())
        .unwrap();

    // Live: a deployment's hold with its journal.
    let dj = DeployJournal {
        kind: DeployKind::Failover,
        stage: 1,
        data: json!({}),
        waiting: false,
    };
    r.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&dj))
        .unwrap();
    set(failover::HOLD_REASON);
    let t = r.driver.tick().await.unwrap();
    assert!(matches!(t, Tick::GrantsHeld(_)), "{t:?}");
    assert_eq!(held().as_deref(), Some(failover::HOLD_REASON));
    r.w.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            tx.clear_grants_held()?;
            tx.clear_deploy_journal()
        })
        .unwrap();

    // Live: a rotation's hold with its journal.
    stopped_after_release(&r).await;
    let t = r.driver.tick().await.unwrap();
    assert!(matches!(t, Tick::GrantsHeld(_)), "{t:?}");
    assert_eq!(held().as_deref(), Some(identity::ROTATION_HOLD));
}

/// Survey item 3: a hold is alive only while a journal of its own kind exists. A
/// teardown's hold under only a failover's journal is stale, and the reverse; so is a
/// move's under a failover's. A failover-reason hold under a move's journal (written
/// before a move had its own reason) is the move's, and stays.
#[tokio::test]
async fn survey_3_a_hold_is_alive_only_with_its_own_kind_of_journal() {
    use pdsswarm_device::provision::{failover, move_hostname, teardown};
    use pdsswarm_device::store::{DeployJournal, DeployKind};
    let r = Rig::new().await;
    let held = || r.w.store.lock().unwrap().grants_held().unwrap();
    let with = |kind: DeployKind, reason: &str| {
        r.w.store
            .lock()
            .unwrap()
            .transaction(|tx| {
                tx.set_deploy_journal(&DeployJournal {
                    kind,
                    stage: 1,
                    data: json!({}),
                    waiting: false,
                })?;
                tx.set_grants_held(reason)
            })
            .unwrap()
    };
    for (kind, reason) in [
        (DeployKind::Failover, teardown::HOLD_REASON),
        (DeployKind::Teardown, failover::HOLD_REASON),
        (DeployKind::Failover, move_hostname::HOLD_REASON),
        (DeployKind::MoveHostname, teardown::HOLD_REASON),
    ] {
        with(kind, reason);
        let t = r.driver.tick().await.unwrap();
        assert!(
            !matches!(t, Tick::GrantsHeld(_)),
            "{kind:?} {reason}: {t:?}"
        );
        assert_eq!(held(), None, "{kind:?} {reason}");
    }
    for (kind, reason) in [
        (DeployKind::MoveHostname, move_hostname::HOLD_REASON),
        (DeployKind::MoveHostname, failover::HOLD_REASON),
        (DeployKind::Teardown, teardown::HOLD_REASON),
    ] {
        with(kind, reason);
        let t = r.driver.tick().await.unwrap();
        assert!(matches!(t, Tick::GrantsHeld(_)), "{kind:?} {reason}: {t:?}");
        assert_eq!(held().as_deref(), Some(reason));
    }
}

/// Survey item 3: a rotation nested in a deployment run counts a hold as its caller's
/// only when it is the deployment's own: never an overridden recovery's, nor one for
/// another owner.
#[tokio::test]
async fn survey_3_a_nested_rotation_under_a_foreign_hold_is_refused() {
    use pdsswarm_device::store::{DeployJournal, DeployKind};
    // (A known owner's hold under another kind of journal is stale and lifted first:
    // `survey_3_a_hold_is_alive_only_with_its_own_kind_of_journal`.)
    for (override_hold, reason) in [
        (true, "recovery overridden by did:key:zX"),
        (false, "a test hold"),
    ] {
        let r = Rig::new().await;
        r.w.store
            .lock()
            .unwrap()
            .transaction(|tx| {
                tx.set_deploy_journal(&DeployJournal {
                    kind: DeployKind::Failover,
                    stage: 4,
                    data: json!({}),
                    waiting: false,
                })?;
                if override_hold {
                    tx.set_override_hold(reason)
                } else {
                    tx.set_grants_held(reason)
                }
            })
            .unwrap();
        let ops = r.w.plc.ops(&r.w.did).len();
        let lock = r.w.store.lock().unwrap().identity_lock();
        let _held = lock.lock_owned().await;
        let e = identity::rotate_repo_key_held(&r.ctx(), true)
            .await
            .unwrap_err();
        assert!(e.to_string().contains(reason), "{reason}: {e}");
        assert!(r.w.journal().is_none(), "{reason}");
        assert_eq!(r.w.plc.ops(&r.w.did).len(), ops, "{reason}");
        assert_eq!(
            r.w.store.lock().unwrap().grants_held().unwrap().as_deref(),
            Some(reason)
        );
    }
}

// ---- crash sweeps ----

/// A leased rig whose identity operations go through a strict PLC client and a
/// recording terminal.
struct RRig {
    r: Rig,
    tty: Arc<RecordingTty>,
}

async fn rrig(silent_release: bool) -> RRig {
    let r = Rig::new().await;
    if silent_release {
        r.rt.fail_next("/control/v1/release", 1);
    }
    RRig {
        r,
        tty: Arc::new(RecordingTty::default()),
    }
}

impl RRig {
    fn ctx(&self) -> Ctx {
        let mut c = self.r.ctx();
        c.plc = self.r.w.plc_client().strict();
        c.tty = Some(self.tty.clone() as Arc<dyn Tty>);
        c
    }
}

async fn rotate_run(s: &RRig) -> Result<(), String> {
    text(identity::rotate_repo_key(&s.ctx(), false).await)
}

/// The next run: the journal's resume, or the command again unless it took.
async fn rotate_next(s: &RRig) -> Result<(), String> {
    s.r.w.clock.advance(11 * SEC);
    if s.r.w.journal().is_some() {
        return match identity::resume(&s.ctx()).await {
            Ok(Some(_)) => Ok(()),
            other => Err(format!("{other:?}")),
        };
    }
    if s.r.w.plc.ops(&s.r.w.did).len() == 2 {
        return Ok(());
    }
    rotate_run(s).await
}

/// A run that, when the silent runtime's 503 (not a cut) stops it, is followed by the
/// next run, as the daemon's retry would.
async fn rotate_through_silence(s: &RRig, first: bool) -> Result<(), String> {
    let got = if first {
        rotate_run(s).await
    } else {
        rotate_next(s).await
    };
    match got {
        Err(e) if e.contains("503") => rotate_next(s).await,
        other => other,
    }
}

fn rotate_check(s: &RRig) {
    let w = &s.r.w;
    at_rest(
        &w.store,
        &w.plc,
        &w.did,
        &RestView::of_world(w).confirmed_by(&s.tty, 1),
    );
    assert_eq!(w.plc.ops(&w.did).len(), 2, "one rotation op");
    assert_eq!(s.r.plc_atproto_key(), w.vault.public_keys().repo);
    w.clock.advance(11 * SEC);
    let granted = tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(grants_next_tick(&s.r.driver))
    });
    assert!(granted, "the next tick grants");
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_rotate_repo_key() {
    sweep_rotating("rotate_repo_key", false, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (part of the device suite's growth; every mutant runs it): a large build host"]
async fn sweep_rotate_repo_key_double() {
    sweep_rotating("rotate_repo_key double", false, true).await;
}

/// The runtime answers nothing useful to the first release.
#[tokio::test(flavor = "multi_thread")]
async fn sweep_rotate_repo_key_silent_release() {
    sweep_rotating("rotate_repo_key silent_release", true, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (part of the device suite's growth; every mutant runs it): a large build host"]
async fn sweep_rotate_repo_key_silent_release_double() {
    sweep_rotating("rotate_repo_key silent_release double", true, true).await;
}

async fn sweep_rotating(name: &str, silent: bool, double: bool) {
    let sweep = Sweep::new(name, double);
    let swept = if silent {
        sweep
            .run(
                || rrig(true),
                |s: &RRig| s.r.w.store.clone(),
                |s| Box::pin(rotate_through_silence(s, true)),
                |s| Box::pin(rotate_through_silence(s, false)),
                |s, _| rotate_check(s),
            )
            .await
    } else {
        sweep
            .run(
                || rrig(false),
                |s: &RRig| s.r.w.store.clone(),
                |s| Box::pin(rotate_run(s)),
                |s| Box::pin(rotate_next(s)),
                |s, _| rotate_check(s),
            )
            .await
    };
    eprintln!("sweep {name}: {swept:?}");
}

mod support;

use std::sync::{Arc, Mutex};

use futures::StreamExt;
use pdsswarm_core::clock::Clock;
use pdsswarm_core::dagcbor::cid_for_raw;
use pdsswarm_core::lease::{LeaseConfig, DEFAULT_LEASE_NO_RENEWER as LENGTH, DEFAULT_SKEW_MARGIN};
use pdsswarm_core::repo::Repo;
use pdsswarm_core::tid::Tid;
use pdsswarm_core::Cid;
use pdsswarm_device::attach::{adopt, attach, hydrate_only, rebuild, AccountStrip, AttachError};
use pdsswarm_device::lease_driver::{LeaseDriver, Tick};
use pdsswarm_device::replica::Replica;
use pdsswarm_device::store::Store;
use pdsswarm_device::vault::Vault;
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::testkit::{self, TestRuntime};
use serde_json::{json, Value};
use support::*;

struct Device {
    dev: Dev,
    vault: Arc<Vault>,
    store: Arc<Mutex<Store>>,
}

impl Device {
    fn new() -> Device {
        let dev = Dev::new(clock());
        let vault = Arc::new(
            Vault::open(
                &dev.dir.path().join("vault"),
                dev.secrets.clone(),
                dev.hw.clone(),
            )
            .unwrap(),
        );
        let store = Arc::new(Mutex::new(
            Store::open(&dev.dir.path().join("state")).unwrap(),
        ));
        Device { dev, vault, store }
    }

    fn client(&self, rt: &TestRuntime) -> Arc<pdsswarm_device::client::RuntimeClient> {
        Arc::new(self.dev.client(rt))
    }

    async fn attach(
        &self,
        rt: &TestRuntime,
        new_account: Option<Value>,
    ) -> Result<u64, AttachError> {
        attach(
            &self.vault,
            &self.store,
            &self.client(rt),
            &did_info(&self.dev),
            DEVICE_ID,
            &*self.dev.clock,
            LeaseConfig::default(),
            new_account,
        )
        .await
    }

    fn replica(&self, rt: &TestRuntime) -> Arc<Replica> {
        Arc::new(Replica::new(
            self.store.clone(),
            self.client(rt),
            self.vault.repo_signer().public(),
            self.dev.clock.clone(),
        ))
    }

    /// Wait out the recovered window an attach starts in (F2), then take the first
    /// lease.
    async fn first_lease(&self, driver: &LeaseDriver) {
        let now = self.dev.clock.now_micros();
        let Tick::Waiting { until } = driver.tick().await.unwrap() else {
            panic!("an attach with no lease state waits")
        };
        assert!(until >= now + LENGTH + DEFAULT_SKEW_MARGIN);
        self.dev.clock.advance(until - now);
        assert!(matches!(driver.tick().await.unwrap(), Tick::Renewed { .. }));
    }

    fn driver(&self, rt: &TestRuntime, replica: Arc<Replica>) -> LeaseDriver {
        LeaseDriver::new(
            self.vault.clone(),
            self.store.clone(),
            self.client(rt),
            replica,
            self.dev.clock.clone(),
            LeaseConfig::default(),
            DEVICE_ID,
            did_info(&self.dev).rotation_keys,
        )
        .unwrap()
    }
}

#[tokio::test]
async fn attach_new_account_serves() {
    let d = Device::new();
    let rt = d.dev.runtime().await;
    d.attach(&rt, Some(json!({"password_hash": cheap_hash(PASSWORD)})))
        .await
        .unwrap();
    let driver = d.driver(&rt, d.replica(&rt));
    d.first_lease(&driver).await;
    let app = App::new(&rt);
    let (s, v) = app
        .get(
            &format!("/xrpc/com.atproto.repo.describeRepo?repo={DID}"),
            None,
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["did"], DID);
    let (s, v) = app.login().await;
    assert_eq!(s, 200, "{v}");
    // The replica has the account's first commit, and the runtime serves it.
    let head = d.store.lock().unwrap().replica_head().unwrap().unwrap();
    assert_eq!(d.client(&rt).get_latest_commit().await.unwrap(), head);
}

#[tokio::test]
async fn attach_refuses_wrong_vault() {
    let d = Device::new();
    let other = Device::new();
    let rt = d.dev.runtime().await;
    // The DID's keys are `d`'s; `other`'s vault controls nothing.
    let mut info = did_info(&d.dev);
    let e = attach(
        &other.vault,
        &other.store,
        &other.client(&rt),
        &info,
        DEVICE_ID,
        &*other.dev.clock,
        LeaseConfig::default(),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(e, AttachError::WrongVault(_)), "{e}");
    // The right rotation key but another repo key.
    info.atproto_key = other.dev.vault.public_keys().repo;
    let e = attach(
        &d.vault,
        &d.store,
        &d.client(&rt),
        &info,
        DEVICE_ID,
        &*d.dev.clock,
        LeaseConfig::default(),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(e, AttachError::WrongVault(_)), "{e}");
    // Nothing was sent: the runtime is still empty.
    assert!(d.client(&rt).get_latest_commit().await.is_err());
}

#[tokio::test]
async fn rebuild_from_device_alone() {
    let d = Device::new();
    let rt1 = d.dev.runtime().await;
    d.attach(&rt1, Some(json!({"password_hash": cheap_hash(PASSWORD)})))
        .await
        .unwrap();
    let replica1 = d.replica(&rt1);
    let driver1 = d.driver(&rt1, replica1.clone());
    d.first_lease(&driver1).await;
    let follow = Following::start(replica1.clone());

    // An app signs in, uploads an image and posts it.
    let app1 = App::new(&rt1);
    let (s, session) = app1.login().await;
    assert_eq!(s, 200, "{session}");
    let access = session["accessJwt"].as_str().unwrap();
    let old_refresh = session["refreshJwt"].as_str().unwrap().to_string();
    let png = b"\x89PNG\r\n\x1a\n not really a png".to_vec();
    let blob = app1.upload_blob(access, png.clone(), "image/png").await;
    let cid = Cid::try_from(blob["ref"]["$link"].as_str().unwrap()).unwrap();
    assert_eq!(cid, cid_for_raw(&png));
    let (s, v) = app1
        .post(
            "/xrpc/com.atproto.repo.createRecord",
            &json!({"repo": DID, "collection": POST, "rkey": "hello", "record": {
                "$type": POST, "text": "hello", "createdAt": "2026-12-21T00:00:00.000Z",
                "embed": {"$type": "app.bsky.embed.images",
                          "images": [{"alt": "", "image": blob}]},
            }}),
            Some(access),
        )
        .await;
    assert_eq!(s, 200, "{v}");

    // A passkey is enrolled; the device mirrors it.
    let mut passkey = Passkey::new();
    let link = d.client(&rt1).passkey_enrol("laptop").await.unwrap();
    let pk_id = passkey.enrol(&app1, &link).await;
    replica1.pull_account_state().await;
    let mirrored = d.store.lock().unwrap().account_state().unwrap().unwrap();
    assert_eq!(mirrored["passkeys"][0]["id"], pk_id);

    // The replica catches up, blob included.
    let (latest, _) = d.client(&rt1).get_latest_commit().await.unwrap();
    until("replica head", || {
        d.store.lock().unwrap().replica_head().unwrap().map(|h| h.0) == Some(latest)
    })
    .await;
    until("replica blob", || {
        d.store.lock().unwrap().blob(&cid).unwrap().is_some()
    })
    .await;
    follow.stop().await;
    let last_seq = d.store.lock().unwrap().cursor().unwrap().unwrap();
    let old_lease_end = driver1.status().await.unwrap().expires.unwrap() + DEFAULT_SKEW_MARGIN;

    // The runtime and its bucket are gone.
    rt1.cut();
    drop(rt1);

    // A new, empty runtime on the same DID, rebuilt from the device.
    let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
    rebuild(
        &d.vault,
        &d.store,
        &d.client(&rt2),
        &did_info(&d.dev),
        DEVICE_ID,
        &*d.dev.clock,
        LeaseConfig::default(),
    )
    .await
    .unwrap();
    let replica2 = d.replica(&rt2);
    let driver2 = d.driver(&rt2, replica2.clone());
    // A new bucket is a new holder, and this process did not issue the old lease
    // (F6): a recovered wait, which covers the old lease.
    let Tick::Waiting { until: t } = driver2.tick().await.unwrap() else {
        panic!()
    };
    assert_eq!(t, d.dev.clock.now_micros() + LENGTH + DEFAULT_SKEW_MARGIN);
    assert!(t >= old_lease_end);
    let now = d.dev.clock.now_micros();
    d.dev.clock.advance(t - now);
    assert!(matches!(
        driver2.tick().await.unwrap(),
        Tick::Renewed { .. }
    ));
    let follow = Following::start(replica2);

    let app2 = App::new(&rt2);
    // The post is served.
    let (s, v) = app2
        .get(
            &format!("/xrpc/com.atproto.repo.getRecord?repo={DID}&collection={POST}&rkey=hello"),
            None,
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["value"]["text"], "hello");
    // The blob is served, with its MIME type.
    assert_eq!(
        d.client(&rt2).get_blob(&cid).await.unwrap(),
        ("image/png".to_string(), png)
    );
    // The password works.
    let (s, v) = app2.login().await;
    assert_eq!(s, 200, "{v}");
    // The passkey signs in.
    assert_eq!(passkey.sign_in(&app2).await, Ok(200));
    // Sessions from the old runtime do not survive a rebuild from the device alone.
    let (s, _) = app2
        .post(
            "/xrpc/com.atproto.server.refreshSession",
            &json!({}),
            Some(&old_refresh),
        )
        .await;
    assert_ne!(s, 200);
    // The new runtime's firehose starts above the last seq the device saw.
    let mut frames = d.client(&rt2).subscribe(Some(0)).await.unwrap();
    let first = tokio::time::timeout(std::time::Duration::from_secs(5), frames.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(first.seq().unwrap() > last_seq, "{first:?} vs {last_seq}");
    assert_eq!(
        d.store.lock().unwrap().halt().unwrap(),
        None,
        "the follower accepts the rebuilt runtime"
    );
    follow.stop().await;
}

/// F2 (decided 2026-12-21): with no stored lease state, attach starts recovered: an
/// unknown lease may exist, so nothing is granted before length + skew.
#[tokio::test]
async fn attach_with_no_lease_state_waits_length_plus_skew() {
    let d = Device::new();
    let rt = d.dev.runtime().await;
    let start = d.dev.clock.now_micros();
    d.attach(&rt, Some(json!({"password_hash": cheap_hash(PASSWORD)})))
        .await
        .unwrap();
    let driver = d.driver(&rt, d.replica(&rt));
    let end = start + LENGTH + DEFAULT_SKEW_MARGIN;
    match driver.tick().await.unwrap() {
        Tick::Waiting { until } => assert_eq!(until, end),
        t => panic!("{t:?}"),
    }
    d.dev.clock.advance(end - 1 - start);
    assert!(matches!(driver.tick().await.unwrap(), Tick::Waiting { .. }));
    let id = d.client(&rt).identity().await.unwrap();
    assert!(id.needs_lease, "nothing granted at length + skew - 1 µs");
    assert_eq!(id.holder_epoch, None);
    d.dev.clock.advance(1);
    assert!(matches!(driver.tick().await.unwrap(), Tick::Renewed { .. }));
}

/// The account's first lease, through a driver over `d` and `rt`; the follower runs.
async fn leased(d: &Device, rt: &TestRuntime) -> (Arc<Replica>, LeaseDriver, Following) {
    let replica = d.replica(rt);
    let driver = d.driver(rt, replica.clone());
    d.first_lease(&driver).await;
    let follow = Following::start(replica.clone());
    (replica, driver, follow)
}

/// F4: a rebuild makes the device's copy the runtime's, so it clears a halt.
#[tokio::test]
async fn rebuild_from_halted_replica_resumes_following() {
    let d = Device::new();
    let rt1 = d.dev.runtime().await;
    d.attach(&rt1, None).await.unwrap();
    let (_, _, follow) = leased(&d, &rt1).await;
    follow.stop().await;
    d.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_halt("test: the old runtime lied"))
        .unwrap();
    rt1.cut();
    drop(rt1);

    let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
    rebuild(
        &d.vault,
        &d.store,
        &d.client(&rt2),
        &did_info(&d.dev),
        DEVICE_ID,
        &*d.dev.clock,
        LeaseConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(d.store.lock().unwrap().halt().unwrap(), None);
    let (_, _, follow) = leased(&d, &rt2).await;
    d.dev.clock.advance(SEC);
    let h = d.client(&rt2).write(&[post("after")], None).await.unwrap();
    until("the replica follows the rebuilt runtime", || {
        d.store.lock().unwrap().replica_head().unwrap() == Some((h.commit, h.rev))
    })
    .await;
    assert_eq!(d.store.lock().unwrap().halt().unwrap(), None);
    follow.stop().await;
}

/// Everything attach may change in the store, for before/after comparison.
fn snapshot(store: &Mutex<Store>) -> String {
    let s = store.lock().unwrap();
    format!(
        "{:?}",
        (
            s.replica_head().unwrap(),
            s.cursor().unwrap(),
            s.device_list().unwrap(),
            s.issuer_state()
                .unwrap()
                .map(|x| serde_json::to_string(&x).unwrap()),
            s.holder_state()
                .unwrap()
                .map(|x| serde_json::to_string(&x).unwrap()),
            s.account_state().unwrap(),
            s.halt().unwrap(),
            s.snapshot_rev().unwrap(),
        )
    )
}

/// F5: a step after hydrate that fails (here the account state upload) leaves the
/// store as it was, for a new account and for a rebuild.
#[tokio::test]
async fn failed_step_after_hydrate_leaves_store_unchanged() {
    // A new account: the password hash is not one the runtime accepts.
    let d = Device::new();
    let rt = d.dev.runtime().await;
    let before = snapshot(&d.store);
    let e = d
        .attach(&rt, Some(json!({"password_hash": "not a hash"})))
        .await
        .unwrap_err();
    assert!(matches!(e, AttachError::Client(_)), "{e}");
    assert_eq!(snapshot(&d.store), before);
    // The runtime got the repo, but nothing was activated.
    assert!(d.client(&rt).get_latest_commit().await.is_ok());

    // A rebuild: the mirrored account state is refused by the new runtime.
    let d = Device::new();
    let rt1 = d.dev.runtime().await;
    d.attach(&rt1, None).await.unwrap();
    let (_, _, follow) = leased(&d, &rt1).await;
    follow.stop().await;
    d.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_account_state(&json!({"password_hash": "not a hash"})))
        .unwrap();
    rt1.cut();
    let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
    let before = snapshot(&d.store);
    rebuild(
        &d.vault,
        &d.store,
        &d.client(&rt2),
        &did_info(&d.dev),
        DEVICE_ID,
        &*d.dev.clock,
        LeaseConfig::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        snapshot(&d.store),
        before,
        "the cursor still names the old runtime's log"
    );
}

/// HIGH-10: a rebuild never quietly builds a runtime without a blob the replica says
/// it holds. With the file gone and the old runtime gone too, it fails naming the
/// blob, and the store stays as it was.
#[tokio::test]
async fn rebuild_with_a_missing_blob_file_fails_naming_it() {
    let d = Device::new();
    let rt1 = d.dev.runtime().await;
    d.attach(&rt1, None).await.unwrap();
    let (_, _, follow) = leased(&d, &rt1).await;
    follow.stop().await;
    let bytes = b"a photo".to_vec();
    let cid = cid_for_raw(&bytes);
    d.store
        .lock()
        .unwrap()
        .put_blob(&cid, "image/jpeg", &bytes)
        .unwrap();
    std::fs::remove_file(d.dev.dir.path().join("state/blobs").join(cid.to_string())).unwrap();
    rt1.cut();
    drop(rt1);
    let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
    let before = snapshot(&d.store);
    let e = rebuild_on(&d, &rt2).await.unwrap_err();
    assert!(e.to_string().contains(&cid.to_string()), "{e}");
    assert_eq!(snapshot(&d.store), before);
}

/// B5: a rebuild sends the stored device list while it still matches the vault: no
/// Touch ID (the rotation key, which needs the user, signs nothing).
#[tokio::test]
async fn rebuild_reuses_device_list_without_rotation_key() {
    let d = Device::new();
    let rt1 = d.dev.runtime().await;
    d.attach(&rt1, None).await.unwrap();
    let list = d.store.lock().unwrap().device_list().unwrap().unwrap();
    let (_, _, follow) = leased(&d, &rt1).await;
    follow.stop().await;
    rt1.cut();

    // Every use of a key that needs the user now fails.
    d.dev.hw.cancel_presence(true);
    let fresh = Device::new();
    fresh.dev.hw.cancel_presence(true);
    let rt0 = fresh.dev.runtime().await;
    assert!(
        fresh.attach(&rt0, None).await.is_err(),
        "with no stored list, attach must sign one"
    );

    let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
    rebuild(
        &d.vault,
        &d.store,
        &d.client(&rt2),
        &did_info(&d.dev),
        DEVICE_ID,
        &*d.dev.clock,
        LeaseConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(d.store.lock().unwrap().device_list().unwrap(), Some(list));
    let issuer = d.store.lock().unwrap().issuer_state().unwrap().unwrap();
    assert!(
        issuer.current().is_some(),
        "the old lease is kept, not voided"
    );
}

/// A runtime started again on the same bucket (same holder), or a stand-in.
async fn adopt_rig() -> (Device, TestRuntime, Following) {
    let d = Device::new();
    let rt1 = d.dev.runtime().await;
    d.attach(&rt1, None).await.unwrap();
    let (_, _, follow) = leased(&d, &rt1).await;
    (d, rt1, follow)
}

/// B3: adopt checks the holder and the head, signs nothing, and writes `with`.
#[tokio::test]
async fn adopt_refuses_a_behind_runtime() {
    let (d, rt1, follow) = adopt_rig().await;
    follow.stop().await;
    let before = snapshot(&d.store);
    let signs = d.dev.hw.sign_count();

    // Another bucket: another holder.
    let other = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
    let e = adopt(&d.store, &d.client(&other), |tx| tx.set_halt("written"))
        .await
        .unwrap_err();
    assert!(matches!(e, AttachError::WrongHolder(_)), "{e}");

    // The replica ahead of the runtime (a device commit it never got).
    let saved = d.store.lock().unwrap().replica_head().unwrap().unwrap();
    d.dev.clock.advance(SEC);
    d.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            let repo = Repo::load(&*tx, saved.0)
                .map_err(|e| pdsswarm_device::store::StoreError::Repo(e.to_string()))?;
            let rev = Tid::from_parts(d.dev.clock.now_micros(), 0);
            let (next, _) = repo
                .apply_writes(tx, &[post("ahead")], &*d.vault.repo_signer(), rev)
                .map_err(|e| pdsswarm_device::store::StoreError::Repo(e.to_string()))?;
            tx.set_replica_head(&next.head, &next.commit.rev)
        })
        .unwrap();
    let rt1b = testkit::respawn(&rt1).await;
    let e = adopt(&d.store, &d.client(&rt1b), |tx| tx.set_halt("written"))
        .await
        .unwrap_err();
    assert!(matches!(e, AttachError::Behind { .. }), "{e}");
    assert_eq!(d.store.lock().unwrap().halt().unwrap(), None);

    // At the replica's head: adopted, `with` written, nothing signed.
    d.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_replica_head(&saved.0, &saved.1))
        .unwrap();
    assert_eq!(snapshot(&d.store), before);
    adopt(&d.store, &d.client(&rt1b), |tx| tx.set_halt("written"))
        .await
        .unwrap();
    assert_eq!(
        d.store.lock().unwrap().halt().unwrap().as_deref(),
        Some("written")
    );
    assert_eq!(d.dev.hw.sign_count(), signs);
}

/// N1: the drill's hydrate sends the replica, the stored list, the blobs and the
/// account state less what is stripped; it grants nothing and writes nothing.
#[tokio::test]
async fn hydrate_only_grants_nothing_and_writes_nothing() {
    let d = Device::new();
    let rt1 = d.dev.runtime().await;
    d.attach(&rt1, Some(json!({"password_hash": cheap_hash(PASSWORD)})))
        .await
        .unwrap();
    let (_, _, follow) = leased(&d, &rt1).await;
    follow.stop().await;
    d.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            tx.set_account_state(&json!({
                "password_hash": cheap_hash(PASSWORD),
                "preferences": [{"$type": "app.bsky.actor.defs#savedFeedsPref"}],
                "passkeys": [],
                "passkey_user_id": "u1",
            }))
        })
        .unwrap();
    let before = snapshot(&d.store);
    let signs = d.dev.hw.sign_count();

    let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
    let c2 = d.client(&rt2);
    hydrate_only(
        &d.vault,
        &d.store,
        &c2,
        &did_info(&d.dev),
        &*d.dev.clock,
        AccountStrip {
            password_hash: true,
            passkeys: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(snapshot(&d.store), before, "nothing written");
    assert_eq!(d.dev.hw.sign_count(), signs, "nothing signed");
    let id = c2.identity().await.unwrap();
    assert!(id.needs_lease);
    assert_eq!(id.holder_epoch, None);
    let (head, _) = c2.get_latest_commit().await.unwrap();
    assert_eq!(
        Some(head),
        d.store.lock().unwrap().replica_head().unwrap().map(|h| h.0)
    );
    let account = c2.account_state().await.unwrap();
    assert!(account.get("password_hash").is_none(), "{account}");
    assert!(account.get("passkey_user_id").is_none(), "{account}");
    assert_eq!(account["preferences"].as_array().unwrap().len(), 1);
}

/// B5, the other side (mutants at fd05e72): a stored device list that no longer
/// matches the DID, the vault or this device is signed again on a rebuild, with a
/// version above the stale one's.
#[tokio::test]
async fn rebuild_resigns_a_stale_device_list() {
    use pdsswarm_core::devices::{Device as Listed, DeviceList, DeviceListBody};
    type Stale = fn(&mut DeviceListBody, &pdsswarm_device::vault::VaultKeys);
    let cases: [(&str, Stale); 6] = [
        ("another DID", |b, _| {
            b.did = "did:plc:someoneelse0000000000".into()
        }),
        ("another lease key", |b, k| b.lease_key = k.control.clone()),
        ("another control key", |b, k| {
            b.devices[0].control_key = k.lease.clone()
        }),
        ("another device id", |b, _| b.devices[0].id = "phone".into()),
        ("this device missing", |b, k| {
            b.devices = vec![Listed {
                id: "phone".into(),
                control_key: k.control.clone(),
            }]
        }),
        ("a second device", |b, k| {
            b.devices.push(Listed {
                id: "phone".into(),
                control_key: k.lease.clone(),
            })
        }),
    ];
    for (why, stale) in cases {
        let d = Device::new();
        let rt1 = d.dev.runtime().await;
        d.attach(&rt1, None).await.unwrap();
        let (_, _, follow) = leased(&d, &rt1).await;
        follow.stop().await;
        rt1.cut();

        let keys = d.vault.public_keys();
        let mut body = d.store.lock().unwrap().device_list().unwrap().unwrap().body;
        stale(&mut body, &keys);
        // A version a little ahead of the device clock: the new one goes above it.
        body.version = d.dev.clock.now_micros() + 60_000_000;
        let bad = DeviceList::sign(body, &*d.vault.rotation_signer("test")).unwrap();
        d.store
            .lock()
            .unwrap()
            .transaction(|tx| tx.set_device_list(&bad))
            .unwrap();

        let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
        rebuild(
            &d.vault,
            &d.store,
            &d.client(&rt2),
            &did_info(&d.dev),
            DEVICE_ID,
            &*d.dev.clock,
            LeaseConfig::default(),
        )
        .await
        .unwrap_or_else(|e| panic!("{why}: {e}"));
        let list = d.store.lock().unwrap().device_list().unwrap().unwrap();
        assert_ne!(list, bad, "{why}: signed again");
        assert_eq!(list.body.version, bad.body.version + 1, "{why}");
        assert_eq!(list.body.did, did_info(&d.dev).did, "{why}");
        assert_eq!(list.body.lease_key, keys.lease, "{why}");
        assert_eq!(list.body.devices.len(), 1, "{why}");
        assert_eq!(
            list.control_key(DEVICE_ID),
            Some(keys.control.as_str()),
            "{why}"
        );
    }
}

/// A stored list whose signature does not verify is signed again too.
#[tokio::test]
async fn rebuild_resigns_a_list_that_does_not_verify() {
    let d = Device::new();
    let rt1 = d.dev.runtime().await;
    d.attach(&rt1, None).await.unwrap();
    let (_, _, follow) = leased(&d, &rt1).await;
    follow.stop().await;
    rt1.cut();
    let mut bad = d.store.lock().unwrap().device_list().unwrap().unwrap();
    bad.sig[10] ^= 0xff;
    d.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_device_list(&bad))
        .unwrap();
    let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
    rebuild(
        &d.vault,
        &d.store,
        &d.client(&rt2),
        &did_info(&d.dev),
        DEVICE_ID,
        &*d.dev.clock,
        LeaseConfig::default(),
    )
    .await
    .unwrap();
    let list = d.store.lock().unwrap().device_list().unwrap().unwrap();
    assert_ne!(list.sig, bad.sig);
    list.verify(&did_info(&d.dev).rotation_keys, d.dev.clock.now_micros())
        .unwrap();
}

/// A loopback runtime that answers every request with `body` (only `_health`, which
/// reads its `version`, and the hydrate are reached: the attach checks its seq before
/// anything else).
async fn answering(body: Value) -> (String, tokio::task::JoinHandle<()>) {
    answering_as("application/json", body.to_string()).await
}

/// [`answering`], with `body` sent as `content_type`.
async fn answering_as(content_type: &str, body: String) -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let content_type = content_type.to_string();
    let server = tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let body = body.clone();
            let content_type = content_type.clone();
            tokio::spawn(async move {
                // Read the request: headers, then Content-Length bytes.
                let mut buf = Vec::new();
                let mut chunk = [0u8; 65536];
                loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                    let len = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .map_or(0, |v| v.trim().parse::<usize>().unwrap());
                    if buf.len() >= end + 4 + len {
                        break;
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    (url, server)
}

/// Review S2: the seq a hydrate answer names is checked before it is stored: one
/// beyond the clock or at or above 2^53 refuses the attach, and the store is left as
/// it was (no cursor, no replica).
#[tokio::test]
async fn attach_refuses_a_hydrate_seq_beyond_the_clock() {
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    let d = Device::new();
    let now = d.dev.clock.now_micros();
    for far in [now + MAX_FUTURE_SKEW + 1, 1u64 << 53] {
        let (url, server) = answering(json!({
            "version": pdsswarm_runtime::VERSION,
            "head": {
                "commit": cid_for_raw(b"x").to_string(),
                "rev": Tid::from_parts(now, 0).to_string(),
                "seq": far,
            }
        }))
        .await;
        let client = pdsswarm_device::client::RuntimeClient::new(
            &url,
            "pds.example.com",
            DID,
            DEVICE_ID,
            d.vault.control_signer().into(),
            d.dev.clock.clone(),
        );
        let before = snapshot(&d.store);
        let r = attach(
            &d.vault,
            &d.store,
            &client,
            &did_info(&d.dev),
            DEVICE_ID,
            &*d.dev.clock,
            LeaseConfig::default(),
            Some(json!({"password_hash": "x"})),
        )
        .await;
        assert!(matches!(r, Err(AttachError::BadSeq(_))), "{far}: {r:?}");
        assert_eq!(snapshot(&d.store), before, "{far}: nothing stored");
        assert_eq!(d.store.lock().unwrap().cursor().unwrap(), None);
        server.abort();
    }
}

/// An attached device whose stored cursor is set to `cursor`, its runtime gone, and a
/// fresh runtime to rebuild on, on the same hostname.
async fn with_cursor(cursor: impl Fn(u64) -> u64) -> (Device, TestRuntime, u64) {
    let d = Device::new();
    let rt1 = d.dev.runtime().await;
    d.attach(&rt1, None).await.unwrap();
    let (_, _, follow) = leased(&d, &rt1).await;
    follow.stop().await;
    let c = cursor(d.dev.clock.now_micros());
    d.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_cursor(&rt1.hostname, c))
        .unwrap();
    rt1.cut();
    drop(rt1);
    let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
    (d, rt2, c)
}

async fn rebuild_on(d: &Device, rt: &TestRuntime) -> Result<u64, AttachError> {
    rebuild(
        &d.vault,
        &d.store,
        &d.client(rt),
        &did_info(&d.dev),
        DEVICE_ID,
        &*d.dev.clock,
        LeaseConfig::default(),
    )
    .await
}

/// Review S2 (decided 2026-12-26): a stored cursor beyond the clock is never clamped.
/// An hour ahead, a rebuild on the same hostname is refused, naming when it becomes
/// possible (the cursor less the skew, in UTC), with nothing stored; once the
/// clock reaches that, it succeeds, and the new runtime's seqs carry on from the
/// cursor.
#[tokio::test]
async fn review_rebuild_with_a_cursor_beyond_the_clock() {
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    const HOUR: u64 = 3600 * 1_000_000;
    let (d, rt2, cursor) = with_cursor(|now| now + MAX_FUTURE_SKEW + HOUR).await;
    let before = snapshot(&d.store);
    let e = rebuild_on(&d, &rt2).await.unwrap_err();
    let until = cursor - MAX_FUTURE_SKEW;
    let when = pdsswarm_core::plc::format_rfc3339_millis(until);
    assert!(
        matches!(&e, AttachError::CursorWaits { until: u, .. } if *u == until),
        "{e:?}"
    );
    assert!(e.to_string().contains(&when), "{e}");
    assert_eq!(snapshot(&d.store), before);
    // Still a moment early: refused.
    d.dev.clock.advance(until - d.dev.clock.now_micros() - 1);
    assert!(matches!(
        rebuild_on(&d, &rt2).await,
        Err(AttachError::CursorWaits { .. })
    ));
    d.dev.clock.advance(1);
    let seq = rebuild_on(&d, &rt2).await.unwrap();
    // The hydrate takes `max(floor, now)` (an internal entry, never emitted): every
    // seq the firehose emits after it is above the cursor.
    assert_eq!(seq, cursor, "never backwards");
}

/// Review S2: more than a day ahead, or at or above 2^53, a rebuild on the same
/// hostname is refused outright and names `pdsswarm move-hostname`.
#[tokio::test]
async fn rebuild_with_a_cursor_far_beyond_the_clock_names_a_move() {
    const DAY: u64 = 24 * 3600 * 1_000_000;
    type Far = fn(u64) -> u64;
    let cases: [Far; 3] = [|now| now + 2 * DAY, |now| now + DAY + 1, |_| 1u64 << 53];
    for far in cases {
        let (d, rt2, cursor) = with_cursor(far).await;
        let before = snapshot(&d.store);
        let e = rebuild_on(&d, &rt2).await.unwrap_err();
        assert!(
            matches!(e, AttachError::CursorMove { .. }),
            "{cursor}: {e:?}"
        );
        assert!(e.to_string().contains("pdsswarm move-hostname"), "{e}");
        assert_eq!(snapshot(&d.store), before);
    }
    // A day ahead exactly still waits.
    let (d, rt2, _) = with_cursor(|now| now + DAY).await;
    assert!(matches!(
        rebuild_on(&d, &rt2).await,
        Err(AttachError::CursorWaits { .. })
    ));
}

async fn drill_hydrate(
    d: &Device,
    client: &pdsswarm_device::client::RuntimeClient,
) -> Result<u64, AttachError> {
    hydrate_only(
        &d.vault,
        &d.store,
        client,
        &did_info(&d.dev),
        &*d.dev.clock,
        AccountStrip::default(),
    )
    .await
}

/// Review N6: the drill's hydrate applies the same-hostname cursor rule: a stored cursor
/// beyond the clock waits (naming when), one more than a day ahead names a move, and
/// neither hydrates the runtime.
#[tokio::test]
async fn drill_hydrate_refuses_a_cursor_beyond_the_clock() {
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    const HOUR: u64 = 3600 * 1_000_000;
    let (d, rt2, cursor) = with_cursor(|now| now + MAX_FUTURE_SKEW + HOUR).await;
    let r = drill_hydrate(&d, &d.client(&rt2)).await;
    assert!(
        matches!(r, Err(AttachError::CursorWaits { until, .. }) if until == cursor - MAX_FUTURE_SKEW),
        "{r:?}"
    );
    assert!(rt2.state.writer.read().repo.is_none(), "not hydrated");
    let (d, rt2, _) = with_cursor(|now| now + 48 * HOUR).await;
    let r = drill_hydrate(&d, &d.client(&rt2)).await;
    assert!(matches!(r, Err(AttachError::CursorMove { .. })), "{r:?}");
    assert!(rt2.state.writer.read().repo.is_none(), "not hydrated");
}

/// Review N6: the drill checks the seq its hydrate answer names: one beyond the clock,
/// or at or above 2^53, fails the drill.
#[tokio::test]
async fn drill_hydrate_refuses_a_hydrate_seq_beyond_the_clock() {
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    let (d, _rt2, _) = with_cursor(|now| now).await;
    let now = d.dev.clock.now_micros();
    for far in [now + MAX_FUTURE_SKEW + 1, 1u64 << 53] {
        let (url, server) = answering(json!({
            "version": pdsswarm_runtime::VERSION,
            "head": {
                "commit": cid_for_raw(b"x").to_string(),
                "rev": Tid::from_parts(now, 0).to_string(),
                "seq": far,
            }
        }))
        .await;
        let client = pdsswarm_device::client::RuntimeClient::new(
            &url,
            "pds.example.com",
            DID,
            DEVICE_ID,
            d.vault.control_signer().into(),
            d.dev.clock.clone(),
        );
        let r = drill_hydrate(&d, &client).await;
        assert!(matches!(r, Err(AttachError::BadSeq(_))), "{far}: {r:?}");
        server.abort();
    }
}

/// Review S7: a rebuild on the hostname the device follows floors at that hostname's
/// mark, which a cleared cursor (adopt_runtime, resync, the join, failover's adopt) no
/// longer shows: the new runtime's seqs never start below the highest seen there. The
/// drill's hydrate floors the same way.
#[tokio::test]
async fn review3_cleared_cursor_then_rebuild_on_the_same_hostname() {
    for (clear, drill) in [(false, false), (true, true), (true, false)] {
        let d = Device::new();
        let rt1 = d.dev.runtime().await;
        d.attach(&rt1, None).await.unwrap();
        let (_, _, follow) = leased(&d, &rt1).await;
        follow.stop().await;
        let now = d.dev.clock.now_micros();
        let high = now + 200 * 1_000_000; // within MAX_FUTURE_SKEW: an accepted seq
        let dep = pdsswarm_device::store::Deployment {
            app: "app-a".into(),
            bucket: "b".into(),
            key_id: "k".into(),
            policy_arn: "p".into(),
            base_url: "http://x".into(),
            hostname: "a.example.com".into(),
            region: "iad".into(),
            image_digest: "sha256:0".into(),
            previous: None,
            created_at: now,
        };
        d.store
            .lock()
            .unwrap()
            .transaction(|tx| {
                tx.set_deployment(&dep)?;
                tx.set_cursor("a.example.com", high)?;
                if clear {
                    tx.clear_cursor()?; // as adopt_runtime / resync does
                }
                Ok(())
            })
            .unwrap();
        let mark = d.store.lock().unwrap().seq_mark("a.example.com").unwrap();
        assert_eq!(mark, high);
        rt1.cut();
        drop(rt1);
        let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
        let seq = if drill {
            drill_hydrate(&d, &d.client(&rt2)).await.unwrap()
        } else {
            rebuild_on(&d, &rt2).await.unwrap()
        };
        // The runtime takes max(floor, now): at the floor exactly, as an internal entry.
        assert!(
            seq >= high,
            "clear={clear} drill={drill}: {seq} below the mark {high}"
        );
    }
}

/// Review S8: with no deployment recorded (a manual `pdsswarm attach`), the mark is kept
/// for the hostname the attach followed (the control token's audience): a cleared
/// cursor still floors a rebuild there, and the drill's hydrate, at the highest seq seen.
#[tokio::test]
async fn review4_cleared_cursor_no_deployment() {
    for drill in [false, true] {
        let d = Device::new();
        let rt1 = d.dev.runtime().await;
        d.attach(&rt1, None).await.unwrap();
        let (_, _, follow) = leased(&d, &rt1).await;
        follow.stop().await;
        let now = d.dev.clock.now_micros();
        let high = now + 200 * 1_000_000; // within MAX_FUTURE_SKEW: an accepted seq
        d.store
            .lock()
            .unwrap()
            .transaction(|tx| {
                tx.set_cursor(&rt1.hostname, high)?;
                tx.clear_cursor()
            })
            .unwrap();
        assert_eq!(d.store.lock().unwrap().current_deployment().unwrap(), None);
        rt1.cut();
        drop(rt1);
        let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
        let c = d.client(&rt2);
        let seq = if drill {
            drill_hydrate(&d, &c).await.unwrap()
        } else {
            rebuild_on(&d, &rt2).await.unwrap()
        };
        assert!(seq >= high, "drill={drill}: {seq} below the mark {high}");
    }
}

/// Review S8: a manual attach, then `resync --accept-runtime` (which clears the
/// cursor), then a reopened store: a rebuild on the same hostname floors at the mark.
#[tokio::test]
async fn manual_attach_resync_reopen_then_rebuild_keeps_the_mark() {
    let d = Device::new();
    let rt1 = d.dev.runtime().await;
    d.attach(&rt1, None).await.unwrap();
    let (replica, _, follow) = leased(&d, &rt1).await;
    follow.stop().await;
    let high = d.dev.clock.now_micros() + 200 * 1_000_000;
    d.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_cursor(&rt1.hostname, high))
        .unwrap();
    // The runtime moves past the replica, which then takes the runtime's repo.
    d.dev.clock.advance(1_000_000);
    d.client(&rt1).write(&[post("remote")], None).await.unwrap();
    replica.adopt_runtime().await.unwrap();
    assert_eq!(d.store.lock().unwrap().cursor().unwrap(), None);
    *d.store.lock().unwrap() = Store::open(&d.dev.dir.path().join("state")).unwrap();
    let hostname = d.client(&rt1).hostname.clone();
    assert_eq!(d.store.lock().unwrap().current_deployment().unwrap(), None);
    assert_eq!(d.store.lock().unwrap().seq_mark(&hostname).unwrap(), high);
    rt1.cut();
    drop(rt1);
    let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
    let seq = rebuild_on(&d, &rt2).await.unwrap();
    assert!(seq >= high, "{seq} below the mark {high}");
}

/// Review S10: the cursor has moved to another hostname's log (a move), and a manual
/// rebuild still targets the hostname served before (its client from `config.toml`):
/// the rebuild floors at the attaching hostname's own mark too, never below the
/// highest seq seen there. The drill's hydrate floors the same way.
#[tokio::test]
async fn a_rebuild_onto_a_previously_served_hostname_floors_at_its_mark() {
    for drill in [false, true] {
        let d = Device::new();
        let rt1 = d.dev.runtime().await;
        d.attach(&rt1, None).await.unwrap();
        let (_, _, follow) = leased(&d, &rt1).await;
        follow.stop().await;
        let now = d.dev.clock.now_micros();
        let high = now + 200 * 1_000_000; // within MAX_FUTURE_SKEW: an accepted seq
        d.store
            .lock()
            .unwrap()
            .transaction(|tx| {
                tx.set_cursor(&rt1.hostname, high)?;
                tx.set_cursor("other.example.com", now)
            })
            .unwrap();
        assert_eq!(
            d.store.lock().unwrap().seq_mark(&rt1.hostname).unwrap(),
            high
        );
        rt1.cut();
        drop(rt1);
        let rt2 = testkit::spawn(d.dev.did_data(), d.dev.clock.clone(), Bucket::memory()).await;
        let seq = if drill {
            drill_hydrate(&d, &d.client(&rt2)).await.unwrap()
        } else {
            rebuild_on(&d, &rt2).await.unwrap()
        };
        assert!(seq >= high, "drill={drill}: {seq} below the mark {high}");
    }
}

/// What an older runtime reports: an older version, none, or one that does not parse.
// 0.3.0 reports no maximum lease (decision 7, 2026-12-28).
const OLD_VERSIONS: [Option<&str>; 4] = [Some("0.2.9"), Some("0.3.0"), None, Some("three")];

/// A6-1: the refusal of a runtime older than the device needs names the minimum and
/// the remedy.
fn refused_as_old<T: std::fmt::Debug>(r: Result<T, AttachError>, v: Option<&str>) {
    let m = r.unwrap_err().to_string();
    assert!(m.contains("older than this device needs"), "{v:?}: {m}");
    assert!(
        m.contains(pdsswarm_device::provision::image::MIN_RUNTIME_VERSION),
        "{m}"
    );
    assert!(m.contains("pdsswarm failover"), "{m}");
    assert!(m.contains("pdsswarm rebuild"), "{m}");
}

/// A6-1: an attach checks the runtime's `_health` version first, and refuses an older
/// runtime (a missing or unparseable version is older) before anything is signed, sent
/// or stored.
#[tokio::test]
async fn attach_refuses_a_runtime_older_than_the_device_needs() {
    for v in OLD_VERSIONS {
        let d = Device::new();
        let rt = d.dev.runtime().await;
        rt.report_version(v);
        let before = snapshot(&d.store);
        let signs = d.dev.hw.sign_count();
        refused_as_old(d.attach(&rt, None).await, v);
        assert_eq!(snapshot(&d.store), before, "{v:?}");
        assert_eq!(d.dev.hw.sign_count(), signs, "{v:?}: nothing signed");
        assert!(rt.state.writer.read().repo.is_none(), "{v:?}: not hydrated");
    }
    // The current version attaches.
    let d = Device::new();
    let rt = d.dev.runtime().await;
    rt.report_version(Some(pdsswarm_runtime::VERSION));
    d.attach(&rt, None).await.unwrap();
}

/// A6-1: a rebuild, plain or stripped (a move's), refuses an older runtime with the
/// store unchanged.
#[tokio::test]
async fn rebuild_refuses_a_runtime_older_than_the_device_needs() {
    for v in OLD_VERSIONS {
        let (d, rt2, _) = with_cursor(|now| now).await;
        rt2.report_version(v);
        let before = snapshot(&d.store);
        refused_as_old(rebuild_on(&d, &rt2).await, v);
        refused_as_old(
            pdsswarm_device::attach::rebuild_stripped(
                &d.vault,
                &d.store,
                &d.client(&rt2),
                &did_info(&d.dev),
                DEVICE_ID,
                &*d.dev.clock,
                LeaseConfig::default(),
                AccountStrip::default(),
                None,
                |tx| tx.set_halt("written"),
            )
            .await,
            v,
        );
        assert_eq!(snapshot(&d.store), before, "{v:?}");
        assert!(
            rt2.state.writer.read().repo.is_none(),
            "{v:?}: not hydrated"
        );
    }
}

/// A6-1: adopting a runtime on the lease's bucket (a graceful or waiting failover)
/// refuses an older one, `with` unwritten.
#[tokio::test]
async fn adopt_refuses_a_runtime_older_than_the_device_needs() {
    let (d, rt1, follow) = adopt_rig().await;
    follow.stop().await;
    let rt1b = testkit::respawn(&rt1).await;
    for v in OLD_VERSIONS {
        rt1b.report_version(v);
        refused_as_old(
            adopt(&d.store, &d.client(&rt1b), |tx| tx.set_halt("written")).await,
            v,
        );
        assert_eq!(d.store.lock().unwrap().halt().unwrap(), None, "{v:?}");
    }
    rt1b.report_version(Some(pdsswarm_runtime::VERSION));
    adopt(&d.store, &d.client(&rt1b), |tx| tx.set_halt("written"))
        .await
        .unwrap();
}

/// A6-1: the drill's hydrate refuses an older runtime and sends it nothing.
#[tokio::test]
async fn drill_hydrate_refuses_a_runtime_older_than_the_device_needs() {
    for v in OLD_VERSIONS {
        let (d, rt2, _) = with_cursor(|now| now).await;
        rt2.report_version(v);
        refused_as_old(drill_hydrate(&d, &d.client(&rt2)).await, v);
        assert!(
            rt2.state.writer.read().repo.is_none(),
            "{v:?}: not hydrated"
        );
    }
}

/// A6-R5: a `_health` that answers 200 with a body that is not JSON (a proxy's "OK", a
/// page) names no version: the runtime is refused as older, not reported unreachable.
#[tokio::test]
async fn a_health_answer_that_is_not_json_is_an_old_runtime() {
    let d = Device::new();
    for (ctype, body) in [
        ("text/plain", "OK"),
        ("text/html", "<html></html>"),
        ("application/json", ""),
    ] {
        let (url, server) = answering_as(ctype, body.to_string()).await;
        let client = pdsswarm_device::client::RuntimeClient::new(
            &url,
            "pds.example.com",
            DID,
            DEVICE_ID,
            d.vault.control_signer().into(),
            d.dev.clock.clone(),
        );
        let r = attach(
            &d.vault,
            &d.store,
            &client,
            &did_info(&d.dev),
            DEVICE_ID,
            &*d.dev.clock,
            LeaseConfig::default(),
            None,
        )
        .await;
        refused_as_old(r, Some(body));
        server.abort();
    }
}

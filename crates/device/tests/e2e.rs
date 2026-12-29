//! The device's whole life on one account: attach, renew, a runtime restart, online
//! and offline writes, hand-back, and a rebuild from the device alone.

mod support;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt;
use pdsswarm_core::clock::Clock;
use pdsswarm_core::frame::Frame;
use pdsswarm_core::lease::{LeaseConfig, DEFAULT_SKEW_MARGIN};
use pdsswarm_core::sync::Action;
use pdsswarm_device::attach::{attach, DidInfo};
use pdsswarm_device::daemon::{self, Config, Daemon, Intervals};
use pdsswarm_device::ipc;
use pdsswarm_device::lease_driver::Tick;
use pdsswarm_device::store::Store;
use pdsswarm_device::vault::Vault;
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::testkit::{self, MockPlc, TestRuntime};
use serde_json::{json, Value};
use support::*;

const HOUR: u64 = 3600 * SEC;

fn record(text: &str) -> Value {
    json!({"$type": POST, "text": text, "createdAt": "2026-12-21T00:00:00.000Z"})
}

async fn write(sock: &Path, rkey: &str) -> Value {
    ipc::call(
        sock,
        "write",
        json!({"action": "create", "collection": POST, "rkey": rkey, "record": record(rkey)}),
    )
    .await
    .unwrap()
}

async fn status(sock: &Path) -> Value {
    ipc::call(sock, "status", json!({})).await.unwrap()
}

/// The record paths created on `rt`'s firehose from the start, in order, with their
/// revs, up to the commit `head`.
async fn firehose_creates(dev: &Dev, rt: &TestRuntime, head: &str) -> Vec<(String, String)> {
    let mut frames = dev.client(rt).subscribe(Some(0)).await.unwrap();
    let mut out = Vec::new();
    loop {
        let f = tokio::time::timeout(Duration::from_secs(5), frames.next())
            .await
            .expect("the firehose reaches the head")
            .unwrap()
            .unwrap();
        if let Frame::Commit { event, .. } = f {
            for op in &event.ops {
                if op.action == Action::Create {
                    out.push((op.path.clone(), event.rev.to_string()));
                }
            }
            if event.commit.to_string() == head {
                return out;
            }
        }
    }
}

async fn get_record(rt: &TestRuntime, rkey: &str) -> (u16, Value) {
    App::new(rt)
        .get(
            &format!("/xrpc/com.atproto.repo.getRecord?repo={DID}&collection={POST}&rkey={rkey}"),
            None,
        )
        .await
}

#[tokio::test]
async fn device_lifecycle() {
    let dev = Dev::new(clock());
    let plc = MockPlc::start().await;
    plc.set(dev.did_data());

    // ---- Attach, resolving the DID from PLC as `pdsswarm attach --plc` does.
    let data: Value = reqwest::get(format!("{}/{DID}/data", plc.url))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let did = DidInfo {
        did: DID.into(),
        rotation_keys: serde_json::from_value(data["rotationKeys"].clone()).unwrap(),
        atproto_key: data["verificationMethods"]["atproto"]
            .as_str()
            .unwrap()
            .into(),
    };
    let rt = dev.runtime().await;
    let vault = Arc::new(
        Vault::open(
            &dev.dir.path().join("vault"),
            dev.secrets.clone(),
            dev.hw.clone(),
        )
        .unwrap(),
    );
    let state_dir = dev.dir.path().join("state");
    let store = Arc::new(Mutex::new(Store::open(&state_dir).unwrap()));
    attach(
        &vault,
        &store,
        &dev.client(&rt),
        &did,
        DEVICE_ID,
        &*dev.clock,
        LeaseConfig::default(),
        Some(json!({"password_hash": cheap_hash(PASSWORD)})),
    )
    .await
    .unwrap();

    // ---- The daemon takes the first lease.
    let cfg = Config {
        did: did.did.clone(),
        rotation_keys: did.rotation_keys.clone(),
        atproto_key: did.atproto_key.clone(),
        runtime: rt.url.clone(),
        hostname: rt.hostname.clone(),
        device_id: DEVICE_ID.into(),
        always_on: false,
        plc: None,
        provider: None,
    };
    let sock = ipc::socket_path(dev.dir.path(), vault.vault_id());
    let daemon = Daemon::new(
        vault.clone(),
        store.clone(),
        dev.clock.clone(),
        &state_dir,
        cfg,
        // Only the first lease tick runs by itself; the test ticks from then on.
        Intervals {
            lease_tick: Duration::from_secs(3600),
            account_pull: Duration::from_secs(3600),
            blob_sweep: Duration::from_secs(3600),
            recovery_watch: Duration::from_secs(3600),
        },
    )
    .unwrap();
    let (d, s) = (daemon.clone(), sock.clone());
    let task = tokio::spawn(async move { daemon::run(d, &s).await.unwrap() });
    let holder = dev.client(&rt).identity().await.unwrap().holder_id;
    // With no lease state, the attach starts recovered: length + skew first (F2).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !sock.exists() || status(&sock).await["waiting_until"].is_null() {
        assert!(tokio::time::Instant::now() < deadline, "no recovered wait");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let st = status(&sock).await;
    let wait_end = st["waiting_until"].as_u64().unwrap();
    assert!(st["holder"].is_null(), "{st}");
    dev.clock.advance(wait_end - dev.clock.now_micros());
    assert!(matches!(
        daemon.lease_tick().await.unwrap(),
        pdsswarm_device::lease_driver::Tick::Renewed { .. }
    ));
    while status(&sock).await["holder"] != holder {
        assert!(tokio::time::Instant::now() < deadline, "no first lease");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // ---- An app posts.
    let app = App::new(&rt);
    let (s, session) = app.login().await;
    assert_eq!(s, 200, "{session}");
    let (s, v) = app
        .post(
            "/xrpc/com.atproto.repo.createRecord",
            &json!({"repo": DID, "collection": POST, "rkey": "app-1", "record": record("app-1")}),
            Some(session["accessJwt"].as_str().unwrap()),
        )
        .await;
    assert_eq!(s, 200, "{v}");

    // ---- The daemon renews twice: each time less than half the lease is left.
    let mut epochs = Vec::new();
    for _ in 0..2 {
        dev.clock.advance(13 * HOUR);
        match daemon.lease_tick().await.unwrap() {
            Tick::Renewed { epoch } => epochs.push(epoch),
            t => panic!("{t:?}"),
        }
    }
    assert!(epochs[0] < epochs[1]);
    assert!(matches!(daemon.lease_tick().await.unwrap(), Tick::Held));

    // ---- The runtime restarts on its bucket and is leased again at once.
    let rt = {
        let next = testkit::respawn(&rt).await;
        drop(rt);
        next
    };
    let id = dev.client(&rt).identity().await.unwrap();
    assert_eq!(id.holder_id, holder, "the holder is the bucket");
    assert!(id.needs_lease);
    assert!(matches!(
        daemon.lease_tick().await.unwrap(),
        Tick::Renewed { .. }
    ));
    assert!(!dev.client(&rt).identity().await.unwrap().needs_lease);

    // ---- Online, the device's write goes through the runtime, which signs it.
    let signs = dev.hw.sign_count();
    let v = write(&sock, "dev-1").await;
    assert_eq!(v["outcome"], "written", "{v}");

    // ---- Cut off: two writes queue; nothing is signed before expiry + skew.
    rt.cut();
    for rkey in ["dev-2", "dev-3"] {
        let v = write(&sock, rkey).await;
        assert_eq!(v["outcome"], "queued", "{v}");
    }
    let st = status(&sock).await;
    assert_eq!(
        (st["queued"].clone(), st["provisional"].clone()),
        (json!(2), json!(0))
    );
    let end = st["expires"].as_u64().unwrap() + DEFAULT_SKEW_MARGIN;
    match daemon.lease_tick().await.unwrap() {
        Tick::Waiting { until: u } => assert_eq!(u, end),
        t => panic!("{t:?}"),
    }
    dev.clock.advance(end - 1 - dev.clock.now_micros());
    assert!(matches!(
        daemon.lease_tick().await.unwrap(),
        Tick::Waiting { .. }
    ));
    assert_eq!(status(&sock).await["provisional"], 0);
    let head_before = store.lock().unwrap().replica_head().unwrap().unwrap();
    dev.clock.advance(1);
    match daemon.lease_tick().await.unwrap() {
        Tick::Signed { commits } => assert_eq!(commits, 2),
        t => panic!("{t:?}"),
    }
    let st = status(&sock).await;
    assert_eq!(
        (st["queued"].clone(), st["provisional"].clone()),
        (json!(0), json!(2))
    );
    assert_eq!(st["holder"], DEVICE_ID);
    // The lease key signed the device's lease; the replica has not moved.
    assert!(dev.hw.sign_count() > signs);
    assert_eq!(
        store.lock().unwrap().replica_head().unwrap().unwrap(),
        head_before
    );

    // ---- Healed: rebase, push, release, regrant.
    rt.heal();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let head = loop {
        match daemon.lease_tick().await.unwrap() {
            Tick::HandedBack { head, .. } => break head,
            t => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "no hand-back: {t:?}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };
    let st = status(&sock).await;
    assert_eq!(st["holder"], holder);
    assert_eq!(
        (st["queued"].clone(), st["provisional"].clone()),
        (json!(0), json!(0))
    );
    assert_eq!(dev.client(&rt).get_latest_commit().await.unwrap().0, head);

    // ---- Every record is on the firehose once, in rev order.
    let creates = firehose_creates(&dev, &rt, &head.to_string()).await;
    let paths: Vec<&str> = creates.iter().map(|(p, _)| p.as_str()).collect();
    let want: Vec<String> = ["app-1", "dev-1", "dev-2", "dev-3"]
        .iter()
        .map(|r| format!("{POST}/{r}"))
        .collect();
    assert_eq!(paths, want);
    assert!(creates.windows(2).all(|w| w[0].1 < w[1].1), "{creates:?}");

    // The replica follows the runtime to the head.
    let s2 = store.clone();
    until("the replica reaches the head", || {
        s2.lock().unwrap().replica_head().unwrap().unwrap().0 == head
    })
    .await;

    // ---- The runtime and its bucket are gone; rebuild onto a fresh one.
    rt.cut();
    drop(rt);
    let fresh = testkit::spawn(plc_did_data(&plc), dev.clock.clone(), Bucket::memory()).await;
    let v = ipc::call(
        &sock,
        "rebuild",
        json!({"runtime": fresh.url, "hostname": fresh.hostname}),
    )
    .await
    .unwrap();
    assert!(v["seq"].as_u64().is_some(), "{v}");
    // A new bucket is a new holder: the old runtime's lease runs out first.
    let end = match daemon.lease_tick().await.unwrap() {
        Tick::Waiting { until } => until,
        t => panic!("{t:?}"),
    };
    dev.clock.advance(end - dev.clock.now_micros());
    assert!(matches!(
        daemon.lease_tick().await.unwrap(),
        Tick::Renewed { .. }
    ));

    // ---- Everything is served.
    for rkey in ["app-1", "dev-1", "dev-2", "dev-3"] {
        let (s, v) = get_record(&fresh, rkey).await;
        assert_eq!(s, 200, "{rkey}: {v}");
        assert_eq!(v["value"]["text"], rkey);
    }
    let (s, v) = App::new(&fresh).login().await;
    assert_eq!(s, 200, "{v}");
    let v = write(&sock, "after-rebuild").await;
    assert_eq!(v["outcome"], "written", "{v}");
    let st = status(&sock).await;
    assert_eq!(st["runtime"], fresh.url);
    assert_eq!(st["halted"], Value::Null);

    daemon.shutdown();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
}

/// The DID as the mock PLC holds it, for a fresh runtime.
fn plc_did_data(plc: &MockPlc) -> pdsswarm_runtime::identity::DidData {
    plc.get(DID).expect("the DID is in the mock PLC")
}

mod support;

use std::sync::Arc;

use futures::StreamExt;
use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::dagcbor::atjson_to_ipld;
use pdsswarm_core::frame::Frame;
use pdsswarm_core::lease::LeaseError;
use pdsswarm_core::repo::WriteOp;
use pdsswarm_runtime::bucket::{Bucket, LogEntryKind};
use pdsswarm_runtime::holder::holder_id;
use pdsswarm_runtime::writer::{Write, WriteError};
use reqwest::StatusCode;
use serde_json::{json, Value};
use support::*;
use tokio_tungstenite::tungstenite::Message;

const POST: &str = "app.bsky.feed.post";

fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(T))
}

fn post_write(rkey: &str) -> Write {
    Write::new(WriteOp::Create {
        collection: POST.into(),
        rkey: rkey.into(),
        record: atjson_to_ipld(&json!({"$type": POST, "text": rkey})).unwrap(),
    })
}

/// A hydrated, registered runtime on `bucket` (no lease yet).
async fn runtime(bucket: &Bucket, clock: &Arc<FakeClock>, device: &TestDevice) -> TestRuntime {
    let rt = spawn_runtime(bucket.clone(), clock.clone(), resolver_for(device)).await;
    if rt.state.writer.read().repo.is_none() {
        rt.hydrate_direct(device).await;
    }
    if rt.state.device_list().is_none() {
        rt.register(device).await;
    }
    rt
}

fn is_holder_id(id: &str) -> bool {
    id.len() == 29
        && id.starts_with("rt-")
        && id[3..]
            .bytes()
            .all(|b| b"abcdefghijklmnopqrstuvwxyz234567".contains(&b))
}

#[tokio::test]
async fn holder_id_created_once() {
    let bucket = Bucket::memory();
    let (a, b) = tokio::join!(holder_id(&bucket), holder_id(&bucket));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a, b);
    assert!(is_holder_id(&a), "{a}");
    assert_eq!(holder_id(&bucket).await.unwrap(), a);
    // Two processes on one bucket report the bucket's id and their own instance ids.
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let r1 = spawn_runtime(bucket.clone(), clock.clone(), resolver_for(&device)).await;
    let r2 = spawn_runtime(bucket.clone(), clock.clone(), resolver_for(&device)).await;
    let (i1, i2) = (r1.identity().await, r2.identity().await);
    assert_eq!(i1["holder_id"], a.as_str());
    assert_eq!(i2["holder_id"], a.as_str());
    assert_ne!(i1["instance_id"], i2["instance_id"]);
    // Another bucket, another holder.
    assert_ne!(holder_id(&Bucket::memory()).await.unwrap(), a);
}

#[tokio::test]
async fn restarted_runtime_is_renewed_at_once() {
    let clock = clock();
    let mut device = TestDevice::new(clock.clone());
    let bucket = Bucket::memory();
    let rt = runtime(&bucket, &clock, &device).await;
    rt.grant(&mut device).await;
    drop(rt);
    // A new process on the bucket, at the same instant: the same holder, so the device
    // may renew to it at once. Its key slot is empty, so the grant carries the key.
    let rt = runtime(&bucket, &clock, &device).await;
    let id = rt.identity().await;
    let head = rt.state.writer.read().repo.as_ref().map(|r| r.commit.rev);
    let (s, v) = rt
        .post(
            "/control/v1/grant",
            &json!({"lease": device.renew(&id)["lease"]}),
            None,
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("KeyRequired")),
        "{v}"
    );
    let g = device.grant_at(&id, head);
    let (s, v) = rt.post("/control/v1/grant", &g, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    rt.state
        .writer
        .apply(vec![post_write("after-restart")], None)
        .await
        .unwrap();
}

#[tokio::test]
async fn new_bucket_is_a_new_holder() {
    let clock = clock();
    let mut device = TestDevice::new(clock.clone());
    let a = runtime(&Bucket::memory(), &clock, &device).await;
    a.grant(&mut device).await;
    let b = runtime(&Bucket::memory(), &clock, &device).await;
    let id_b = b.identity().await;
    assert_ne!(id_b["holder_id"], a.identity().await["holder_id"]);
    let holder = id_b["holder_id"].as_str().unwrap();
    let cur = device.issuer.current().cloned().unwrap();
    let err = device
        .issuer
        .issue(holder, clock.now_micros(), None, &device.keys.lease)
        .unwrap_err();
    assert!(matches!(err, LeaseError::NotExpired { .. }), "{err:?}");
    // Not even at expiry: the skew margin still runs.
    clock.set(cur.expires);
    assert!(device
        .issuer
        .issue(holder, clock.now_micros(), None, &device.keys.lease)
        .is_err());
    clock.set(cur.expires + device.issuer.skew_for(&cur) + 1);
    device
        .issuer
        .issue(holder, clock.now_micros(), None, &device.keys.lease)
        .unwrap();
}

#[tokio::test]
async fn two_processes_one_bucket_never_fork() {
    let clock = clock();
    let mut device = TestDevice::new(clock.clone());
    let bucket = Bucket::memory();
    let a = runtime(&bucket, &clock, &device).await;
    let b = runtime(&bucket, &clock, &device).await;
    a.grant(&mut device).await;
    b.grant(&mut device).await;
    let run = |rt: &TestRuntime, tag: &'static str| {
        let w = rt.state.writer.clone();
        async move {
            let mut out = Vec::new();
            for i in 0..8 {
                out.push(w.apply(vec![post_write(&format!("{tag}{i}"))], None).await);
                tokio::task::yield_now().await;
            }
            out
        }
    };
    let (ra, rb) = tokio::join!(run(&a, "a"), run(&b, "b"));
    let all: Vec<_> = ra.iter().chain(rb.iter()).collect();
    let ok = all.iter().filter(|r| r.is_ok()).count();
    assert!(ok > 0);
    assert!(
        all.iter().any(|r| matches!(r, Err(WriteError::HeadMoved))),
        "one writer is fenced"
    );
    for r in &all {
        assert!(matches!(r, Ok(_) | Err(WriteError::HeadMoved)), "{r:?}");
    }
    // The log is one chain: each commit's `since` is the rev before it.
    let log = bucket.read_log_from(0).await.unwrap();
    let mut prev = None;
    let mut commits = 0;
    for e in &log {
        match &e.kind {
            LogEntryKind::Hydrate { rev, .. } => prev = Some(*rev),
            LogEntryKind::Commit { event, .. } => {
                assert_eq!(event.since, prev, "entry {}", e.n);
                assert!(Some(event.rev) > prev);
                prev = Some(event.rev);
                commits += 1;
            }
            _ => {}
        }
    }
    assert_eq!(
        commits, ok,
        "every accepted commit, and only those, is in the log"
    );
}

#[tokio::test]
async fn control_write_commits_and_emits() {
    let clock = clock();
    let mut device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock.clone(), resolver_for(&device)).await;
    rt.ready(&mut device).await;
    let mut ws = rt.subscribe(None).await;
    let body = json!({"writes": [
        {"$type": "com.atproto.repo.applyWrites#create", "collection": POST, "rkey": "w1",
         "value": {"$type": POST, "text": "from the device"}},
        {"$type": "com.atproto.repo.applyWrites#create", "collection": POST,
         "value": {"$type": POST, "text": "no rkey"}},
    ]});
    // Device tokens only, for this path.
    let (s, _) = rt.post("/control/v1/write", &body, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let tok = device.device_token("POST /control/v1/grant");
    let (s, _) = rt.post("/control/v1/write", &body, Some(&tok)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let tok = device.device_token("POST /control/v1/write");
    let (s, v) = rt.post("/control/v1/write", &body, Some(&tok)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let head = rt.state.writer.read().repo.as_ref().unwrap().head;
    assert_eq!(v["commit"]["cid"], head.to_string());
    let results = v["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(
        results[0]["uri"],
        format!("at://{DID}/{POST}/w1").as_str(),
        "{v}"
    );
    assert_eq!(
        results[0]["$type"],
        "com.atproto.repo.applyWrites#createResult"
    );
    // A swap that does not match is refused and changes nothing.
    let stale = json!({"writes": body["writes"].clone(), "swapCommit": "bafyreievaxfmw7drb3ixcjp4y3ftm2pi3xfgzdgyv5vdd5vtzvsgatbqta"});
    let tok = device.device_token("POST /control/v1/write");
    let (s, v) = rt.post("/control/v1/write", &stale, Some(&tok)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidSwap"))
    );

    // The commit is on the firehose.
    let frame = loop {
        let Some(Ok(Message::Binary(b))) = ws.next().await else {
            panic!("socket closed");
        };
        if let Frame::Commit { event, .. } = Frame::decode(&b).unwrap() {
            break event;
        }
    };
    assert_eq!(frame.commit, head);
    assert_eq!(frame.ops.len(), 2);
}

/// A2-R7: the control write's upsert is a create where the record is absent and an
/// update where it exists, decided by the writer.
#[tokio::test]
async fn control_write_upsert_creates_then_updates() {
    let clock = clock();
    let mut device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock.clone(), resolver_for(&device)).await;
    rt.ready(&mut device).await;
    for text in ["first", "second"] {
        let body = json!({"writes": [
            {"$type": "pdsswarm.control.write#upsert", "collection": POST, "rkey": "u1",
             "value": {"$type": POST, "text": text}},
        ]});
        let tok = device.device_token("POST /control/v1/write");
        let (s, v) = rt.post("/control/v1/write", &body, Some(&tok)).await;
        assert_eq!(s, StatusCode::OK, "{text}: {v}");
        assert_eq!(
            v["results"][0]["uri"],
            format!("at://{DID}/{POST}/u1").as_str(),
            "{v}"
        );
    }
    let (s, v) = rt
        .get(
            &format!("/xrpc/com.atproto.repo.getRecord?repo={DID}&collection={POST}&rkey=u1"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["value"]["text"], "second");
}

#[tokio::test]
async fn control_write_read_only_without_lease() {
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let rt = runtime(&Bucket::memory(), &clock, &device).await;
    let body = json!({"writes": [
        {"$type": "com.atproto.repo.applyWrites#delete", "collection": POST, "rkey": "x"},
    ]});
    let tok = device.device_token("POST /control/v1/write");
    let (s, v): (StatusCode, Value) = rt.post("/control/v1/write", &body, Some(&tok)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("RepoReadOnly")),
        "{v}"
    );
    assert!(rt.state.bucket.read_log_from(0).await.unwrap().len() == 1);
}

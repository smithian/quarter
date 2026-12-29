//! End to end, in process: PLC and the AppView are local mocks, buckets are in memory.

mod support;

use std::sync::Arc;
use std::time::Duration;

use pdsswarm_core::clock::FakeClock;
use pdsswarm_core::dagcbor::cid_for_raw;
use pdsswarm_core::tid::Tid;
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::identity::{DidResolver, PlcResolver};
use reqwest::StatusCode;
use serde_json::{json, Value};
use support::*;

const POST: &str = "app.bsky.feed.post";
const TIMELINE: &str = "/xrpc/app.bsky.feed.getTimeline";

struct Net {
    clock: Arc<FakeClock>,
    device: TestDevice,
    _plc: MockPlc,
    appview: MockAppView,
    resolver: Arc<dyn DidResolver>,
}

/// The device, a mock PLC directory that knows its DID and the AppView, and the AppView.
async fn net() -> Net {
    let clock = Arc::new(FakeClock::new(T));
    let device = TestDevice::new(clock.clone());
    let plc = MockPlc::start().await;
    plc.set(device.did_data());
    let appview = MockAppView::appview().await;
    plc.set(appview.did_data());
    let resolver: Arc<dyn DidResolver> = Arc::new(PlcResolver::new(&plc.url));
    Net {
        clock,
        device,
        _plc: plc,
        appview,
        resolver,
    }
}

impl Net {
    async fn runtime(&self, bucket: Bucket) -> TestRuntime {
        spawn_runtime(bucket, self.clock.clone(), self.resolver.clone()).await
    }
}

async fn login(rt: &TestRuntime) -> String {
    let (s, v) = rt.login(DID, "pw").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["accessJwt"].as_str().unwrap().to_string()
}

async fn post(rt: &TestRuntime, tok: &str, text: &str) -> (StatusCode, Value) {
    let rec = json!({"$type": POST, "text": text, "createdAt": "2026-12-14T00:00:00.000Z"});
    rt.post(
        "/xrpc/com.atproto.repo.createRecord",
        &json!({"repo": DID, "collection": POST, "record": rec}),
        Some(tok),
    )
    .await
}

fn last_seq(rt: &TestRuntime) -> u64 {
    rt.state.writer.read().last_seq
}

/// Past the end of `rt`'s lease plus the skew margin: when the device may issue anew.
fn lease_over(n: &Net, rt: &TestRuntime) -> u64 {
    let expires = rt.state.lease.lock().unwrap().current().unwrap().expires;
    expires + n.device.issuer.config().skew_margin_micros + SEC
}

async fn get_bytes(rt: &TestRuntime, path: &str) -> Vec<u8> {
    let resp = rt
        .http
        .get(format!("{}{path}", rt.url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{path}");
    resp.bytes().await.unwrap().to_vec()
}

#[tokio::test]
async fn full_lifecycle() {
    let mut n = net().await;
    let rt = n.runtime(Bucket::memory()).await;
    // 1. Hydrate, subscribe, activate, grant.
    let (_, _, car) = device_repo(&n.device.keys);
    let (s, v) = rt.hydrate(&n.device, &car, 0).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut ws = rt.subscribe(None).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    rt.activate(&n.device).await;
    rt.grant(&mut n.device).await;
    assert_eq!(rt.identity().await["needs_lease"], false);
    // 2. The app sets a password through the device, logs in and posts.
    rt.set_password(&n.device, "pw").await;
    let tok = login(&rt).await;
    let (s, v) = post(&rt, &tok, "hello").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let first = v["commit"]["cid"].clone();
    // 3. The firehose: #identity, #account, #sync, then the #commit.
    let mut seqs = Vec::new();
    for t in ["#identity", "#account", "#sync", "#commit"] {
        let (h, body) = next_frame(&mut ws).await.unwrap();
        assert_eq!(h["t"], t, "{body}");
        seqs.push(body["seq"].as_u64().unwrap());
    }
    assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
    // 4. The lease expires: writes stop, reads through the AppView go on.
    n.clock.set(lease_over(&n, &rt));
    let tok = login(&rt).await;
    let (s, v) = post(&rt, &tok, "late").await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("RepoReadOnly")),
        "{v}"
    );
    let (s, v) = rt.get(TIMELINE, Some(&tok)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["served_by"], APPVIEW_DID);
    assert_eq!(n.appview.requests().len(), 1);
    // 5. The device takes the lease, signs offline, pushes, then hands the lease back.
    let base = rt.state.writer.read().clone();
    let head_rev = base.repo.as_ref().unwrap().commit.rev;
    let lease = n.device.takeover(Some(head_rev));
    n.clock.advance(SEC);
    let offline = n.device.offline_commits(&base, 1, &n.device.keys.repo);
    let tok_push = n.device.device_token("POST /control/v1/push");
    let (s, v) = rt
        .post(
            "/control/v1/push",
            &n.device.push_body(&lease, &offline),
            Some(&tok_push),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (h, body) = next_frame(&mut ws).await.unwrap();
    assert_eq!(h["t"], "#commit");
    assert_eq!(
        body["commit"],
        json!({"$link": offline[0].commit.to_string()})
    );
    let mac = n.device.id.clone();
    n.device
        .issuer
        .release(&mac, Some(offline[0].rev), &n.device.keys.repo)
        .unwrap();
    n.clock.advance(SEC);
    rt.grant(&mut n.device).await;
    let (s, v) = post(&rt, &tok, "back").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let rev = Tid::parse(v["commit"]["rev"].as_str().unwrap()).unwrap();
    assert!(rev > offline[0].rev);
    let (h, body) = next_frame(&mut ws).await.unwrap();
    assert_eq!(h["t"], "#commit");
    assert_eq!(body["since"], offline[0].rev.to_string());
    assert!(body["seq"].as_u64().unwrap() > *seqs.last().unwrap());
    assert_ne!(body["commit"], first);
}

#[tokio::test]
async fn restart_comes_back_read_only() {
    let mut n = net().await;
    let bucket = Bucket::memory();
    let a = n.runtime(bucket.clone()).await;
    let tok = a.ready(&mut n.device).await;
    let (s, v) = post(&a, &tok, "one").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let uri = v["uri"].as_str().unwrap().to_string();
    post(&a, &tok, "two").await;
    let seq_a = last_seq(&a);
    // A restart on the same bucket: no key, no lease.
    let b = n.runtime(bucket.clone()).await;
    let id = b.identity().await;
    assert_eq!(id["needs_lease"], true);
    let rkey = uri.rsplit('/').next().unwrap();
    let (s, v) = b
        .get(
            &format!("/xrpc/com.atproto.repo.getRecord?repo={DID}&collection={POST}&rkey={rkey}"),
            None,
        )
        .await;
    assert_eq!(
        (s, v["value"]["text"].as_str()),
        (StatusCode::OK, Some("one")),
        "{v}"
    );
    // The session secret lives in the bucket, so the app's session survives.
    let (s, v) = post(&b, &tok, "three").await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("RepoReadOnly")),
        "{v}"
    );
    let (s, v) = b.get(TIMELINE, Some(&tok)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("KeyUnavailable")),
        "{v}"
    );
    // The old process is gone; once its lease has run out the device grants the new one.
    n.clock.set(lease_over(&n, &a));
    b.grant(&mut n.device).await;
    let tok = login(&b).await;
    let (s, v) = post(&b, &tok, "three").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(last_seq(&b) > seq_a);
    let (s, _) = b.get(TIMELINE, Some(&tok)).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn rebuild_from_device_alone() {
    let mut n = net().await;
    let a = n.runtime(Bucket::memory()).await;
    let tok = a.ready(&mut n.device).await;
    // A post with an image.
    let png = b"\x89PNG rebuild".to_vec();
    let resp = a
        .http
        .post(format!("{}/xrpc/com.atproto.repo.uploadBlob", a.url))
        .bearer_auth(&tok)
        .header("content-type", "image/png")
        .body(png.clone())
        .send()
        .await
        .unwrap();
    let blob: Value = resp.json().await.unwrap();
    // And one uploaded but never referenced (a draft): listBlobs lists every stored blob
    // (decided 2026-12-18), so the device replicates it too.
    let draft = b"\x89PNG draft, never posted".to_vec();
    let resp = a
        .http
        .post(format!("{}/xrpc/com.atproto.repo.uploadBlob", a.url))
        .bearer_auth(&tok)
        .header("content-type", "image/png")
        .body(draft.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rec = json!({
        "$type": POST, "text": "pic", "createdAt": "2026-12-14T00:00:00.000Z",
        "embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "", "image": blob["blob"]}]},
    });
    let (s, v) = a
        .post(
            "/xrpc/com.atproto.repo.createRecord",
            &json!({"repo": DID, "collection": POST, "record": rec}),
            Some(&tok),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    post(&a, &tok, "after").await;
    // The device's replica: the repo, its blobs, and the last seq it saw.
    let replica = get_bytes(&a, &format!("/xrpc/com.atproto.sync.getRepo?did={DID}")).await;
    let cid = cid_for_raw(&png).to_string();
    let draft_cid = cid_for_raw(&draft).to_string();
    let mut all = vec![cid.clone(), draft_cid.clone()];
    all.sort();
    let (_, listed) = a
        .get(&format!("/xrpc/com.atproto.sync.listBlobs?did={DID}"), None)
        .await;
    assert_eq!(listed["cids"], json!(all));
    let mut blobs = Vec::new();
    for c in &all {
        let bytes = get_bytes(
            &a,
            &format!("/xrpc/com.atproto.sync.getBlob?did={DID}&cid={c}"),
        )
        .await;
        blobs.push((c.clone(), bytes));
    }
    let seq_floor = last_seq(&a);
    // The runtime ends its lease; then its bucket is lost.
    n.device.release_self(&a).await;
    // A fresh runtime on a fresh, empty bucket, from the device alone. The clock has not
    // moved, so without the floor the new seqs would fall below the old ones.
    let b = n.runtime(Bucket::memory()).await;
    let (s, v) = b.hydrate(&n.device, &replica, seq_floor).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for (c, bytes) in &blobs {
        b.put_blob(&n.device, c, bytes, "image/png").await;
    }
    let mut ws = b.subscribe(None).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    b.activate(&n.device).await;
    b.grant(&mut n.device).await;
    b.set_password(&n.device, "pw").await;
    let tok = login(&b).await;
    assert_eq!(
        get_bytes(&b, &format!("/xrpc/com.atproto.sync.getRepo?did={DID}")).await,
        replica
    );
    assert_eq!(
        get_bytes(
            &b,
            &format!("/xrpc/com.atproto.sync.getBlob?did={DID}&cid={cid}")
        )
        .await,
        png
    );
    assert_eq!(
        get_bytes(
            &b,
            &format!("/xrpc/com.atproto.sync.getBlob?did={DID}&cid={draft_cid}")
        )
        .await,
        draft
    );
    let (_, listed) = b
        .get(&format!("/xrpc/com.atproto.sync.listBlobs?did={DID}"), None)
        .await;
    assert_eq!(listed["cids"], json!(all));
    let (s, v) = post(&b, &tok, "rebuilt").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (h, body) = next_frame(&mut ws).await.unwrap();
    assert_eq!(h["t"], "#identity");
    assert!(
        body["seq"].as_u64().unwrap() > seq_floor,
        "{body} vs {seq_floor}"
    );
    assert!(last_seq(&b) > seq_floor);
}

/// An OAuth app through a runtime's life: passkey sign-in, scoped writes, refresh,
/// the lease ending, and a rebuild from the device alone.
#[tokio::test]
async fn oauth_app_lifecycle() {
    use support::oauth::*;
    let mut n = net().await;
    let lex = MockLexiconAuthority::start().await;
    lex.publish_set(
        "com.example.authBasic",
        json!({
            "type": "permission-set",
            "title": "Post things",
            "permissions": [{"type": "permission", "resource": "repo", "collection": ["com.example.post"]}],
        }),
    );
    let host = MockClientHost::start().await;
    host.serve_standard(&DpopKey::generate());
    let scope = "atproto include:com.example.authBasic";
    let mut md = web_metadata();
    md["scope"] = json!(scope);
    host.serve_json(WEB_CLIENT, &md);
    let opts = || Opts {
        oauth: Some(lex.oauth_deps(&host)),
        ..Opts::default()
    };
    // 1. A device hydrates and grants.
    let a = spawn_runtime_with(
        Bucket::memory(),
        n.clock.clone(),
        n.resolver.clone(),
        opts(),
    )
    .await;
    a.ready(&mut n.device).await;
    // 2. It enrols a passkey through the control channel.
    let mut pk = PasskeyDriver::default();
    pk.enrol(&a, &n.device, "phone").await;
    // 3. The app signs in through the passkey, asking for the permission set.
    let sid = pk.sign_in(&a).await.unwrap();
    let mut app = TestClient::web(n.clock.clone());
    let t = app.login(&a, &sid, scope).await;
    assert_eq!(t["scope"], "atproto repo:com.example.post");
    let at = t["access_token"].as_str().unwrap().to_string();
    // 4. It posts: the commit lands on the firehose.
    let mut ws = a.subscribe(None).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let rec = |c: &str| json!({"repo": DID, "collection": c, "record": {"$type": c, "text": "hi"}});
    let create = "/xrpc/com.atproto.repo.createRecord";
    let r = app.xpost(&a, create, &at, &rec("com.example.post")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let uri = r.body["uri"].as_str().unwrap().to_string();
    let (h, body) = next_frame(&mut ws).await.unwrap();
    assert_eq!(h["t"], "#commit", "{body}");
    let path = body["ops"][0]["path"].as_str().unwrap();
    assert!(uri.ends_with(path), "{uri} {path}");
    // 5. A like is outside what was granted.
    let before = last_seq(&a);
    let r = app.xpost(&a, create, &at, &rec("com.example.like")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert_eq!(last_seq(&a), before);
    // 6. It refreshes.
    let r = app.refresh(&a, t["refresh_token"].as_str().unwrap()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let at = r.body["access_token"].as_str().unwrap().to_string();
    let session = "/xrpc/com.atproto.server.getSession";
    // 7. The lease ends: writes stop, the OAuth session still reads.
    let tok = n.device.device_token("GET /control/v1/account-state");
    let (_, saved) = a.get("/control/v1/account-state", Some(&tok)).await;
    let replica = get_bytes(&a, &format!("/xrpc/com.atproto.sync.getRepo?did={DID}")).await;
    let seq_floor = last_seq(&a);
    n.device.release_self(&a).await;
    let r = app.xpost(&a, create, &at, &rec("com.example.post")).await;
    assert_eq!(r.body["error"], "RepoReadOnly", "{}", r.body);
    let r = app.xrpc(&a, "GET", session, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // 8. A new runtime from the device alone: the passkey still signs in; the old
    // OAuth session is gone, as the spec accepts.
    let b = spawn_runtime_with(
        Bucket::memory(),
        n.clock.clone(),
        n.resolver.clone(),
        opts(),
    )
    .await;
    let (s, v) = b.hydrate(&n.device, &replica, seq_floor).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    b.activate(&n.device).await;
    b.grant(&mut n.device).await;
    let tok = n.device.device_token("POST /control/v1/account-state");
    let (s, v) = b
        .post("/control/v1/account-state", &saved, Some(&tok))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let sid = pk.sign_in(&b).await.unwrap();
    app.nonce = None;
    let r = app.xrpc(&b, "GET", session, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    let r = app.refresh(&b, t["refresh_token"].as_str().unwrap()).await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.body);
    // Signing in again works on the new runtime.
    let mut again = TestClient::web(n.clock.clone());
    let t = again.login(&b, &sid, scope).await;
    let r = again
        .xpost(
            &b,
            create,
            t["access_token"].as_str().unwrap(),
            &rec("com.example.post"),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[test]
fn binary_refuses_to_start_without_config() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_pdsswarm-runtime"))
        .env_clear()
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("PDSSWARM_DID is required"), "{err}");
    // H2: without an explicit bucket it does not start (no in-memory default).
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_pdsswarm-runtime"))
        .env_clear()
        .env("PDSSWARM_DID", DID)
        .env("PDSSWARM_HOSTNAME", "pds.example")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("PDSSWARM_BUCKET_URL is required"), "{err}");
}

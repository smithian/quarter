mod support;

use std::sync::Arc;

use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::dagcbor::cid_for_raw;
use pdsswarm_runtime::bucket::Bucket;
use reqwest::StatusCode;
use serde_json::{json, Value};
use support::*;

const UPLOAD: &str = "/xrpc/com.atproto.repo.uploadBlob";

async fn upload(rt: &TestRuntime, tok: &str, bytes: &[u8], mime: &str) -> (StatusCode, Value) {
    let resp = rt
        .http
        .post(format!("{}{UPLOAD}", rt.url))
        .bearer_auth(tok)
        .header("content-type", mime)
        .body(bytes.to_vec())
        .send()
        .await
        .unwrap();
    let s = resp.status();
    (s, resp.json().await.unwrap_or(Value::Null))
}

async fn ready() -> (Arc<FakeClock>, TestDevice, TestRuntime, String) {
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock.clone(), resolver_for(&device)).await;
    let tok = rt.ready(&mut device).await;
    (clock, device, rt, tok)
}

#[tokio::test]
async fn upload_get_roundtrip_with_immutable_headers() {
    let (_, _, rt, tok) = ready().await;
    let png = b"\x89PNG not really".to_vec();
    let (s, v) = upload(&rt, &tok, &png, "image/png").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cid = cid_for_raw(&png).to_string();
    assert_eq!(
        v,
        json!({"blob": {"$type": "blob", "ref": {"$link": cid}, "mimeType": "image/png", "size": png.len()}})
    );
    let resp = rt
        .http
        .get(format!(
            "{}/xrpc/com.atproto.sync.getBlob?did={DID}&cid={cid}",
            rt.url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let h = resp.headers().clone();
    assert_eq!(h["content-type"], "image/png");
    assert_eq!(h["cache-control"], "public, max-age=31536000, immutable");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["content-security-policy"], "default-src 'none'; sandbox");
    assert_eq!(resp.bytes().await.unwrap().to_vec(), png);
    // Unknown blob; wrong DID.
    let other = cid_for_raw(b"other");
    let (s, e) = rt
        .get(
            &format!("/xrpc/com.atproto.sync.getBlob?did={DID}&cid={other}"),
            None,
        )
        .await;
    assert_eq!(
        (s, e["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("BlobNotFound"))
    );
    let (s, _) = rt
        .get(
            &format!(
                "/xrpc/com.atproto.sync.getBlob?did=did:plc:zzzzzzzzzzzzzzzzzzzzzzzz&cid={cid}"
            ),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Uploads need auth.
    let resp = rt
        .http
        .post(format!("{}{UPLOAD}", rt.url))
        .body(png)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn get_blob_streams_the_body() {
    // HIGH-4: getBlob streams from the bucket instead of buffering the whole blob.
    // The store sends the first chunk and then waits; the client sees that chunk
    // before the rest exists.
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let store = FlakyStore::new();
    let rt = spawn_runtime(Bucket::new(store.clone()), clock, resolver_for(&device)).await;
    let tok = rt.ready(&mut device).await;
    let big: Vec<u8> = (0..3 * TRICKLE_CHUNK + 17)
        .map(|i| (i % 251) as u8)
        .collect();
    let (s, v) = upload(&rt, &tok, &big, "image/png").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cid = cid_for_raw(&big);
    let release = store.trickle_blobs();
    let send = rt
        .http
        .get(format!(
            "{}/xrpc/com.atproto.sync.getBlob?did={DID}&cid={cid}",
            rt.url
        ))
        .send();
    let mut resp = tokio::time::timeout(std::time::Duration::from_secs(5), send)
        .await
        .expect("headers arrive while the store still holds the rest")
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-type"], "image/png");
    assert_eq!(resp.headers()["content-length"], big.len().to_string());
    let mut got = Vec::new();
    while got.len() < TRICKLE_CHUNK {
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), resp.chunk())
            .await
            .expect("the first chunk arrives while the store still holds the rest")
            .unwrap()
            .unwrap();
        got.extend_from_slice(&chunk);
    }
    release.notify_one();
    while let Some(chunk) = resp.chunk().await.unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, big);
}

#[tokio::test]
async fn upload_works_without_lease() {
    let clock = Arc::new(FakeClock::new(T));
    let device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock, resolver_for(&device)).await;
    rt.hydrate_direct(&device).await;
    rt.register(&device).await;
    rt.set_password(&device, "pw").await;
    let (_, v) = rt.login(DID, "pw").await;
    let (s, v) = upload(&rt, v["accessJwt"].as_str().unwrap(), b"data", "text/plain").await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn upload_accepts_service_auth_once() {
    let (clock, device, rt, _) = ready().await;
    let now = clock.now_micros() / SEC;
    let claims = |lxm: &str, aud: &str, jti: &str| json!({"iss": DID, "aud": aud, "lxm": lxm, "iat": now, "exp": now + 1800, "jti": jti});
    let aud = format!("did:web:{HOST}");
    let tok = device.token_with(
        &device.keys.repo,
        claims("com.atproto.repo.uploadBlob", &aud, "j1"),
    );
    let (s, v) = upload(&rt, &tok, b"video", "video/mp4").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = upload(&rt, &tok, b"video", "video/mp4").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "jti replay");
    for bad in [
        device.token_with(
            &device.keys.repo,
            claims("com.atproto.repo.createRecord", &aud, "j2"),
        ),
        device.token_with(
            &device.keys.repo,
            claims("com.atproto.repo.uploadBlob", "did:web:evil.test", "j3"),
        ),
        device.token_with(
            &device.control,
            claims("com.atproto.repo.uploadBlob", &aud, "j4"),
        ),
    ] {
        assert_eq!(
            upload(&rt, &bad, b"video", "video/mp4").await.0,
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn list_blobs_since_rev() {
    let (_, _, rt, tok) = ready().await;
    let mut cids = Vec::new();
    for b in [&b"one"[..], b"two", b"unreferenced"] {
        let (_, v) = upload(&rt, &tok, b, "image/jpeg").await;
        cids.push(v["blob"].clone());
    }
    let mut revs = Vec::new();
    for blob in &cids[..2] {
        let rec = json!({"$type": "app.bsky.feed.post", "text": "", "createdAt": "2026-12-14T00:00:00.000Z",
            "embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "", "image": blob}]}});
        let (s, v) = rt
            .post(
                "/xrpc/com.atproto.repo.createRecord",
                &json!({"repo": DID, "collection": "app.bsky.feed.post", "record": rec}),
                Some(&tok),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        revs.push(v["commit"]["rev"].as_str().unwrap().to_string());
    }
    let link = |i: usize| cids[i]["ref"]["$link"].as_str().unwrap().to_string();
    let rt = &rt;
    let list = |q: String| async move {
        let (s, v) = rt
            .get(
                &format!("/xrpc/com.atproto.sync.listBlobs?did={DID}{q}"),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let mut c: Vec<String> = v["cids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        c.sort();
        (c, v["cursor"].clone())
    };
    // Every stored blob, referenced or not (decided 2026-12-18).
    let mut all = vec![link(0), link(1), link(2)];
    all.sort();
    assert_eq!(list(String::new()).await.0, all, "every stored blob");
    assert_eq!(list(format!("&since={}", revs[0])).await.0, vec![link(1)]);
    assert_eq!(
        list(format!("&since={}", revs[1])).await.0,
        Vec::<String>::new()
    );
    // Paging.
    let (page, cursor) = list("&limit=2".into()).await;
    assert_eq!(page, all[..2]);
    let (rest, cursor) = list(format!("&limit=2&cursor={}", cursor.as_str().unwrap())).await;
    assert_eq!(rest, all[2..]);
    assert!(cursor.is_null());
}

#[tokio::test]
async fn list_blobs_since_on_a_pruned_log_from_a_process_behind_it() {
    // A1-R3: a process whose writer has seen nothing (n = 0) serves listBlobs?since on a
    // log pruned past n + 1; the walk must still start at the oldest entry.
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let bucket = Bucket::memory();
    let rt = spawn_runtime(bucket.clone(), clock.clone(), resolver_for(&device)).await;
    let behind = spawn_runtime(bucket.clone(), clock, resolver_for(&device)).await;
    let tok = rt.ready(&mut device).await;
    let mut revs = Vec::new();
    let mut links = Vec::new();
    for b in [&b"one"[..], b"two"] {
        let (_, v) = upload(&rt, &tok, b, "image/jpeg").await;
        let blob = v["blob"].clone();
        links.push(blob["ref"]["$link"].as_str().unwrap().to_string());
        let rec = json!({"$type": "app.bsky.feed.post", "text": "", "createdAt": "2026-12-14T00:00:00.000Z",
            "embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "", "image": blob}]}});
        let (s, v) = rt
            .post(
                "/xrpc/com.atproto.repo.createRecord",
                &json!({"repo": DID, "collection": "app.bsky.feed.post", "record": rec}),
                Some(&tok),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        revs.push(v["commit"]["rev"].as_str().unwrap().to_string());
    }
    // Retention keeps only the last entry: the commit referencing blob two.
    let last = rt.state.writer.read().n;
    for n in 1..last {
        bucket.delete(&format!("log/{n:020}")).await.unwrap();
    }
    assert_eq!(behind.state.writer.read().n, 0);
    let (s, v) = behind
        .get(
            &format!(
                "/xrpc/com.atproto.sync.listBlobs?did={DID}&since={}",
                revs[0]
            ),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["cids"], json!([links[1]]));
}

#[tokio::test]
async fn control_blob_put_rejects_hash_mismatch() {
    let (_, device, rt, _) = ready().await;
    let put = |cid: String, body: &'static [u8], tok: Option<String>| {
        let mut req = rt
            .http
            .put(format!("{}/control/v1/blob/{cid}", rt.url))
            .header("content-type", "image/webp")
            .body(body);
        if let Some(t) = tok {
            req = req.bearer_auth(t);
        }
        async move { req.send().await.unwrap().status() }
    };
    let good = cid_for_raw(b"right").to_string();
    let tok = || Some(device.device_token(&format!("PUT /control/v1/blob/{good}")));
    assert_eq!(
        put(good.clone(), b"wrong", tok()).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put(good.clone(), b"right", None).await,
        StatusCode::UNAUTHORIZED
    );
    let (s, _) = rt
        .get(
            &format!("/xrpc/com.atproto.sync.getBlob?did={DID}&cid={good}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(put(good.clone(), b"right", tok()).await, StatusCode::OK);
    let resp = rt
        .http
        .get(format!(
            "{}/xrpc/com.atproto.sync.getBlob?did={DID}&cid={good}",
            rt.url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["content-type"], "image/webp");
    assert_eq!(resp.bytes().await.unwrap().to_vec(), b"right");
}

/// F5 (final review): blob uploads are refused before the body is read, so an
/// unauthenticated client cannot make the runtime buffer up to 100 MiB.
#[tokio::test]
async fn blob_uploads_authenticate_before_reading_the_body() {
    let (_, device, rt, _) = ready().await;
    let big = 50 * 1024 * 1024;
    let cid = cid_for_raw(b"x");
    for path in [UPLOAD.to_string(), format!("/control/v1/blob/{cid}")] {
        let method = if path == UPLOAD { "POST" } else { "PUT" };
        assert_eq!(
            rt.send_unfinished(method, &path, None, big).await,
            Some(401),
            "{path}"
        );
        assert_eq!(
            rt.send_unfinished(method, &path, Some("not.a.token"), big)
                .await,
            Some(401),
            "{path}"
        );
    }
    // A token for another blob's path does not do (MED-4).
    let other = cid_for_raw(b"other").to_string();
    let tok = device.device_token(&format!("PUT /control/v1/blob/{other}"));
    assert_eq!(
        rt.send_unfinished("PUT", &format!("/control/v1/blob/{cid}"), Some(&tok), big)
            .await,
        Some(401)
    );
    // An authenticated upload does wait for its body.
    let tok = device.device_token(&format!("PUT /control/v1/blob/{cid}"));
    assert_eq!(
        rt.send_unfinished("PUT", &format!("/control/v1/blob/{cid}"), Some(&tok), big)
            .await,
        None
    );
}

mod support;

use std::sync::Arc;

use pdsswarm_core::clock::FakeClock;
use pdsswarm_runtime::bucket::Bucket;
use reqwest::StatusCode;
use serde_json::{json, Value};
use support::*;

const CREATE: &str = "/xrpc/com.atproto.repo.createRecord";
const PUT: &str = "/xrpc/com.atproto.repo.putRecord";
const DELETE: &str = "/xrpc/com.atproto.repo.deleteRecord";
const APPLY: &str = "/xrpc/com.atproto.repo.applyWrites";
const POST: &str = "app.bsky.feed.post";

struct World {
    device: TestDevice,
    rt: TestRuntime,
    tok: String,
}

async fn world() -> World {
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock, resolver_for(&device)).await;
    let tok = rt.ready(&mut device).await;
    World { device, rt, tok }
}

fn post(text: &str) -> Value {
    json!({"$type": POST, "text": text, "createdAt": "2026-12-14T00:00:00.000Z"})
}

impl World {
    async fn call(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.rt.post(path, &body, Some(&self.tok)).await
    }
    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.rt.get(path, Some(&self.tok)).await
    }
    async fn create(&self, text: &str) -> Value {
        let (s, v) = self
            .call(
                CREATE,
                json!({"repo": DID, "collection": POST, "record": post(text)}),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }
}

fn rkey(uri: &Value) -> String {
    uri.as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn create_get_list_delete_roundtrip() {
    let w = world().await;
    let a = w.create("a").await;
    let uri = a["uri"].as_str().unwrap();
    assert!(uri.starts_with(&format!("at://{DID}/{POST}/")), "{uri}");
    assert!(a["cid"].as_str().unwrap().starts_with("bafyrei"));
    assert!(a["commit"]["cid"].is_string() && a["commit"]["rev"].is_string());
    let k = rkey(&a["uri"]);
    // A link and bytes survive the round trip as DAG-JSON.
    let rec = json!({"$type": POST, "text": "b", "createdAt": "2026-12-14T00:00:00.000Z",
        "embed": {"$type": "x.y", "ref": {"$link": a["cid"]}, "raw": {"$bytes": "AQID"}}});
    let (s, b) = w
        .call(
            CREATE,
            json!({"repo": "alice.test", "collection": POST, "rkey": "b1", "record": rec}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, g) = w
        .get(&format!(
            "/xrpc/com.atproto.repo.getRecord?repo={DID}&collection={POST}&rkey=b1"
        ))
        .await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(g["value"], rec);
    assert_eq!(g["cid"], b["cid"]);
    assert_eq!(g["uri"], b["uri"]);
    // Reads need no auth.
    let (s, _) =
        w.rt.get(
            &format!("/xrpc/com.atproto.repo.getRecord?repo={DID}&collection={POST}&rkey={k}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let list =
        |q: &str| format!("/xrpc/com.atproto.repo.listRecords?repo={DID}&collection={POST}{q}");
    let (s, l) = w.get(&list("")).await;
    assert_eq!(s, StatusCode::OK, "{l}");
    let keys: Vec<String> = l["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| rkey(&r["uri"]))
        .collect();
    // Default order is rkey-descending ("b1" sorts after a TID).
    assert_eq!(keys, vec!["b1".to_string(), k.clone()]);
    let (_, l) = w.get(&list("&reverse=true&limit=1")).await;
    assert_eq!(l["records"].as_array().unwrap().len(), 1);
    assert_eq!(rkey(&l["records"][0]["uri"]), k);
    let (_, l2) = w
        .get(&list(&format!(
            "&reverse=true&limit=1&cursor={}",
            l["cursor"].as_str().unwrap()
        )))
        .await;
    assert_eq!(rkey(&l2["records"][0]["uri"]), "b1");
    // Delete; a second delete of the same record is a no-op without a commit.
    let (s, d) = w
        .call(
            DELETE,
            json!({"repo": DID, "collection": POST, "rkey": "b1"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert!(d["commit"]["rev"].is_string());
    let (s, d) = w
        .call(
            DELETE,
            json!({"repo": DID, "collection": POST, "rkey": "b1"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(d, json!({}));
    let (s, e) = w
        .get(&format!(
            "/xrpc/com.atproto.repo.getRecord?repo={DID}&collection={POST}&rkey=b1"
        ))
        .await;
    assert_eq!(
        (s, e["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("RecordNotFound"))
    );
    // describeRepo.
    let (s, r) = w
        .get(&format!("/xrpc/com.atproto.repo.describeRepo?repo={DID}"))
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["handle"], "alice.test");
    assert_eq!(r["did"], DID);
    assert_eq!(r["collections"], json!([POST]));
    assert_eq!(r["didDoc"]["id"], DID);
    assert_eq!(r["handleIsCorrect"], true);
    // Writes need a session.
    let (s, _) =
        w.rt.post(
            CREATE,
            &json!({"repo": DID, "collection": POST, "record": post("x")}),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn put_record_creates_then_updates() {
    let w = world().await;
    let body = |t: &str| {
        json!({"repo": DID, "collection": "app.bsky.actor.profile", "rkey": "self",
        "record": {"$type": "app.bsky.actor.profile", "displayName": t}})
    };
    let (s, a) = w.call(PUT, body("one")).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    let (s, b) = w.call(PUT, body("two")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_ne!(a["cid"], b["cid"]);
    // swapRecord: the old CID no longer matches; null means "must not exist".
    let mut swap = body("three");
    swap["swapRecord"] = a["cid"].clone();
    let (s, e) = w.call(PUT, swap).await;
    assert_eq!(
        (s, e["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidSwap"))
    );
    let mut swap = body("three");
    swap["swapRecord"] = Value::Null;
    assert_eq!(w.call(PUT, swap).await.0, StatusCode::BAD_REQUEST);
    let mut swap = body("three");
    swap["swapRecord"] = b["cid"].clone();
    assert_eq!(w.call(PUT, swap).await.0, StatusCode::OK);
}

/// The control write's upsert is not a lexicon type: `applyWrites` refuses it (A2-R7).
#[tokio::test]
async fn apply_writes_refuses_the_control_upsert() {
    let w = world().await;
    let writes = json!([
        {"$type": "pdsswarm.control.write#upsert", "collection": POST, "rkey": "u1", "value": post("1")},
    ]);
    let (s, v) = w.call(APPLY, json!({"repo": DID, "writes": writes})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

#[tokio::test]
async fn apply_writes_is_one_commit() {
    let w = world().await;
    let x = w.create("x").await;
    let writes = json!([
        {"$type": "com.atproto.repo.applyWrites#create", "collection": POST, "rkey": "n1", "value": post("1")},
        {"$type": "com.atproto.repo.applyWrites#create", "collection": POST, "value": post("2")},
        {"$type": "com.atproto.repo.applyWrites#update", "collection": POST, "rkey": rkey(&x["uri"]), "value": post("x2")},
        {"$type": "com.atproto.repo.applyWrites#delete", "collection": POST, "rkey": "n1"},
    ]);
    let (s, v) = w.call(APPLY, json!({"repo": DID, "writes": writes})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let results = v["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    assert_eq!(
        results[0]["$type"],
        "com.atproto.repo.applyWrites#createResult"
    );
    assert_eq!(
        results[2]["$type"],
        "com.atproto.repo.applyWrites#updateResult"
    );
    assert_eq!(
        results[3],
        json!({"$type": "com.atproto.repo.applyWrites#deleteResult"})
    );
    assert!(results[1]["uri"].is_string() && results[1]["cid"].is_string());
    let head =
        w.rt.state
            .writer
            .read()
            .repo
            .as_ref()
            .unwrap()
            .head
            .to_string();
    assert_eq!(v["commit"]["cid"], head, "one commit for all four writes");
    // A failing write fails them all.
    let bad = json!([
        {"$type": "com.atproto.repo.applyWrites#create", "collection": POST, "rkey": "n2", "value": post("1")},
        {"$type": "com.atproto.repo.applyWrites#update", "collection": POST, "rkey": "missing", "value": post("1")},
    ]);
    let (s, _) = w.call(APPLY, json!({"repo": DID, "writes": bad})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = w
        .get(&format!(
            "/xrpc/com.atproto.repo.getRecord?repo={DID}&collection={POST}&rkey=n2"
        ))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn swap_commit_mismatch_rejected() {
    let w = world().await;
    let a = w.create("a").await;
    w.create("b").await;
    let (s, e) = w
        .call(
            CREATE,
            json!({"repo": DID, "collection": POST, "record": post("c"),
            "swapCommit": a["commit"]["cid"]}),
        )
        .await;
    assert_eq!(
        (s, e["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidSwap"))
    );
    let head =
        w.rt.state
            .writer
            .read()
            .repo
            .as_ref()
            .unwrap()
            .head
            .to_string();
    let (s, _) = w
        .call(
            CREATE,
            json!({"repo": DID, "collection": POST, "record": post("c"), "swapCommit": head}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn writes_return_repo_read_only_without_lease() {
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock, resolver_for(&device)).await;
    rt.hydrate_direct(&device).await;
    rt.register(&device).await;
    rt.set_password(&device, "pw").await;
    let (_, v) = rt.login(DID, "pw").await;
    let tok = v["accessJwt"].as_str().unwrap();
    let body = json!({"repo": DID, "collection": POST, "record": post("x")});
    let (s, e) = rt.post(CREATE, &body, Some(tok)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        e,
        json!({"error": "RepoReadOnly", "message": "no valid signing lease"})
    );
    rt.grant(&mut device).await;
    assert_eq!(rt.post(CREATE, &body, Some(tok)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn concurrent_http_creates_all_land() {
    let w = Arc::new(world().await);
    let tasks: Vec<_> = (0..20)
        .map(|i| {
            let w = w.clone();
            tokio::spawn(async move { w.create(&format!("{i}")).await })
        })
        .collect();
    let mut revs = Vec::new();
    for t in tasks {
        revs.push(
            t.await.unwrap()["commit"]["rev"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    revs.sort();
    revs.dedup();
    assert_eq!(revs.len(), 20, "every create is its own commit");
    let (_, l) = w
        .get(&format!(
            "/xrpc/com.atproto.repo.listRecords?repo={DID}&collection={POST}&limit=100"
        ))
        .await;
    assert_eq!(l["records"].as_array().unwrap().len(), 20);
}

#[tokio::test]
async fn invalid_collection_or_rkey_400() {
    let w = world().await;
    for (c, k) in [
        ("not an nsid", "a"),
        (POST, "bad/key"),
        (POST, ".."),
        (POST, ""),
    ] {
        let (s, v) = w
            .call(
                CREATE,
                json!({"repo": DID, "collection": c, "rkey": k, "record": post("x")}),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{c} {k}: {v}");
    }
    // The record's $type must name the collection.
    let (s, v) = w
        .call(
            CREATE,
            json!({"repo": DID, "collection": "app.bsky.feed.like", "record": post("x")}),
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidRecord"))
    );
    // Another repo.
    let (s, _) = w
        .call(CREATE, json!({"repo": "did:plc:someoneelse0000000000000", "collection": POST, "record": post("x")}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Creating over an existing record is refused; nothing changed.
    let a = w.create("a").await;
    let (s, _) = w
        .call(
            CREATE,
            json!({"repo": DID, "collection": POST, "rkey": rkey(&a["uri"]), "record": post("y")}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let _ = &w.device;
}

//! The resource server: OAuth access tokens on `/xrpc/`, and the permissions each
//! endpoint asserts.

mod support;

use std::sync::Arc;

use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::oauth::tokens::{AccessClaims, Cnf};
use reqwest::StatusCode;
use serde_json::{json, Value};
use support::oauth::*;
use support::MockAppView;
use support::{resolver_for, spawn_runtime_with, Opts, TestDevice, TestRuntime, DID, HOST, SEC, T};

/// A valid `did:plc` (the shared mock's is not, so no scope can name it).
const APPVIEW_DID: &str = "did:plc:appviewappviewappviewapp";
const RPC_AUD: &str = "did:plc:appviewappviewappviewapp%23bsky_appview";

/// Every scope a test below asks for.
fn client_scope() -> String {
    [
        "atproto",
        "transition:generic",
        "transition:chat.bsky",
        "transition:email",
        "account:email",
        "repo:com.example.post",
        "repo:com.example.del?action=delete",
        "repo:com.example.put?action=create",
        "repo:com.example.put?action=create&action=update",
        "blob:image/*",
        "blob:*/*",
        "rpc:com.atproto.repo.uploadBlob?aud=*",
        &format!("rpc:app.bsky.feed.getTimeline?aud={RPC_AUD}"),
        &format!("rpc:app.bsky.actor.getPreferences?aud={RPC_AUD}"),
        &format!("rpc:*?aud={RPC_AUD}"),
    ]
    .join(" ")
}

struct World {
    clock: Arc<FakeClock>,
    rt: TestRuntime,
    appview: MockAppView,
    password: String,
    sid: String,
    _lex: MockLexiconAuthority,
    _host: MockClientHost,
}

async fn world() -> World {
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let lex = MockLexiconAuthority::start().await;
    let host = MockClientHost::start().await;
    host.serve_standard(&DpopKey::generate());
    let mut md = web_metadata();
    md["scope"] = json!(client_scope());
    host.serve_json(WEB_CLIENT, &md);
    let resolver = resolver_for(&device);
    let appview = MockAppView::start(APPVIEW_DID, "bsky_appview").await;
    resolver.set(appview.did_data());
    let rt = spawn_runtime_with(
        Bucket::memory(),
        clock.clone(),
        resolver,
        Opts {
            oauth: Some(lex.oauth_deps(&host)),
            vars: vec![("PDSSWARM_APPVIEW", format!("{APPVIEW_DID}#bsky_appview"))],
            ..Opts::default()
        },
    )
    .await;
    let password = rt.ready(&mut device).await;
    let mut pk = PasskeyDriver::default();
    pk.enrol(&rt, &device, "phone").await;
    let sid = pk.sign_in(&rt).await.unwrap();
    World {
        clock,
        rt,
        appview,
        password,
        sid,
        _lex: lex,
        _host: host,
    }
}

impl World {
    /// A web client holding an access token for `scope`.
    async fn app(&self, scope: &str) -> (TestClient, String) {
        let mut c = TestClient::web(self.clock.clone());
        let t = c.login(&self.rt, &self.sid, scope).await;
        let access = t["access_token"].as_str().unwrap().to_string();
        (c, access)
    }

    async fn rev(&self) -> String {
        let (s, v) = self
            .rt
            .get(
                &format!("/xrpc/com.atproto.sync.getLatestCommit?did={DID}"),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["rev"].as_str().unwrap().to_string()
    }
}

fn create(collection: &str) -> Value {
    json!({
        "repo": DID,
        "collection": collection,
        "record": {"$type": collection, "text": "hi"},
    })
}

fn put(collection: &str, rkey: &str) -> Value {
    json!({
        "repo": DID,
        "collection": collection,
        "rkey": rkey,
        "record": {"$type": collection, "text": "hi"},
    })
}

const CREATE: &str = "/xrpc/com.atproto.repo.createRecord";
const PUT: &str = "/xrpc/com.atproto.repo.putRecord";
const DELETE: &str = "/xrpc/com.atproto.repo.deleteRecord";
const APPLY: &str = "/xrpc/com.atproto.repo.applyWrites";
const UPLOAD: &str = "/xrpc/com.atproto.repo.uploadBlob";
const SESSION: &str = "/xrpc/com.atproto.server.getSession";

fn scope_missing(r: &Resp, scope: &str) {
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert_eq!(r.body["error"], "ScopeMissingError", "{}", r.body);
    let m = r.body["message"].as_str().unwrap();
    assert!(m.contains(scope), "{m}");
}

fn www_auth(r: &Resp) -> String {
    r.headers["www-authenticate"].to_str().unwrap().to_string()
}

#[tokio::test]
async fn oauth_token_writes_granted_collection() {
    let w = world().await;
    let (mut c, at) = w.app("atproto repo:com.example.post").await;
    let before = w.rev().await;
    let r = c
        .xpost(&w.rt, CREATE, &at, &create("com.example.post"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["uri"].as_str().unwrap().contains("com.example.post"));
    assert_ne!(w.rev().await, before);
}

#[tokio::test]
async fn oauth_token_denied_other_collection() {
    let w = world().await;
    let (mut c, at) = w.app("atproto repo:com.example.post").await;
    let before = w.rev().await;
    let r = c
        .xpost(&w.rt, CREATE, &at, &create("com.example.other"))
        .await;
    scope_missing(&r, "repo:com.example.other?action=create");
    assert_eq!(w.rev().await, before);
}

#[tokio::test]
async fn apply_writes_one_forbidden_op_commits_nothing() {
    let w = world().await;
    let (mut c, at) = w.app("atproto repo:com.example.post").await;
    let before = w.rev().await;
    let body = json!({
        "repo": DID,
        "writes": [
            {"$type": "com.atproto.repo.applyWrites#create", "collection": "com.example.post", "value": {"$type": "com.example.post", "text": "a"}},
            {"$type": "com.atproto.repo.applyWrites#create", "collection": "com.example.other", "value": {"$type": "com.example.other", "text": "b"}},
        ],
    });
    let r = c.xpost(&w.rt, APPLY, &at, &body).await;
    scope_missing(&r, "repo:com.example.other");
    assert_eq!(w.rev().await, before);
    // Every op allowed: committed.
    let body = json!({
        "repo": DID,
        "writes": [
            {"$type": "com.atproto.repo.applyWrites#create", "collection": "com.example.post", "rkey": "a1", "value": {"$type": "com.example.post", "text": "a"}},
            {"$type": "com.atproto.repo.applyWrites#update", "collection": "com.example.post", "rkey": "a1", "value": {"$type": "com.example.post", "text": "b"}},
        ],
    });
    let r = c.xpost(&w.rt, APPLY, &at, &body).await;
    assert_ne!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
}

#[tokio::test]
async fn delete_only_scope_cannot_create() {
    let w = world().await;
    let (s, v) =
        w.rt.post(PUT, &put("com.example.del", "r1"), Some(&w.password))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (mut c, at) = w.app("atproto repo:com.example.del?action=delete").await;
    let r = c
        .xpost(&w.rt, CREATE, &at, &create("com.example.del"))
        .await;
    scope_missing(&r, "repo:com.example.del?action=create");
    let r = c
        .xpost(&w.rt, PUT, &at, &put("com.example.del", "r1"))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = c
        .xpost(
            &w.rt,
            DELETE,
            &at,
            &json!({"repo": DID, "collection": "com.example.del", "rkey": "r1"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["commit"].is_object(), "{}", r.body);
}

#[tokio::test]
async fn put_record_needs_create_and_update() {
    let w = world().await;
    let (mut c, at) = w.app("atproto repo:com.example.put?action=create").await;
    let r = c
        .xpost(&w.rt, PUT, &at, &put("com.example.put", "p1"))
        .await;
    scope_missing(&r, "repo:com.example.put?action=update");
    let (mut c, at) = w
        .app("atproto repo:com.example.put?action=create&action=update")
        .await;
    let r = c
        .xpost(&w.rt, PUT, &at, &put("com.example.put", "p1"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn blob_scope_matches_the_mime_essence() {
    // MED-6: MIME types are case-insensitive and may carry parameters. The scope check
    // and the stored type use the lower-cased type without them.
    let w = world().await;
    let (mut c, at) = w.app("atproto blob:image/*").await;
    for ct in ["IMAGE/PNG", "image/png; charset=binary", " Image/Png ;q=1"] {
        let r = c
            .xrpc(
                &w.rt,
                "POST",
                UPLOAD,
                &at,
                Some((ct, ct.as_bytes().to_vec())),
                &[],
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{ct}: {}", r.body);
        assert_eq!(r.body["blob"]["mimeType"], "image/png", "{ct}");
    }
    let r = c
        .xrpc(
            &w.rt,
            "POST",
            UPLOAD,
            &at,
            Some(("TEXT/HTML; charset=utf-8", b"<p>".to_vec())),
            &[],
        )
        .await;
    scope_missing(&r, "blob:text/html");
}

#[tokio::test]
async fn blob_scope_mime_enforced() {
    let w = world().await;
    let (mut c, at) = w.app("atproto blob:image/*").await;
    let r = c
        .xrpc(
            &w.rt,
            "POST",
            UPLOAD,
            &at,
            Some(("image/png", b"png".to_vec())),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["blob"]["mimeType"], "image/png");
    let r = c
        .xrpc(
            &w.rt,
            "POST",
            UPLOAD,
            &at,
            Some(("text/plain", b"txt".to_vec())),
            &[],
        )
        .await;
    scope_missing(&r, "blob:text/plain");
    // transition:generic covers every type.
    let (mut c, at) = w.app("atproto transition:generic").await;
    let r = c
        .xrpc(
            &w.rt,
            "POST",
            UPLOAD,
            &at,
            Some(("text/plain", b"txt".to_vec())),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn rpc_scope_enforced_for_proxy_and_get_service_auth() {
    let w = world().await;
    let scope = format!("atproto rpc:app.bsky.feed.getTimeline?aud={RPC_AUD}");
    let (mut c, at) = w.app(&scope).await;
    let r = c
        .xrpc(
            &w.rt,
            "GET",
            "/xrpc/app.bsky.feed.getTimeline",
            &at,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["nsid"], "app.bsky.feed.getTimeline");
    let r = c
        .xrpc(
            &w.rt,
            "GET",
            "/xrpc/app.bsky.feed.getAuthorFeed",
            &at,
            None,
            &[],
        )
        .await;
    scope_missing(&r, "rpc:app.bsky.feed.getAuthorFeed");
    // The audience is the proxy target, from the header when there is one.
    let r = c
        .xrpc(
            &w.rt,
            "GET",
            "/xrpc/app.bsky.feed.getTimeline",
            &at,
            None,
            &[("atproto-proxy", &format!("{APPVIEW_DID}#other_service"))],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let proxied = w.appview.requests().len();
    assert_eq!(proxied, 1);

    let sa = |lxm: &str| {
        let q = if lxm.is_empty() {
            String::new()
        } else {
            format!("&lxm={lxm}")
        };
        format!("/xrpc/com.atproto.server.getServiceAuth?aud={APPVIEW_DID}%23bsky_appview{q}")
    };
    let r = c
        .xrpc(
            &w.rt,
            "GET",
            &sa("app.bsky.feed.getTimeline"),
            &at,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = c
        .xrpc(
            &w.rt,
            "GET",
            &sa("app.bsky.feed.getAuthorFeed"),
            &at,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    // N9: no lxm means every method.
    let r = c.xrpc(&w.rt, "GET", &sa(""), &at, None, &[]).await;
    scope_missing(&r, "rpc:*");
    let (mut c, at) = w.app(&format!("atproto rpc:*?aud={RPC_AUD}")).await;
    let r = c.xrpc(&w.rt, "GET", &sa(""), &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn transition_generic_cannot_proxy_chat() {
    let w = world().await;
    let (mut c, at) = w.app("atproto transition:generic").await;
    let r = c
        .xrpc(
            &w.rt,
            "GET",
            "/xrpc/app.bsky.feed.getTimeline",
            &at,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = c
        .xrpc(
            &w.rt,
            "GET",
            "/xrpc/chat.bsky.convo.listConvos",
            &at,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let (mut c, at) = w.app("atproto transition:chat.bsky").await;
    let r = c
        .xrpc(
            &w.rt,
            "GET",
            "/xrpc/chat.bsky.convo.listConvos",
            &at,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn method_less_service_auth_for_chat_needs_chat_scope() {
    // HIGH-2a: `transition:generic` alone must not mint a token good for every
    // method at the chat service.
    let w = world().await;
    let sa = "/xrpc/com.atproto.server.getServiceAuth?aud=did:web:api.bsky.chat";
    let (mut c, at) = w.app("atproto transition:generic").await;
    let r = c.xrpc(&w.rt, "GET", sa, &at, None, &[]).await;
    scope_missing(&r, "rpc:*?aud=did:web:api.bsky.chat");
    let r = c
        .xrpc(&w.rt, "GET", &format!("{sa}%23bsky_chat"), &at, None, &[])
        .await;
    scope_missing(&r, "rpc:*?aud=did:web:api.bsky.chat%23bsky_chat");
    let (mut c, at) = w.app("atproto transition:chat.bsky").await;
    let r = c.xrpc(&w.rt, "GET", sa, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // A password session keeps full access.
    let (s, v) = w.rt.get(sa, Some(&w.password)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn chat_in_another_spelling_needs_chat_scope() {
    // A5-R1: neither another spelling of the chat host nor a chat NSID in another
    // case gets past `transition:generic`.
    let w = world().await;
    let sa = "/xrpc/com.atproto.server.getServiceAuth";
    let (mut c, at) = w.app("atproto transition:generic").await;
    for q in [
        "?aud=did:web:API.BSKY.CHAT",
        "?aud=did:web:api.bsky.chat%253A443",
        "?aud=did:web:api.bsky.chat&lxm=Chat.Bsky.convo.listConvos",
    ] {
        let r = c
            .xrpc(&w.rt, "GET", &format!("{sa}{q}"), &at, None, &[])
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{q}: {}", r.body);
        assert_eq!(r.body["error"], "ScopeMissingError", "{q}: {}", r.body);
    }
    let r = c
        .xrpc(
            &w.rt,
            "GET",
            "/xrpc/Chat.Bsky.convo.listConvos",
            &at,
            None,
            &[("atproto-proxy", "did:web:api.bsky.chat#bsky_chat")],
        )
        .await;
    scope_missing(&r, "Chat.Bsky.convo.listConvos");
    // Plain hosts that are not chat, with a port or in punycode, still mint.
    for q in [
        "?aud=did:web:example.com%253A8443",
        "?aud=did:web:xn--bcher-kva.example",
    ] {
        let r = c
            .xrpc(&w.rt, "GET", &format!("{sa}{q}"), &at, None, &[])
            .await;
        assert_eq!(r.status, StatusCode::OK, "{q}: {}", r.body);
    }
}

#[tokio::test]
async fn did_web_audience_that_is_not_a_plain_host_is_invalid() {
    // A5-R8/R9: a did:web audience that is not a plain hostname is refused before
    // any scope check, whatever the scope.
    let w = world().await;
    let sa = "/xrpc/com.atproto.server.getServiceAuth";
    for scope in ["atproto transition:generic", "atproto transition:chat.bsky"] {
        let (mut c, at) = w.app(scope).await;
        for q in [
            "?aud=did:web:api.bsky.ch%2561t",
            "?aud=did:web:api.bsky.chat%252e",
            "?aud=did:web:api.bsky.app%25zz",
            "?aud=did:web:api%25ef%25bc%258ebsky.chat",
            "?aud=did:web:api.bsky.chat%2500",
            "?aud=did:web:api.bsky.chat%2523x",
        ] {
            let r = c
                .xrpc(&w.rt, "GET", &format!("{sa}{q}"), &at, None, &[])
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{scope} {q}: {}", r.body);
            assert_eq!(r.body["error"], "InvalidRequest", "{scope} {q}: {}", r.body);
        }
        let r = c
            .xrpc(
                &w.rt,
                "GET",
                "/xrpc/chat.bsky.convo.listConvos",
                &at,
                None,
                &[("atproto-proxy", "did:web:api.bsky.ch%61t#bsky_chat")],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{scope}: {}", r.body);
        assert_eq!(r.body["error"], "InvalidRequest", "{scope}: {}", r.body);
    }
    // A password session too.
    let (s, v) =
        w.rt.get(
            &format!("{sa}?aud=did:web:api.bsky.ch%2561t"),
            Some(&w.password),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

#[tokio::test]
async fn self_upload_blob_service_auth_needs_every_blob_type() {
    // HIGH-2b: a token for this PDS's own uploadBlob is presented without the OAuth
    // session, so its blob type is unknown when it is minted: it needs `blob:*/*`.
    let w = world().await;
    let sa = format!(
        "/xrpc/com.atproto.server.getServiceAuth?aud=did:web:{HOST}&lxm=com.atproto.repo.uploadBlob"
    );
    let rpc = "rpc:com.atproto.repo.uploadBlob?aud=*";
    let (mut c, at) = w.app(&format!("atproto blob:image/* {rpc}")).await;
    let r = c.xrpc(&w.rt, "GET", &sa, &at, None, &[]).await;
    scope_missing(&r, "blob:*/*");
    // Another audience is not this PDS's uploadBlob.
    let other = "/xrpc/com.atproto.server.getServiceAuth?aud=did:web:video.bsky.app&lxm=com.atproto.repo.uploadBlob";
    let r = c.xrpc(&w.rt, "GET", other, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let (mut c, at) = w.app(&format!("atproto blob:*/* {rpc}")).await;
    let r = c.xrpc(&w.rt, "GET", &sa, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let token = r.body["token"].as_str().unwrap().to_string();
    let resp =
        w.rt.http
            .post(format!("{}{UPLOAD}", w.rt.url))
            .bearer_auth(&token)
            .header("content-type", "text/html")
            .body(b"<p>".to_vec())
            .send()
            .await
            .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // transition:generic covers every blob type; a password session is full access.
    let (mut c, at) = w.app("atproto transition:generic").await;
    let r = c.xrpc(&w.rt, "GET", &sa, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let (s, v) = w.rt.get(&sa, Some(&w.password)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn preferences_need_rpc_on_the_appview() {
    let w = world().await;
    let get = "/xrpc/app.bsky.actor.getPreferences";
    let (mut c, at) = w.app("atproto repo:com.example.post").await;
    let r = c.xrpc(&w.rt, "GET", get, &at, None, &[]).await;
    scope_missing(&r, "rpc:app.bsky.actor.getPreferences");
    let (mut c, at) = w
        .app(&format!(
            "atproto rpc:app.bsky.actor.getPreferences?aud={RPC_AUD}"
        ))
        .await;
    let r = c.xrpc(&w.rt, "GET", get, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = c
        .xpost(
            &w.rt,
            "/xrpc/app.bsky.actor.putPreferences",
            &at,
            &json!({"preferences": []}),
        )
        .await;
    scope_missing(&r, "rpc:app.bsky.actor.putPreferences");
    let (mut c, at) = w.app("atproto transition:generic").await;
    let r = c
        .xpost(
            &w.rt,
            "/xrpc/app.bsky.actor.putPreferences",
            &at,
            &json!({"preferences": []}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn token_with_other_dpop_key_rejected() {
    let w = world().await;
    let (mut c, at) = w.app("atproto transition:generic").await;
    c.dpop = DpopKey::generate();
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert_eq!(r.body["error"], "invalid_token");
    assert!(www_auth(&r).starts_with("DPoP "), "{}", www_auth(&r));
    // A proof without `ath`, or for another URL, is refused as well.
    let mut c = TestClient::web(w.clock.clone());
    let (mut good, at) = w.app("atproto transition:generic").await;
    c.dpop = DpopKey(good.dpop.0.clone());
    c.nonce = good.nonce.clone();
    for proof in [
        c.proof("GET", "/xrpc/com.atproto.server.getSession", None),
        c.proof("GET", "/xrpc/com.atproto.server.other", Some(&at)),
        c.proof("POST", "/xrpc/com.atproto.server.getSession", Some(&at)),
    ] {
        let resp = reqwest::Client::new()
            .get(format!("{}{SESSION}", w.rt.url))
            .header("authorization", format!("DPoP {at}"))
            .header("DPoP", proof)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let r = good.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // No proof at all.
    let resp = reqwest::Client::new()
        .get(format!("{}{SESSION}", w.rt.url))
        .header("authorization", format!("DPoP {at}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().contains_key("www-authenticate"));
}

#[tokio::test]
async fn oauth_token_as_bearer_rejected() {
    let w = world().await;
    let (_, at) = w.app("atproto transition:generic").await;
    for path in [SESSION, "/xrpc/app.bsky.feed.getTimeline"] {
        let resp = reqwest::Client::new()
            .get(format!("{}{path}", w.rt.url))
            .bearer_auth(&at)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path}");
        let h = resp.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .to_string();
        assert!(h.starts_with("DPoP "), "{h}");
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v["error"], "invalid_token");
    }
    let resp = reqwest::Client::new()
        .post(format!("{}{UPLOAD}", w.rt.url))
        .bearer_auth(&at)
        .header("content-type", "image/png")
        .body("png")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(w
        .rt
        .state
        .bucket
        .list_keys("blobs")
        .await
        .unwrap()
        .is_empty());
    // A password token sent with the DPoP scheme is no OAuth token.
    let mut c = TestClient::web(w.clock.clone());
    let r = c.xrpc(&w.rt, "GET", SESSION, &w.password, None, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["error"], "invalid_token");
}

#[tokio::test]
async fn token_for_other_audience_or_account_rejected() {
    let w = world().await;
    let (mut c, at) = w.app("atproto transition:generic").await;
    let key = w.rt.state.oauth.keys();
    let now = w.clock.now_micros() / SEC;
    let good = key.access.verify(&at, now).unwrap();
    for f in [
        (|c: &mut AccessClaims| c.aud = "did:web:other.test".into()) as fn(&mut AccessClaims),
        |c| c.sub = "did:plc:someoneelse2345678901".into(),
        |c| c.sid = "nosuchsession".into(),
        |c| c.client_id = NATIVE_CLIENT.into(),
        |c| c.iss = "https://other.test".into(),
        |c| {
            c.cnf = Cnf {
                jkt: "x".repeat(43),
            }
        },
    ] {
        let mut claims = good.clone();
        f(&mut claims);
        let forged = key.access.issue(&claims);
        let r = c.xrpc(&w.rt, "GET", SESSION, &forged, None, &[]).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{claims:?}: {}", r.body);
        assert_eq!(r.body["error"], "invalid_token");
    }
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // Expired.
    w.clock.advance(900 * SEC);
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert_eq!(r.body["error"], "invalid_token");
}

#[tokio::test]
async fn revoked_session_rejected_immediately() {
    let w = world().await;
    let (mut c, at) = w.app("atproto transition:generic").await;
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let form = vec![("token".to_string(), at.clone())];
    let r = c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert_eq!(r.body["error"], "invalid_token");
}

#[tokio::test]
async fn revocation_by_another_process_seen_after_cache_window() {
    let w = world().await;
    let (mut c, at) = w.app("atproto transition:generic").await;
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    let now = w.clock.now_micros() / SEC;
    let sid = w.rt.state.oauth.keys().access.verify(&at, now).unwrap().sid;
    // Another process's store on the same bucket.
    let other = pdsswarm_runtime::oauth::store::GrantStore::new(w.rt.state.bucket.clone());
    other.revoke_session(&sid).await.unwrap();
    // Within 15 minutes of loading, this process may still trust its cache; a
    // fresh load sees the revocation.
    let live =
        w.rt.state
            .oauth
            .store
            .live_session(&sid, now + 15 * 60)
            .await
            .unwrap();
    assert!(live.is_none());
}

#[tokio::test]
async fn password_session_still_full_access() {
    let w = world().await;
    let tok = &w.password;
    let (s, v) =
        w.rt.post(CREATE, &create("com.example.anything"), Some(tok))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) =
        w.rt.get("/xrpc/chat.bsky.convo.listConvos", Some(tok))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) =
        w.rt.get(
            &format!("/xrpc/com.atproto.server.getServiceAuth?aud={APPVIEW_DID}"),
            Some(tok),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) =
        w.rt.get("/xrpc/app.bsky.actor.getPreferences", Some(tok))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // A malformed bearer is still the old 400.
    let (s, v) = w.rt.get(SESSION, Some("garbage")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "InvalidToken");
}

#[tokio::test]
async fn get_session_email_needs_account_email() {
    let w = world().await;
    {
        let mut st = w.rt.state.bucket.get_account_state().await.unwrap();
        st.settings
            .insert("email".into(), json!("alice@example.com"));
        st.settings.insert("emailConfirmed".into(), json!(true));
        w.rt.state.bucket.put_account_state(&st).await.unwrap();
    }
    let (s, v) = w.rt.get(SESSION, Some(&w.password)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["email"], "alice@example.com");
    assert_eq!(v["emailConfirmed"], true);
    let (mut c, at) = w.app("atproto transition:generic").await;
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["did"], DID);
    assert!(r.body.get("email").is_none(), "{}", r.body);
    assert!(r.body.get("emailConfirmed").is_none(), "{}", r.body);
    for scope in ["atproto account:email", "atproto transition:email"] {
        let (mut c, at) = w.app(scope).await;
        let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
        assert_eq!(r.body["email"], "alice@example.com", "{scope}");
        assert_eq!(r.body["emailConfirmed"], true);
    }
}

#[tokio::test]
async fn rs_missing_nonce_gets_www_authenticate() {
    let w = world().await;
    let (mut c, at) = w.app("atproto transition:generic").await;
    c.nonce = None;
    let r = c.xrpc_once(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert_eq!(r.body["error"], "use_dpop_nonce");
    let h = www_auth(&r);
    assert!(
        h.starts_with("DPoP ") && h.contains("error=\"use_dpop_nonce\""),
        "{h}"
    );
    assert!(r.headers.contains_key("dpop-nonce"));
    let r = c.xrpc_once(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn rs_success_response_has_dpop_nonce() {
    let w = world().await;
    let (mut c, at) = w.app("atproto transition:generic").await;
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.contains_key("dpop-nonce"));
    let r = c
        .xrpc(
            &w.rt,
            "GET",
            "/xrpc/app.bsky.feed.getTimeline",
            &at,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.headers.contains_key("dpop-nonce"));
    let exposed = r.headers["access-control-expose-headers"].to_str().unwrap();
    assert!(exposed.contains("DPoP-Nonce"), "{exposed}");
    // Not on requests without a proof.
    let resp = reqwest::Client::new()
        .get(format!("{}{SESSION}", w.rt.url))
        .bearer_auth(&w.password)
        .send()
        .await
        .unwrap();
    assert!(!resp.headers().contains_key("dpop-nonce"));
}

#[tokio::test]
async fn xrpc_preflight_allows_dpop() {
    let w = world().await;
    let r = reqwest::Client::new()
        .request(reqwest::Method::OPTIONS, format!("{}{CREATE}", w.rt.url))
        .header("origin", "https://app.example.com")
        .header("access-control-request-method", "POST")
        .header(
            "access-control-request-headers",
            "authorization, dpop, content-type, atproto-proxy, x-bsky-topics",
        )
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let h = r.headers();
    assert_eq!(h["access-control-allow-origin"], "*");
    let allow = h["access-control-allow-headers"].to_str().unwrap();
    for x in [
        "Authorization",
        "DPoP",
        "Content-Type",
        "atproto-proxy",
        "atproto-accept-labelers",
        "x-bsky-topics",
    ] {
        assert!(allow.contains(x), "{allow}");
    }
    assert_eq!(h["access-control-allow-methods"], "GET, POST");
    let exposed = h.get("access-control-expose-headers");
    assert!(exposed.is_none() || exposed.unwrap().to_str().unwrap().contains("DPoP-Nonce"));
}

#[tokio::test]
async fn proof_with_an_invalid_token_is_not_recorded() {
    // S3: the token is checked before the proof's jti is recorded, so garbage
    // tokens cannot fill the replay cache.
    let w = world().await;
    let (c, _) = w.app("atproto transition:generic").await;
    let garbage = "eyJhbGciOiJIUzI1NiJ9.e30.AAAA";
    let proof = c.proof("GET", SESSION, Some(garbage));
    for _ in 0..2 {
        let r =
            w.rt.http
                .get(format!("{}{SESSION}", w.rt.url))
                .header("authorization", format!("DPoP {garbage}"))
                .header("DPoP", &proof)
                .send()
                .await
                .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["error"], "invalid_token", "{v}");
    }
}

#[tokio::test]
async fn service_auth_needs_both_a_did_and_a_service_id() {
    // Mutants at ade0132: an empty service id, or a reference whose DID is not one,
    // is refused, each on its own.
    let w = world().await;
    for aud in ["did:web:example.com%23", "not-a-did%23svc"] {
        let (s, v) =
            w.rt.get(
                &format!("/xrpc/com.atproto.server.getServiceAuth?aud={aud}"),
                Some(&w.password),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{aud}: {v}");
        assert_eq!(v["error"], "InvalidRequest", "{aud}: {v}");
    }
}

#[tokio::test]
async fn proxy_header_is_refused_for_each_fault_alone() {
    // Mutants at ade0132: a second `#`, a space, or a did:web that is not a plain host
    // each makes the header invalid by itself.
    let w = world().await;
    for target in [
        "did:web:a.example#svc#x",
        "did:web:a.example#svc x",
        "did:web:a%zz#svc",
    ] {
        let r =
            w.rt.http
                .get(format!("{}/xrpc/app.bsky.feed.getTimeline", w.rt.url))
                .bearer_auth(&w.password)
                .header("atproto-proxy", target)
                .send()
                .await
                .unwrap();
        let s = r.status();
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(s, StatusCode::BAD_REQUEST, "{target}: {v}");
        assert_eq!(v["message"], "invalid proxy header format", "{target}: {v}");
    }
}

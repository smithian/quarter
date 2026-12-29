mod support;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::crypto::{KeyAlg, PublicKey, SigningKey};
use pdsswarm_runtime::auth::{verify_service_token, JtiCache};
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::identity::MemoryResolver;
use pdsswarm_runtime::proxy::{
    did_web_url, is_protected_method, service_auth_jwt, service_endpoint,
};
use reqwest::StatusCode;
use serde_json::{json, Value};
use support::*;

const TIMELINE: &str = "app.bsky.feed.getTimeline";

fn claims(token: &str) -> (Value, Value) {
    let mut parts = token.split('.');
    let mut part = || -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap()).unwrap()
    };
    (part(), part())
}

#[test]
fn service_auth_jwt_verifies_with_did_key() {
    for (alg, name) in [(KeyAlg::K256, "ES256K"), (KeyAlg::P256, "ES256")] {
        let key = SigningKey::from_bytes(alg, &[3u8; 32]).unwrap();
        let tok = service_auth_jwt(&key, DID, APPVIEW_DID, Some(TIMELINE), 1000, 1060).unwrap();
        let (header, payload) = claims(&tok);
        assert_eq!(header, json!({"typ": "JWT", "alg": name}));
        assert_eq!(payload["iss"], DID);
        assert_eq!(payload["aud"], APPVIEW_DID);
        assert_eq!(payload["lxm"], TIMELINE);
        assert_eq!(
            (payload["iat"].as_u64(), payload["exp"].as_u64()),
            (Some(1000), Some(1060))
        );
        let jti = payload["jti"].as_str().unwrap();
        assert!(jti.len() >= 16, "{jti}");
        let did_key = key.public().to_did_key();
        PublicKey::from_did_key(&did_key).unwrap();
        verify_service_token(
            &tok,
            DID,
            &did_key,
            APPVIEW_DID,
            TIMELINE,
            1010,
            &JtiCache::default(),
        )
        .unwrap();
        // A fresh jti every time.
        let again = service_auth_jwt(&key, DID, APPVIEW_DID, Some(TIMELINE), 1000, 1060).unwrap();
        assert_ne!(claims(&again).1["jti"], payload["jti"]);
        // No lxm: the claim is left out.
        let bare = service_auth_jwt(&key, DID, APPVIEW_DID, None, 1000, 1060).unwrap();
        assert!(claims(&bare).1.get("lxm").is_none());
    }
}

#[test]
fn protected_set_matches_the_reference() {
    for m in [
        "com.atproto.identity.signPlcOperation",
        "com.atproto.identity.requestPlcOperationSignature",
        "com.atproto.identity.updateHandle",
        "com.atproto.server.activateAccount",
        "com.atproto.server.deactivateAccount",
        "com.atproto.server.createAppPassword",
        "com.atproto.admin.sendEmail",
        "com.atproto.server.updateEmail",
        "COM.ATPROTO.SERVER.GETSESSION",
    ] {
        assert!(is_protected_method(m), "{m}");
    }
    assert!(!is_protected_method(TIMELINE));
    assert!(!is_protected_method("com.atproto.server.createAccount"));
}

#[test]
fn did_web_documents_resolve_services() {
    assert_eq!(
        did_web_url("did:web:api.bsky.app").unwrap(),
        "https://api.bsky.app/.well-known/did.json"
    );
    assert_eq!(
        did_web_url("did:web:localhost%3A8080").unwrap(),
        "https://localhost:8080/.well-known/did.json"
    );
    assert!(did_web_url("did:web:example.com:user:alice").is_err());
    assert_eq!(
        did_web_url("did:web:localhost%3a8080").unwrap(),
        "https://localhost:8080/.well-known/did.json"
    );
    // A5-R9: only a plain host, with an optional `%3A` port of digits.
    for did in [
        "did:web:example.com%3A",
        "did:web:example.com%3Ax",
        "did:web:ex%61mple.com",
        "did:web:example.com%2e",
        "did:web:example.com%00",
        "did:web:",
    ] {
        assert!(did_web_url(did).is_err(), "{did}");
    }
    assert!(did_web_url("did:plc:abc").is_err());
    let doc = json!({
        "id": "did:web:api.bsky.app",
        "service": [
            {"id": "#bsky_notif", "type": "BskyNotificationService", "serviceEndpoint": "https://n.test"},
            {"id": "did:web:api.bsky.app#bsky_appview", "type": "BskyAppView", "serviceEndpoint": "https://a.test"},
        ],
    });
    assert_eq!(
        service_endpoint(&doc, "did:web:api.bsky.app", "bsky_appview").unwrap(),
        "https://a.test"
    );
    assert_eq!(
        service_endpoint(&doc, "did:web:api.bsky.app", "bsky_notif").unwrap(),
        "https://n.test"
    );
    assert!(service_endpoint(&doc, "did:web:api.bsky.app", "nope").is_err());
    assert!(service_endpoint(&doc, "did:web:other.test", "bsky_appview").is_err());
}

struct World {
    clock: Arc<FakeClock>,
    device: TestDevice,
    resolver: Arc<MemoryResolver>,
    appview: MockAppView,
    rt: TestRuntime,
}

async fn world() -> World {
    let clock = Arc::new(FakeClock::new(T));
    let device = TestDevice::new(clock.clone());
    let resolver = resolver_for(&device);
    let appview = MockAppView::appview().await;
    resolver.set(appview.did_data());
    let rt = spawn_runtime(Bucket::memory(), clock.clone(), resolver.clone()).await;
    World {
        clock,
        device,
        resolver,
        appview,
        rt,
    }
}

impl World {
    async fn login(&self) -> String {
        let (s, v) = self.rt.login(DID, "pw").await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["accessJwt"].as_str().unwrap().to_string()
    }
    fn verify(&self, p: &Proxied, aud: &str, lxm: &str) {
        let auth = p.headers["authorization"].to_str().unwrap();
        let tok = auth.strip_prefix("Bearer ").unwrap();
        let now = self.clock.now_micros() / 1_000_000;
        let key = self.device.keys.repo.public().to_did_key();
        verify_service_token(tok, DID, &key, aud, lxm, now, &JtiCache::default()).unwrap();
    }
}

#[tokio::test]
async fn proxy_forwards_with_service_auth_after_lease_expiry() {
    let mut w = world().await;
    w.rt.ready(&mut w.device).await;
    let expires = w.rt.state.lease.lock().unwrap().current().unwrap().expires;
    w.clock.set(expires + 1_000_000);
    let tok = w.login().await;
    // The lease is gone: no writes.
    let (s, v) = w
        .rt
        .post(
            "/xrpc/com.atproto.repo.createRecord",
            &json!({"repo": DID, "collection": "app.bsky.feed.post", "record": {"$type": "app.bsky.feed.post", "text": "x", "createdAt": "2026-12-14T00:00:00.000Z"}}),
            Some(&tok),
        )
        .await;
    assert_eq!(v["error"], "RepoReadOnly", "{s} {v}");
    // An unauthenticated call is not forwarded.
    let (s, _) = w.rt.get(&format!("/xrpc/{TIMELINE}?limit=5"), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(w.appview.requests().is_empty());
    // A query: method, path and query forwarded; the response streamed back.
    let resp =
        w.rt.http
            .get(format!("{}/xrpc/{TIMELINE}?limit=5&cursor=abc", w.rt.url))
            .bearer_auth(&tok)
            .header("accept-language", "en")
            .send()
            .await
            .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["atproto-repo-rev"], "3kmockrev");
    assert!(resp.headers().get("x-not-forwarded").is_none());
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v, json!({"served_by": APPVIEW_DID, "nsid": TIMELINE}));
    let reqs = w.appview.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(
        reqs[0].uri.to_string(),
        format!("/xrpc/{TIMELINE}?limit=5&cursor=abc")
    );
    assert_eq!(reqs[0].headers["accept-language"], "en");
    w.verify(&reqs[0], APPVIEW_DID, TIMELINE);
    // A procedure: the body and its content type forwarded.
    let mute = "app.bsky.graph.muteActor";
    let (s, _) =
        w.rt.post(
            &format!("/xrpc/{mute}"),
            &json!({"actor": "did:plc:x"}),
            Some(&tok),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let reqs = w.appview.requests();
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(reqs[1].headers["content-type"], "application/json");
    assert_eq!(
        serde_json::from_slice::<Value>(&reqs[1].body).unwrap(),
        json!({"actor": "did:plc:x"})
    );
    w.verify(&reqs[1], APPVIEW_DID, mute);
}

#[tokio::test]
async fn proxy_without_key_503() {
    let w = world().await;
    w.rt.hydrate_direct(&w.device).await;
    w.rt.register(&w.device).await;
    w.rt.set_password(&w.device, "pw").await;
    let tok = w.login().await;
    let (s, v) = w.rt.get(&format!("/xrpc/{TIMELINE}"), Some(&tok)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("KeyUnavailable")),
        "{v}"
    );
    let (s, v) =
        w.rt.get(
            &format!("/xrpc/com.atproto.server.getServiceAuth?aud={APPVIEW_DID}&lxm={TIMELINE}"),
            Some(&tok),
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("KeyUnavailable")),
        "{v}"
    );
    assert!(w.appview.requests().is_empty());
}

#[tokio::test]
async fn atproto_proxy_header_routes_to_named_service() {
    let mut w = world().await;
    let tok = w.rt.ready(&mut w.device).await;
    let labeler = MockAppView::start("did:plc:labelerlabelerlabeler", "atproto_labeler").await;
    w.resolver.set(labeler.did_data());
    let call = |header: &str| {
        w.rt.http
            .get(format!(
                "{}/xrpc/com.atproto.label.queryLabels?uriPatterns=*",
                w.rt.url
            ))
            .bearer_auth(&tok)
            .header("atproto-proxy", header.to_string())
            .send()
    };
    let resp = call("did:plc:labelerlabelerlabeler#atproto_labeler")
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["served_by"],
        labeler.did
    );
    assert!(w.appview.requests().is_empty());
    let reqs = labeler.requests();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].headers.get("atproto-proxy").is_none());
    w.verify(&reqs[0], &labeler.did, "com.atproto.label.queryLabels");
    for bad in [
        "did:plc:labelerlabelerlabeler",
        "did:plc:labelerlabelerlabeler#",
        "#atproto_labeler",
        "did:plc:labelerlabelerlabeler#nope",
        "did:plc:unknownunknownunknown#atproto_labeler",
        "did:plc:a#b#c",
    ] {
        let resp = call(bad).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(labeler.requests().len(), 1);
}

#[tokio::test]
async fn protected_methods_are_neither_proxied_nor_service_authed() {
    let mut w = world().await;
    let tok = w.rt.ready(&mut w.device).await;
    for m in [
        "com.atproto.identity.signPlcOperation",
        "com.atproto.server.CREATEAPPPASSWORD",
    ] {
        let (s, v) =
            w.rt.post(&format!("/xrpc/{m}"), &json!({}), Some(&tok))
                .await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("InvalidToken")),
            "{m} {v}"
        );
        let (s, v) =
            w.rt.get(
                &format!("/xrpc/com.atproto.server.getServiceAuth?aud={APPVIEW_DID}&lxm={m}"),
                Some(&tok),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{m} {v}");
    }
    assert!(w.appview.requests().is_empty());
}

#[tokio::test]
async fn get_service_auth_bounds_expiry() {
    let mut w = world().await;
    let tok = w.rt.ready(&mut w.device).await;
    let now = w.clock.now_micros() / 1_000_000;
    let get = |q: String| {
        let tok = tok.clone();
        let rt = &w.rt;
        async move {
            rt.get(
                &format!("/xrpc/com.atproto.server.getServiceAuth?{q}"),
                Some(&tok),
            )
            .await
        }
    };
    let aud = format!("did:web:{HOST}");
    let upload = "com.atproto.repo.uploadBlob";
    // The video-upload request: lxm set, 30 min, plus a client clock a little ahead.
    let (s, v) = get(format!("aud={aud}&lxm={upload}&exp={}", now + 3600)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let t = v["token"].as_str().unwrap();
    let (_, p) = claims(t);
    assert_eq!(
        (p["aud"].as_str(), p["exp"].as_u64()),
        (Some(aud.as_str()), Some(now + 3600))
    );
    // The runtime accepts its own token on uploadBlob's service-auth path.
    let key = w.device.keys.repo.public().to_did_key();
    verify_service_token(t, DID, &key, &aud, upload, now, &JtiCache::default()).unwrap();
    for q in [
        format!("aud={aud}&lxm={upload}&exp={}", now + 3601),
        format!("aud={aud}&exp={}", now + 61),
        format!("aud={aud}&lxm={upload}&exp={}", now - 1),
    ] {
        let (s, v) = get(q.clone()).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("BadExpiration")),
            "{q} {v}"
        );
    }
    // Defaults: 60 s, no lxm; a did#service aud is allowed.
    let (s, v) = get(format!("aud={APPVIEW_DID}%23bsky_appview")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, p) = claims(v["token"].as_str().unwrap());
    assert_eq!(p["exp"].as_u64(), Some(now + 60));
    assert_eq!(p["aud"], format!("{APPVIEW_DID}#bsky_appview"));
    assert!(p.get("lxm").is_none());
    // aud must be a DID; it is required; a session is required.
    assert_eq!(
        get("aud=https://x.test".into()).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(get("lxm=a.b.c".into()).await.0, StatusCode::BAD_REQUEST);
    let (s, _) =
        w.rt.get(
            &format!("/xrpc/com.atproto.server.getServiceAuth?aud={aud}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn preferences_are_local() {
    let mut w = world().await;
    let tok = w.rt.ready(&mut w.device).await;
    let (s, v) =
        w.rt.get("/xrpc/app.bsky.actor.getPreferences", Some(&tok))
            .await;
    assert_eq!((s, v), (StatusCode::OK, json!({"preferences": []})));
    let prefs = json!([
        {"$type": "app.bsky.actor.defs#adultContentPref", "enabled": false},
        {"$type": "app.bsky.actor.defs#savedFeedsPrefV2", "items": []},
    ]);
    let (s, v) =
        w.rt.post(
            "/xrpc/app.bsky.actor.putPreferences",
            &json!({"preferences": prefs}),
            Some(&tok),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) =
        w.rt.get("/xrpc/app.bsky.actor.getPreferences", Some(&tok))
            .await;
    assert_eq!((s, v), (StatusCode::OK, json!({"preferences": prefs})));
    // Stored in the replicated account state.
    let st = w.rt.state.bucket.get_account_state().await.unwrap();
    assert_eq!(Value::Array(st.preferences), prefs);
    assert!(st.password_hash.is_some(), "the rest of the state is kept");
    for bad in [
        json!({"preferences": [{"enabled": true}]}),
        json!({"preferences": [{"$type": "com.example.pref"}]}),
        json!({"preferences": {}}),
    ] {
        let (s, v) =
            w.rt.post("/xrpc/app.bsky.actor.putPreferences", &bad, Some(&tok))
                .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} {v}");
    }
    assert_eq!(
        w.rt.get("/xrpc/app.bsky.actor.getPreferences", None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert!(w.appview.requests().is_empty());
}

/// H1: the address ranges the reference's `isUnicastIp` refuses (ipaddr.js: anything
/// whose range is not `unicast`), IPv4-mapped IPv6 judged as IPv4.
#[test]
fn proxy_targets_must_be_public_addresses() {
    use pdsswarm_runtime::proxy::is_public_ip;
    for ip in [
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.1",
        "100.64.0.1",
        "100.127.255.255",
        "127.0.0.1",
        "127.255.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.8",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "64:ff9b::a00:1",
        "100::1",
        "2001::1",
        "2001:2::1",
        "2001:3::1",
        "2001:10::1",
        "2001:20::1",
        "2001:db8::1",
        "2002::1",
        "fc00::1",
        "fd00:ec2::254",
        "fe80::1",
        "ff02::1",
    ] {
        assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "1.1.1.1",
        "8.8.8.8",
        "100.63.255.255",
        "100.128.0.1",
        "172.15.255.255",
        "172.32.0.1",
        "192.0.3.1",
        "198.20.0.1",
        "223.255.255.255",
        "::ffff:8.8.8.8",
        "2606:4700::1111",
        "2001:4860:4860::8888",
    ] {
        assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
    }
}

/// H1: the resolver the proxy client connects through refuses local names and any
/// name with a non-public address, so the check covers the address actually dialled.
#[tokio::test]
async fn proxy_resolver_refuses_non_public_answers() {
    use pdsswarm_runtime::proxy::PublicOnlyResolver;
    use reqwest::dns::{Name, Resolve};
    use std::net::IpAddr;
    use std::str::FromStr;
    let r = PublicOnlyResolver::with_lookup(|host: String| async move {
        let ips: Vec<IpAddr> = match host.as_str() {
            "public.example.com" => vec!["8.8.8.8".parse().unwrap()],
            "mixed.example.com" => vec!["8.8.8.8".parse().unwrap(), "10.0.0.1".parse().unwrap()],
            "meta.example.com" => vec!["169.254.169.254".parse().unwrap()],
            _ => vec![],
        };
        Ok(ips)
    });
    let resolve = |h: &str| r.resolve(Name::from_str(h).unwrap());
    let got: Vec<_> = resolve("public.example.com").await.unwrap().collect();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].ip(), "8.8.8.8".parse::<IpAddr>().unwrap());
    for h in [
        "mixed.example.com",
        "meta.example.com",
        "none.example.com",
        "localhost",
        "intranet",
        "host.local",
        "host.localhost",
        "host.test",
        "host.invalid",
        "host.example",
    ] {
        assert!(resolve(h).await.is_err(), "{h}");
    }
}

/// H1: with the default policy, a service endpoint on an IP-literal or local host is
/// refused before any connection.
#[tokio::test]
async fn proxy_refuses_non_public_service_endpoints() {
    use pdsswarm_runtime::proxy::ProxyTargets;
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let resolver = resolver_for(&device);
    let appview = MockAppView::appview().await;
    resolver.set(appview.did_data());
    let rt = spawn_runtime_with(
        Bucket::memory(),
        clock.clone(),
        resolver.clone(),
        Opts {
            proxy_targets: ProxyTargets::PublicOnly,
            ..Opts::default()
        },
    )
    .await;
    rt.ready(&mut device).await;
    let (s, v) = rt.login(DID, "pw").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let tok = v["accessJwt"].as_str().unwrap().to_string();
    // The mock appview is at http://127.0.0.1:port.
    let (s, v) = rt.get(&format!("/xrpc/{TIMELINE}"), Some(&tok)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "InvalidRequest");
    let mut doc = appview.did_data();
    for endpoint in [
        "https://[::1]:443",
        "https://169.254.169.254",
        "https://localhost:8443",
    ] {
        doc.services.get_mut("bsky_appview").unwrap().endpoint = endpoint.into();
        resolver.set(doc.clone());
        let (s, v) = rt.get(&format!("/xrpc/{TIMELINE}"), Some(&tok)).await;
        assert!(
            s == StatusCode::BAD_REQUEST || s == StatusCode::BAD_GATEWAY,
            "{endpoint}: {s} {v}"
        );
    }
    assert!(appview.requests().is_empty());
}

/// MED-5: `did:web` document fetches cap response size (both Content-Length and streamed).
#[tokio::test]
async fn did_service_resolver_rejects_oversized_did_web_doc() {
    use axum::body::Body;
    use axum::http::header;
    use axum::routing::get;
    use axum::Router;
    use pdsswarm_runtime::proxy::fetch_did_doc;
    let app = Router::new()
        .route(
            "/small",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"id":"did:web:x.test"}"#,
                )
            }),
        )
        .route(
            "/big",
            get(|| async {
                let body = format!(r#"{{"id":"did:web:x.test","pad":"{}"}}"#, "x".repeat(2048));
                ([(header::CONTENT_TYPE, "application/json")], body)
            }),
        )
        .route(
            "/big-chunked",
            get(|| async {
                let stream = futures::stream::iter(vec![
                    Ok::<_, std::io::Error>(axum::body::Bytes::from_static(br#"{"pad":""#)),
                    Ok(axum::body::Bytes::from(vec![b'x'; 2048])),
                    Ok(axum::body::Bytes::from_static(br#""}"#)),
                ]);
                Body::from_stream(stream)
            }),
        )
        .route("/missing", get(|| async { StatusCode::NOT_FOUND }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::new();
    let doc = fetch_did_doc(&client, &format!("http://{addr}/small"), 1024)
        .await
        .unwrap();
    assert_eq!(doc["id"], "did:web:x.test");
    assert!(
        fetch_did_doc(&client, &format!("http://{addr}/big"), 1024)
            .await
            .is_err(),
        "oversized Content-Length body must fail"
    );
    assert!(
        fetch_did_doc(&client, &format!("http://{addr}/big-chunked"), 1024)
            .await
            .is_err(),
        "oversized chunked body must fail"
    );
    assert!(matches!(
        fetch_did_doc(&client, &format!("http://{addr}/missing"), 1024).await,
        Err(pdsswarm_runtime::identity::ResolveError::NotFound)
    ));
    task.abort();
}

/// MED-5: `DidServiceResolver` caps cached entries and evicts the oldest live entry.
#[tokio::test]
async fn did_service_resolver_caps_cache_entries() {
    use async_trait::async_trait;
    use pdsswarm_runtime::identity::{DidData, DidResolver, ResolveError, Service};
    use pdsswarm_runtime::proxy::{DidServiceResolver, ServiceResolver};
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Mutex;

    struct CountingResolver {
        hits: Mutex<HashMap<String, usize>>,
    }
    #[async_trait]
    impl DidResolver for CountingResolver {
        async fn resolve(&self, did: &str) -> Result<DidData, ResolveError> {
            *self
                .hits
                .lock()
                .unwrap()
                .entry(did.to_string())
                .or_insert(0) += 1;
            let mut services = BTreeMap::new();
            services.insert(
                "bsky_appview".to_string(),
                Service {
                    ty: "BskyAppView".to_string(),
                    endpoint: format!("https://{}.example.com", did.replace(':', "-")),
                },
            );
            Ok(DidData {
                did: did.to_string(),
                rotation_keys: vec![],
                atproto_key: "did:key:zQ3shmock".to_string(),
                handle: None,
                pds_endpoint: None,
                services,
            })
        }
    }

    let backing = Arc::new(CountingResolver {
        hits: Mutex::default(),
    });
    let resolver = DidServiceResolver::new(backing.clone()).cache_cap(3);
    for i in 0..10 {
        let did = format!("did:plc:user{i:020}");
        let ep = resolver.endpoint(&did, "bsky_appview").await.unwrap();
        assert!(ep.starts_with("https://did-plc-user"));
        assert!(resolver.cache_len() <= 3, "i={i}: {}", resolver.cache_len());
    }
    assert_eq!(resolver.cache_len(), 3);
    // Retained entries (7, 8, 9) are served from cache without hitting backing resolver again.
    for i in 7..10 {
        let did = format!("did:plc:user{i:020}");
        resolver.endpoint(&did, "bsky_appview").await.unwrap();
        assert_eq!(backing.hits.lock().unwrap()[&did], 1, "did {i} cached");
    }
    // Evicted entry (0) must hit backing resolver again.
    let evicted = format!("did:plc:user{:020}", 0);
    resolver.endpoint(&evicted, "bsky_appview").await.unwrap();
    assert_eq!(backing.hits.lock().unwrap()[&evicted], 2, "did 0 evicted");
    assert_eq!(resolver.cache_len(), 3);
}

/// G5-2: concurrent cache misses for the same key create stale queue entries;
/// subsequent inserts skip them and the compaction valve bounds `order`.
#[tokio::test]
async fn did_service_resolver_skips_stale_entries_and_bounds_queue() {
    use async_trait::async_trait;
    use pdsswarm_runtime::identity::{DidData, DidResolver, ResolveError, Service};
    use pdsswarm_runtime::proxy::{DidServiceResolver, ServiceResolver};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use tokio::sync::Barrier;

    struct BarrierResolver {
        barrier: std::sync::Mutex<Option<Arc<Barrier>>>,
        seq: AtomicU64,
    }
    #[async_trait]
    impl DidResolver for BarrierResolver {
        async fn resolve(&self, did: &str) -> Result<DidData, ResolveError> {
            let b = self.barrier.lock().unwrap().clone();
            if let Some(b) = b {
                b.wait().await;
                let n = self.seq.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(n * 5)).await;
            }
            let mut services = BTreeMap::new();
            services.insert(
                "bsky_appview".to_string(),
                Service {
                    ty: "BskyAppView".to_string(),
                    endpoint: format!("https://{}.example.com", did.replace(':', "-")),
                },
            );
            Ok(DidData {
                did: did.to_string(),
                rotation_keys: vec![],
                atproto_key: "did:key:zQ3shmock".to_string(),
                handle: None,
                pds_endpoint: None,
                services,
            })
        }
    }

    let backing = Arc::new(BarrierResolver {
        barrier: std::sync::Mutex::new(Some(Arc::new(Barrier::new(3)))),
        seq: AtomicU64::new(0),
    });
    let resolver = Arc::new(DidServiceResolver::new(backing.clone()).cache_cap(2));
    // Part 1: 3 concurrent misses for `did_a` leave 1 stale entry in front (the 3rd insert
    // popped the 1st stale entry via the `!matches` skip, leaving len 2).
    let did_a = "did:plc:aaaa0000000000000000";
    let futs: Vec<_> = (0..3)
        .map(|_| {
            let r = resolver.clone();
            tokio::spawn(async move { r.endpoint(did_a, "bsky_appview").await.unwrap() })
        })
        .collect();
    for f in futs {
        f.await.unwrap();
    }
    assert_eq!(resolver.cache_len(), 1);
    assert_eq!(resolver.cache_queue_len(), 2);
    // Subsequent distinct inserts trigger stale skips (`!matches`) and evict `did_a`.
    *backing.barrier.lock().unwrap() = None;
    resolver
        .endpoint("did:plc:bbbb0000000000000000", "bsky_appview")
        .await
        .unwrap();
    resolver
        .endpoint("did:plc:cccc0000000000000000", "bsky_appview")
        .await
        .unwrap();
    assert_eq!(resolver.cache_len(), 2);
    assert_eq!(resolver.cache_queue_len(), 2);

    // Phase 2a: exact boundary `order.len() == 2 * cache_cap` (4) must NOT compact.
    backing.seq.store(0, Ordering::Relaxed);
    *backing.barrier.lock().unwrap() = Some(Arc::new(Barrier::new(3)));
    let did_d = "did:plc:dddd0000000000000000";
    let futs: Vec<_> = (0..3)
        .map(|_| {
            let r = resolver.clone();
            tokio::spawn(async move { r.endpoint(did_d, "bsky_appview").await.unwrap() })
        })
        .collect();
    for f in futs {
        f.await.unwrap();
    }
    assert_eq!(resolver.cache_len(), 2);
    assert_eq!(resolver.cache_queue_len(), 4);

    // Phase 2b: crossing `2 * cache_cap` (5 > 4) compacts to exactly 2 live entries.
    let backing2 = Arc::new(BarrierResolver {
        barrier: std::sync::Mutex::new(None),
        seq: AtomicU64::new(0),
    });
    let resolver2 = Arc::new(DidServiceResolver::new(backing2.clone()).cache_cap(2));
    resolver2
        .endpoint("did:plc:xxxx0000000000000000", "bsky_appview")
        .await
        .unwrap();
    resolver2
        .endpoint("did:plc:yyyy0000000000000000", "bsky_appview")
        .await
        .unwrap();
    *backing2.barrier.lock().unwrap() = Some(Arc::new(Barrier::new(4)));
    let did_z = "did:plc:zzzz0000000000000000";
    let futs: Vec<_> = (0..4)
        .map(|_| {
            let r = resolver2.clone();
            tokio::spawn(async move { r.endpoint(did_z, "bsky_appview").await.unwrap() })
        })
        .collect();
    for f in futs {
        f.await.unwrap();
    }
    assert_eq!(resolver2.cache_len(), 2);
    assert_eq!(resolver2.cache_queue_len(), 2);
}

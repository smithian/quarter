//! Client metadata, redirect URIs and private_key_jwt client authentication.

mod support;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pdsswarm_runtime::oauth::client::{
    check_redirect_uri, loopback_metadata, ApplicationType, AuthMethod, ClientError,
};
use serde_json::{json, Value};
use support::oauth::*;

const NOW: u64 = 1_700_000_000;
const ISSUER: &str = "https://pds.test";

async fn host() -> (MockClientHost, DpopKey) {
    let h = MockClientHost::start().await;
    let k = DpopKey::generate();
    h.serve_standard(&k);
    (h, k)
}

fn is_metadata_err(r: &Result<impl std::fmt::Debug, ClientError>) -> bool {
    matches!(r, Err(ClientError::InvalidMetadata(_)))
}

#[tokio::test]
async fn fetches_and_validates_web_client() {
    let (h, _) = host().await;
    let md = h.clients().get(WEB_CLIENT, NOW).await.unwrap();
    assert_eq!(md.client_id, WEB_CLIENT);
    assert_eq!(md.application_type, ApplicationType::Web);
    assert_eq!(md.token_endpoint_auth_method, AuthMethod::None);
    assert!(md.scope.contains("include:com.example.authBasic"));
    assert!(md.allows_refresh());
    assert!(!md.loopback);
    assert_eq!(md.client_name.as_deref(), Some("Example App"));
    assert_eq!(md.default_redirect_uri(), Some(WEB_REDIRECT));
    let native = h.clients().get(NATIVE_CLIENT, NOW).await.unwrap();
    assert_eq!(native.application_type, ApplicationType::Native);
}

#[tokio::test]
async fn rejects_redirect_status() {
    let (h, _) = host().await;
    for status in [301, 302, 303, 307, 308, 201, 204, 404] {
        h.serve(
            WEB_CLIENT,
            status,
            "application/json",
            &web_metadata().to_string(),
        );
        let r = h.clients().get(WEB_CLIENT, NOW).await;
        assert!(is_metadata_err(&r), "{status}: {r:?}");
    }
}

#[tokio::test]
async fn rejects_wrong_content_type() {
    let (h, _) = host().await;
    for ct in [
        "text/html",
        "application/jsonx",
        "text/plain; charset=utf-8",
        "",
    ] {
        h.serve(WEB_CLIENT, 200, ct, &web_metadata().to_string());
        assert!(
            is_metadata_err(&h.clients().get(WEB_CLIENT, NOW).await),
            "{ct}"
        );
    }
    h.serve(
        WEB_CLIENT,
        200,
        "application/json; charset=utf-8",
        &web_metadata().to_string(),
    );
    assert!(h.clients().get(WEB_CLIENT, NOW).await.is_ok());
    // Larger than 1 MiB.
    let mut big = web_metadata();
    big["padding"] = json!("x".repeat(1 << 20));
    h.serve_json(WEB_CLIENT, &big);
    assert!(is_metadata_err(&h.clients().get(WEB_CLIENT, NOW).await));
}

#[tokio::test]
async fn rejects_client_id_mismatch() {
    let (h, _) = host().await;
    let mut md = web_metadata();
    md["client_id"] = json!("https://other.example.com/oauth-client-metadata.json");
    h.serve_json(WEB_CLIENT, &md);
    assert!(is_metadata_err(&h.clients().get(WEB_CLIENT, NOW).await));
    md.as_object_mut().unwrap().remove("client_id");
    h.serve_json(WEB_CLIENT, &md);
    assert!(is_metadata_err(&h.clients().get(WEB_CLIENT, NOW).await));
}

/// `web_metadata()` with `f` applied is rejected.
async fn rejects(h: &MockClientHost, f: impl FnOnce(&mut Value)) -> ClientError {
    let mut md = web_metadata();
    f(&mut md);
    h.serve_json(WEB_CLIENT, &md);
    h.clients().get(WEB_CLIENT, NOW).await.unwrap_err()
}

#[tokio::test]
async fn rejects_missing_dpop_bound() {
    let (h, _) = host().await;
    rejects(&h, |m| m["dpop_bound_access_tokens"] = json!(false)).await;
    rejects(&h, |m| {
        m.as_object_mut()
            .unwrap()
            .remove("dpop_bound_access_tokens");
    })
    .await;
}

type Edit = Box<dyn FnOnce(&mut Value)>;

#[tokio::test]
async fn rejects_invalid_metadata() {
    let (h, k) = host().await;
    let cases: Vec<(&str, Edit)> = vec![
        (
            "no atproto",
            Box::new(|m| m["scope"] = json!("transition:generic")),
        ),
        ("no scope", Box::new(|m| m["scope"] = Value::Null)),
        (
            "duplicate scope",
            Box::new(|m| m["scope"] = json!("atproto atproto")),
        ),
        (
            "implicit",
            Box::new(|m| m["grant_types"] = json!(["authorization_code", "implicit"])),
        ),
        (
            "no code grant",
            Box::new(|m| m["grant_types"] = json!(["refresh_token"])),
        ),
        (
            "dup grant",
            Box::new(|m| m["grant_types"] = json!(["authorization_code", "authorization_code"])),
        ),
        (
            "token response",
            Box::new(|m| m["response_types"] = json!(["token"])),
        ),
        (
            "default auth",
            Box::new(|m| {
                m.as_object_mut()
                    .unwrap()
                    .remove("token_endpoint_auth_method");
            }),
        ),
        (
            "none with alg",
            Box::new(|m| m["token_endpoint_auth_signing_alg"] = json!("none")),
        ),
        (
            "secret",
            Box::new(|m| m["token_endpoint_auth_method"] = json!("client_secret_post")),
        ),
        (
            "app type",
            Box::new(|m| m["application_type"] = json!("desktop")),
        ),
        ("no redirects", Box::new(|m| m["redirect_uris"] = json!([]))),
        (
            "http redirect",
            Box::new(|m| m["redirect_uris"] = json!(["http://app.example.com/cb"])),
        ),
        (
            "local redirect",
            Box::new(|m| m["redirect_uris"] = json!(["https://localhost/cb"])),
        ),
        (
            "test tld redirect",
            Box::new(|m| m["redirect_uris"] = json!(["https://app.test/cb"])),
        ),
        (
            "loopback for web",
            Box::new(|m| m["redirect_uris"] = json!(["http://127.0.0.1/cb"])),
        ),
        (
            "custom scheme for web",
            Box::new(|m| m["redirect_uris"] = json!(["com.example.app:/cb"])),
        ),
        (
            "javascript",
            Box::new(|m| m["redirect_uris"] = json!(["javascript:alert(1)"])),
        ),
        (
            "creds",
            Box::new(|m| m["redirect_uris"] = json!(["https://u:p@app.example.com/cb"])),
        ),
        (
            "client_uri elsewhere",
            Box::new(|m| m["client_uri"] = json!("https://evil.example.com")),
        ),
    ];
    for (name, f) in cases {
        let e = rejects(&h, f).await;
        assert!(
            matches!(
                e,
                ClientError::InvalidMetadata(_) | ClientError::InvalidRedirectUri(_)
            ),
            "{name}: {e:?}"
        );
    }
    // Both jwks and jwks_uri.
    let mut md = confidential_metadata(&k);
    md["jwks_uri"] = json!("https://backend.example.com/jwks.json");
    h.serve_json(CONFIDENTIAL_CLIENT, &md);
    assert!(is_metadata_err(
        &h.clients().get(CONFIDENTIAL_CLIENT, NOW).await
    ));
    // private_key_jwt with another alg, or without keys; a native confidential client.
    for f in [
        (|m: &mut Value| m["token_endpoint_auth_signing_alg"] = json!("RS256")) as fn(&mut Value),
        |m| m["jwks"] = json!({"keys": []}),
        |m| m["application_type"] = json!("native"),
    ] {
        let mut md = confidential_metadata(&k);
        f(&mut md);
        h.serve_json(CONFIDENTIAL_CLIENT, &md);
        assert!(
            h.clients().get(CONFIDENTIAL_CLIENT, NOW).await.is_err(),
            "{md}"
        );
    }
}

#[tokio::test]
async fn invalid_client_ids_rejected() {
    let (h, _) = host().await;
    for id in [
        "http://app.example.com/oauth-client-metadata.json",
        "https://app.example.com/",
        "https://app.example.com/dir/",
        "https://app.example.com/md.json#frag",
        "https://u@app.example.com/md.json",
        "https://192.0.2.1/md.json",
        "https://app.example.com/a/../md.json",
        "app.example.com",
        // N6: spec en.mdx:42, no port.
        "https://app.example.com:8443/md.json",
    ] {
        let r = h.clients().get(id, NOW).await;
        assert!(
            matches!(r, Err(ClientError::InvalidClientId(_))),
            "{id}: {r:?}"
        );
    }
}

#[tokio::test]
async fn loopback_virtual_metadata() {
    let (h, _) = host().await;
    let md = h.clients().get("http://localhost", NOW).await.unwrap();
    assert!(md.loopback);
    assert_eq!(md.application_type, ApplicationType::Native);
    assert_eq!(md.token_endpoint_auth_method, AuthMethod::None);
    assert_eq!(md.redirect_uris, ["http://127.0.0.1/", "http://[::1]/"]);
    assert_eq!(md.scope.to_string(), "atproto");
    assert!(md.allows_refresh());
    let id = "http://localhost/?scope=atproto%20transition:generic&redirect_uri=http%3A%2F%2F127.0.0.1%2Fcallback";
    let md = loopback_metadata(id).unwrap();
    assert_eq!(md.scope.to_string(), "atproto transition:generic");
    assert_eq!(md.redirect_uris, ["http://127.0.0.1/callback"]);
    // Ports are not matched, paths are.
    check_redirect_uri(&md, "http://127.0.0.1:61234/callback").unwrap();
    check_redirect_uri(&md, "http://127.0.0.1/callback").unwrap();
    assert!(check_redirect_uri(&md, "http://127.0.0.1:61234/other").is_err());
    assert!(check_redirect_uri(&md, "http://[::1]:61234/callback").is_err());
    for bad in [
        "http://localhost/path",
        "http://localhost?redirect_uri=http%3A%2F%2Flocalhost%2Fcb",
        "http://localhost?redirect_uri=https%3A%2F%2F127.0.0.1%2Fcb",
        "http://localhost?scope=transition:generic",
        "http://localhost?foo=bar",
        "http://localhost?scope=atproto#frag",
    ] {
        assert!(loopback_metadata(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn loopback_rejects_127_client_id() {
    let (h, _) = host().await;
    for id in [
        "http://127.0.0.1/",
        "http://127.0.0.1",
        "http://[::1]/",
        "http://localhost:8080/",
    ] {
        assert!(h.clients().get(id, NOW).await.is_err(), "{id}");
    }
}

#[tokio::test]
async fn native_custom_scheme_must_reverse_host() {
    let (h, _) = host().await;
    let serve = |r: &str| {
        let mut md = native_metadata();
        md["redirect_uris"] = json!([r]);
        h.serve_json(NATIVE_CLIENT, &md);
    };
    for bad in [
        "com.example.app:/callback",
        "native.example.com:/callback",
        "com.example.native://callback",
        "com.example.native:callback",
        "https://app.example.com/callback",
    ] {
        serve(bad);
        let r = h.clients().get(NATIVE_CLIENT, NOW).await;
        assert!(
            matches!(r, Err(ClientError::InvalidRedirectUri(_))),
            "{bad}: {r:?}"
        );
    }
    for good in [
        "com.example.native:/callback",
        "https://native.example.com/callback",
    ] {
        serve(good);
        let md = h.clients().get(NATIVE_CLIENT, NOW).await.unwrap();
        check_redirect_uri(&md, good).unwrap();
    }
}

#[tokio::test]
async fn web_redirect_exact_match() {
    let (h, _) = host().await;
    let md = h.clients().get(WEB_CLIENT, NOW).await.unwrap();
    check_redirect_uri(&md, WEB_REDIRECT).unwrap();
    for bad in [
        "https://app.example.com/callback/",
        "https://app.example.com/callback?x=1",
        "https://app.example.com:8443/callback",
        "https://APP.example.com/callback",
        "https://app.example.com/Callback",
    ] {
        assert!(check_redirect_uri(&md, bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn confidential_assertion_verified() {
    let (h, k) = host().await;
    let clients = h.clients();
    let md = clients.get(CONFIDENTIAL_CLIENT, NOW).await.unwrap();
    assert!(md.is_confidential());
    let a = client_assertion(&k, CONFIDENTIAL_CLIENT, ISSUER, NOW, "a1");
    let auth = clients.verify_assertion(&md, &a, ISSUER, NOW).unwrap();
    assert_eq!(auth.kid, "k1");
    assert_eq!(auth.alg, "ES256");
    assert_eq!(auth.jkt, k.jkt());
    // A key the client doesn't list, an old or future iat, a wrong iss, a bad kid.
    let other = DpopKey::generate();
    let forged = client_assertion(&other, CONFIDENTIAL_CLIENT, ISSUER, NOW, "a2");
    assert!(clients.verify_assertion(&md, &forged, ISSUER, NOW).is_err());
    for iat in [NOW - 61, NOW + 61] {
        let a = client_assertion(&k, CONFIDENTIAL_CLIENT, ISSUER, iat, &format!("t{iat}"));
        assert!(
            clients.verify_assertion(&md, &a, ISSUER, NOW).is_err(),
            "{iat}"
        );
    }
    let a = client_assertion(&k, WEB_CLIENT, ISSUER, NOW, "a3");
    assert!(clients.verify_assertion(&md, &a, ISSUER, NOW).is_err());
    let a = k.sign(
        &json!({"alg": "ES256", "kid": "k2"}),
        &json!({"iss": CONFIDENTIAL_CLIENT, "sub": CONFIDENTIAL_CLIENT, "aud": ISSUER,
                "iat": NOW, "jti": "a4"}),
    );
    assert!(clients.verify_assertion(&md, &a, ISSUER, NOW).is_err());
    let a = k.sign(
        &json!({"alg": "ES256", "kid": "k1"}),
        &json!({"iss": CONFIDENTIAL_CLIENT, "sub": CONFIDENTIAL_CLIENT, "aud": ISSUER,
                "iat": NOW - 30, "exp": NOW - 1, "jti": "a5"}),
    );
    assert!(clients.verify_assertion(&md, &a, ISSUER, NOW).is_err());
    // A public client has nothing to verify against.
    let web = clients.get(WEB_CLIENT, NOW).await.unwrap();
    let a = client_assertion(&k, WEB_CLIENT, ISSUER, NOW, "a6");
    assert!(clients.verify_assertion(&web, &a, ISSUER, NOW).is_err());
}

#[tokio::test]
async fn confidential_keys_from_jwks_uri() {
    let (h, k) = host().await;
    let mut md = confidential_metadata(&k);
    let jwks = md.as_object_mut().unwrap().remove("jwks").unwrap();
    md["jwks_uri"] = json!("https://backend.example.com/jwks.json");
    h.serve_json(CONFIDENTIAL_CLIENT, &md);
    h.serve_json("https://backend.example.com/jwks.json", &jwks);
    let clients = h.clients();
    let md = clients.get(CONFIDENTIAL_CLIENT, NOW).await.unwrap();
    let a = client_assertion(&k, CONFIDENTIAL_CLIENT, ISSUER, NOW, "a1");
    assert!(clients.verify_assertion(&md, &a, ISSUER, NOW).is_ok());
}

#[tokio::test]
async fn assertion_jti_replay_rejected() {
    let (h, k) = host().await;
    let clients = h.clients();
    let md = clients.get(CONFIDENTIAL_CLIENT, NOW).await.unwrap();
    let a = client_assertion(&k, CONFIDENTIAL_CLIENT, ISSUER, NOW, "a1");
    clients.verify_assertion(&md, &a, ISSUER, NOW).unwrap();
    assert!(clients.verify_assertion(&md, &a, ISSUER, NOW + 30).is_err());
    let again = client_assertion(&k, CONFIDENTIAL_CLIENT, ISSUER, NOW + 1, "a1");
    assert!(clients
        .verify_assertion(&md, &again, ISSUER, NOW + 1)
        .is_err());
}

#[tokio::test]
async fn assertion_wrong_aud_rejected() {
    let (h, k) = host().await;
    let clients = h.clients();
    let md = clients.get(CONFIDENTIAL_CLIENT, NOW).await.unwrap();
    for aud in ["https://other.test", "https://pds.test/oauth/token"] {
        let a = client_assertion(&k, CONFIDENTIAL_CLIENT, aud, NOW, aud);
        assert!(
            clients.verify_assertion(&md, &a, ISSUER, NOW).is_err(),
            "{aud}"
        );
    }
}

#[tokio::test]
async fn cache_expires_after_10_min() {
    let (h, _) = host().await;
    let clients = h.clients();
    clients.get(WEB_CLIENT, NOW).await.unwrap();
    h.serve(WEB_CLIENT, 500, "application/json", "{}");
    assert!(clients.get(WEB_CLIENT, NOW + 599).await.is_ok());
    assert!(clients.get(WEB_CLIENT, NOW + 600).await.is_err());
    // A failure is not cached.
    h.serve_json(WEB_CLIENT, &web_metadata());
    assert!(clients.get(WEB_CLIENT, NOW + 601).await.is_ok());
}

#[test]
fn loopback_redirect_port_is_never_matched() {
    // Spec en.mdx:111, 115: loopback port numbers are ignored, even when the
    // registered redirect_uri names one.
    let id = "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fcb";
    let md = loopback_metadata(id).unwrap();
    assert_eq!(md.redirect_uris, ["http://127.0.0.1:8080/cb"]);
    check_redirect_uri(&md, "http://127.0.0.1:8080/cb").unwrap();
    check_redirect_uri(&md, "http://127.0.0.1:9090/cb").unwrap();
    check_redirect_uri(&md, "http://127.0.0.1/cb").unwrap();
    assert!(check_redirect_uri(&md, "http://127.0.0.1:9090/other").is_err());
}

/// Verify an assertion from `k` against the confidential client, its key edited by
/// `edit` and its claims by `claims`.
async fn verify_edited(
    h: &MockClientHost,
    k: &DpopKey,
    edit: impl FnOnce(&mut Value),
    claims: impl FnOnce(&mut Value),
    now: u64,
) -> Result<(), ClientError> {
    let mut md = confidential_metadata(k);
    edit(&mut md["jwks"]["keys"][0]);
    h.serve_json(CONFIDENTIAL_CLIENT, &md);
    let clients = h.clients();
    let md = clients.get(CONFIDENTIAL_CLIENT, NOW).await.unwrap();
    let mut c = json!({"iss": CONFIDENTIAL_CLIENT, "sub": CONFIDENTIAL_CLIENT,
        "aud": ISSUER, "iat": NOW, "jti": "j"});
    claims(&mut c);
    let a = k.sign(&json!({"alg": "ES256", "kid": "k1"}), &c);
    clients.verify_assertion(&md, &a, ISSUER, now).map(|_| ())
}

#[tokio::test]
async fn assertion_key_must_be_a_public_p256_signing_key() {
    let (h, k) = host().await;
    let none = |_: &mut Value| {};
    assert!(verify_edited(&h, &k, none, none, NOW).await.is_ok());
    assert!(
        verify_edited(&h, &k, |j| j["alg"] = json!("ES256"), none, NOW)
            .await
            .is_ok()
    );
    let d = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let edits: Vec<(&str, Edit)> = vec![
        ("kty", Box::new(|j| j["kty"] = json!("XX"))),
        ("crv", Box::new(|j| j["crv"] = json!("P-384"))),
        ("d", Box::new(move |j| j["d"] = json!(d))),
        ("use", Box::new(|j| j["use"] = json!("enc"))),
        ("alg", Box::new(|j| j["alg"] = json!("RS256"))),
    ];
    for (name, e) in edits {
        assert!(verify_edited(&h, &k, e, none, NOW).await.is_err(), "{name}");
    }
}

#[tokio::test]
async fn assertion_claims_iss_sub_aud_and_iat_window() {
    let (h, k) = host().await;
    let none = |_: &mut Value| {};
    let ok = |f: Box<dyn FnOnce(&mut Value)>| {
        let (h, k) = (&h, &k);
        async move { verify_edited(h, k, none, f, NOW).await.is_ok() }
    };
    assert!(!ok(Box::new(|c| c["sub"] = json!(WEB_CLIENT))).await);
    assert!(!ok(Box::new(|c| c["iss"] = json!(WEB_CLIENT))).await);
    assert!(ok(Box::new(|c| c["aud"] = json!([ISSUER]))).await);
    assert!(
        ok(Box::new(
            |c| c["aud"] = json!(["https://other.test", ISSUER])
        ))
        .await
    );
    assert!(!ok(Box::new(|c| c["aud"] = json!(["https://other.test"]))).await);
    assert!(!ok(Box::new(|c| c["aud"] = json!(7))).await);
    // iat may be 60 s either side of now.
    assert!(ok(Box::new(|c| c["iat"] = json!(NOW - 60))).await);
    assert!(ok(Box::new(|c| c["iat"] = json!(NOW + 60))).await);
}

#[tokio::test]
async fn assertion_jti_is_remembered_while_its_iat_is_in_range() {
    let (h, k) = host().await;
    let clients = h.clients();
    let md = clients.get(CONFIDENTIAL_CLIENT, NOW).await.unwrap();
    let signed = |iat: u64| {
        k.sign(
            &json!({"alg": "ES256", "kid": "k1"}),
            &json!({"iss": CONFIDENTIAL_CLIENT, "sub": CONFIDENTIAL_CLIENT,
                    "aud": ISSUER, "iat": iat, "jti": "j"}),
        )
    };
    let a = signed(NOW);
    clients.verify_assertion(&md, &a, ISSUER, NOW).unwrap();
    // The last second its iat passes, a replay is still caught.
    assert!(matches!(
        clients.verify_assertion(&md, &a, ISSUER, NOW + 60),
        Err(ClientError::InvalidClient(m)) if m.contains("replayed")
    ));
    // Once that window has passed, the jti may be used again.
    let later = NOW + 120;
    clients
        .verify_assertion(&md, &signed(later), ISSUER, later)
        .unwrap();
}

/// MED-5: client assertions with an overlong `jti` are rejected before caching.
#[tokio::test]
async fn verify_assertion_rejects_overlong_jti() {
    use pdsswarm_runtime::oauth::client::MAX_JTI_BYTES;
    let (h, k) = host().await;
    let clients = h.clients();
    let md = clients.get(CONFIDENTIAL_CLIENT, NOW).await.unwrap();
    let signed = |jti: &str| {
        k.sign(
            &json!({"alg": "ES256", "kid": "k1"}),
            &json!({"iss": CONFIDENTIAL_CLIENT, "sub": CONFIDENTIAL_CLIENT,
                    "aud": ISSUER, "iat": NOW, "jti": jti}),
        )
    };
    let ok_jti = "a".repeat(MAX_JTI_BYTES);
    clients
        .verify_assertion(&md, &signed(&ok_jti), ISSUER, NOW)
        .unwrap();
    let too_long = "b".repeat(MAX_JTI_BYTES + 1);
    assert!(matches!(
        clients.verify_assertion(&md, &signed(&too_long), ISSUER, NOW),
        Err(ClientError::InvalidClient(m)) if m.contains("jti")
    ));
}

#[tokio::test]
async fn metadata_defaults_and_redirect_rules() {
    let (h, _) = host().await;
    // grant_types and response_types have defaults.
    let mut md = web_metadata();
    let o = md.as_object_mut().unwrap();
    o.remove("grant_types");
    o.remove("response_types");
    h.serve_json(WEB_CLIENT, &md);
    let got = h.clients().get(WEB_CLIENT, NOW).await.unwrap();
    assert_eq!(got.grant_types, ["authorization_code"]);
    assert_eq!(got.response_types, ["code"]);
    // Web redirects: no user, no loopback IP; http and other schemes say why.
    for (uri, why) in [
        ("https://user@app.example.com/callback", "credentials"),
        ("https://127.0.0.1/callback", "local host"),
        (
            "http://app.example.com/callback",
            "http is only for loopback",
        ),
        ("myapp:/callback", "unsupported scheme"),
    ] {
        let e = rejects(&h, |m| m["redirect_uris"] = json!([uri])).await;
        assert!(
            matches!(&e, ClientError::InvalidRedirectUri(m) if m.contains(why)),
            "{uri}: {e:?}"
        );
    }
    // client_uri must be the client_id's path or a parent of it.
    let e = rejects(&h, |m| {
        m["client_uri"] = json!("https://app.example.com/other")
    })
    .await;
    assert!(is_metadata_err(&Err::<(), _>(e)));
    let mut md = web_metadata();
    md["client_uri"] = json!(WEB_CLIENT);
    h.serve_json(WEB_CLIENT, &md);
    h.clients().get(WEB_CLIENT, NOW).await.unwrap();
}

#[tokio::test]
async fn native_redirects_need_a_dotted_scheme_and_a_single_slash() {
    let (h, _) = host().await;
    for (uri, why) in [
        ("myapp:/callback", "unsupported scheme"),
        (
            "com.example.native:///callback",
            "must be com.example.native:/path",
        ),
    ] {
        let mut md = native_metadata();
        md["redirect_uris"] = json!([uri]);
        h.serve_json(NATIVE_CLIENT, &md);
        let r = h.clients().get(NATIVE_CLIENT, NOW).await;
        assert!(
            matches!(&r, Err(ClientError::InvalidRedirectUri(m)) if m.contains(why)),
            "{uri}: {r:?}"
        );
    }
}

#[test]
fn loopback_scope_is_given_once() {
    assert!(loopback_metadata("http://localhost?scope=atproto").is_ok());
    assert!(loopback_metadata("http://localhost?scope=atproto&scope=atproto").is_err());
}

#[tokio::test]
async fn metadata_cache_is_capped_at_1000() {
    let (h, _) = host().await;
    let clients = h.clients();
    let id = |i: usize| format!("https://app.example.com/c{i}.json");
    let serve = |id: &str| {
        let mut md = web_metadata();
        md["client_id"] = json!(id);
        h.serve_json(id, &md);
    };
    // 999 entries ten minutes old, then a fresh one: 1000.
    for i in 0..999 {
        serve(&id(i));
        clients.get(&id(i), NOW).await.unwrap();
    }
    let later = NOW + 600;
    serve("https://app.example.com/x.json");
    clients
        .get("https://app.example.com/x.json", later)
        .await
        .unwrap();
    // At the cap, the stale entries make room and the fresh one stays.
    serve("https://app.example.com/y.json");
    clients
        .get("https://app.example.com/y.json", later)
        .await
        .unwrap();
    h.serve(
        "https://app.example.com/x.json",
        500,
        "application/json",
        "{}",
    );
    assert!(clients
        .get("https://app.example.com/x.json", later)
        .await
        .is_ok());
    // A cache full of fresh entries is cleared.
    serve("https://app.example.com/x.json");
    for i in 1000..1998 {
        serve(&id(i));
        clients.get(&id(i), later).await.unwrap();
    }
    serve("https://app.example.com/z.json");
    clients
        .get("https://app.example.com/z.json", later)
        .await
        .unwrap();
    h.serve(
        "https://app.example.com/y.json",
        500,
        "application/json",
        "{}",
    );
    assert!(clients
        .get("https://app.example.com/y.json", later)
        .await
        .is_err());
}

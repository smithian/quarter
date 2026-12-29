//! The authorization server end to end: metadata, PAR, passkey sign-in, consent,
//! code exchange, refresh rotation and revocation.

mod support;

use std::sync::Arc;

use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_runtime::bucket::Bucket;
use reqwest::StatusCode;
use serde_json::{json, Value};
use support::oauth::*;
use support::{resolver_for, spawn_runtime_with, Opts, TestDevice, TestRuntime, SEC, T};

const DAY: u64 = 86_400 * SEC;
const SET: &str = "com.example.authBasic";
const WEB_SCOPE: &str =
    "atproto transition:generic repo:com.example.post include:com.example.authBasic";

fn basic_set() -> Value {
    json!({
        "type": "permission-set",
        "title": "Basic example access",
        "detail": "Likes things",
        "permissions": [
            {"type": "permission", "resource": "repo", "collection": ["com.example.like"]},
        ]
    })
}

struct World {
    clock: Arc<FakeClock>,
    device: TestDevice,
    rt: TestRuntime,
    lex: MockLexiconAuthority,
    host: MockClientHost,
    conf_key: DpopKey,
    pk: PasskeyDriver,
    cred: String,
    bucket: Bucket,
}

async fn world_on(bucket: Bucket) -> World {
    world_on_with(bucket, vec![]).await
}

async fn world_on_with(bucket: Bucket, vars: Vec<(&'static str, String)>) -> World {
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let lex = MockLexiconAuthority::start().await;
    lex.publish_set(SET, basic_set());
    let host = MockClientHost::start().await;
    let conf_key = DpopKey::generate();
    host.serve_standard(&conf_key);
    let rt = spawn_runtime_with(
        bucket.clone(),
        clock.clone(),
        resolver_for(&device),
        Opts {
            oauth: Some(lex.oauth_deps(&host)),
            vars,
            ..Opts::default()
        },
    )
    .await;
    rt.ready(&mut device).await;
    let mut pk = PasskeyDriver::default();
    let cred = pk.enrol(&rt, &device, "phone").await;
    World {
        clock,
        device,
        rt,
        lex,
        host,
        conf_key,
        pk,
        cred,
        bucket,
    }
}

async fn world() -> World {
    world_on(Bucket::memory()).await
}

impl World {
    async fn sign_in(&mut self) -> String {
        self.pk.sign_in(&self.rt).await.unwrap()
    }

    fn web(&self) -> TestClient {
        TestClient::web(self.clock.clone())
    }

    fn confidential(&self) -> TestClient {
        TestClient::confidential(self.clock.clone(), DpopKey(self.conf_key.0.clone()))
    }

    fn now(&self) -> u64 {
        self.clock.now_micros() / 1_000_000
    }

    async fn session(&self, sid: &str) -> Option<pdsswarm_runtime::oauth::store::OAuthSession> {
        self.rt.state.oauth.store.get_session(sid).await.unwrap()
    }

    /// The `sid` inside an access token.
    fn sid_of(&self, access: &str) -> String {
        self.rt
            .state
            .oauth
            .keys()
            .access
            .verify(access, self.now())
            .unwrap()
            .sid
    }
}

fn err(r: &Resp) -> &str {
    r.body["error"].as_str().unwrap_or("")
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k} in {v}"))
}

#[tokio::test]
async fn metadata_documents_match_spec() {
    let w = world().await;
    let (s, m) =
        w.rt.get("/.well-known/oauth-authorization-server", None)
            .await;
    assert_eq!(s, StatusCode::OK);
    let iss = "https://pds.test";
    assert_eq!(m["issuer"], iss);
    assert_eq!(
        m["authorization_endpoint"],
        format!("{iss}/oauth/authorize")
    );
    assert_eq!(m["token_endpoint"], format!("{iss}/oauth/token"));
    assert_eq!(m["revocation_endpoint"], format!("{iss}/oauth/revoke"));
    assert_eq!(
        m["revocation_endpoint_auth_methods_supported"],
        json!(["none", "private_key_jwt"])
    );
    assert_eq!(
        m["revocation_endpoint_auth_signing_alg_values_supported"],
        json!(["ES256"])
    );
    assert_eq!(
        m["pushed_authorization_request_endpoint"],
        format!("{iss}/oauth/par")
    );
    assert_eq!(m["require_pushed_authorization_requests"], true);
    assert_eq!(m["response_types_supported"], json!(["code"]));
    assert_eq!(m["response_modes_supported"], json!(["query", "fragment"]));
    assert_eq!(
        m["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(m["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        m["token_endpoint_auth_methods_supported"],
        json!(["none", "private_key_jwt"])
    );
    assert_eq!(
        m["token_endpoint_auth_signing_alg_values_supported"],
        json!(["ES256"])
    );
    assert_eq!(
        m["scopes_supported"],
        json!([
            "atproto",
            "transition:generic",
            "transition:chat.bsky",
            "transition:email"
        ])
    );
    assert_eq!(m["authorization_response_iss_parameter_supported"], true);
    assert_eq!(m["dpop_signing_alg_values_supported"], json!(["ES256"]));
    assert_eq!(m["client_id_metadata_document_supported"], true);
    assert_eq!(
        m["prompt_values_supported"],
        json!(["none", "login", "consent"])
    );
    assert_ne!(m["require_request_uri_registration"], false);

    let (s, r) =
        w.rt.get("/.well-known/oauth-protected-resource", None)
            .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(r["resource"], iss);
    assert_eq!(r["authorization_servers"], json!([iss]));
    assert_eq!(r["scopes_supported"], json!([]));
    assert_eq!(r["bearer_methods_supported"], json!(["header"]));
}

#[tokio::test]
async fn full_public_client_flow() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, WEB_SCOPE, None).await;
    assert_eq!(p["state"], "st-123");
    assert_eq!(p["iss"], "https://pds.test");
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let t = &r.body;
    assert_eq!(t["sub"], support::DID);
    assert_eq!(t["token_type"], "DPoP");
    assert_eq!(t["expires_in"], 900);
    assert!(str_of(t, "refresh_token").starts_with("ref-"));
    // D1: the scope is expanded; the include is replaced by its permissions.
    let scope: Vec<&str> = str_of(t, "scope").split(' ').collect();
    for s in [
        "atproto",
        "transition:generic",
        "repo:com.example.post",
        "repo:com.example.like",
    ] {
        assert!(scope.contains(&s), "{scope:?}");
    }
    assert!(
        !scope.iter().any(|s| s.starts_with("include:")),
        "{scope:?}"
    );
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.headers["pragma"], "no-cache");
    assert!(r.headers.contains_key("dpop-nonce"));
    // The session records what was granted, and by which passkey.
    let s = w
        .session(&w.sid_of(str_of(t, "access_token")))
        .await
        .unwrap();
    assert_eq!(s.client_id, WEB_CLIENT);
    assert_eq!(s.jkt, c.dpop.jkt());
    assert_eq!(s.authorized_by, w.cred);
    assert!(s.granted_scope.contains("include:com.example.authBasic"));
    assert_eq!(s.expanded_scope, str_of(t, "scope"));
    // The access token carries no scope claim (D1).
    let claims = str_of(t, "access_token")
        .split('.')
        .nth(1)
        .unwrap()
        .to_string();
    let claims: Value = serde_json::from_slice(
        &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, claims).unwrap(),
    )
    .unwrap();
    assert!(claims.get("scope").is_none(), "{claims}");
    assert_eq!(claims["cnf"]["jkt"], c.dpop.jkt());
}

#[tokio::test]
async fn full_confidential_client_flow() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.confidential();
    let t = c.login(&w.rt, &sid, "atproto transition:generic").await;
    assert_eq!(t["sub"], support::DID);
    let s = w
        .session(&w.sid_of(str_of(&t, "access_token")))
        .await
        .unwrap();
    let auth = s.client_auth.unwrap();
    assert_eq!(auth.kid, "k1");
    assert_eq!(auth.jkt, w.conf_key.jkt());
    // Two years of session, 90 days of refresh.
    assert_eq!(s.session_expires_at - s.created_at, 2 * 365 * 86_400);
    assert_eq!(s.refresh_expires_at - s.created_at, 90 * 86_400);
    let r = c.refresh(&w.rt, str_of(&t, "refresh_token")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    // Without its assertion, a confidential client is refused.
    let mut bare = w.web();
    bare.client_id = CONFIDENTIAL_CLIENT.into();
    bare.redirect_uri = CONFIDENTIAL_REDIRECT.into();
    let r = bare.par(&w.rt, "atproto", &[]).await;
    assert_eq!(err(&r), "invalid_client");
}

#[tokio::test]
async fn par_requires_dpop_nonce() {
    let w = world().await;
    let mut c = w.web();
    let form = c.par_params("atproto", &[]);
    // No proof at all.
    let r = c.post_raw(&w.rt, "/oauth/par", &form, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(err(&r), "invalid_dpop_proof");
    assert!(r.headers["www-authenticate"]
        .to_str()
        .unwrap()
        .starts_with("DPoP "));
    // A proof without a nonce.
    c.nonce = None;
    let p = c.proof("POST", "/oauth/par", None);
    let r = c.post_raw(&w.rt, "/oauth/par", &form, Some(p)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(err(&r), "use_dpop_nonce");
    assert!(r.headers.contains_key("dpop-nonce"));
    // With the nonce it was given.
    let p = c.proof("POST", "/oauth/par", None);
    let r = c.post_raw(&w.rt, "/oauth/par", &form, Some(p)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert!(str_of(&r.body, "request_uri").starts_with("urn:ietf:params:oauth:request_uri:req-"));
    assert_eq!(r.body["expires_in"], 300);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.headers["pragma"], "no-cache");
}

#[tokio::test]
async fn htu_from_host_header_is_ignored() {
    let w = world().await;
    let mut c = w.web();
    c.post(&w.rt, "/oauth/par", &c.par_params("atproto", &[]))
        .await;
    let form = c.par_params("atproto", &[]);
    // A proof for the address the request was actually sent to is not this server's.
    let mut p = ProofClaims {
        htm: "POST".into(),
        htu: format!("{}/oauth/par", w.rt.url),
        iat: c.now(),
        jti: "j-local".into(),
        nonce: c.nonce.clone(),
        ath: None,
    };
    let r = c
        .post_raw(&w.rt, "/oauth/par", &form, Some(c.dpop.proof(&p)))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    // Nor is one that names whatever Host header the request carries.
    p.htu = "https://evil.example/oauth/par".into();
    p.jti = "j-evil".into();
    let resp = c
        .http
        .post(format!("{}/oauth/par", w.rt.url))
        .header("host", "evil.example")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("DPoP", c.dpop.proof(&p))
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(&form)
                .finish(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn par_rejects_scope_outside_client_metadata() {
    let w = world().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto repo:com.example.other", &[]).await;
    assert_eq!(err(&r), "invalid_scope", "{}", r.body);
    let r = c.par(&w.rt, "transition:generic", &[]).await;
    assert_eq!(err(&r), "invalid_scope", "atproto is required: {}", r.body);
    // N2: values that are not atproto scopes are dropped, not refused.
    let r = c.par(&w.rt, "atproto openid", &[]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
}

#[tokio::test]
async fn par_rejects_plain_pkce() {
    let w = world().await;
    let mut c = w.web();
    let r = c
        .par(&w.rt, "atproto", &[("code_challenge_method", "plain")])
        .await;
    assert_eq!(err(&r), "invalid_request");
    let r = c
        .par(&w.rt, "atproto", &[("code_challenge_method", "")])
        .await;
    assert_eq!(err(&r), "invalid_request");
    let r = c
        .par(&w.rt, "atproto", &[("code_challenge", "short")])
        .await;
    assert_eq!(err(&r), "invalid_request");
}

#[tokio::test]
async fn par_rejects_reused_code_challenge() {
    let w = world().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[]).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let r = c.par(&w.rt, "atproto", &[]).await;
    assert_eq!(err(&r), "invalid_request", "{}", r.body);
    // A request refused for another reason does not use the challenge up.
    let mut d = w.web();
    let r = d.par(&w.rt, "atproto", &[("state", "")]).await;
    assert_eq!(err(&r), "invalid_request");
    let r = d.par(&w.rt, "atproto", &[]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    // After 24 h it may be used again.
    w.clock.advance(DAY);
    let r = c.par(&w.rt, "atproto", &[]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
}

#[tokio::test]
async fn par_checks_request_parameters() {
    let w = world().await;
    let mut c = w.web();
    for (k, v, e) in [
        ("response_type", "token", "unsupported_response_type"),
        ("state", "", "invalid_request"),
        ("redirect_uri", "https://evil.example/cb", "invalid_request"),
        ("response_mode", "form_post", "invalid_request"),
        ("prompt", "select_account", "invalid_request"),
        ("request", "e30.e30.", "invalid_request"),
        ("request_uri", "urn:example:r1", "invalid_request"),
    ] {
        c.verifier = format!("{}{k}", "v".repeat(43));
        let r = c.par(&w.rt, "atproto", &[(k, v)]).await;
        assert_eq!(err(&r), e, "{k}={v}: {}", r.body);
    }
    // An unknown client.
    let mut u = TestClient::new(
        "https://unknown.example.com/md.json",
        "https://unknown.example.com/cb",
        w.clock.clone(),
    );
    let r = u.par(&w.rt, "atproto", &[]).await;
    assert_eq!(err(&r), "invalid_client");
    // A public client may not send an assertion.
    let mut c = w.web();
    let mut form = c.par_params("atproto", &[]);
    form.push((
        "client_assertion_type".into(),
        pdsswarm_runtime::oauth::client::JWT_BEARER.into(),
    ));
    form.push(("client_assertion".into(), "x.y.z".into()));
    let r = c.post(&w.rt, "/oauth/par", &form).await;
    assert_eq!(err(&r), "invalid_client");
    // Either half alone too.
    for (k, v) in [
        (
            "client_assertion_type",
            pdsswarm_runtime::oauth::client::JWT_BEARER,
        ),
        ("client_assertion", "x.y.z"),
    ] {
        let mut c = w.web();
        let mut form = c.par_params("atproto", &[]);
        form.push((k, v).into_owned());
        let r = c.post(&w.rt, "/oauth/par", &form).await;
        assert_eq!(err(&r), "invalid_client", "{k}: {}", r.body);
    }
    // A repeated parameter.
    let mut form = c.par_params("atproto", &[]);
    form.push(("state", "again").into_owned());
    let r = c.post(&w.rt, "/oauth/par", &form).await;
    assert_eq!(err(&r), "invalid_request");
}

trait Owned {
    fn into_owned(self) -> (String, String);
}

impl Owned for (&str, &str) {
    fn into_owned(self) -> (String, String) {
        (self.0.to_string(), self.1.to_string())
    }
}

#[tokio::test]
async fn par_rejects_login_hint_for_other_account() {
    let w = world().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[("login_hint", "bob.test")]).await;
    assert_eq!(err(&r), "invalid_request");
    let r = c
        .par(
            &w.rt,
            "atproto",
            &[("login_hint", "did:plc:someoneelse2345678901")],
        )
        .await;
    assert_eq!(err(&r), "invalid_request");
    // The account's DID, or its handle in any case (N4).
    for hint in [support::DID, "alice.test", "Alice.TEST"] {
        let mut c = w.web();
        let r = c.par(&w.rt, "atproto", &[("login_hint", hint)]).await;
        assert_eq!(r.status, StatusCode::CREATED, "{hint}: {}", r.body);
    }
}

#[tokio::test]
async fn par_fails_on_unresolvable_permission_set() {
    let w = world().await;
    let mut md = web_metadata();
    md["scope"] = json!("atproto include:com.example.authMissing");
    w.host.serve_json(WEB_CLIENT, &md);
    let mut c = w.web();
    let r = c
        .par(&w.rt, "atproto include:com.example.authMissing", &[])
        .await;
    assert_eq!(err(&r), "invalid_scope", "{}", r.body);
}

#[tokio::test]
async fn par_rate_limited() {
    let w = world().await;
    let mut c = w.web();
    for _ in 0..30 {
        c.post_raw(&w.rt, "/oauth/par", &[], None).await;
    }
    let r = c.post_raw(&w.rt, "/oauth/par", &[], None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn authorize_unknown_request_uri_shows_error_page_no_redirect() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let c = w.web();
    for uri in ["urn:ietf:params:oauth:request_uri:req-nope", "garbage"] {
        let (s, h, body) = c.authorize(&w.rt, uri, Some(&sid)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert!(h.get("location").is_none());
        assert!(body.contains("unknown"), "{body}");
    }
    // Expired.
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    w.clock.advance(300 * SEC);
    let (s, h, _) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(h.get("location").is_none());
}

#[tokio::test]
async fn authorize_client_id_must_match_request() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let mut other = w.web();
    other.client_id = NATIVE_CLIENT.into();
    let (s, h, _) = other.authorize(&w.rt, &uri, Some(&sid)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(h.get("location").is_none());
}

#[tokio::test]
async fn authorize_without_browser_session_shows_passkey_sign_in() {
    let w = world().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (s, h, body) = c.authorize(&w.rt, &uri, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("id=\"signin\""), "{body}");
    assert!(!body.to_lowercase().contains("password"), "{body}");
    assert_eq!(h["x-frame-options"], "DENY");
    // A forged cookie is no session.
    let (_, _, body) = c.authorize(&w.rt, &uri, Some("forged")).await;
    assert!(body.contains("id=\"signin\""));
}

#[tokio::test]
async fn prompt_none_never_signs_in_silently() {
    let mut w = world().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[("prompt", "none")]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (s, h, _) = c.authorize(&w.rt, &uri, None).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let p = redirect_params(h["location"].to_str().unwrap());
    assert_eq!(p["error"], "login_required");
    assert_eq!(p["state"], "st-123");

    let sid = w.sign_in().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[("prompt", "none")]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, h, _) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    let p = redirect_params(h["location"].to_str().unwrap());
    assert_eq!(p["error"], "consent_required");
    assert!(!p.contains_key("code"));
}

#[tokio::test]
async fn prompt_login_needs_a_fresh_sign_in() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    w.clock.advance(SEC);
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[("prompt", "login")]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, _, body) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    assert!(body.contains("id=\"signin\""));
    let fresh = w.sign_in().await;
    let (_, _, body) = c.authorize(&w.rt, &uri, Some(&fresh)).await;
    assert!(body.contains("name=\"csrf\""), "{body}");
    // The sign-in fell in the request's own second; the decision accepts it too.
    let csrf = csrf_of(&body);
    let (s, h, body) = c
        .decide(
            &w.rt,
            Some(&fresh),
            &[
                ("request_uri", &uri),
                ("csrf", &csrf),
                ("decision", "accept"),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{body}");
    assert!(redirect_params(h["location"].to_str().unwrap()).contains_key("code"));
}

#[tokio::test]
async fn consent_deny_redirects_access_denied() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, _, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    let csrf = csrf_of(&html);
    let (s, h, _) = c
        .decide(
            &w.rt,
            Some(&sid),
            &[("request_uri", &uri), ("csrf", &csrf), ("decision", "deny")],
        )
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h["cache-control"], "no-store");
    let loc = h["location"].to_str().unwrap();
    assert!(loc.starts_with(WEB_REDIRECT), "{loc}");
    let p = redirect_params(loc);
    assert_eq!(p["error"], "access_denied");
    assert_eq!(p["state"], "st-123");
    assert_eq!(p["iss"], "https://pds.test");
    // The request is gone.
    let (s, _, _) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn fragment_response_mode_puts_code_in_hash() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let r = c
        .par(&w.rt, "atproto", &[("response_mode", "fragment")])
        .await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, _, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    let csrf = csrf_of(&html);
    let (s, h, _) = c
        .decide(
            &w.rt,
            Some(&sid),
            &[
                ("request_uri", &uri),
                ("csrf", &csrf),
                ("decision", "accept"),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let u = url::Url::parse(h["location"].to_str().unwrap()).unwrap();
    assert!(u.query().is_none(), "{u}");
    assert!(u.fragment().unwrap().contains("code=cod-"), "{u}");
    let p = redirect_params(u.as_str());
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn deny_uses_requested_response_mode() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let r = c
        .par(&w.rt, "atproto", &[("response_mode", "fragment")])
        .await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, _, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    let csrf = csrf_of(&html);
    let (_, h, _) = c
        .decide(
            &w.rt,
            Some(&sid),
            &[("request_uri", &uri), ("csrf", &csrf), ("decision", "deny")],
        )
        .await;
    let u = url::Url::parse(h["location"].to_str().unwrap()).unwrap();
    assert!(u.query().is_none());
    assert!(u.fragment().unwrap().contains("error=access_denied"));
}

#[tokio::test]
async fn consent_partial_scope_reflected_in_token() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let p = c
        .authorize_flow(&w.rt, &sid, WEB_SCOPE, Some(&["repo:com.example.post"]))
        .await;
    let t = c.exchange(&w.rt, &p["code"]).await.body;
    assert_eq!(t["scope"], "atproto repo:com.example.post");
    // Nothing ticked: atproto alone.
    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, WEB_SCOPE, Some(&[])).await;
    let t = c.exchange(&w.rt, &p["code"]).await.body;
    assert_eq!(t["scope"], "atproto");
}

#[tokio::test]
async fn consent_cannot_add_scopes() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto repo:com.example.post", &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, _, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    let csrf = csrf_of(&html);
    let (s, h, _) = c
        .decide(
            &w.rt,
            Some(&sid),
            &[
                ("request_uri", &uri),
                ("csrf", &csrf),
                ("decision", "accept"),
                ("scope", "transition:generic"),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(h.get("location").is_none());
}

#[tokio::test]
async fn consent_page_never_shows_client_name() {
    let mut w = world().await;
    let mut md = web_metadata();
    md["client_name"] = json!("Bluesky");
    md["logo_uri"] = json!("https://app.example.com/logo.png");
    w.host.serve_json(WEB_CLIENT, &md);
    let sid = w.sign_in().await;
    let mut c = w.web();
    let r = c.par(&w.rt, WEB_SCOPE, &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (s, h, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!html.contains("Bluesky"), "{html}");
    assert!(!html.contains("logo.png"));
    assert!(html.contains(WEB_CLIENT));
    // The set's title and detail, and its expanded permissions.
    assert!(html.contains("Basic example access"));
    assert!(html.contains("Likes things"));
    assert!(html.contains("repo:com.example.like"));
    // Pages are framed by nobody and post only here or to the app (N5).
    let csp = h["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("form-action 'self' https://app.example.com;"),
        "{csp}"
    );
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(h["cache-control"], "no-store");
}

#[tokio::test]
async fn consent_page_form_action_for_native_and_loopback_clients() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = TestClient::native(w.clock.clone());
    let r = c.par(&w.rt, "atproto", &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, h, _) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    let csp = h["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("form-action 'self' com.example.native:;"),
        "{csp}"
    );

    let id = "http://localhost?scope=atproto&redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fcb";
    let mut c = TestClient::new(id, "http://127.0.0.1:8080/cb", w.clock.clone());
    let r = c.par(&w.rt, "atproto", &[]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, h, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    let csp = h["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("form-action 'self' http://127.0.0.1:*;"),
        "{csp}"
    );
    assert!(html.contains("Development client (localhost)"));
    // S7: the client_id is escaped.
    assert!(
        html.contains("http://localhost?scope=atproto&amp;redirect_uri="),
        "{html}"
    );
}

#[tokio::test]
async fn consent_page_escapes_set_title_and_client_id() {
    let mut w = world().await;
    let mut set = basic_set();
    set["title"] = json!("<script>alert('t')</script>");
    set["detail"] = json!("\"><img src=x onerror=alert(1)>");
    w.lex.publish_set(SET, set);
    let sid = w.sign_in().await;
    let mut c = w.web();
    let r = c.par(&w.rt, WEB_SCOPE, &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, _, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    assert!(!html.contains("<script>alert"), "{html}");
    assert!(!html.contains("<img src=x"), "{html}");
    assert!(html.contains("&lt;script&gt;alert(&#39;t&#39;)&lt;/script&gt;"));
    assert!(html.contains("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"));
}

#[tokio::test]
async fn consent_post_requires_csrf() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let other = w.sign_in().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, _, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    let csrf = csrf_of(&html);
    // No token, a wrong one, another session's, and no session at all.
    for (cookie, token) in [
        (Some(&sid), ""),
        (Some(&sid), "nope"),
        (Some(&other), csrf.as_str()),
        (None, csrf.as_str()),
    ] {
        let (s, h, _) = c
            .decide(
                &w.rt,
                cookie.map(String::as_str),
                &[
                    ("request_uri", &uri),
                    ("csrf", token),
                    ("decision", "accept"),
                ],
            )
            .await;
        assert!(
            s == StatusCode::FORBIDDEN || s == StatusCode::UNAUTHORIZED,
            "{s}"
        );
        assert!(h.get("location").is_none());
    }
    // The request is still usable with the right token.
    let (s, _, _) = c
        .decide(
            &w.rt,
            Some(&sid),
            &[
                ("request_uri", &uri),
                ("csrf", &csrf),
                ("decision", "accept"),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn code_is_single_use_and_reuse_revokes_session() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, "atproto", None).await;
    let t = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(t.status, StatusCode::OK);
    let osid = w.sid_of(str_of(&t.body, "access_token"));
    assert!(w.session(&osid).await.is_some());
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(err(&r), "invalid_grant");
    assert!(
        w.session(&osid).await.is_none(),
        "reuse revokes the session"
    );
    let r = c.refresh(&w.rt, str_of(&t.body, "refresh_token")).await;
    assert_eq!(err(&r), "invalid_grant");
}

#[tokio::test]
async fn code_expires_after_5_min() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, "atproto", None).await;
    w.clock.advance(300 * SEC);
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(err(&r), "invalid_grant");
    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, "atproto", None).await;
    w.clock.advance(299 * SEC);
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn code_rejects_wrong_verifier() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, "atproto", None).await;
    let right = c.verifier.clone();
    c.verifier = "x".repeat(43);
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(err(&r), "invalid_grant");
    // The code was used up by the failed attempt.
    c.verifier = right;
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(err(&r), "invalid_grant");
}

#[tokio::test]
async fn code_rejects_other_redirect_uri_and_client() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, "atproto", None).await;
    c.redirect_uri = "https://app.example.com/other".into();
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(err(&r), "invalid_grant");

    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, "atproto", None).await;
    let mut n = TestClient::native(w.clock.clone());
    n.dpop = DpopKey(c.dpop.0.clone());
    n.verifier = c.verifier.clone();
    n.redirect_uri = c.redirect_uri.clone();
    let r = n.exchange(&w.rt, &p["code"]).await;
    assert_eq!(err(&r), "invalid_grant");
}

#[tokio::test]
async fn code_rejects_other_dpop_key() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, "atproto", None).await;
    c.dpop = DpopKey::generate();
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(err(&r), "invalid_grant");
}

#[tokio::test]
async fn refresh_rotates_and_old_token_revokes_session() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let first = str_of(&t, "refresh_token").to_string();
    let r = c.refresh(&w.rt, &first).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let second = str_of(&r.body, "refresh_token").to_string();
    assert_ne!(first, second);
    assert_eq!(r.body["token_type"], "DPoP");
    assert_eq!(r.body["sub"], support::DID);
    // A stolen copy of the first token, replayed: refused, and the session ends.
    let r = c.refresh(&w.rt, &first).await;
    assert_eq!(err(&r), "invalid_grant");
    // The legitimate holder's next refresh fails too.
    let r = c.refresh(&w.rt, &second).await;
    assert_eq!(err(&r), "invalid_grant");
    assert!(w
        .session(&w.sid_of(str_of(&t, "access_token")))
        .await
        .is_none());
}

#[tokio::test]
async fn a_forged_refresh_token_does_not_revoke_the_session() {
    // HIGH-3: knowing a sid is not enough to end its session. A token naming it with
    // a made-up secret was never rotated past, so it is not a replay.
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let victim = w.sid_of(str_of(&t, "access_token"));
    let mut n = TestClient::native(w.clock.clone());
    let forged = format!("ref-{victim}.{}", "0".repeat(64));
    let r = n.refresh(&w.rt, &forged).await;
    assert_eq!(err(&r), "invalid_grant");
    assert!(w.session(&victim).await.is_some());
    let r = c.refresh(&w.rt, str_of(&t, "refresh_token")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn refresh_rejects_other_dpop_key() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let key = DpopKey(c.dpop.0.clone());
    c.dpop = DpopKey::generate();
    let r = c.refresh(&w.rt, str_of(&t, "refresh_token")).await;
    assert_eq!(err(&r), "invalid_grant");
    // The token was not burned by the attempt.
    c.dpop = key;
    let r = c.refresh(&w.rt, str_of(&t, "refresh_token")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn refresh_rejects_other_client() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let mut n = TestClient::native(w.clock.clone());
    n.dpop = DpopKey(c.dpop.0.clone());
    let r = n.refresh(&w.rt, str_of(&t, "refresh_token")).await;
    assert_eq!(err(&r), "invalid_grant");
}

#[tokio::test]
async fn public_refresh_expires_at_2_weeks() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let s = w
        .session(&w.sid_of(str_of(&t, "access_token")))
        .await
        .unwrap();
    assert_eq!(s.session_expires_at - s.created_at, 14 * 86_400);
    assert_eq!(s.refresh_expires_at - s.created_at, 14 * 86_400);
    // A refresh inside the window does not extend the session.
    w.clock.advance(13 * DAY);
    let r = c.refresh(&w.rt, str_of(&t, "refresh_token")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let s2 = w.session(&s.sid).await.unwrap();
    assert_eq!(s2.refresh_expires_at, s.session_expires_at);
    w.clock.advance(DAY);
    let r = c.refresh(&w.rt, str_of(&r.body, "refresh_token")).await;
    assert_eq!(err(&r), "invalid_grant");
    assert!(w.session(&s.sid).await.is_none());
}

#[tokio::test]
async fn confidential_refresh_fails_when_key_removed_from_metadata() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.confidential();
    let t = c.login(&w.rt, &sid, "atproto").await;
    // The client rotates its key out of its metadata; the cache expires.
    let new_key = DpopKey::generate();
    w.host
        .serve_json(CONFIDENTIAL_CLIENT, &confidential_metadata(&new_key));
    w.clock.advance(601 * SEC);
    let r = c.refresh(&w.rt, str_of(&t, "refresh_token")).await;
    assert_eq!(err(&r), "invalid_client", "{}", r.body);
    // Signing with the new key does not carry the old session over.
    c.signer = Some(new_key);
    let r = c.refresh(&w.rt, str_of(&t, "refresh_token")).await;
    assert_eq!(err(&r), "invalid_grant", "{}", r.body);
}

#[tokio::test]
async fn refresh_reexpands_permission_set() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, WEB_SCOPE).await;
    assert!(!str_of(&t, "scope").contains("com.example.repost"));
    let mut set = basic_set();
    set["permissions"].as_array_mut().unwrap().push(
        json!({"type": "permission", "resource": "repo", "collection": ["com.example.repost"]}),
    );
    w.lex.publish_set(SET, set);
    w.clock.advance(DAY);
    let r = c.refresh(&w.rt, str_of(&t, "refresh_token")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        str_of(&r.body, "scope").contains("repo:com.example.repost"),
        "{}",
        r.body
    );
    let s = w
        .session(&w.sid_of(str_of(&r.body, "access_token")))
        .await
        .unwrap();
    assert!(s.expanded_scope.contains("repo:com.example.repost"));
}

#[tokio::test]
async fn refresh_keeps_permissions_when_set_unresolvable_past_90d() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.confidential();
    let mut md = confidential_metadata(&w.conf_key);
    md["scope"] = json!(WEB_SCOPE);
    w.host.serve_json(CONFIDENTIAL_CLIENT, &md);
    let t = c.login(&w.rt, &sid, WEB_SCOPE).await;
    let before = str_of(&t, "scope").to_string();
    assert!(before.contains("repo:com.example.like"));
    w.lex.set_up(false);
    let mut token = str_of(&t, "refresh_token").to_string();
    for _ in 0..2 {
        w.clock.advance(60 * DAY);
        let r = c.refresh(&w.rt, &token).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert_eq!(str_of(&r.body, "scope"), before);
        token = str_of(&r.body, "refresh_token").to_string();
    }
}

#[tokio::test]
async fn no_refresh_token_without_refresh_grant() {
    let mut w = world().await;
    let mut md = web_metadata();
    md["grant_types"] = json!(["authorization_code"]);
    w.host.serve_json(WEB_CLIENT, &md);
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    assert!(t.get("refresh_token").is_none(), "{t}");
    let s = w
        .session(&w.sid_of(str_of(&t, "access_token")))
        .await
        .unwrap();
    assert!(s.refresh_hash.is_none());
    let r = c
        .refresh(&w.rt, &format!("ref-{}.{}", s.sid, "0".repeat(64)))
        .await;
    assert_eq!(err(&r), "unauthorized_client");
    assert!(w.session(&s.sid).await.is_some());
}

#[tokio::test]
async fn token_rejects_unknown_grant_type() {
    let w = world().await;
    let mut c = w.web();
    let mut form = c.auth_params();
    form.push(("grant_type".into(), "password".into()));
    let r = c.post(&w.rt, "/oauth/token", &form).await;
    assert_eq!(err(&r), "unsupported_grant_type");
}

#[tokio::test]
async fn revoke_ends_session() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    // By refresh token.
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let osid = w.sid_of(str_of(&t, "access_token"));
    let form = vec![("token".to_string(), str_of(&t, "refresh_token").to_string())];
    let r = c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert!(w.session(&osid).await.is_none());
    let r = c.refresh(&w.rt, str_of(&t, "refresh_token")).await;
    assert_eq!(err(&r), "invalid_grant");
    // By access token.
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let osid = w.sid_of(str_of(&t, "access_token"));
    let form = vec![("token".to_string(), str_of(&t, "access_token").to_string())];
    c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
    assert!(w.session(&osid).await.is_none());
    // Unknown tokens: still 200.
    let form = vec![("token".to_string(), "nonsense".to_string())];
    let r = c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
    assert_eq!(r.status, StatusCode::OK);
}

/// MED-4, A5-R2/R3 (spec, "/oauth/revoke authenticates confidential clients"): a
/// confidential client's token is revoked only by that client, with its assertion.
/// Anyone else gets the same 200 whether or not the token is live (RFC 7009 §2.2),
/// so the endpoint is no liveness oracle. A public client's revoke is unchanged
/// (`revoke_ends_session`).
#[tokio::test]
async fn revoke_authenticates_confidential_clients() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    for kind in ["refresh_token", "access_token"] {
        let mut c = w.confidential();
        let t = c.login(&w.rt, &sid, "atproto transition:generic").await;
        let osid = w.sid_of(str_of(&t, "access_token"));
        let token = ("token".to_string(), str_of(&t, kind).to_string());
        // No client authentication at all: 200, and nothing is revoked.
        let unauthenticated = c
            .post_raw(&w.rt, "/oauth/revoke", std::slice::from_ref(&token), None)
            .await;
        assert_eq!(unauthenticated.status, StatusCode::OK, "{kind}");
        assert!(w.session(&osid).await.is_some(), "{kind}");
        // The client id without its assertion.
        let form = vec![
            token.clone(),
            ("client_id".to_string(), CONFIDENTIAL_CLIENT.to_string()),
        ];
        let r = c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
        assert_eq!(r.status, StatusCode::OK, "{kind}: {}", r.body);
        assert!(w.session(&osid).await.is_some(), "{kind}");
        // Another (public) client, as itself.
        let mut other = w.web();
        let mut form = other.auth_params();
        form.push(token.clone());
        let r = other.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
        assert_eq!(r.status, StatusCode::OK, "{kind}: {}", r.body);
        assert!(w.session(&osid).await.is_some(), "{kind}");
        // A bad assertion is refused, whatever the token.
        for t in [token.clone(), ("token".to_string(), "nonsense".to_string())] {
            let form = vec![
                t,
                ("client_id".to_string(), CONFIDENTIAL_CLIENT.to_string()),
                (
                    "client_assertion_type".to_string(),
                    pdsswarm_runtime::oauth::client::JWT_BEARER.to_string(),
                ),
                ("client_assertion".to_string(), "a.b.c".to_string()),
            ];
            let r = c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
            assert_eq!(err(&r), "invalid_client", "{kind}: {}", r.body);
        }
        assert!(w.session(&osid).await.is_some(), "{kind}");
        // The client itself, with its assertion.
        let mut form = c.auth_params();
        form.push(token.clone());
        let r = c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
        assert_eq!(r.status, StatusCode::OK, "{kind}: {}", r.body);
        assert!(w.session(&osid).await.is_none(), "{kind}");
        // The unauthenticated answer is the same now the token is dead.
        let r = c
            .post_raw(&w.rt, "/oauth/revoke", std::slice::from_ref(&token), None)
            .await;
        assert_eq!(r.status, unauthenticated.status, "{kind}");
        assert_eq!(r.body, unauthenticated.body, "{kind}");
    }
}

/// Mutants at ade0132: a confidential client's token is revoked only by a request
/// that is that client *and* authenticates with the key the session is bound to.
/// Another client with the same key, or the same client with another key, is
/// answered 200 and revokes nothing.
#[tokio::test]
async fn revoke_needs_the_same_client_and_the_same_key() {
    let mut w = world().await;
    let other_key = DpopKey::generate();
    // The client publishes two keys; it signs in with k1.
    let mut md = confidential_metadata(&w.conf_key);
    let mut k2 = other_key.jwk();
    k2["kid"] = json!("k2");
    k2["use"] = json!("sig");
    md["jwks"]["keys"].as_array_mut().unwrap().push(k2);
    w.host.serve_json(CONFIDENTIAL_CLIENT, &md);
    // Another confidential client that uses the same key as k1.
    let other_id = "https://other.example.com/client-metadata.json";
    let mut omd = confidential_metadata(&w.conf_key);
    omd["client_id"] = json!(other_id);
    omd["redirect_uris"] = json!(["https://other.example.com/oauth/callback"]);
    w.host.serve_json(other_id, &omd);
    let sid = w.sign_in().await;
    let mut c = w.confidential();
    let t = c.login(&w.rt, &sid, "atproto transition:generic").await;
    let osid = w.sid_of(str_of(&t, "access_token"));
    let token = ("token".to_string(), str_of(&t, "refresh_token").to_string());
    // Another client, the same key.
    let mut other = TestClient::new(
        other_id,
        "https://other.example.com/oauth/callback",
        w.clock.clone(),
    );
    other.signer = Some(DpopKey(w.conf_key.0.clone()));
    let mut form = other.auth_params();
    form.push(token.clone());
    let r = other.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        w.session(&osid).await.is_some(),
        "another client revoked it"
    );
    // The same client, another of its keys.
    let a = other_key.sign(
        &json!({"alg": "ES256", "kid": "k2"}),
        &json!({"iss": CONFIDENTIAL_CLIENT, "sub": CONFIDENTIAL_CLIENT,
                "aud": "https://pds.test", "iat": w.now(), "exp": w.now() + 60,
                "jti": "k2-revoke"}),
    );
    let form = vec![
        token.clone(),
        ("client_id".to_string(), CONFIDENTIAL_CLIENT.to_string()),
        (
            "client_assertion_type".to_string(),
            pdsswarm_runtime::oauth::client::JWT_BEARER.to_string(),
        ),
        ("client_assertion".to_string(), a),
    ];
    let r = c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(w.session(&osid).await.is_some(), "another key revoked it");
    // The client with its own key does.
    let mut form = c.auth_params();
    form.push(token);
    let r = c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(w.session(&osid).await.is_none());
}

/// A5-R3 (RFC 7523 §2.2): an assertion without `client_id` names its client.
#[tokio::test]
async fn revoke_takes_the_client_from_the_assertion() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.confidential();
    let t = c.login(&w.rt, &sid, "atproto transition:generic").await;
    let osid = w.sid_of(str_of(&t, "access_token"));
    let mut form: Vec<_> = c
        .auth_params()
        .into_iter()
        .filter(|(k, _)| k != "client_id")
        .collect();
    form.push(("token".to_string(), str_of(&t, "refresh_token").to_string()));
    let r = c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(w.session(&osid).await.is_none());
}

/// A5-R2: a revoke without an assertion fetches no client metadata.
#[tokio::test]
async fn revoke_without_an_assertion_fetches_no_metadata() {
    let w = world().await;
    let mut c = w.web();
    let unknown = "https://unknown.example.com/client-metadata.json";
    let form = vec![
        ("token".to_string(), "nonsense".to_string()),
        ("client_id".to_string(), unknown.to_string()),
    ];
    let r = c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(w.host.hits(unknown), 0);
}

#[tokio::test]
async fn cors_on_token_endpoints() {
    let w = world().await;
    let http = reqwest::Client::new();
    for path in [
        "/oauth/par",
        "/oauth/token",
        "/oauth/revoke",
        "/.well-known/oauth-authorization-server",
    ] {
        let r = http
            .request(reqwest::Method::OPTIONS, format!("{}{path}", w.rt.url))
            .header("origin", "https://app.example.com")
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "dpop, content-type, x-custom-thing",
            )
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{path}: {}", r.status());
        let h = r.headers();
        assert_eq!(h["access-control-allow-origin"], "*");
        let allow = h["access-control-allow-headers"].to_str().unwrap();
        for x in ["DPoP", "Content-Type", "Authorization", "x-custom-thing"] {
            assert!(allow.contains(x), "{path}: {allow}");
        }
        assert_eq!(h["access-control-allow-methods"], "GET, POST");
        assert_eq!(h["access-control-max-age"], "86400");
    }
    // Real responses are readable cross-origin, with the nonce exposed.
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[]).await;
    assert_eq!(r.headers["access-control-allow-origin"], "*");
    let exposed = r.headers["access-control-expose-headers"].to_str().unwrap();
    assert!(exposed.contains("DPoP-Nonce") && exposed.contains("WWW-Authenticate"));
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.headers["pragma"], "no-cache");
    let r = c.post(&w.rt, "/oauth/token", &[]).await;
    assert_eq!(r.headers["access-control-allow-origin"], "*");
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(r.headers["pragma"], "no-cache");
    // The pages are not for other origins.
    let r = http
        .get(format!("{}/account/passkeys/enrol", w.rt.url))
        .send()
        .await
        .unwrap();
    assert!(r.headers().get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn sessions_survive_restart_from_same_bucket() {
    let mut w = world_on(Bucket::memory()).await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    // A second process on the same bucket.
    let rt2 = spawn_runtime_with(
        w.bucket.clone(),
        w.clock.clone(),
        resolver_for(&w.device),
        Opts {
            oauth: Some(w.lex.oauth_deps(&w.host)),
            ..Opts::default()
        },
    )
    .await;
    c.nonce = None;
    let r = c.refresh(&rt2, str_of(&t, "refresh_token")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // Its access tokens verify on the first.
    let claims =
        w.rt.state
            .oauth
            .keys()
            .access
            .verify(str_of(&r.body, "access_token"), w.now());
    assert!(claims.is_ok());
}

#[tokio::test]
async fn delete_passkey_with_revoke_ends_its_oauth_sessions_only() {
    let mut w = world().await;
    let mut other = PasskeyDriver::default();
    other.enrol(&w.rt, &w.device, "laptop").await;
    let mine = w.sign_in().await;
    let theirs = other.sign_in(&w.rt).await.unwrap();
    let mut a = w.web();
    let ta = a.login(&w.rt, &mine, "atproto").await;
    let mut b = w.web();
    let tb = b.login(&w.rt, &theirs, "atproto").await;
    let (sa, sb) = (
        w.sid_of(str_of(&ta, "access_token")),
        w.sid_of(str_of(&tb, "access_token")),
    );
    // Without revokeSessions, app sessions stay.
    let http = reqwest::Client::new();
    let mut third = PasskeyDriver::default();
    let id3 = third.enrol(&w.rt, &w.device, "tablet").await;
    let tok = w
        .device
        .device_token(&format!("DELETE /control/v1/passkeys/{id3}"));
    let s3 = third.sign_in(&w.rt).await.unwrap();
    let mut c3 = w.web();
    let t3 = c3.login(&w.rt, &s3, "atproto").await;
    let r = http
        .delete(format!("{}/control/v1/passkeys/{id3}", w.rt.url))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(w
        .session(&w.sid_of(str_of(&t3, "access_token")))
        .await
        .is_some());
    // With it, only the deleted passkey's sessions end.
    let tok = w
        .device
        .device_token(&format!("DELETE /control/v1/passkeys/{}", w.cred));
    let r = http
        .delete(format!(
            "{}/control/v1/passkeys/{}?revokeSessions=true",
            w.rt.url, w.cred
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["revokedSessions"], 1);
    assert!(w.session(&sa).await.is_none());
    assert!(w.session(&sb).await.is_some());
    // A bad flag changes nothing.
    let tok = w
        .device
        .device_token("DELETE /control/v1/passkeys/whatever");
    let r = http
        .delete(format!(
            "{}/control/v1/passkeys/whatever?revokeSessions=yes",
            w.rt.url
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

async fn delete_passkey(w: &World, id: &str, query: &str) -> (StatusCode, Value) {
    let tok = w
        .device
        .device_token(&format!("DELETE /control/v1/passkeys/{id}"));
    let r = reqwest::Client::new()
        .delete(format!("{}/control/v1/passkeys/{id}{query}", w.rt.url))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    let s = r.status();
    (s, r.json().await.unwrap_or(Value::Null))
}

/// Drop every passkey from the account state behind the runtime's back, as another
/// process on the bucket or a device restore would.
async fn drop_passkeys_in_bucket(w: &World) {
    let mut st = w.bucket.get_account_state().await.unwrap();
    st.passkeys.clear();
    w.bucket.put_account_state(&st).await.unwrap();
}

#[tokio::test]
async fn code_from_a_deleted_passkey_cannot_be_exchanged() {
    // B1/P1: consent, then the device deletes the passkey with revokeSessions=true,
    // then the pending code is exchanged.
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, "atproto", None).await;
    let (s, v) = delete_passkey(&w, &w.cred, "?revokeSessions=true").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(err(&r), "invalid_grant", "{}", r.body);
    assert!(w
        .rt
        .state
        .oauth
        .store
        .sessions_list()
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn code_whose_passkey_left_the_account_state_is_refused() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, "atproto", None).await;
    drop_passkeys_in_bucket(&w).await;
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(err(&r), "invalid_grant", "{}", r.body);
    assert!(w
        .rt
        .state
        .oauth
        .store
        .sessions_list()
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn account_state_dropping_a_passkey_ends_its_browser_sessions() {
    // B1/P3: the device restores an account state without the passkey.
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, _, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    let csrf = csrf_of(&html);
    let tok = w.device.device_token("GET /control/v1/account-state");
    let (_, mut saved) = w.rt.get("/control/v1/account-state", Some(&tok)).await;
    saved["passkeys"] = json!([]);
    let tok = w.device.device_token("POST /control/v1/account-state");
    let (s, v) =
        w.rt.post("/control/v1/account-state", &saved, Some(&tok))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, _, body) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    assert!(body.contains("id=\"signin\""), "{body}");
    let (s, h, _) = c
        .decide(
            &w.rt,
            Some(&sid),
            &[
                ("request_uri", &uri),
                ("csrf", &csrf),
                ("decision", "accept"),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(h.get("location").is_none());
}

#[tokio::test]
async fn consent_refused_when_the_passkey_is_no_longer_enrolled() {
    // The browser session outlives the passkey (another process removed it).
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, _, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    let csrf = csrf_of(&html);
    drop_passkeys_in_bucket(&w).await;
    let (s, h, _) = c
        .decide(
            &w.rt,
            Some(&sid),
            &[
                ("request_uri", &uri),
                ("csrf", &csrf),
                ("decision", "accept"),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(h.get("location").is_none());
}

#[tokio::test]
async fn revoke_by_an_already_removed_passkey_can_be_retried() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let osid = w.sid_of(str_of(&t, "access_token"));
    drop_passkeys_in_bucket(&w).await;
    // The device can see the orphaned session.
    let tok = w.device.device_token("GET /control/v1/passkeys");
    let (s, v) = w.rt.get("/control/v1/passkeys", Some(&tok)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["passkeys"].as_array().unwrap().is_empty(), "{v}");
    let orphans = v["orphanSessions"].as_array().unwrap();
    assert_eq!(orphans.len(), 1, "{v}");
    assert_eq!(orphans[0]["authorizedBy"], w.cred);
    assert_eq!(orphans[0]["clientId"], WEB_CLIENT);
    // Without revokeSessions an absent passkey is 404; with it, the sessions end.
    let (s, _) = delete_passkey(&w, &w.cred, "").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = delete_passkey(&w, &w.cred, "?revokeSessions=true").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["revokedSessions"], 1);
    assert!(w.session(&osid).await.is_none());
    let (s, v) = delete_passkey(&w, &w.cred, "?revokeSessions=true").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["revokedSessions"], 0);
    let tok = w.device.device_token("GET /control/v1/passkeys");
    let (_, v) = w.rt.get("/control/v1/passkeys", Some(&tok)).await;
    assert!(v["orphanSessions"].as_array().unwrap().is_empty(), "{v}");
}

fn throttled() -> (
    Arc<object_store::throttle::ThrottledStore<object_store::memory::InMemory>>,
    Bucket,
) {
    let t = Arc::new(object_store::throttle::ThrottledStore::new(
        object_store::memory::InMemory::new(),
        object_store::throttle::ThrottleConfig::default(),
    ));
    let b = Bucket::new(t.clone());
    (t, b)
}

#[tokio::test]
async fn par_does_not_wait_for_the_challenge_sweep() {
    // S1: the hourly sweep runs beside the PAR, not inside it.
    let (t, bucket) = throttled();
    let w = world_on(bucket).await;
    w.clock.advance(2 * 3600 * SEC);
    t.config_mut(|c| c.wait_list_per_call = std::time::Duration::from_secs(5));
    let mut c = w.web();
    let started = std::time::Instant::now();
    let r = c.par(&w.rt, "atproto", &[]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
}

#[tokio::test]
async fn boot_does_not_wait_for_the_challenge_sweep() {
    let (t, bucket) = throttled();
    let w = world_on(bucket.clone()).await;
    for i in 0..200 {
        bucket
            .put_bytes(&format!("oauth/challenges/m{i}"), b"{}".to_vec())
            .await
            .unwrap();
    }
    // Listing the markers alone takes 5 s.
    t.config_mut(|c| c.wait_list_per_entry = std::time::Duration::from_millis(25));
    let started = std::time::Instant::now();
    let _rt2 = spawn_runtime_with(
        bucket,
        w.clock.clone(),
        resolver_for(&w.device),
        Opts {
            oauth: Some(w.lex.oauth_deps(&w.host)),
            ..Opts::default()
        },
    )
    .await;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn par_caps_includes_at_16() {
    // S2: each include costs a resolution, so a request may name at most 16.
    let w = world().await;
    let nsids: Vec<String> = (0..17).map(|i| format!("com.example.cap{i}")).collect();
    for n in &nsids {
        w.lex.publish_set(n, basic_set());
    }
    let includes: Vec<String> = nsids.iter().map(|n| format!("include:{n}")).collect();
    let mut md = web_metadata();
    md["scope"] = json!(format!("atproto {}", includes.join(" ")));
    w.host.serve_json(WEB_CLIENT, &md);
    let mut c = w.web();
    let r = c
        .par(&w.rt, &format!("atproto {}", includes[..16].join(" ")), &[])
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let mut c = w.web();
    let r = c
        .par(&w.rt, &format!("atproto {}", includes.join(" ")), &[])
        .await;
    assert_eq!(err(&r), "invalid_scope", "{}", r.body);
}

#[tokio::test]
async fn par_caps_scope_values_at_64() {
    let w = world().await;
    let repos: Vec<String> = (0..64).map(|i| format!("repo:com.example.c{i}")).collect();
    let mut md = web_metadata();
    md["scope"] = json!(format!("atproto {}", repos.join(" ")));
    w.host.serve_json(WEB_CLIENT, &md);
    let mut c = w.web();
    let r = c
        .par(&w.rt, &format!("atproto {}", repos[..63].join(" ")), &[])
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let mut c = w.web();
    let r = c
        .par(&w.rt, &format!("atproto {}", repos.join(" ")), &[])
        .await;
    assert_eq!(err(&r), "invalid_scope", "{}", r.body);
}

/// A TXT resolver that never answers.
struct HangingTxt;

#[async_trait::async_trait]
impl pdsswarm_runtime::oauth::lexicon::TxtResolver for HangingTxt {
    async fn txt(
        &self,
        _: &str,
    ) -> Result<Vec<String>, pdsswarm_runtime::oauth::lexicon::LexError> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn par_resolution_has_a_deadline() {
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let lex = MockLexiconAuthority::start().await;
    let host = MockClientHost::start().await;
    host.serve_standard(&DpopKey::generate());
    let mut deps = lex.oauth_deps(&host);
    deps.txt = Arc::new(HangingTxt);
    deps.resolve_timeout = std::time::Duration::from_millis(300);
    let rt = spawn_runtime_with(
        Bucket::memory(),
        clock.clone(),
        resolver_for(&device),
        Opts {
            oauth: Some(deps),
            ..Opts::default()
        },
    )
    .await;
    rt.ready(&mut device).await;
    let mut c = TestClient::web(clock);
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        c.par(&rt, "atproto include:com.example.authBasic", &[]),
    )
    .await
    .expect("the PAR answers");
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.body);
    assert_eq!(err(&r), "temporarily_unavailable");
}

#[tokio::test]
async fn prompt_login_is_enforced_on_the_decision_too() {
    // N1: an old browser session cannot answer a prompt=login request.
    let mut w = world().await;
    let sid = w.sign_in().await;
    w.clock.advance(SEC);
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, _, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    let csrf = csrf_of(&html);
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[("prompt", "login")]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let (s, h, _) = c
        .decide(
            &w.rt,
            Some(&sid),
            &[
                ("request_uri", &uri),
                ("csrf", &csrf),
                ("decision", "accept"),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(h.get("location").is_none());
}

#[tokio::test]
async fn failed_session_write_during_rotation_can_be_retried() {
    // N2: the client retries with the same, still current, refresh token.
    let store = support::FlakyStore::new();
    let mut w = world_on(Bucket::new(store.clone())).await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let refresh = str_of(&t, "refresh_token").to_string();
    store.fail_puts("oauth/sessions/", 1);
    let r = c.refresh(&w.rt, &refresh).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.body);
    let r = c.refresh(&w.rt, &refresh).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn live_session_fill_rechecks_the_tombstone() {
    // N3: a revoke between the fill's read and its insert (tombstone written, the
    // session object not yet deleted).
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let osid = w.sid_of(str_of(&t, "access_token"));
    w.bucket
        .put_bytes(&format!("oauth/revoked/{osid}"), b"{}".to_vec())
        .await
        .unwrap();
    w.clock.advance(16 * 60 * SEC);
    let live =
        w.rt.state
            .oauth
            .store
            .live_session(&osid, w.now())
            .await
            .unwrap();
    assert!(live.is_none());
}

#[tokio::test]
async fn revoke_rate_limited() {
    // N4: the token endpoint's per-IP number.
    let w = world().await;
    let mut c = w.web();
    for _ in 0..30 {
        let r = c
            .post_raw(
                &w.rt,
                "/oauth/revoke",
                &[("token".to_string(), "ref-x".to_string())],
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let r = c
        .post_raw(
            &w.rt,
            "/oauth/revoke",
            &[("token".to_string(), "ref-x".to_string())],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn code_exchange_racing_a_reset_is_refused() {
    // S4: the exchange is past take_code when the reset runs; its session lands
    // after the reset's revoke sweep.
    let store = support::FlakyStore::new();
    let mut w = world_on(Bucket::new(store.clone())).await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let p = c.authorize_flow(&w.rt, &sid, "atproto", None).await;
    let gate = store.gate_next_put("oauth/sessions/");
    let code = p["code"].clone();
    let rt = TestRuntime {
        url: w.rt.url.clone(),
        state: w.rt.state.clone(),
        http: w.rt.http.clone(),
    };
    let exchange = tokio::spawn(async move { c.exchange(&rt, &code).await });
    gate.entered.notified().await;
    let tok = w.device.device_token("POST /control/v1/oauth/reset");
    let (s, v) =
        w.rt.post("/control/v1/oauth/reset", &json!({}), Some(&tok))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    gate.release.notify_one();
    let r = exchange.await.unwrap();
    assert_eq!(err(&r), "invalid_grant", "{}", r.body);
    assert!(w
        .rt
        .state
        .oauth
        .store
        .sessions_list()
        .await
        .unwrap()
        .is_empty());
}

async fn world_with_vars(vars: Vec<(&'static str, String)>) -> (Arc<FakeClock>, TestRuntime) {
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let lex = MockLexiconAuthority::start().await;
    let host = MockClientHost::start().await;
    host.serve_standard(&DpopKey::generate());
    let rt = spawn_runtime_with(
        Bucket::memory(),
        clock.clone(),
        resolver_for(&device),
        Opts {
            oauth: Some(lex.oauth_deps(&host)),
            vars,
            ..Opts::default()
        },
    )
    .await;
    rt.ready(&mut device).await;
    (clock, rt)
}

async fn post_from(rt: &TestRuntime, path: &str, xff: &str) -> StatusCode {
    rt.http
        .post(format!("{}{path}", rt.url))
        .header("x-forwarded-for", xff)
        .header("content-type", "application/x-www-form-urlencoded")
        .body("")
        .send()
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn trusted_header_ip_is_limited_per_address() {
    // S5: behind a proxy, the configured header names the client.
    let (_, rt) = world_with_vars(vec![(
        "PDSSWARM_CLIENT_IP_HEADER",
        "X-Forwarded-For".to_string(),
    )])
    .await;
    for _ in 0..30 {
        assert_ne!(
            post_from(&rt, "/oauth/token", "203.0.113.9, 198.51.100.1").await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    // The rightmost valid address is the one counted.
    for xff in ["198.51.100.1", "203.0.113.9, 198.51.100.1, not-an-ip"] {
        assert_eq!(
            post_from(&rt, "/oauth/token", xff).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_ne!(
        post_from(&rt, "/oauth/token", "198.51.100.1, 198.51.100.2").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // No global ceiling on the token endpoint: 11 addresses × 30.
    for i in 10..21 {
        for _ in 0..30 {
            assert_ne!(
                post_from(&rt, "/oauth/token", &format!("192.0.2.{i}")).await,
                StatusCode::TOO_MANY_REQUESTS,
                "192.0.2.{i}"
            );
        }
    }
    // Nor on the revoke endpoint, for revokes that fetch nothing (A5-R7).
    for i in 10..21 {
        for _ in 0..30 {
            assert_ne!(
                post_from(&rt, "/oauth/revoke", &format!("192.0.2.{i}")).await,
                StatusCode::TOO_MANY_REQUESTS,
                "192.0.2.{i}"
            );
        }
    }
}

async fn post_body_from(rt: &TestRuntime, path: &str, xff: &str, body: &str) -> StatusCode {
    rt.http
        .post(format!("{}{path}", rt.url))
        .header("x-forwarded-for", xff)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body.to_string())
        .send()
        .await
        .unwrap()
        .status()
}

fn xff_world() -> Vec<(&'static str, String)> {
    vec![("PDSSWARM_CLIENT_IP_HEADER", "X-Forwarded-For".to_string())]
}

/// A5-R7: an IPv6 /64 is one address to the limits.
#[tokio::test]
async fn limits_count_an_ipv6_64_as_one_address() {
    let (_, rt) = world_with_vars(xff_world()).await;
    for i in 1..=10 {
        for _ in 0..3 {
            assert_ne!(
                post_from(&rt, "/oauth/revoke", &format!("2001:db8::{i:x}")).await,
                StatusCode::TOO_MANY_REQUESTS,
                "2001:db8::{i:x}"
            );
        }
    }
    assert_eq!(
        post_from(&rt, "/oauth/revoke", "2001:db8::ffff:1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_ne!(
        post_from(&rt, "/oauth/revoke", "2001:db8:0:1::1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// A5-R7: revokes that fetch nothing cannot use up a global cap and lock the
/// owner's apps out of revoking.
#[tokio::test]
async fn empty_revokes_do_not_lock_out_revocation() {
    let mut w = world_on_with(Bucket::memory(), xff_world()).await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let osid = w.sid_of(str_of(&t, "access_token"));
    for i in 10..20 {
        for _ in 0..30 {
            post_from(&w.rt, "/oauth/revoke", &format!("192.0.2.{i}")).await;
        }
    }
    let form = vec![("token".to_string(), str_of(&t, "refresh_token").to_string())];
    let r = c.post_raw(&w.rt, "/oauth/revoke", &form, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(w.session(&osid).await.is_none());
}

/// A5-R2/R7: revokes with an assertion, the only ones that fetch client metadata,
/// share PAR's global ceiling of 300 a minute.
#[tokio::test]
async fn assertion_revokes_have_a_global_cap() {
    let (_, rt) = world_with_vars(xff_world()).await;
    let body = format!(
        "token=x&client_id={}&client_assertion_type=bogus",
        urlencoding(WEB_CLIENT)
    );
    for i in 10..20 {
        for _ in 0..30 {
            assert_ne!(
                post_body_from(&rt, "/oauth/revoke", &format!("192.0.2.{i}"), &body).await,
                StatusCode::TOO_MANY_REQUESTS,
                "192.0.2.{i}"
            );
        }
    }
    assert_eq!(
        post_body_from(&rt, "/oauth/revoke", "192.0.2.20", &body).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // A revoke without one is still served.
    assert_ne!(
        post_from(&rt, "/oauth/revoke", "192.0.2.20").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

fn urlencoding(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[tokio::test]
async fn client_ip_header_ignored_when_unset() {
    let (_, rt) = world_with_vars(vec![]).await;
    for i in 0..30 {
        post_from(&rt, "/oauth/token", &format!("192.0.2.{i}")).await;
    }
    assert_eq!(
        post_from(&rt, "/oauth/token", "192.0.2.99").await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn passkey_sign_in_global_cap_is_1000() {
    let (_, rt) = world_with_vars(vec![(
        "PDSSWARM_CLIENT_IP_HEADER",
        "Fly-Client-IP".to_string(),
    )])
    .await;
    let options = |ip: String| {
        let rt = &rt;
        async move {
            rt.http
                .post(format!("{}/account/signin/options", rt.url))
                .header("fly-client-ip", ip)
                .send()
                .await
                .unwrap()
                .status()
        }
    };
    for i in 0..15 {
        for _ in 0..10 {
            assert_ne!(
                options(format!("192.0.2.{i}")).await,
                StatusCode::TOO_MANY_REQUESTS
            );
        }
    }
    // Per address it is still 10.
    assert_eq!(
        options("192.0.2.0".to_string()).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn dpop_error_description_is_header_safe() {
    let w = world().await;
    let mut c = w.web();
    let form = c.par_params("atproto", &[]);
    let r = c.post(&w.rt, "/oauth/par", &form).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    // The description is `DPoP "htm" mismatch`: its quotes cannot reach the header.
    let p = c.proof("GET", "/oauth/par", None);
    let r = c.post_raw(&w.rt, "/oauth/par", &form, Some(p)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.body["error_description"], "DPoP \"htm\" mismatch");
    assert_eq!(
        r.headers["www-authenticate"],
        "DPoP error=\"invalid_dpop_proof\", error_description=\"DPoP ?htm? mismatch\""
    );
}

#[tokio::test]
async fn code_rejects_malformed_verifier_even_when_it_matches() {
    // RFC 7636 §4.1: 43 to 128 characters. A 42-character verifier is refused even
    // though its challenge matches.
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    c.verifier = "v".repeat(42);
    let p = c.authorize_flow(&w.rt, &sid, "atproto", None).await;
    let r = c.exchange(&w.rt, &p["code"]).await;
    assert_eq!(err(&r), "invalid_grant");
    assert_eq!(r.body["error_description"], "code_verifier is invalid");
}

#[tokio::test]
async fn confidential_refresh_expires_at_90_days_though_the_session_lasts_2_years() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.confidential();
    let t = c.login(&w.rt, &sid, "atproto").await;
    let s = w
        .session(&w.sid_of(str_of(&t, "access_token")))
        .await
        .unwrap();
    // A refresh starts a new 90 days.
    w.clock.advance(60 * DAY);
    let r = c.refresh(&w.rt, str_of(&t, "refresh_token")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let s2 = w.session(&s.sid).await.unwrap();
    assert_eq!(s2.refresh_expires_at, s.created_at + 150 * 86_400);
    // Unused for 90 days, it expires and ends the session.
    w.clock.advance(90 * DAY);
    let r = c.refresh(&w.rt, str_of(&r.body, "refresh_token")).await;
    assert_eq!(err(&r), "invalid_grant");
    assert!(w.session(&s.sid).await.is_none());
}

#[tokio::test]
async fn consent_page_labels_transition_scopes() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let id = "https://app.example.com/transition.json";
    let scope = "atproto transition:generic transition:chat.bsky transition:email";
    let mut md = web_metadata();
    md["client_id"] = json!(id);
    md["scope"] = json!(scope);
    w.host.serve_json(id, &md);
    let mut c = TestClient::new(id, WEB_REDIRECT, w.clock.clone());
    let r = c.par(&w.rt, scope, &[]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let uri = str_of(&r.body, "request_uri").to_string();
    let (_, _, html) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    for label in [
        "Full access to your account, except direct messages (transition:generic)",
        "Your direct messages (transition:chat.bsky)",
        "Your email address (transition:email)",
    ] {
        assert!(html.contains(label), "{label}: {html}");
    }
}

#[tokio::test]
async fn cors_preflight_echoes_only_well_formed_x_headers() {
    let w = world().await;
    let long = format!("x-{}", "a".repeat(63));
    let r = reqwest::Client::new()
        .request(reqwest::Method::OPTIONS, format!("{}/oauth/par", w.rt.url))
        .header("origin", "https://app.example.com")
        .header("access-control-request-method", "POST")
        .header(
            "access-control-request-headers",
            format!("x-ok, if-match, x-under_score, {long}"),
        )
        .send()
        .await
        .unwrap();
    let allow = r.headers()["access-control-allow-headers"]
        .to_str()
        .unwrap();
    assert!(allow.ends_with(", x-ok"), "{allow}");
    for bad in ["if-match", "x-under_score", long.as_str()] {
        assert!(!allow.contains(bad), "{bad}: {allow}");
    }
}

fn wall_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn marker_present(w: &World, key: &str) -> bool {
    w.bucket
        .list_keys("oauth/challenges")
        .await
        .unwrap()
        .iter()
        .any(|k| k.ends_with(key))
}

#[tokio::test]
async fn par_sweeps_stale_challenges_at_most_hourly() {
    let w = world().await;
    // The first PAR sweeps; nothing is stale yet.
    let r = w.web().par(&w.rt, "atproto", &[]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    // Markers age by the bucket's clock: move the runtime a day past it.
    w.bucket
        .put_bytes("oauth/challenges/stale0", b"{}".to_vec())
        .await
        .unwrap();
    let day_on = (wall_secs() + 86_400 + 600) * SEC;
    w.clock.set(day_on);
    let r = w.web().par(&w.rt, "atproto", &[]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let started = std::time::Instant::now();
    while marker_present(&w, "stale0").await {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "an hour after the last sweep, a PAR sweeps"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    // Within the hour, another PAR does not sweep.
    w.bucket
        .put_bytes("oauth/challenges/stale1", b"{}".to_vec())
        .await
        .unwrap();
    w.clock.set(day_on + 60 * SEC);
    let r = w.web().par(&w.rt, "atproto", &[]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(marker_present(&w, "stale1").await);
}

#[test]
fn form_action_covers_both_loopbacks_and_no_other_http() {
    use pdsswarm_runtime::oauth::server::form_action_for;
    assert_eq!(
        form_action_for("http://[::1]:8080/cb"),
        vec!["http://[::1]:*"]
    );
    assert_eq!(
        form_action_for("http://127.0.0.1/cb"),
        vec!["http://127.0.0.1:*"]
    );
    assert!(form_action_for("http://localhost:8080/cb").is_empty());
    assert!(form_action_for("http://app.example.com/cb").is_empty());
}

#[tokio::test]
async fn account_state_keeping_a_passkey_keeps_its_browser_sessions() {
    let mut w = world().await;
    let sid = w.sign_in().await;
    let mut c = w.web();
    let r = c.par(&w.rt, "atproto", &[]).await;
    let uri = str_of(&r.body, "request_uri").to_string();
    let tok = w.device.device_token("GET /control/v1/account-state");
    let (_, saved) = w.rt.get("/control/v1/account-state", Some(&tok)).await;
    assert_eq!(saved["passkeys"].as_array().unwrap().len(), 1);
    let tok = w.device.device_token("POST /control/v1/account-state");
    let (s, v) =
        w.rt.post("/control/v1/account-state", &saved, Some(&tok))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, _, body) = c.authorize(&w.rt, &uri, Some(&sid)).await;
    assert!(!body.contains("id=\"signin\""), "{body}");
}

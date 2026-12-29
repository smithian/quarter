//! The Fly Machines adapter against the mock, which boots real runtimes from the env
//! a Machine is given (plan 4b, Task 2).

mod support;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_device::provision::fly::Fly;
use pdsswarm_device::provision::image::{pack, StoredImage, MIN_RUNTIME_VERSION};
use pdsswarm_device::provision::{runtime_env, runtime_secrets, CloudError, Compute, MachineSpec};
use support::cloud::{Cloud, MockFly, FLY_ORG, FLY_TOKEN, RUNTIME_VARS};
use support::identity::World;
use zeroize::Zeroizing;

const APP: &str = "pds-abcdefghij";
const BUCKET: &str = "pds-bucket-1";
const S3: &str = "http://127.0.0.1:9/s3";

struct Env {
    w: World,
    cloud: Arc<Cloud>,
    mock: MockFly,
    fly: Fly,
    image: StoredImage,
    _dir: tempfile::TempDir,
}

async fn env() -> Env {
    let w = World::new().await;
    let cloud = Cloud::new();
    *cloud.s3_url.lock().unwrap() = Some(S3.into());
    cloud.add_bucket_with_key(BUCKET, "tid_runtime", "runtime-secret");
    let mock = MockFly::start(cloud.clone(), w.clock.clone()).await;
    let fly = Fly::new(
        &mock.url,
        &format!("{}/graphql", mock.url),
        &mock.url,
        FLY_ORG,
        Zeroizing::new(FLY_TOKEN.into()),
    )
    .unwrap()
    .with_poll(Duration::from_millis(10));
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bin"), b"runtime").unwrap();
    std::fs::write(dir.path().join("ca"), b"ca").unwrap();
    pack(
        &dir.path().join("bin"),
        &dir.path().join("ca"),
        Some(MIN_RUNTIME_VERSION),
        &dir.path().join("img"),
    )
    .unwrap();
    let image = StoredImage::open(&dir.path().join("img")).unwrap();
    Env {
        w,
        cloud,
        mock,
        fly,
        image,
        _dir: dir,
    }
}

impl Env {
    fn vars(&self) -> BTreeMap<String, String> {
        runtime_env(
            &self.w.did,
            "pds.example.com",
            BUCKET,
            &self.w.plc.url,
            S3,
            &LeaseConfig::default(),
        )
    }

    /// The app, its image pushed and its secrets set: the spec to create with.
    async fn ready(&self) -> MachineSpec {
        self.fly.create_app(APP).await.unwrap();
        let digest = self
            .fly
            .registry()
            .unwrap()
            .push(APP, "v1", &self.image)
            .await
            .unwrap();
        let version = self
            .fly
            .set_secrets(APP, runtime_secrets("tid_runtime", "runtime-secret"))
            .await
            .unwrap();
        MachineSpec {
            image: self.fly.image_ref(APP, "v1"),
            image_digest: digest,
            env: self.vars(),
            region: None,
            min_secrets_version: version,
        }
    }
}

#[tokio::test]
async fn create_machine_body_matches_spec() {
    let e = env().await;
    let spec = e.ready().await;
    let m = e.fly.create_machine(APP, &spec).await.unwrap();
    assert_eq!(m.name, "runtime");
    assert_eq!(m.image_digest.as_deref(), Some(spec.image_digest.as_str()));
    e.fly
        .wait(APP, &m.id, "started", Duration::from_secs(5))
        .await
        .unwrap();
    let call = e.mock.calls_to("POST", "/machines").pop().unwrap();
    let b = call.json();
    assert_eq!(b["name"], "runtime");
    assert_eq!(b["region"], "iad", "Fly's nearest");
    assert_eq!(b["min_secrets_version"], spec.min_secrets_version);
    assert_eq!(b["image_pins"][&spec.image], spec.image_digest.as_str());
    let c = &b["config"];
    assert_eq!(c["image"], spec.image.as_str());
    assert_eq!(
        c["guest"],
        serde_json::json!({"cpu_kind": "shared", "cpus": 1, "memory_mb": 512})
    );
    assert_eq!(c["restart"], serde_json::json!({"policy": "always"}));
    assert!(c.get("mounts").is_none(), "no volume");
    let svc = &c["services"][0];
    assert_eq!(svc["internal_port"], 2583);
    assert_eq!(svc["autostop"], "off");
    assert_eq!(svc["autostart"], false);
    assert_eq!(
        svc["ports"],
        serde_json::json!([
            {"port": 443, "handlers": ["tls", "http"]},
            {"port": 80, "handlers": ["http"], "force_https": true},
        ])
    );
    // The Machine serves the runtime it was configured for.
    let rt = e.mock.runtime(APP).unwrap();
    assert_eq!(rt.hostname, "pds.example.com");
    assert_eq!(rt.did, e.w.did);
    assert_eq!(e.fly.machines(APP).await.unwrap(), vec![m]);
}

#[tokio::test]
async fn secrets_not_in_env() {
    let e = env().await;
    let spec = e.ready().await;
    assert!(!spec.env.contains_key("AWS_ACCESS_KEY_ID"));
    assert!(!spec.env.contains_key("AWS_SECRET_ACCESS_KEY"));
    e.fly.create_machine(APP, &spec).await.unwrap();
    let body = e.mock.calls_to("POST", "/machines").pop().unwrap().json();
    let text = body.to_string();
    assert!(!text.contains("runtime-secret"), "{text}");
    assert!(!text.contains("tid_runtime"), "{text}");
    assert!(!text.contains("fm2_test"), "{text}");
    let secrets = e.mock.calls_to("POST", "/secrets").pop().unwrap().json();
    assert_eq!(
        secrets["values"],
        serde_json::json!({"AWS_ACCESS_KEY_ID": "tid_runtime", "AWS_SECRET_ACCESS_KEY": "runtime-secret"})
    );
    // Without the secrets the runtime cannot reach its bucket.
    let app2 = "pds-bbbbbbbbbb";
    e.fly.create_app(app2).await.unwrap();
    let d = e
        .fly
        .registry()
        .unwrap()
        .push(app2, "v1", &e.image)
        .await
        .unwrap();
    let m = e
        .fly
        .create_machine(
            app2,
            &MachineSpec {
                image: e.fly.image_ref(app2, "v1"),
                image_digest: d,
                min_secrets_version: 0,
                ..spec
            },
        )
        .await
        .unwrap();
    assert!(e
        .fly
        .wait(app2, &m.id, "started", Duration::from_millis(50))
        .await
        .is_err());
    assert_eq!(e.mock.machines(app2)[0].1, "failed");
}

#[tokio::test]
async fn runtime_env_names_exact() {
    let e = env().await;
    let mut names: Vec<String> = e.vars().into_keys().collect();
    names.extend(["AWS_ACCESS_KEY_ID".into(), "AWS_SECRET_ACCESS_KEY".into()]);
    // Set beside `runtime_env` by `push_and_start`, when the store has a list.
    names.push(pdsswarm_device::provision::MIN_DEVICE_LIST_VERSION_VAR.into());
    names.sort();
    let mut want: Vec<String> = RUNTIME_VARS.iter().map(|s| s.to_string()).collect();
    want.sort();
    assert_eq!(names, want);
    let v = e.vars();
    assert_eq!(v["PDSSWARM_BUCKET_URL"], format!("s3://{BUCKET}"));
    assert_eq!(v["PDSSWARM_CLIENT_IP_HEADER"], "Fly-Client-IP");
    assert_eq!(v["PDSSWARM_HYDRATE_BODY_SECS"], "300");
    assert_eq!(v["AWS_REGION"], "auto");
    assert_eq!(
        v["PDSSWARM_LEASE_LENGTH_SECS"],
        (LeaseConfig::default().length_micros / 1_000_000).to_string()
    );
    // It boots...
    let spec = e.ready().await;
    e.fly.create_machine(APP, &spec).await.unwrap();
    let rt = e.mock.runtime(APP).unwrap();
    assert_eq!(
        rt.state.cfg.lease_cfg.length_micros,
        LeaseConfig::default().length_micros
    );
    assert_eq!(
        rt.state.cfg.client_ip_header.as_ref().map(|h| h.as_str()),
        Some("fly-client-ip")
    );
    assert_eq!(rt.state.cfg.hydrate_body_micros, 300_000_000);
    // ...and a misspelt name fails the boot.
    e.fly.destroy_machines(APP).await.unwrap();
    let mut bad = spec.clone();
    let v = bad.env.remove("AWS_ENDPOINT_URL_S3").unwrap();
    bad.env.insert("AWS_ENDPOINT_URL".into(), v);
    let m = e.fly.create_machine(APP, &bad).await.unwrap();
    assert!(e
        .fly
        .wait(APP, &m.id, "started", Duration::from_millis(50))
        .await
        .is_err());
}

#[tokio::test]
async fn destroy_machines_waits_for_destroyed() {
    let e = env().await;
    let spec = e.ready().await;
    e.fly.create_machine(APP, &spec).await.unwrap();
    assert_eq!(e.mock.machines(APP).len(), 1);
    // The first destroy is lost on the way back: the call still completes.
    e.mock
        .crash_after("DELETE /v1/apps/pds-abcdefghij/machines/");
    assert!(e.fly.destroy_machines(APP).await.is_err());
    e.fly.destroy_machines(APP).await.unwrap();
    assert!(e.mock.machines(APP).is_empty());
    assert!(e.mock.runtime(APP).is_none());
    let del = e.mock.calls_to("DELETE", "/machines/");
    assert!(del.iter().all(|c| c.query.contains("force=true")));
    // Destroying the app removes it, and again is done.
    e.fly.destroy_app(APP).await.unwrap();
    assert!(!e.fly.app_exists(APP).await.unwrap());
    e.fly.destroy_app(APP).await.unwrap();
}

#[tokio::test]
async fn image_digest_mismatch_fails_and_destroys() {
    let e = env().await;
    let spec = e.ready().await;
    e.mock.state.lock().unwrap().wrong_digest = true;
    let r = e.fly.create_machine(APP, &spec).await;
    assert!(matches!(r, Err(CloudError::Invalid(_))), "{r:?}");
    assert!(e.mock.machines(APP).is_empty(), "the Machine was destroyed");
}

#[tokio::test]
async fn name_taken_for_own_app_is_done() {
    let e = env().await;
    // The create happened but its answer was lost: the retry finds our app.
    e.mock.crash_after("POST /v1/apps");
    assert!(e.fly.create_app(APP).await.is_err());
    e.fly.create_app(APP).await.unwrap();
    assert_eq!(e.mock.apps(), vec![APP.to_string()]);
    let create = e.mock.calls_to("POST", "/v1/apps").remove(0).json();
    assert_eq!(create["idempotency_key"], APP);
    assert_eq!(create["org_slug"], FLY_ORG);
    // Someone else's app of that name is not ours.
    e.mock
        .state
        .lock()
        .unwrap()
        .foreign
        .insert("pds-taken00000".into());
    let r = e.fly.create_app("pds-taken00000").await;
    assert_eq!(r.unwrap_err().code(), Some("name_taken"));
}

#[tokio::test]
async fn capacity_error_tries_next_region() {
    let e = env().await;
    let spec = e.ready().await;
    e.mock.capacity_error("iad");
    e.mock.capacity_error("ewr");
    let m = e.fly.create_machine(APP, &spec).await.unwrap();
    assert_eq!(m.region, "ord", "the next region in the same geo");
    let regions: Vec<String> = e
        .mock
        .calls_to("POST", "/machines")
        .iter()
        .map(|c| c.json()["region"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(regions, ["iad", "ewr", "ord"]);
    // A whole geo without capacity fails; another geo is never tried.
    e.fly.destroy_machines(APP).await.unwrap();
    e.mock.capacity_error("ord");
    let r = e.fly.create_machine(APP, &spec).await;
    assert_eq!(r.unwrap_err().code(), Some("insufficient_capacity"));
    assert!(e
        .mock
        .calls_to("POST", "/machines")
        .iter()
        .all(|c| c.json()["region"] != "lhr"));
    // A configured region goes first.
    e.mock.state.lock().unwrap().capacity.clear();
    let m = e
        .fly
        .create_machine(
            APP,
            &MachineSpec {
                region: Some("lhr".into()),
                ..spec
            },
        )
        .await
        .unwrap();
    assert_eq!(m.region, "lhr");
}

#[tokio::test]
async fn cert_ready_accepts_both_status_forms() {
    use support::cloud::{acme_target, ownership_value, MockRecord};
    let e = env().await;
    e.ready().await;
    let host = "pds.example.com";
    let c = e.fly.add_cert(APP, host).await.unwrap();
    assert!(!c.ready);
    assert_eq!(
        c.acme_challenge,
        Some((format!("_acme-challenge.{host}"), acme_target(APP, host)))
    );
    assert_eq!(
        c.ownership,
        Some((format!("_fly-ownership.{host}"), ownership_value(APP)))
    );
    assert_eq!(c.cname_target.as_deref(), Some("pds-abcdefghij.fly.dev"));
    // Adding again does not ask again.
    e.fly.add_cert(APP, host).await.unwrap();
    assert_eq!(e.mock.calls_to("POST", "/certificates/acme").len(), 1);
    let rec = |kind: &str, name: String, content: String| MockRecord {
        id: name.clone(),
        zone: "z".into(),
        kind: kind.into(),
        name,
        content,
        ttl: 60,
        proxied: false,
    };
    e.cloud.records.lock().unwrap().extend([
        rec(
            "CNAME",
            format!("_acme-challenge.{host}"),
            acme_target(APP, host),
        ),
        rec(
            "TXT",
            format!("_fly-ownership.{host}"),
            format!("\"{}\"", ownership_value(APP)),
        ),
    ]);
    assert!(e.fly.cert(APP, host).await.unwrap().unwrap().ready);
    e.mock.state.lock().unwrap().cert_entry_form = true;
    assert!(e.fly.cert(APP, host).await.unwrap().unwrap().ready);
    // Parsing: configured without an issued certificate is not ready, nor the reverse.
    use pdsswarm_device::provision::fly::parse_cert;
    assert!(!parse_cert(&serde_json::json!({"configured": true, "status": "Awaiting certificates", "certificates": [{"status": "pending_validation"}]})).ready);
    assert!(!parse_cert(&serde_json::json!({"configured": false, "status": "Ready"})).ready);
    assert!(parse_cert(&serde_json::json!({"configured": true, "status": "Ready"})).ready);
    assert!(
        parse_cert(
            &serde_json::json!({"configured": true, "certificates": [{"status": "active"}]})
        )
        .ready
    );
    assert_eq!(e.fly.cert(APP, "other.example.com").await.unwrap(), None);
}

#[tokio::test]
async fn assign_ips_is_idempotent() {
    let e = env().await;
    e.ready().await;
    let ips = e.fly.assign_ips(APP).await.unwrap();
    let kinds: Vec<&str> = ips.iter().map(|i| i.kind.as_str()).collect();
    assert_eq!(kinds, ["shared_v4", "v6"]);
    // A lost answer, then a retry: still one of each.
    e.mock
        .state
        .lock()
        .unwrap()
        .apps
        .get_mut(APP)
        .unwrap()
        .ips
        .pop();
    e.mock
        .crash_after("POST /v1/apps/pds-abcdefghij/ip_assignments");
    assert!(e.fly.assign_ips(APP).await.is_err());
    let again = e.fly.assign_ips(APP).await.unwrap();
    assert_eq!(again.len(), 2);
    assert_eq!(e.fly.assign_ips(APP).await.unwrap(), again);
    assert_eq!(e.mock.calls_to("POST", "/ip_assignments").len(), 3);
}

#[tokio::test]
async fn check_token_needs_auth() {
    let e = env().await;
    e.fly.check_token().await.unwrap();
    let call = e.mock.calls_to("GET", "/v1/apps").pop().unwrap();
    assert_eq!(call.query, format!("org_slug={FLY_ORG}"));
    assert_eq!(call.header("authorization").as_deref(), Some(FLY_TOKEN));
    let bad = Fly::new(
        &e.mock.url,
        &format!("{}/graphql", e.mock.url),
        &e.mock.url,
        FLY_ORG,
        Zeroizing::new("FlyV1 wrong".into()),
    )
    .unwrap();
    assert_eq!(bad.check_token().await.unwrap_err().status(), Some(401));
    // Plain http to anything but loopback is refused.
    assert!(Fly::new(
        "http://api.machines.dev",
        &e.mock.url,
        &e.mock.url,
        FLY_ORG,
        Zeroizing::new("t".into())
    )
    .is_err());
    assert!(Fly::new(
        &e.mock.url,
        "http://api.fly.io/graphql",
        &e.mock.url,
        FLY_ORG,
        Zeroizing::new("t".into())
    )
    .is_err());
}

/// An organization configured by its alias (B1, bug 2): Fly reports each app's
/// organization by its own slug, which the GraphQL API resolves the alias to, once.
/// Another organization's app is still not ours, and a resolution that fails is an
/// error, never absence.
#[tokio::test]
async fn app_exists_knows_an_alias_by_its_slug() {
    let e = env().await;
    e.mock.alias(FLY_ORG, "personal-org-1234");
    e.fly.create_app(APP).await.unwrap();
    assert!(e.fly.app_exists(APP).await.unwrap());
    assert!(e.fly.app_exists(APP).await.unwrap());
    let asked = e.mock.calls_to("POST", "/graphql");
    assert_eq!(asked.len(), 1, "resolved once");
    assert_eq!(asked[0].json()["variables"]["slug"], FLY_ORG);
    assert_eq!(asked[0].header("authorization").as_deref(), Some(FLY_TOKEN));
    // A name taken by this account's own app (a lost answer) is still done.
    e.mock.crash_after("POST /v1/apps");
    assert!(e.fly.create_app("pds-second0000").await.is_err());
    e.fly.create_app("pds-second0000").await.unwrap();

    e.mock.state.lock().unwrap().apps.get_mut(APP).unwrap().org = "someone-else".into();
    assert!(!e.fly.app_exists(APP).await.unwrap());

    let fresh = Fly::new(
        &e.mock.url,
        &format!("{}/graphql", e.mock.url),
        &e.mock.url,
        FLY_ORG,
        Zeroizing::new(FLY_TOKEN.into()),
    )
    .unwrap();
    e.mock.fail_next("POST /graphql", 502);
    assert!(fresh.app_exists("pds-second0000").await.is_err());
    assert!(fresh.app_exists("pds-second0000").await.unwrap());
}

// ---------------------------------------------------------------------------
// Mutant survivors (fd05e72).
// ---------------------------------------------------------------------------

/// A 404 reads as missing; any other error is an error.
#[tokio::test]
async fn app_exists_errors_are_not_absence() {
    let e = env().await;
    e.fly.create_app(APP).await.unwrap();
    e.mock.fail_next(&format!("GET /v1/apps/{APP}$"), 500);
    assert!(e.fly.app_exists(APP).await.is_err());
    assert!(e.fly.app_exists(APP).await.unwrap());
    assert!(!e.fly.app_exists("pds-nothere000").await.unwrap());
}

/// A Machine gone before its delete (a 404) is destroyed; another error is not.
#[tokio::test]
async fn destroy_machines_takes_a_404_as_gone() {
    let e = env().await;
    let spec = e.ready().await;
    e.fly.create_machine(APP, &spec).await.unwrap();
    e.mock.fail_next("DELETE /v1/apps/*/machines/*", 500);
    assert!(e.fly.destroy_machines(APP).await.is_err());
    e.mock.state.lock().unwrap().gone_on_delete = true;
    e.fly.destroy_machines(APP).await.unwrap();
    assert!(e.mock.machines(APP).is_empty());
}

/// `wait` asks again after a 408 (Fly's wait timed out), until its own deadline.
#[tokio::test]
async fn wait_retries_a_408_until_the_deadline() {
    let e = env().await;
    let spec = e.ready().await;
    let m = e.fly.create_machine(APP, &spec).await.unwrap();
    e.mock.fail_next("/wait", 408);
    e.fly
        .wait(APP, &m.id, "started", Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(e.mock.calls_to("GET", "/wait").len(), 2);
    // Another error is not retried.
    e.mock.fail_next("/wait", 500);
    assert!(e
        .fly
        .wait(APP, &m.id, "started", Duration::from_secs(30))
        .await
        .is_err());
    // Past the deadline, a 408 is a timeout.
    for _ in 0..3 {
        e.mock.fail_next("/wait", 408);
    }
    let r = e.fly.wait(APP, &m.id, "started", Duration::ZERO).await;
    assert!(matches!(r, Err(CloudError::Timeout(_))), "{r:?}");
}

/// Regions: deprecated or paid-only ones are left out; a first region outside the
/// nearest geo is followed only by its own geo.
#[tokio::test]
async fn regions_skip_deprecated_and_paid_and_keep_the_geo() {
    let e = env().await;
    {
        let mut st = e.mock.state.lock().unwrap();
        st.deprecated.insert("ewr".into());
        st.paid.insert("ord".into());
    }
    let (regions, nearest) = e.fly.regions().await.unwrap();
    let codes: Vec<&str> = regions.iter().map(|r| r.code.as_str()).collect();
    assert_eq!(codes, ["iad", "lhr"]);
    assert_eq!(nearest, "iad");

    e.mock.state.lock().unwrap().deprecated.clear();
    e.mock.state.lock().unwrap().paid.clear();
    let spec = e.ready().await;
    e.mock.capacity_error("lhr");
    let r = e
        .fly
        .create_machine(
            APP,
            &MachineSpec {
                region: Some("lhr".into()),
                ..spec
            },
        )
        .await;
    assert_eq!(r.unwrap_err().code(), Some("insufficient_capacity"));
    let tried: Vec<String> = e
        .mock
        .calls_to("POST", "/machines")
        .iter()
        .map(|c| c.json()["region"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(tried, ["lhr"], "no region of another geo");
}

/// The live check's Fly (B1, bug 1): the nearest region, `ewr`, is deprecated, and so
/// are `ord` and `yyz`. Without a configured region the Machine starts in the open
/// regions of the nearest's geo, nearest first, and a deprecated region is never asked
/// for.
#[tokio::test]
async fn a_deprecated_nearest_region_is_never_tried() {
    let e = env().await;
    {
        let mut st = e.mock.state.lock().unwrap();
        st.regions = vec![
            ("ewr".into(), "na".into(), 40.69, -74.17),
            ("ord".into(), "na".into(), 41.98, -87.90),
            ("sjc".into(), "na".into(), 37.36, -121.93),
            ("yyz".into(), "na".into(), 43.68, -79.63),
            ("iad".into(), "na".into(), 38.95, -77.45),
            ("bos".into(), "na".into(), 42.36, -71.01),
            ("lhr".into(), "eu".into(), 51.47, -0.45),
        ];
        st.nearest = "ewr".into();
        st.deprecated = ["ewr", "ord", "yyz"].map(String::from).into();
    }
    let spec = e.ready().await;
    e.mock.capacity_error("bos");
    e.mock.capacity_error("iad");
    let m = e.fly.create_machine(APP, &spec).await.unwrap();
    assert_eq!(m.region, "sjc");
    let tried: Vec<String> = e
        .mock
        .calls_to("POST", "/machines")
        .iter()
        .map(|c| c.json()["region"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        tried,
        ["bos", "iad", "sjc"],
        "open, same geo, nearest to ewr first"
    );
}

/// A configured region that is deprecated (or not a region) is refused before
/// anything is made, with a message that says so.
#[tokio::test]
async fn a_deprecated_configured_region_is_refused_up_front() {
    let e = env().await;
    e.mock.state.lock().unwrap().deprecated.insert("ewr".into());
    let r = e.fly.check_region(Some("ewr")).await.unwrap_err();
    assert!(r.to_string().contains("ewr is deprecated"), "{r}");
    let r = e.fly.check_region(Some("xyz")).await.unwrap_err();
    assert!(r.to_string().contains("not a Fly region"), "{r}");
    e.fly.check_region(Some("iad")).await.unwrap();
    e.fly.check_region(None).await.unwrap();
    // And `create_machine` never sends it.
    let spec = e.ready().await;
    let r = e
        .fly
        .create_machine(
            APP,
            &MachineSpec {
                region: Some("ewr".into()),
                ..spec
            },
        )
        .await;
    assert!(r.unwrap_err().to_string().contains("ewr is deprecated"));
    assert!(e.mock.calls_to("POST", "/machines").is_empty());
}

/// A certificate's A and AAAA requirements are read as given.
#[test]
fn parse_cert_reads_address_requirements() {
    use pdsswarm_device::provision::fly::parse_cert;
    let c = parse_cert(&serde_json::json!({
        "dns_requirements": {"a": ["1.2.3.4", 5], "aaaa": ["2a09::1"]}
    }));
    assert_eq!(c.a, ["1.2.3.4"]);
    assert_eq!(c.aaaa, ["2a09::1"]);
    assert!(parse_cert(&serde_json::json!({})).a.is_empty());
}

// ---------------------------------------------------------------------------
// Mutant survivors (B1 round 7).
// ---------------------------------------------------------------------------

/// An empty `rawSlug` resolves nothing: an error, never a slug every unowned app
/// would match.
#[tokio::test]
async fn an_empty_org_slug_is_an_error() {
    let e = env().await;
    e.mock.alias(FLY_ORG, "");
    let r = e.fly.org_slug().await;
    assert!(r.is_err(), "{r:?}");
}

/// An app whose organization Fly reports empty is not ours, and is known without
/// asking Fly's GraphQL API (which, failing, would make it an error).
#[tokio::test]
async fn an_app_with_an_empty_org_is_not_ours() {
    let e = env().await;
    e.fly.create_app(APP).await.unwrap();
    e.mock.state.lock().unwrap().apps.get_mut(APP).unwrap().org = String::new();
    e.mock.fail_next("POST /graphql", 502);
    assert!(!e.fly.app_exists(APP).await.unwrap());
    assert!(e.mock.calls_to("POST", "/graphql").is_empty());
}

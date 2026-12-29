//! Plan 4b live check (Task 11). Every test here is `#[ignore]` and talks to the real
//! Fly, Tigris and Cloudflare APIs with Ian's own credentials. **Agents never run
//! these.** See `docs/runbooks/live-check-4b.md` for how and when.
//!
//! Credentials come from the environment, never from a file in the repo:
//! `PDSSWARM_LIVE_FLY_TOKEN`, `PDSSWARM_LIVE_FLY_ORG`, `PDSSWARM_LIVE_TIGRIS_ID`,
//! `PDSSWARM_LIVE_TIGRIS_SECRET`, `PDSSWARM_LIVE_CF_TOKEN`, `PDSSWARM_LIVE_ZONE`.
//! Each test makes throwaway resources named `live-{random}` and deletes them at the
//! end, whether it passed or not; a test that cannot delete says what to delete.

use std::time::Duration;

use pdsswarm_device::provision::cloudflare::Cloudflare;
use pdsswarm_device::provision::fly::Fly;
use pdsswarm_device::provision::net::RealNet;
use pdsswarm_device::provision::steps::random_name;
use pdsswarm_device::provision::tigris::Tigris;
use pdsswarm_device::provision::{Compute, Dns, Endpoints, Net, RecordKind, RecordSpec, Storage};
use zeroize::Zeroizing;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set (see the runbook)"))
}

fn secret(name: &str) -> Zeroizing<String> {
    Zeroizing::new(env(name))
}

fn live_name() -> String {
    format!("live-{}", &random_name()[4..])
}

fn fly() -> Fly {
    let e = Endpoints::real();
    Fly::new(
        &e.fly_api,
        &e.fly_graphql,
        &e.fly_registry,
        &env("PDSSWARM_LIVE_FLY_ORG"),
        secret("PDSSWARM_LIVE_FLY_TOKEN"),
    )
    .unwrap()
    .with_poll(e.fly_poll)
}

fn tigris() -> Tigris {
    let e = Endpoints::real();
    Tigris::new(
        &e.tigris_s3,
        &e.tigris_iam,
        &env("PDSSWARM_LIVE_TIGRIS_ID"),
        secret("PDSSWARM_LIVE_TIGRIS_SECRET"),
    )
    .unwrap()
}

fn cloudflare() -> Cloudflare {
    Cloudflare::new(
        &Endpoints::real().cloudflare,
        secret("PDSSWARM_LIVE_CF_TOKEN"),
    )
    .unwrap()
}

/// Every admin credential passes its authenticated read.
#[tokio::test]
#[ignore = "live: real Fly, Tigris and Cloudflare (Ian only)"]
async fn live_credentials() {
    fly().check_token().await.expect("Fly token");
    tigris()
        .check_credentials()
        .await
        .expect("Tigris admin key");
    cloudflare().check_token().await.expect("Cloudflare token");
}

/// B1, bug 1: with no configured region, a Machine can start (a deprecated nearest is
/// skipped), and the regions offered are all open. Reads only.
#[tokio::test]
#[ignore = "live: real Fly (Ian only)"]
async fn live_regions() {
    let f = fly();
    let (open, nearest) = f.regions().await.expect("regions");
    eprintln!("nearest {nearest}; open: {open:?}");
    f.check_region(None).await.expect("no region to start in");
}

/// B1, bug 4 (evidence): how long a name new to the zone takes to resolve through the
/// system resolver when it is first asked right after the record is created, as
/// `verify_hostname` does. An A record to TEST-NET-1; deleted at the end.
#[tokio::test]
#[ignore = "live: writes an A record in the zone (Ian only)"]
async fn live_new_name_resolution() {
    let cf = cloudflare();
    let name = format!("{}.{}", live_name(), env("PDSSWARM_LIVE_ZONE"));
    let zone = cf.zone_for(&name).await.expect("zone_for");
    let spec = RecordSpec {
        kind: RecordKind::A,
        name: name.clone(),
        content: "192.0.2.1".into(),
        ttl: 60,
    };
    cf.upsert(&zone, &spec).await.expect("upsert");
    let started = std::time::Instant::now();
    let mut first = None;
    let mut resolved = None;
    while started.elapsed() < Duration::from_secs(600) {
        let r = tokio::net::lookup_host((name.as_str(), 443))
            .await
            .map(|a| a.collect::<Vec<_>>());
        let ok = r.as_ref().is_ok_and(|a| !a.is_empty());
        if first.is_none() {
            first = Some(format!("{r:?}"));
        }
        if ok {
            resolved = Some(started.elapsed());
            break;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    let _ = cf.delete(&zone, &name, RecordKind::A).await;
    eprintln!("{name}: first lookup {first:?}; resolved after {resolved:?}");
    assert!(
        resolved.is_some_and(|t| t < Duration::from_secs(300)),
        "a new name asked for at once did not resolve within verify's 300 s"
    );
}

/// B1, bug 4 (the fix): the zone's authoritative nameservers, asked directly as
/// `verify_hostname` now does before any system lookup, answer a new record within
/// seconds; and the system resolver, first asked only then, resolves it. Also reports
/// the nameservers Cloudflare lists for the zone. An A record to TEST-NET-1; deleted
/// at the end.
#[tokio::test]
#[ignore = "live: writes an A record in the zone (Ian only)"]
async fn live_authoritative_answers_a_new_name() {
    let cf = cloudflare();
    let name = format!("{}.{}", live_name(), env("PDSSWARM_LIVE_ZONE"));
    let zone = cf.zone(&name).await.expect("zone");
    eprintln!("{}: nameservers {:?}", zone.name, zone.name_servers);
    let spec = RecordSpec {
        kind: RecordKind::A,
        name: name.clone(),
        content: "192.0.2.1".into(),
        ttl: 60,
    };
    cf.upsert(&zone.id, &spec).await.expect("upsert");
    let started = std::time::Instant::now();
    let mut answered = None;
    let mut asks = Vec::new();
    while started.elapsed() < Duration::from_secs(60) {
        let r = RealNet
            .authoritative(&zone, &name, RecordKind::A, "192.0.2.1")
            .await;
        asks.push(format!("{:?}: {r:?}", started.elapsed()));
        if matches!(r, Ok(true)) {
            answered = Some(started.elapsed());
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let mut resolved = None;
    if answered.is_some() {
        let after = std::time::Instant::now();
        while after.elapsed() < Duration::from_secs(120) {
            let r = tokio::net::lookup_host((name.as_str(), 443)).await;
            if r.is_ok_and(|mut a| a.next().is_some()) {
                resolved = Some(after.elapsed());
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    let _ = cf.delete(&zone.id, &name, RecordKind::A).await;
    eprintln!(
        "{name}: asks {asks:?}; authoritative after {answered:?}; then resolved after {resolved:?}"
    );
    assert!(
        answered.is_some_and(|t| t < Duration::from_secs(30)),
        "the nameservers did not answer the new record within 30 s"
    );
    assert!(
        resolved.is_some(),
        "the system resolver, first asked after the nameservers answered, did not resolve within 120 s"
    );
}

/// An app can be made and deleted with the token's scope; deletion completes (it may
/// be asynchronous: the test reports how long `app_exists` stays true).
#[tokio::test]
#[ignore = "live: creates and deletes a Fly app (Ian only)"]
async fn live_app_lifecycle() {
    let f = fly();
    let app = live_name();
    f.create_app(&app)
        .await
        .expect("create_app: which token scope can create apps?");
    // B1, bug 2: ours, also when PDSSWARM_LIVE_FLY_ORG is an alias (`personal`).
    let ours = f.app_exists(&app).await;
    eprintln!(
        "org {:?} resolves to {:?}",
        env("PDSSWARM_LIVE_FLY_ORG"),
        f.org_slug().await
    );
    let ips = f.assign_ips(&app).await;
    f.destroy_app(&app).await.expect("destroy_app");
    let mut waited = 0;
    while f.app_exists(&app).await.unwrap_or(false) && waited < 120 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        waited += 1;
    }
    eprintln!("ips: {ips:?}; app gone after ~{waited} s");
    assert!(!f.app_exists(&app).await.unwrap(), "delete {app} by hand");
    assert!(ours.expect("app_exists"), "the app made was not ours");
    // The open question on a dead new app (spec: "what a 404 proves about a dead new
    // app"): what the Machines API answers for an app that is gone. Failover's
    // `set_aside_dead` takes a 404 here as the app being gone.
    let after = f.destroy_machines(&app).await;
    eprintln!("destroy_machines on the deleted app: {after:?}");
    let never = live_name();
    let unknown = f.destroy_machines(&never).await;
    eprintln!("destroy_machines on an app never made: {unknown:?}");
}

/// The scoped key reaches only its bucket, cannot list buckets or delete its bucket;
/// a second create-only put of a key fails (N10), and If-Match on a stale ETag fails
/// (MED-3).
#[tokio::test]
#[ignore = "live: creates and deletes a Tigris bucket and key (Ian only)"]
async fn live_scoped_key() {
    let t = tigris();
    let bucket = live_name();
    t.create_bucket(&bucket).await.expect("create_bucket");
    let key = t.scoped_key(&bucket, &bucket).await.expect("scoped_key");
    let scoped = Tigris::new(
        &Endpoints::real().tigris_s3,
        &Endpoints::real().tigris_iam,
        &key.id,
        key.secret.clone(),
    )
    .unwrap();
    let listed = scoped.check_credentials().await;
    eprintln!("ListBuckets with the scoped key: {listed:?} (expected an error)");
    let cas = conditional_puts(&bucket, &key.id, &key.secret).await;
    eprintln!("conditional puts with the scoped key: {cas:?}");
    // The policy denies s3:DeleteBucket to the scoped key: a runtime cannot remove
    // its own bucket. Tried on the bucket emptied above.
    let scoped_delete = scoped.delete_bucket(&bucket).await;
    eprintln!("DeleteBucket with the scoped key: {scoped_delete:?} (expected an error)");
    let found = t.find_key(&bucket).await;
    t.delete_key(Some(&key.id), Some(&key.policy_arn))
        .await
        .expect("delete_key");
    if t.bucket_exists(&bucket).await.unwrap_or(true) {
        t.delete_bucket(&bucket).await.expect("delete_bucket");
    }
    eprintln!("find_key before delete: {found:?}");
    assert!(listed.is_err(), "the scoped key must not list buckets");
    assert!(
        scoped_delete.is_err(),
        "the scoped key must not delete its bucket"
    );
    let cas = cas.expect("conditional puts");
    assert!(
        cas.create_twice_refused,
        "If-None-Match: * must refuse (N10)"
    );
    assert!(
        cas.update_current_ok,
        "If-Match on the current ETag must succeed (MED-3)"
    );
    assert!(
        cas.update_stale_refused,
        "If-Match on a stale ETag must refuse (MED-3)"
    );
    assert!(
        !t.bucket_exists(&bucket).await.unwrap(),
        "delete {bucket} by hand"
    );
}

/// What Tigris does with the conditional puts the runtime relies on (N10) and the
/// compare-and-swap MED-3 would use, through the runtime's own bucket code with the
/// environment a runtime is given.
#[derive(Debug)]
struct Cas {
    create_twice_refused: bool,
    update_current_ok: bool,
    update_stale_refused: bool,
}

async fn conditional_puts(bucket: &str, id: &str, secret: &str) -> Result<Cas, String> {
    use object_store::{
        path::Path, ObjectStoreExt, PutMode, PutOptions, PutPayload, UpdateVersion,
    };
    use pdsswarm_runtime::bucket::Bucket;
    let env = pdsswarm_device::provision::runtime_env(
        "did:plc:live",
        "live.invalid",
        bucket,
        "https://plc.invalid",
        &Endpoints::real().tigris_s3,
        &pdsswarm_core::lease::LeaseConfig::default(),
    )
    .into_iter()
    .chain([
        ("AWS_ACCESS_KEY_ID".to_string(), id.to_string()),
        ("AWS_SECRET_ACCESS_KEY".to_string(), secret.to_string()),
    ]);
    let b = Bucket::open(&format!("s3://{bucket}"), env).map_err(|e| e.to_string())?;
    let k = "live/cas";
    b.create_bytes(k, b"one".to_vec())
        .await
        .map_err(|e| format!("first create: {e}"))?;
    let create_twice_refused = b.create_bytes(k, b"two".to_vec()).await.is_err();
    let store = b.store();
    let path = Path::from(k);
    let first = store
        .head(&Path::from(k))
        .await
        .map_err(|e| format!("head: {e}"))?;
    let update = |e_tag: Option<String>, body: &'static [u8]| {
        let opts = PutOptions {
            mode: PutMode::Update(UpdateVersion {
                e_tag,
                version: None,
            }),
            ..Default::default()
        };
        store.put_opts(&path, PutPayload::from_static(body), opts)
    };
    let current = update(first.e_tag.clone(), b"three").await;
    eprintln!("If-Match current ETag {:?}: {current:?}", first.e_tag);
    let stale = update(first.e_tag.clone(), b"four").await;
    eprintln!("If-Match stale ETag: {stale:?}");
    let _ = store.delete(&Path::from(k)).await;
    Ok(Cas {
        create_twice_refused,
        update_current_ok: current.is_ok(),
        update_stale_refused: matches!(stale, Err(object_store::Error::Precondition { .. })),
    })
}

/// Cloudflare takes a quoted TXT and updates it in place; the record is deleted.
#[tokio::test]
#[ignore = "live: writes a TXT record in the zone (Ian only)"]
async fn live_txt_records() {
    let cf = cloudflare();
    let zone_name = env("PDSSWARM_LIVE_ZONE");
    let name = format!("{}.{zone_name}", live_name());
    let zone = cf.zone_for(&name).await.expect("zone_for");
    for content in ["\"did=did:plc:aaaa\"", "\"did=did:plc:bbbb\""] {
        let spec = RecordSpec {
            kind: RecordKind::Txt,
            name: name.clone(),
            content: content.into(),
            ttl: 60,
        };
        cf.upsert(&zone, &spec).await.expect("upsert");
    }
    let records = cf.records(&zone, &name).await.expect("records");
    cf.delete(&zone, &name, RecordKind::Txt)
        .await
        .expect("delete");
    eprintln!("records after two upserts: {records:?}");
    assert_eq!(records.len(), 1, "updated in place, not added");
    assert!(
        cf.records(&zone, &name).await.unwrap().is_empty(),
        "delete {name} by hand"
    );
}

/// A certificate for `live-{random}.{zone}` on a throwaway app: the status strings
/// Fly reports, and issuance through the unproxied `_acme-challenge` CNAME. Records
/// and app are deleted at the end.
#[tokio::test]
#[ignore = "live: a Fly certificate and DNS records (Ian only)"]
async fn live_certificate() {
    let (f, cf) = (fly(), cloudflare());
    let app = live_name();
    let hostname = format!("{app}.{}", env("PDSSWARM_LIVE_ZONE"));
    let zone = cf.zone_for(&hostname).await.expect("zone_for");
    f.create_app(&app).await.expect("create_app");
    let result = async {
        f.assign_ips(&app).await?;
        let st = f.add_cert(&app, &hostname).await?;
        eprintln!("add_cert: {st:?}");
        if let Some((name, target)) = &st.acme_challenge {
            cf.upsert(
                &zone,
                &RecordSpec {
                    kind: RecordKind::Cname,
                    name: name.clone(),
                    content: target.clone(),
                    ttl: 60,
                },
            )
            .await?;
        }
        for _ in 0..60 {
            let st = f.cert(&app, &hostname).await?;
            eprintln!("cert: {st:?}");
            if st.as_ref().is_some_and(|s| s.ready) {
                return Ok(true);
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        Ok::<bool, pdsswarm_device::provision::CloudError>(false)
    }
    .await;
    let _ = cf
        .delete(
            &zone,
            &format!("_acme-challenge.{hostname}"),
            RecordKind::Cname,
        )
        .await;
    f.destroy_app(&app)
        .await
        .expect("destroy_app: delete it by hand");
    assert!(
        result.expect("certificate calls"),
        "no certificate within 10 min"
    );
}

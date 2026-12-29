//! The Tigris, Cloudflare and relay adapters and the `Net` seam against their mocks
//! (plan 4b, Task 3).

mod support;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_device::attach::attach;
use pdsswarm_device::provision::cloudflare::{longest_zone, Cloudflare, MAX_ZONE_PAGES};
use pdsswarm_device::provision::relay::RelayList;
use pdsswarm_device::provision::tigris::{bucket_policy, sign_headers, Tigris};
use pdsswarm_device::provision::{Dns, RecordKind, RecordSpec, Relays, Storage};
use pdsswarm_runtime::testkit::HOSTNAME;
use support::cloud::{
    Cloud, MockCloudflare, MockRelay, MockTigris, StaticNet, CF_TOKEN, TIGRIS_ADMIN_ID,
    TIGRIS_ADMIN_SECRET,
};
use support::identity::World;
use support::{until, DEVICE_ID};
use zeroize::Zeroizing;

async fn tigris() -> (MockTigris, Tigris) {
    let m = MockTigris::start(Cloud::new()).await;
    let t = Tigris::new(
        &m.s3_url,
        &m.iam_url,
        TIGRIS_ADMIN_ID,
        Zeroizing::new(TIGRIS_ADMIN_SECRET.into()),
    )
    .unwrap();
    (m, t)
}

async fn cloudflare(zones: &[&str]) -> (MockCloudflare, Cloudflare) {
    let m = MockCloudflare::start(Cloud::new(), zones).await;
    let c = Cloudflare::new(&m.url, Zeroizing::new(CF_TOKEN.into())).unwrap();
    (m, c)
}

/// The AWS documentation's S3 GET example ("Signature Calculations for the
/// Authorization Header", `GET /test.txt` with a range).
#[test]
fn sigv4_matches_aws_vector() {
    let headers = sign_headers(
        "GET",
        "https://examplebucket.s3.amazonaws.com/test.txt",
        &[("range", "bytes=0-9")],
        b"",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "us-east-1",
        "s3",
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_369_353_600),
    )
    .unwrap();
    let get = |k: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    assert_eq!(
        get("authorization"),
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
         SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
         Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    );
    assert_eq!(get("x-amz-date"), "20130524T000000Z");
}

#[tokio::test]
async fn scoped_key_is_no_default_allow() {
    let (m, t) = tigris().await;
    t.create_bucket("b1").await.unwrap();
    let k = t.scoped_key("rk-1", "b1").await.unwrap();
    let mk = m.key(&k.id).unwrap();
    assert_eq!(mk.scope.as_deref(), Some("no_default_allow"));
    assert_eq!(mk.secret, *k.secret);
    let create = m
        .calls()
        .into_iter()
        .find(|c| c.body.starts_with(b"Action=CreateAccessKey"))
        .unwrap();
    assert_eq!(
        create.header("x-tigris-access-key-scope").as_deref(),
        Some("no_default_allow")
    );
    // IAM is signed for `iam`, S3 for `s3`, both in region `auto`.
    let auth = create.header("authorization").unwrap();
    assert!(auth.contains("/auto/iam/aws4_request"), "{auth}");
    // A key made with any other scope is deleted, never handed out.
    m.state.lock().unwrap().echo_scope = Some("standard".into());
    assert!(t.scoped_key("rk-2", "b1").await.is_err());
    assert!(m.keys().iter().all(|(_, k)| k.name != "rk-2"));
}

#[tokio::test]
async fn scoped_key_policy_names_only_the_bucket() {
    let (m, t) = tigris().await;
    t.create_bucket("b1").await.unwrap();
    t.create_bucket("b2").await.unwrap();
    let k = t.scoped_key("rk-1", "b1").await.unwrap();
    let mk = m.key(&k.id).unwrap();
    assert_eq!(mk.buckets, vec!["b1".to_string()]);
    assert!(!mk.admin);
    let (name, doc, buckets) = m.state.lock().unwrap().policies[&k.policy_arn].clone();
    assert_eq!(name, "rk-1");
    assert_eq!(buckets, vec!["b1".to_string()]);
    let v: serde_json::Value = serde_json::from_str(&doc).unwrap();
    assert_eq!(
        v["Statement"][0]["Resource"],
        serde_json::json!(["arn:aws:s3:::b1", "arn:aws:s3:::b1/*"])
    );
    assert_eq!(doc, bucket_policy("b1"));
    assert_eq!(
        m.state.lock().unwrap().attached[&k.id],
        vec![k.policy_arn.clone()]
    );
}

#[tokio::test]
async fn find_key_by_name_after_lost_response() {
    let (m, t) = tigris().await;
    t.create_bucket("b1").await.unwrap();
    m.crash_after("CreateAccessKey");
    assert!(t.scoped_key("rk-1", "b1").await.is_err());
    let found = t.find_key("rk-1").await.unwrap();
    let id = found.key_id.clone().expect("the key exists by name");
    assert_eq!(found.policy_arn, None, "the policy was never made");
    t.delete_key(found.key_id.as_deref(), found.policy_arn.as_deref())
        .await
        .unwrap();
    assert!(m.key(&id).is_none());
    // A crash after the policy: both are found and both go.
    m.crash_after("CreatePolicy");
    assert!(t.scoped_key("rk-1", "b1").await.is_err());
    let found = t.find_key("rk-1").await.unwrap();
    assert!(found.key_id.is_some() && found.policy_arn.is_some());
    t.delete_key(found.key_id.as_deref(), found.policy_arn.as_deref())
        .await
        .unwrap();
    assert_eq!(t.find_key("rk-1").await.unwrap(), Default::default());
    // Deleting again is done.
    t.delete_key(found.key_id.as_deref(), found.policy_arn.as_deref())
        .await
        .unwrap();
    // Now it works, and a full key deletes cleanly.
    let k = t.scoped_key("rk-1", "b1").await.unwrap();
    t.delete_key(Some(&k.id), Some(&k.policy_arn))
        .await
        .unwrap();
    assert!(m.keys().is_empty());
    assert!(m.state.lock().unwrap().policies.is_empty());
}

#[tokio::test]
async fn delete_bucket_empties_first() {
    let (m, t) = tigris().await;
    t.create_bucket("b1").await.unwrap();
    t.create_bucket("b1").await.unwrap();
    assert!(t.bucket_exists("b1").await.unwrap());
    let b = m.bucket("b1").unwrap();
    for k in ["head.json", "log/00000000000000000001", "blobs/bafy x"] {
        b.put_bytes(k, b"x".to_vec()).await.unwrap();
    }
    t.delete_bucket("b1").await.unwrap();
    assert!(!t.bucket_exists("b1").await.unwrap());
    let deletes: Vec<String> = m
        .calls()
        .iter()
        .filter(|c| c.method == "DELETE")
        .map(|c| c.path.clone())
        .collect();
    assert_eq!(deletes.len(), 4);
    assert_eq!(deletes.last().unwrap(), "/b1");
    // Again is done; the admin key passes `ListBuckets`.
    t.delete_bucket("b1").await.unwrap();
    t.check_credentials().await.unwrap();
    let auth = m.calls().last().unwrap().header("authorization").unwrap();
    assert!(auth.contains("/auto/s3/aws4_request"), "{auth}");
    // A wrong key fails the check.
    let bad = Tigris::new(
        &m.s3_url,
        &m.iam_url,
        "tid_other",
        Zeroizing::new("x".into()),
    )
    .unwrap();
    assert!(bad.check_credentials().await.is_err());
}

#[tokio::test]
async fn records_never_proxied() {
    let (m, c) = cloudflare(&["example.com"]).await;
    let z = c.zone_for("pds.example.com").await.unwrap();
    for (kind, name, content) in [
        (RecordKind::Cname, "pds.example.com", "pds-a.fly.dev"),
        (RecordKind::Txt, "_fly-ownership.pds.example.com", "own"),
        (RecordKind::A, "example.com", "203.0.113.1"),
        (RecordKind::Aaaa, "example.com", "2001:db8::1"),
    ] {
        c.upsert(
            &z,
            &RecordSpec {
                kind,
                name: name.into(),
                content: content.into(),
                ttl: 60,
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(m.records().len(), 4);
    assert!(m.records().iter().all(|r| !r.proxied && r.ttl == 60));
    for call in m.calls().iter().filter(|c| c.method == "POST") {
        assert_eq!(call.json()["proxied"], false);
    }
    c.check_token().await.unwrap();
    let bad = Cloudflare::new(&m.url, Zeroizing::new("nope".into())).unwrap();
    assert!(bad.check_token().await.is_err());
}

#[tokio::test]
async fn upsert_updates_in_place() {
    let (m, c) = cloudflare(&["example.com"]).await;
    let z = c.zone_for("pds.example.com").await.unwrap();
    let spec = |content: &str| RecordSpec {
        kind: RecordKind::Cname,
        name: "pds.example.com".into(),
        content: content.into(),
        ttl: 60,
    };
    let a = c.upsert(&z, &spec("pds-a.fly.dev")).await.unwrap();
    let b = c.upsert(&z, &spec("pds-b.fly.dev")).await.unwrap();
    assert_eq!(a.id, b.id);
    assert_eq!(b.content, "pds-b.fly.dev");
    assert_eq!(m.records().len(), 1);
    let methods: Vec<String> = m
        .calls()
        .iter()
        .filter(|c| c.method != "GET")
        .map(|c| c.method.clone())
        .collect();
    assert_eq!(methods, ["POST", "PUT"], "never deleted then created");
    // Delete removes only that kind.
    c.delete(&z, "pds.example.com", RecordKind::Txt)
        .await
        .unwrap();
    assert_eq!(m.records().len(), 1);
    c.delete(&z, "pds.example.com", RecordKind::Cname)
        .await
        .unwrap();
    assert!(m.records().is_empty());
}

#[tokio::test]
async fn txt_content_quoted() {
    let (m, c) = cloudflare(&["example.com"]).await;
    let z = c.zone_for("example.com").await.unwrap();
    let r = c
        .upsert(
            &z,
            &RecordSpec {
                kind: RecordKind::Txt,
                name: "_atproto.example.com".into(),
                content: "did=did:plc:abc".into(),
                ttl: 60,
            },
        )
        .await
        .unwrap();
    assert_eq!(r.content, "\"did=did:plc:abc\"");
    assert_eq!(m.records()[0].content, "\"did=did:plc:abc\"");
    // Already quoted stays as it is.
    let r = c
        .upsert(
            &z,
            &RecordSpec {
                kind: RecordKind::Txt,
                name: "_atproto.example.com".into(),
                content: "\"did=did:plc:xyz\"".into(),
                ttl: 60,
            },
        )
        .await
        .unwrap();
    assert_eq!(r.content, "\"did=did:plc:xyz\"");
}

/// An API that answers full pages without end: `zone_for` stops at the cap with an
/// error naming it, and does not choose from the zones read so far (the hostname's
/// zone is on the first page).
#[tokio::test]
async fn zone_for_stops_at_the_page_cap() {
    let (m, c) = cloudflare(&["example.com"]).await;
    m.endless_zones();
    let e = c.zone_for("pds.example.com").await.unwrap_err().to_string();
    assert!(e.contains(&format!("{MAX_ZONE_PAGES} pages")), "{e}");
    let pages = m
        .calls()
        .iter()
        .filter(|c| c.method == "GET" && c.path == "/zones")
        .count();
    assert_eq!(pages, MAX_ZONE_PAGES);
}

#[tokio::test]
async fn zone_for_picks_longest_suffix() {
    let (m, c) = cloudflare(&["example.com", "pds.example.com", "other.com"]).await;
    assert_eq!(
        c.zone_for("a.pds.example.com").await.unwrap(),
        m.zone_id("pds.example.com")
    );
    assert_eq!(
        c.zone_for("pds.example.com").await.unwrap(),
        m.zone_id("pds.example.com")
    );
    assert_eq!(
        c.zone_for("x.example.com").await.unwrap(),
        m.zone_id("example.com")
    );
    assert!(c.zone_for("notexample.com").await.is_err());
    // The nameservers Cloudflare lists for the zone (B1, bug 4).
    assert_eq!(
        c.zone("x.example.com").await.unwrap().name_servers,
        support::cloud::NAME_SERVERS.map(String::from).to_vec()
    );
    assert_eq!(
        longest_zone(&[("1".into(), "ample.com".into())], "example.com"),
        None
    );
}

/// DNS names match in any letter case, with or without a trailing dot (MED-11).
#[tokio::test]
async fn zone_for_ignores_letter_case() {
    let (m, c) = cloudflare(&["Example.com"]).await;
    assert_eq!(
        c.zone_for("PDS.example.COM").await.unwrap(),
        m.zone_id("Example.com")
    );
    assert_eq!(
        c.zone_for("pds.example.com.").await.unwrap(),
        m.zone_id("Example.com")
    );
    let zones = [("1".to_string(), "example.com".to_string())];
    assert_eq!(longest_zone(&zones, "A.Example.Com"), Some("1".into()));
}

/// An Account API token (which `/user/tokens/verify` rejects) passes the check when it
/// can see a zone (MED-11 #6); a token that sees no zone fails it.
#[tokio::test]
async fn an_account_token_passes_the_check() {
    let (m, c) = cloudflare(&["example.com"]).await;
    m.state.lock().unwrap().account_token = true;
    c.check_token().await.unwrap();
    let (_m, c) = cloudflare(&[]).await;
    let e = c.check_token().await.unwrap_err().to_string();
    assert!(e.contains("zone"), "{e}");
}

#[tokio::test]
async fn request_crawl_needs_a_serving_host() {
    let w = World::new().await;
    let net = Arc::new(StaticNet(Mutex::new(BTreeMap::new())));
    let relay = MockRelay::start(net.clone(), w.plc.clone()).await;
    let relays = RelayList::new(std::slice::from_ref(&relay.url)).unwrap();
    let r = relays.request_crawl(HOSTNAME).await;
    assert!(
        r[0].1.as_ref().unwrap_err().contains("HostNotFound"),
        "{r:?}"
    );
    assert!(relays.host_status(HOSTNAME).await[0].1.is_err());
    let rt = w.runtime().await;
    net.0
        .lock()
        .unwrap()
        .insert(HOSTNAME.into(), rt.url.clone());
    let r = relays.request_crawl(HOSTNAME).await;
    assert!(r[0].1.is_ok(), "{r:?}");
    assert_eq!(
        relays.host_status(HOSTNAME).await[0].1.as_deref(),
        Ok("active")
    );
    assert_eq!(relay.crawls(), [HOSTNAME, HOSTNAME]);
    // Plain http to a relay that is not loopback is refused.
    assert!(RelayList::new(&["http://bsky.network".into()]).is_err());
}

#[tokio::test]
async fn relay_drops_events_from_unnamed_host() {
    let w = World::new().await;
    let rt = w.runtime().await;
    let net = Arc::new(StaticNet(Mutex::new(BTreeMap::from([
        (HOSTNAME.to_string(), rt.url.clone()),
        ("other.test".to_string(), rt.url.clone()),
    ]))));
    let relay = MockRelay::start(net, w.plc.clone()).await;
    let relays = RelayList::new(std::slice::from_ref(&relay.url)).unwrap();
    // The DID document names `pds.test`; `other.test` serves the same runtime.
    for h in [HOSTNAME, "other.test"] {
        assert!(relays.request_crawl(h).await[0].1.is_ok());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let client = w.client(&rt);
    attach(
        &w.vault,
        &w.store,
        &client,
        &w.info(),
        DEVICE_ID,
        &*w.clock,
        LeaseConfig::default(),
        Some(serde_json::json!({"password_hash": support::cheap_hash(support::PASSWORD)})),
    )
    .await
    .unwrap();
    until("the relay saw both hosts", || {
        !relay.accepted().is_empty() && !relay.dropped().is_empty()
    })
    .await;
    assert!(relay
        .accepted()
        .iter()
        .all(|(h, _, did, _)| h == HOSTNAME && *did == w.did));
    assert!(relay.dropped().iter().all(|(h, _, _, _)| h == "other.test"));
}

// ---------------------------------------------------------------------------
// Mutant survivors (fd05e72): error handling the mocks can tell apart.
// ---------------------------------------------------------------------------

/// Deleting a key: a missing entity (a 404, or `NoSuchEntity` under any status) is
/// done; any other IAM error is not.
#[tokio::test]
async fn delete_key_only_tolerates_a_missing_entity() {
    let (m, t) = tigris().await;
    t.create_bucket("b1").await.unwrap();
    let k = t.scoped_key("rk-1", "b1").await.unwrap();
    m.fail_next("DeleteAccessKey", 500, "ServiceFailure");
    let e = t
        .delete_key(Some(&k.id), Some(&k.policy_arn))
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(500), "{e}");
    assert!(m.key(&k.id).is_some());
    // A 404 with another code, and NoSuchEntity under a 400, both count as gone.
    m.fail_next("DeleteAccessKey", 404, "Gone");
    t.delete_key(Some(&k.id), Some(&k.policy_arn))
        .await
        .unwrap();
    m.fail_next("DeleteAccessKey", 400, "NoSuchEntity");
    t.delete_key(Some(&k.id), None).await.unwrap();
    t.delete_key(Some(&k.id), None).await.unwrap();
    assert!(m.key(&k.id).is_none());
}

/// A bucket name someone else holds is an error; one already ours is done.
#[tokio::test]
async fn create_bucket_taken_by_another_is_an_error() {
    let (m, t) = tigris().await;
    m.fail_next("PUT /b1", 409, "BucketAlreadyExists");
    let e = t.create_bucket("b1").await.unwrap_err();
    assert_eq!(e.status(), Some(409), "{e}");
    t.create_bucket("b1").await.unwrap();
    t.create_bucket("b1").await.unwrap();
}

/// Emptying a bucket reads every page of its listing.
#[tokio::test]
async fn delete_bucket_reads_every_page() {
    let (m, t) = tigris().await;
    t.create_bucket("b1").await.unwrap();
    let b = m.bucket("b1").unwrap();
    for i in 0..5 {
        b.put_bytes(&format!("k{i}"), b"x".to_vec()).await.unwrap();
    }
    m.state.lock().unwrap().page_size = Some(2);
    t.delete_bucket("b1").await.unwrap();
    assert!(!t.bucket_exists("b1").await.unwrap());
    let lists = m
        .calls()
        .iter()
        .filter(|c| c.method == "GET" && c.query.contains("list-type=2"))
        .count();
    assert!(lists >= 3, "{lists} listing calls");
}

/// Tigris answers `BucketNotEmpty` just after the last object is deleted (B1, bug 5):
/// DeleteBucket is listed, emptied and sent again a bounded number of times before
/// that answer stands.
#[tokio::test]
async fn delete_bucket_retries_a_bucket_not_empty_just_emptied() {
    let (m, t) = tigris().await;
    let t = t.with_retry(Duration::from_millis(5));
    t.create_bucket("b1").await.unwrap();
    m.bucket("b1")
        .unwrap()
        .put_bytes("head.json", b"x".to_vec())
        .await
        .unwrap();
    m.state.lock().unwrap().lagging_deletes = 2;
    t.delete_bucket("b1").await.unwrap();
    assert!(!t.bucket_exists("b1").await.unwrap());
    let bucket_deletes = m
        .calls()
        .iter()
        .filter(|c| c.method == "DELETE" && c.path == "/b1")
        .count();
    assert_eq!(bucket_deletes, 3);

    // Bounded: one that never clears fails as before, after five tries.
    t.create_bucket("b2").await.unwrap();
    m.state.lock().unwrap().lagging_deletes = 100;
    let e = t.delete_bucket("b2").await.unwrap_err();
    assert_eq!(e.code(), Some("BucketNotEmpty"), "{e}");
    let tries = m
        .calls()
        .iter()
        .filter(|c| c.method == "DELETE" && c.path == "/b2")
        .count();
    assert_eq!(tries, 5);
}

/// A listing that says it is truncated but gives no token to go on is not followed
/// (round and round from its first page).
#[tokio::test]
async fn list_without_a_token_ends() {
    let (m, t) = tigris().await;
    t.create_bucket("b1").await.unwrap();
    let b = m.bucket("b1").unwrap();
    for i in 0..5 {
        b.put_bytes(&format!("k{i}"), b"x".to_vec()).await.unwrap();
    }
    {
        let mut st = m.state.lock().unwrap();
        st.page_size = Some(2);
        st.no_token = true;
    }
    let r = tokio::time::timeout(Duration::from_secs(10), t.delete_bucket("b1")).await;
    assert!(r.is_ok(), "the listing was followed with no token");
}

/// A Cloudflare answer is an error unless it is a 2xx *and* says `success`.
#[tokio::test]
async fn cloudflare_needs_status_and_success() {
    let (m, c) = cloudflare(&["example.com"]).await;
    m.fail_next("GET /zones", 200, false);
    let e = c.zone_for("pds.example.com").await.unwrap_err();
    assert_eq!(e.status(), Some(200), "{e}");
    m.fail_next("GET /zones", 500, true);
    let e = c.zone_for("pds.example.com").await.unwrap_err();
    assert_eq!(e.status(), Some(500), "{e}");
    assert!(c.zone_for("pds.example.com").await.is_ok());
}

/// A record already gone (a 404) is deleted; any other error is not.
#[tokio::test]
async fn cloudflare_delete_tolerates_only_a_404() {
    let (m, c) = cloudflare(&["example.com"]).await;
    let z = c.zone_for("pds.example.com").await.unwrap();
    let spec = RecordSpec {
        kind: RecordKind::Cname,
        name: "pds.example.com".into(),
        content: "pds-a.fly.dev".into(),
        ttl: 60,
    };
    c.upsert(&z, &spec).await.unwrap();
    m.fail_next("DELETE /zones/", 500, false);
    let e = c
        .delete(&z, "pds.example.com", RecordKind::Cname)
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(500), "{e}");
    m.fail_next("DELETE /zones/", 404, false);
    c.delete(&z, "pds.example.com", RecordKind::Cname)
        .await
        .unwrap();
}

/// The zone is found on any page of the account's zones.
#[tokio::test]
async fn zone_for_reads_every_page() {
    let names: Vec<String> = (0..120).map(|i| format!("z{i:03}.test")).collect();
    let mut zones: Vec<&str> = names.iter().map(String::as_str).collect();
    zones.push("example.com");
    let (m, c) = cloudflare(&zones).await;
    let z = c.zone_for("pds.example.com").await.unwrap();
    assert_eq!(z, m.zone_id("example.com"));
    let pages = m.calls().iter().filter(|c| c.path == "/zones").count();
    assert_eq!(pages, 3);
}

/// The real seam: `https://{hostname}`, and nothing that is not a hostname.
#[tokio::test]
async fn real_net_url_is_https_hostname() {
    use pdsswarm_device::provision::net::RealNet;
    use pdsswarm_device::provision::Net;
    assert_eq!(
        RealNet.url_for("pds.example.com").await.unwrap(),
        "https://pds.example.com"
    );
    for bad in ["", "a/b", "a:443", "u@h", "a b"] {
        assert!(RealNet.url_for(bad).await.is_err(), "{bad:?}");
    }
}

/// Mutants (B1 round 7): the waits between DeleteBucket tries double (here 50, 100,
/// 200 and 400 ms before the fifth), so Tigris gets longer each time to catch up.
#[tokio::test]
async fn delete_bucket_waits_longer_each_try() {
    let (m, t) = tigris().await;
    let t = t.with_retry(Duration::from_millis(50));
    t.create_bucket("b1").await.unwrap();
    m.state.lock().unwrap().lagging_deletes = 100;
    let started = std::time::Instant::now();
    assert!(t.delete_bucket("b1").await.is_err());
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(750), "{waited:?}");
}

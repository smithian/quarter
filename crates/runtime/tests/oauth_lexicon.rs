//! Permission-set resolution: DNS → DID → PDS → verified record proof, and its cache.

mod support;

use std::sync::Arc;

use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::identity::DidDocResolver;
use pdsswarm_runtime::oauth::lexicon::{authority_name, LexError, PermissionSets};
use pdsswarm_runtime::oauth::scopes::{Permissions, RepoAction, ScopeSet};
use pdsswarm_runtime::proxy::ProxyTargets;
use serde_json::{json, Value};
use support::oauth::MockLexiconAuthority;

const NOW: u64 = 1_700_000_000;
const DAY: u64 = 86_400;
const SET: &str = "com.example.authBasic";
const INCLUDE: &str = "include:com.example.authBasic?aud=did:web:api.example.com%23svc";

fn basic_set() -> Value {
    json!({
        "type": "permission-set",
        "title": "Basic example access",
        "detail": "Posts and reads",
        "title:lang": {"fr": "Accès de base"},
        "permissions": [
            {"type": "permission", "resource": "repo", "collection": ["com.example.post"],
             "action": ["create", "delete"]},
            {"type": "permission", "resource": "rpc", "inheritAud": true,
             "lxm": ["com.example.getFeed"]},
            // Dropped: outside the namespace, and an unknown action.
            {"type": "permission", "resource": "repo", "collection": ["org.other.post"]},
            {"type": "permission", "resource": "repo", "collection": ["com.example.like"],
             "action": ["create", "publish"]},
        ]
    })
}

async fn authority() -> MockLexiconAuthority {
    let a = MockLexiconAuthority::start().await;
    a.publish_set(SET, basic_set());
    a
}

async fn expand(sets: &PermissionSets, now: u64) -> Result<Vec<String>, LexError> {
    let scopes = ScopeSet::parse(&format!("atproto {INCLUDE}")).unwrap();
    Ok(sets
        .expand(&scopes, now)
        .await?
        .iter()
        .map(|p| p.to_scope_string())
        .collect())
}

const EXPANDED: [&str; 2] = [
    "repo:com.example.post?action=create&action=delete",
    "rpc:com.example.getFeed?aud=did:web:api.example.com%23svc",
];

#[test]
fn authority_name_is_the_reversed_group() {
    assert_eq!(
        authority_name("edu.university.dept.lab.blogging.getBlogPost").unwrap(),
        "_lexicon.blogging.lab.dept.university.edu"
    );
    assert_eq!(
        authority_name("app.toy.record").unwrap(),
        "_lexicon.toy.app"
    );
    assert_eq!(authority_name("not an nsid"), None);
}

#[tokio::test]
async fn resolves_and_verifies_a_set() {
    let a = authority().await;
    let sets = a.sets(Bucket::memory());
    assert_eq!(expand(&sets, NOW).await.unwrap(), EXPANDED);
    let set = sets.resolve(SET, NOW).await.unwrap();
    assert_eq!(set.title.as_deref(), Some("Basic example access"));
    assert_eq!(set.detail.as_deref(), Some("Posts and reads"));
    assert_eq!(set.title_lang["fr"], "Accès de base");
    // The expansion grants what it says.
    let scopes = ScopeSet::parse(&format!("atproto {INCLUDE}")).unwrap();
    let expanded = sets.expand(&scopes, NOW).await.unwrap();
    let p = Permissions::new(scopes, expanded);
    assert!(p.allows_repo("com.example.post", RepoAction::Create));
    assert!(!p.allows_repo("com.example.post", RepoAction::Update));
    assert!(!p.allows_repo("com.example.like", RepoAction::Create));
    assert!(!p.allows_repo("org.other.post", RepoAction::Create));
}

#[tokio::test]
async fn resolves_set_from_did_web_authority() {
    let a = MockLexiconAuthority::start_web().await;
    a.publish_set(SET, basic_set());
    assert!(a.did.starts_with("did:web:localhost%3A"));
    let sets = a.sets(Bucket::memory());
    assert_eq!(expand(&sets, NOW).await.unwrap(), EXPANDED);
}

#[tokio::test]
async fn tampered_record_is_rejected() {
    let a = authority().await;
    a.tamper_records(true);
    let e = a
        .sets(Bucket::memory())
        .resolve(SET, NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, LexError::Proof(_)), "{e:?}");
}

#[tokio::test]
async fn wrong_signing_key_is_rejected() {
    let a = authority().await;
    a.rotate_signing_key_secretly();
    let e = a
        .sets(Bucket::memory())
        .resolve(SET, NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, LexError::Proof(_)), "{e:?}");
}

#[tokio::test]
async fn no_dns_recursion() {
    let a = MockLexiconAuthority::start().await;
    // The set's group is `example.com`'s child `auth.example.com`, but only the parent
    // has a TXT record.
    let nsid = "com.example.auth.basic";
    a.publish_record(
        nsid,
        json!({"$type": "com.atproto.lexicon.schema", "lexicon": 1, "id": nsid,
               "defs": {"main": basic_set()}}),
    );
    a.link("_lexicon.example.com");
    let e = a
        .sets(Bucket::memory())
        .resolve(nsid, NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, LexError::NoAuthority(_)), "{e:?}");
    // Two `did=` records are no answer either.
    a.txt.set(
        "_lexicon.auth.example.com",
        &[
            "did=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
            &format!("did={}", a.did),
        ],
    );
    let e = a
        .sets(Bucket::memory())
        .resolve(nsid, NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, LexError::NoAuthority(_)), "{e:?}");
    // Other TXT records are ignored.
    a.txt.set(
        "_lexicon.auth.example.com",
        &["v=spf1 -all", &format!("did={}", a.did)],
    );
    assert!(a.sets(Bucket::memory()).resolve(nsid, NOW).await.is_ok());
}

#[tokio::test]
async fn stale_cache_used_when_resolution_fails() {
    let a = authority().await;
    let bucket = Bucket::memory();
    let sets = a.sets(bucket.clone());
    assert_eq!(expand(&sets, NOW).await.unwrap(), EXPANDED);
    a.set_up(false);
    // Fresh: no fetch at all. Stale: the fetch fails, the cache answers.
    assert_eq!(expand(&sets, NOW + DAY - 1).await.unwrap(), EXPANDED);
    assert_eq!(expand(&sets, NOW + 30 * DAY).await.unwrap(), EXPANDED);
    // Another process on the bucket has the cache too.
    let other = a.sets(bucket);
    assert_eq!(expand(&other, NOW + 30 * DAY).await.unwrap(), EXPANDED);
}

#[tokio::test]
async fn stale_cache_is_replaced_when_resolution_succeeds() {
    let a = authority().await;
    let sets = a.sets(Bucket::memory());
    expand(&sets, NOW).await.unwrap();
    let mut changed = basic_set();
    changed["permissions"] = json!([{"type": "permission", "resource": "repo",
        "collection": ["com.example.post"], "action": ["create"]}]);
    a.publish_set(SET, changed);
    assert_eq!(expand(&sets, NOW + DAY - 1).await.unwrap(), EXPANDED);
    assert_eq!(
        expand(&sets, NOW + DAY).await.unwrap(),
        ["repo:com.example.post?action=create"]
    );
}

#[tokio::test]
async fn expired_cache_fails_new_session() {
    let a = authority().await;
    let sets = a.sets(Bucket::memory());
    expand(&sets, NOW).await.unwrap();
    a.set_up(false);
    assert!(expand(&sets, NOW + 90 * DAY - 1).await.is_ok());
    let e = expand(&sets, NOW + 90 * DAY).await.unwrap_err();
    assert!(matches!(e, LexError::Fetch(_)), "{e:?}");
}

#[tokio::test]
async fn id_mismatch_rejected() {
    let a = MockLexiconAuthority::start().await;
    a.publish_record(
        SET,
        json!({"$type": "com.atproto.lexicon.schema", "lexicon": 1,
               "id": "com.example.authOther", "defs": {"main": basic_set()}}),
    );
    a.link("_lexicon.example.com");
    let e = a
        .sets(Bucket::memory())
        .resolve(SET, NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, LexError::Invalid(_)), "{e:?}");
}

#[tokio::test]
async fn non_permission_set_rejected() {
    let a = MockLexiconAuthority::start().await;
    a.publish_set(SET, json!({"type": "query", "permissions": []}));
    let e = a
        .sets(Bucket::memory())
        .resolve(SET, NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, LexError::Invalid(_)), "{e:?}");
    // An absent record is not a set.
    let e = a
        .sets(Bucket::memory())
        .resolve("com.example.absent", NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, LexError::Proof(_)), "{e:?}");
}

#[tokio::test]
async fn failures_are_cached_for_5_minutes() {
    // S2: a failed resolution is not retried for 5 min.
    let a = MockLexiconAuthority::start().await;
    let sets = a.sets(Bucket::memory());
    let e = expand(&sets, NOW).await.unwrap_err();
    a.publish_set(SET, basic_set());
    let again = expand(&sets, NOW + 299).await.unwrap_err();
    assert_eq!(format!("{e:?}"), format!("{again:?}"));
    assert_eq!(expand(&sets, NOW + 300).await.unwrap(), EXPANDED);
}

#[tokio::test]
async fn memory_caches_are_capped_at_256() {
    let a = MockLexiconAuthority::start().await;
    let sets = a.sets(Bucket::memory());
    for i in 0..260 {
        let nsid = format!("com.example.set{i}");
        a.publish_set(&nsid, basic_set());
        sets.resolve(&nsid, NOW + i).await.unwrap();
        assert!(sets
            .resolve(&format!("com.example.gone{i}"), NOW + i)
            .await
            .is_err());
    }
    let (ok, failed) = sets.cache_sizes();
    assert_eq!((ok, failed), (256, 256));
    // The newest entries stay.
    a.set_up(false);
    assert!(sets.resolve("com.example.set259", NOW + 300).await.is_ok());
}

#[tokio::test]
async fn authority_txt_must_name_an_atproto_did() {
    let a = authority().await;
    a.txt.set("_lexicon.example.com", &["did=did:example:abc"]);
    let e = a
        .sets(Bucket::memory())
        .resolve(SET, NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, LexError::NoAuthority(_)), "{e:?}");
}

#[tokio::test]
async fn sets_are_cached_in_the_bucket_under_their_nsid() {
    let a = authority().await;
    let bucket = Bucket::memory();
    a.sets(bucket.clone()).resolve(SET, NOW).await.unwrap();
    let keys = bucket.list_keys("oauth/lexicons/").await.unwrap();
    assert_eq!(keys, [format!("oauth/lexicons/{SET}.json")]);
}

#[tokio::test]
async fn http_pds_endpoints_need_allow_http() {
    let a = authority().await;
    let dids = DidDocResolver::new(a.plc.clone(), ProxyTargets::Any).allow_http();
    let sets = PermissionSets::new(
        a.txt.clone(),
        Arc::new(dids),
        Bucket::memory(),
        ProxyTargets::Any,
    );
    let e = sets.resolve(SET, NOW).await.unwrap_err();
    assert!(
        matches!(&e, LexError::Did(m) if m.contains("unusable PDS endpoint")),
        "{e:?}"
    );
}

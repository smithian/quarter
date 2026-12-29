//! The permission grammar against vectors ported from `@atproto/oauth-scopes`
//! (`tests/fixtures/oauth-scopes/`, each file naming its source and commit), plus the
//! plan's own cases.

use std::path::PathBuf;

use pdsswarm_runtime::oauth::scopes::{
    is_accept, is_atproto_did, is_atproto_scope, is_did_ref, is_mime, is_parent_authority,
    is_scope_for, matches_accept, normalize, scope_syntax, AccountAction, AccountAttr,
    IdentityAttr, Permission, Permissions, RepoAction, ScopeError, ScopeSet,
};
use serde_json::{json, Value};

const COMMIT: &str = "c359beb45a1565b88ccae524c5ba6215e45d2bff";

fn fixtures() -> Vec<(String, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/oauth-scopes");
    let mut out: Vec<(String, Value)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|p| {
            let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            assert!(v["source"]
                .as_str()
                .is_some_and(|s| s.ends_with(".test.ts")));
            assert_eq!(v["commit"], COMMIT, "{}", p.display());
            (p.file_name().unwrap().to_string_lossy().into_owned(), v)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(!out.is_empty());
    out
}

/// Every entry under `key` across the fixtures, with its file name.
fn entries(key: &str) -> Vec<(String, Value)> {
    fixtures()
        .into_iter()
        .flat_map(|(f, v)| {
            v[key]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(move |e| (f.clone(), e))
        })
        .collect()
}

fn resource_of(p: &Permission) -> &'static str {
    match p {
        Permission::Repo { .. } => "repo",
        Permission::Rpc { .. } => "rpc",
        Permission::Blob { .. } => "blob",
        Permission::Account { .. } => "account",
        Permission::Identity { .. } => "identity",
        Permission::Space { .. } => "space",
        Permission::Include { .. } => "include",
    }
}

/// The permission `input` parses to, if it is one of `resource`.
fn parse_as(resource: &str, input: &str) -> Option<Permission> {
    Permission::parse(input).filter(|p| resource_of(p) == resource)
}

#[test]
fn parses_reference_vectors() {
    let all = entries("parse");
    assert!(all.len() > 50, "only {} parse vectors", all.len());
    for (f, e) in all {
        let resource = e["resource"].as_str().unwrap();
        let input = e["input"].as_str().unwrap();
        let got = parse_as(resource, input);
        assert_eq!(
            got.is_some(),
            e["valid"].as_bool().unwrap(),
            "{f}: {input:?} → {got:?}"
        );
        let (Some(p), Some(fields)) = (got, e["fields"].as_object()) else {
            continue;
        };
        let v = serde_json::to_value(&p).unwrap();
        for (k, want) in fields {
            assert_eq!(&v[k], want, "{f}: {input:?} field {k} in {v}");
        }
    }
}

#[test]
fn canonical_strings_match_reference() {
    let mut n = 0;
    for (f, e) in entries("parse") {
        let Some(want) = e["canonical"].as_str() else {
            continue;
        };
        let input = e["input"].as_str().unwrap();
        let p = parse_as(e["resource"].as_str().unwrap(), input).unwrap();
        assert_eq!(p.to_scope_string(), want, "{f}: {input:?}");
        n += 1;
    }
    for (f, e) in entries("format") {
        let mut v = e["fields"].clone();
        v["resource"] = e["resource"].clone();
        let p = permission_from_fields(&v);
        assert_eq!(
            p.to_scope_string(),
            e["canonical"].as_str().unwrap(),
            "{f}: {v}"
        );
        n += 1;
    }
    for (f, e) in entries("normalize") {
        let input = e["input"].as_str().unwrap();
        assert_eq!(
            normalize(input),
            e["expected"].as_str().unwrap(),
            "{f}: {input:?}"
        );
        n += 1;
    }
    for (f, e) in entries("is_scope") {
        let input = e["input"].as_str().unwrap();
        assert_eq!(
            is_atproto_scope(input),
            e["expected"].as_bool().unwrap(),
            "{f}: {input:?}"
        );
        n += 1;
    }
    assert!(n > 20, "only {n} canonicalisation vectors");
}

fn strs(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().map(|x| x.as_str().unwrap().to_string()).collect(),
        Value::String(s) => vec![s.clone()],
        other => panic!("not a string list: {other}"),
    }
}

fn kw<T>(v: &Value, parse: fn(&str) -> Option<T>) -> Vec<T> {
    strs(v).iter().map(|s| parse(s).unwrap()).collect()
}

/// A permission built from reference field values (the `format` vectors construct
/// instances directly).
fn permission_from_fields(v: &Value) -> Permission {
    let opt = |k: &str| (!v[k].is_null()).then(|| v[k].clone());
    match v["resource"].as_str().unwrap() {
        "repo" => Permission::Repo {
            collection: strs(&v["collection"]),
            action: opt("action").map_or(RepoAction::ALL.to_vec(), |a| kw(&a, RepoAction::parse)),
        },
        "rpc" => Permission::Rpc {
            lxm: strs(&v["lxm"]),
            aud: v["aud"].as_str().unwrap().into(),
        },
        "blob" => Permission::Blob {
            accept: strs(&v["accept"]),
        },
        "account" => Permission::Account {
            attr: AccountAttr::parse(v["attr"].as_str().unwrap()).unwrap(),
            action: opt("action")
                .map_or(vec![AccountAction::Read], |a| kw(&a, AccountAction::parse)),
        },
        "identity" => Permission::Identity {
            attr: IdentityAttr::parse(v["attr"].as_str().unwrap()).unwrap(),
        },
        "include" => Permission::Include {
            nsid: v["nsid"].as_str().unwrap().into(),
            aud: v["aud"].as_str().map(str::to_string),
        },
        "space" => {
            use pdsswarm_runtime::oauth::scopes::{SpaceAction, SpaceManage};
            Permission::Space {
                space_type: v["spaceType"].as_str().unwrap().into(),
                authority: v["authority"].as_str().unwrap_or("self").into(),
                skey: v["skey"].as_str().unwrap_or("*").into(),
                collection: opt("collection").map(|c| strs(&c)),
                action: opt("action").map_or(
                    vec![
                        SpaceAction::Read,
                        SpaceAction::Create,
                        SpaceAction::Update,
                        SpaceAction::Delete,
                    ],
                    |a| kw(&a, SpaceAction::parse),
                ),
                manage: opt("manage").map(|m| kw(&m, SpaceManage::parse)),
            }
        }
        r => panic!("unknown resource {r}"),
    }
}

/// Whether `perms` allow `m` for `resource`; `None` for a space check (the runtime has
/// no space endpoints, so `Permissions` has no space check).
fn allows(perms: &Permissions, resource: &str, m: &Value) -> Option<bool> {
    let s = |k: &str| m[k].as_str().unwrap();
    Some(match resource {
        "repo" => perms.allows_repo(s("collection"), RepoAction::parse(s("action")).unwrap()),
        "rpc" => perms.allows_rpc(s("aud"), s("lxm")),
        "blob" => perms.allows_blob(s("mime")),
        "account" => perms.allows_account(
            AccountAttr::parse(s("attr")).unwrap(),
            AccountAction::parse(s("action")).unwrap(),
        ),
        "identity" => perms.allows_identity(IdentityAttr::parse(s("attr")).unwrap()),
        "space" => return None,
        r => panic!("unknown resource {r}"),
    })
}

/// The scope an `assert_*` reports for `m`, from empty permissions.
fn needed(resource: &str, m: &Value) -> String {
    let none = Permissions::from_scope("");
    let s = |k: &str| m[k].as_str().unwrap();
    let r = match resource {
        "repo" => none.assert_repo(s("collection"), RepoAction::parse(s("action")).unwrap()),
        "rpc" => none.assert_rpc(s("aud"), s("lxm")),
        "blob" => none.assert_blob(s("mime")),
        "account" => none.assert_account(
            AccountAttr::parse(s("attr")).unwrap(),
            AccountAction::parse(s("action")).unwrap(),
        ),
        "identity" => none.assert_identity(IdentityAttr::parse(s("attr")).unwrap()),
        r => panic!("unknown resource {r}"),
    };
    r.unwrap_err().scope
}

#[test]
fn allows_matches_reference() {
    let mut n = 0;
    for (f, e) in entries("allows") {
        let scopes: Vec<&str> = e["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        // `Permissions` has the transition semantics only: a plain-`ScopePermissions`
        // vector holding a transition scope expects them off.
        if e["class"] != "ScopePermissionsTransition"
            && scopes.iter().any(|s| s.starts_with("transition:"))
        {
            continue;
        }
        let perms = Permissions::new(ScopeSet::from_values(scopes.iter().copied()), vec![]);
        let resource = e["resource"].as_str().unwrap();
        let Some(got) = allows(&perms, resource, &e["match"]) else {
            continue;
        };
        assert_eq!(
            got,
            e["expected"].as_bool().unwrap(),
            "{f}: {scopes:?} {}",
            e["match"]
        );
        n += 1;
    }
    for (f, e) in entries("needed") {
        let resource = e["resource"].as_str().unwrap();
        if resource == "space" {
            continue;
        }
        assert_eq!(
            needed(resource, &e["match"]),
            e["scope"].as_str().unwrap(),
            "{f}: {e}"
        );
        n += 1;
    }
    for (f, e) in entries("accept") {
        let (a, m) = (e["accept"].as_str().unwrap(), e["mime"].as_str().unwrap());
        assert_eq!(
            matches_accept(a, m),
            e["expected"].as_bool().unwrap(),
            "{f}: {a} {m}"
        );
        n += 1;
    }
    for (f, e) in entries("is_accept") {
        let i = e["input"].as_str().unwrap();
        assert_eq!(is_accept(i), e["expected"].as_bool().unwrap(), "{f}: {i:?}");
        n += 1;
    }
    for (f, e) in entries("accept_any") {
        let m = e["mime"].as_str().unwrap();
        let got = strs(&e["accepts"]).iter().any(|a| matches_accept(a, m));
        assert_eq!(got, e["expected"].as_bool().unwrap(), "{f}: {e}");
        n += 1;
    }
    for (f, e) in entries("is_mime") {
        let i = e["input"].as_str().unwrap();
        assert_eq!(is_mime(i), e["expected"].as_bool().unwrap(), "{f}: {i:?}");
        n += 1;
    }
    assert!(n > 50, "only {n} allow vectors");
}

#[test]
fn permission_sets_match_reference() {
    let all = entries("include");
    assert!(!all.is_empty());
    for (f, e) in all {
        let scope = e["scope"].as_str().unwrap();
        let Some(Permission::Include { nsid, aud }) = Permission::parse(scope) else {
            panic!("{f}: {scope} is not an include");
        };
        let got: Vec<String> = e["set"]["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| Permission::from_set_json(p, &nsid, aud.as_deref()))
            .map(|p| p.to_scope_string())
            .collect();
        assert_eq!(got, strs(&e["expected"]), "{f}: {scope} {}", e["set"]);
    }
    for (f, e) in entries("authority") {
        let (n, o) = (e["nsid"].as_str().unwrap(), e["other"].as_str().unwrap());
        assert_eq!(
            is_parent_authority(n, o),
            e["expected"].as_bool().unwrap(),
            "{f}: {n} {o}"
        );
    }
}

#[test]
fn scope_syntax_matches_reference() {
    let all = entries("syntax");
    assert!(!all.is_empty());
    for (f, e) in all {
        let input = e["input"].as_str().unwrap();
        let s = scope_syntax(input).unwrap();
        if let Some(p) = e.get("prefix") {
            assert_eq!(s.prefix, p.as_str().unwrap(), "{f}: {input:?}");
        }
        if let Some(p) = e.get("positional") {
            assert_eq!(s.positional.as_deref(), p.as_str(), "{f}: {input:?}");
        }
        if let Some(params) = e["params"].as_object() {
            for (k, want) in params {
                let got = s
                    .params
                    .iter()
                    .find(|(name, _)| name == k)
                    .map(|(_, v)| v.clone());
                assert_eq!(got, Some(strs(want)), "{f}: {input:?} param {k}");
            }
        }
    }
    for (f, e) in entries("is_scope_string_for") {
        let (i, p) = (e["input"].as_str().unwrap(), e["prefix"].as_str().unwrap());
        assert_eq!(
            is_scope_for(i, p),
            e["expected"].as_bool().unwrap(),
            "{f}: {i} {p}"
        );
    }
}

// ---- The plan's cases ----

#[test]
fn transition_generic_excludes_chat_and_account() {
    let p = Permissions::from_scope("atproto transition:generic");
    assert!(p.allows_repo("app.bsky.feed.post", RepoAction::Create));
    assert!(p.allows_repo("com.example.anything", RepoAction::Delete));
    assert!(p.allows_blob("image/png"));
    assert!(p.allows_blob("video/mp4"));
    let appview = "did:web:api.bsky.app#bsky_appview";
    assert!(p.allows_rpc(appview, "app.bsky.feed.getTimeline"));
    assert!(!p.allows_rpc("did:web:api.bsky.chat#bsky_chat", "chat.bsky.convo.getLog"));
    assert!(!p.allows_account(AccountAttr::Email, AccountAction::Read));
    assert!(!p.allows_identity(IdentityAttr::Handle));
    assert_eq!(
        p.assert_rpc("did:web:api.bsky.chat#bsky_chat", "chat.bsky.convo.getLog")
            .unwrap_err()
            .to_string(),
        "Missing required scope \"rpc:chat.bsky.convo.getLog?aud=did:web:api.bsky.chat%23bsky_chat\""
    );
    let chat = Permissions::from_scope("atproto transition:chat.bsky");
    assert!(chat.allows_rpc("did:web:api.bsky.chat#bsky_chat", "chat.bsky.convo.getLog"));
    assert!(!chat.allows_rpc(appview, "app.bsky.feed.getTimeline"));
    let email = Permissions::from_scope("atproto transition:email");
    assert!(email.allows_account(AccountAttr::Email, AccountAction::Read));
    assert!(!email.allows_account(AccountAttr::Email, AccountAction::Manage));
}

#[test]
fn method_less_chat_token_needs_chat_scope() {
    // Spec, "Service auth is tighter than the reference PDS": a token with no `lxm`
    // for the chat audience needs `transition:chat.bsky` or an `rpc:*` grant on it.
    for aud in ["did:web:api.bsky.chat", "did:web:api.bsky.chat#bsky_chat"] {
        let generic = Permissions::from_scope("atproto transition:generic");
        assert!(!generic.allows_rpc(aud, "*"), "{aud}");
        let chat = Permissions::from_scope("atproto transition:chat.bsky");
        assert!(chat.allows_rpc(aud, "*"), "{aud}");
        assert!(Permissions::full().allows_rpc(aud, "*"), "{aud}");
    }
    // An `rpc` grant names a service reference (`did#id`).
    let rpc = Permissions::from_scope("atproto rpc:*?aud=did:web:api.bsky.chat%23bsky_chat");
    assert!(rpc.allows_rpc("did:web:api.bsky.chat#bsky_chat", "*"));
    let generic = Permissions::from_scope("atproto transition:generic");
    assert!(generic.allows_rpc("did:web:api.bsky.app#bsky_appview", "*"));
    // Only the chat service DID itself, not a look-alike.
    assert!(generic.allows_rpc("did:web:api.bsky.chat.example", "*"));
    let chat = Permissions::from_scope("atproto transition:chat.bsky");
    assert!(!chat.allows_rpc("did:web:api.bsky.app#bsky_appview", "*"));
}

#[test]
fn chat_is_recognised_in_any_spelling() {
    // A5-R1: another spelling of the chat host, or a chat NSID in another case, is
    // still chat, so `transition:generic` alone never reaches it.
    let generic = Permissions::from_scope("atproto transition:generic");
    let chat = Permissions::from_scope("atproto transition:chat.bsky");
    for aud in [
        "did:web:API.BSKY.CHAT",
        "did:web:Api.Bsky.Chat#bsky_chat",
        "did:web:api.bsky.chat%3A443",
        "did:web:api.bsky.chat%3a443#bsky_chat",
        "did:web:api.bsky.chat.",
        "did:web:api.bsky.chat.%3A443",
    ] {
        assert!(!generic.allows_rpc(aud, "*"), "{aud}");
        assert!(chat.allows_rpc(aud, "*"), "{aud}");
    }
    // Not chat: another plain host, a punycode one, a port, another method.
    for aud in [
        "did:web:api.bsky.app",
        "did:web:xn--bcher-kva.example",
        "did:web:example.com%3A8443",
        "did:plc:abc",
    ] {
        assert!(generic.allows_rpc(aud, "*"), "{aud}");
    }
    for lxm in ["Chat.Bsky.convo.listConvos", "CHAT.BSKY.convo.listConvos"] {
        let aud = "did:web:api.bsky.chat#bsky_chat";
        assert!(!generic.allows_rpc(aud, lxm), "{lxm}");
        assert!(chat.allows_rpc(aud, lxm), "{lxm}");
    }
}

#[test]
fn a_did_web_audience_that_is_not_a_plain_host_is_refused() {
    // A5-R8/R9: only `[A-Za-z0-9.-]+` with an optional `%3A` port is a did:web host;
    // anything else is refused to every scope, not classified.
    let grants = [
        Permissions::from_scope("atproto transition:generic"),
        Permissions::from_scope("atproto transition:chat.bsky"),
        Permissions::from_scope("atproto rpc:app.bsky.feed.getTimeline?aud=*"),
        Permissions::full(),
    ];
    for aud in [
        "did:web:api.bsky.ch%61t",
        "did:web:api%2ebsky%2echat",
        "did:web:api.bsky.chat%2e",
        "did:web:api.bsky.chat%zz",
        "did:web:api.bsky.chat%",
        "did:web:api.bsky.app%zz",
        "did:web:api%ef%bc%8ebsky.chat",
        "did:web:api%e3%80%82bsky.chat",
        "did:web:%ef%bd%81pi.bsky.chat",
        "did:web:api.bsky.chat%09",
        "did:web:api.bsky.ch%0aat",
        "did:web:api.bsky.chat%0d",
        "did:web:api.bsky.chat%00",
        "did:web:api.bsky.chat%23x",
        "did:web:api.bsky.chat%2fx",
        "did:web:api.bsky.chat%3fx",
        "did:web:api.bsky.chat%c0%ae",
        "did:web:api.bsky.chat%ff",
        "did:web:\u{430}pi.bsky.chat",
        "did:web:example.com%3A",
        "did:web:example.com%3Ax",
        "did:web:",
        "did:web:api.bsky.chat:path",
    ] {
        for (i, p) in grants.iter().enumerate() {
            assert!(!p.allows_rpc(aud, "*"), "{aud} grant {i}");
            assert!(
                !p.allows_rpc(aud, "app.bsky.feed.getTimeline"),
                "{aud} grant {i}"
            );
        }
    }
}

#[test]
fn every_blob_needs_star_star() {
    assert!(!Permissions::from_scope("atproto blob:image/*").allows_every_blob());
    assert!(!Permissions::from_scope("atproto blob:image/* blob:video/*").allows_every_blob());
    assert!(Permissions::from_scope("atproto blob:*/*").allows_every_blob());
    assert!(Permissions::from_scope("atproto transition:generic").allows_every_blob());
    assert!(Permissions::full().allows_every_blob());
    assert_eq!(
        Permissions::from_scope("atproto blob:image/*")
            .assert_every_blob()
            .unwrap_err()
            .to_string(),
        "Missing required scope \"blob:*/*\""
    );
}

#[test]
fn full_permissions_allow_everything() {
    let p = Permissions::full();
    assert!(p.allows_rpc("did:web:api.bsky.chat#bsky_chat", "chat.bsky.convo.getLog"));
    assert!(p.allows_account(AccountAttr::Email, AccountAction::Manage));
    assert!(p.allows_identity(IdentityAttr::Handle));
    assert!(p.allows_repo("com.example.post", RepoAction::Delete));
    assert!(p.allows_blob("image/png"));
    let none = Permissions::from_scope("atproto");
    assert!(!none.allows_repo("com.example.post", RepoAction::Create));
    assert!(!none.allows_blob("image/png"));
    assert!(!none.allows_rpc("did:web:x.test#svc", "com.example.get"));
}

fn set_entry(v: Value) -> Option<Permission> {
    Permission::from_set_json(
        &v,
        "com.example.authFull",
        Some("did:web:api.example.com#svc"),
    )
}

#[test]
fn set_permission_outside_namespace_is_dropped() {
    let e = set_entry(
        json!({"type": "permission", "resource": "repo", "collection": ["org.other.post"]}),
    );
    assert_eq!(e, None);
    let e = set_entry(json!({"type": "permission", "resource": "repo",
        "collection": ["com.example.post", "org.other.post"]}));
    assert_eq!(e, None);
    let e = set_entry(json!({"type": "permission", "resource": "rpc", "aud": "*",
        "lxm": ["org.other.get"]}));
    assert_eq!(e, None);
    // The sibling of the set's group is outside it too.
    let e = Permission::from_set_json(
        &json!({"type": "permission", "resource": "repo", "collection": ["com.example.bar.post"]}),
        "com.example.foo.auth",
        None,
    );
    assert_eq!(e, None);
    let e = set_entry(
        json!({"type": "permission", "resource": "repo", "collection": ["com.example.post"]}),
    );
    assert_eq!(e.unwrap().to_scope_string(), "repo:com.example.post");
}

#[test]
fn set_permission_with_unknown_param_is_dropped() {
    let base =
        json!({"type": "permission", "resource": "repo", "collection": ["com.example.post"]});
    let mut bad_action = base.clone();
    bad_action["action"] = json!(["create", "publish"]);
    assert_eq!(set_entry(bad_action), None);
    let mut unknown = base.clone();
    unknown["unlessQuoted"] = json!(true);
    assert_eq!(set_entry(unknown), None);
    let mut scalar = base.clone();
    scalar["collection"] = json!("com.example.post");
    assert_eq!(set_entry(scalar), None);
    // Unknown resources and resources sets may not carry.
    for r in ["blob", "account", "identity", "include", "chat"] {
        assert_eq!(
            set_entry(json!({"type": "permission", "resource": r, "attr": "email"})),
            None
        );
    }
    assert!(set_entry(base).is_some());
}

#[test]
fn set_rejects_wildcards() {
    assert_eq!(
        set_entry(json!({"type": "permission", "resource": "repo", "collection": ["*"]})),
        None
    );
    assert_eq!(
        set_entry(json!({"type": "permission", "resource": "rpc", "aud": "*", "lxm": ["*"]})),
        None
    );
    assert_eq!(
        set_entry(
            json!({"type": "permission", "resource": "rpc", "inheritAud": true, "lxm": ["*"]})
        ),
        None
    );
    // A wildcard audience is allowed.
    assert_eq!(
        set_entry(
            json!({"type": "permission", "resource": "rpc", "aud": "*", "lxm": ["com.example.get"]})
        )
        .unwrap()
        .to_scope_string(),
        "rpc:com.example.get?aud=*"
    );
}

#[test]
fn inherit_aud_with_explicit_aud_is_dropped() {
    let both = json!({"type": "permission", "resource": "rpc", "inheritAud": true,
        "aud": "*", "lxm": ["com.example.get"]});
    assert_eq!(set_entry(both), None);
    let specific = json!({"type": "permission", "resource": "rpc",
        "aud": "did:web:other.example.com#svc", "lxm": ["com.example.get"]});
    assert_eq!(set_entry(specific), None);
    let inherit = json!({"type": "permission", "resource": "rpc", "inheritAud": true,
        "lxm": ["com.example.get"]});
    assert_eq!(
        set_entry(inherit.clone()).unwrap().to_scope_string(),
        "rpc:com.example.get?aud=did:web:api.example.com%23svc"
    );
    // Nothing to inherit from: dropped.
    assert_eq!(
        Permission::from_set_json(&inherit, "com.example.authFull", None),
        None
    );
}

#[test]
fn space_scope_parses_but_allows_nothing() {
    let p = Permission::parse("space:com.example.forum?authority=*&manage=update").unwrap();
    assert_eq!(
        p.to_scope_string(),
        "space:com.example.forum?authority=*&manage=update"
    );
    let scopes = Permissions::from_scope("atproto space:* space:com.example.forum?collection=*");
    assert_eq!(scopes.granted.len(), 2);
    assert!(!scopes.allows_repo("com.example.forum", RepoAction::Create));
    assert!(!scopes.allows_blob("image/png"));
    assert!(!scopes.allows_rpc("did:web:x.test#svc", "com.example.forum.get"));
    assert!(!scopes.allows_account(AccountAttr::Repo, AccountAction::Read));
    assert!(!scopes.allows_identity(IdentityAttr::All));
}

#[test]
fn scope_set_requires_atproto_and_drops_unknown_values() {
    assert_eq!(
        ScopeSet::parse("transition:generic"),
        Err(ScopeError::MissingAtproto)
    );
    assert_eq!(ScopeSet::parse("atproto québec"), Err(ScopeError::Syntax));
    let s = ScopeSet::parse("atproto  repo:com.example.post unknown:thing profile").unwrap();
    assert_eq!(s.to_string(), "atproto repo:com.example.post");
    let client = ScopeSet::parse("atproto repo:com.example.post transition:generic").unwrap();
    assert!(s.is_subset_of(&client));
    assert!(!client.is_subset_of(&s));
}

#[test]
fn scope_strings_are_printable_ascii() {
    assert!(Permission::parse("repo:com.example.post").is_some());
    assert!(Permission::parse("repo:com.example.post\t").is_none());
    assert!(Permission::parse("account:email?action=réad").is_none());
    assert!(Permission::parse("").is_none());
    assert!(Permission::parse("atproto").is_none());
    // A positional parameter repeated as a key is invalid.
    assert!(Permission::parse("repo:com.example.a?collection=com.example.b").is_none());
    // Percent-decoded.
    assert_eq!(
        Permission::parse("rpc:com.example.get?aud=did:web:x.example.com%23svc").unwrap(),
        Permission::Rpc {
            lxm: vec!["com.example.get".into()],
            aud: "did:web:x.example.com#svc".into()
        }
    );
    assert!(Permission::parse("repo:com.example.%ZZ").is_none());
}

#[test]
fn atproto_dids_are_plc_or_hostname_web() {
    let plc = format!("did:plc:{}", "a".repeat(24));
    assert!(is_atproto_did(&plc));
    assert!(is_atproto_did("did:web:ex-ample.com"));
    assert!(is_atproto_did("did:web:localhost%3A8080"));
    let long_label = format!("did:web:{}.com", "a".repeat(64));
    let long_host = format!("did:web:{}", vec!["a".repeat(63); 4].join("."));
    assert_eq!(long_host.len() - "did:web:".len(), 255);
    for bad in [
        format!("did:plc:{}", "a".repeat(23)),
        format!("did:plc:{}", "A".repeat(24)),
        "did:web:localhost%3A".into(),
        "did:web:localhost%3Aab".into(),
        "did:web:example.com%3A8080".into(),
        long_label,
        long_host,
        "did:web:exa_mple.com".into(),
        "did:web:-abc.com".into(),
        "did:web:abc-.com".into(),
        "did:key:z6Mk".into(),
    ] {
        assert!(!is_atproto_did(&bad), "{bad}");
    }
    assert!(is_did_ref("did:web:a.com#ab"));
    assert!(!is_did_ref("did:web:a.com#ab#c"));
    assert!(!is_did_ref("did:web:a.com#"));
}

#[test]
fn space_authority_must_be_a_did() {
    let ok = |a: &str| Permission::parse(&format!("space:com.example.space?authority={a}"));
    assert!(ok("did:web:abc").is_some());
    assert!(ok("did:example:a.b_c-d:e").is_some());
    let long = format!("did:web:{}", "a".repeat(2041));
    assert_eq!(long.len(), 2049);
    for bad in [
        long.as_str(),
        "did:WEB:abc",
        "did::abc",
        "did:web:",
        "did:web:a$b",
        "did:web:abc:",
        "did:web:abc%",
    ] {
        assert!(ok(bad).is_none(), "{bad}");
    }
}

#[test]
fn single_valued_parameters_are_given_once() {
    // A repeated `aud`, and an `attr` both positional and named.
    assert!(Permission::parse("rpc:com.example.foo?aud=*").is_some());
    assert!(Permission::parse("rpc:com.example.foo?aud=*&aud=*").is_none());
    assert!(Permission::parse("account:email").is_some());
    assert!(Permission::parse("account:email?attr=email").is_none());
}

#[test]
fn escapes_decode_from_the_first_byte() {
    let p = Permission::parse("repo:%63om.example.post").unwrap();
    assert_eq!(p.to_scope_string(), "repo:com.example.post");
    // A query with nothing after the `?`, and one with no prefix at all.
    let s = scope_syntax("?a=b").unwrap();
    assert_eq!(s.prefix, "");
    assert_eq!(s.params, vec![("a".to_string(), vec!["b".to_string()])]);
}

#[test]
fn canonical_strings_keep_the_allowed_characters_plain() {
    // Reference `normalizeURIComponent`: `:`, `/`, `+`, `,`, `@` and `%` stay as they are.
    for (input, canonical) in [
        ("blob:application/atom+xml", "blob:application/atom+xml"),
        ("blob:a/b,c", "blob:a/b,c"),
        ("blob:a/b@c", "blob:a/b@c"),
        ("blob:a/b%25c", "blob:a/b%c"),
    ] {
        let p = Permission::parse(input).unwrap();
        assert_eq!(p.to_scope_string(), canonical);
        assert_eq!(p.to_string(), canonical);
    }
}

#[test]
fn non_ascii_never_parses_even_where_the_value_allows_it() {
    assert!(Permission::parse("blob:text/plain").is_some());
    assert!(Permission::parse("blob:text/pl\u{e9}in").is_none());
    assert!(Permission::parse("blob:text/pl\tin").is_none());
}

#[test]
fn accept_wildcards_need_the_slash() {
    assert!(matches_accept("text/*", "text/plain"));
    assert!(!matches_accept("text*", "text/plain"));
}

#[test]
fn parent_authority_needs_a_name_below_the_group() {
    assert!(is_parent_authority(
        "com.example.authBasic",
        "com.example.x"
    ));
    assert!(!is_parent_authority(
        "com.example.authBasic",
        "com.example."
    ));
}

#[test]
fn normalize_keeps_known_values_in_canonical_form() {
    assert_eq!(
        normalize("repo:com.example.post?action=create bogus atproto blob:image/*"),
        "atproto blob:image/* repo:com.example.post?action=create"
    );
}

#[test]
fn a_did_web_prefix_in_another_case_is_refused() {
    // Mutants at ade0132: `DID:WEB:` is not a did:web this runtime accepts, so it is
    // refused to every scope rather than treated as another method.
    let grants = [
        Permissions::from_scope("atproto transition:generic"),
        Permissions::from_scope("atproto transition:chat.bsky"),
        Permissions::from_scope("atproto rpc:app.bsky.feed.getTimeline?aud=*"),
        Permissions::full(),
    ];
    for aud in [
        "DID:WEB:api.bsky.chat",
        "Did:Web:api.bsky.chat#bsky_chat",
        "did:WEB:api.bsky.app",
    ] {
        for (i, p) in grants.iter().enumerate() {
            assert!(!p.allows_rpc(aud, "*"), "{aud} grant {i}");
            assert!(
                !p.allows_rpc(aud, "app.bsky.feed.getTimeline"),
                "{aud} grant {i}"
            );
        }
    }
}

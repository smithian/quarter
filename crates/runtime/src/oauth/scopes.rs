//! The atproto permission grammar (Permissions spec), and permission checks.
//!
//! Ported from `@atproto/oauth-scopes` at bluesky-social/atproto
//! `c359beb45a1565b88ccae524c5ba6215e45d2bff`: the scope-string and permission-set
//! syntaxes (`lib/parser.ts`, `lib/syntax-*.ts`), each resource's parameters and
//! canonical form (`scopes/*.ts`), and the `ScopePermissionsTransition` semantics.
//!
//! A parsed permission keeps its parameters as written; [`Permission::to_scope_string`]
//! applies the reference's normalisation (sorting, de-duplication, dropping defaults).

use std::collections::BTreeSet;
use std::fmt;

use pdsswarm_core::syntax::{is_valid_nsid, is_valid_record_key};
use serde::Serialize;
use serde_json::Value;

/// The scope every atproto OAuth request carries.
pub const ATPROTO: &str = "atproto";
pub const TRANSITION_GENERIC: &str = "transition:generic";
pub const TRANSITION_EMAIL: &str = "transition:email";
pub const TRANSITION_CHAT: &str = "transition:chat.bsky";

/// The scope values that are not permissions.
pub const STATIC_SCOPES: [&str; 4] = [
    ATPROTO,
    TRANSITION_EMAIL,
    TRANSITION_GENERIC,
    TRANSITION_CHAT,
];

const CHAT_NAMESPACE: &str = "chat.bsky.";
/// The Bluesky chat service. A token for it with no `lxm` is good for every chat
/// method, so it needs the chat scope, not `transition:generic` (spec, "Service auth
/// is tighter than the reference PDS", decided 2026-12-26).
pub const CHAT_SERVICE_DID: &str = "did:web:api.bsky.chat";

/// What a service-auth or proxy audience is, for the chat rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Audience {
    /// The chat service's host, in any case, with any port or trailing dot.
    Chat,
    Other,
    /// A did:web that is not a plain host ([`crate::proxy::did_web_host`]): refused
    /// to every scope rather than classified (A5-R8, A5-R9).
    Invalid,
}

fn audience(aud: &str) -> Audience {
    let did = aud.split('#').next().unwrap_or_default();
    if !did.starts_with("did:web:") {
        return match did.get(..8) {
            Some(p) if p.eq_ignore_ascii_case("did:web:") => Audience::Invalid,
            _ => Audience::Other,
        };
    }
    let Some((name, _port)) = crate::proxy::did_web_host(did) else {
        return Audience::Invalid;
    };
    let want = CHAT_SERVICE_DID
        .strip_prefix("did:web:")
        .unwrap_or_default();
    if name.trim_end_matches('.').eq_ignore_ascii_case(want) {
        Audience::Chat
    } else {
        Audience::Other
    }
}

// ---- Parameter values ----

macro_rules! keyword_enum {
    ($(#[$m:meta])* $name:ident { $($var:ident = $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        pub enum $name {
            $(#[serde(rename = $s)] $var),+
        }

        impl $name {
            /// Every value, in the reference's canonical order.
            pub const ALL: &'static [$name] = &[$($name::$var),+];

            pub fn as_str(self) -> &'static str {
                match self {
                    $($name::$var => $s),+
                }
            }

            pub fn parse(s: &str) -> Option<$name> {
                match s {
                    $($s => Some($name::$var),)+
                    _ => None,
                }
            }
        }
    };
}

keyword_enum!(
    /// A `repo` action.
    RepoAction { Create = "create", Update = "update", Delete = "delete" }
);
keyword_enum!(
    /// An `account` attribute.
    AccountAttr { Email = "email", Repo = "repo", Status = "status" }
);
keyword_enum!(
    /// An `account` action: `manage` includes `read`.
    AccountAction { Read = "read", Manage = "manage" }
);
keyword_enum!(
    /// An `identity` attribute.
    IdentityAttr { Handle = "handle", All = "*" }
);
keyword_enum!(
    /// A `space` record action.
    SpaceAction { ReadSelf = "read_self", Read = "read", Create = "create", Update = "update", Delete = "delete" }
);
keyword_enum!(
    /// A `space` management operation.
    SpaceManage { Create = "create", Update = "update", Delete = "delete" }
);

const SPACE_DEFAULT_ACTIONS: &[SpaceAction] = &[
    SpaceAction::Read,
    SpaceAction::Create,
    SpaceAction::Update,
    SpaceAction::Delete,
];

// ---- Permissions ----

/// One parsed permission (or `include:`), with its parameters as written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "resource", rename_all = "lowercase")]
pub enum Permission {
    Repo {
        collection: Vec<String>,
        action: Vec<RepoAction>,
    },
    Rpc {
        lxm: Vec<String>,
        aud: String,
    },
    Blob {
        accept: Vec<String>,
    },
    Account {
        attr: AccountAttr,
        action: Vec<AccountAction>,
    },
    Identity {
        attr: IdentityAttr,
    },
    /// Parsed and grantable, but nothing in this runtime is a space: it allows nothing.
    Space {
        #[serde(rename = "spaceType")]
        space_type: String,
        authority: String,
        skey: String,
        collection: Option<Vec<String>>,
        action: Vec<SpaceAction>,
        manage: Option<Vec<SpaceManage>>,
    },
    Include {
        nsid: String,
        aud: Option<String>,
    },
}

/// A required scope that the credentials lack (reference `ScopeMissingError`).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("Missing required scope \"{scope}\"")]
pub struct ScopeMissing {
    pub scope: String,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    #[error("the scope must include \"atproto\"")]
    MissingAtproto,
    #[error("scope values must be printable ASCII")]
    Syntax,
}

// ---- Syntax: a scope string or a permission-set entry, as named parameters ----

/// A parameter's raw value: repeated query parameters, or a permission-set field.
enum Raw<'a> {
    Query(Vec<String>),
    Lex(&'a Value),
}

impl Raw<'_> {
    /// One value. `Err`: repeated, an array, or not a string (no validator takes one).
    fn single(&self) -> Result<String, ()> {
        match self {
            Raw::Query(v) if v.len() == 1 => Ok(v[0].clone()),
            Raw::Lex(Value::String(s)) => Ok(s.clone()),
            _ => Err(()),
        }
    }

    /// One or more values. `Err`: empty, not an array (permission sets), or a
    /// non-string item.
    fn multi(&self) -> Result<Vec<String>, ()> {
        let out: Vec<String> = match self {
            Raw::Query(v) => v.clone(),
            Raw::Lex(Value::Array(a)) => a
                .iter()
                .map(|x| x.as_str().map(str::to_string).ok_or(()))
                .collect::<Result<_, _>>()?,
            Raw::Lex(_) => return Err(()),
        };
        if out.is_empty() {
            Err(())
        } else {
            Ok(out)
        }
    }
}

struct Syntax<'a> {
    positional: Option<String>,
    params: Vec<(String, Raw<'a>)>,
}

impl Syntax<'_> {
    fn get(&self, key: &str) -> Option<&Raw<'_>> {
        self.params.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// `Err` if any parameter is not in `schema` (reference `Parser.parse`).
    fn only(&self, schema: &[&str]) -> Result<(), ()> {
        if self
            .params
            .iter()
            .all(|(k, _)| schema.contains(&k.as_str()))
        {
            Ok(())
        } else {
            Err(())
        }
    }

    /// A single-valued parameter; `positional` if it may also be given positionally.
    fn single(&self, key: &str, positional: bool) -> Result<Option<String>, ()> {
        match self.get(key) {
            Some(_) if positional && self.positional.is_some() => Err(()),
            Some(raw) => raw.single().map(Some),
            None if positional => Ok(self.positional.clone()),
            None => Ok(None),
        }
    }

    fn multi(&self, key: &str, positional: bool) -> Result<Option<Vec<String>>, ()> {
        match self.get(key) {
            Some(_) if positional && self.positional.is_some() => Err(()),
            Some(raw) => raw.multi().map(Some),
            None if positional => Ok(self.positional.clone().map(|p| vec![p])),
            None => Ok(None),
        }
    }
}

/// `value == prefix`, or `value` starts with `prefix` followed by `:` or `?`.
pub fn is_scope_for(value: &str, prefix: &str) -> bool {
    match value.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with(':') || rest.starts_with('?'),
        None => false,
    }
}

const RESOURCES: [&str; 7] = [
    "repo", "rpc", "blob", "account", "identity", "space", "include",
];

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// `decodeURIComponent`: `None` on a malformed escape or invalid UTF-8.
fn decode_uri_component(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let (h, l) = (b.get(i + 1).copied()?, b.get(i + 2).copied()?);
            out.push(hex(h)? << 4 | hex(l)?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `application/x-www-form-urlencoded` parsing, as `URLSearchParams` does it: `+` is
/// a space, and a malformed escape stays as written.
fn form_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => match (
                b.get(i + 1).copied().and_then(hex),
                b.get(i + 2).copied().and_then(hex),
            ) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A scope string as prefix, positional part and query parameters (reference
/// `ScopeStringSyntax.fromString`). `None` if the positional part does not decode.
fn split_scope(scope: &str) -> Option<(&str, Syntax<'static>)> {
    let q = scope.find('?');
    let c = scope.find(':');
    let end = match (q, c) {
        (Some(q), Some(c)) => q.min(c),
        (Some(i), None) | (None, Some(i)) => i,
        (None, None) => scope.len(),
    };
    let positional = match (c, q) {
        (Some(c), None) => Some(decode_uri_component(&scope[c + 1..])?),
        (Some(c), Some(q)) if c < q => Some(decode_uri_component(&scope[c + 1..q])?),
        _ => None,
    };
    let mut params: Vec<(String, Raw)> = Vec::new();
    if let Some(q) = q.filter(|q| q + 1 < scope.len()) {
        for pair in scope[q + 1..].split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let (k, v) = (form_decode(k), form_decode(v));
            match params.iter_mut().find(|(name, _)| *name == k) {
                Some((_, Raw::Query(vals))) => vals.push(v),
                _ => params.push((k, Raw::Query(vec![v]))),
            }
        }
    }
    Some((&scope[..end], Syntax { positional, params }))
}

/// A scope string's prefix, positional part and parameters (each with its values in
/// order), as the grammar reads them; `None` if the positional part does not decode.
pub fn scope_syntax(scope: &str) -> Option<ScopeSyntax> {
    let (prefix, s) = split_scope(scope)?;
    let params = s
        .params
        .into_iter()
        .map(|(k, v)| match v {
            Raw::Query(vals) => (k, vals),
            Raw::Lex(_) => unreachable!("a scope string has no permission-set fields"),
        })
        .collect();
    Some(ScopeSyntax {
        prefix: prefix.to_string(),
        positional: s.positional,
        params,
    })
}

/// See [`scope_syntax`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeSyntax {
    pub prefix: String,
    pub positional: Option<String>,
    pub params: Vec<(String, Vec<String>)>,
}

// ---- Validators ----

fn is_collection(s: &str) -> bool {
    s == "*" || is_valid_nsid(s)
}

/// A `did:plc` or a hostname `did:web` (a port only for `localhost`), as atproto
/// allows them (reference `@atproto/did` `isAtprotoDid`).
pub fn is_atproto_did(s: &str) -> bool {
    if let Some(id) = s.strip_prefix("did:plc:") {
        return id.len() == 24 && id.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
    }
    let Some(host) = s.strip_prefix("did:web:") else {
        return false;
    };
    let host = match host.split_once("%3A") {
        Some(("localhost", port))
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            "localhost"
        }
        Some(_) => return false,
        None => host,
    };
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    host.len() <= 253 && host.split('.').all(label_ok)
}

/// `did#fragment` with an atproto DID and a non-empty fragment.
pub fn is_did_ref(s: &str) -> bool {
    match s.split_once('#') {
        Some((did, frag)) => {
            is_atproto_did(did)
                && !frag.is_empty()
                && frag.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
        }
        None => false,
    }
}

fn is_aud(s: &str) -> bool {
    s == "*" || is_did_ref(s)
}

/// Any DID (`@atproto/syntax` `isValidDid`).
fn is_did(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("did:") else {
        return false;
    };
    let Some((method, id)) = rest.split_once(':') else {
        return false;
    };
    s.len() <= 2048
        && !method.is_empty()
        && method.bytes().all(|b| b.is_ascii_lowercase())
        && !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:%-".contains(&b))
        && !id.ends_with(':')
        && !id.ends_with('%')
}

/// `type/subtype`: one slash, both sides non-empty, no space.
fn is_slash_pair(s: &str) -> bool {
    match s.split_once('/') {
        Some((a, b)) => !a.is_empty() && !b.is_empty() && !b.contains('/') && !s.contains(' '),
        None => false,
    }
}

/// A concrete MIME type: no wildcard.
pub fn is_mime(s: &str) -> bool {
    is_slash_pair(s) && !s.contains('*')
}

/// A blob `accept` value: `*/*`, `type/*` or a MIME type.
pub fn is_accept(s: &str) -> bool {
    s == "*/*" || (is_slash_pair(s) && (!s.contains('*') || s.ends_with("/*")))
}

/// Whether `accept` admits `mime` (a MIME type).
pub fn matches_accept(accept: &str, mime: &str) -> bool {
    is_mime(mime)
        && (accept == "*/*"
            || match accept.strip_suffix('*') {
                Some(base) if accept.ends_with("/*") => mime.starts_with(base),
                _ => accept == mime,
            })
}

// ---- Parsing each resource ----

fn all_valid(v: &[String], ok: impl Fn(&str) -> bool) -> Result<(), ()> {
    if v.iter().all(|s| ok(s)) {
        Ok(())
    } else {
        Err(())
    }
}

fn keywords<T>(v: Vec<String>, parse: impl Fn(&str) -> Option<T>) -> Result<Vec<T>, ()> {
    v.iter().map(|s| parse(s).ok_or(())).collect()
}

fn required<T>(v: Option<T>) -> Result<T, ()> {
    v.ok_or(())
}

fn parse_repo(s: &Syntax) -> Result<Permission, ()> {
    s.only(&["collection", "action"])?;
    let collection = required(s.multi("collection", true)?)?;
    all_valid(&collection, is_collection)?;
    let action = match s.multi("action", false)? {
        Some(a) => keywords(a, RepoAction::parse)?,
        None => RepoAction::ALL.to_vec(),
    };
    Ok(Permission::Repo { collection, action })
}

fn parse_rpc(s: &Syntax) -> Result<Permission, ()> {
    s.only(&["lxm", "aud"])?;
    let lxm = required(s.multi("lxm", true)?)?;
    all_valid(&lxm, is_collection)?;
    let aud = required(s.single("aud", false)?)?;
    if !is_aud(&aud) {
        return Err(());
    }
    // `rpc:*?aud=*` is forbidden.
    if aud == "*" && lxm.iter().any(|l| l == "*") {
        return Err(());
    }
    Ok(Permission::Rpc { lxm, aud })
}

fn parse_blob(s: &Syntax) -> Result<Permission, ()> {
    s.only(&["accept"])?;
    let accept = required(s.multi("accept", true)?)?;
    all_valid(&accept, is_accept)?;
    Ok(Permission::Blob { accept })
}

fn parse_account(s: &Syntax) -> Result<Permission, ()> {
    s.only(&["attr", "action"])?;
    let attr = AccountAttr::parse(&required(s.single("attr", true)?)?).ok_or(())?;
    let action = match s.multi("action", false)? {
        Some(a) => keywords(a, AccountAction::parse)?,
        None => vec![AccountAction::Read],
    };
    Ok(Permission::Account { attr, action })
}

fn parse_identity(s: &Syntax) -> Result<Permission, ()> {
    s.only(&["attr"])?;
    let attr = IdentityAttr::parse(&required(s.single("attr", true)?)?).ok_or(())?;
    Ok(Permission::Identity { attr })
}

fn parse_space(s: &Syntax) -> Result<Permission, ()> {
    s.only(&[
        "spaceType",
        "authority",
        "skey",
        "collection",
        "action",
        "manage",
    ])?;
    let space_type = required(s.single("spaceType", true)?)?;
    if !is_collection(&space_type) {
        return Err(());
    }
    let authority = s
        .single("authority", false)?
        .unwrap_or_else(|| "self".into());
    if !(authority == "*" || authority == "self" || is_did(&authority)) {
        return Err(());
    }
    let skey = s.single("skey", false)?.unwrap_or_else(|| "*".into());
    if !(skey == "*" || is_valid_record_key(&skey)) {
        return Err(());
    }
    let collection = s.multi("collection", false)?;
    if let Some(c) = &collection {
        all_valid(c, is_collection)?;
    }
    let action = match s.multi("action", false)? {
        Some(a) => keywords(a, SpaceAction::parse)?,
        None => SPACE_DEFAULT_ACTIONS.to_vec(),
    };
    let manage = s
        .multi("manage", false)?
        .map(|m| keywords(m, SpaceManage::parse))
        .transpose()?;
    Ok(Permission::Space {
        space_type,
        authority,
        skey,
        collection,
        action,
        manage,
    })
}

fn parse_include(s: &Syntax) -> Result<Permission, ()> {
    s.only(&["nsid", "aud"])?;
    let nsid = required(s.single("nsid", true)?)?;
    if !is_valid_nsid(&nsid) {
        return Err(());
    }
    let aud = s.single("aud", false)?;
    if aud.as_deref().is_some_and(|a| !is_did_ref(a)) {
        return Err(());
    }
    Ok(Permission::Include { nsid, aud })
}

fn parse_resource(resource: &str, s: &Syntax) -> Option<Permission> {
    match resource {
        "repo" => parse_repo(s),
        "rpc" => parse_rpc(s),
        "blob" => parse_blob(s),
        "account" => parse_account(s),
        "identity" => parse_identity(s),
        "space" => parse_space(s),
        "include" => parse_include(s),
        _ => Err(()),
    }
    .ok()
}

// ---- Formatting ----

/// `encodeURIComponent`.
fn encode_uri_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `application/x-www-form-urlencoded` serialisation of one name or value.
fn form_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"*-._".contains(&b) {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Un-escape the characters a scope may carry as they are (reference
/// `normalizeURIComponent`): `:`, `/`, `+`, `,`, `@` and `%`.
fn normalize_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        let plain = match rest.get(..3) {
            Some("%3A") => Some(':'),
            Some("%2F") => Some('/'),
            Some("%2B") => Some('+'),
            Some("%2C") => Some(','),
            Some("%40") => Some('@'),
            Some("%25") => Some('%'),
            _ => None,
        };
        match plain {
            Some(p) => {
                out.push(p);
                rest = &rest[3..];
            }
            None => {
                out.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    out
}

/// Builds a canonical scope string (reference `Parser.format`).
struct Formatter {
    prefix: &'static str,
    positional: Option<String>,
    params: Vec<(String, String)>,
}

impl Formatter {
    fn new(prefix: &'static str) -> Formatter {
        Formatter {
            prefix,
            positional: None,
            params: Vec::new(),
        }
    }

    /// A multi-valued parameter, already normalised: the positional if it is the
    /// positional one with one value, else repeated parameters without duplicates.
    fn multi(&mut self, key: &str, values: &[String], positional: bool) {
        if positional && values.len() == 1 {
            self.positional = Some(values[0].clone());
            return;
        }
        let mut seen = BTreeSet::new();
        for v in values {
            if seen.insert(v) {
                self.params.push((key.into(), v.clone()));
            }
        }
    }

    fn single(&mut self, key: &str, value: &str, positional: bool) {
        if positional {
            self.positional = Some(value.into());
        } else {
            self.params.push((key.into(), value.into()));
        }
    }

    fn finish(self) -> String {
        let mut out = self.prefix.to_string();
        if let Some(p) = self.positional {
            out.push(':');
            out.push_str(&normalize_escapes(&encode_uri_component(&p)));
        }
        if !self.params.is_empty() {
            let q: Vec<String> = self
                .params
                .iter()
                .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
                .collect();
            out.push('?');
            out.push_str(&normalize_escapes(&q.join("&")));
        }
        out
    }
}

/// Unique, sorted; `["*"]` if a wildcard is among several.
fn wildcard_sorted(v: &[String]) -> Vec<String> {
    if v.len() > 1 && v.iter().any(|x| x == "*") {
        return vec!["*".into()];
    }
    let set: BTreeSet<&String> = v.iter().collect();
    set.into_iter().cloned().collect()
}

/// `v` in the order of `all`, without duplicates.
fn in_order<T: Copy + PartialEq>(v: &[T], all: &[T]) -> Vec<T> {
    all.iter().copied().filter(|a| v.contains(a)).collect()
}

/// Set equality, ignoring order and duplicates.
fn same_set<T: PartialEq>(a: &[T], b: &[T]) -> bool {
    a.iter().all(|x| b.contains(x)) && b.iter().all(|x| a.contains(x))
}

fn strs<T: Copy>(v: &[T], f: fn(T) -> &'static str) -> Vec<String> {
    v.iter().map(|x| f(*x).to_string()).collect()
}

impl Permission {
    /// Parse one scope value. `None`: not a permission or `include:` this grammar
    /// understands (the static scopes included), or not printable ASCII.
    pub fn parse(scope: &str) -> Option<Permission> {
        if scope.is_empty() || !scope.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let resource = RESOURCES.iter().find(|r| is_scope_for(scope, r))?;
        let (_, syntax) = split_scope(scope)?;
        parse_resource(resource, &syntax)
    }

    /// One `permission` entry of the permission set `set_nsid`, included with
    /// `include_aud`. `None` (the entry is ignored, never granted) unless it is a
    /// `repo`, `rpc` or `space` permission that parses with no unknown parameter, every
    /// NSID it names is under the set's authority (so no wildcards), and an `rpc` `aud`
    /// is `*` or inherited (`inheritAud`, with an `aud` on the `include:`).
    pub fn from_set_json(
        v: &Value,
        set_nsid: &str,
        include_aud: Option<&str>,
    ) -> Option<Permission> {
        let obj = v.as_object()?;
        let resource = obj.get("resource")?.as_str()?;
        if !matches!(resource, "repo" | "rpc" | "space") {
            return None;
        }
        let mut params: Vec<(String, Raw)> = obj
            .iter()
            .filter(|(k, _)| *k != "type" && *k != "resource")
            .map(|(k, v)| (k.clone(), Raw::Lex(v)))
            .collect();
        let aud_owned;
        if resource == "rpc" {
            let aud = obj.get("aud");
            if aud.is_some_and(|a| a.as_str() != Some("*")) {
                return None;
            }
            if let (Some(Value::Bool(true)), None, Some(inherited)) =
                (obj.get("inheritAud"), aud, include_aud)
            {
                aud_owned = Value::String(inherited.to_string());
                params.retain(|(k, _)| k != "inheritAud");
                params.push(("aud".into(), Raw::Lex(&aud_owned)));
            }
        }
        let syntax = Syntax {
            positional: None,
            params,
        };
        let perm = parse_resource(resource, &syntax)?;
        let under = |nsid: &str| is_parent_authority(set_nsid, nsid);
        let allowed = match &perm {
            Permission::Repo { collection, .. } => collection.iter().all(|c| under(c)),
            Permission::Rpc { lxm, .. } => lxm.iter().all(|l| under(l)),
            Permission::Space { space_type, .. } => under(space_type),
            _ => false,
        };
        allowed.then_some(perm)
    }

    /// The canonical scope string.
    pub fn to_scope_string(&self) -> String {
        match self {
            Permission::Repo { collection, action } => {
                let mut f = Formatter::new("repo");
                f.multi("collection", &wildcard_sorted(collection), true);
                let action = in_order(action, RepoAction::ALL);
                if !same_set(&action, RepoAction::ALL) {
                    f.multi("action", &strs(&action, RepoAction::as_str), false);
                }
                f.finish()
            }
            Permission::Rpc { lxm, aud } => {
                let mut f = Formatter::new("rpc");
                f.multi("lxm", &wildcard_sorted(lxm), true);
                f.single("aud", aud, false);
                f.finish()
            }
            Permission::Blob { accept } => {
                let mut f = Formatter::new("blob");
                f.multi("accept", &normalize_accept(accept), true);
                f.finish()
            }
            Permission::Account { attr, action } => {
                let mut f = Formatter::new("account");
                f.single("attr", attr.as_str(), true);
                if !same_set(action, &[AccountAction::Read]) {
                    f.multi("action", &strs(action, AccountAction::as_str), false);
                }
                f.finish()
            }
            Permission::Identity { attr } => {
                let mut f = Formatter::new("identity");
                f.single("attr", attr.as_str(), true);
                f.finish()
            }
            Permission::Space {
                space_type,
                authority,
                skey,
                collection,
                action,
                manage,
            } => {
                let mut f = Formatter::new("space");
                f.single("spaceType", space_type, true);
                if authority != "self" {
                    f.single("authority", authority, false);
                }
                if skey != "*" {
                    f.single("skey", skey, false);
                }
                if let Some(c) = collection {
                    f.multi("collection", &wildcard_sorted(c), false);
                }
                let action = in_order(action, SpaceAction::ALL);
                if !same_set(&action, SPACE_DEFAULT_ACTIONS) {
                    f.multi("action", &strs(&action, SpaceAction::as_str), false);
                }
                if let Some(m) = manage {
                    let m = in_order(m, SpaceManage::ALL);
                    f.multi("manage", &strs(&m, SpaceManage::as_str), false);
                }
                f.finish()
            }
            Permission::Include { nsid, aud } => {
                let mut f = Formatter::new("include");
                f.single("nsid", nsid, true);
                if let Some(a) = aud {
                    f.single("aud", a, false);
                }
                f.finish()
            }
        }
    }

    fn matches_repo(&self, collection: &str, action: RepoAction) -> bool {
        matches!(self, Permission::Repo { collection: c, action: a }
            if a.contains(&action) && c.iter().any(|x| x == "*" || x == collection))
    }

    fn matches_rpc(&self, aud: &str, lxm: &str) -> bool {
        matches!(self, Permission::Rpc { lxm: l, aud: a }
            if (a == "*" || a == aud) && l.iter().any(|x| x == "*" || x == lxm))
    }

    fn matches_blob(&self, mime: &str) -> bool {
        matches!(self, Permission::Blob { accept } if accept.iter().any(|a| matches_accept(a, mime)))
    }

    fn matches_account(&self, attr: AccountAttr, action: AccountAction) -> bool {
        matches!(self, Permission::Account { attr: t, action: a }
            if *t == attr && (a.contains(&AccountAction::Manage) || a.contains(&action)))
    }

    fn matches_identity(&self, attr: IdentityAttr) -> bool {
        matches!(self, Permission::Identity { attr: t } if *t == IdentityAttr::All || *t == attr)
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_scope_string())
    }
}

/// Lower-cased, without values a `type/*` among them covers, sorted; `["*/*"]` if
/// that is among them.
fn normalize_accept(v: &[String]) -> Vec<String> {
    if v.iter().any(|a| a == "*/*") {
        return vec!["*/*".into()];
    }
    let lower: Vec<String> = v.iter().map(|a| a.to_ascii_lowercase()).collect();
    let mut out: Vec<String> = lower
        .iter()
        .filter(|a| {
            a.ends_with("/*") || {
                let base = a.split('/').next().unwrap_or_default();
                !lower.contains(&format!("{base}/*"))
            }
        })
        .cloned()
        .collect();
    out.sort();
    out
}

/// Whether `other` is in the namespace of the permission set `set_nsid`: its group
/// (everything up to the last `.`) or below. A wildcard never is.
pub fn is_parent_authority(set_nsid: &str, other: &str) -> bool {
    let Some(end) = set_nsid.rfind('.') else {
        return false;
    };
    other != "*" && other.len() > end + 1 && other.as_bytes()[..=end] == set_nsid.as_bytes()[..=end]
}

/// Whether `value` is a scope this grammar understands (reference
/// `isAtprotoOauthScope`).
pub fn is_atproto_scope(value: &str) -> bool {
    STATIC_SCOPES.contains(&value) || Permission::parse(value).is_some()
}

/// Each understood value in canonical form, the rest dropped, sorted (reference
/// `normalizeAtprotoOauthScope`).
pub fn normalize(scope: &str) -> String {
    let mut v: Vec<String> = scope
        .split(' ')
        .filter_map(|s| {
            if STATIC_SCOPES.contains(&s) {
                Some(s.to_string())
            } else {
                Permission::parse(s).map(|p| p.to_scope_string())
            }
        })
        .collect();
    v.sort();
    v.join(" ")
}

// ---- Scope sets ----

/// A set of scope values.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ScopeSet(pub BTreeSet<String>);

impl ScopeSet {
    /// A requested scope: space-separated, `atproto` required. Values this grammar
    /// does not understand are dropped, as the reference does.
    pub fn parse(s: &str) -> Result<ScopeSet, ScopeError> {
        if !s.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
            return Err(ScopeError::Syntax);
        }
        let set = ScopeSet::from_values(s.split(' ').filter(|v| is_atproto_scope(v)));
        if !set.contains(ATPROTO) {
            return Err(ScopeError::MissingAtproto);
        }
        Ok(set)
    }

    pub fn from_values<'a>(values: impl IntoIterator<Item = &'a str>) -> ScopeSet {
        ScopeSet(
            values
                .into_iter()
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .collect(),
        )
    }

    pub fn contains(&self, v: &str) -> bool {
        self.0.contains(v)
    }

    pub fn is_subset_of(&self, other: &ScopeSet) -> bool {
        self.0.is_subset(&other.0)
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }

    /// The `include:` values.
    pub fn includes(&self) -> impl Iterator<Item = &str> {
        self.iter().filter(|v| is_scope_for(v, "include"))
    }
}

impl fmt::Display for ScopeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v: Vec<&str> = self.iter().collect();
        f.write_str(&v.join(" "))
    }
}

/// What a set of credentials may do: the transition scopes, plus every granted
/// permission (each `include:` already expanded). Semantics of the reference
/// `ScopePermissionsTransition`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permissions {
    pub scopes: ScopeSet,
    pub granted: Vec<Permission>,
    full: bool,
}

impl Permissions {
    /// `scopes` and the permissions they grant: each non-`include` value parsed, plus
    /// `expanded` (the permissions of the `include:` values).
    pub fn new(scopes: ScopeSet, expanded: Vec<Permission>) -> Permissions {
        let mut granted: Vec<Permission> = scopes
            .iter()
            .filter_map(Permission::parse)
            .filter(|p| !matches!(p, Permission::Include { .. }))
            .collect();
        granted.extend(expanded);
        Permissions {
            scopes,
            granted,
            full: false,
        }
    }

    /// From a space-separated scope whose `include:`s are already expanded.
    pub fn from_scope(scope: &str) -> Permissions {
        Permissions::new(ScopeSet::from_values(scope.split(' ')), Vec::new())
    }

    /// A password session: everything, `chat.bsky` included.
    pub fn full() -> Permissions {
        Permissions {
            scopes: ScopeSet::default(),
            granted: Vec::new(),
            full: true,
        }
    }

    fn has(&self, scope: &str) -> bool {
        self.scopes.contains(scope)
    }

    fn any(&self, f: impl Fn(&Permission) -> bool) -> bool {
        self.full || self.granted.iter().any(f)
    }

    pub fn allows_repo(&self, collection: &str, action: RepoAction) -> bool {
        self.has(TRANSITION_GENERIC) || self.any(|p| p.matches_repo(collection, action))
    }

    /// `lxm = "*"` is a method-less service-auth token. For the chat service it is
    /// a chat token: `transition:chat.bsky` grants it and `transition:generic` does
    /// not. Chat is recognised in any case, and the chat host with any port or a
    /// trailing dot (A5-R1); a did:web audience that is not a plain host is refused
    /// to every scope (A5-R8, A5-R9).
    pub fn allows_rpc(&self, aud: &str, lxm: &str) -> bool {
        let aud_kind = audience(aud);
        if aud_kind == Audience::Invalid {
            return false;
        }
        let chat = if lxm == "*" {
            aud_kind == Audience::Chat
        } else {
            lxm.to_ascii_lowercase().starts_with(CHAT_NAMESPACE)
        };
        (self.has(TRANSITION_GENERIC) && !chat)
            || (self.has(TRANSITION_CHAT) && chat)
            || self.any(|p| p.matches_rpc(aud, lxm))
    }

    pub fn allows_blob(&self, mime: &str) -> bool {
        self.has(TRANSITION_GENERIC) || self.any(|p| p.matches_blob(mime))
    }

    /// Every blob type: `transition:generic` or a `blob:*/*` grant.
    pub fn allows_every_blob(&self) -> bool {
        self.has(TRANSITION_GENERIC)
            || self.any(
                |p| matches!(p, Permission::Blob { accept } if accept.iter().any(|a| a == "*/*")),
            )
    }

    pub fn allows_account(&self, attr: AccountAttr, action: AccountAction) -> bool {
        (attr == AccountAttr::Email && action == AccountAction::Read && self.has(TRANSITION_EMAIL))
            || self.any(|p| p.matches_account(attr, action))
    }

    pub fn allows_identity(&self, attr: IdentityAttr) -> bool {
        self.any(|p| p.matches_identity(attr))
    }

    pub fn assert_repo(&self, collection: &str, action: RepoAction) -> Result<(), ScopeMissing> {
        self.check(self.allows_repo(collection, action), || Permission::Repo {
            collection: vec![collection.into()],
            action: vec![action],
        })
    }

    pub fn assert_rpc(&self, aud: &str, lxm: &str) -> Result<(), ScopeMissing> {
        self.check(self.allows_rpc(aud, lxm), || Permission::Rpc {
            lxm: vec![lxm.into()],
            aud: aud.into(),
        })
    }

    pub fn assert_blob(&self, mime: &str) -> Result<(), ScopeMissing> {
        self.check(self.allows_blob(mime), || Permission::Blob {
            accept: vec![mime.into()],
        })
    }

    pub fn assert_every_blob(&self) -> Result<(), ScopeMissing> {
        self.check(self.allows_every_blob(), || Permission::Blob {
            accept: vec!["*/*".into()],
        })
    }

    pub fn assert_account(
        &self,
        attr: AccountAttr,
        action: AccountAction,
    ) -> Result<(), ScopeMissing> {
        self.check(self.allows_account(attr, action), || Permission::Account {
            attr,
            action: vec![action],
        })
    }

    pub fn assert_identity(&self, attr: IdentityAttr) -> Result<(), ScopeMissing> {
        self.check(self.allows_identity(attr), || Permission::Identity { attr })
    }

    fn check(&self, ok: bool, needed: impl FnOnce() -> Permission) -> Result<(), ScopeMissing> {
        if ok {
            Ok(())
        } else {
            Err(ScopeMissing {
                scope: needed().to_scope_string(),
            })
        }
    }
}

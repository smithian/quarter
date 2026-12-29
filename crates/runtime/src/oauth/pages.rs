//! Server-rendered pages: sign-in, consent, passkey enrolment, sessions. Inline CSS
//! and scripts are allowed by hash only; every interpolated string goes through
//! [`escape`] (S7).

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sha2::{Digest, Sha256};

/// HTML-escape text for element content and double-quoted attributes.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub const STYLE: &str = "body{font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:2rem auto;padding:0 1rem;color:#1d1d1f}h1{font-size:1.4rem}code{word-break:break-all}button{font:inherit;padding:.5rem 1rem;margin:.25rem .5rem .25rem 0}ul{padding-left:1.2rem}.muted{color:#6e6e73}.err{color:#b00020}details{margin:.5rem 0}label{display:block;margin:.4rem 0}";

/// Base64url helpers, a JSON POST, and WebAuthn (de)serialisation for webauthn-rs's
/// JSON shapes.
const COMMON_JS: &str = r#"const b64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const enc=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const say=(m,e)=>{const s=document.getElementById('status');s.textContent=m;s.className=e?'err':'muted'};
async function post(p,b){const r=await fetch(p,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.message||j.error||String(r.status));return j}
"#;

const ENROL_JS: &str = r#"const token=location.hash.slice(1);history.replaceState(null,'',location.pathname);
document.getElementById('go').addEventListener('click',async()=>{try{
const o=await post('/account/passkeys/enrol/options',{token});const pk=o.publicKey;
pk.challenge=b64(pk.challenge);pk.user.id=b64(pk.user.id);(pk.excludeCredentials||[]).forEach(c=>c.id=b64(c.id));
const c=await navigator.credentials.create({publicKey:pk});
const credential={id:c.id,rawId:enc(c.rawId),type:c.type,extensions:c.getClientExtensionResults(),response:{attestationObject:enc(c.response.attestationObject),clientDataJSON:enc(c.response.clientDataJSON)}};
await post('/account/passkeys/enrol/finish',{token,credential});say('Passkey added. You can close this page.')}catch(e){say(e.message,true)}});
"#;

const SIGNIN_JS: &str = r#"document.getElementById('signin').addEventListener('click',async()=>{try{
const o=await post('/account/signin/options',{});const pk=o.options.publicKey;
pk.challenge=b64(pk.challenge);(pk.allowCredentials||[]).forEach(c=>c.id=b64(c.id));
const a=await navigator.credentials.get({publicKey:pk});const r=a.response;
const credential={id:a.id,rawId:enc(a.rawId),type:a.type,extensions:a.getClientExtensionResults(),response:{authenticatorData:enc(r.authenticatorData),clientDataJSON:enc(r.clientDataJSON),signature:enc(r.signature),userHandle:r.userHandle?enc(r.userHandle):null}};
await post('/account/signin/finish',{id:o.id,credential});location.reload()}catch(e){say(e.message,true)}});
"#;

/// Which script a page carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    None,
    Enrol,
    SignIn,
}

impl Script {
    fn source(self) -> Option<String> {
        match self {
            Script::None => None,
            Script::Enrol => Some(format!("{COMMON_JS}{ENROL_JS}")),
            Script::SignIn => Some(format!("{COMMON_JS}{SIGNIN_JS}")),
        }
    }
}

fn csp_hash(s: &str) -> String {
    format!("'sha256-{}'", STANDARD.encode(Sha256::digest(s.as_bytes())))
}

/// The `Content-Security-Policy` for a page with `script`, whose forms may post to
/// `form_action` besides `'self'`.
pub fn csp(script: Option<&str>, form_action: &[String]) -> String {
    let script_src = script.map_or("'none'".to_string(), csp_hash);
    let mut actions = vec!["'self'".to_string()];
    actions.extend(form_action.iter().cloned());
    format!(
        "default-src 'none'; script-src {script_src}; style-src {}; connect-src 'self'; \
         img-src 'self'; form-action {}; frame-ancestors 'none'; base-uri 'none'",
        csp_hash(STYLE),
        actions.join(" ")
    )
}

/// The headers every page and every OAuth response that must not be cached carries.
pub fn no_store(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

/// A complete page. `body` is trusted HTML: build it with [`escape`].
pub fn render(
    status: StatusCode,
    title: &str,
    body: &str,
    script: Script,
    form_action: &[String],
) -> Response {
    let src = script.source();
    let script_tag = src
        .as_deref()
        .map_or(String::new(), |s| format!("<script>{s}</script>"));
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{}</title><style>{STYLE}</style></head><body>{body}\
         <p id=\"status\" class=\"muted\" role=\"status\"></p>{script_tag}</body></html>",
        escape(title)
    );
    let mut resp = (status, html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&csp(src.as_deref(), form_action)) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    no_store(&mut resp);
    resp
}

/// The page a one-time enrolment link opens.
pub fn enrol_page(hostname: &str) -> Response {
    let body = format!(
        "<h1>Add a passkey</h1><p>This adds a passkey for signing in to apps on \
         <code>{}</code>. The link works once and for 10 minutes.</p>\
         <button id=\"go\" type=\"button\">Create passkey</button>",
        escape(hostname)
    );
    render(StatusCode::OK, "Add a passkey", &body, Script::Enrol, &[])
}

/// An error page.
pub fn error_page(status: StatusCode, message: &str) -> Response {
    let body = format!(
        "<h1>Something went wrong</h1><p class=\"err\">{}</p>",
        escape(message)
    );
    render(status, "Error", &body, Script::None, &[])
}

/// The passkey sign-in page the authorize endpoint shows without a browser session.
pub fn signin_page(hostname: &str) -> Response {
    signin_page_with(hostname, "An app wants to use your account on")
}

/// The passkey sign-in page with its own first sentence (`lead`, then the host).
pub fn signin_page_with(hostname: &str, lead: &str) -> Response {
    let body = format!(
        "<h1>Sign in</h1><p>{} <code>{}</code>. \
         Sign in with your passkey to continue.</p>\
         <button id=\"signin\" type=\"button\">Sign in with a passkey</button>",
        escape(lead),
        escape(hostname)
    );
    render(StatusCode::OK, "Sign in", &body, Script::SignIn, &[])
}

/// One requested scope on the consent page. Every field is plain text.
#[derive(Clone, Debug)]
pub struct ConsentItem {
    pub scope: String,
    pub label: String,
    pub detail: Option<String>,
    /// The concrete permissions an `include:` expands to.
    pub permissions: Vec<String>,
}

/// What the consent page shows.
pub struct Consent<'a> {
    pub client_id: &'a str,
    /// A loopback client (P4).
    pub development: bool,
    pub account: &'a str,
    pub request_uri: &'a str,
    pub csrf: &'a str,
    pub items: &'a [ConsentItem],
    /// The redirect target, for `form-action` (N5).
    pub form_action: &'a [String],
}

/// The consent page. The client is named by its full `client_id` only; its
/// self-asserted name and logo are never shown.
pub fn consent_page(c: &Consent) -> Response {
    let dev = if c.development {
        " <strong>Development client (localhost)</strong>"
    } else {
        ""
    };
    let mut items = String::from(
        "<li><label><input type=\"checkbox\" checked disabled> \
         Identify you by your account (<code>atproto</code>, always included)</label></li>",
    );
    for it in c.items {
        let detail = it.detail.as_deref().map_or(String::new(), |d| {
            format!("<br><span class=\"muted\">{}</span>", escape(d))
        });
        let perms = if it.permissions.is_empty() {
            String::new()
        } else {
            let lis: String = it
                .permissions
                .iter()
                .map(|p| format!("<li><code>{}</code></li>", escape(p)))
                .collect();
            format!(
                "<details><summary>{} permissions</summary><ul>{lis}</ul></details>",
                it.permissions.len()
            )
        };
        items.push_str(&format!(
            "<li><label><input type=\"checkbox\" name=\"scope\" value=\"{}\" checked> {}</label>\
             {detail}{perms}</li>",
            escape(&it.scope),
            escape(&it.label),
        ));
    }
    let body = format!(
        "<h1>Allow access?</h1><p>The app <code>{}</code>{dev} asks to use your account \
         <code>{}</code>.</p><form method=\"post\" action=\"/oauth/authorize\">\
         <input type=\"hidden\" name=\"request_uri\" value=\"{}\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\"><ul>{items}</ul>\
         <button type=\"submit\" name=\"decision\" value=\"accept\">Allow</button>\
         <button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form>",
        escape(c.client_id),
        escape(c.account),
        escape(c.request_uri),
        escape(c.csrf),
    );
    render(
        StatusCode::OK,
        "Allow access?",
        &body,
        Script::None,
        c.form_action,
    )
}

/// One OAuth session on the account page. Every field is plain text.
pub struct SessionRow {
    pub sid: String,
    pub client_id: String,
    pub scope: String,
    pub passkey: String,
    pub created: String,
    pub refreshed: Option<String>,
}

/// The account page: the app sessions, each with a revoke button, and the passkeys.
pub fn account_page(
    hostname: &str,
    csrf: &str,
    sessions: &[SessionRow],
    passkeys: &[String],
) -> Response {
    let mut rows = String::new();
    for s in sessions {
        rows.push_str(&format!(
            "<li><code>{}</code><br><span class=\"muted\">Access: <code>{}</code><br>\
             Approved with {} on {}; last refreshed {}</span>\
             <form method=\"post\" action=\"/account/sessions/{}/revoke\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <button type=\"submit\">Revoke</button></form></li>",
            escape(&s.client_id),
            escape(&s.scope),
            escape(&s.passkey),
            escape(&s.created),
            escape(s.refreshed.as_deref().unwrap_or("never")),
            escape(&s.sid),
            escape(csrf),
        ));
    }
    if sessions.is_empty() {
        rows.push_str("<li class=\"muted\">No apps are signed in.</li>");
    }
    let keys: String = passkeys
        .iter()
        .map(|n| format!("<li>{}</li>", escape(n)))
        .collect();
    let body = format!(
        "<h1>Your account</h1><p class=\"muted\"><code>{}</code></p>\
         <h2>Apps</h2><ul>{rows}</ul><h2>Passkeys</h2><ul>{keys}</ul>",
        escape(hostname),
    );
    render(StatusCode::OK, "Your account", &body, Script::None, &[])
}

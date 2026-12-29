//! A mock of the Cloudflare DNS API v4. The records live in [`Cloud`], where the Fly
//! mock's certificates and the mock internet read them.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, Response};
use serde_json::{json, Value};

use super::{read_call, reply, serve, Call, Cloud, MockRecord};

pub const CF_TOKEN: &str = "cf-token";
/// The nameservers every zone reports, as Cloudflare's `name_servers` (B1, bug 4).
pub const NAME_SERVERS: [&str; 2] = ["ada.ns.mock.invalid", "bob.ns.mock.invalid"];

#[derive(Default)]
pub struct DnsState {
    pub calls: Vec<Call>,
    /// `(id, name)`.
    pub zones: Vec<(String, String)>,
    /// `(pattern, status, success)`: the next call whose `"{METHOD} {path}"` contains
    /// the pattern is answered with that status and `success` flag, and an error.
    pub fail_next: Vec<(String, u16, bool)>,
    /// Every zones page is full: the account's zones, then made-up ones, without end.
    pub endless_zones: bool,
    /// The token is an Account API token: `/user/tokens/verify` rejects it as
    /// Cloudflare does (it verifies only at `/accounts/{id}/tokens/verify`), and every
    /// zone and record call works.
    pub account_token: bool,
    next: u64,
}

pub struct MockCloudflare {
    pub url: String,
    pub state: Arc<Mutex<DnsState>>,
    pub cloud: Arc<Cloud>,
    task: tokio::task::JoinHandle<()>,
}

impl MockCloudflare {
    /// A mock account holding `zones` (names).
    pub async fn start(cloud: Arc<Cloud>, zones: &[&str]) -> MockCloudflare {
        let state = Arc::new(Mutex::new(DnsState {
            zones: zones
                .iter()
                .enumerate()
                .map(|(i, z)| (format!("zone{i}"), z.to_string()))
                .collect(),
            ..Default::default()
        }));
        let (s, c) = (state.clone(), cloud.clone());
        let router = axum::Router::new().fallback(move |req: Request<Body>| {
            let (s, c) = (s.clone(), c.clone());
            async move { handle(&s, &c, req).await }
        });
        let (url, task) = serve(router).await;
        MockCloudflare {
            url,
            state,
            cloud,
            task,
        }
    }

    pub fn fail_next(&self, pattern: &str, status: u16, success: bool) {
        self.state
            .lock()
            .unwrap()
            .fail_next
            .push((pattern.into(), status, success));
    }

    pub fn calls(&self) -> Vec<Call> {
        self.state.lock().unwrap().calls.clone()
    }

    /// Answer every zones page full, without end.
    pub fn endless_zones(&self) {
        self.state.lock().unwrap().endless_zones = true;
    }

    pub fn records(&self) -> Vec<MockRecord> {
        self.cloud.records.lock().unwrap().clone()
    }

    pub fn zone_id(&self, name: &str) -> String {
        self.state
            .lock()
            .unwrap()
            .zones
            .iter()
            .find(|(_, n)| n == name)
            .map(|(id, _)| id.clone())
            .unwrap()
    }
}

impl Drop for MockCloudflare {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn answer(status: u16, result: Value) -> Response<Body> {
    reply(
        status,
        &[("content-type", "application/json".into())],
        json!({"success": status < 300, "errors": [], "messages": [], "result": result})
            .to_string(),
    )
}

fn error(status: u16, code: u64, msg: &str) -> Response<Body> {
    reply(
        status,
        &[("content-type", "application/json".into())],
        json!({"success": false, "errors": [{"code": code, "message": msg}], "result": null})
            .to_string(),
    )
}

fn record_json(r: &MockRecord) -> Value {
    json!({"id": r.id, "zone_id": r.zone, "type": r.kind, "name": r.name, "content": r.content, "ttl": r.ttl, "proxied": r.proxied})
}

async fn handle(s: &Arc<Mutex<DnsState>>, c: &Arc<Cloud>, req: Request<Body>) -> Response<Body> {
    let call = read_call(req).await;
    let mut st = s.lock().unwrap();
    st.calls.push(call.clone());
    if call.header("authorization") != Some(format!("Bearer {CF_TOKEN}")) {
        return error(403, 9109, "Invalid access token");
    }
    let key = format!("{} {}", call.method, call.path);
    if let Some(i) = st
        .fail_next
        .iter()
        .position(|(p, ..)| key.contains(p.as_str()))
    {
        let (_, status, success) = st.fail_next.remove(i);
        return reply(
            status,
            &[("content-type", "application/json".into())],
            json!({"success": success, "errors": [{"code": 10000, "message": "injected"}], "result": null})
                .to_string(),
        );
    }
    let q: std::collections::BTreeMap<String, String> =
        url::form_urlencoded::parse(call.query.as_bytes())
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
    let parts: Vec<&str> = call.path.trim_start_matches('/').split('/').collect();
    let body = call.json();
    let mut records = c.records.lock().unwrap();
    match (call.method.as_str(), parts.as_slice()) {
        ("GET", ["user", "tokens", "verify"]) if st.account_token => {
            error(401, 1000, "Invalid API Token")
        }
        ("GET", ["user", "tokens", "verify"]) => {
            answer(200, json!({"id": "t", "status": "active"}))
        }
        ("GET", ["zones"]) => {
            let per: usize = q.get("per_page").and_then(|v| v.parse().ok()).unwrap_or(20);
            let page: usize = q.get("page").and_then(|v| v.parse().ok()).unwrap_or(1);
            if st.endless_zones {
                let start = per * (page.max(1) - 1);
                let page: Vec<Value> = (start..start + per)
                    .map(|i| match st.zones.get(i) {
                        Some((id, name)) => json!({"id": id, "name": name}),
                        None => {
                            json!({"id": format!("filler{i}"), "name": format!("z{i}.invalid")})
                        }
                    })
                    .collect();
                return answer(200, json!(page));
            }
            answer(
                200,
                json!(st
                    .zones
                    .iter()
                    .skip(per * (page.max(1) - 1))
                    .take(per)
                    .map(|(id, name)| {
                        json!({"id": id, "name": name, "name_servers": NAME_SERVERS})
                    })
                    .collect::<Vec<_>>()),
            )
        }
        ("GET", ["zones", zone, "dns_records"]) => answer(
            200,
            json!(records
                .iter()
                .filter(|r| r.zone == *zone && q.get("name").is_none_or(|n| *n == r.name))
                .map(record_json)
                .collect::<Vec<_>>()),
        ),
        ("POST", ["zones", zone, "dns_records"]) | ("PUT", ["zones", zone, "dns_records", _]) => {
            let kind = body["type"].as_str().unwrap_or_default().to_string();
            let name = body["name"].as_str().unwrap_or_default().to_string();
            let content = body["content"].as_str().unwrap_or_default().to_string();
            if kind == "TXT" && !content.starts_with('"') {
                return error(400, 9100, "TXT content must be quoted");
            }
            let id = match parts.get(3) {
                Some(id) => id.to_string(),
                None => {
                    st.next += 1;
                    format!("rec{}", st.next)
                }
            };
            // A CNAME stands alone at its name.
            let clash = records.iter().any(|r| {
                r.zone == *zone
                    && r.name == name
                    && r.id != id
                    && (kind == "CNAME" || r.kind == "CNAME")
            });
            if clash {
                return error(400, 81053, "a record with that host already exists");
            }
            let rec = MockRecord {
                id: id.clone(),
                zone: zone.to_string(),
                kind,
                name,
                content,
                ttl: body["ttl"].as_u64().unwrap_or(1),
                proxied: body["proxied"].as_bool().unwrap_or(false),
            };
            if call.method == "PUT" {
                let Some(r) = records.iter_mut().find(|r| r.id == id) else {
                    return error(404, 81044, "record not found");
                };
                *r = rec.clone();
            } else {
                records.push(rec.clone());
            }
            answer(200, record_json(&rec))
        }
        ("DELETE", ["zones", _zone, "dns_records", id]) => {
            let n = records.len();
            records.retain(|r| r.id != *id);
            if records.len() == n {
                return error(404, 81044, "record not found");
            }
            answer(200, json!({"id": id}))
        }
        _ => error(404, 7000, "no route"),
    }
}

//! The mock internet (a hostname reaches a runtime only through ready DNS and a ready
//! certificate) and a mock relay that crawls through it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, Response};
use futures::StreamExt;
use pdsswarm_core::frame::Frame;
use pdsswarm_device::provision::{CloudError, Net, RecordKind, Zone};
use pdsswarm_runtime::testkit::MockPlc;
use serde_json::json;

use super::{dns_ok, read_call, reply, serve, Call, Cloud, FlyState};

/// The internet as the device and the relay see it, over the mocks.
pub struct MockInternet {
    pub cloud: Arc<Cloud>,
    pub fly: Arc<Mutex<FlyState>>,
    /// Hostnames that do not answer, whatever the DNS says.
    pub down: Mutex<BTreeSet<String>>,
    /// Late authoritative answers (B1, bug 4): names starting with the prefix get that
    /// many stale answers from the zone's nameservers before the record shows.
    pub late: Mutex<Option<(String, u32)>>,
    /// Per name, the stale authoritative answers given so far.
    pub stale: Mutex<BTreeMap<String, u32>>,
    /// Names a system lookup asked before the nameservers had the record: the NXDOMAIN
    /// is cached (Cloudflare's SOA minimum is 1800 s), so they never resolve here.
    pub poisoned: Mutex<BTreeSet<String>>,
    /// In order: `lookup {name}` for each system lookup of a late name, and
    /// `auth {name} {answered}` for each authoritative query.
    pub log: Mutex<Vec<String>>,
}

impl MockInternet {
    pub fn new(cloud: Arc<Cloud>, fly: Arc<Mutex<FlyState>>) -> Arc<MockInternet> {
        Arc::new(MockInternet {
            cloud,
            fly,
            down: Mutex::new(BTreeSet::new()),
            late: Mutex::new(None),
            stale: Mutex::new(BTreeMap::new()),
            poisoned: Mutex::new(BTreeSet::new()),
            log: Mutex::new(Vec::new()),
        })
    }

    /// Names starting with `prefix` show at the zone's nameservers only after `n`
    /// stale answers, and a system lookup before then caches the NXDOMAIN.
    pub fn answer_late(&self, prefix: &str, n: u32) {
        *self.late.lock().unwrap() = Some((prefix.into(), n));
    }

    /// Whether the nameservers have `host` yet: always, unless it is a late name.
    fn propagated(&self, host: &str) -> bool {
        match &*self.late.lock().unwrap() {
            Some((prefix, n)) if host.starts_with(prefix.as_str()) => {
                self.stale.lock().unwrap().get(host).copied().unwrap_or(0) >= *n
            }
            _ => true,
        }
    }

    fn is_late(&self, host: &str) -> bool {
        matches!(&*self.late.lock().unwrap(), Some((p, _)) if host.starts_with(p.as_str()))
    }

    pub fn set_down(&self, host: &str, down: bool) {
        let mut d = self.down.lock().unwrap();
        if down {
            d.insert(host.into());
        } else {
            d.remove(host);
        }
    }

    /// The app `host`'s records lead to, if any.
    pub fn app_for(&self, host: &str) -> Option<String> {
        if let Some(app) = self.cloud.lookup(host, "CNAME").first() {
            return app.strip_suffix(".fly.dev").map(str::to_string);
        }
        let a = self.cloud.lookup(host, "A");
        let fly = self.fly.lock().unwrap();
        fly.apps
            .iter()
            .find(|(_, app)| app.ips.iter().any(|(ip, _)| a.contains(ip)))
            .map(|(n, _)| n.clone())
    }
}

#[async_trait]
impl Net for MockInternet {
    async fn url_for(&self, host: &str) -> Result<String, CloudError> {
        let nope = |why: &str| CloudError::Unreachable("net", format!("{host}: {why}"));
        if self.is_late(host) {
            self.log.lock().unwrap().push(format!("lookup {host}"));
            if !self.propagated(host) {
                self.poisoned.lock().unwrap().insert(host.into());
            }
        }
        if self.poisoned.lock().unwrap().contains(host) {
            return Err(nope("NXDOMAIN (cached)"));
        }
        if self.down.lock().unwrap().contains(host) {
            return Err(nope("down"));
        }
        let app_host = if host.ends_with(".fly.dev") {
            host.to_string()
        } else {
            let app = self.app_for(host).ok_or_else(|| nope("no record"))?;
            let has_cert = self
                .fly
                .lock()
                .unwrap()
                .apps
                .get(&app)
                .is_some_and(|a| a.certs.contains(host));
            if !has_cert || !dns_ok(&self.cloud, &app, host) {
                return Err(nope("no certificate"));
            }
            format!("{app}.fly.dev")
        };
        self.cloud
            .hosts
            .lock()
            .unwrap()
            .get(&app_host)
            .cloned()
            .ok_or_else(|| nope("nothing serving"))
    }

    /// The mock DNS's records, once a late name has given its stale answers.
    async fn authoritative(
        &self,
        zone: &Zone,
        name: &str,
        kind: RecordKind,
        content: &str,
    ) -> Result<bool, CloudError> {
        assert!(
            !zone.name_servers.is_empty(),
            "the zone's nameservers are known"
        );
        let late = self.is_late(name);
        let fresh = if late && !self.propagated(name) {
            *self.stale.lock().unwrap().entry(name.into()).or_default() += 1;
            false
        } else {
            let want = content.trim_end_matches('.');
            self.cloud
                .lookup(name, kind.as_str())
                .iter()
                .any(|c| c.trim_end_matches('.').eq_ignore_ascii_case(want))
        };
        if late {
            self.log
                .lock()
                .unwrap()
                .push(format!("auth {name} {fresh}"));
        }
        Ok(fresh)
    }
}

/// A fixed map of hostnames to URLs.
pub struct StaticNet(pub Mutex<BTreeMap<String, String>>);

#[async_trait]
impl Net for StaticNet {
    async fn url_for(&self, host: &str) -> Result<String, CloudError> {
        self.0
            .lock()
            .unwrap()
            .get(host)
            .cloned()
            .ok_or_else(|| CloudError::Unreachable("net", host.into()))
    }

    async fn authoritative(
        &self,
        _: &Zone,
        _: &str,
        _: RecordKind,
        _: &str,
    ) -> Result<bool, CloudError> {
        Ok(true)
    }
}

/// Fly's edge in front of one hostname, as a TCP connection sees it (B1, bug 3): the
/// hostname is resolved when a connection opens, as DNS is, and every request on that
/// connection goes to the app it resolved to then (each Fly app has its own IP),
/// whatever the DNS says by now. An app with nothing serving answers 502, as Fly's
/// proxy does. A pooled keep-alive connection therefore stays on the old app after the
/// hostname moves.
pub struct MockEdge {
    pub url: String,
    pub host: String,
    task: tokio::task::JoinHandle<()>,
}

impl MockEdge {
    pub async fn start(net: Arc<MockInternet>, host: &str) -> Arc<MockEdge> {
        use axum::extract::ConnectInfo;
        use std::net::SocketAddr;
        let conns: Arc<Mutex<BTreeMap<SocketAddr, Option<String>>>> = Default::default();
        let http = reqwest::Client::new();
        let h = host.to_string();
        let router = axum::Router::new().fallback(
            move |ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request<Body>| {
                let (net, conns, http, h) = (net.clone(), conns.clone(), http.clone(), h.clone());
                async move {
                    let app = conns
                        .lock()
                        .unwrap()
                        .entry(peer)
                        .or_insert_with(|| net.app_for(&h))
                        .clone();
                    let target = app.and_then(|a| {
                        net.cloud
                            .hosts
                            .lock()
                            .unwrap()
                            .get(&format!("{a}.fly.dev"))
                            .cloned()
                    });
                    let Some(target) = target else {
                        return reply(502, &[], "no Machine serves this app");
                    };
                    let call = read_call(req).await;
                    let q = if call.query.is_empty() {
                        String::new()
                    } else {
                        format!("?{}", call.query)
                    };
                    let method = reqwest::Method::from_bytes(call.method.as_bytes()).unwrap();
                    let mut rb = http.request(method, format!("{target}{}{q}", call.path));
                    for (k, v) in call.headers.iter() {
                        if k != "host" && k != "content-length" {
                            rb = rb.header(k.as_str(), v.as_bytes());
                        }
                    }
                    match rb.body(call.body).send().await {
                        Ok(r) => {
                            let status = r.status().as_u16();
                            let ct: Vec<(&str, String)> = r
                                .headers()
                                .get("content-type")
                                .and_then(|v| v.to_str().ok())
                                .map(|v| vec![("content-type", v.to_string())])
                                .unwrap_or_default();
                            let body = r.bytes().await.unwrap_or_default();
                            reply(status, &ct, body)
                        }
                        Err(_) => reply(502, &[], "the Machine did not answer"),
                    }
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Arc::new(MockEdge {
            url,
            host: host.to_string(),
            task,
        })
    }
}

impl Drop for MockEdge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The mock internet with one hostname reached through a [`MockEdge`] (a stable
/// address, as `https://{hostname}` is), every other one as [`MockInternet`] has it.
pub struct EdgeNet {
    pub edge: Arc<MockEdge>,
    pub inner: Arc<MockInternet>,
}

#[async_trait]
impl Net for EdgeNet {
    async fn url_for(&self, host: &str) -> Result<String, CloudError> {
        if host == self.edge.host {
            // As DNS would: the name resolves only while it has a record.
            self.inner.url_for(host).await?;
            return Ok(self.edge.url.clone());
        }
        self.inner.url_for(host).await
    }

    async fn authoritative(
        &self,
        zone: &Zone,
        name: &str,
        kind: RecordKind,
        content: &str,
    ) -> Result<bool, CloudError> {
        self.inner.authoritative(zone, name, kind, content).await
    }
}

/// One event a relay saw: `(hostname, kind, did, seq)`.
pub type Seen = (String, String, String, u64);

#[derive(Default)]
pub struct RelayState {
    pub calls: Vec<Call>,
    /// Hosts crawled: hostname → the URL subscribed to.
    pub hosts: BTreeMap<String, String>,
    pub accepted: Vec<Seen>,
    /// Events from a host the DID document does not name (B7).
    pub dropped: Vec<Seen>,
    /// Paths (e.g. `requestCrawl`) whose next call fails with a 502.
    pub fail_next: Vec<String>,
}

pub struct MockRelay {
    pub url: String,
    pub state: Arc<Mutex<RelayState>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockRelay {
    pub async fn start(net: Arc<dyn Net>, plc: Arc<MockPlc>) -> MockRelay {
        let state = Arc::new(Mutex::new(RelayState::default()));
        let s = state.clone();
        let router = axum::Router::new().fallback(move |req: Request<Body>| {
            let (s, net, plc) = (s.clone(), net.clone(), plc.clone());
            async move { handle(&s, net, plc, req).await }
        });
        let (url, task) = serve(router).await;
        MockRelay { url, state, task }
    }

    pub fn fail_next(&self, path_has: &str) {
        self.state.lock().unwrap().fail_next.push(path_has.into());
    }

    pub fn accepted(&self) -> Vec<Seen> {
        self.state.lock().unwrap().accepted.clone()
    }

    pub fn dropped(&self) -> Vec<Seen> {
        self.state.lock().unwrap().dropped.clone()
    }

    pub fn crawls(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|c| c.path.ends_with("requestCrawl"))
            .map(|c| {
                c.json()["hostname"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            })
            .collect()
    }
}

impl Drop for MockRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn xrpc_error(status: u16, error: &str) -> Response<Body> {
    reply(
        status,
        &[("content-type", "application/json".into())],
        json!({"error": error, "message": error}).to_string(),
    )
}

fn frame_parts(f: &Frame) -> Option<(&'static str, String, u64)> {
    Some(match f {
        Frame::Commit { seq, repo, .. } => ("commit", repo.clone(), *seq),
        Frame::Sync { seq, did, .. } => ("sync", did.clone(), *seq),
        Frame::Identity { seq, did, .. } => ("identity", did.clone(), *seq),
        Frame::Account { seq, did, .. } => ("account", did.clone(), *seq),
        _ => return None,
    })
}

/// Connect to `url`'s firehose from the start of its retained window (`cursor=0`, as a
/// relay backfills a host it is asked to crawl), before `requestCrawl` answers, then
/// read it in the background.
async fn subscribe(s: Arc<Mutex<RelayState>>, plc: Arc<MockPlc>, host: String, url: String) {
    let ws = url.replacen("http://", "ws://", 1);
    let Ok((stream, _)) = tokio_tungstenite::connect_async(format!(
        "{ws}/xrpc/com.atproto.sync.subscribeRepos?cursor=0"
    ))
    .await
    else {
        return;
    };
    tokio::spawn(read_firehose(s, plc, host, stream));
}

async fn read_firehose(
    s: Arc<Mutex<RelayState>>,
    plc: Arc<MockPlc>,
    host: String,
    mut stream: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) {
    while let Some(Ok(msg)) = stream.next().await {
        let tokio_tungstenite::tungstenite::Message::Binary(b) = msg else {
            continue;
        };
        let Ok(f) = Frame::decode(&b) else { continue };
        let Some((kind, did, seq)) = frame_parts(&f) else {
            continue;
        };
        let named = plc
            .get(&did)
            .and_then(|d| d.pds_endpoint)
            .is_some_and(|e| e == format!("https://{host}"));
        let seen = (host.clone(), kind.to_string(), did, seq);
        let mut st = s.lock().unwrap();
        if named {
            st.accepted.push(seen);
        } else {
            st.dropped.push(seen);
        }
    }
}

async fn handle(
    s: &Arc<Mutex<RelayState>>,
    net: Arc<dyn Net>,
    plc: Arc<MockPlc>,
    req: Request<Body>,
) -> Response<Body> {
    let call = read_call(req).await;
    {
        let mut st = s.lock().unwrap();
        st.calls.push(call.clone());
        if let Some(i) = st
            .fail_next
            .iter()
            .position(|p| call.path.contains(p.as_str()))
        {
            st.fail_next.remove(i);
            return xrpc_error(502, "InjectedFailure");
        }
    }
    match call.path.as_str() {
        "/xrpc/com.atproto.sync.requestCrawl" => {
            let host = call.json()["hostname"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let Ok(url) = net.url_for(&host).await else {
                return xrpc_error(400, "HostNotFound");
            };
            let ok = super::get_ok(&format!("{url}/xrpc/com.atproto.server.describeServer")).await;
            if !ok {
                return xrpc_error(400, "HostNotFound");
            }
            let fresh =
                s.lock().unwrap().hosts.insert(host.clone(), url.clone()) != Some(url.clone());
            if fresh {
                subscribe(s.clone(), plc, host, url).await;
            }
            reply(200, &[("content-type", "application/json".into())], "{}")
        }
        "/xrpc/com.atproto.sync.getHostStatus" => {
            let host = url::form_urlencoded::parse(call.query.as_bytes())
                .find(|(k, _)| k == "hostname")
                .map(|(_, v)| v.to_string())
                .unwrap_or_default();
            if !s.lock().unwrap().hosts.contains_key(&host) {
                return xrpc_error(400, "HostNotFound");
            }
            reply(
                200,
                &[("content-type", "application/json".into())],
                json!({"hostname": host, "seq": 0, "accountCount": 1, "status": "active"})
                    .to_string(),
            )
        }
        _ => xrpc_error(404, "MethodNotImplemented"),
    }
}

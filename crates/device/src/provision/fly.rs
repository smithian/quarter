//! Fly Machines: apps, Machines, secrets, IPs and custom-hostname certificates, over
//! the REST API (`https://api.machines.dev`), with the user's own registry.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::image::{ImageError, Registry};
use super::{
    check_base, CertStatus, CloudError, Compute, Health, Ip, Machine, MachineSpec, Region,
};

const SERVICE: &str = "fly";
/// The runtime's port inside the Machine.
pub const INTERNAL_PORT: u16 = 2583;
pub const MACHINE_NAME: &str = "runtime";
/// The runtime's health check, as Fly runs it against the Machine (Q1): every
/// `CHECK_INTERVAL`, failing after `CHECK_TIMEOUT`, not counted for `CHECK_GRACE`
/// after a start (the runtime opens its bucket first).
pub const CHECK_PATH: &str = "/xrpc/com.atproto.server.describeServer";
pub const CHECK_INTERVAL: &str = "15s";
pub const CHECK_TIMEOUT: &str = "5s";
pub const CHECK_GRACE: &str = "60s";
/// How long a destroy may take before the step gives up (and is retried).
const DESTROY_TIMEOUT: Duration = Duration::from_secs(180);

/// The advice a closed configured region's refusal ends with
/// ([`CloudError::RegionClosed`]).
const CONFIGURE_ANOTHER: &str = "configure another region (or none, for Fly's nearest)";

pub struct Fly {
    api: url::Url,
    registry_base: String,
    registry_host: String,
    /// Fly's GraphQL API: only to resolve `org` to its slug.
    graphql: url::Url,
    /// The organization as configured: a slug, or an alias such as `personal`.
    org: String,
    /// `org`'s own slug, the one an app's `organization.slug` reports, once resolved.
    org_slug: std::sync::Mutex<Option<String>>,
    token: Zeroizing<String>,
    http: reqwest::Client,
    poll: Duration,
}

fn unreachable(e: impl std::fmt::Display) -> CloudError {
    CloudError::Unreachable(SERVICE, e.to_string())
}

impl Fly {
    pub fn new(
        api: &str,
        graphql: &str,
        registry: &str,
        org: &str,
        token: Zeroizing<String>,
    ) -> Result<Fly, CloudError> {
        let api = check_base(api).map_err(CloudError::Invalid)?;
        let graphql = check_base(graphql).map_err(CloudError::Invalid)?;
        let reg = check_base(registry).map_err(CloudError::Invalid)?;
        let registry_host = match reg.port() {
            Some(p) => format!("{}:{p}", reg.host_str().unwrap_or_default()),
            None => reg.host_str().unwrap_or_default().to_string(),
        };
        Ok(Fly {
            api,
            registry_base: registry.trim_end_matches('/').to_string(),
            registry_host,
            graphql,
            org: org.to_string(),
            org_slug: std::sync::Mutex::new(None),
            token,
            http: crate::http::client(crate::http::Config::provider(Duration::from_secs(90)))
                .map_err(unreachable)?,
            poll: Duration::from_secs(2),
        })
    }

    /// How often a wait polls (tests shorten it).
    pub fn with_poll(mut self, poll: Duration) -> Fly {
        self.poll = poll;
        self
    }

    fn auth(&self) -> String {
        if self.token.starts_with("FlyV1 ") {
            self.token.to_string()
        } else {
            format!("Bearer {}", self.token.as_str())
        }
    }

    /// One call; a non-2xx answer is [`CloudError::Api`] with Fly's `status` code.
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, CloudError> {
        let bytes = body
            .map(|b| serde_json::to_vec(&b))
            .transpose()
            .map_err(|e| CloudError::Invalid(e.to_string()))?;
        self.call_bytes(method, path, bytes).await
    }

    /// `call` with a JSON body already serialized (moved into the request, so a secret
    /// in it has no other plain copy).
    async fn call_bytes(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Value, CloudError> {
        let url = self
            .api
            .join(path)
            .map_err(|e| CloudError::Invalid(e.to_string()))?;
        let mut rb = self
            .http
            .request(method, url)
            .header(reqwest::header::AUTHORIZATION, self.auth());
        if let Some(b) = body {
            rb = rb
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(b);
        }
        let r = rb.send().await.map_err(unreachable)?;
        let status = r.status().as_u16();
        let text = r.text().await.map_err(unreachable)?;
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if !(200..300).contains(&status) {
            return Err(CloudError::Api {
                service: SERVICE,
                status,
                code: v["status"].as_str().map(str::to_string),
                body: text,
            });
        }
        Ok(v)
    }

    /// The configured organization's own slug: what Fly reports as an app's
    /// `organization.slug`. The configured name may be an alias (`personal`, which
    /// `fly orgs list` shows and creating an app accepts), which only Fly's GraphQL
    /// API resolves (`rawSlug`); asked once per adapter.
    pub async fn org_slug(&self) -> Result<String, CloudError> {
        if let Some(s) = self.org_slug.lock().unwrap().clone() {
            return Ok(s);
        }
        let body = json!({
            "query": "query($slug: String!) { organization(slug: $slug) { slug rawSlug } }",
            "variables": {"slug": self.org},
        });
        let r = self
            .http
            .post(self.graphql.clone())
            .header(reqwest::header::AUTHORIZATION, self.auth())
            .json(&body)
            .send()
            .await
            .map_err(unreachable)?;
        let status = r.status().as_u16();
        let text = r.text().await.map_err(unreachable)?;
        if !(200..300).contains(&status) {
            return Err(CloudError::Api {
                service: SERVICE,
                status,
                code: None,
                body: text,
            });
        }
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let slug = match v["data"]["organization"]["rawSlug"].as_str() {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => {
                return Err(CloudError::Invalid(format!(
                    "Fly does not resolve the organization {:?} for this token: {text}",
                    self.org
                )))
            }
        };
        *self.org_slug.lock().unwrap() = Some(slug.clone());
        Ok(slug)
    }

    /// An app's Machines, a 404 an error rather than none.
    async fn machines_strict(&self, app: &str) -> Result<Vec<Machine>, CloudError> {
        let v = self.get(&format!("/v1/apps/{app}/machines")).await?;
        Ok(v.as_array()
            .map(|a| a.iter().map(parse_machine).collect())
            .unwrap_or_default())
    }

    async fn get(&self, path: &str) -> Result<Value, CloudError> {
        self.call(reqwest::Method::GET, path, None).await
    }

    /// `path`'s answer, or `None` on a 404.
    async fn get_opt(&self, path: &str) -> Result<Option<Value>, CloudError> {
        match self.get(path).await {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.status() == Some(404) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn machine_body(&self, spec: &MachineSpec, region: &str) -> Value {
        json!({
            "name": MACHINE_NAME,
            "region": region,
            "min_secrets_version": spec.min_secrets_version,
            "image_pins": {spec.image.clone(): spec.image_digest},
            "config": {
                "image": spec.image,
                "env": spec.env,
                "guest": {"cpu_kind": "shared", "cpus": 1, "memory_mb": 512},
                "services": [{
                    "protocol": "tcp",
                    "internal_port": INTERNAL_PORT,
                    "autostop": "off",
                    "autostart": false,
                    "checks": [{
                        "type": "http",
                        "protocol": "http",
                        "method": "GET",
                        "path": CHECK_PATH,
                        "interval": CHECK_INTERVAL,
                        "timeout": CHECK_TIMEOUT,
                        "grace_period": CHECK_GRACE,
                    }],
                    "ports": [
                        {"port": 443, "handlers": ["tls", "http"]},
                        {"port": 80, "handlers": ["http"], "force_https": true},
                    ],
                }],
                "restart": {"policy": "always"},
            },
        })
    }

    async fn destroy_machine(&self, app: &str, id: &str) -> Result<(), CloudError> {
        match self
            .call(
                reqwest::Method::DELETE,
                &format!("/v1/apps/{app}/machines/{id}?force=true"),
                None,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.status() == Some(404) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Every region Fly lists, open or not, and its nearest.
    async fn all_regions(&self) -> Result<(Vec<FlyRegion>, String), CloudError> {
        let v = self.get("/v1/platform/regions").await?;
        let regions = v["Regions"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|r| FlyRegion {
                        region: Region {
                            code: r["code"].as_str().unwrap_or_default().to_string(),
                            geo: r["geo_region"].as_str().unwrap_or_default().to_string(),
                            latitude: r["latitude"].as_f64().unwrap_or_default(),
                            longitude: r["longitude"].as_f64().unwrap_or_default(),
                        },
                        deprecated: r["deprecated"].as_bool() == Some(true),
                        paid: r["requires_paid_plan"].as_bool() == Some(true),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let nearest = v["nearest"].as_str().unwrap_or_default().to_string();
        Ok((regions, nearest))
    }

    /// The regions to try, in order: the open regions (neither deprecated nor
    /// paid-only) of the geo of `first` (or of Fly's nearest), `first` itself first and
    /// the rest by distance from it. A configured `first` that is not open is refused;
    /// a nearest that is not open is skipped (the live check's nearest, `ewr`, was
    /// deprecated), so a closed region is never asked for.
    async fn region_order(&self, first: Option<&str>) -> Result<Vec<String>, CloudError> {
        let (all, nearest) = self.all_regions().await?;
        let start = match first {
            Some(code) => {
                let r = all.iter().find(|r| r.region.code == code).ok_or_else(|| {
                    CloudError::Invalid(format!(
                        "{code} is not a Fly region: name one of `fly platform regions`"
                    ))
                })?;
                if let Some(why) = r.closed() {
                    return Err(CloudError::RegionClosed {
                        why: format!("the Fly region {code} {why} and cannot have new Machines"),
                        advice: CONFIGURE_ANOTHER,
                    });
                }
                r
            }
            None => all
                .iter()
                .find(|r| r.region.code == nearest)
                .ok_or_else(|| {
                    CloudError::Invalid(format!(
                        "Fly's nearest region {nearest:?} is not in its region list"
                    ))
                })?,
        };
        let open = open_near(&all, start);
        if open.is_empty() {
            return Err(CloudError::RegionClosed {
                why: format!(
                    "Fly's nearest region {nearest} is closed to new Machines and its geo \
                     ({}) has no open region",
                    start.region.geo
                ),
                advice: "configure a region",
            });
        }
        Ok(open)
    }
}

/// The open regions of `start`'s geo: `start` itself first if it is open, the rest by
/// distance from it.
fn open_near(all: &[FlyRegion], start: &FlyRegion) -> Vec<String> {
    let mut open: Vec<&FlyRegion> = all
        .iter()
        .filter(|r| r.closed().is_none() && r.region.geo == start.region.geo)
        .collect();
    open.sort_by(|a, b| {
        (a.region.code != start.region.code)
            .cmp(&(b.region.code != start.region.code))
            .then(km(&start.region, &a.region).total_cmp(&km(&start.region, &b.region)))
    });
    open.into_iter().map(|r| r.region.code.clone()).collect()
}

/// A region as Fly lists it, with whether it takes new Machines.
struct FlyRegion {
    region: Region,
    deprecated: bool,
    paid: bool,
}

impl FlyRegion {
    /// Why no Machine can be made here, if none can.
    fn closed(&self) -> Option<&'static str> {
        if self.deprecated {
            Some("is deprecated")
        } else if self.paid {
            Some("needs a paid plan")
        } else {
            None
        }
    }
}

/// The great-circle distance between two regions, in km.
fn km(a: &Region, b: &Region) -> f64 {
    let (la1, la2) = (a.latitude.to_radians(), b.latitude.to_radians());
    let dla = la2 - la1;
    let dlo = (b.longitude - a.longitude).to_radians();
    let h = (dla / 2.0).sin().powi(2) + la1.cos() * la2.cos() * (dlo / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.sqrt().min(1.0).asin()
}

fn parse_machine(v: &Value) -> Machine {
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    Machine {
        id: s("id"),
        name: s("name"),
        state: s("state"),
        region: s("region"),
        image_digest: v["image_ref"]["digest"].as_str().map(str::to_string),
    }
}

fn parse_ip(v: &Value) -> Ip {
    let ip = v["ip"].as_str().unwrap_or_default().to_string();
    let kind = if v["shared"].as_bool() == Some(true) {
        "shared_v4"
    } else if ip.to_ascii_lowercase().starts_with("fdaa:") {
        "private_v6"
    } else if ip.contains(':') {
        "v6"
    } else {
        "v4"
    };
    Ip {
        ip,
        kind: kind.into(),
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// S15: ready means ownership verified and a certificate issued, in either form Fly
/// reports it (`status: "Ready"`, or an `active` entry).
pub fn parse_cert(v: &Value) -> CertStatus {
    let configured = v["configured"].as_bool() == Some(true);
    let issued = v["status"].as_str() == Some("Ready")
        || v["certificates"]
            .as_array()
            .is_some_and(|c| c.iter().any(|e| e["status"].as_str() == Some("active")));
    let req = &v["dns_requirements"];
    let pair = |o: &Value, val: &str| match (o["name"].as_str(), o[val].as_str()) {
        (Some(n), Some(t)) => Some((n.to_string(), t.to_string())),
        _ => None,
    };
    CertStatus {
        ready: configured && issued,
        cname_target: req["cname"].as_str().map(str::to_string),
        acme_challenge: pair(&req["acme_challenge"], "target"),
        ownership: pair(&req["ownership"], "app_value"),
        a: strings(&req["a"]),
        aaaa: strings(&req["aaaa"]),
        errors: v["validation_errors"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|e| {
                        e["message"]
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| e.to_string())
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }
}

#[async_trait]
impl Compute for Fly {
    async fn create_app(&self, name: &str) -> Result<(), CloudError> {
        let body = json!({"name": name, "org_slug": self.org, "idempotency_key": name});
        match self
            .call(reqwest::Method::POST, "/v1/apps", Some(body))
            .await
        {
            Ok(_) => Ok(()),
            // A retry after a lost answer: the app is ours already.
            Err(e) if e.code() == Some("name_taken") && self.app_exists(name).await? => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn app_exists(&self, name: &str) -> Result<bool, CloudError> {
        let Some(v) = self.get_opt(&format!("/v1/apps/{name}")).await? else {
            return Ok(false);
        };
        // Compared with the organization's own slug too: the configured name may be an
        // alias, which an app never reports (B1, bug 2).
        match v["organization"]["slug"].as_str() {
            Some(s) if s == self.org => Ok(true),
            Some(s) if !s.is_empty() => Ok(s == self.org_slug().await?),
            _ => Ok(false),
        }
    }

    async fn account(&self) -> Result<String, CloudError> {
        self.org_slug().await
    }

    async fn app_found(&self, name: &str) -> Result<bool, CloudError> {
        Ok(self.get_opt(&format!("/v1/apps/{name}")).await?.is_some())
    }

    async fn destroy_app(&self, name: &str) -> Result<(), CloudError> {
        if self.get_opt(&format!("/v1/apps/{name}")).await?.is_none() {
            return Ok(());
        }
        self.destroy_machines(name).await?;
        match self
            .call(reqwest::Method::DELETE, &format!("/v1/apps/{name}"), None)
            .await
        {
            Ok(_) => {}
            Err(e) if e.status() == Some(404) => return Ok(()),
            Err(e) => return Err(e),
        }
        let deadline = tokio::time::Instant::now() + DESTROY_TIMEOUT;
        while self.get_opt(&format!("/v1/apps/{name}")).await?.is_some() {
            if tokio::time::Instant::now() >= deadline {
                return Err(CloudError::Timeout(format!("deleting app {name}")));
            }
            tokio::time::sleep(self.poll).await;
        }
        Ok(())
    }

    async fn set_secrets(
        &self,
        app: &str,
        secrets: BTreeMap<String, Zeroizing<String>>,
    ) -> Result<u64, CloudError> {
        // Serialized straight from the zeroizing values: the request body is the one
        // plain copy, and it goes with the request.
        #[derive(serde::Serialize)]
        struct Body<'a> {
            values: BTreeMap<&'a str, &'a str>,
        }
        let body = Body {
            values: secrets
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect(),
        };
        let bytes = serde_json::to_vec(&body).map_err(|e| CloudError::Invalid(e.to_string()))?;
        drop(body);
        let v = self
            .call_bytes(
                reqwest::Method::POST,
                &format!("/v1/apps/{app}/secrets"),
                Some(bytes),
            )
            .await?;
        v["version"]
            .as_u64()
            .ok_or_else(|| CloudError::Invalid("secrets answer without a version".into()))
    }

    async fn machines(&self, app: &str) -> Result<Vec<Machine>, CloudError> {
        Ok(self
            .get_opt(&format!("/v1/apps/{app}/machines"))
            .await?
            .and_then(|v| v.as_array().map(|a| a.iter().map(parse_machine).collect()))
            .unwrap_or_default())
    }

    async fn create_machine(&self, app: &str, spec: &MachineSpec) -> Result<Machine, CloudError> {
        let mut last = None;
        for region in self.region_order(spec.region.as_deref()).await? {
            match self
                .call(
                    reqwest::Method::POST,
                    &format!("/v1/apps/{app}/machines"),
                    Some(self.machine_body(spec, &region)),
                )
                .await
            {
                Ok(v) => {
                    let m = parse_machine(&v);
                    if m.image_digest.as_deref() != Some(spec.image_digest.as_str()) {
                        self.destroy_machine(app, &m.id).await?;
                        return Err(CloudError::Invalid(format!(
                            "Machine {} runs {:?}, not the pushed {}",
                            m.id, m.image_digest, spec.image_digest
                        )));
                    }
                    return Ok(m);
                }
                Err(e) if e.code() == Some("insufficient_capacity") => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| CloudError::Invalid("no region to try".into())))
    }

    async fn machine_health(&self, app: &str) -> Health {
        let list = match self.get(&format!("/v1/apps/{app}/machines")).await {
            Ok(v) => v,
            Err(e) => return Health::Unknown(format!("Fly's Machines API: {e}")),
        };
        let all = list.as_array().cloned().unwrap_or_default();
        let started: Vec<&Value> = all.iter().filter(|m| m["state"] == "started").collect();
        if started.is_empty() {
            let states: Vec<&str> = all.iter().filter_map(|m| m["state"].as_str()).collect();
            return Health::Unhealthy(format!("no Machine of {app} is started ({states:?})"));
        }
        let mut seen = false;
        for m in started {
            for c in m["checks"].as_array().into_iter().flatten() {
                seen = true;
                let status = c["status"].as_str().unwrap_or("unknown");
                if status != "passing" {
                    return Health::Unhealthy(format!(
                        "Machine {}'s check {} is {status}: {}",
                        m["id"].as_str().unwrap_or("?"),
                        c["name"].as_str().unwrap_or("?"),
                        c["output"].as_str().unwrap_or(""),
                    ));
                }
            }
        }
        if !seen {
            return Health::Unknown(format!("Fly reports no health check for {app}"));
        }
        Health::Healthy
    }

    async fn destroy_machines(&self, app: &str) -> Result<(), CloudError> {
        // Listed strictly: a 404 here (an app this token cannot see) confirms nothing.
        for m in self.machines_strict(app).await? {
            if m.state != "destroyed" {
                self.destroy_machine(app, &m.id).await?;
            }
        }
        let deadline = tokio::time::Instant::now() + DESTROY_TIMEOUT;
        loop {
            let left: Vec<Machine> = self
                .machines_strict(app)
                .await?
                .into_iter()
                .filter(|m| m.state != "destroyed")
                .collect();
            if left.is_empty() {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(CloudError::Timeout(format!(
                    "{} Machine(s) of {app} not destroyed",
                    left.len()
                )));
            }
            tokio::time::sleep(self.poll).await;
        }
    }

    async fn wait(
        &self,
        app: &str,
        id: &str,
        state: &str,
        timeout: Duration,
    ) -> Result<(), CloudError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let secs = left.as_secs().clamp(1, 60);
            match self
                .get(&format!(
                    "/v1/apps/{app}/machines/{id}/wait?state={state}&timeout={secs}"
                ))
                .await
            {
                Ok(_) => return Ok(()),
                Err(e) if e.status() == Some(408) => {}
                Err(e) => return Err(e),
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(CloudError::Timeout(format!("Machine {id} to be {state}")));
            }
            tokio::time::sleep(self.poll).await;
        }
    }

    async fn ips(&self, app: &str) -> Result<Vec<Ip>, CloudError> {
        let v = self.get(&format!("/v1/apps/{app}/ip_assignments")).await?;
        Ok(v["ips"]
            .as_array()
            .map(|a| a.iter().map(parse_ip).collect())
            .unwrap_or_default())
    }

    async fn assign_ips(&self, app: &str) -> Result<Vec<Ip>, CloudError> {
        let have = self.ips(app).await?;
        for kind in ["shared_v4", "v6"] {
            if !have.iter().any(|i| i.kind == kind) {
                self.call(
                    reqwest::Method::POST,
                    &format!("/v1/apps/{app}/ip_assignments"),
                    Some(json!({"type": kind})),
                )
                .await?;
            }
        }
        self.ips(app).await
    }

    async fn add_cert(&self, app: &str, hostname: &str) -> Result<CertStatus, CloudError> {
        if let Some(c) = self.cert(app, hostname).await? {
            return Ok(c);
        }
        let v = self
            .call(
                reqwest::Method::POST,
                &format!("/v1/apps/{app}/certificates/acme"),
                Some(json!({"hostname": hostname})),
            )
            .await?;
        Ok(parse_cert(&v))
    }

    async fn cert(&self, app: &str, hostname: &str) -> Result<Option<CertStatus>, CloudError> {
        Ok(self
            .get_opt(&format!("/v1/apps/{app}/certificates/{hostname}"))
            .await?
            .map(|v| parse_cert(&v)))
    }

    fn app_host(&self, app: &str) -> String {
        format!("{app}.fly.dev")
    }

    fn image_ref(&self, app: &str, tag: &str) -> String {
        format!("{}/{app}:{tag}", self.registry_host)
    }

    fn registry(&self) -> Result<Registry, ImageError> {
        Registry::fly(&self.registry_base, &self.token)
    }

    async fn regions(&self) -> Result<(Vec<Region>, String), CloudError> {
        let (all, nearest) = self.all_regions().await?;
        let open = all
            .into_iter()
            .filter(|r| r.closed().is_none())
            .map(|r| r.region)
            .collect();
        Ok((open, nearest))
    }

    async fn check_region(&self, region: Option<&str>) -> Result<(), CloudError> {
        self.region_order(region).await.map(|_| ())
    }

    async fn settle_region(
        &self,
        asked: Option<&str>,
        old: Option<&str>,
    ) -> Result<Option<String>, CloudError> {
        if let Some(code) = asked {
            self.region_order(Some(code)).await?;
            return Ok(Some(code.to_string()));
        }
        if let Some(code) = old {
            let (all, _) = self.all_regions().await?;
            // A region Fly no longer lists at all has no geo to stay in: Fly's nearest.
            if let Some(r) = all.iter().find(|r| r.region.code == code) {
                return match open_near(&all, r).into_iter().next() {
                    Some(c) => Ok(Some(c)),
                    None => Err(CloudError::RegionClosed {
                        why: format!(
                            "the Fly region {code} {} and its geo ({}) has no open region",
                            r.closed().unwrap_or("is closed"),
                            r.region.geo
                        ),
                        advice: "name one with --region",
                    }),
                };
            }
        }
        self.region_order(None).await?;
        Ok(None)
    }

    async fn check_token(&self) -> Result<(), CloudError> {
        self.get(&format!("/v1/apps?org_slug={}", self.org))
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(code: &str, geo: &str, latitude: f64, longitude: f64) -> FlyRegion {
        FlyRegion {
            region: Region {
                code: code.into(),
                geo: geo.into(),
                latitude,
                longitude,
            },
            deprecated: false,
            paid: false,
        }
    }

    /// Great-circle distances between airports, as published (to within 0.1%).
    #[test]
    fn km_is_the_great_circle_distance() {
        let lhr = at("lhr", "eu", 51.47, -0.45);
        let iad = at("iad", "na", 38.95, -77.45);
        let ewr = at("ewr", "na", 40.69, -74.17);
        let syd = at("syd", "oc", -33.95, 151.18);
        let gru = at("gru", "sa", -23.43, -46.47);
        let nrt = at("nrt", "as", 35.76, 140.39);
        for (a, b, want) in [
            (&lhr, &iad, 5901.8),
            (&iad, &ewr, 340.4),
            (&syd, &gru, 13367.2),
            (&lhr, &nrt, 9591.8),
            (&ewr, &syd, 15981.0),
        ] {
            let got = km(&a.region, &b.region);
            let (x, y) = (&a.region.code, &b.region.code);
            assert!((got - want).abs() < want * 0.001, "{x} to {y}: {got}");
            assert!((km(&b.region, &a.region) - got).abs() < 1e-6, "{y} to {x}");
        }
        assert_eq!(km(&lhr.region, &lhr.region), 0.0);
    }

    /// A geo's open regions: the one asked for first, then the nearest.
    #[test]
    fn open_near_orders_by_distance() {
        let mut closed = at("bos", "na", 42.36, -71.01);
        closed.deprecated = true;
        let all = vec![
            at("sea", "na", 47.45, -122.31),
            at("ord", "na", 41.98, -87.90),
            at("iad", "na", 38.95, -77.45),
            closed,
            at("lhr", "eu", 51.47, -0.45),
            at("ewr", "na", 40.69, -74.17),
        ];
        assert_eq!(open_near(&all, &all[2]), ["iad", "ewr", "ord", "sea"]);
        assert_eq!(open_near(&all, &all[0]), ["sea", "ord", "iad", "ewr"]);
    }
}

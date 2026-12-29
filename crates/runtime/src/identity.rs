//! DID resolution: the PLC directory's operation-state view of a `did:plc`.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::{json, Value};

/// What the runtime needs from a DID document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DidData {
    pub did: String,
    /// Priority-ordered did:keys; `[0]` is the primary.
    pub rotation_keys: Vec<String>,
    /// `verificationMethods.atproto`, the repo signing key, as a did:key.
    pub atproto_key: String,
    /// The first `at://` entry of `alsoKnownAs`, without the prefix.
    pub handle: Option<String>,
    /// `services.atproto_pds.endpoint`.
    pub pds_endpoint: Option<String>,
    /// The other entries of `services`, by id (no `#`): proxy targets.
    pub services: BTreeMap<String, Service>,
}

/// A DID document service entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub ty: String,
    pub endpoint: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("DID not found")]
    NotFound,
    #[error("malformed DID data: {0}")]
    Malformed(String),
    #[error("resolution failed: {0}")]
    Network(String),
}

impl DidData {
    /// From PLC's `/{did}/data` JSON.
    pub fn from_plc_data(v: &Value) -> Result<DidData, ResolveError> {
        let bad = |m: &str| ResolveError::Malformed(m.to_string());
        let did = v["did"].as_str().ok_or_else(|| bad("did"))?.to_string();
        let atproto_key = v["verificationMethods"]["atproto"]
            .as_str()
            .ok_or_else(|| bad("verificationMethods.atproto"))?
            .to_string();
        let rotation_keys = v["rotationKeys"]
            .as_array()
            .ok_or_else(|| bad("rotationKeys"))?
            .iter()
            .map(|k| {
                k.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| bad("rotationKeys"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let handle = v["alsoKnownAs"].as_array().and_then(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .find_map(|s| s.strip_prefix("at://"))
                .map(str::to_string)
        });
        let pds_endpoint = v["services"]["atproto_pds"]["endpoint"]
            .as_str()
            .map(str::to_string);
        let mut services = BTreeMap::new();
        for (id, sv) in v["services"].as_object().into_iter().flatten() {
            if id == "atproto_pds" {
                continue;
            }
            let (Some(ty), Some(endpoint)) = (sv["type"].as_str(), sv["endpoint"].as_str()) else {
                return Err(bad("services"));
            };
            services.insert(
                id.clone(),
                Service {
                    ty: ty.to_string(),
                    endpoint: endpoint.to_string(),
                },
            );
        }
        Ok(DidData {
            did,
            rotation_keys,
            atproto_key,
            handle,
            pds_endpoint,
            services,
        })
    }

    /// From a W3C DID document (as `did:web` serves one), which must be `did`'s. The
    /// `atproto` key must be a `Multikey`; a document lists no rotation keys.
    pub fn from_did_document(doc: &Value, did: &str) -> Result<DidData, ResolveError> {
        let bad = |m: &str| ResolveError::Malformed(m.to_string());
        if doc["id"].as_str() != Some(did) {
            return Err(bad("document id does not match"));
        }
        let is_id = |v: &Value, frag: &str| {
            v["id"]
                .as_str()
                .is_some_and(|i| i == format!("#{frag}") || i == format!("{did}#{frag}"))
        };
        let vm = doc["verificationMethod"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|v| is_id(v, "atproto"))
            .ok_or_else(|| bad("no atproto verification method"))?;
        if vm["type"] != "Multikey" {
            return Err(bad("the atproto verification method is not a Multikey"));
        }
        let mb = vm["publicKeyMultibase"]
            .as_str()
            .filter(|m| m.starts_with('z'))
            .ok_or_else(|| bad("publicKeyMultibase"))?;
        let handle = doc["alsoKnownAs"].as_array().and_then(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .find_map(|s| s.strip_prefix("at://"))
                .map(str::to_string)
        });
        let mut pds_endpoint = None;
        let mut services = BTreeMap::new();
        for sv in doc["service"].as_array().into_iter().flatten() {
            let (Some(id), Some(ty), Some(endpoint)) = (
                sv["id"].as_str(),
                sv["type"].as_str(),
                sv["serviceEndpoint"].as_str(),
            ) else {
                continue;
            };
            let id = id.strip_prefix(did).unwrap_or(id);
            let Some(id) = id.strip_prefix('#') else {
                continue;
            };
            if id == "atproto_pds" {
                if ty == "AtprotoPersonalDataServer" {
                    pds_endpoint = Some(endpoint.to_string());
                }
                continue;
            }
            services.insert(
                id.to_string(),
                Service {
                    ty: ty.to_string(),
                    endpoint: endpoint.to_string(),
                },
            );
        }
        Ok(DidData {
            did: did.to_string(),
            rotation_keys: Vec::new(),
            atproto_key: format!("did:key:{mb}"),
            handle,
            pds_endpoint,
            services,
        })
    }

    /// The `/{did}/data` JSON for this state.
    pub fn to_plc_data(&self) -> Value {
        let mut services = json!({});
        for (id, sv) in &self.services {
            services[id] = json!({"type": sv.ty, "endpoint": sv.endpoint});
        }
        if let Some(e) = &self.pds_endpoint {
            services["atproto_pds"] = json!({"type": "AtprotoPersonalDataServer", "endpoint": e});
        }
        json!({
            "did": self.did,
            "verificationMethods": {"atproto": self.atproto_key},
            "rotationKeys": self.rotation_keys,
            "alsoKnownAs": self.handle.iter().map(|h| format!("at://{h}")).collect::<Vec<_>>(),
            "services": services,
        })
    }
}

#[async_trait]
pub trait DidResolver: Send + Sync {
    async fn resolve(&self, did: &str) -> Result<DidData, ResolveError>;
}

/// Reads `GET {base_url}/{did}/data`.
pub struct PlcResolver {
    base_url: String,
    http: reqwest::Client,
}

impl PlcResolver {
    pub fn new(base_url: &str) -> PlcResolver {
        PlcResolver {
            base_url: base_url.trim_end_matches('/').to_string(),
            http: reqwest::Client::new(),
        }
    }
}

#[async_trait]
impl DidResolver for PlcResolver {
    async fn resolve(&self, did: &str) -> Result<DidData, ResolveError> {
        let net = |e: reqwest::Error| ResolveError::Network(e.to_string());
        let resp = self
            .http
            .get(format!("{}/{did}/data", self.base_url))
            .send()
            .await
            .map_err(net)?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(ResolveError::NotFound);
        }
        let v: Value = resp
            .error_for_status()
            .map_err(net)?
            .json()
            .await
            .map_err(net)?;
        let d = DidData::from_plc_data(&v)?;
        if d.did != did {
            return Err(ResolveError::Malformed("did does not match".into()));
        }
        Ok(d)
    }
}

/// `did:plc` through `plc`, `did:web` through its `/.well-known/did.json`, fetched
/// with the OAuth fetch policy (no redirects, 1 MiB, 10 s, `targets`).
pub struct DidDocResolver {
    plc: std::sync::Arc<dyn DidResolver>,
    http: reqwest::Client,
    targets: crate::proxy::ProxyTargets,
    allow_http: bool,
}

impl DidDocResolver {
    pub fn new(
        plc: std::sync::Arc<dyn DidResolver>,
        targets: crate::proxy::ProxyTargets,
    ) -> DidDocResolver {
        DidDocResolver {
            plc,
            http: crate::oauth::fetch_client(targets),
            targets,
            allow_http: false,
        }
    }

    /// Fetch `did:web` documents over `http://`: for local mocks.
    pub fn allow_http(mut self) -> DidDocResolver {
        self.allow_http = true;
        self
    }
}

#[async_trait]
impl DidResolver for DidDocResolver {
    async fn resolve(&self, did: &str) -> Result<DidData, ResolveError> {
        if did.starts_with("did:plc:") {
            return self.plc.resolve(did).await;
        }
        let mut url = crate::proxy::did_web_url(did)?;
        if self.allow_http {
            url = url.replacen("https://", "http://", 1);
        }
        let url = reqwest::Url::parse(&url).map_err(|e| ResolveError::Malformed(e.to_string()))?;
        crate::proxy::check_target_host(&url, self.targets).map_err(ResolveError::Malformed)?;
        let net = |e: String| ResolveError::Network(e);
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| net(e.to_string()))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(ResolveError::NotFound);
        }
        if !resp.status().is_success() {
            return Err(net(format!("status {}", resp.status())));
        }
        let body = crate::oauth::read_capped(resp, crate::oauth::MAX_FETCH_BYTES)
            .await
            .map_err(net)?;
        let doc: Value =
            serde_json::from_slice(&body).map_err(|e| ResolveError::Malformed(e.to_string()))?;
        DidData::from_did_document(&doc, did)
    }
}

/// An in-process resolver over a fixed map, for tests and tools.
#[derive(Default)]
pub struct MemoryResolver {
    docs: Mutex<HashMap<String, DidData>>,
}

impl MemoryResolver {
    pub fn set(&self, d: DidData) {
        self.docs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(d.did.clone(), d);
    }
}

#[async_trait]
impl DidResolver for MemoryResolver {
    async fn resolve(&self, did: &str) -> Result<DidData, ResolveError> {
        self.docs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(did)
            .cloned()
            .ok_or(ResolveError::NotFound)
    }
}

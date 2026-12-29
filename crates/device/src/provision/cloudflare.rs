//! Cloudflare DNS (API v4). Records are never proxied, and an existing record is
//! updated in place, never deleted then created (S11).

use async_trait::async_trait;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{check_base, CloudError, Dns, Record, RecordKind, RecordSpec, Zone};

const SERVICE: &str = "cloudflare";

pub struct Cloudflare {
    base: String,
    token: Zeroizing<String>,
    http: reqwest::Client,
}

fn unreachable(e: impl std::fmt::Display) -> CloudError {
    CloudError::Unreachable(SERVICE, e.to_string())
}

/// TXT content goes quoted (the schema says it "must consist of quoted character
/// strings"); other kinds as they are.
pub fn content_for(spec: &RecordSpec) -> String {
    match spec.kind {
        RecordKind::Txt if !spec.content.starts_with('"') => format!("\"{}\"", spec.content),
        _ => spec.content.clone(),
    }
}

impl Cloudflare {
    pub fn new(base: &str, token: Zeroizing<String>) -> Result<Cloudflare, CloudError> {
        check_base(base).map_err(CloudError::Invalid)?;
        Ok(Cloudflare {
            base: base.trim_end_matches('/').to_string(),
            token,
            http: crate::http::client(crate::http::Config::provider(
                std::time::Duration::from_secs(30),
            ))
            .map_err(unreachable)?,
        })
    }

    /// One call; returns `result`. `success: false` or a non-2xx is the error.
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<Value, CloudError> {
        let mut rb = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(self.token.as_str())
            .query(query);
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let r = rb.send().await.map_err(unreachable)?;
        let status = r.status().as_u16();
        let text = r.text().await.map_err(unreachable)?;
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if !(200..300).contains(&status) || v["success"].as_bool() != Some(true) {
            return Err(CloudError::Api {
                service: SERVICE,
                status,
                code: v["errors"][0]["code"].as_u64().map(|c| c.to_string()),
                body: text,
            });
        }
        Ok(v["result"].clone())
    }

    fn body(spec: &RecordSpec) -> Value {
        json!({
            "type": spec.kind.as_str(),
            "name": spec.name,
            "content": content_for(spec),
            "ttl": spec.ttl,
            "proxied": false,
        })
    }
}

fn parse_record(v: &Value) -> Option<Record> {
    Some(Record {
        id: v["id"].as_str()?.to_string(),
        kind: RecordKind::parse(v["type"].as_str()?)?,
        name: v["name"].as_str()?.to_string(),
        content: v["content"].as_str()?.to_string(),
        ttl: v["ttl"].as_u64().unwrap_or(1),
        proxied: v["proxied"].as_bool().unwrap_or(false),
    })
}

/// The zone among `zones` (`(id, name)`) that holds `hostname`: the longest suffix.
/// DNS names are compared in any letter case, and a trailing dot is ignored.
pub fn longest_zone(zones: &[(String, String)], hostname: &str) -> Option<String> {
    let zones: Vec<Zone> = zones
        .iter()
        .map(|(id, name)| Zone {
            id: id.clone(),
            name: name.clone(),
            name_servers: Vec::new(),
        })
        .collect();
    holding_zone(&zones, hostname).map(|z| z.id)
}

fn holding_zone(zones: &[Zone], hostname: &str) -> Option<Zone> {
    zones
        .iter()
        .filter(|z| z.holds(hostname))
        .max_by_key(|z| z.name.trim_end_matches('.').len())
        .cloned()
}

/// The most pages of zones `zone_for` reads (1,000 zones at 50 a page): an API that
/// keeps answering full pages ends in an error, never an endless loop.
pub const MAX_ZONE_PAGES: usize = 20;

#[async_trait]
impl Dns for Cloudflare {
    async fn zone(&self, hostname: &str) -> Result<Zone, CloudError> {
        // Every page: an account with more zones than one page holds still finds its own.
        const PER_PAGE: usize = 50;
        let mut zones: Vec<Zone> = Vec::new();
        let mut last_full = true;
        for page in 1..=MAX_ZONE_PAGES {
            let page = page.to_string();
            let per_page = PER_PAGE.to_string();
            let result = self
                .call(
                    reqwest::Method::GET,
                    "/zones",
                    &[("per_page", &per_page), ("page", &page)],
                    None,
                )
                .await?;
            let got = result.as_array().map(Vec::len).unwrap_or(0);
            zones.extend(result.as_array().into_iter().flatten().filter_map(|z| {
                Some(Zone {
                    id: z["id"].as_str()?.into(),
                    name: z["name"].as_str()?.into(),
                    // The nameservers Cloudflare assigned (B1, bug 4).
                    name_servers: z["name_servers"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|n| n.as_str().map(str::to_string))
                        .collect(),
                })
            }));
            if got < PER_PAGE {
                last_full = false;
                break;
            }
        }
        // Still full at the cap: the list is not known to be complete, so no zone is
        // chosen from part of it.
        if last_full {
            return Err(CloudError::Invalid(format!(
                "the account lists more than {MAX_ZONE_PAGES} pages of zones \
                 ({} zones); pdsswarm reads at most that many",
                MAX_ZONE_PAGES * PER_PAGE
            )));
        }
        holding_zone(&zones, hostname)
            .ok_or_else(|| CloudError::Invalid(format!("no zone in this account holds {hostname}")))
    }

    async fn records(&self, zone: &str, name: &str) -> Result<Vec<Record>, CloudError> {
        let result = self
            .call(
                reqwest::Method::GET,
                &format!("/zones/{zone}/dns_records"),
                &[("name", name), ("per_page", "100")],
                None,
            )
            .await?;
        Ok(result
            .as_array()
            .map(|a| a.iter().filter_map(parse_record).collect())
            .unwrap_or_default())
    }

    async fn upsert(&self, zone: &str, spec: &RecordSpec) -> Result<Record, CloudError> {
        let same: Vec<Record> = self
            .records(zone, &spec.name)
            .await?
            .into_iter()
            .filter(|r| r.kind == spec.kind)
            .collect();
        let result = match same.first() {
            Some(r) => {
                self.call(
                    reqwest::Method::PUT,
                    &format!("/zones/{zone}/dns_records/{}", r.id),
                    &[],
                    Some(Self::body(spec)),
                )
                .await?
            }
            None => {
                self.call(
                    reqwest::Method::POST,
                    &format!("/zones/{zone}/dns_records"),
                    &[],
                    Some(Self::body(spec)),
                )
                .await?
            }
        };
        // One record of a kind per name: extras (from an earlier crash) go.
        for extra in same.iter().skip(1) {
            self.call(
                reqwest::Method::DELETE,
                &format!("/zones/{zone}/dns_records/{}", extra.id),
                &[],
                None,
            )
            .await?;
        }
        parse_record(&result).ok_or_else(|| CloudError::Invalid("record answer".into()))
    }

    async fn delete(&self, zone: &str, name: &str, kind: RecordKind) -> Result<(), CloudError> {
        for r in self.records(zone, name).await? {
            if r.kind == kind {
                self.delete_record(zone, &r.id).await?;
            }
        }
        Ok(())
    }

    async fn delete_record(&self, zone: &str, id: &str) -> Result<(), CloudError> {
        match self
            .call(
                reqwest::Method::DELETE,
                &format!("/zones/{zone}/dns_records/{id}"),
                &[],
                None,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.status() == Some(404) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// An authenticated read of the zones the token can see, at least one (MED-11):
    /// `/user/tokens/verify` rejects Account API tokens, which verify only under their
    /// account, while listing zones works for user and account tokens alike and is what
    /// provisioning needs.
    async fn check_token(&self) -> Result<(), CloudError> {
        let r = self
            .call(reqwest::Method::GET, "/zones", &[("per_page", "1")], None)
            .await?;
        if r.as_array().is_none_or(Vec::is_empty) {
            return Err(CloudError::Invalid(
                "the Cloudflare token sees no zone: give it Zone.DNS edit on the zone \
                 pdsswarm will use"
                    .into(),
            ));
        }
        Ok(())
    }
}

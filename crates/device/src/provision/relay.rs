//! Relays: `requestCrawl` after every runtime change (harmless for a known host, and it
//! revives one a relay marked offline), and `getHostStatus` for the report (N7).

use async_trait::async_trait;
use serde_json::json;

use super::{check_base, Relays};

pub struct RelayList {
    relays: Vec<String>,
    http: reqwest::Client,
}

impl RelayList {
    pub fn new(relays: &[String]) -> Result<RelayList, String> {
        for r in relays {
            check_base(r)?;
        }
        Ok(RelayList {
            relays: relays
                .iter()
                .map(|r| r.trim_end_matches('/').to_string())
                .collect(),
            http: crate::http::client(crate::http::Config::provider(
                std::time::Duration::from_secs(30),
            ))
            .map_err(|e| e.to_string())?,
        })
    }
}

async fn answer(r: Result<reqwest::Response, reqwest::Error>) -> Result<serde_json::Value, String> {
    let r = r.map_err(|e| e.to_string())?;
    let status = r.status();
    let v: serde_json::Value = r.json().await.unwrap_or(serde_json::Value::Null);
    if !status.is_success() {
        return Err(format!(
            "{status}: {}",
            v["error"].as_str().unwrap_or("unknown error")
        ));
    }
    Ok(v)
}

#[async_trait]
impl Relays for RelayList {
    async fn request_crawl(&self, hostname: &str) -> Vec<(String, Result<(), String>)> {
        let mut out = Vec::new();
        for relay in &self.relays {
            let r = self
                .http
                .post(format!("{relay}/xrpc/com.atproto.sync.requestCrawl"))
                .json(&json!({"hostname": hostname}))
                .send()
                .await;
            out.push((relay.clone(), answer(r).await.map(|_| ())));
        }
        out
    }

    async fn host_status(&self, hostname: &str) -> Vec<(String, Result<String, String>)> {
        let mut out = Vec::new();
        for relay in &self.relays {
            let r = self
                .http
                .get(format!("{relay}/xrpc/com.atproto.sync.getHostStatus"))
                .query(&[("hostname", hostname)])
                .send()
                .await;
            out.push((
                relay.clone(),
                answer(r)
                    .await
                    .map(|v| v["status"].as_str().unwrap_or("unknown").to_string()),
            ));
        }
        out
    }
}

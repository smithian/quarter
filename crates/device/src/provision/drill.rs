//! The rebuild drill: a throwaway runtime on `drill-{random}.{zone}`, hydrated from the
//! device alone (without the password hash), reached through real DNS and a real
//! certificate, checked against the replica, then deleted (always, success or
//! failure; a resumed drill finishes the deletion). It is never granted a lease and
//! never activated, and needs no Touch ID.

use std::collections::BTreeSet;

use pdsswarm_core::dagcbor::cid_for_raw;
use serde_json::{json, Value};

use super::provision::did_info;
use super::steps::{self, random_name, DeployError, Deployer, Run};
use crate::attach::{hydrate_only, AccountStrip};
use crate::store::{DeployJournal, DeployKind, DrillReport};

const CLEANUP: u8 = 4;

/// Run a drill in `zone`, or finish the journalled one. The report is stored.
pub async fn run(d: &Deployer, zone: &str) -> Result<DrillReport, DeployError> {
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    run_held(d, Some(zone), None).await
}

/// Finish the journalled drill, if there is one, by its cleanup alone (a failover
/// takes over: `why` is recorded as its error). The caller holds the identity lock.
pub async fn finish_held(d: &Deployer, why: &str) -> Result<Option<DrillReport>, DeployError> {
    let journal = d.store().deploy_journal()?;
    match journal {
        Some(j) if j.kind == DeployKind::Drill => run_held(d, None, Some(why)).await.map(Some),
        _ => Ok(None),
    }
}

/// Whether a drill journal only has its cleanup left (it then blocks nothing).
pub fn only_cleaning_up(j: &DeployJournal) -> bool {
    j.kind == DeployKind::Drill && j.stage >= CLEANUP
}

async fn run_held(
    d: &Deployer,
    zone: Option<&str>,
    stop: Option<&str>,
) -> Result<DrillReport, DeployError> {
    let journal = d.store().deploy_journal()?;
    let j = match journal {
        Some(j) if j.kind == DeployKind::Drill => j,
        Some(j) => return Err(DeployError::Refused(steps::in_progress(&j))),
        None => {
            let Some(zone) = zone else {
                return Err(DeployError::Refused("no drill is journalled".into()));
            };
            if let Some(p) = d.store().journal()? {
                return Err(DeployError::Refused(format!(
                    "an identity operation is pending: {}",
                    crate::identity::pending_refusal(p.kind)
                )));
            }
            if d.store().replica_head()?.is_none() {
                return Err(DeployError::Refused("there is no replica to drill".into()));
            }
            // Settled before it journals (B1-R1).
            let region = d.p.compute.settle_region(d.region.as_deref(), None).await?;
            let hostname = format!("drill-{}.{zone}", &random_name()[4..]);
            let j = DeployJournal {
                kind: DeployKind::Drill,
                stage: 0,
                data: json!({
                    "hostname": hostname,
                    "started": d.clock.now_micros(),
                    (steps::START_REGION): region,
                }),
                waiting: false,
            };
            d.store().transaction(|tx| tx.set_deploy_journal(&j))?;
            j
        }
    };
    let mut r = Run { d, j };
    if let (Some(why), true) = (stop, r.j.stage < CLEANUP) {
        r.j.data["error"] = json!(why);
        r.j.stage = CLEANUP;
        r.save()?;
    }
    if r.j.stage < CLEANUP {
        if let Err(e) = build_and_check(&mut r).await {
            r.j.data["error"] = json!(e.to_string());
            r.j.stage = CLEANUP;
            r.save()?;
        }
    }
    cleanup(&mut r).await?;
    let checks: Vec<(String, bool)> = r.j.data["checks"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_bool() == Some(true)))
                .collect()
        })
        .unwrap_or_default();
    let error = r.str("error");
    let started = r.j.data["started"].as_u64().unwrap_or(0);
    let at = d.clock.now_micros();
    let report = DrillReport {
        ok: error.is_none() && !checks.is_empty() && checks.iter().all(|(_, ok)| *ok),
        checks,
        duration_secs: at.saturating_sub(started) / 1_000_000,
        at,
        error,
    };
    d.store().transaction(|tx| {
        tx.set_last_drill(&report)?;
        tx.clear_deploy_journal()
    })?;
    Ok(report)
}

/// Stages: 0 app, bucket, key and runtime; 1 hydrated; 2 certificate, record and the
/// hostname verified; 3 checked.
async fn build_and_check(r: &mut Run<'_>) -> Result<(), DeployError> {
    steps::settle_start_region(r).await?;
    let d = r.d;
    let hostname = r.need("hostname")?;
    if r.j.stage == 0 {
        // The image re-verified before anything is made (S3).
        let fresh = d.reverified()?;
        let mut r2 = Run {
            d: &fresh,
            j: r.j.clone(),
        };
        let built = async {
            let app = steps::new_app(&mut r2, "app").await?;
            let bucket = steps::create_storage(&mut r2, "bucket").await?;
            let v = steps::scoped_key(&mut r2, &app, &bucket, "").await?;
            steps::push_and_start(&mut r2, &app, &bucket, &hostname, v, "").await
        }
        .await;
        // What was named and made is journalled even when a step failed: the cleanup
        // that follows deletes it from this journal.
        r.j = r2.j;
        built?;
        r.done(0)?;
    }
    let app = r.need("app")?;
    let base = r.need("base_url")?;
    let client = d.client(&base, &hostname);
    if r.j.stage == 1 {
        let strip = AccountStrip {
            password_hash: true,
            passkeys: false,
        };
        hydrate_only(&d.vault, &d.store, &client, &did_info(d)?, &*d.clock, strip).await?;
        r.done(1)?;
    }
    if r.j.stage == 2 {
        steps::issue_cert(r, &app, &hostname).await?;
        steps::point_hostname(r, &app, &hostname).await?;
        steps::verify_hostname(r, &hostname, &base).await?;
        r.done(2)?;
    }
    if r.j.stage == 3 {
        let checks = check(r, &hostname, &base).await?;
        r.put("checks", checks)?;
        r.done(3)?;
    }
    Ok(())
}

async fn check(r: &Run<'_>, hostname: &str, base: &str) -> Result<Value, DeployError> {
    let d = r.d;
    let client = d.client(base, hostname);
    let (head, blobs, mut account) = {
        let s = d.store();
        let (head, _) = s
            .replica_head()?
            .ok_or_else(|| DeployError::Refused("the replica has no head".into()))?;
        (head, s.blob_cids()?, s.account_state()?)
    };
    if let Some(Value::Object(m)) = account.as_mut() {
        m.remove("password_hash");
    }
    let mut out = serde_json::Map::new();
    let runtime_head = client.get_latest_commit().await?.0;
    out.insert("head".into(), json!(runtime_head == head));

    let mut listed = BTreeSet::new();
    let mut cursor: Option<String> = None;
    loop {
        let (page, next) = client.list_blobs(None, cursor.as_deref()).await?;
        listed.extend(page);
        match next {
            Some(c) if Some(&c) != cursor.as_ref() => cursor = Some(c),
            _ => break,
        }
    }
    out.insert("blobs".into(), json!(listed == blobs));

    let theirs = client.account_state().await?;
    let same = match (&account, &theirs) {
        (Some(Value::Object(mine)), Value::Object(t)) => {
            mine.iter().all(|(k, v)| t.get(k) == Some(v))
        }
        (None, _) => true,
        _ => false,
    };
    out.insert("account_state".into(), json!(same));
    out.insert(
        "no_password".into(),
        json!(theirs.get("password_hash").is_none_or(Value::is_null)),
    );

    let over_hostname = match blobs.iter().next() {
        None => true,
        Some(cid) => {
            let url = d.p.net.url_for(hostname).await?;
            // Bounded like every runtime call: a hostname that accepts and never answers
            // fails the check instead of hanging the drill. On a fresh connection: the
            // hostname as it resolves now (B1, bug 3).
            let got = crate::http::client(crate::http::Config::SERVICE.resolving_afresh())
                .map_err(|e| DeployError::Refused(e.to_string()))?
                .get(format!("{url}/xrpc/com.atproto.sync.getBlob"))
                .query(&[("did", d.did.as_str()), ("cid", &cid.to_string())])
                .send()
                .await;
            match got {
                Ok(resp) if resp.status().is_success() => {
                    resp.bytes().await.is_ok_and(|b| cid_for_raw(&b) == *cid)
                }
                _ => false,
            }
        }
    };
    out.insert("blob_over_hostname".into(), json!(over_hostname));
    out.insert(
        "never_leased".into(),
        json!(client.identity().await?.needs_lease),
    );
    Ok(Value::Object(out))
}

/// Delete the drill's records, key, app and bucket; whatever is missing is done.
async fn cleanup(r: &mut Run<'_>) -> Result<(), DeployError> {
    let d = r.d;
    r.j.stage = CLEANUP;
    r.save()?;
    if let Some(hostname) = r.str("hostname") {
        steps::delete_hostname_records(r, &hostname).await?;
    }
    if let Some(app) = r.str("app") {
        let found = d.p.storage.find_key(&app).await?;
        let key_id = r.str("key_id").or(found.key_id);
        let policy = r.str("policy_arn").or(found.policy_arn);
        d.p.storage
            .delete_key(key_id.as_deref(), policy.as_deref())
            .await?;
        steps::destroy_app(r, &app).await?;
    }
    if let Some(bucket) = r.str("bucket") {
        d.p.storage.delete_bucket(&bucket).await?;
    }
    Ok(())
}

//! `pdsswarm teardown` (spec § Tearing down a deployment): the current deployment
//! destroyed, its app and Machines, its bucket and scoped key, and the hostname's
//! records, after the hostname is typed back. Before anything goes, the replica must
//! hold the runtime's head and every blob (skipped for a tombstoned DID). The
//! deployment record goes with it, so automatic failover and the drill have nothing to
//! act on. Journalled; every step is idempotent, so a run cut off part way finishes on
//! the next.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::steps::{self, DeployError, Deployer, Run};
use crate::daemon::Following;
use crate::lease_driver::{DriverError, RotationRelease};
use crate::store::{DeployJournal, DeployKind, Deployment, TornDown};

/// Why grants are held while a teardown runs: the runtime released and must not be
/// granted again before it is destroyed.
pub const HOLD_REASON: &str = "a teardown is running";

/// What a teardown will destroy, shown before the hostname is typed back. Changes
/// nothing.
pub async fn summary(d: &Deployer) -> Result<Value, DeployError> {
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    let (dep, tombstoned, journal) = {
        let s = d.store();
        (
            s.current_deployment()?,
            s.tombstoned()?,
            s.deploy_journal()?,
        )
    };
    if let Some(j) = journal.filter(|j| j.kind == DeployKind::Teardown) {
        return Ok(json!({
            "hostname": j.data["hostname"],
            "resume": true,
            "app": j.data["app"],
            "bucket": j.data["bucket"],
        }));
    }
    let dep = dep.ok_or_else(nothing_deployed)?;
    let machines: Vec<String> =
        d.p.compute
            .machines(&dep.app)
            .await
            .map(|ms| ms.into_iter().map(|m| m.id).collect())
            .unwrap_or_default();
    let mut apps = vec![dep.app.clone()];
    apps.extend(dep.previous.as_ref().map(|p| p.app.clone()));
    let mut keys = vec![dep.key_id.clone()];
    keys.extend(dep.previous.as_ref().and_then(|p| p.key_id.clone()));
    let h = &dep.hostname;
    let mut records = vec![
        h.clone(),
        format!("_acme-challenge.{h}"),
        format!("_fly-ownership.{h}"),
    ];
    // The handle record, if it names exactly the DID: an ended DID's goes too (A3-R5),
    // listed only when the teardown will delete it, as `drop_handle_record` decides
    // (A6-3); a live DID's stays, and is listed kept (decision 10, B2-P9).
    let handle_record = our_handle_record(d, h).await?;
    let mut kept = Vec::new();
    if let Some(r) = handle_record {
        match &tombstoned {
            Some(_) => records.push(r),
            None => kept.push(r),
        }
    }
    let warning = match &tombstoned {
        Some(t) => format!(
            "{} is tombstoned: the replica check is skipped, and nothing of the deployment \
             is kept.",
            t.did
        ),
        None => {
            let mut w = format!(
                "{} stays live: once the deployment is gone its identity points at {h}, with \
                 no server behind it, until `pdsswarm provision --hostname {h}` builds a new \
                 one from this device's replica. The replica must first hold the runtime's \
                 head, every blob and the account state, or nothing is destroyed.",
                d.did
            );
            for r in &kept {
                w.push_str(&format!(
                    " `{r}` stays, so the handle keeps naming {}.",
                    d.did
                ));
            }
            w
        }
    };
    Ok(json!({
        "hostname": h,
        "resume": false,
        "apps": apps,
        "machines": machines,
        "bucket": dep.bucket,
        "key_id": dep.key_id,
        "keys": keys,
        "records": records,
        "tombstoned": tombstoned.is_some(),
        "kept": kept,
        "warning": warning,
    }))
}

/// `_atproto.{handle}` when the identity has a handle in `hostname`'s zone and every
/// TXT record there is exactly `did={did}`: the record a teardown deletes for an ended
/// DID, and keeps for a live one.
async fn our_handle_record(d: &Deployer, hostname: &str) -> Result<Option<String>, DeployError> {
    let Some(id) = d.store().identity_state()? else {
        return Ok(None);
    };
    let Some(handle) = id.handle else {
        return Ok(None);
    };
    let zone = d.p.dns.zone(hostname).await?;
    let ours = super::provision::handle_txt_ours(&d.p, &zone.name, &handle, &id.did).await?;
    Ok(ours.map(|_| format!("_atproto.{handle}")))
}

/// Tear down the current deployment once `typed` is its hostname, or continue the
/// journalled teardown (`typed` must then be the journalled hostname).
pub async fn teardown(d: &Deployer, f: &dyn Following, typed: &str) -> Result<Value, DeployError> {
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    let journal = d.store().deploy_journal()?;
    let j = match journal {
        Some(j) if j.kind == DeployKind::Teardown => {
            typed_matches(typed, j.data["hostname"].as_str().unwrap_or_default())?;
            j
        }
        Some(j) => return Err(DeployError::Refused(steps::in_progress(&j))),
        None => {
            if let Some(p) = d.store().journal()? {
                return Err(DeployError::Refused(format!(
                    "an identity operation is pending: {}",
                    crate::identity::pending_refusal(p.kind)
                )));
            }
            let dep = d
                .store()
                .current_deployment()?
                .ok_or_else(nothing_deployed)?;
            typed_matches(typed, &dep.hostname)?;
            let tombstoned = d.store().tombstoned()?.is_some();
            let j = begin(d, &dep, tombstoned).await?;
            d.store().transaction(|tx| tx.set_deploy_journal(&j))?;
            j
        }
    };
    run(d, f, j).await
}

/// Continue the journalled teardown, if there is one (the user typed the hostname when
/// it started).
pub async fn resume(d: &Deployer, f: &dyn Following) -> Result<Option<Value>, DeployError> {
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    let journal = d.store().deploy_journal()?;
    match journal {
        Some(j) if j.kind == DeployKind::Teardown => run(d, f, j).await.map(Some),
        _ => Ok(None),
    }
}

fn nothing_deployed() -> DeployError {
    DeployError::Refused("there is no provisioned deployment to tear down".into())
}

fn typed_matches(typed: &str, hostname: &str) -> Result<(), DeployError> {
    let norm = |s: &str| s.trim().trim_end_matches('.').to_ascii_lowercase();
    if hostname.is_empty() || norm(typed) != norm(hostname) {
        return Err(DeployError::Refused(format!(
            "nothing destroyed: type the hostname {hostname} to tear its deployment down"
        )));
    }
    Ok(())
}

/// The journal: every name the steps need, so the deployment record can go first, and
/// which apps this Fly account sees. An app it does not see is never reported destroyed:
/// a missing app reads as destroyed, so one in another account must not pass for one
/// (S14, as in a failover).
async fn begin(
    d: &Deployer,
    dep: &Deployment,
    tombstoned: bool,
) -> Result<DeployJournal, DeployError> {
    let prev = dep.previous.as_ref();
    let app_ours = d.p.compute.app_exists(&dep.app).await?;
    let previous_ours = match prev {
        Some(p) => d.p.compute.app_exists(&p.app).await?,
        None => false,
    };
    // What the result reports kept, looked up while the zone is as the summary saw it.
    let kept: Vec<String> = if tombstoned {
        Vec::new()
    } else {
        our_handle_record(d, &dep.hostname)
            .await?
            .into_iter()
            .collect()
    };
    Ok(DeployJournal {
        kind: DeployKind::Teardown,
        stage: 0,
        data: json!({
            "hostname": dep.hostname,
            "app": dep.app,
            "bucket": dep.bucket,
            "key_id": dep.key_id,
            "policy_arn": dep.policy_arn,
            "base_url": dep.base_url,
            "previous_app": prev.map(|p| &p.app),
            "previous_key_id": prev.and_then(|p| p.key_id.as_ref()),
            "previous_policy_arn": prev.and_then(|p| p.policy_arn.as_ref()),
            "app_ours": app_ours,
            "previous_app_ours": previous_ours,
            "tombstoned": tombstoned,
            "kept": kept,
        }),
        waiting: false,
    })
}

async fn run(d: &Deployer, f: &dyn Following, j: DeployJournal) -> Result<Value, DeployError> {
    let mut r = Run { d, j };
    let hostname = r.need("hostname")?;
    let app = r.need("app")?;
    let bucket = r.need("bucket")?;
    // A tombstoned DID skips the check: nothing of it is worth keeping (and it may have
    // been tombstoned since the teardown started).
    let tombstoned =
        r.j.data["tombstoned"].as_bool() == Some(true) || d.store().tombstoned()?.is_some();
    if r.j.stage == 0 {
        if !tombstoned {
            if let Err(e) = replica_holds_runtime(&r, f).await {
                // Nothing was destroyed: only a hold this teardown placed is lifted (R1),
                // any other stays in force; then the journal goes. (In that order: cut
                // off between them, the journal is still there to run the check again.)
                f.driver().await.release_grants(HOLD_REASON).await?;
                d.store().transaction(|tx| tx.clear_deploy_journal())?;
                return Err(e);
            }
        }
        r.done(0)?;
    }
    if r.j.stage == 1 {
        // The record first: from here on automatic failover and the drill see no
        // deployment, and the journal names everything left to destroy. The lease
        // state stays (its epochs and the recorded release): after a checked teardown
        // `provision` builds from the replica and is leased at once under it.
        let at = d.clock.now_micros();
        d.store().transaction(|tx| {
            tx.clear_deployment()?;
            if !tombstoned {
                tx.set_torn_down(&TornDown {
                    hostname: hostname.clone(),
                    at,
                })?;
            }
            Ok(())
        })?;
        r.done(1)?;
    }
    let app_ours = r.j.data["app_ours"].as_bool() != Some(false);
    let previous_ours = r.j.data["previous_app_ours"].as_bool() == Some(true);
    if r.j.stage == 2 {
        // An app this account does not see keeps its key too (S14: left to the user).
        for (key, policy, ours) in [
            (r.str("key_id"), r.str("policy_arn"), app_ours),
            (
                r.str("previous_key_id"),
                r.str("previous_policy_arn"),
                previous_ours,
            ),
        ] {
            if ours && (key.is_some() || policy.is_some()) {
                d.p.storage
                    .delete_key(key.as_deref(), policy.as_deref())
                    .await?;
            }
        }
        r.done(2)?;
    }
    if r.j.stage == 3 {
        let apps = [
            Some((app.clone(), app_ours)),
            r.str("previous_app").map(|a| (a, previous_ours)),
        ];
        for (a, ours) in apps.into_iter().flatten() {
            if !ours {
                let now = d.clock.now_micros();
                // The current app's bucket stays with it (MED-11): an app this account
                // cannot see may still be serving from it.
                let why = if a == app {
                    format!(
                        "not in the configured Fly account; its app, its bucket {bucket} and \
                         its Tigris key are left to you"
                    )
                } else {
                    "not in the configured Fly account; its app and Tigris key are left to \
                     you"
                    .to_string()
                };
                let why = why.as_str();
                d.store()
                    .transaction(|tx| tx.add_unmanaged(&a, why, now, None))?;
                r.warn(format!("{a}: {why}"))?;
            } else {
                // Gone already after a run cut off past its destruction.
                let kept = d.p.compute.app_exists(&a).await?
                    && !steps::destroy_app(&mut r, &a).await?
                    && d.p.compute.app_exists(&a).await?;
                // Still there (the token sees it but may not delete it): left to the
                // user, and the current app keeps its bucket, as one this account
                // cannot see does (A3-R6). Recorded as this run found it, so an app
                // kept on an earlier run and gone now is not kept (A3-R12).
                let key = if a == app {
                    "app_kept"
                } else {
                    "previous_kept"
                };
                if r.j.data[key].as_bool().unwrap_or(false) != kept {
                    r.put(key, kept)?;
                }
                // Gone now: an earlier run's unmanaged entry no longer holds (A6-4).
                if !kept && d.store().unmanaged()?.iter().any(|u| u.app == a) {
                    d.store().transaction(|tx| tx.remove_unmanaged(&a))?;
                }
            }
        }
        r.done(3)?;
    }
    let kept = |k: &str| r.j.data[k].as_bool() == Some(true);
    let (app_gone, previous_gone) = (
        app_ours && !kept("app_kept"),
        previous_ours && !kept("previous_kept"),
    );
    if r.j.stage == 4 {
        if app_gone {
            d.p.storage.delete_bucket(&bucket).await?;
        }
        r.done(4)?;
    }
    if r.j.stage == 5 {
        steps::delete_hostname_records(&mut r, &hostname).await?;
        if tombstoned {
            drop_handle_record(d, &hostname).await?;
        }
        r.done(5)?;
    }
    // Nothing is left to grant to: this teardown's hold goes, then the journal (cut off
    // between them, a resume finds the journal and ends again).
    f.driver().await.release_grants(HOLD_REASON).await?;
    d.store().transaction(|tx| tx.clear_deploy_journal())?;
    // The runtime is gone: stop following it (MED-11). The daemon's periodic runtime
    // work idles from here. The pause's hold is released at once: with the journal
    // cleared the daemon is idle, so the follower does not start again, and a later
    // rebuild, resync or deployment is not refused as if one were under way (A3-R1).
    f.pause_following().await;
    f.resume_following();
    let apps: Vec<String> = [
        app_gone.then_some(app),
        r.str("previous_app").filter(|_| previous_gone),
    ]
    .into_iter()
    .flatten()
    .collect();
    Ok(json!({
        "hostname": hostname,
        "destroyed": {
            "apps": apps,
            "bucket": app_gone.then_some(bucket),
            "key_id": r.str("key_id").filter(|_| app_ours),
        },
        "tombstoned": tombstoned,
        // A DID tombstoned since the teardown began keeps nothing.
        "kept": if tombstoned { json!([]) } else { r.j.data.get("kept").cloned().unwrap_or(json!([])) },
        "warnings": r.j.data.get("warnings").cloned().unwrap_or(json!([])),
    }))
}

/// An ended DID's `_atproto.{handle}` (provision's stage 7 set it): deleted when the
/// handle is in `hostname`'s zone and every TXT record there names exactly this DID, so
/// a record someone else made stays (A3-R5). A live DID's record stays as it is (what
/// a live teardown does with it is Ian's decision, open).
async fn drop_handle_record(d: &Deployer, hostname: &str) -> Result<(), DeployError> {
    let Some(id) = d.store().identity_state()? else {
        return Ok(());
    };
    let Some(handle) = id.handle else {
        return Ok(());
    };
    let zone = d.p.dns.zone(hostname).await?;
    super::provision::drop_handle_txt(&d.p, &zone.name, &handle, &id.did).await?;
    Ok(())
}

/// The sovereignty test before the bucket goes: grants held and the runtime released, so
/// it takes no write it could lose, then the replica caught up to the runtime's head,
/// every blob the runtime stores fetched, and the account state pulled fresh. Anything
/// unreachable or missing refuses; so does a hold another operation placed (R1).
async fn replica_holds_runtime(r: &Run<'_>, f: &dyn Following) -> Result<(), DeployError> {
    let refuse = |why: String| {
        DeployError::Refused(format!(
            "nothing destroyed: {why}, so this device cannot show it holds everything the \
             bucket does"
        ))
    };
    let driver = f.driver().await;
    match driver.hold_grants(HOLD_REASON).await {
        Err(DriverError::HeldElsewhere(why)) => {
            return Err(DeployError::Refused(format!(
                "nothing destroyed: grants are held ({why}), and a teardown neither replaces \
                 nor lifts that hold"
            )))
        }
        r => r?,
    }
    let client = driver.client().clone();
    // A runtime that holds no lease (NotHolder: it released already, say, in a run cut
    // off after the release) signs nothing, and with grants held is granted nothing:
    // its head is read instead (T4).
    let released = match driver.release_for_rotation().await? {
        RotationRelease::CutOff(why) if why.contains("NotHolder") => None,
        RotationRelease::CutOff(why) => return Err(refuse(format!("the runtime {why}"))),
        RotationRelease::Released(head) => head,
        RotationRelease::SelfHeld => None,
    };
    let head = match released {
        Some(h) => h,
        None => {
            client
                .get_latest_commit()
                .await
                .map_err(|e| refuse(format!("the runtime's head could not be read ({e})")))?
                .0
        }
    };
    if let Some(t) = driver.wait_for_replica(&head).await? {
        return Err(refuse(format!(
            "the replica did not reach the runtime's head {head} ({t:?})"
        )));
    }
    driver
        .replica()
        .sweep_blobs()
        .await
        .map_err(|e| refuse(format!("the runtime's blobs could not be fetched ({e})")))?;
    let mut theirs = BTreeSet::new();
    let mut cursor: Option<String> = None;
    loop {
        let (cids, next) = client
            .list_blobs(None, cursor.as_deref())
            .await
            .map_err(|e| refuse(format!("the runtime's blobs could not be listed ({e})")))?;
        theirs.extend(cids);
        match next {
            Some(n) => cursor = Some(n),
            None => break,
        }
    }
    driver
        .replica()
        .try_pull_account_state()
        .await
        .map_err(|e| refuse(format!("the account state could not be pulled ({e})")))?;
    let ours = r.d.store().blob_cids()?;
    let missing: Vec<String> = theirs.difference(&ours).map(|c| c.to_string()).collect();
    if !missing.is_empty() {
        return Err(refuse(format!(
            "the replica lacks {} of the runtime's blobs ({})",
            missing.len(),
            missing.join(", ")
        )));
    }
    let replica = r.d.store().replica_head()?.map(|h| h.0);
    if replica != Some(head) {
        return Err(refuse(format!(
            "the replica's head {replica:?} is not the runtime's {head}"
        )));
    }
    Ok(())
}

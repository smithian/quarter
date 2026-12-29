//! A hostname change: a new app, bucket and certificate for the new hostname, the
//! endpoint operation signed first and sent only once the new runtime serves, and the
//! old hostname's records deleted before its app is destroyed (S11). Graceful only: a
//! silent runtime needs a failover first. Journalled.

use serde_json::{json, Value};

use super::failover::{self, release_old};

/// Why grants are held while a hostname move runs: its own reason. A move once held
/// for a failover's reason, and such a hold under a move's journal is still the move's.
pub const HOLD_REASON: &str = "a hostname move is running";
use super::provision::{deployment_from, did_info};
use super::steps::{self, describes, DeployError, Deployer, Run};
use crate::attach::{device_list_needs_signature, rebuild_stripped, AccountStrip, AttachError};
use crate::daemon::Following;
use crate::identity;
use crate::store::{DeployJournal, DeployKind, IdentityKind, Journal, PreviousApp, Stage};

/// Move the PDS to `new_hostname`, or continue the journalled move.
pub async fn run(
    d: &Deployer,
    f: &dyn Following,
    new_hostname: &str,
) -> Result<Value, DeployError> {
    run_in(d, f, new_hostname, None).await
}

/// [`run`], its new Machine started in `region` (`pdsswarm move-hostname --region`,
/// B1-R1-2) rather than the old deployment's: settled before anything is journalled
/// on a new move, and on a resumed one until its Machine has started.
pub async fn run_in(
    d: &Deployer,
    f: &dyn Following,
    new_hostname: &str,
    region: Option<&str>,
) -> Result<Value, DeployError> {
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    let journal = d.store().deploy_journal()?;
    let j = match journal {
        Some(j) if j.kind == DeployKind::MoveHostname => {
            if j.data["hostname"].as_str() != Some(new_hostname) {
                return Err(DeployError::Refused(steps::in_progress(&j)));
            }
            match region {
                Some(region) => {
                    let mut r = Run { d, j };
                    steps::ask_region(&mut r, region).await?;
                    r.j
                }
                None => j,
            }
        }
        Some(j) => return Err(DeployError::Refused(steps::in_progress(&j))),
        None => begin(d, new_hostname, region).await?,
    };
    let fresh;
    let d = if j.stage <= 3 {
        // The image re-verified before the old runtime is released (S3).
        fresh = d.reverified()?;
        &fresh
    } else {
        d
    };
    go(d, f, j, false).await
}

/// The command a move left pending asks for, when the next stage needs a signature.
pub(crate) fn move_command(hostname: &str) -> String {
    format!("pdsswarm move-hostname {hostname}")
}

/// The command that drops a move whose endpoint operation is unsent.
pub const ABORT_COMMAND: &str = "pdsswarm move-hostname --abort";

/// Continue the journalled move, if there is one.
pub async fn resume(d: &Deployer, f: &dyn Following) -> Result<Option<Value>, DeployError> {
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    let journal = d.store().deploy_journal()?;
    match journal {
        Some(j) if j.kind == DeployKind::MoveHostname => {
            let fresh;
            let d = if j.stage <= 3 {
                fresh = d.reverified()?;
                &fresh
            } else {
                d
            };
            go(d, f, j, true).await.map(Some)
        }
        _ => Ok(None),
    }
}

async fn begin(
    d: &Deployer,
    new_hostname: &str,
    region: Option<&str>,
) -> Result<DeployJournal, DeployError> {
    if let Some(p) = d.store().journal()? {
        return Err(DeployError::Refused(format!(
            "an identity operation is pending: {}",
            crate::identity::pending_refusal(p.kind)
        )));
    }
    steps::refuse_under_a_hold(d)?;
    let old = d.store().current_deployment()?.ok_or_else(|| {
        DeployError::Refused("no provisioned runtime: provision (or fail over) first".into())
    })?;
    if old.hostname == new_hostname {
        return Err(DeployError::Refused(format!(
            "the PDS is at {new_hostname} already"
        )));
    }
    // A hostname this DID served before: its runtime starts above the highest seq seen
    // there, which must not be beyond the clock (review S6). Refused here, before the
    // old runtime is released, rather than at the rebuild.
    let mark = d.store().seq_mark(new_hostname)?;
    crate::attach::check_cursor(mark, d.clock.now_micros())
        .map_err(|e| DeployError::Refused(format!("{new_hostname}: {e}")))?;
    let answers = match d.p.net.url_for(&d.p.compute.app_host(&old.app)).await {
        Ok(url) => describes(&url).await,
        Err(_) => false,
    };
    if !answers || !d.p.compute.app_exists(&old.app).await? {
        return Err(DeployError::Refused(
            "the runtime does not answer: run `pdsswarm failover` first, then move the hostname"
                .into(),
        ));
    }
    // Where the new Machine starts, settled before anything is journalled or made
    // (B1-R1): the region asked for, else the old deployment's, or its geo's nearest
    // open one if it has closed since.
    let region =
        d.p.compute
            .settle_region(region, Some(old.region.as_str()))
            .await?;
    let j = DeployJournal {
        kind: DeployKind::MoveHostname,
        stage: 0,
        data: json!({
            "hostname": new_hostname,
            "old_hostname": old.hostname,
            "old_app": old.app,
            "old_bucket": old.bucket,
            "old_key_id": old.key_id,
            "old_policy_arn": old.policy_arn,
            (steps::START_REGION): region,
        }),
        waiting: false,
    };
    d.store().transaction(|tx| tx.set_deploy_journal(&j))?;
    Ok(j)
}

/// Stages: 0 the new app, bucket, key, certificate and record (nothing uses the new
/// hostname yet); 1 the endpoint operation signed and journalled, not sent; 2 grants
/// held and the old runtime released; 3 the new runtime started; 4 rebuilt (passkeys
/// dropped, N8) and switched to; 5 the operation sent and confirmed, the runtime told,
/// crawled and re-activated, the hold lifted; 6 the old records, key and app removed.
///
/// Before the operation is sent, the new runtime must answer and serve the device's head
/// (decided 2026-12-26: the DID never names a host nothing serves). One that does not
/// is set aside as dead and the move goes back to stage 0 onto a fresh app on the same
/// hostname, keeping the operation signed already (it names the hostname, not the
/// app); the dead app goes at stage 6 with the old one.
async fn go(
    d: &Deployer,
    f: &dyn Following,
    j: DeployJournal,
    unattended: bool,
) -> Result<Value, DeployError> {
    // A run makes at most one fresh runtime: past a set-aside, the next death refuses.
    let healed = j.data["dead"].as_array().is_some_and(|a| !a.is_empty());
    match pass(d, f, j, unattended, healed).await? {
        Pass::Done(v) => Ok(v),
        Pass::Heal(j) => {
            // The image re-verified before it is pushed to the fresh app (S3).
            let fresh = d.reverified()?;
            match pass(&fresh, f, j, unattended, true).await? {
                Pass::Done(v) => Ok(v),
                Pass::Heal(_) => Err(DeployError::Refused(
                    "the move set its new runtime aside twice in one run".into(),
                )),
            }
        }
    }
}

/// How one pass through the stages ended.
enum Pass {
    Done(Value),
    /// The new runtime was set aside as dead: the journal is back at stage 0.
    Heal(DeployJournal),
}

async fn pass(
    d: &Deployer,
    f: &dyn Following,
    j: DeployJournal,
    unattended: bool,
    healed: bool,
) -> Result<Pass, DeployError> {
    adopt_legacy_hold(d)?;
    let mut r = Run { d, j };
    steps::settle_start_region(&mut r).await?;
    let hostname = r.need("hostname")?;
    let endpoint = format!("https://{hostname}");
    if r.j.stage == 0 {
        let app = steps::new_app(&mut r, "app").await?;
        let bucket = steps::create_storage(&mut r, "bucket").await?;
        steps::scoped_key(&mut r, &app, &bucket, "").await?;
        // From here the new hostname's records are the move's: an abort deletes them.
        if r.j.data["dns"].as_bool() != Some(true) {
            r.put("dns", true)?;
        }
        steps::issue_cert(&mut r, &app, &hostname).await?;
        steps::point_hostname(&mut r, &app, &hostname).await?;
        r.done(0)?;
    }
    let app = r.need("app")?;
    let bucket = r.need("bucket")?;
    if r.j.stage == 1 {
        // Sent already (a runtime set aside after the send): nothing to sign.
        let sent = r.j.data["sent"] == json!(true);
        let pending = d.store().journal()?;
        match pending {
            Some(j) if j.kind == IdentityKind::Endpoint => {
                if j.op.operation().and_then(|o| names(&o.op.services)) != Some(endpoint.as_str()) {
                    return Err(DeployError::Refused(format!(
                        "the pending endpoint operation does not name {endpoint}: run \
                         `pdsswarm identity abort`, then the move again, or `{ABORT_COMMAND}`"
                    )));
                }
            }
            Some(j) => {
                return Err(DeployError::Refused(format!(
                    "{} is pending: {}; then run the move again, or `{ABORT_COMMAND}`",
                    j.kind.described(),
                    crate::identity::finish_hint(j.kind)
                )))
            }
            None if sent => {}
            None => {
                if unattended {
                    return needs_command(&mut r, &move_command(&hostname)).map(Pass::Done);
                }
                let ctx = f.op_ctx().await.map_err(DeployError::Refused)?;
                identity::begin_endpoint_held(&ctx, &endpoint).await?;
            }
        }
        r.done(1)?;
    }
    if r.j.stage == 2 {
        f.driver().await.hold_grants(HOLD_REASON).await?;
        // After a dead new runtime was set aside, the device follows that one, on the
        // new hostname: the old runtime was released long since.
        let rebuilding = d
            .store()
            .current_deployment()?
            .is_some_and(|dep| dep.hostname == hostname);
        if !rebuilding {
            let way_out = format!(
                "Run `{}` again once it answers, or `{ABORT_COMMAND}` to drop the move \
                 (then `pdsswarm failover`)",
                move_command(&hostname)
            );
            release_old(&mut r, f, &way_out).await?;
        }
        r.done(2)?;
    }
    if r.j.stage == 3 {
        let v = r.j.data["secrets_version"].as_u64().unwrap_or(0);
        steps::push_and_start(&mut r, &app, &bucket, &hostname, v, "").await?;
        r.done(3)?;
    }
    if r.j.stage == 4 {
        let attached = d
            .store()
            .current_deployment()?
            .is_some_and(|dep| dep.app == app);
        // Unattended, a rebuild that would sign a new device list waits for the
        // command (N2): no rotation-key signature happens without the user.
        if !attached
            && unattended
            && device_list_needs_signature(
                &d.vault,
                &d.store,
                &did_info(d)?,
                &d.device_id,
                d.clock.now_micros(),
            )?
        {
            return needs_command(&mut r, &move_command(&hostname)).map(Pass::Done);
        }
        if !attached {
            let mut dep = deployment_from(&r, "")?;
            dep.previous = Some(PreviousApp {
                app: r.need("old_app")?,
                key_id: r.str("old_key_id"),
                policy_arn: r.str("old_policy_arn"),
            });
            let client = d.client(&dep.base_url, &hostname);
            let strip = AccountStrip {
                passkeys: true,
                ..Default::default()
            };
            // Seqs never go backwards on one hostname: the floor is the highest seq
            // known there (the cursor, if the device follows a runtime on it already),
            // 0 on a hostname this DID never served (review S6).
            let floor = d.store().seq_mark(&hostname)?;
            // The old follower stops before the store is written for the new runtime
            // (A2-R3); the switch below restarts it, a failure here on the old one.
            let info = did_info(d)?;
            f.pause_following().await;
            let rebuilt = rebuild_stripped(
                &d.vault,
                &d.store,
                &client,
                &info,
                &d.device_id,
                &*d.clock,
                d.lease,
                strip,
                Some(floor),
                |tx| tx.set_deployment(&dep),
            )
            .await;
            if rebuilt.is_err() {
                f.resume_following();
            }
            match rebuilt {
                // Hydrated by a run cut off before the store took it: the device holds
                // nothing that names this runtime, which is never granted. It is set
                // aside as dead, as one that does not answer is.
                Err(AttachError::Client(e)) if e.error_name() == Some("AlreadyHydrated") => {
                    let why = "it was hydrated by a run that was cut off";
                    return dead_runtime(&mut r, &hostname, why, healed, unattended).await;
                }
                r => {
                    r?;
                }
            }
        }
        // No way out of here leaves the follower paused (A2-R8): the switch lifts the
        // pause, and a failure before it resumes the old follower.
        let dep = match d.store().current_deployment() {
            Ok(Some(dep)) => dep,
            other => {
                f.resume_following();
                return Err(match other {
                    Err(e) => e.into(),
                    _ => DeployError::Refused("the rebuild wrote no deployment".into()),
                });
            }
        };
        f.switch(&dep).await?;
        r.done(4)?;
    }
    if r.j.stage == 5 {
        // A run cut off after it released the grants (CRIT-3): the new runtime may
        // hold a lease, and commits the replica has not followed yet, so its head is
        // no test. Only one that does not answer is dead, and it is set aside only
        // once any lease it could hold has expired (decided 2026-12-26, D1).
        // `granted`: the grants taken back to set a dead runtime aside, by a run cut off
        // before it did (A4-R6): that runtime may hold commits the replica has not
        // followed, so it is checked as one past the release.
        let held = failover::grants_still_held(&r, HOLD_REASON)?
            && r.j.data["granted"].as_bool() != Some(true);
        if !held {
            let base = r.need("base_url")?;
            match failover::new_runtime_answers(&r, &base, &hostname).await {
                Ok(()) => {
                    failover::let_go_of_set_aside_hold(&mut r, f, HOLD_REASON).await?;
                    failover::clear_heal_wait(&mut r)?;
                }
                Err(why) => {
                    return leased_dead(&mut r, f, &hostname, &why, healed, unattended).await
                }
            }
        }
        let ctx = f.op_ctx().await.map_err(DeployError::Refused)?;
        // Nothing is sent, or signed again, unless the new runtime answers and serves
        // the device's head (decided 2026-12-26). Once the directory names the new
        // hostname the operation is out, and the move only finishes, after the same
        // check below.
        let out_already = directory_endpoint(&r, &ctx).await?.as_deref() == Some(endpoint.as_str());
        if !out_already {
            if let Err(why) = answers(&r, &hostname).await {
                return dead_runtime(&mut r, &hostname, &why, healed, unattended).await;
            }
        }
        let pending = d.store().journal()?;
        match pending {
            Some(j) if j.kind == IdentityKind::Endpoint => {
                if j.op.operation().and_then(|o| names(&o.op.services)) != Some(endpoint.as_str()) {
                    return Err(DeployError::Refused(format!(
                        "the pending endpoint operation does not name {endpoint}"
                    )));
                }
                // Signed already: sending it needs no new signature. Sent as a resumed
                // operation (N3): the audit log is read first, and one signed over a
                // head someone else has since moved is not submitted.
                identity::resume_held(&ctx).await?;
            }
            Some(j) => {
                return Err(DeployError::Refused(format!(
                    // Past stage 5 the move cannot be aborted (`abort` refuses), so
                    // the only way on is to finish the pending operation.
                    "{} is pending: {}; then run the move again",
                    j.kind.described(),
                    crate::identity::finish_hint(j.kind)
                )));
            }
            None => {}
        }
        // Nothing past here (records deleted, the old app destroyed) happens unless
        // the directory names the new hostname (B1). An operation dropped unsent is
        // signed again, by command only.
        if directory_endpoint(&r, &ctx).await?.as_deref() != Some(endpoint.as_str()) {
            if unattended {
                return needs_command(&mut r, &move_command(&hostname)).map(Pass::Done);
            }
            let j = identity::begin_endpoint_held(&ctx, &endpoint).await?;
            identity::run_held(&ctx, j).await?;
            if directory_endpoint(&r, &ctx).await?.as_deref() != Some(endpoint.as_str()) {
                return Err(DeployError::Refused(format!(
                    "the directory does not name {endpoint} yet; run the move again"
                )));
            }
        }
        // Sent: a runtime set aside from here is replaced without a new operation.
        if r.j.data.get("needs").is_some() || r.j.data["sent"] != json!(true) {
            if let Some(m) = r.j.data.as_object_mut() {
                m.remove("needs");
                m.insert("sent".into(), json!(true));
            }
            r.save()?;
        }
        // Sent before this run: the runtime may have died since (review S5). While the
        // grants are held it is replaced on the same hostname, as before the send;
        // re-running heals it. Once released, it was checked above.
        if out_already && held {
            if let Err(why) = answers(&r, &hostname).await {
                return dead_runtime(&mut r, &hostname, &why, healed, unattended).await;
            }
        }
        let base = r.need("base_url")?;
        let client = d.client(&base, &hostname);
        client.refresh_identity().await?;
        steps::verify_hostname(&mut r, &hostname, &base).await?;
        // Activated before the relays are asked to crawl, as the plan orders it.
        client.activate().await?;
        steps::crawl(&mut r, &hostname).await?;
        f.driver().await.release_grants(HOLD_REASON).await?;
        let _ = f.lease_tick().await;
        r.done(5)?;
    }
    if r.j.stage == 6 {
        let old_hostname = r.need("old_hostname")?;
        let old = r.need("old_app")?;
        steps::delete_hostname_records(&mut r, &old_hostname).await?;
        d.p.storage
            .delete_key(
                r.str("old_key_id").as_deref(),
                r.str("old_policy_arn").as_deref(),
            )
            .await?;
        steps::destroy_app(&mut r, &old).await?;
        // New runtimes set aside as dead before the operation was sent, with their keys;
        // their buckets are retired with the old one.
        let dead = r.j.data["dead"].as_array().cloned().unwrap_or_default();
        for a in &dead {
            d.p.storage
                .delete_key(a["key_id"].as_str(), a["policy_arn"].as_str())
                .await?;
            if let Some(app) = a["app"].as_str().filter(|_| a["destroyed"] != json!(true)) {
                steps::destroy_app(&mut r, app).await?;
            }
        }
        let now = d.clock.now_micros();
        let old_bucket = r.need("old_bucket")?;
        d.store().transaction(|tx| {
            tx.retire_bucket(&old_bucket, now)?;
            for b in dead.iter().filter_map(|a| a["bucket"].as_str()) {
                tx.retire_bucket(b, now)?;
            }
            if let Some(mut dep) = tx.current_deployment()? {
                dep.previous = None;
                tx.set_deployment(&dep)?;
            }
            Ok(())
        })?;
        r.done(6)?;
    }
    d.store().transaction(|tx| tx.clear_deploy_journal())?;
    let mut warnings = r.j.data.get("warnings").cloned().unwrap_or(json!([]));
    if let Some(a) = warnings.as_array_mut() {
        a.push(json!(format!(
            "every passkey was made for the old hostname: enrol them again at {hostname}"
        )));
    }
    Ok(Pass::Done(json!({
        "app": app,
        "bucket": bucket,
        "hostname": hostname,
        "old_hostname": r.str("old_hostname"),
        "relays": r.j.data.get("crawl").cloned().unwrap_or(Value::Null),
        "warnings": warnings,
    })))
}

/// `pdsswarm move-hostname --abort`: drop a move whose endpoint operation is unsent
/// (decided 2026-12-25: legal only before stage 5, and never once the operation was
/// submitted). The new app, its key, its bucket and the new hostname's records go, best
/// effort (what cannot go is reported and recorded); then the move's endpoint journal,
/// the move's journal and its grant hold go in one transaction, so no interruption
/// leaves the hold without the journal that names the way out. Refused once the move
/// rebuilt onto its new runtime: that move is finished, not undone.
pub async fn abort(d: &Deployer, f: &dyn Following) -> Result<Value, DeployError> {
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    let j = match d.store().deploy_journal()? {
        Some(j) if j.kind == DeployKind::MoveHostname => j,
        Some(j) => return Err(DeployError::Refused(steps::in_progress(&j))),
        None => {
            return Err(DeployError::Refused(
                "no hostname move is in progress".into(),
            ))
        }
    };
    adopt_legacy_hold(d)?;
    let mut r = Run { d, j };
    let hostname = r.need("hostname")?;
    let endpoint = format!("https://{hostname}");
    let finish = move_command(&hostname);
    if r.j.stage >= 5 || r.j.data["sent"] == json!(true) {
        return Err(DeployError::Refused(format!(
            "the move's endpoint operation is being sent: it cannot be aborted; run \
             `{finish}` to finish the move"
        )));
    }
    let app = r.str("app");
    // Rebuilt onto the new runtime, or onto one set aside as dead and being replaced
    // (the device follows the new hostname either way): re-running finishes it.
    if d.store()
        .current_deployment()?
        .is_some_and(|dep| app.as_deref() == Some(dep.app.as_str()) || dep.hostname == hostname)
    {
        return Err(DeployError::Refused(format!(
            "the move rebuilt onto its new runtime already: run `{finish}` to finish it"
        )));
    }
    // Unsent: the journal never moved past signed, the directory's log does not have
    // it, and the directory does not name the new hostname (an operation sent and
    // finished outside the move).
    let ctx = f.op_ctx().await.map_err(DeployError::Refused)?;
    let log = ctx
        .plc
        .audit_log(&d.did)
        .await
        .map_err(|e| DeployError::Refused(format!("the directory could not be read: {e}")))?;
    let pending = d
        .store()
        .journal()?
        .filter(|p| owned_endpoint(p, &endpoint));
    if let Some(p) = &pending {
        let cid =
            p.op.cid()
                .map_err(|e| DeployError::Refused(format!("the pending operation: {e}")))?;
        if p.stage != Stage::Signed || log.iter().any(|e| e.cid == cid) {
            return Err(DeployError::Refused(format!(
                "the move's endpoint operation was sent: it cannot be aborted; run \
                 `{finish}` to finish the move"
            )));
        }
    }
    if directory_endpoint(&r, &ctx).await?.as_deref() == Some(endpoint.as_str()) {
        return Err(DeployError::Refused(format!(
            "the directory names {endpoint} already: run `{finish}` to finish the move"
        )));
    }
    // Best effort: what is left is reported, and an app that stays is recorded.
    let mut warnings: Vec<String> = Vec::new();
    // Every app left behind is recorded (MED-11): the move's new app and any runtime
    // set aside as dead whose destruction failed.
    // Each with the canonical org Fly showed it in, if it did (B1, bug 7, R6).
    let mut unmanaged: Vec<(String, String, Option<String>)> = Vec::new();
    if let Some(a) = &app {
        let (gone, seen) = match d.p.compute.app_exists(a).await {
            Ok(false) => (Ok(()), false),
            Ok(true) => match d.p.compute.destroy_app(a).await {
                Err(e) if e.status() == Some(404) => (Ok(()), true),
                r => (r, true),
            },
            Err(e) => (Err(e), false),
        };
        if let Err(e) = gone {
            warnings.push(format!("{a} could not be destroyed ({e}); left to you"));
            let org = match seen {
                true => d.p.compute.account().await.ok(),
                false => None,
            };
            unmanaged.push((a.clone(), e.to_string(), org));
        }
    }
    let storage = &d.p.storage;
    // Runtimes set aside as dead: their buckets are retired already.
    for a in r.j.data["dead"].as_array().cloned().unwrap_or_default() {
        let _ = storage
            .delete_key(a["key_id"].as_str(), a["policy_arn"].as_str())
            .await;
        if let Some(app) = a["app"].as_str().filter(|_| a["destroyed"] != json!(true)) {
            if let Err(e) = d.p.compute.destroy_app(app).await {
                if e.status() != Some(404) {
                    warnings.push(format!("{app} could not be destroyed ({e}); left to you"));
                    unmanaged.push((app.to_string(), e.to_string(), None));
                }
            }
        }
    }
    let key_id = r.str("key_id");
    let policy = r.str("policy_arn");
    if let Err(e) = storage
        .delete_key(key_id.as_deref(), policy.as_deref())
        .await
    {
        warnings.push(format!(
            "the new app's storage key could not be deleted ({e})"
        ));
    }
    if let Some(a) = &app {
        // A key made before its id was journalled is found by the app's name.
        match storage.find_key(a).await {
            Ok(k) if k.key_id.is_some() || k.policy_arn.is_some() => {
                if let Err(e) = storage
                    .delete_key(k.key_id.as_deref(), k.policy_arn.as_deref())
                    .await
                {
                    warnings.push(format!("{a}'s storage key could not be deleted ({e})"));
                }
            }
            Ok(_) => {}
            Err(e) => warnings.push(format!("{a}'s storage key could not be looked up ({e})")),
        }
    }
    if r.j.data["dns"].as_bool() == Some(true) {
        if let Err(e) = steps::delete_hostname_records(&mut r, &hostname).await {
            warnings.push(format!("{hostname}'s records could not be deleted ({e})"));
        }
    }
    let mut retire = None;
    if let Some(b) = r.str("bucket") {
        if let Err(e) = storage.delete_bucket(&b).await {
            warnings.push(format!(
                "the new bucket {b} could not be deleted ({e}); `pdsswarm cleanup` deletes it"
            ));
            retire = Some(b);
        }
    }
    let now = d.clock.now_micros();
    f.driver()
        .await
        .release_grants_with(HOLD_REASON, |tx| {
            if tx.journal()?.is_some_and(|p| owned_endpoint(&p, &endpoint)) {
                tx.clear_journal()?;
            }
            for (a, why, seen) in &unmanaged {
                tx.add_unmanaged(a, why, now, seen.as_deref())?;
            }
            if let Some(b) = &retire {
                tx.retire_bucket(b, now)?;
            }
            tx.clear_deploy_journal()
        })
        .await?;
    // The old runtime, released or cut off, is granted again at once.
    let _ = f.lease_tick().await;
    Ok(json!({
        "aborted": true,
        "hostname": hostname,
        "old_hostname": r.str("old_hostname"),
        "warnings": warnings,
    }))
}

/// A move's journal with a failover-reason hold: one a move placed before it had its
/// own reason. It is the move's, and is renamed to the move's reason, so the move's
/// own release (stage 5, the abort) lifts it. An override's hold has its own key and
/// is not touched.
fn adopt_legacy_hold(d: &Deployer) -> Result<(), DeployError> {
    d.store().transaction(|tx| {
        if tx.operation_hold()?.as_deref() == Some(failover::HOLD_REASON)
            && tx
                .deploy_journal()?
                .is_some_and(|j| j.kind == DeployKind::MoveHostname)
        {
            tx.set_grants_held(HOLD_REASON)?;
        }
        Ok(())
    })?;
    Ok(())
}

/// Whether `j` is the move's own endpoint operation: one naming `endpoint`.
fn owned_endpoint(j: &Journal, endpoint: &str) -> bool {
    j.kind == IdentityKind::Endpoint
        && j.op.operation().and_then(|o| names(&o.op.services)) == Some(endpoint)
}

/// The PDS endpoint `services` name.
fn names(
    services: &std::collections::BTreeMap<String, pdsswarm_core::plc::PlcService>,
) -> Option<&str> {
    services.get("atproto_pds").map(|s| s.endpoint.as_str())
}

/// The PDS endpoint the directory names for the DID now.
async fn directory_endpoint(
    r: &Run<'_>,
    ctx: &identity::Ctx,
) -> Result<Option<String>, DeployError> {
    let state = ctx
        .plc
        .state(&r.d.did)
        .await
        .map_err(|e| DeployError::Refused(format!("the directory could not be read: {e}")))?;
    Ok(names(&state.services).map(str::to_string))
}

/// Whether the move's new runtime answers at its Fly address and serves the device's
/// head: the check before its endpoint operation is sent. The runtime is unleased and
/// grants are held, so its head is the one the rebuild gave it.
async fn serves_head(r: &Run<'_>, hostname: &str) -> Result<(), String> {
    let base = r.need("base_url").map_err(|e| e.to_string())?;
    let (head, _) =
        r.d.client(&base, hostname)
            .get_latest_commit()
            .await
            .map_err(|e| e.to_string())?;
    let ours =
        r.d.store()
            .replica_head()
            .map_err(|e| e.to_string())?
            .map(|(h, _)| h);
    if ours != Some(head) {
        return Err(format!("it serves {head}, not the device's head"));
    }
    Ok(())
}

/// Whether the new runtime answers and serves the device's head, retried
/// [`PROBE_RETRIES`] times `timing.probe` apart: a blip costs no new app.
async fn answers(r: &Run<'_>, hostname: &str) -> Result<(), String> {
    let mut last = serves_head(r, hostname).await;
    for _ in 0..PROBE_RETRIES {
        if last.is_ok() {
            break;
        }
        tokio::time::sleep(r.d.timing.probe).await;
        last = serves_head(r, hostname).await;
    }
    last
}

/// Retries of the check before a move's endpoint operation is sent.
pub const PROBE_RETRIES: usize = 3;

/// The move's new runtime is dead before its operation was sent. Unattended, the move
/// names its command (a new app is made only by command). Otherwise the runtime is set
/// aside (and destroyed) and the move goes back to stage 0 for a fresh one; if it was
/// the fresh one this run made, the move refuses, so a run makes at most one, and
/// running the move again tries once more.
async fn dead_runtime(
    r: &mut Run<'_>,
    hostname: &str,
    why: &str,
    healed: bool,
    unattended: bool,
) -> Result<Pass, DeployError> {
    if unattended {
        return needs_command(r, &move_command(hostname)).map(Pass::Done);
    }
    set_aside_dead_app(r, why).await?;
    if !healed {
        return Ok(Pass::Heal(r.j.clone()));
    }
    // An abort is open only while the device does not follow the new hostname (see
    // `abort`); the set-aside dropped the move's app.
    let sent = r.j.data["sent"] == json!(true);
    let abort_open = !sent
        && r.d
            .store()
            .current_deployment()?
            .is_none_or(|dep| dep.hostname != hostname);
    let nothing = if sent {
        "The endpoint operation was sent before; nothing more was sent"
    } else {
        "Nothing was sent"
    };
    let abort = if abort_open {
        format!(", or `{ABORT_COMMAND}` to drop the move")
    } else {
        String::new()
    };
    Err(DeployError::Refused(format!(
        "the fresh runtime does not answer either ({why}): the provider seems to be failing \
         to run the runtime. {nothing}, and both runtimes were set aside. Run `{}` again \
         to try once more{abort}",
        move_command(hostname)
    )))
}

/// The new runtime, leased once the grants were released, does not answer (D1). Until
/// any lease it could hold has expired plus skew, the journal waits and the run reports
/// when (`heal_after`): nothing is set aside. After it, the replica catches up with the
/// runtime if it answers again, and then, unattended, the move names its command (a new
/// app is made only by command); otherwise the grants are held again and the runtime is
/// set aside as before the send.
async fn leased_dead(
    r: &mut Run<'_>,
    f: &dyn Following,
    hostname: &str,
    why: &str,
    healed: bool,
    unattended: bool,
) -> Result<Pass, DeployError> {
    let base = r.need("base_url")?;
    let waiting = |until: u64| {
        Ok(Pass::Done(json!({
            "hostname": hostname,
            "done": false,
            "waiting": true,
            "heal_after": until,
            "why": format!(
                "the new runtime does not answer ({why}) and may hold a lease: it is set \
                 aside, and a fresh one built, once that lease has expired"
            ),
        })))
    };
    if let Some(until) = failover::wait_out_lease(r, f, &base, hostname, why).await? {
        return waiting(until);
    }
    if unattended {
        return needs_command(r, &move_command(hostname)).map(Pass::Done);
    }
    if let Some(until) = failover::hold_for_set_aside(r, f, HOLD_REASON, why).await? {
        return waiting(until);
    }
    dead_runtime(r, hostname, why, healed, unattended).await
}

/// The new runtime is dead: its app, bucket and key are set aside, its bucket retired
/// (kept for `pdsswarm cleanup`), the move's new-app keys dropped and the journal back at
/// stage 0, in one write. The pending operation, the hold and the old app's keys stay.
/// Then its app is destroyed and its key deleted, best-effort; stage 6 is the backstop.
/// Before the send it never held a lease (grants are held from stage 2); after the
/// grants were released it is set aside only past any lease it could hold
/// ([`leased_dead`]).
async fn set_aside_dead_app(r: &mut Run<'_>, why: &str) -> Result<(), DeployError> {
    let when = if r.j.data["sent"] == json!(true) {
        "after the endpoint operation was sent"
    } else {
        "before the endpoint operation was sent"
    };
    let w = format!(
        "the new runtime {} did not answer {when} ({why}); it was set aside",
        r.str("app").as_deref().unwrap_or("?")
    );
    if let Some(m) = r.j.data.as_object_mut() {
        // Written with the set-aside: the hold is the move's own again, kept until
        // the fresh runtime's crawl.
        m.remove("granted");
    }
    steps::set_aside(
        r,
        w,
        steps::SetAside {
            back_to: 0,
            bucket: steps::DeadBucket::Retire,
            keep: None,
            retire_kept: false,
        },
    )
    .await
}

/// Stop where the next stage needs a signature: the journal stays, naming `cmd`.
fn needs_command(r: &mut Run<'_>, cmd: &str) -> Result<Value, DeployError> {
    r.j.data["needs"] = json!(cmd);
    r.save()?;
    Ok(json!({"hostname": r.str("hostname"), "done": false, "needs": cmd}))
}

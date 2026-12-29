//! Failover: a new app serving the same hostname, on the old bucket when it is safe
//! (graceful and waiting) or on a fresh one hydrated from the device (fast and
//! from-device). Journalled; the slow steps (app, certificate) run first (S10).
//!
//! Exactly one writer: grants are held from before the old runtime is released (or
//! its Machines destroyed) until the daemon follows the new runtime (B2), a reused
//! bucket gets a runtime only after Fly confirms every old Machine destroyed (S2), and
//! the old app is destroyed only once the new runtime is leased.

use serde_json::{json, Value};

use super::move_hostname::PROBE_RETRIES;
use super::provision::{deployment_from, did_info};
use super::steps::{self, describes, DeployError, Deployer, Run};
use crate::attach::{adopt, check_runtime_version, device_list_needs_signature, rebuild_with};
use crate::daemon::Following;
use crate::identity;
use crate::lease_driver::RotationRelease;
use crate::store::{DeployJournal, DeployKind, Deployment, DrillReport, IdentityKind, PreviousApp};

/// How a failover may go.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FailoverOpts {
    /// `--failover`: a silent runtime is cut off by a repo-key rotation (Touch ID).
    pub fast: bool,
    /// `--from-device`: a silent runtime's bucket is not reused; the new runtime is
    /// built from the device alone and waits out the old lease.
    pub from_device: bool,
    /// Where the new runtime starts; the deployment's region (else Fly's nearest) when
    /// unset.
    pub region: Option<String>,
    /// Started by the daemon: only the waiting path, never a healthy runtime.
    pub auto: bool,
}

const GRACEFUL: &str = "graceful";
const WAITING: &str = "waiting";
const FAST: &str = "fast";
const FROM_DEVICE: &str = "from_device";

/// What a failover that may not build from the device by itself asks the user to run
/// (QA, decided 2026-12-24: from-device is explicit, never automatic).
pub const FROM_DEVICE_COMMAND: &str = "pdsswarm failover --from-device";

/// What an unattended resume that would need Touch ID asks the user to run (N2).
pub const RESUME_COMMAND: &str = "pdsswarm failover";

/// Why grants are held while a failover runs.
pub const HOLD_REASON: &str = "a failover is running";

/// Start a failover, or continue the journalled one. On a journal that has not yet
/// switched to its new runtime, `--from-device` or `--failover` re-plans the path (the
/// new app and the grant hold kept, a fresh bucket); after the switch, `--failover` on
/// a journal that waits out the old lease escalates it to the fast path. A drill left
/// cleaning up is finished first.
pub async fn run(
    d: &Deployer,
    daemon: &dyn Following,
    opts: FailoverOpts,
) -> Result<Value, DeployError> {
    if opts.fast && opts.from_device {
        return Err(DeployError::Refused(
            "--failover and --from-device are different paths; choose one".into(),
        ));
    }
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    let mut journal = d.store().deploy_journal()?;
    // A drill left cleaning up is finished first; one whose cleanup fails again does
    // not stop the failover (RS3): its error and resources are recorded when the
    // failover journals.
    let mut drill_left = None;
    if journal
        .as_ref()
        .is_some_and(|j| j.kind == DeployKind::Drill)
    {
        if let Err(e) = super::drill::finish_held(d, "a failover took over").await {
            if let Some(dj) = d.store().deploy_journal()? {
                drill_left = Some((dj, e.to_string()));
            }
        }
        journal = None;
    }
    // Re-verify the image before anything is released or destroyed, whenever this run
    // may still push (S3): a new journal, or one before its push (N8).
    let fresh;
    let (d, j) = match journal {
        Some(j) if j.kind == DeployKind::Failover => {
            // `--region` applies to a resumed run as to a new one (B1-R1-2), and is
            // checked before anything else changes: refused, the run is left exactly as
            // it was, its path, escalation, Machine and key untouched (B1-R3-2).
            let plan = if opts.auto {
                Replan::Stay
            } else {
                plan_replan(d, &j, &opts)?
            };
            let asked = match (&opts.region, opts.auto) {
                (Some(region), false) => {
                    // A replan onto a fresh bucket destroys the Machine: the region is
                    // then the next one's.
                    let started =
                        j.data.get("machine").is_some() && !matches!(plan, Replan::FreshBucket(_));
                    steps::check_asked_region(d, &j, region, started).await?;
                    Some(region.as_str())
                }
                _ => None,
            };
            let mut j = replan(d, j, plan).await?;
            if opts.fast && j.waiting && !opts.auto {
                j.data["escalate"] = json!(true);
                d.store().transaction(|tx| tx.set_deploy_journal(&j))?;
            }
            if let Some(region) = asked {
                let mut r = Run { d, j };
                steps::journal_asked_region(&mut r, region)?;
                j = r.j;
            }
            if j.stage < 4 {
                fresh = d.reverified()?;
                (&fresh, j)
            } else {
                (d, j)
            }
        }
        Some(j) => return Err(DeployError::Refused(steps::in_progress(&j))),
        None => {
            fresh = d.reverified()?;
            let j = begin(&fresh, daemon, &opts, drill_left).await?;
            (&fresh, j)
        }
    };
    go(d, daemon, j, opts.auto).await
}

/// Continue the journalled failover, if there is one (the daemon finishes a waiting
/// one once the new runtime is leased, S13, and retries one it started). Unattended:
/// it never starts a rotation-key signature; a stage that needs one is left for the
/// command `status` names.
pub async fn resume(d: &Deployer, daemon: &dyn Following) -> Result<Option<Value>, DeployError> {
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    let journal = d.store().deploy_journal()?;
    match journal {
        Some(j) if j.kind == DeployKind::Failover => {
            let fresh;
            let d = if j.stage < 4 {
                fresh = d.reverified()?;
                &fresh
            } else {
                d
            };
            go(d, daemon, j, true).await.map(Some)
        }
        _ => Ok(None),
    }
}

/// The command a journal waits for, when the next stage needs a signature the daemon
/// never starts by itself.
pub const ESCALATE_COMMAND: &str = "pdsswarm failover --failover";

/// What [`replan`] does with a journal, decided without changing anything.
enum Replan {
    /// Nothing: the path stays.
    Stay,
    /// Only the path changes (to the one named).
    PathOnly(&'static str),
    /// The path changes onto a fresh bucket: the Machine on the old bucket, and its
    /// key, go first.
    FreshBucket(&'static str),
}

/// [`replan`]'s decision: reads only, so a command can check the rest of what it asks
/// before anything changes (B1-R3-2).
fn plan_replan(
    d: &Deployer,
    j: &DeployJournal,
    opts: &FailoverOpts,
) -> Result<Replan, DeployError> {
    let want = match (opts.from_device, opts.fast) {
        (true, true) => {
            return Err(DeployError::Refused(
                "--failover and --from-device are different paths; choose one".into(),
            ))
        }
        (true, _) => FROM_DEVICE,
        (_, true) => FAST,
        _ => return Ok(Replan::Stay),
    };
    let path = j.data["path"].as_str().unwrap_or_default();
    let switched = match j.data["app"].as_str() {
        Some(a) => d
            .store()
            .current_deployment()?
            .is_some_and(|dep| dep.app == a),
        None => false,
    };
    if path == want || j.stage > 4 || switched {
        return Ok(Replan::Stay);
    }
    if let Some(p) = d.store().journal()? {
        if !(want == FAST && p.kind == IdentityKind::RotateRepoKey) {
            let finish = if p.kind == IdentityKind::RotateRepoKey {
                format!(
                    "run `{ESCALATE_COMMAND}` to finish it, or `pdsswarm identity abort` to \
                     drop it"
                )
            } else {
                crate::identity::finish_hint(p.kind)
            };
            return Err(DeployError::Refused(format!(
                "{} is pending: {finish}; then choose the path again",
                p.kind.described()
            )));
        }
    }
    let reused =
        matches!(path, GRACEFUL | WAITING) && j.data["old_app_ours"].as_bool() == Some(true);
    Ok(if reused {
        Replan::FreshBucket(want)
    } else {
        Replan::PathOnly(want)
    })
}

/// `--from-device` or `--failover` on a journal not yet switched to its new runtime.
/// From a path on a fresh bucket only the path changes: the stage, the key, the
/// Machine and the bucket stay (RB1). From a path that reuses the old bucket the new
/// path is journalled with a fresh bucket; anything started on the old bucket (the new
/// app's Machine, its scoped key) is removed first. The app and the grant hold stay
/// either way. Refused while an identity operation is pending (RS2), except that
/// `--failover` finishes a pending repo-key rotation.
/// Applies what [`plan_replan`] decided.
async fn replan(
    d: &Deployer,
    mut j: DeployJournal,
    plan: Replan,
) -> Result<DeployJournal, DeployError> {
    let path = j.data["path"].as_str().unwrap_or_default().to_string();
    let app = j.data["app"].as_str().map(str::to_string);
    let (want, reused) = match plan {
        Replan::Stay => return Ok(j),
        Replan::PathOnly(w) => (w, false),
        Replan::FreshBucket(w) => (w, true),
    };
    if !reused {
        if let Some(m) = j.data.as_object_mut() {
            m.remove("needs");
        }
        j.data["path"] = json!(want);
        j.data["replanned_from"] = json!(path);
        j.waiting = false;
        d.store().transaction(|tx| tx.set_deploy_journal(&j))?;
        return Ok(j);
    }
    if j.stage >= 3 {
        // A runtime may run on the old bucket: it goes, with its key, before a fresh
        // bucket is used. A new app already gone (an interrupted abort, RB2) has none.
        if let Some(a) = &app {
            match d.p.compute.destroy_machines(a).await {
                Err(e) if e.status() == Some(404) => {}
                r => r?,
            }
        }
        let key_id = j.data["key_id"].as_str().map(str::to_string);
        let policy = j.data["policy_arn"].as_str().map(str::to_string);
        d.p.storage
            .delete_key(key_id.as_deref(), policy.as_deref())
            .await?;
    }
    if let Some(m) = j.data.as_object_mut() {
        for k in [
            "releasing",
            "key_id",
            "policy_arn",
            "secrets_version",
            "machine",
            "base_url",
            "image_digest",
            "needs",
            "bucket",
        ] {
            m.remove(k);
        }
    }
    j.data["path"] = json!(want);
    j.data["replanned_from"] = json!(path);
    j.stage = j.stage.min(2);
    j.waiting = false;
    d.store().transaction(|tx| tx.set_deploy_journal(&j))?;
    Ok(j)
}

/// Probe the old runtime and choose the path; journal it with the old deployment.
/// An automatic run's day is spent only here, in the transaction that journals it
/// (QB): a refusal before it costs nothing. A drill whose cleanup failed is recorded in
/// the same transaction (RS3).
async fn begin(
    d: &Deployer,
    daemon: &dyn Following,
    opts: &FailoverOpts,
    drill_left: Option<(DeployJournal, String)>,
) -> Result<DeployJournal, DeployError> {
    if let Some(p) = d.store().journal()? {
        return Err(DeployError::Refused(format!(
            "an identity operation is pending: {}",
            crate::identity::pending_refusal(p.kind)
        )));
    }
    steps::refuse_under_a_hold(d)?;
    let old = d.store().current_deployment()?;
    let (base, hostname) = daemon.runtime_target().await;
    let answers = probe(d, old.as_ref(), &base).await;
    let path = match (answers, opts.fast, opts.from_device) {
        (true, ..) if opts.auto => {
            return Err(DeployError::Refused(
                "the runtime answers: an automatic failover does not replace a healthy runtime"
                    .into(),
            ))
        }
        (true, ..) => GRACEFUL,
        (false, true, _) if opts.auto => {
            return Err(DeployError::Refused(
                "an automatic failover never rotates the repo key".into(),
            ))
        }
        (false, true, _) => FAST,
        (false, _, true) if opts.auto => {
            return Err(DeployError::Refused(
                "an automatic failover never builds from the device alone".into(),
            ))
        }
        (false, _, true) => FROM_DEVICE,
        (false, false, false) => WAITING,
    };
    // The device leased itself (it signed offline writes) or holds commits the old
    // runtime never accepted: the old bucket is behind the replica, so only a build
    // from the device is right, and that is the user's explicit choice (QA).
    if matches!(path, GRACEFUL | WAITING) && device_ahead(d)? {
        return Err(DeployError::Refused(device_ahead_message()));
    }
    // The old app is ours to destroy only if this Fly account sees it: a missing app
    // reads as destroyed, so an app in another account must never pass for one (S14).
    let ours = match &old {
        Some(o) => d.p.compute.app_exists(&o.app).await?,
        None => false,
    };
    if path == WAITING && !ours {
        return Err(DeployError::Refused(
            "the runtime does not answer, and its app is not in this Fly account, so its \
             Machines cannot be confirmed destroyed: use --from-device (waits out its \
             lease) or --failover (rotates the repo key)"
                .into(),
        ));
    }
    // Where the new Machine starts, settled before anything is journalled, held or
    // made (B1-R1): the region asked for, else the old deployment's (or its geo's
    // nearest open one, if it has closed since), else the configured one.
    let asked = match (&opts.region, &old) {
        (Some(r), _) => Some(r.as_str()),
        (None, Some(_)) => None,
        (None, None) => d.region.as_deref(),
    };
    let region =
        d.p.compute
            .settle_region(asked, old.as_ref().map(|o| o.region.as_str()))
            .await?;
    let mut data = json!({
        "path": path,
        "hostname": hostname,
        "old_base_url": base,
        "old_app_ours": ours,
        "auto": opts.auto,
        (steps::START_REGION): region,
    });
    if let Some(o) = &old {
        data["old_app"] = json!(o.app);
        data["old_bucket"] = json!(o.bucket);
        data["old_key_id"] = json!(o.key_id);
        data["old_policy_arn"] = json!(o.policy_arn);
    }
    let now = d.clock.now_micros();
    let mut drill_report = None;
    let mut drill_app = None;
    if let Some((dj, e)) = &drill_left {
        let names: Vec<String> = ["app", "bucket", "key_id", "hostname"]
            .iter()
            .filter_map(|k| dj.data[*k].as_str().map(|v| format!("{k} {v}")))
            .collect();
        let why = format!(
            "a rebuild drill's cleanup failed ({e}) when a failover took over; delete its \
             resources yourself: {}",
            names.join(", ")
        );
        data["warnings"] = json!([why.clone()]);
        drill_app = dj.data["app"]
            .as_str()
            .map(|a| (a.to_string(), why.clone()));
        let started = dj.data["started"].as_u64().unwrap_or(now);
        drill_report = Some(DrillReport {
            ok: false,
            checks: Vec::new(),
            duration_secs: now.saturating_sub(started) / 1_000_000,
            at: now,
            error: Some(why),
        });
    }
    let j = DeployJournal {
        kind: DeployKind::Failover,
        stage: 0,
        data,
        waiting: false,
    };
    d.store().transaction(|tx| {
        if let Some(r) = &drill_report {
            tx.set_last_drill(r)?;
        }
        if let Some((app, why)) = &drill_app {
            // Not looked for: only the user can say it is gone.
            tx.add_unmanaged(app, why, now, None)?;
        }
        if opts.auto {
            tx.set_last_auto_failover(now)?;
        }
        tx.set_deploy_journal(&j)
    })?;
    Ok(j)
}

/// Whether the device is ahead of the old runtime's bucket: it leased itself (it
/// signed offline writes) or holds commits the old runtime never accepted.
fn device_ahead(d: &Deployer) -> Result<bool, DeployError> {
    let s = d.store();
    let holder = s
        .issuer_state()?
        .and_then(|st| st.current().map(|c| c.holder.clone()));
    Ok(holder.as_deref() == Some(d.device_id.as_str()) || s.provisional_head()?.is_some())
}

fn device_ahead_message() -> String {
    format!(
        "this device holds writes the old runtime does not have, so its bucket cannot be \
         reused: run `{FROM_DEVICE_COMMAND}` (a new runtime built from this device; \
         writes the old runtime accepted that this device never followed are lost)"
    )
}

/// Whether the old runtime answers `describeServer`, at its Fly address when it is
/// ours, else at the base URL the daemon follows.
async fn probe(d: &Deployer, old: Option<&Deployment>, base: &str) -> bool {
    match old {
        Some(o) => match d.p.net.url_for(&d.p.compute.app_host(&o.app)).await {
            Ok(url) => describes(&url).await,
            Err(_) => false,
        },
        None => describes(base).await,
    }
}

/// Stages: 0 the new app and its certificate; 1–4 the path's own steps, ending with
/// the daemon following the new runtime; 5 the hostname; 6 the relays and the hold
/// lifted; 7 leased (else the journal waits); 8 the old app cleaned up.
async fn go(
    d: &Deployer,
    daemon: &dyn Following,
    j: DeployJournal,
    unattended: bool,
) -> Result<Value, DeployError> {
    // A run makes at most one fresh runtime, as a move does: past a set-aside (this
    // run's or an earlier one's), the next hydrated runtime is set aside and refused.
    let healed = j.data["dead"].as_array().is_some_and(|a| !a.is_empty());
    match pass(d, daemon, j, unattended, healed).await? {
        Pass::Done(v) => Ok(v),
        Pass::Heal(j) => {
            // The image re-verified before it is pushed to the fresh app (S3).
            let fresh = d.reverified()?;
            match pass(&fresh, daemon, j, unattended, true).await? {
                Pass::Done(v) => Ok(v),
                Pass::Heal(_) => Err(DeployError::Refused(
                    "the failover set its new runtime aside twice in one run".into(),
                )),
            }
        }
    }
}

/// How one pass through the stages ended.
enum Pass {
    Done(Value),
    /// The new runtime was set aside: the journal is back at stage 0.
    Heal(DeployJournal),
}

async fn pass(
    d: &Deployer,
    daemon: &dyn Following,
    j: DeployJournal,
    unattended: bool,
    healed: bool,
) -> Result<Pass, DeployError> {
    let mut r = Run { d, j };
    steps::settle_start_region(&mut r).await?;
    // A stop's command is cleared by any run that starts again: one that stops at the
    // same place names it again, and one that gets past it (the command, or an
    // unattended resume whose reason is gone) leaves no stale command in `status`.
    if r.j.data.get("needs").is_some() {
        if let Some(m) = r.j.data.as_object_mut() {
            m.remove("needs");
        }
        r.save()?;
    }
    let hostname = r.need("hostname")?;
    let path = r.need("path")?;
    let ours = r.j.data["old_app_ours"].as_bool() == Some(true);
    let reuse = matches!(path.as_str(), GRACEFUL | WAITING) && ours;
    if r.j.stage == 0 {
        let app = steps::new_app(&mut r, "app").await?;
        steps::issue_cert(&mut r, &app, &hostname).await?;
        r.done(0)?;
    }
    let app = r.need("app")?;
    // After a set-aside the grants are held and the old runtime released already: the
    // failover keeps its hold through the heal.
    let healing = r.j.data["dead"].as_array().is_some_and(|a| !a.is_empty());
    if r.j.stage == 1 && healing {
        r.done(1)?;
    }
    if r.j.stage == 1 {
        let driver = daemon.driver().await;
        match path.as_str() {
            GRACEFUL => {
                driver.hold_grants(HOLD_REASON).await?;
                // A graceful run again meets the silent runtime: only a path that does
                // not need it gets past this stage.
                let way_out = format!(
                    "Run `{RESUME_COMMAND}` again once it answers, or `{ESCALATE_COMMAND}` \
                     (rotates the repo key) or `{FROM_DEVICE_COMMAND}` (a new bucket from \
                     this device; waits out the old lease)"
                );
                release_old(&mut r, daemon, &way_out).await?;
            }
            // Waiting, fast and from-device: held from here until the switch is done
            // (stage 6); the fast path's nested rotation keeps this hold.
            _ => driver.hold_grants(HOLD_REASON).await?,
        }
        r.done(1)?;
    }
    if r.j.stage == 2 {
        // An automatic run asks Fly first (R2S3): a runtime healthy again ends it, even
        // with the device ahead (the hand-back then rebases the device's writes onto it).
        if reuse && r.j.data["auto"].as_bool() == Some(true) {
            healthy_again(&mut r, daemon).await?;
        }
        // Asked again under the hold (RS1): a write signed by the device since `begin`
        // means the old bucket is behind, and nothing of it is destroyed.
        if reuse && device_ahead(d)? {
            return needs_command(&mut r, FROM_DEVICE_COMMAND).map(Pass::Done);
        }
        if reuse {
            let old = r.need("old_app")?;
            // A Machines list Fly will not show (another token, another org: a 404) is
            // no confirmation.
            let confirmed = match d.p.compute.app_exists(&old).await {
                Ok(true) => d.p.compute.destroy_machines(&old).await,
                Ok(false) => Err(super::CloudError::Invalid(format!(
                    "Fly does not show {old} to this token"
                ))),
                Err(e) => Err(e),
            };
            if let Err(e) = confirmed {
                return Err(DeployError::Refused(format!(
                    "Fly did not confirm every Machine of {old} destroyed ({e}), so nothing \
                     starts on its bucket. Run again to retry, or use --from-device (a new \
                     bucket from this device; waits out the old lease) or --failover \
                     (rotates the repo key)"
                )));
            }
            let bucket = r.need("old_bucket")?;
            r.put("bucket", &bucket)?;
        } else {
            steps::create_storage(&mut r, "bucket").await?;
        }
        r.done(2)?;
    }
    let bucket = r.need("bucket")?;
    if r.j.stage == 3 {
        let v = steps::scoped_key(&mut r, &app, &bucket, "").await?;
        steps::push_and_start(&mut r, &app, &bucket, &hostname, v, "").await?;
        r.done(3)?;
    }
    if r.j.stage == 4 {
        // The unattended stops come first (A6-R2-2): they sign and send nothing, and an
        // unreachable new runtime must not turn them into errors.
        if path == FAST && r.j.data["rotated"].as_bool() != Some(true) {
            if unattended && !rotation_signed(&r)? {
                if !rotated_elsewhere(&mut r, daemon).await? {
                    return needs_command(&mut r, ESCALATE_COMMAND).map(Pass::Done);
                }
            } else {
                // The new runtime is checked before the rotation is signed for it: it
                // goes to the public directory (A6-R1). `follow_new` checks again
                // before anything is sent to the runtime.
                if !attached_to_new(&r)? {
                    let dep = new_deployment(&r)?;
                    check_runtime_version(&d.client(&dep.base_url, &dep.hostname)).await?;
                }
                rotate(&mut r, daemon).await?;
            }
        }
        if unattended && !reuse && rebuild_needs_signature(&r)? {
            return needs_command(&mut r, RESUME_COMMAND).map(Pass::Done);
        }
        match follow_new(&mut r, daemon, reuse).await {
            // Hydrated by a run cut off before the store recorded it (decided
            // 2026-12-26): never adopted, and healed as a move is. Unattended, the
            // failover names its command and changes nothing. Otherwise the runtime is
            // set aside (its bucket too, unless it is the old bucket a reuse runs on;
            // the region asked for stays) and the failover goes back to stage 0 for a
            // fresh one, keeping its hold.
            Err(e) if steps::already_hydrated(&e) => {
                if unattended {
                    return needs_command(&mut r, RESUME_COMMAND).map(Pass::Done);
                }
                let app = r.str("app").unwrap_or_else(|| "?".into());
                let w = format!(
                    "the new runtime {app} held a repo the device never recorded (a run \
                     cut off after its hydrate); it was set aside"
                );
                let old_bucket = r.str("old_bucket");
                let how = steps::SetAside {
                    back_to: 0,
                    bucket: steps::DeadBucket::Destroy,
                    keep: old_bucket.as_deref(),
                    retire_kept: false,
                };
                steps::set_aside(&mut r, w, how).await?;
                if !healed {
                    return Ok(Pass::Heal(r.j.clone()));
                }
                return Err(DeployError::Refused(format!(
                    "the new runtime {app} held a repo the device never recorded, as the \
                     one set aside before it did: both were set aside and nothing was \
                     adopted (a run cut off after its hydrate again, or the provider \
                     handing out storage that is not empty). Run `{RESUME_COMMAND}` again \
                     to try once more"
                )));
            }
            got => got?,
        }
        r.done(4)?;
    }
    // From the switch to the lease (HIGH-12.1, D1): a new runtime that does not answer
    // is healed. While the grants are held it was never leased, and is set aside at once,
    // as one cut off after its hydrate is; once released it may hold a lease, and is set
    // aside only once that lease has expired.
    if (5..=7).contains(&r.j.stage) {
        let base = r.need("base_url")?;
        match new_runtime_answers(&r, &base, &hostname).await {
            Ok(()) => {
                let_go_of_set_aside_hold(&mut r, daemon, HOLD_REASON).await?;
                clear_heal_wait(&mut r)?;
            }
            Err(why) => {
                // `granted`: waited out already, and held again since, by a run cut off
                // before the set-aside.
                let held = grants_still_held(&r, HOLD_REASON)?
                    && r.j.data["granted"].as_bool() != Some(true);
                if !held
                    && wait_out_lease(&mut r, daemon, &base, &hostname, &why)
                        .await?
                        .is_some()
                {
                    return Ok(Pass::Done(report(&r, false)));
                }
                if unattended {
                    return needs_command(&mut r, RESUME_COMMAND).map(Pass::Done);
                }
                if held {
                    daemon.driver().await.hold_grants(HOLD_REASON).await?;
                } else if hold_for_set_aside(&mut r, daemon, HOLD_REASON, &why)
                    .await?
                    .is_some()
                {
                    return Ok(Pass::Done(report(&r, false)));
                }
                return set_aside_dead(&mut r, &why, reuse, held, healed).await;
            }
        }
    }
    if r.j.stage == 5 {
        steps::point_hostname(&mut r, &app, &hostname).await?;
        let base = r.need("base_url")?;
        steps::verify_hostname(&mut r, &hostname, &base).await?;
        r.done(5)?;
    }
    if r.j.stage == 6 {
        steps::crawl(&mut r, &hostname).await?;
        daemon.driver().await.release_grants(HOLD_REASON).await?;
        r.done(6)?;
    }
    if r.j.stage == 7 {
        if r.j.data["escalate"].as_bool() == Some(true)
            && r.j.data["rotated"].as_bool() != Some(true)
        {
            if unattended && !rotation_signed(&r)? {
                if !rotated_elsewhere(&mut r, daemon).await? {
                    return needs_command(&mut r, ESCALATE_COMMAND).map(Pass::Done);
                }
            } else {
                rotate(&mut r, daemon).await?;
            }
        }
        let _ = daemon.lease_tick().await;
        let base = r.need("base_url")?;
        let leased = !d.client(&base, &hostname).identity().await?.needs_lease;
        if !leased {
            r.j.waiting = true;
            r.save()?;
            return Ok(Pass::Done(report(&r, false)));
        }
        r.j.waiting = false;
        r.done(7)?;
    }
    if r.j.stage == 8 {
        cleanup_old(&mut r, reuse).await?;
        steps::finish_dead(&mut r).await?;
        r.done(8)?;
    }
    d.store().transaction(|tx| tx.clear_deploy_journal())?;
    Ok(Pass::Done(report(&r, true)))
}

/// Graceful: the old runtime releases and the follower reaches the head it names. A
/// resumed release finds the runtime holding nothing (NotHolder): its latest commit is
/// the head. A runtime silent since the probe is refused with `way_out`: the commands
/// that work from the caller's journal.
pub(crate) async fn release_old(
    r: &mut Run<'_>,
    daemon: &dyn Following,
    way_out: &str,
) -> Result<(), DeployError> {
    let driver = daemon.driver().await;
    let asked = r.j.data["releasing"].as_bool() == Some(true);
    if !asked {
        r.put("releasing", true)?;
    }
    let head = match driver.release_for_rotation().await? {
        RotationRelease::Released(head) => head,
        RotationRelease::SelfHeld => None,
        RotationRelease::CutOff(_) if asked => match driver.client().get_latest_commit().await {
            Ok((head, _)) => Some(head),
            Err(e) => {
                return Err(DeployError::Refused(format!(
                    "the old runtime does not answer ({e}); grants stay held. {way_out}"
                )))
            }
        },
        RotationRelease::CutOff(why) => {
            return Err(DeployError::Refused(format!(
                "the old runtime {why} after answering the probe; grants stay held. \
                 {way_out}"
            )))
        }
    };
    if let Some(head) = head {
        if driver.wait_for_replica(&head).await?.is_some() {
            return Err(DeployError::Refused(
                "the replica has not reached the old runtime's last commit yet; run again".into(),
            ));
        }
    }
    Ok(())
}

/// A new runtime that does not answer after the switch is set aside and the failover
/// goes back to stage 0 for a fresh one, keeping its hold, as one cut off after its
/// hydrate is (D1; the caller waited out any lease it could hold). On a reused bucket
/// its Machines must be confirmed destroyed first (S2): nothing else starts on that
/// bucket while one may run. On the other paths its own bucket is destroyed if it was
/// never leased (`held`: the grants never left the device), else retired for
/// `pdsswarm cleanup`, since it may hold writes the replica never followed. Past an
/// earlier set-aside, the failover refuses, so a run makes at most one fresh runtime.
async fn set_aside_dead(
    r: &mut Run<'_>,
    why: &str,
    reuse: bool,
    held: bool,
    healed: bool,
) -> Result<Pass, DeployError> {
    let app = r.str("app").unwrap_or_else(|| "?".into());
    if reuse {
        match r.d.p.compute.destroy_machines(&app).await {
            Err(e) if e.status() != Some(404) => {
                return Err(DeployError::Refused(format!(
                    "the new runtime {app} does not answer ({why}), and Fly did not confirm \
                     every Machine of it destroyed ({e}), so nothing starts on the old \
                     bucket. Run `{RESUME_COMMAND}` again to retry"
                )))
            }
            _ => {}
        }
    }
    let w = if held {
        format!(
            "the new runtime {app} did not answer before it was leased ({why}); it was set aside"
        )
    } else {
        format!(
            "the new runtime {app} did not answer after it was granted the lease ({why}); it \
             was set aside once any lease it could hold had expired, and its bucket kept for \
             `pdsswarm cleanup`"
        )
    };
    let old_bucket = r.str("old_bucket");
    // A runtime that may have been leased keeps its bucket (A4-R4): left out of `dead`,
    // so the last stage's `finish_dead` never deletes it, and retired by the set-aside's
    // own write (A4-R12): retired before it, a cut and the runtime answering again would
    // leave the live deployment's bucket retired, for `pdsswarm cleanup` to delete;
    // retired after it, an abort between the two would leave it untracked. A reused
    // bucket is the old one, kept as ever.
    let leased = !held && !reuse;
    let keep = if leased { r.str("bucket") } else { old_bucket };
    if let Some(m) = r.j.data.as_object_mut() {
        // Written with the set-aside: the fresh runtime starts unleased.
        m.remove("granted");
    }
    let how = steps::SetAside {
        back_to: 0,
        bucket: if held {
            steps::DeadBucket::Destroy
        } else {
            steps::DeadBucket::Retire
        },
        keep: keep.as_deref(),
        retire_kept: leased,
    };
    steps::set_aside(r, w, how).await?;
    if !healed {
        return Ok(Pass::Heal(r.j.clone()));
    }
    Err(DeployError::Refused(format!(
        "the new runtime {app} does not answer ({why}), as the one set aside before it did: \
         both were set aside (the provider seems to be failing to run the runtime). Run \
         `{RESUME_COMMAND}` again to try once more"
    )))
}

/// Whether the new runtime at `base` answers its control endpoint, retried
/// [`PROBE_RETRIES`] times `timing.probe` apart: a blip costs no new app.
pub(crate) async fn new_runtime_answers(
    r: &Run<'_>,
    base: &str,
    hostname: &str,
) -> Result<(), String> {
    let client = r.d.client(base, hostname);
    let mut last = client.identity().await.map(|_| ());
    for _ in 0..PROBE_RETRIES {
        if last.is_ok() {
            break;
        }
        tokio::time::sleep(r.d.timing.probe).await;
        last = client.identity().await.map(|_| ());
    }
    last.map_err(|e| e.to_string())
}

/// Whether the grants are still held for `reason`: until then no runtime was leased
/// under the operation, and a dead one is set aside at once, as one cut off after its
/// hydrate is (decided 2026-12-26, D1).
pub(crate) fn grants_still_held(r: &Run<'_>, reason: &str) -> Result<bool, DeployError> {
    let hold = r.d.store().transaction(|tx| tx.operation_hold())?;
    Ok(hold.as_deref() == Some(reason))
}

/// D1: a new runtime found dead after its grants were released may hold a lease, and
/// writes the replica lacks. It is set aside only once any lease it could hold has
/// expired plus skew, as the lease driver reckons a takeover
/// ([`crate::lease_driver::LeaseDriver::lease_bound`]). Until then the journal waits,
/// naming the wall time (`heal_after`, µs) and why, and this returns that time. After
/// it, the replica catches up with the runtime if it still answers, the journal's wait
/// is cleared, and `None` says the caller may set it aside.
pub(crate) async fn wait_out_lease(
    r: &mut Run<'_>,
    daemon: &dyn Following,
    base: &str,
    hostname: &str,
    why: &str,
) -> Result<Option<u64>, DeployError> {
    let driver = daemon.driver().await;
    if let Some(until) = driver.lease_bound().await? {
        // A failover waiting is one the daemon resumes (and identity operations may run
        // beside); a move never waits so.
        r.j.waiting = r.j.kind == crate::store::DeployKind::Failover;
        r.j.data["heal_after"] = json!(until);
        r.j.data["heal_why"] = json!(why);
        r.save()?;
        return Ok(Some(until));
    }
    if let Ok((head, _)) = r.d.client(base, hostname).get_latest_commit().await {
        if driver.wait_for_replica(&head).await?.is_some() {
            return Err(DeployError::Refused(
                "the replica has not reached the dead runtime's last commit yet; run again".into(),
            ));
        }
    }
    clear_heal_wait(r)?;
    Ok(None)
}

/// Hold the grants (for `reason`) to set aside a dead runtime that may have been
/// leased, `granted` journalled first: a run cut off before the set-aside left that
/// hold, and the next run knows it as its own (A4-R6). The hold is taken only if no
/// lease binds under the driver's lock (A4-R5): a tick that leased the runtime since
/// the wait was checked (it answered again for a moment) leaves its bound, recorded as
/// the wait, and nothing is held or set aside.
pub(crate) async fn hold_for_set_aside(
    r: &mut Run<'_>,
    daemon: &dyn Following,
    reason: &str,
    why: &str,
) -> Result<Option<u64>, DeployError> {
    r.put("granted", true)?;
    let Some(until) = daemon
        .driver()
        .await
        .hold_grants_unless_bound(reason)
        .await?
    else {
        return Ok(None);
    };
    if let Some(m) = r.j.data.as_object_mut() {
        m.remove("granted");
    }
    r.j.waiting = r.j.kind == crate::store::DeployKind::Failover;
    r.j.data["heal_after"] = json!(until);
    r.j.data["heal_why"] = json!(why);
    r.save()?;
    Ok(Some(until))
}

/// The new runtime answers again after a run took the grants back to set it aside
/// and was cut off before it did (`granted`): the hold is lifted, with `granted` in the
/// same write, so the runtime is leased again rather than the operation waiting on its
/// own hold for ever (A4-R6).
pub(crate) async fn let_go_of_set_aside_hold(
    r: &mut Run<'_>,
    daemon: &dyn Following,
    reason: &str,
) -> Result<(), DeployError> {
    if r.j.data["granted"].as_bool() != Some(true) {
        return Ok(());
    }
    if let Some(m) = r.j.data.as_object_mut() {
        m.remove("granted");
    }
    let j = r.j.clone();
    daemon
        .driver()
        .await
        .release_grants_with(reason, |tx| tx.set_deploy_journal(&j))
        .await?;
    Ok(())
}

/// The runtime answers again (or was set aside): a heal's wait no longer applies.
pub(crate) fn clear_heal_wait(r: &mut Run<'_>) -> Result<(), DeployError> {
    let Some(m) = r.j.data.as_object_mut() else {
        return Ok(());
    };
    if m.remove("heal_after").is_some() | m.remove("heal_why").is_some() {
        r.j.waiting = false;
        r.save()?;
    }
    Ok(())
}

/// Fast: plan 4a's rotation with `failover`, as the nested identity operation (B6).
/// The repo key it rotates from is journalled first; a rotation the directory already
/// shows (its atproto key is no longer that one) is done, a `RotateRepoKey` journal
/// pending is finished, and any other identity journal is an error. The rotation's
/// own finish journals `rotated` in the same transaction.
async fn rotate(r: &mut Run<'_>, daemon: &dyn Following) -> Result<(), DeployError> {
    if r.str("rotate_from").is_none() {
        let from = r.d.vault.public_keys().repo;
        r.put("rotate_from", from)?;
    }
    let ctx = daemon.op_ctx().await.map_err(DeployError::Refused)?;
    let pending = r.d.store().journal()?;
    match pending {
        Some(j) if j.kind == IdentityKind::RotateRepoKey => {
            identity::resume_held(&ctx).await?;
        }
        Some(j) => {
            return Err(DeployError::Refused(format!(
                "{} is pending under the failover: {}; then run the failover again",
                j.kind.described(),
                crate::identity::finish_hint(j.kind)
            )))
        }
        None if rotated_in_directory(r, &ctx).await? => {}
        None => {
            identity::rotate_repo_key_held(&ctx, true).await?;
        }
    }
    r.put("rotated", true)
}

/// An automatic failover asks Fly once more just before the old Machines go (Q1): only
/// a Machine Fly still reports unhealthy goes on. An answer Fly could not give (QC,
/// decided 2026-12-24) is an error that keeps the journal at stage 2 with the hold on,
/// retried with backoff: nothing is destroyed, and the day's failover is not given up
/// to one failed call. Healthy again ends it, destroying nothing of the old runtime.
/// The journal goes back to stage 0 first (RB2: an abort interrupted after the new app
/// is gone re-makes the app, never follows a missing one); then the new app goes, the
/// hold is lifted and the journal cleared, and only then are the challenge records set
/// back to the old app's (N5, so the old certificate stays renewable); a failure there
/// is a warning (R2N1).
async fn healthy_again(r: &mut Run<'_>, daemon: &dyn Following) -> Result<(), DeployError> {
    let d = r.d;
    let old = r.need("old_app")?;
    match d.p.compute.machine_health(&old).await {
        super::Health::Unhealthy(_) => return Ok(()),
        super::Health::Healthy => {}
        super::Health::Unknown(e) => {
            return Err(DeployError::Refused(format!(
                "Fly could not confirm {old} unhealthy ({e}); nothing was destroyed, and \
                 Fly is asked again"
            )))
        }
    }
    let app = r.need("app")?;
    let hostname = r.need("hostname")?;
    r.j.stage = 0;
    r.save()?;
    steps::destroy_app(r, &app).await?;
    daemon.driver().await.release_grants(HOLD_REASON).await?;
    d.store().transaction(|tx| tx.clear_deploy_journal())?;
    let _ = daemon.lease_tick().await;
    let warning = match steps::restore_challenge_records(r, &old, &hostname).await {
        Ok(w) => w,
        Err(e) => Some(format!(
            "the challenge records for {hostname} could not be set back to {old}'s ({e}); \
             they still name the removed app {app}"
        )),
    };
    let warning = warning
        .map(|w| format!("; warning: {w}"))
        .unwrap_or_default();
    Err(DeployError::Refused(format!(
        "the automatic failover stopped: Fly reports {old} healthy again, so nothing of it \
         was destroyed{warning}"
    )))
}

/// Unattended, with the rotation not journalled done: whether it was finished outside
/// this run (the identity retry, `identity confirm`) and the directory shows it (RS4).
/// Recorded when it was; any doubt (no context, the directory unreadable) is no.
async fn rotated_elsewhere(r: &mut Run<'_>, daemon: &dyn Following) -> Result<bool, DeployError> {
    if r.str("rotate_from").is_none() {
        return Ok(false);
    }
    let Ok(ctx) = daemon.op_ctx().await else {
        return Ok(false);
    };
    if !rotated_in_directory(r, &ctx).await.unwrap_or(false) {
        return Ok(false);
    }
    r.put("rotated", true)?;
    Ok(true)
}

/// Whether following the new runtime now would sign a new device list (N2).
fn rebuild_needs_signature(r: &Run<'_>) -> Result<bool, DeployError> {
    let d = r.d;
    let app = r.need("app")?;
    let attached = d
        .store()
        .current_deployment()?
        .is_some_and(|dep| dep.app == app);
    Ok(!attached
        && device_list_needs_signature(
            &d.vault,
            &d.store,
            &did_info(d)?,
            &d.device_id,
            d.clock.now_micros(),
        )?)
}

/// Whether the directory names the vault's current repo key, and that is not the one
/// the rotation started from (N7).
async fn rotated_in_directory(r: &Run<'_>, ctx: &identity::Ctx) -> Result<bool, DeployError> {
    let from = r.need("rotate_from")?;
    let current = r.d.vault.public_keys().repo;
    let state = ctx
        .plc
        .state(&r.d.did)
        .await
        .map_err(|e| DeployError::Refused(format!("the directory could not be read: {e}")))?;
    Ok(current != from && state.verification_methods.get("atproto") == Some(&current))
}

/// Whether the rotation is already signed (its journal pending): finishing it needs no
/// new signature.
fn rotation_signed(r: &Run<'_>) -> Result<bool, DeployError> {
    Ok(r.d
        .store()
        .journal()?
        .is_some_and(|j| j.kind == IdentityKind::RotateRepoKey))
}

/// Stop where the next stage needs a signature: the journal stays, naming `cmd`.
fn needs_command(r: &mut Run<'_>, cmd: &str) -> Result<Value, DeployError> {
    r.j.data["needs"] = json!(cmd);
    r.save()?;
    let mut out = report(r, false);
    out["needs"] = json!(cmd);
    Ok(out)
}

/// Whether the store already follows the new app (a run cut off after the switch's
/// attach).
fn attached_to_new(r: &Run<'_>) -> Result<bool, DeployError> {
    let app = r.need("app")?;
    Ok(r.d
        .store()
        .current_deployment()?
        .is_some_and(|dep| dep.app == app))
}

/// The deployment the journal names, with the old app to clean up.
fn new_deployment(r: &Run<'_>) -> Result<Deployment, DeployError> {
    let mut dep = deployment_from(r, "")?;
    if let Some(app) = r.str("old_app") {
        dep.previous = Some(PreviousApp {
            app,
            key_id: r.str("old_key_id"),
            policy_arn: r.str("old_policy_arn"),
        });
    }
    Ok(dep)
}

/// Follow the new runtime: `adopt` on a reused bucket, `rebuild` on a fresh one, the
/// deployment written in that transaction; then the daemon switches to it. A
/// deployment already naming the new app means the transaction finished before a
/// crash.
async fn follow_new(
    r: &mut Run<'_>,
    daemon: &dyn Following,
    reuse: bool,
) -> Result<(), DeployError> {
    let d = r.d;
    let dep = if attached_to_new(r)? {
        d.store()
            .current_deployment()?
            .ok_or_else(|| DeployError::Refused("the deployment vanished".into()))?
    } else {
        let dep = new_deployment(r)?;
        let client = d.client(&dep.base_url, &dep.hostname);
        // Again after the rotation, before the signed refresh: a cut-off run's runtime
        // may have been replaced since stage 4 began (A6-R1).
        check_runtime_version(&client).await?;
        if r.j.data["rotated"].as_bool() == Some(true) {
            // Started before the rotation: it must verify the re-signed head under the
            // new key.
            client.refresh_identity().await?;
        }
        // The old follower stops before the store is written for the new runtime
        // (A2-R3); the switch below restarts it, a failure here on the old one.
        let info = did_info(d)?;
        daemon.pause_following().await;
        let written = if reuse {
            adopt(&d.store, &client, |tx| tx.set_deployment(&dep)).await
        } else {
            rebuild_with(
                &d.vault,
                &d.store,
                &client,
                &info,
                &d.device_id,
                &*d.clock,
                d.lease,
                |tx| tx.set_deployment(&dep),
            )
            .await
            .map(|_| ())
        };
        if let Err(e) = written {
            daemon.resume_following();
            return Err(e.into());
        }
        dep
    };
    daemon.switch(&dep).await?;
    Ok(())
}

/// Once the new runtime is leased: the old app's scoped key and policy deleted (S12),
/// the old app destroyed (unmanaged if the provider will not let us), and the old
/// bucket retired unless reused.
async fn cleanup_old(r: &mut Run<'_>, reuse: bool) -> Result<(), DeployError> {
    let d = r.d;
    let ours = r.j.data["old_app_ours"].as_bool() == Some(true);
    if let (Some(old), false) = (r.str("old_app"), ours) {
        // Another account's app (S14): neither it nor its key can be reached.
        let now = d.clock.now_micros();
        let why = "not in the configured Fly account; its app and Tigris key are left to you";
        d.store()
            .transaction(|tx| tx.add_unmanaged(&old, why, now, None))?;
        r.warn(format!("{old}: {why}"))?;
    } else if let Some(old) = r.str("old_app") {
        let (key_id, policy) = (r.str("old_key_id"), r.str("old_policy_arn"));
        if let Err(e) =
            d.p.storage
                .delete_key(key_id.as_deref(), policy.as_deref())
                .await
        {
            if matches!(e.status(), Some(401 | 403 | 404)) {
                r.warn(format!(
                    "the old runtime's key could not be deleted ({e}); delete it yourself"
                ))?;
            } else {
                return Err(e.into());
            }
        }
        steps::destroy_app(r, &old).await?;
    }
    let now = d.clock.now_micros();
    let old_bucket = r.str("old_bucket");
    d.store().transaction(|tx| {
        if let (Some(b), false) = (&old_bucket, reuse) {
            tx.retire_bucket(b, now)?;
        }
        if let Some(mut dep) = tx.current_deployment()? {
            dep.previous = None;
            tx.set_deployment(&dep)?;
        }
        Ok(())
    })?;
    Ok(())
}

fn report(r: &Run<'_>, done: bool) -> Value {
    let path = r.str("path").unwrap_or_default();
    let mut warnings = r.j.data.get("warnings").cloned().unwrap_or(json!([]));
    if path == FROM_DEVICE {
        if let Some(a) = warnings.as_array_mut() {
            a.push(json!(
                "built from this device alone: writes the old runtime accepted that this \
                 device never followed are lost"
            ));
        }
    }
    json!({
        "path": path,
        "app": r.str("app"),
        "bucket": r.str("bucket"),
        "hostname": r.str("hostname"),
        "old_app": r.str("old_app"),
        "done": done,
        "waiting": !done,
        // A dead new runtime that may hold a lease is healed after this (µs, D1).
        "heal_after": r.j.data.get("heal_after").cloned().unwrap_or(Value::Null),
        "relays": r.j.data.get("crawl").cloned().unwrap_or(Value::Null),
        "warnings": warnings,
    })
}

/// `pdsswarm cleanup`: delete every retired bucket once the user typed `delete`.
pub async fn cleanup(d: &Deployer, typed: &str) -> Result<Vec<String>, DeployError> {
    if typed.trim() != "delete" {
        return Err(DeployError::Refused(
            "nothing deleted: type `delete` to delete the retired buckets".into(),
        ));
    }
    let retired = d.store().retired()?;
    // Never the bucket the deployment runs on, whatever left it retired (A4-R12).
    let live = d.store().current_deployment()?.map(|dep| dep.bucket);
    let mut gone = Vec::new();
    for b in retired {
        if Some(&b.bucket) == live.as_ref() {
            continue;
        }
        d.p.storage.delete_bucket(&b.bucket).await?;
        d.store().transaction(|tx| tx.unretire_bucket(&b.bucket))?;
        gone.push(b.bucket);
    }
    Ok(gone)
}

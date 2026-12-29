//! First provisioning: a new app, bucket and scoped key, the runtime started from the
//! device's image, attached (the deployment written in the attach transaction), the
//! daemon switched to it, then the certificate, the hostname and the relays.

use serde_json::{json, Value};

use super::steps::{self, DeployError, Deployer, Run};
use super::{Providers, RecordKind, RecordSpec};
use crate::attach::{attach_with, device_list_needs_signature, DidInfo};
use crate::daemon::SwitchRuntime;
use crate::store::{DeployJournal, DeployKind, Deployment};

/// Provision a runtime serving `hostname` for the DID in the store, or continue the
/// provisioning journalled for it. `new_account` (the password hash, typed in this run
/// and never journalled) seeds the account state of a new account.
///
/// Refused when the device already follows a runtime it did not provision (lease state
/// without a deployment record: a hand-attached runtime, S14; use `failover`), when a
/// deployment exists, or while another operation is journalled.
pub async fn provision(
    d: &Deployer,
    switch: &dyn SwitchRuntime,
    hostname: &str,
    new_account: Option<Value>,
) -> Result<Value, DeployError> {
    provision_in(d, switch, hostname, new_account, None).await
}

/// [`provision`], its Machine started in `region` (`pdsswarm provision --region`,
/// B1-R3-3) rather than the configured one: settled before anything is journalled on
/// a new provisioning, and on a resumed one until its Machine has started (as
/// failover and move do). The configured region never replaces one a run settled.
pub async fn provision_in(
    d: &Deployer,
    switch: &dyn SwitchRuntime,
    hostname: &str,
    new_account: Option<Value>,
    region: Option<&str>,
) -> Result<Value, DeployError> {
    provision_by(d, switch, hostname, new_account, region, false).await
}

/// The journal key marking a provisioning `pdsswarm create --provision` began
/// (B1-R4-1). That command goes on with it: until it switches there is no
/// `config.toml`, so no daemon for `pdsswarm provision`, and it alone has the new
/// account's password.
pub const BY_CREATE: &str = "by_create";

/// [`provision_in`] for `pdsswarm create --provision`: a provisioning it begins is
/// marked [`BY_CREATE`], so a refusal that names a command to run names it.
pub async fn provision_created(
    d: &Deployer,
    switch: &dyn SwitchRuntime,
    hostname: &str,
    new_account: Option<Value>,
    region: Option<&str>,
) -> Result<Value, DeployError> {
    provision_by(d, switch, hostname, new_account, region, true).await
}

async fn provision_by(
    d: &Deployer,
    switch: &dyn SwitchRuntime,
    hostname: &str,
    new_account: Option<Value>,
    region: Option<&str>,
    by_create: bool,
) -> Result<Value, DeployError> {
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    let journal = d.store().deploy_journal()?;
    let j = match journal {
        Some(j) if j.kind == DeployKind::Provision => {
            if j.data["hostname"].as_str() != Some(hostname) {
                return Err(DeployError::Refused(format!(
                    "a provisioning for {} is in progress; resume it",
                    j.data["hostname"]
                )));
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
        None => {
            check_can_provision(d, hostname)?;
            // Settled before it journals (B1-R1): a region no Machine can start in
            // leaves nothing to resume or abort.
            let region =
                d.p.compute
                    .settle_region(region.or(d.region.as_deref()), None)
                    .await?;
            let mut data = json!({"hostname": hostname, (steps::START_REGION): region});
            if by_create {
                data[BY_CREATE] = json!(true);
            }
            let j = DeployJournal {
                kind: DeployKind::Provision,
                stage: 0,
                data,
                waiting: false,
            };
            d.store().transaction(|tx| tx.set_deploy_journal(&j))?;
            j
        }
    };
    run(d, switch, j, new_account, false).await
}

/// Continue the journalled provisioning, if there is one.
pub async fn resume(
    d: &Deployer,
    switch: &dyn SwitchRuntime,
    new_account: Option<Value>,
) -> Result<Option<Value>, DeployError> {
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    let journal = d.store().deploy_journal()?;
    match journal {
        Some(j) if j.kind == DeployKind::Provision => {
            run(d, switch, j, new_account, false).await.map(Some)
        }
        _ => Ok(None),
    }
}

/// [`resume`] for the daemon, with no one at the device: an attach still to come that
/// would sign a device list (Touch ID) is left for `pdsswarm provision` (N2).
pub async fn resume_unattended(
    d: &Deployer,
    switch: &dyn SwitchRuntime,
) -> Result<Option<Value>, DeployError> {
    let lock = d.store().identity_lock();
    let _one = lock.lock_owned().await;
    let journal = d.store().deploy_journal()?;
    match journal {
        Some(j) if j.kind == DeployKind::Provision => {
            if j.stage <= 4 {
                let app = j.data["app"].as_str().unwrap_or_default();
                let attached = d
                    .store()
                    .current_deployment()?
                    .is_some_and(|dep| dep.app == app);
                let now = d.clock.now_micros();
                if !attached
                    && device_list_needs_signature(
                        &d.vault,
                        &d.store,
                        &did_info(d)?,
                        &d.device_id,
                        now,
                    )?
                {
                    let hostname = j.data["hostname"].as_str().unwrap_or_default().to_string();
                    let cmd = format!("pdsswarm provision --hostname {hostname}");
                    // Journalled, so `deployment` shows it under `next` (R2N2).
                    let mut j = j;
                    j.data["needs"] = json!(cmd);
                    d.store().transaction(|tx| tx.set_deploy_journal(&j))?;
                    return Ok(Some(
                        json!({"hostname": hostname, "done": false, "needs": cmd}),
                    ));
                }
            }
            run(d, switch, j, None, true).await.map(Some)
        }
        _ => Ok(None),
    }
}

fn check_can_provision(d: &Deployer, hostname: &str) -> Result<(), DeployError> {
    let s = d.store();
    if let Some(p) = s.journal()? {
        return Err(DeployError::Refused(format!(
            "an identity operation is pending: {}",
            crate::identity::pending_refusal(p.kind)
        )));
    }
    if s.current_deployment()?.is_some() {
        return Err(DeployError::Refused(
            "a runtime is provisioned already; use `pdsswarm failover` to replace it".into(),
        ));
    }
    // After a checked teardown the lease state is kept on purpose: the attach builds
    // from the replica and is leased under the recorded release (spec § Tearing down a
    // deployment).
    let torn = s.torn_down()?;
    // The DID still names the torn-down hostname: only that one is provisioned again
    // (survey item 5, decided: refused, not rerouted). A move changes it afterwards.
    if let Some(t) = torn.as_ref().filter(|t| t.hostname != hostname) {
        return Err(DeployError::Refused(format!(
            "the deployment for {old} was torn down and the DID still names it; provision \
             the same hostname (`pdsswarm provision --hostname {old}`), then `pdsswarm \
             move-hostname {hostname}` changes it",
            old = t.hostname
        )));
    }
    let torn_down = torn.is_some();
    if !torn_down && (s.issuer_state()?.is_some() || s.holder_state()?.is_some()) {
        return Err(DeployError::Refused(
            "this device follows a runtime it did not provision; use `pdsswarm failover` \
             to move it to a provisioned one"
                .into(),
        ));
    }
    if s.identity_state()?.is_none() {
        return Err(DeployError::Refused(
            "this device has no identity: create the DID first".into(),
        ));
    }
    Ok(())
}

/// The DID's keys as the store holds them.
pub(crate) fn did_info(d: &Deployer) -> Result<DidInfo, DeployError> {
    let id = d
        .store()
        .identity_state()?
        .ok_or_else(|| DeployError::Refused("this device has no identity".into()))?;
    Ok(DidInfo {
        did: id.did,
        rotation_keys: id.rotation_keys,
        atproto_key: id.atproto_key,
    })
}

/// The deployment the journal describes, as `{prefix}`-named keys give it.
pub(crate) fn deployment_from(run: &Run<'_>, prefix: &str) -> Result<Deployment, DeployError> {
    let k = |name: &str| run.need(&format!("{prefix}{name}"));
    Ok(Deployment {
        app: k("app")?,
        bucket: k("bucket")?,
        key_id: k("key_id")?,
        policy_arn: k("policy_arn")?,
        base_url: k("base_url")?,
        hostname: run.need("hostname")?,
        region: k("region")?,
        image_digest: k("image_digest")?,
        previous: None,
        created_at: run.d.clock.now_micros(),
    })
}

async fn run(
    d: &Deployer,
    switch: &dyn SwitchRuntime,
    j: DeployJournal,
    new_account: Option<Value>,
    unattended: bool,
) -> Result<Value, DeployError> {
    // A run makes at most one fresh runtime, as a move does: past a set-aside (this
    // run's or an earlier one's), the next hydrated runtime is set aside and refused.
    let healed = j.data["dead"].as_array().is_some_and(|a| !a.is_empty());
    let first = pass(d, switch, j, new_account.clone(), unattended, healed).await?;
    match first {
        Pass::Done(v) => Ok(v),
        Pass::Heal(j) => {
            // The image re-verified before it is pushed to the fresh app (S3).
            let fresh = d.reverified()?;
            match pass(&fresh, switch, j, new_account, unattended, true).await? {
                Pass::Done(v) => Ok(v),
                Pass::Heal(_) => Err(DeployError::Refused(
                    "the provision set its new runtime aside twice in one run".into(),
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
    switch: &dyn SwitchRuntime,
    j: DeployJournal,
    new_account: Option<Value>,
    unattended: bool,
    healed: bool,
) -> Result<Pass, DeployError> {
    let mut r = Run { d, j };
    steps::settle_start_region(&mut r).await?;
    let hostname = r.need("hostname")?;
    // The command a stop named is this run.
    if let Some(m) = r.j.data.as_object_mut() {
        if m.remove("needs").is_some() {
            r.save()?;
        }
    }
    if r.j.stage == 0 {
        steps::new_app(&mut r, "app").await?;
        r.done(0)?;
    }
    if r.j.stage == 1 {
        steps::create_storage(&mut r, "bucket").await?;
        r.done(1)?;
    }
    let app = r.need("app")?;
    let bucket = r.need("bucket")?;
    if r.j.stage == 2 {
        steps::scoped_key(&mut r, &app, &bucket, "").await?;
        r.done(2)?;
    }
    if r.j.stage == 3 {
        let v = r.j.data["secrets_version"].as_u64().unwrap_or(0);
        steps::push_and_start(&mut r, &app, &bucket, &hostname, v, "").await?;
        r.done(3)?;
    }
    if r.j.stage == 4 {
        // The deployment is written in the attach transaction: one already naming this
        // app means the attach finished before a crash.
        let attached = d
            .store()
            .current_deployment()?
            .is_some_and(|dep| dep.app == app);
        if !attached {
            let dep = deployment_from(&r, "")?;
            let client = d.client(&dep.base_url, &hostname);
            let attached = attach_with(
                &d.vault,
                &d.store,
                &client,
                &did_info(d)?,
                &d.device_id,
                &*d.clock,
                d.lease,
                new_account,
                |tx| tx.set_deployment(&dep),
            )
            .await
            .map_err(DeployError::from);
            match attached {
                // Hydrated by a run cut off before the store recorded it (decided
                // 2026-12-26): never adopted, and healed as a move is. Unattended, the
                // provision names its command and changes nothing. Otherwise the
                // runtime is set aside, its app, key and bucket destroyed best effort,
                // and the provision goes back to stage 0 for a fresh one.
                Err(e) if steps::already_hydrated(&e) => {
                    let cmd = format!("pdsswarm provision --hostname {hostname}");
                    if unattended {
                        r.j.data["needs"] = json!(cmd);
                        r.save()?;
                        return Ok(Pass::Done(
                            json!({"hostname": hostname, "done": false, "needs": cmd}),
                        ));
                    }
                    let w = format!(
                        "the new runtime {app} held a repo the device never recorded (a \
                         run cut off after its hydrate); it was set aside"
                    );
                    let how = steps::SetAside {
                        back_to: 0,
                        bucket: steps::DeadBucket::Destroy,
                        keep: None,
                        retire_kept: false,
                    };
                    steps::set_aside(&mut r, w, how).await?;
                    if !healed {
                        return Ok(Pass::Heal(r.j.clone()));
                    }
                    return Err(DeployError::Refused(format!(
                        "the new runtime {app} held a repo the device never recorded, as \
                         the one set aside before it did: both were set aside and nothing \
                         was adopted (a run cut off after its hydrate again, or the \
                         provider handing out storage that is not empty). Run `{cmd}` \
                         again to try once more"
                    )));
                }
                got => {
                    got?;
                }
            }
        }
        r.done(4)?;
    }
    let dep = d
        .store()
        .current_deployment()?
        .ok_or_else(|| DeployError::Refused("the attach wrote no deployment".into()))?;
    if r.j.stage == 5 {
        switch.switch(&dep).await?;
        r.done(5)?;
    }
    if r.j.stage == 6 {
        steps::issue_cert(&mut r, &app, &hostname).await?;
        r.done(6)?;
    }
    if r.j.stage == 7 {
        steps::point_hostname(&mut r, &app, &hostname).await?;
        point_handle(&mut r, &hostname).await?;
        r.done(7)?;
    }
    if r.j.stage == 8 {
        steps::verify_hostname(&mut r, &hostname, &dep.base_url).await?;
        r.done(8)?;
    }
    if r.j.stage == 9 {
        steps::crawl(&mut r, &hostname).await?;
        steps::finish_dead(&mut r).await?;
        r.done(9)?;
    }
    d.store().transaction(|tx| tx.clear_deploy_journal())?;
    Ok(Pass::Done(json!({
        "app": app,
        "bucket": bucket,
        "hostname": hostname,
        "base_url": dep.base_url,
        "region": dep.region,
        "relays": r.j.data.get("crawl").cloned().unwrap_or(Value::Null),
        "warnings": r.j.data.get("warnings").cloned().unwrap_or(json!([])),
    })))
}

/// The DID's handle verifies through `_atproto.{handle}` (HIGH-13.2): set to name the
/// DID when the handle is in `hostname`'s zone; otherwise the user is warned to set it
/// (once, however often the stage runs).
async fn point_handle(r: &mut steps::Run<'_>, hostname: &str) -> Result<(), DeployError> {
    let id = r.d.store().identity_state()?;
    let Some((did, Some(handle))) = id.map(|i| (i.did, i.handle)) else {
        return Ok(());
    };
    let zone = r.d.p.dns.zone(hostname).await?;
    let set = handle_txt(&r.d.p, &zone.name, &handle, &did).await?;
    if set == HandleTxt::Set {
        return Ok(());
    }
    let name = format!("_atproto.{handle}");
    let warned = r.j.data["warnings"].as_array().is_some_and(|a| {
        a.iter()
            .any(|w| w.as_str().is_some_and(|w| w.contains(&name)))
    });
    if !warned {
        let why = match set {
            HandleTxt::Foreign => format!(
                "{name} holds a TXT record naming something else, left as it is: set it to \
                 \"did={did}\", or the handle will not verify"
            ),
            _ => format!(
                "{handle} is not in the zone {}: set a TXT record {name} = \"did={did}\" where \
                 its DNS is served, or the handle will not verify",
                zone.name
            ),
        };
        r.warn(why)?;
    }
    Ok(())
}

/// [`TxtLookup`](crate::identity::TxtLookup) for a record pdsswarm has just written
/// in its zone: asked of the zone's own nameservers, never through the system
/// resolver, which would cache the record's absence for the zone's negative TTL while
/// it propagates (B1-R2). It answers `want` once they hold it, and nothing if they
/// do not within `within`: they are asked every `every` until then, each question
/// bounded by the same deadline (B1-R2-1), so a new record a moment behind its
/// write is not warned about, and an unreachable nameserver stalls nothing long.
pub struct ZoneTxt {
    pub net: std::sync::Arc<dyn super::Net>,
    pub zone: super::Zone,
    pub want: String,
    pub within: std::time::Duration,
    pub every: std::time::Duration,
}

/// How long [`ZoneTxt`] waits for the zone's nameservers to hold a new record.
pub const ZONE_TXT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

impl crate::identity::TxtLookup for ZoneTxt {
    fn txt<'a>(
        &'a self,
        name: &'a str,
    ) -> futures::future::BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + self.within;
            let mut failed = None;
            loop {
                let asked = self
                    .net
                    .authoritative(&self.zone, name, RecordKind::Txt, &self.want);
                match tokio::time::timeout_at(deadline, asked).await {
                    Ok(Ok(true)) => return Ok(vec![self.want.clone()]),
                    Ok(Ok(false)) => failed = None,
                    Ok(Err(e)) => failed = Some(e.to_string()),
                    Err(_) => break,
                }
                if tokio::time::Instant::now() + self.every >= deadline {
                    break;
                }
                tokio::time::sleep(self.every).await;
            }
            match failed {
                Some(e) => Err(e),
                None => Ok(Vec::new()),
            }
        })
    }
}

/// What [`handle_txt`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandleTxt {
    /// `_atproto.{handle}` names the DID.
    Set,
    /// The handle is not in the zone: nothing was touched.
    NotInZone,
    /// `_atproto.{handle}` already holds a TXT record naming something else: someone
    /// else's record, left as it is (A3-R3).
    Foreign,
}

/// `handle` lowercased, and the zone's id when it is in `zone`.
async fn zone_of_handle(
    p: &Providers,
    zone: &str,
    handle: &str,
) -> Result<Option<(String, String)>, DeployError> {
    let handle = handle.trim_end_matches('.').to_ascii_lowercase();
    let zone = zone.trim_end_matches('.').to_ascii_lowercase();
    if handle != zone && !handle.ends_with(&format!(".{zone}")) {
        return Ok(None);
    }
    let zone_id = p.dns.zone_for(&handle).await?;
    Ok(Some((handle, zone_id)))
}

/// The TXT records at `name`: each id, and its content unquoted.
async fn txts(
    p: &Providers,
    zone_id: &str,
    name: &str,
) -> Result<Vec<(String, String)>, DeployError> {
    Ok(p.dns
        .records(zone_id, name)
        .await?
        .into_iter()
        .filter(|r| r.kind == RecordKind::Txt)
        .map(|r| (r.id, r.content.trim().trim_matches('"').to_string()))
        .collect())
}

/// Set `_atproto.{handle}` to name `did` when the handle is in `zone` (a handle change
/// calls this before the PLC operation). A TXT record there naming anything else is
/// never overwritten.
pub async fn handle_txt(
    p: &Providers,
    zone: &str,
    handle: &str,
    did: &str,
) -> Result<HandleTxt, DeployError> {
    let Some((handle, zone_id)) = zone_of_handle(p, zone, handle).await? else {
        return Ok(HandleTxt::NotInZone);
    };
    let name = format!("_atproto.{handle}");
    let want = format!("did={did}");
    let found = txts(p, &zone_id, &name).await?;
    if found.iter().any(|(_, t)| *t != want) {
        return Ok(HandleTxt::Foreign);
    }
    // Set already: nothing is written, so nothing anyone added since is overwritten.
    if !found.is_empty() {
        return Ok(HandleTxt::Set);
    }
    p.dns
        .upsert(
            &zone_id,
            &RecordSpec {
                kind: RecordKind::Txt,
                name,
                content: want,
                ttl: 300,
            },
        )
        .await?;
    Ok(HandleTxt::Set)
}

/// The TXT records at `_atproto.{handle}` that [`drop_handle_txt`] would delete: the
/// zone's id and their ids, when the handle is in `zone` and every TXT record there is
/// exactly `did={did}`; `None` otherwise (a teardown's summary lists the record only
/// then, A6-3).
pub async fn handle_txt_ours(
    p: &Providers,
    zone: &str,
    handle: &str,
    did: &str,
) -> Result<Option<(String, Vec<String>)>, DeployError> {
    let Some((handle, zone_id)) = zone_of_handle(p, zone, handle).await? else {
        return Ok(None);
    };
    let name = format!("_atproto.{handle}");
    let want = format!("did={did}");
    let found = txts(p, &zone_id, &name).await?;
    if found.is_empty() || found.iter().any(|(_, t)| *t != want) {
        return Ok(None);
    }
    Ok(Some((
        zone_id,
        found.into_iter().map(|(id, _)| id).collect(),
    )))
}

/// Delete `_atproto.{handle}` when the handle is in `zone` and every TXT record there
/// is exactly `did={did}`: a record naming anything else, or beside one that does, is
/// someone else's and stays. Returns whether it deleted.
pub async fn drop_handle_txt(
    p: &Providers,
    zone: &str,
    handle: &str,
    did: &str,
) -> Result<bool, DeployError> {
    let Some((zone_id, ids)) = handle_txt_ours(p, zone, handle, did).await? else {
        return Ok(false);
    };
    // Exactly the records checked, by id: one another writer added since stays (A3-R10).
    for id in &ids {
        p.dns.delete_record(&zone_id, id).await?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::TxtLookup;
    use crate::provision::CloudError;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Nameservers that hold the record from the second question on.
    struct SecondTime(AtomicUsize);

    #[async_trait::async_trait]
    impl super::super::Net for SecondTime {
        async fn url_for(&self, hostname: &str) -> Result<String, CloudError> {
            Ok(format!("https://{hostname}"))
        }
        async fn authoritative(
            &self,
            _: &super::super::Zone,
            _: &str,
            _: RecordKind,
            _: &str,
        ) -> Result<bool, CloudError> {
            Ok(self.0.fetch_add(1, Ordering::SeqCst) > 0)
        }
    }

    /// A record a moment behind its write is waited for: asked again every `every`
    /// until `within` has passed.
    #[tokio::test(start_paused = true)]
    async fn zone_txt_asks_again_until_its_deadline() {
        let net = std::sync::Arc::new(SecondTime(AtomicUsize::new(0)));
        let z = ZoneTxt {
            net: net.clone(),
            zone: super::super::Zone {
                id: "z".into(),
                name: "example.com".into(),
                name_servers: vec!["ns.example.com".into()],
            },
            want: "did=did:plc:abc".into(),
            within: std::time::Duration::from_secs(5),
            every: std::time::Duration::from_secs(1),
        };
        let got = z.txt("_atproto.alice.example.com").await;
        assert_eq!(got, Ok(vec!["did=did:plc:abc".to_string()]));
        assert_eq!(net.0.load(Ordering::SeqCst), 2);
    }
}

//! The steps every deployment operation is built from. Each is idempotent: a resource's
//! name is journalled before the call that creates it, and a resumed step finds what
//! an earlier run made by listing by that name (S3, S4).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pdsswarm_core::clock::Clock;
use pdsswarm_core::lease::LeaseConfig;
use serde::Serialize;
use serde_json::{json, Value};

use super::image::{ImageError, StoredImage};
use super::{
    runtime_env, runtime_secrets, CloudError, Machine, MachineSpec, Providers, RecordKind,
    RecordSpec,
};
use crate::attach::AttachError;
use crate::client::{ClientError, RuntimeClient};
use crate::daemon::DaemonError;
use crate::identity::IdentityError;
use crate::store::{DeployJournal, DeployKind, Store, StoreError};
use crate::vault::Vault;

/// The TTL of the hostname's record and the certificate's challenge records.
pub const RECORD_TTL: u64 = 60;
/// Each app's single Machine.
pub const MACHINE_NAME: &str = "runtime";

/// How long the waits in the steps may take, and how often they poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    pub poll: Duration,
    /// A Machine starting and answering `describeServer` at the Fly address.
    pub start: Duration,
    /// A certificate becoming ready.
    pub cert: Duration,
    /// The hostname reaching the new runtime (past the old record's TTL).
    pub verify: Duration,
    /// Between checks that a move's new runtime answers before its endpoint operation
    /// is sent.
    pub probe: Duration,
}

impl Timing {
    pub fn real() -> Timing {
        Timing {
            poll: Duration::from_secs(2),
            start: Duration::from_secs(300),
            cert: Duration::from_secs(600),
            verify: Duration::from_secs(300),
            probe: Duration::from_secs(5),
        }
    }
}

/// What a deployment operation can fail with.
#[derive(Debug, thiserror::Error)]
pub enum DeployError {
    #[error(transparent)]
    Cloud(#[from] CloudError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Attach(#[from] AttachError),
    #[error(transparent)]
    Image(#[from] ImageError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Daemon(#[from] DaemonError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Driver(#[from] crate::lease_driver::DriverError),
    /// The operation is not allowed in this state; nothing was changed.
    #[error("{0}")]
    Refused(String),
    /// No Machine can start where a journalled run settled, or where its `--region`
    /// asks (B1-R3-3, B1-R4-2). The run settled its region when it began and the
    /// configuration does not change it: `command` (the run's own) does, with
    /// `--region`.
    #[error(
        "{why}: run `{command} --region <an open region>` (this run settled its region \
         when it began; the configured region does not change it)"
    )]
    RegionClosed { why: String, command: String },
    /// A `--region` other than the run's own, asked once its Machine has started
    /// (B1-R1-2): nothing was changed, and running again without it finishes.
    #[error("the new Machine already started in {region}: run again without --region to finish")]
    StartedElsewhere { region: String },
    #[error("timed out: {0}")]
    Timeout(String),
}

/// Everything a deployment operation works with.
#[derive(Clone)]
pub struct Deployer {
    pub store: Arc<Mutex<Store>>,
    pub vault: Arc<Vault>,
    pub clock: Arc<dyn Clock>,
    pub p: Providers,
    pub did: String,
    pub device_id: String,
    pub lease: LeaseConfig,
    /// The PLC directory the runtime resolves through.
    pub plc_url: String,
    pub image: StoredImage,
    /// The region to start in; Fly's nearest when unset.
    pub region: Option<String>,
    pub timing: Timing,
}

impl Deployer {
    /// This deployer with its image opened again and every file re-hashed (S3): at the
    /// start of each orchestration that pushes, before anything is released or
    /// destroyed, so an image replaced or damaged since the daemon started is found
    /// first.
    pub fn reverified(&self) -> Result<Deployer, DeployError> {
        let image = StoredImage::open(&self.image.dir)?;
        Ok(Deployer {
            image,
            ..self.clone()
        })
    }

    pub(crate) fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A control client for the runtime at `base` serving `hostname`.
    pub fn client(&self, base: &str, hostname: &str) -> RuntimeClient {
        RuntimeClient::new(
            base,
            hostname,
            &self.did,
            &self.device_id,
            self.vault.control_signer().into(),
            self.clock.clone(),
        )
    }
}

/// A deployment journal being run: its data names every resource.
pub struct Run<'a> {
    pub d: &'a Deployer,
    pub j: DeployJournal,
}

impl Run<'_> {
    pub fn save(&self) -> Result<(), DeployError> {
        self.d
            .store()
            .transaction(|tx| tx.set_deploy_journal(&self.j))?;
        Ok(())
    }

    pub fn str(&self, key: &str) -> Option<String> {
        self.j
            .data
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    pub fn need(&self, key: &str) -> Result<String, DeployError> {
        self.str(key)
            .ok_or_else(|| DeployError::Refused(format!("the journal has no {key}")))
    }

    /// Journal `value` under `key`.
    pub fn put(&mut self, key: &str, value: impl Serialize) -> Result<(), DeployError> {
        self.j.data[key] = json!(value);
        self.save()
    }

    /// The name journalled under `key`, or a new random one, journalled first.
    pub fn name(&mut self, key: &str) -> Result<String, DeployError> {
        if let Some(n) = self.str(key) {
            return Ok(n);
        }
        let n = random_name();
        self.put(key, &n)?;
        Ok(n)
    }

    /// Stage `n` finished.
    pub fn done(&mut self, n: u8) -> Result<(), DeployError> {
        self.j.stage = n + 1;
        self.save()
    }

    /// Record a warning for the operation's report.
    pub fn warn(&mut self, w: String) -> Result<(), DeployError> {
        match self.j.data["warnings"].as_array_mut() {
            Some(a) => a.push(json!(w)),
            None => self.j.data["warnings"] = json!([w]),
        }
        self.save()
    }
}

/// `pds-` and ten lowercase base32 characters: never derived from the DID or the
/// handle (project 3 anti-goal).
pub fn random_name() -> String {
    use rand_core::RngCore;
    let mut b = [0u8; 7];
    rand_core::OsRng.fill_bytes(&mut b);
    let s = data_encoding::BASE32_NOPAD.encode(&b).to_lowercase();
    format!("pds-{}", &s[..10])
}

/// The journal key holding the region a run settled for its Machines when it began
/// (B1-R1): `null` is Fly's nearest. It outlives a set-aside, so a fresh runtime
/// starts where the run settled, never where a dead one happened to run (B1-R1-1).
/// `region` is where the run's current Machine runs.
pub const START_REGION: &str = "start_region";

/// The region the journal's next Machine starts in: [`START_REGION`]. A journal begun
/// before regions were settled has none: the region it named, else the deployer's,
/// as such a journal always resolved.
pub(crate) fn run_region(run: &Run<'_>) -> Option<String> {
    match run.j.data.get(START_REGION) {
        Some(v) => v.as_str().map(str::to_string),
        None => run.str("region").or_else(|| run.d.region.clone()),
    }
}

/// Poll `f` until it gives a value, or fail after `timeout`.
async fn poll<T, F, Fut>(t: &Timing, timeout: Duration, what: &str, f: F) -> Result<T, DeployError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    poll_until(t, tokio::time::Instant::now() + timeout, what, f).await
}

/// [`poll`] until `deadline`, each round included: a round still running at the
/// deadline is dropped, and the wait has timed out (B1-R4).
async fn poll_until<T, F, Fut>(
    t: &Timing,
    deadline: tokio::time::Instant,
    what: &str,
    mut f: F,
) -> Result<T, DeployError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let timeout = || DeployError::Timeout(what.to_string());
    loop {
        match tokio::time::timeout_at(deadline, f()).await {
            Ok(Some(v)) => return Ok(v),
            Ok(None) => {}
            Err(_) => return Err(timeout()),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(timeout());
        }
        tokio::time::sleep(t.poll.min(deadline - tokio::time::Instant::now())).await;
    }
}

/// `pdsswarm create --provision` for `hostname`, as a refusal names it: its other
/// flags as they were.
pub fn create_command(hostname: &str) -> String {
    format!("pdsswarm create --provision --hostname {hostname} ...")
}

/// The command that goes on with `j`'s run, for those that take `--region`.
fn region_command(j: &DeployJournal) -> Option<String> {
    let h = j.data["hostname"].as_str().unwrap_or("H");
    match j.kind {
        DeployKind::Provision if j.data[super::provision::BY_CREATE] == true => {
            Some(create_command(h))
        }
        DeployKind::Provision => Some(format!("pdsswarm provision --hostname {h}")),
        DeployKind::Failover => Some("pdsswarm failover".into()),
        DeployKind::MoveHostname => Some(format!("pdsswarm move-hostname {h}")),
        _ => None,
    }
}

/// A region refused for a journalled run (B1-R3-3): every [`CloudError::RegionClosed`]
/// becomes [`DeployError::RegionClosed`], naming the run's own command (B1-R4-2).
fn for_run(j: &DeployJournal, e: CloudError) -> DeployError {
    match (e, region_command(j)) {
        (CloudError::RegionClosed { why, .. }, Some(command)) => {
            DeployError::RegionClosed { why, command }
        }
        (e, _) => e.into(),
    }
}

/// Settle the region the journal's next Machine starts in, before anything new is
/// made (B1-R1-3). A journal begun before regions were settled has no
/// [`START_REGION`]: the region it would have started in is settled now, and refused
/// if it has closed since. A journal whose Machine already started is left as it is.
pub async fn settle_start_region(run: &mut Run<'_>) -> Result<(), DeployError> {
    if run.j.data.get(START_REGION).is_some() || run.j.data.get("machine").is_some() {
        return Ok(());
    }
    let legacy = run_region(run);
    let settled = run
        .d
        .p
        .compute
        .settle_region(legacy.as_deref(), None)
        .await
        .map_err(|e| for_run(&run.j, e))?;
    run.put(START_REGION, settled)
}

/// A `--region` given to a resumed run (B1-R1-2). Until the run's Machine has
/// started it is settled (a closed one refused, the journal unchanged) and journalled
/// as where the next Machine starts. Once one has, the run's own region is accepted:
/// the one it settled, or the one its Machine runs in (another of the geo, when the
/// one asked for had no capacity: B1-R3-1, so the CLI's re-send after a confirmation
/// goes on). Any other is refused, never silently passed over.
pub async fn ask_region(run: &mut Run<'_>, asked: &str) -> Result<(), DeployError> {
    let started = run.j.data.get("machine").is_some();
    check_asked_region(run.d, &run.j, asked, started).await?;
    journal_asked_region(run, asked)
}

/// [`ask_region`]'s check, writing nothing: a command checks its `--region` before it
/// changes anything else, so a refused one leaves the run as it was (B1-R3-2).
/// `started`: the run's Machine is started and stays (a failover replan that destroys
/// it passes `false`).
pub async fn check_asked_region(
    d: &Deployer,
    j: &DeployJournal,
    asked: &str,
    started: bool,
) -> Result<(), DeployError> {
    let s = |k: &str| j.data.get(k).and_then(Value::as_str);
    if started {
        if s("region") == Some(asked) || s(START_REGION) == Some(asked) {
            return Ok(());
        }
        return Err(DeployError::StartedElsewhere {
            region: s("region").unwrap_or("Fly's nearest region").to_string(),
        });
    }
    d.p.compute
        .check_region(Some(asked))
        .await
        .map_err(|e| for_run(j, e))
}

/// [`ask_region`]'s write, after [`check_asked_region`]: where no Machine has started,
/// `asked` is where the next one starts.
pub fn journal_asked_region(run: &mut Run<'_>, asked: &str) -> Result<(), DeployError> {
    if run.j.data.get("machine").is_none() && run.str(START_REGION).as_deref() != Some(asked) {
        run.put(START_REGION, asked)?;
    }
    Ok(())
}

/// The app named under `key` (made now if new), with its public IPs. The region the
/// run settled is asked again first: one closed since is refused before anything is
/// made (B1-R1-3).
pub async fn new_app(run: &mut Run<'_>, key: &str) -> Result<String, DeployError> {
    run.d
        .p
        .compute
        .check_region(run_region(run).as_deref())
        .await
        .map_err(|e| for_run(&run.j, e))?;
    let app = run.name(key)?;
    run.d.p.compute.create_app(&app).await?;
    run.d.p.compute.assign_ips(&app).await?;
    Ok(app)
}

/// The bucket named under `key` (made now if new).
pub async fn create_storage(run: &mut Run<'_>, key: &str) -> Result<String, DeployError> {
    let bucket = run.name(key)?;
    run.d.p.storage.create_bucket(&bucket).await?;
    Ok(bucket)
}

/// A key scoped to `bucket`, named after `app`, set as `app`'s secrets. The secret is
/// never stored: a run that lost it (a crash before the secrets were set) deletes the
/// key it finds by name and makes another. Journals `{prefix}key_id`,
/// `{prefix}policy_arn` and, last, `{prefix}secrets_version`.
pub async fn scoped_key(
    run: &mut Run<'_>,
    app: &str,
    bucket: &str,
    prefix: &str,
) -> Result<u64, DeployError> {
    let done = format!("{prefix}secrets_version");
    if let Some(v) = run.j.data.get(&done).and_then(Value::as_u64) {
        return Ok(v);
    }
    let storage = &run.d.p.storage;
    let found = storage.find_key(app).await?;
    if found.key_id.is_some() || found.policy_arn.is_some() {
        storage
            .delete_key(found.key_id.as_deref(), found.policy_arn.as_deref())
            .await?;
    }
    let key = storage.scoped_key(app, bucket).await?;
    run.put(&format!("{prefix}key_id"), &key.id)?;
    run.put(&format!("{prefix}policy_arn"), &key.policy_arn)?;
    let v = run
        .d
        .p
        .compute
        .set_secrets(app, runtime_secrets(&key.id, &key.secret))
        .await?;
    run.put(&done, v)?;
    Ok(v)
}

/// `app`'s Machine runs the stored image on `bucket` and answers at the Fly address:
/// an existing `runtime` Machine is used (never a second), else the image is pushed and
/// one created, pinned to the pushed digest. Journals `{prefix}machine`,
/// `{prefix}region`, `{prefix}image_digest` and `{prefix}base_url`; returns the base
/// URL.
pub async fn push_and_start(
    run: &mut Run<'_>,
    app: &str,
    bucket: &str,
    hostname: &str,
    secrets_version: u64,
    prefix: &str,
) -> Result<String, DeployError> {
    let d = run.d;
    let compute = &d.p.compute;
    let want = d.image.meta.manifest_digest.clone();
    let mut live = live_machine(&compute.machines(app).await?);
    if let Some(m) = live
        .as_ref()
        .filter(|m| m.image_digest.as_deref() != Some(&want))
    {
        // A Machine left by an earlier attempt with another image (the stored one was
        // replaced since): it goes, and one pinned to the stored image is made.
        let _ = m;
        compute.destroy_machines(app).await?;
        live = None;
    }
    let m = match live {
        Some(m) => m,
        None => {
            let tag = format!("v{}", d.image.meta.runtime_version);
            let digest = compute.registry()?.push(app, &tag, &d.image).await?;
            let mut env = runtime_env(
                &d.did,
                hostname,
                bucket,
                &d.plc_url,
                &d.p.storage.s3_endpoint(),
                &d.lease,
            );
            // Decision 5: the runtime refuses any list older than the device's now,
            // the bucket's included.
            if let Some(list) = d.store().device_list()? {
                env.insert(
                    super::MIN_DEVICE_LIST_VERSION_VAR.to_string(),
                    list.body.version.to_string(),
                );
            }
            let spec = MachineSpec {
                image: compute.image_ref(app, &tag),
                image_digest: digest,
                env,
                region: run_region(run),
                min_secrets_version: secrets_version,
            };
            compute
                .create_machine(app, &spec)
                .await
                .map_err(|e| for_run(&run.j, e))?
        }
    };
    if m.image_digest.as_deref() != Some(want.as_str()) {
        return Err(DeployError::Refused(format!(
            "{app}'s Machine {} runs {:?}, not the stored image {want}",
            m.id, m.image_digest
        )));
    }
    run.put(&format!("{prefix}machine"), &m.id)?;
    run.put(&format!("{prefix}region"), &m.region)?;
    run.put(&format!("{prefix}image_digest"), &want)?;
    compute.wait(app, &m.id, "started", d.timing.start).await?;
    let host = compute.app_host(app);
    let base = poll(
        &d.timing,
        d.timing.start,
        "the runtime at the Fly address",
        || {
            let host = host.clone();
            async move {
                let url = d.p.net.url_for(&host).await.ok()?;
                describes(&url).await.then_some(url)
            }
        },
    )
    .await?;
    run.put(&format!("{prefix}base_url"), &base)?;
    Ok(base)
}

/// The app's live `runtime` Machine, if any.
fn live_machine(ms: &[Machine]) -> Option<Machine> {
    ms.iter()
        .find(|m| m.name == MACHINE_NAME && !matches!(m.state.as_str(), "destroyed" | "destroying"))
        .cloned()
}

const DESCRIBE: crate::http::Config = crate::http::Config {
    timeout: Some(Duration::from_secs(10)),
    ..crate::http::Config::DEFAULT
};

/// Whether `describeServer` answers at `base`.
pub async fn describes(base: &str) -> bool {
    describes_with(DESCRIBE, base).await
}

/// [`describes`] on a fresh connection: the base's host resolved now, never a pooled
/// connection to where it pointed before (B1, bug 3).
pub async fn describes_afresh(base: &str) -> bool {
    describes_with(DESCRIBE.resolving_afresh(), base).await
}

async fn describes_with(config: crate::http::Config, base: &str) -> bool {
    let Ok(http) = crate::http::client(config) else {
        return false;
    };
    http.get(format!("{base}/xrpc/com.atproto.server.describeServer"))
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
}

/// A certificate for `hostname` on `app`: the `_acme-challenge` CNAME and the
/// `_fly-ownership` TXT are set (in place), then the certificate is polled until ready.
pub async fn issue_cert(run: &mut Run<'_>, app: &str, hostname: &str) -> Result<(), DeployError> {
    let d = run.d;
    let zone = d.p.dns.zone_for(hostname).await?;
    let st = d.p.compute.add_cert(app, hostname).await?;
    if !st.ready {
        if let Some((name, target)) = &st.acme_challenge {
            d.p.dns
                .upsert(&zone, &record(RecordKind::Cname, name, target))
                .await?;
        }
        if let Some((name, value)) = &st.ownership {
            d.p.dns
                .upsert(&zone, &record(RecordKind::Txt, name, value))
                .await?;
        }
    }
    poll(&d.timing, d.timing.cert, "the certificate", || async {
        d.p.compute
            .cert(app, hostname)
            .await
            .ok()
            .flatten()
            .filter(|c| c.ready)
    })
    .await?;
    Ok(())
}

fn record(kind: RecordKind, name: &str, content: &str) -> RecordSpec {
    RecordSpec {
        kind,
        name: name.to_string(),
        content: content.to_string(),
        ttl: RECORD_TTL,
    }
}

/// Point `hostname` at `app`, only once its certificate is ready (S5): a CNAME to the
/// app for a subdomain, A and AAAA to its IPs for the zone apex; updated in place.
pub async fn point_hostname(
    run: &mut Run<'_>,
    app: &str,
    hostname: &str,
) -> Result<(), DeployError> {
    let d = run.d;
    let cert = d.p.compute.cert(app, hostname).await?;
    let Some(cert) = cert.filter(|c| c.ready) else {
        return Err(DeployError::Refused(format!(
            "{app} has no ready certificate for {hostname}: the hostname stays where it is"
        )));
    };
    let z = d.p.dns.zone(hostname).await?;
    let zone = z.id.clone();
    // The zone's name, not its id, says whether `hostname` is the apex (HIGH-13.1).
    if z.is_apex(hostname) {
        let ips = d.p.compute.ips(app).await?;
        let v4 = ips
            .iter()
            .find(|i| i.kind == "shared_v4" || (i.kind == "v4"));
        let v6 = ips.iter().find(|i| i.kind == "v6");
        let (Some(v4), Some(v6)) = (v4, v6) else {
            return Err(DeployError::Refused(format!("{app} has no public IPs")));
        };
        // A CNAME stands alone at its name, and Cloudflare flattens one at the apex
        // (what an apex was given before HIGH-13.1): it goes before the A and AAAA.
        d.p.dns.delete(&zone, hostname, RecordKind::Cname).await?;
        d.p.dns
            .upsert(&zone, &record(RecordKind::A, hostname, &v4.ip))
            .await?;
        d.p.dns
            .upsert(&zone, &record(RecordKind::Aaaa, hostname, &v6.ip))
            .await?;
    } else {
        let target = cert
            .cname_target
            .unwrap_or_else(|| d.p.compute.app_host(app));
        for kind in [RecordKind::A, RecordKind::Aaaa] {
            d.p.dns.delete(&zone, hostname, kind).await?;
        }
        d.p.dns
            .upsert(&zone, &record(RecordKind::Cname, hostname, &target))
            .await?;
    }
    Ok(())
}

/// `hostname` reaches the runtime at `base` (the Fly address): through [`super::Net`],
/// `describeServer` answers and the runtime's instance id is the one at `base`. Polls
/// past the old record's TTL, each time on a fresh connection: a pooled one to the
/// hostname stays on the address it was opened to (the old app's, in the live check),
/// and would never see the new runtime (B1, bug 3).
pub async fn verify_hostname(
    run: &mut Run<'_>,
    hostname: &str,
    base: &str,
) -> Result<(), DeployError> {
    let d = run.d;
    let want = d.client(base, hostname).identity().await?.instance_id;
    // One deadline for the nameservers and the hostname together (B1-R4).
    let deadline = tokio::time::Instant::now() + d.timing.verify;
    settled(d, hostname, deadline).await?;
    poll_until(
        &d.timing,
        deadline,
        "the hostname reaching the new runtime",
        || {
            let want = want.clone();
            async move {
                let url = d.p.net.url_for(hostname).await.ok()?;
                if !describes_afresh(&url).await {
                    return None;
                }
                let id = d
                    .client(&url, hostname)
                    .resolving_afresh()
                    .identity()
                    .await
                    .ok()?;
                (id.instance_id == want).then_some(())
            }
        },
    )
    .await
}

/// Wait, until `deadline`, for the zone's authoritative nameservers to answer
/// `hostname` with the records the DNS provider holds for it (B1, bug 4). Until then
/// nothing asks the system resolver for it: a lookup that reached the nameservers
/// before the record did caches the NXDOMAIN for the zone's SOA minimum (Cloudflare's
/// is 1800 s), past any timeout here. The provider showing no record yet is not
/// settled: its read may lag the write, and is made again (B1-R4).
async fn settled(
    d: &Deployer,
    hostname: &str,
    deadline: tokio::time::Instant,
) -> Result<(), DeployError> {
    let what = "the zone's nameservers answering the hostname";
    let zone = tokio::time::timeout_at(deadline, d.p.dns.zone(hostname))
        .await
        .map_err(|_| DeployError::Timeout(what.into()))??;
    let zone = &zone;
    poll_until(&d.timing, deadline, what, || async move {
        let want: Vec<(RecordKind, String)> =
            d.p.dns
                .records(&zone.id, hostname)
                .await
                .ok()?
                .into_iter()
                .filter(|r| matches!(r.kind, RecordKind::Cname | RecordKind::A | RecordKind::Aaaa))
                .map(|r| (r.kind, r.content))
                .collect();
        if want.is_empty() {
            return None;
        }
        for (kind, content) in &want {
            let ok = d.p.net.authoritative(zone, hostname, *kind, content).await;
            if !ok.unwrap_or(false) {
                return None;
            }
        }
        Some(())
    })
    .await
}

/// Ask every relay to crawl `hostname`, then read each one's view of it (N7). A relay
/// that refuses is reported, not fatal.
pub async fn crawl(run: &mut Run<'_>, hostname: &str) -> Result<Value, DeployError> {
    let relays = &run.d.p.relays;
    let crawled = relays.request_crawl(hostname).await;
    let status = relays.host_status(hostname).await;
    let mut out = Vec::new();
    for (relay, r) in crawled {
        let st = status
            .iter()
            .find(|(r2, _)| *r2 == relay)
            .map(|(_, s)| s.clone());
        match (&r, &st) {
            (Err(e), _) => run.warn(format!("{relay}: requestCrawl failed: {e}"))?,
            (Ok(()), Some(Err(e))) => run.warn(format!("{relay}: getHostStatus failed: {e}"))?,
            _ => {}
        }
        out.push(json!({
            "relay": relay,
            "crawl": r.err().unwrap_or_else(|| "ok".into()),
            "status": st.map(|s| s.unwrap_or_else(|e| format!("error: {e}"))),
        }));
    }
    run.put("crawl", &out)?;
    Ok(json!(out))
}

/// Delete `hostname`'s own records and its certificate challenge records.
pub async fn delete_hostname_records(run: &mut Run<'_>, hostname: &str) -> Result<(), DeployError> {
    let dns = &run.d.p.dns;
    let zone = dns.zone_for(hostname).await?;
    for kind in [RecordKind::Cname, RecordKind::A, RecordKind::Aaaa] {
        dns.delete(&zone, hostname, kind).await?;
    }
    delete_challenge_records(run, hostname).await
}

/// Point `hostname`'s certificate challenge records back at `app`'s certificate, in
/// place, as Fly reports it. When Fly's values for `app` cannot be read, the records
/// are left alone and the warning says so.
pub async fn restore_challenge_records(
    run: &mut Run<'_>,
    app: &str,
    hostname: &str,
) -> Result<Option<String>, DeployError> {
    let d = run.d;
    let st = match d.p.compute.cert(app, hostname).await {
        Ok(Some(st)) => st,
        Ok(None) => {
            return Ok(Some(format!(
                "Fly has no certificate for {hostname} on {app}; its challenge records \
                 were left as they are"
            )))
        }
        Err(e) => {
            return Ok(Some(format!(
                "Fly's certificate for {hostname} on {app} could not be read ({e}); its \
                 challenge records were left as they are"
            )))
        }
    };
    let zone = d.p.dns.zone_for(hostname).await?;
    let mut missing = Vec::new();
    match &st.acme_challenge {
        Some((name, target)) => {
            d.p.dns
                .upsert(&zone, &record(RecordKind::Cname, name, target))
                .await?;
        }
        None => missing.push("_acme-challenge"),
    }
    match &st.ownership {
        Some((name, value)) => {
            d.p.dns
                .upsert(&zone, &record(RecordKind::Txt, name, value))
                .await?;
        }
        None => missing.push("_fly-ownership"),
    }
    Ok((!missing.is_empty()).then(|| {
        format!(
            "Fly did not report {} for {hostname} on {app}; left as it is",
            missing.join(" or ")
        )
    }))
}

/// Delete only `hostname`'s certificate challenge records (the hostname's own record
/// is left alone).
async fn delete_challenge_records(run: &mut Run<'_>, hostname: &str) -> Result<(), DeployError> {
    let dns = &run.d.p.dns;
    let zone = dns.zone_for(hostname).await?;
    dns.delete(
        &zone,
        &format!("_acme-challenge.{hostname}"),
        RecordKind::Cname,
    )
    .await?;
    dns.delete(
        &zone,
        &format!("_fly-ownership.{hostname}"),
        RecordKind::Txt,
    )
    .await?;
    Ok(())
}

/// Destroy `app`. One the provider will not let us touch (auth) or cannot find is
/// recorded as unmanaged, and the step is done. Returns whether it was destroyed.
pub async fn destroy_app(run: &mut Run<'_>, app: &str) -> Result<bool, DeployError> {
    match run.d.p.compute.destroy_app(app).await {
        Ok(()) => Ok(true),
        Err(e) if matches!(e.status(), Some(401 | 403 | 404)) => {
            // Seen if Fly still shows it in our org: then a later 404 from that org
            // means the user deleted it (B1, bug 7, R6). A failed look is not a
            // sighting.
            let seen_in = seen_in(run.d, app).await;
            let now = run.d.clock.now_micros();
            let why = e.to_string();
            run.d
                .store()
                .transaction(|tx| tx.add_unmanaged(app, &why, now, seen_in.as_deref()))?;
            run.warn(format!("{app} could not be destroyed ({why}); left to you"))?;
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

/// Unmanaged entries whose app Fly showed in our org when they were written, and that
/// Fly now answers 404 for: the user deleted them, so the entries go (B1, bug 7).
/// Returns the apps dropped. An entry never seen stays: a 404 cannot tell a deleted app
/// from one in another account. A failed look keeps the entry.
pub async fn prune_unmanaged(d: &Deployer) -> Result<Vec<String>, DeployError> {
    let seen: Vec<_> = d
        .store()
        .unmanaged()?
        .into_iter()
        .filter(|u| u.seen && u.seen_org.is_some())
        .collect();
    // Nothing to prune: Fly is not asked (B1-R6-1).
    if seen.is_empty() {
        return Ok(Vec::new());
    }
    // Only entries seen in the org configured now: another account's 404 proves
    // nothing (B1-R6).
    let org = d.p.compute.account().await?;
    let seen: Vec<String> = seen
        .into_iter()
        .filter(|u| u.seen_org.as_deref() == Some(org.as_str()))
        .map(|u| u.app)
        .collect();
    let mut gone = Vec::new();
    for app in seen {
        if let Ok(false) = d.p.compute.app_found(&app).await {
            gone.push(app);
        }
    }
    if !gone.is_empty() {
        d.store().transaction(|tx| {
            for a in &gone {
                tx.remove_unmanaged(a)?;
            }
            Ok(())
        })?;
    }
    Ok(gone)
}

/// The canonical org `app` is ours in, if Fly shows it there now.
pub async fn seen_in(d: &Deployer, app: &str) -> Option<String> {
    match d.p.compute.app_exists(app).await {
        Ok(true) => d.p.compute.account().await.ok(),
        _ => None,
    }
}

/// `pdsswarm unmanaged forget <app>`: the user says `app`'s entry no longer holds. Only
/// the entry goes; nothing is destroyed. Refused for the current deployment's apps and
/// for an app a pending operation's journal names: those the device still manages.
pub fn forget_unmanaged(store: &mut Store, app: &str) -> Result<(), String> {
    let e = |e: StoreError| e.to_string();
    if !store.unmanaged().map_err(e)?.iter().any(|u| u.app == app) {
        return Err(format!("no unmanaged entry for {app}"));
    }
    // A key's entry is `key {id}`; the deployment and the journal name it by its id
    // (B1-R7).
    let key = app.strip_prefix("key ");
    if let Some(dep) = store.current_deployment().map_err(e)? {
        let ours = match key {
            Some(id) => {
                dep.key_id == id
                    || dep
                        .previous
                        .is_some_and(|p| p.key_id.as_deref() == Some(id))
            }
            None => dep.app == app || dep.previous.is_some_and(|p| p.app == app),
        };
        if ours {
            return Err(format!(
                "{app} is the current deployment's: it is not forgotten"
            ));
        }
    }
    if let Some(j) = store.deploy_journal().map_err(e)? {
        if names(&j.data, app) || key.is_some_and(|id| names(&j.data, id)) {
            return Err(format!(
                "{app} is named in the pending operation's journal: finish or resume it \
                 first"
            ));
        }
    }
    store.transaction(|tx| tx.remove_unmanaged(app)).map_err(e)
}

/// Whether `v` holds the string `s` anywhere.
fn names(v: &Value, s: &str) -> bool {
    match v {
        Value::String(x) => x == s,
        Value::Array(a) => a.iter().any(|x| names(x, s)),
        Value::Object(o) => o.values().any(|x| names(x, s)),
        _ => false,
    }
}

/// Whether `e` is a runtime refusing to hydrate because its bucket holds a repo already:
/// a run cut off after the hydrate, before the device recorded it.
pub fn already_hydrated(e: &DeployError) -> bool {
    let c = match e {
        DeployError::Client(c) | DeployError::Attach(AttachError::Client(c)) => c,
        _ => return false,
    };
    c.error_name() == Some("AlreadyHydrated")
}

/// What a set-aside does with the runtime's bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadBucket {
    /// Retired, for `pdsswarm cleanup`.
    Retire,
    /// Destroyed now, best effort; retired for `cleanup` if it could not go.
    Destroy,
}

/// How a runtime is set aside.
#[derive(Clone, Copy, Debug)]
pub struct SetAside<'a> {
    /// The stage the journal goes back to.
    pub back_to: u8,
    pub bucket: DeadBucket,
    /// A bucket that is not the runtime's to lose (the old bucket a reuse runs on):
    /// neither recorded nor retired.
    pub keep: Option<&'a str>,
    /// `keep` is the runtime's own bucket, kept from deletion because the runtime may
    /// have been leased (A4-R4): it is retired, for `pdsswarm cleanup`, by the
    /// set-aside's own write, never by a later one an abort could skip (A4-R12).
    pub retire_kept: bool,
}

/// A new runtime set aside: its app, bucket and key are added to the journal's `dead`,
/// the keys naming the new app dropped, the journal put back at `how.back_to` and the
/// bucket retired, in one write. Then, best effort: the key deleted, the app destroyed
/// and, for [`DeadBucket::Destroy`], the bucket deleted; what went is marked in `dead`
/// (`key_done`, `destroyed`, `bucket_done`), and [`finish_dead`] does the rest.
pub async fn set_aside(
    r: &mut Run<'_>,
    warning: String,
    how: SetAside<'_>,
) -> Result<(), DeployError> {
    let app = r.str("app");
    let key_id = r.str("key_id");
    let policy_arn = r.str("policy_arn");
    let bucket = r.str("bucket").filter(|b| Some(b.as_str()) != how.keep);
    let dead = json!({
        "app": app,
        "bucket": bucket,
        "key_id": key_id,
        "policy_arn": policy_arn,
    });
    // The region the run settled stays for the fresh runtime (B1-R1-1); one begun
    // before regions were settled keeps the region it would have started in.
    let start = run_region(r);
    let Some(m) = r.j.data.as_object_mut() else {
        return Err(DeployError::Refused("the journal has no data".into()));
    };
    m.entry(START_REGION).or_insert(json!(start));
    match m.get_mut("dead").and_then(Value::as_array_mut) {
        Some(list) => list.push(dead),
        None => {
            m.insert("dead".into(), json!([dead]));
        }
    }
    for k in [
        "app",
        "bucket",
        "key_id",
        "policy_arn",
        "secrets_version",
        "machine",
        "image_digest",
        "base_url",
        "needs",
        "region",
    ] {
        m.remove(k);
    }
    match m.get_mut("warnings").and_then(Value::as_array_mut) {
        Some(list) => list.push(json!(warning)),
        None => {
            m.insert("warnings".into(), json!([warning]));
        }
    }
    r.j.stage = how.back_to;
    let now = r.d.clock.now_micros();
    let j = r.j.clone();
    r.d.store().transaction(|tx| {
        tx.set_deploy_journal(&j)?;
        if let Some(b) = &bucket {
            tx.retire_bucket(b, now)?;
        }
        if let Some(b) = how.keep.filter(|_| how.retire_kept) {
            tx.retire_bucket(b, now)?;
        }
        Ok(())
    })?;
    // Best effort: whatever fails here `finish_dead` (or the move's last stage) does
    // again.
    let mut marks = Vec::new();
    if r.d
        .p
        .storage
        .delete_key(key_id.as_deref(), policy_arn.as_deref())
        .await
        .is_ok()
    {
        marks.push("key_done");
    }
    if let Some(app) = &app {
        if r.d.p.compute.destroy_app(app).await.is_ok() {
            marks.push("destroyed");
        }
    }
    if let (Some(b), DeadBucket::Destroy) = (&bucket, how.bucket) {
        if r.d.p.storage.delete_bucket(b).await.is_ok() {
            r.d.store().transaction(|tx| tx.unretire_bucket(b))?;
            marks.push("bucket_done");
        }
    }
    mark_last_dead(r, &marks)
}

/// Mark the last runtime in `dead` with `marks`.
fn mark_last_dead(r: &mut Run<'_>, marks: &[&str]) -> Result<(), DeployError> {
    if marks.is_empty() {
        return Ok(());
    }
    if let Some(last) = r.j.data["dead"].as_array_mut().and_then(|l| l.last_mut()) {
        for k in marks {
            last[*k] = json!(true);
        }
    }
    r.save()
}

/// At the end of an operation, runtimes it set aside that are not gone yet, as
/// [`destroy_app`] does it: a key or app the provider will not let us touch (auth) or
/// cannot find is recorded as unmanaged; any other error fails the stage, the journal
/// stays, and the next run tries again. A bucket that will not go stays retired for
/// `pdsswarm cleanup`. Each runtime is marked as its parts are dealt with, so a retry
/// does not meet its own 404: `key_done` and `bucket_done` mean done with here (gone,
/// or left: an unmanaged key, a bucket retired for `cleanup`), not deleted; `destroyed`
/// means the app is gone or recorded as unmanaged. No released build wrote the older
/// names `key_deleted` and `bucket_destroyed` (this branch only), so none are read.
pub async fn finish_dead(r: &mut Run<'_>) -> Result<(), DeployError> {
    let count = r.j.data["dead"].as_array().map_or(0, Vec::len);
    for i in 0..count {
        let a = r.j.data["dead"][i].clone();
        let mark = |r: &mut Run<'_>, k: &str| -> Result<(), DeployError> {
            r.j.data["dead"][i][k] = json!(true);
            r.save()
        };
        if a["key_done"] != json!(true) {
            match r
                .d
                .p
                .storage
                .delete_key(a["key_id"].as_str(), a["policy_arn"].as_str())
                .await
            {
                Ok(()) => {}
                Err(e) if matches!(e.status(), Some(401 | 403)) => {
                    let name = format!("key {}", a["key_id"].as_str().unwrap_or("?"));
                    let (why, now) = (e.to_string(), r.d.clock.now_micros());
                    r.d.store()
                        .transaction(|tx| tx.add_unmanaged(&name, &why, now, None))?;
                    r.warn(format!("{name} could not be deleted ({why}); left to you"))?;
                }
                Err(e) => return Err(e.into()),
            }
            mark(r, "key_done")?;
        }
        if let Some(app) = a["app"].as_str().filter(|_| a["destroyed"] != json!(true)) {
            destroy_app(r, app).await?;
            mark(r, "destroyed")?;
        }
        if let Some(b) = a["bucket"]
            .as_str()
            .filter(|_| a["bucket_done"] != json!(true))
        {
            match r.d.p.storage.delete_bucket(b).await {
                Ok(()) => r.d.store().transaction(|tx| tx.unretire_bucket(b))?,
                Err(e) => r.warn(format!(
                    "{b} could not be deleted ({e}); it is retired: `pdsswarm cleanup` \
                     deletes it"
                ))?,
            }
            mark(r, "bucket_done")?;
        }
    }
    Ok(())
}

/// Why another deployment operation may not start while `j` is journalled, naming the
/// commands that work from there.
pub fn in_progress(j: &DeployJournal) -> String {
    use crate::store::DeployKind;
    match j.kind {
        DeployKind::MoveHostname => {
            let h = j.data["hostname"].as_str().unwrap_or_default();
            format!(
                "a hostname move to {h} is in progress: run `{}` to finish it, or `{}` to \
                 drop it while its endpoint operation is unsent",
                super::move_hostname::move_command(h),
                super::move_hostname::ABORT_COMMAND
            )
        }
        DeployKind::Provision => {
            let h = j.data["hostname"].as_str().unwrap_or_default();
            format!(
                "a provisioning for {h} is in progress: run `pdsswarm provision --hostname \
                 {h}` to finish it"
            )
        }
        DeployKind::Failover => format!(
            "a failover is in progress: run `{}` to finish it",
            super::failover::RESUME_COMMAND
        ),
        DeployKind::Teardown => {
            let h = j.data["hostname"].as_str().unwrap_or_default();
            format!("a teardown of {h} is in progress: run `pdsswarm teardown` to finish it")
        }
        DeployKind::Drill => {
            "a rebuild drill is in progress: run `pdsswarm drill` to finish it".into()
        }
    }
}

/// Refuse to start while grants are held: with no operation journalled, the hold is
/// someone else's (an overridden recovery, say), and the run's own hold and release
/// would replace or lift it (R1).
pub fn refuse_under_a_hold(d: &Deployer) -> Result<(), DeployError> {
    // A hold whose owner left no journal is stale and goes first (H1).
    crate::lease_driver::lift_stale(&mut d.store())?;
    match d.store().grants_held()? {
        Some(why) => Err(DeployError::Refused(format!(
            "grants are held ({why}): nothing was started"
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host that takes the connection and never answers is not waited on forever:
    /// `describes` gives up and answers no.
    #[tokio::test(start_paused = true)]
    async fn a_host_that_never_answers_does_not_describe() {
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((c, _)) = l.accept().await {
                held.push(c);
            }
        });
        let r = tokio::time::timeout(
            Duration::from_secs(3600),
            describes(&format!("http://{addr}")),
        )
        .await;
        assert!(matches!(r, Ok(false)), "{r:?}");
    }
}

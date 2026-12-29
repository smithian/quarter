//! Automatic failover, with strict guards (S9): only when both the Fly address and the
//! public hostname have failed every probe for `auto_failover_after_secs` of *awake*
//! time, *and* Fly's API reports the Machine not started or its health check failing
//! (Q1, decided 2026-12-24: a network that blocks the runtime but reaches Fly, or one
//! that reaches neither, is no outage); never twice in 24 h, never while any operation
//! is journalled, the replica is halted or grants are held, and only on the waiting
//! path (the failover itself aborts if the runtime answers, and again if Fly reports
//! it healthy before the old Machines are destroyed). It also finishes a failover that
//! waits out an old lease once the new runtime can be leased (S13).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::failover::{self, FailoverOpts};
use super::steps::{describes, describes_afresh, Deployer};
use super::{Health, ProviderConfig};
use crate::daemon::{Following, FREE_RETRIES, RETRY_EVERY};
use crate::store::{DeployKind, DrillReport};

/// How often the daemon probes.
pub const PROBE_EVERY: Duration = Duration::from_secs(60);
/// At most one automatic failover in this long.
pub const ONCE_PER: u64 = 24 * 3600 * 1_000_000;

/// Time that passes only while the machine is awake (`Instant` on macOS does not
/// advance in sleep).
pub trait Awake: Send + Sync {
    fn now(&self) -> Duration;
}

pub struct InstantAwake(Instant);

impl Default for InstantAwake {
    fn default() -> Self {
        InstantAwake(Instant::now())
    }
}

impl Awake for InstantAwake {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// What one check did.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    /// A probe answered; the outage count is reset.
    Healthy,
    /// Every probe failed for this much awake time, short of the threshold.
    Down(Duration),
    /// The threshold was reached (or automatic failover is off), but this stops it.
    Blocked(String),
    /// A waiting failover was continued.
    Resumed(Value),
    /// An automatic failover ran (its report, or its error).
    FailedOver(Result<Value, String>),
}

#[derive(Default)]
struct State {
    down_for: Duration,
    last_probe: Option<Duration>,
    /// The blocking reason last logged (each is logged once).
    told: Option<String>,
    last: Option<Outcome>,
    /// Retries of a failover this daemon started (S4), and of a drill's cleanup (S5).
    failover_retry: Retry,
    drill_retry: Retry,
}

/// Plan 4a's backoff for unattended retries: free for [`FREE_RETRIES`] failures, then
/// at most every [`RETRY_EVERY`].
#[derive(Default)]
struct Retry {
    failures: u32,
    /// Device time before which nothing is retried, unix micros.
    next_at: u64,
}

impl Retry {
    fn due(&self, now: u64) -> bool {
        now >= self.next_at
    }

    fn failed(&mut self, now: u64) {
        self.failures += 1;
        if self.failures >= FREE_RETRIES {
            self.next_at = now + RETRY_EVERY.as_micros() as u64;
        }
    }
}

pub struct Auto {
    pub deployer: Deployer,
    pub cfg: ProviderConfig,
    awake: Arc<dyn Awake>,
    st: Mutex<State>,
}

impl Auto {
    pub fn new(deployer: Deployer, cfg: ProviderConfig, awake: Arc<dyn Awake>) -> Auto {
        Auto {
            deployer,
            cfg,
            awake,
            st: Mutex::new(State::default()),
        }
    }

    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What `status` shows.
    pub fn report(&self) -> Value {
        let st = self.st();
        json!({
            "after_secs": self.cfg.auto_failover_after_secs,
            "down_secs": st.down_for.as_secs(),
            "blocked": st.told,
            "last": st.last.as_ref().map(|o| format!("{o:?}")),
        })
    }

    /// One check: continue a waiting failover, else probe and, past the threshold and
    /// every guard, fail over on the waiting path. `halted` is the replica's halt.
    pub async fn check(&self, f: &dyn Following, halted: Option<String>) -> Outcome {
        let out = self.check_inner(f, halted).await;
        // A failover refused before it journalled (QB): nothing was made and the day is
        // not spent; its reason stays in `status` like any other block, and the next
        // check asks again.
        let refused = matches!(&out, Outcome::FailedOver(Err(_)))
            && matches!(self.deployer.store().deploy_journal(), Ok(None));
        let mut st = self.st();
        match &out {
            Outcome::FailedOver(Err(why)) if refused => {
                if st.told.as_deref() != Some(why.as_str()) {
                    eprintln!("pdsswarm: automatic failover refused: {why}");
                    st.told = Some(why.clone());
                }
            }
            Outcome::Blocked(why) => {
                if st.told.as_deref() != Some(why.as_str()) {
                    eprintln!("pdsswarm: automatic failover blocked: {why}");
                    st.told = Some(why.clone());
                }
            }
            _ => st.told = None,
        }
        st.last = Some(out.clone());
        out
    }

    async fn check_inner(&self, f: &dyn Following, halted: Option<String>) -> Outcome {
        let d = &self.deployer;
        let journal = d.store().deploy_journal();
        if let Ok(Some(j)) = &journal {
            // A failover waiting out the old lease (S13), or one this daemon started
            // that stopped on an error (S4): continued unattended, which never starts
            // a signature (S2), with backoff.
            let ours = j.kind == DeployKind::Failover
                && (j.waiting || j.data["auto"].as_bool() == Some(true));
            if ours {
                if let Some(cmd) = j.data["needs"].as_str() {
                    return Outcome::Blocked(format!("the failover waits for `{cmd}`"));
                }
                let now = d.clock.now_micros();
                if !self.st().failover_retry.due(now) {
                    return Outcome::Blocked("the failover is retried later".into());
                }
                return match failover::resume(d, f).await {
                    Ok(v) => {
                        self.st().failover_retry = Retry::default();
                        Outcome::Resumed(v.unwrap_or(Value::Null))
                    }
                    Err(e) => {
                        self.st().failover_retry.failed(now);
                        Outcome::Resumed(json!({"error": e.to_string()}))
                    }
                };
            }
            // Any other operation but a drill (a provision, a move, a teardown, a
            // failover the user runs) is the user's: no probe meanwhile. The deployment
            // record may name a hostname whose record is not there yet, and a lookup of
            // it would cache the NXDOMAIN ahead of `verify_hostname`'s nameserver gate
            // (B1-R2). A drill works on its own `drill-` name, never the deployment's,
            // and a failover takes over a stuck one: the probes go on.
            if j.kind != DeployKind::Drill {
                return Outcome::Blocked(format!(
                    "a deployment operation is in progress ({:?})",
                    j.kind
                ));
            }
        }
        if self.cfg.auto_failover_after_secs == 0 {
            return Outcome::Blocked(
                "automatic failover is off (auto_failover_after_secs = 0)".into(),
            );
        }
        let Ok(Some(dep)) = d.store().current_deployment() else {
            return Outcome::Blocked("no provisioned runtime".into());
        };
        let now = self.awake.now();
        let fly = probe(d, &d.p.compute.app_host(&dep.app), false).await;
        // The hostname as it resolves now: a pooled connection could still be on an
        // app the hostname left (B1, bug 3).
        let host = probe(d, &dep.hostname, true).await;
        let down = {
            let mut st = self.st();
            let gap = st.last_probe.map(|t| now.saturating_sub(t));
            st.last_probe = Some(now);
            if fly || host {
                st.down_for = Duration::ZERO;
                return Outcome::Healthy;
            }
            // Only time between probes counts: a gap with none (the machine asleep,
            // the daemon stalled) is no evidence of an outage.
            match gap {
                Some(g) if g <= 2 * PROBE_EVERY => st.down_for += g,
                _ => {}
            }
            st.down_for
        };
        if down < Duration::from_secs(self.cfg.auto_failover_after_secs) {
            return Outcome::Down(down);
        }
        if let Some(why) = self.blocked(halted) {
            return Outcome::Blocked(why);
        }
        // The provider must say so too; neither of the other answers uses up the day's
        // automatic failover.
        match d.p.compute.machine_health(&dep.app).await {
            Health::Unhealthy(_) => {}
            Health::Healthy => {
                return Outcome::Blocked(format!(
                    "Fly reports {} healthy, though neither address answers this device: \
                     the network between them, not the runtime, looks down",
                    dep.app
                ))
            }
            Health::Unknown(why) => {
                return Outcome::Blocked(format!(
                    "Fly could not confirm {} unhealthy ({why})",
                    dep.app
                ))
            }
        }
        // The day's one automatic failover is spent where the failover journals (QB),
        // so the outage count resets only once it has.
        let opts = FailoverOpts {
            auto: true,
            ..FailoverOpts::default()
        };
        let before = d.store().last_auto_failover().ok().flatten();
        let r = failover::run(d, f, opts).await.map_err(|e| e.to_string());
        if d.store().last_auto_failover().ok().flatten() != before {
            self.st().down_for = Duration::ZERO;
        }
        match &r {
            Ok(v) => eprintln!("pdsswarm: automatic failover: {v}"),
            Err(e) => eprintln!("pdsswarm: automatic failover failed: {e}"),
        }
        Outcome::FailedOver(r)
    }

    /// Run a rebuild drill when one is due: `drill_every_days` > 0, the last one at
    /// least that old (or none), and no operation journalled. The drill's error, if it
    /// could not finish its cleanup.
    pub async fn maybe_drill(&self) -> Option<Result<DrillReport, String>> {
        let d = &self.deployer;
        // A drill left unfinished (its cleanup failed) is finished first, with backoff.
        let journal = d.store().deploy_journal();
        if let Ok(Some(j)) = &journal {
            if j.kind == DeployKind::Drill {
                let now = d.clock.now_micros();
                if !self.st().drill_retry.due(now) {
                    return None;
                }
                let r = super::drill::run(d, &self.cfg.zone)
                    .await
                    .map_err(|e| e.to_string());
                match &r {
                    Ok(_) => self.st().drill_retry = Retry::default(),
                    Err(e) => {
                        self.st().drill_retry.failed(now);
                        eprintln!("pdsswarm: the rebuild drill's cleanup: {e}; retrying");
                    }
                }
                return Some(r);
            }
        }
        if self.cfg.drill_every_days == 0 {
            return None;
        }
        {
            let s = d.store();
            let busy = s.journal().map(|j| j.is_some()).unwrap_or(true)
                || s.deploy_journal().map(|j| j.is_some()).unwrap_or(true)
                || !s.current_deployment().map(|x| x.is_some()).unwrap_or(false);
            if busy {
                return None;
            }
            let every = self.cfg.drill_every_days * 24 * 3600 * 1_000_000;
            let now = d.clock.now_micros();
            if let Ok(Some(last)) = s.last_drill() {
                if now.saturating_sub(last.at) < every {
                    return None;
                }
            }
        }
        let r = super::drill::run(d, &self.cfg.zone)
            .await
            .map_err(|e| e.to_string());
        eprintln!("{}", drill_message(&r));
        Some(r)
    }

    fn blocked(&self, halted: Option<String>) -> Option<String> {
        let d = &self.deployer;
        let s = d.store();
        let read = |r: Result<bool, crate::store::StoreError>| r.unwrap_or(true);
        if read(s.journal().map(|j| j.is_some())) {
            return Some("an identity operation is journalled".into());
        }
        // A drill only cleaning up blocks nothing: the failover finishes it first (S5).
        if read(
            s.deploy_journal()
                .map(|j| j.is_some_and(|j| !super::drill::only_cleaning_up(&j))),
        ) {
            return Some("a deployment operation is journalled".into());
        }
        if let Some(h) = halted {
            return Some(format!("the replica is halted: {h}"));
        }
        if let Some(why) = s.grants_held().unwrap_or(Some("the store".into())) {
            return Some(format!("grants are held: {why}"));
        }
        let now = d.clock.now_micros();
        if let Some(last) = s.last_auto_failover().unwrap_or(Some(now)) {
            if now.saturating_sub(last) < ONCE_PER {
                return Some("an automatic failover already ran in the last 24 h".into());
            }
        }
        None
    }
}

/// The daemon's log line for a scheduled drill.
pub fn drill_message(r: &Result<DrillReport, String>) -> String {
    match r {
        Ok(rep) if rep.ok => "pdsswarm: rebuild drill passed".into(),
        Ok(rep) => format!("pdsswarm: REBUILD DRILL FAILED: {rep:?}"),
        Err(e) => format!("pdsswarm: the rebuild drill did not finish: {e}"),
    }
}

/// Whether `describeServer` answers at `host` through [`super::Net`], on a fresh
/// connection if `afresh`.
async fn probe(d: &Deployer, host: &str, afresh: bool) -> bool {
    match d.p.net.url_for(host).await {
        Ok(url) if afresh => describes_afresh(&url).await,
        Ok(url) => describes(&url).await,
        Err(_) => false,
    }
}

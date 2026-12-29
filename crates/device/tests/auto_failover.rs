//! Automatic failover in the daemon (plan 4b, Task 7) against the loopback mocks.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use pdsswarm_core::clock::Clock;
use pdsswarm_device::provision::auto::{
    drill_message, Auto, Awake, InstantAwake, Outcome, PROBE_EVERY,
};
use pdsswarm_device::provision::ProviderConfig;
use pdsswarm_device::recovery::RecoveryKey;
use pdsswarm_device::store::{DeployJournal, DeployKind, DrillReport};
use serde_json::json;
use support::deploy::*;

/// Awake time the test moves by hand.
#[derive(Default)]
struct Manual(Mutex<Duration>);

impl Manual {
    fn step(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Awake for Manual {
    fn now(&self) -> Duration {
        *self.0.lock().unwrap()
    }
}

const AFTER: u64 = 1800;

fn cfg(after: u64) -> ProviderConfig {
    ProviderConfig {
        fly_org: "personal".into(),
        region: None,
        zone: ZONE.into(),
        relays: None,
        auto_failover_after_secs: after,
        drill_every_days: 7,
    }
}

/// A provisioned stack with automatic failover on, and its awake clock.
async fn rig(after: u64) -> (Stack, Arc<Manual>) {
    let s = Stack::provisioned().await;
    let awake = Arc::new(Manual::default());
    s.daemon().set_auto(Some(Arc::new(Auto::new(
        s.deployer(),
        cfg(after),
        awake.clone(),
    ))));
    (s, awake)
}

/// Probe every minute for `secs` of awake time; the last outcome.
async fn probe_for(s: &Stack, awake: &Manual, secs: u64) -> Outcome {
    let mut out = s.daemon().auto_failover_check().await;
    let mut t = 0;
    while t < secs {
        awake.step(PROBE_EVERY);
        t += PROBE_EVERY.as_secs();
        out = s.daemon().auto_failover_check().await;
        if matches!(out, Outcome::FailedOver(_) | Outcome::Blocked(_)) {
            break;
        }
    }
    out
}

fn kill(s: &Stack) -> String {
    let app = s.deployment().unwrap().app;
    s.fly.kill(&app);
    app
}

fn blocked(out: &Outcome, has: &str) {
    match out {
        Outcome::Blocked(why) => assert!(why.contains(has), "{why}"),
        o => panic!("expected blocked ({has}), got {o:?}"),
    }
}

#[tokio::test]
async fn auto_failover_fires_on_waiting_path() {
    let (s, awake) = rig(AFTER).await;
    let old = kill(&s);
    match probe_for(&s, &awake, AFTER).await {
        Outcome::FailedOver(Ok(v)) => assert_eq!(v["path"], "waiting", "{v}"),
        o => panic!("{o:?}"),
    }
    assert_ne!(s.deployment().unwrap().app, old);
    assert!(s.leased().await);
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .last_auto_failover()
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn auto_failover_short_of_threshold_waits() {
    let (s, awake) = rig(AFTER).await;
    kill(&s);
    match probe_for(&s, &awake, AFTER - 120).await {
        Outcome::Down(d) => assert!(d.as_secs() < AFTER),
        o => panic!("{o:?}"),
    }
    assert_eq!(s.fly.apps().len(), 1);
}

#[tokio::test]
async fn auto_failover_ignores_sleep_gap() {
    let (s, awake) = rig(AFTER).await;
    kill(&s);
    s.daemon().auto_failover_check().await;
    // The machine sleeps (or the daemon stalls) for hours with no probes.
    awake.step(Duration::from_secs(10 * AFTER));
    let out = s.daemon().auto_failover_check().await;
    assert!(matches!(out, Outcome::Down(d) if d.is_zero()), "{out:?}");
    assert_eq!(s.fly.apps().len(), 1);
}

#[tokio::test]
async fn auto_failover_needs_hostname_down_too() {
    let (s, awake) = rig(AFTER).await;
    let app = s.deployment().unwrap().app;
    // The Fly address fails, the hostname answers.
    s.net.set_down(&format!("{app}.fly.dev"), true);
    let out = probe_for(&s, &awake, 2 * AFTER).await;
    assert_eq!(out, Outcome::Healthy);
    // And the other way round.
    s.net.set_down(&format!("{app}.fly.dev"), false);
    s.net.set_down(HOSTNAME, true);
    assert_eq!(probe_for(&s, &awake, 2 * AFTER).await, Outcome::Healthy);
    assert_eq!(s.fly.apps(), vec![app]);
}

#[tokio::test]
async fn auto_failover_never_fast_or_from_device() {
    let (s, awake) = rig(AFTER).await;
    let key = s.w.vault.public_keys().repo;
    let old = s.deployment().unwrap();
    kill(&s);
    match probe_for(&s, &awake, AFTER).await {
        Outcome::FailedOver(Ok(v)) => assert_eq!(v["path"], "waiting"),
        o => panic!("{o:?}"),
    }
    assert_eq!(s.w.vault.public_keys().repo, key, "no rotation");
    assert_eq!(
        s.deployment().unwrap().bucket,
        old.bucket,
        "no fresh bucket"
    );
}

#[tokio::test]
async fn auto_failover_once_per_day() {
    let (s, awake) = rig(AFTER).await;
    kill(&s);
    assert!(matches!(
        probe_for(&s, &awake, AFTER).await,
        Outcome::FailedOver(Ok(_))
    ));
    kill(&s);
    blocked(&probe_for(&s, &awake, AFTER).await, "24 h");
    assert_eq!(s.fly.apps().len(), 1);
}

#[tokio::test]
async fn blocked_without_providers() {
    let s = Stack::provisioned().await;
    blocked(&s.daemon().auto_failover_check().await, "no providers");
}

#[tokio::test]
async fn blocked_when_off() {
    let (s, awake) = rig(0).await;
    kill(&s);
    blocked(&probe_for(&s, &awake, AFTER).await, "off");
    assert_eq!(s.fly.apps().len(), 1);
}

#[tokio::test]
async fn blocked_by_identity_journal() {
    let (s, awake) = rig(AFTER).await;
    kill(&s);
    // Any journalled identity operation blocks: a handle change started and not sent.
    let j = pdsswarm_device::store::Journal {
        kind: pdsswarm_device::store::IdentityKind::Handle,
        did: Some(s.w.did.clone()),
        op: support::identity::genesis(&s.w.vault, &s.w.recovery.did_key()).into(),
        stage: pdsswarm_device::store::Stage::Signed,
        data: json!({}),
        plc: None,
        confirmed: None,
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_journal(&j))
        .unwrap();
    blocked(&probe_for(&s, &awake, AFTER).await, "identity operation");
    assert_eq!(s.fly.apps().len(), 1);
}

#[tokio::test]
async fn blocked_by_deployment_journal() {
    let (s, awake) = rig(AFTER).await;
    kill(&s);
    let j = DeployJournal {
        kind: DeployKind::Drill,
        stage: 0,
        data: json!({}),
        waiting: false,
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&j))
        .unwrap();
    blocked(&probe_for(&s, &awake, AFTER).await, "deployment operation");
    assert_eq!(s.fly.apps().len(), 1);
}

#[tokio::test]
async fn blocked_by_halted_replica() {
    let (s, awake) = rig(AFTER).await;
    kill(&s);
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_halt("test: a fork"))
        .unwrap();
    blocked(&probe_for(&s, &awake, AFTER).await, "halted");
    assert_eq!(s.fly.apps().len(), 1);
}

#[tokio::test]
async fn blocked_by_held_grants() {
    let (s, awake) = rig(AFTER).await;
    kill(&s);
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_override_hold("test: an overridden recovery"))
        .unwrap();
    blocked(&probe_for(&s, &awake, AFTER).await, "grants are held");
    assert_eq!(s.fly.apps().len(), 1);
}

#[tokio::test]
async fn auto_finishes_a_waiting_failover() {
    let (s, _awake) = rig(AFTER).await;
    let old = kill(&s);
    let out = pdsswarm_device::provision::failover::run(
        &s.deployer(),
        &*s.switch,
        pdsswarm_device::provision::failover::FailoverOpts {
            from_device: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(out["waiting"], true);
    let c = pdsswarm_core::lease::LeaseConfig::default();
    s.w.clock
        .advance(c.length_micros + c.skew_margin_micros + support::SEC);
    match s.daemon().auto_failover_check().await {
        Outcome::Resumed(v) => assert_eq!(v["done"], true, "{v}"),
        o => panic!("{o:?}"),
    }
    assert!(!s.fly.apps().contains(&old));
}

// ---------------------------------------------------------------------------
// Q1 (decided 2026-12-24): Fly must report the runtime unhealthy too.
// ---------------------------------------------------------------------------

fn no_auto_failover_yet(s: &Stack) {
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .last_auto_failover()
        .unwrap()
        .is_none());
}

/// A network that blocks the runtime but reaches Fly's API: both addresses fail from
/// the device, but Fly's check passes, so nothing fires and `status` says why.
#[tokio::test]
async fn auto_failover_needs_fly_unhealthy() {
    let (s, awake) = rig(AFTER).await;
    let app = s.deployment().unwrap().app;
    s.net.set_down(&format!("{app}.fly.dev"), true);
    s.net.set_down(HOSTNAME, true);
    blocked(&probe_for(&s, &awake, AFTER).await, "healthy");
    assert_eq!(s.fly.apps(), vec![app]);
    no_auto_failover_yet(&s);
    let status = s.daemon().status().await.unwrap();
    let why = status["auto_failover"]["blocked"]
        .as_str()
        .unwrap_or_default();
    assert!(
        why.contains("Fly reports") && why.contains("healthy"),
        "{status}"
    );
}

/// The runtime is down and so is Fly's API: no answer is no evidence. Nothing fires,
/// the day's automatic failover is not used up, and once Fly answers it fires.
#[tokio::test]
async fn auto_failover_waits_when_fly_api_unreachable() {
    let (s, awake) = rig(AFTER).await;
    let old = kill(&s);
    s.fly.set_api_down(true);
    blocked(&probe_for(&s, &awake, AFTER).await, "could not confirm");
    assert_eq!(s.fly.apps(), vec![old.clone()]);
    no_auto_failover_yet(&s);
    let status = s.daemon().status().await.unwrap();
    assert!(
        status["auto_failover"]["blocked"]
            .as_str()
            .is_some_and(|w| w.contains("could not confirm")),
        "{status}"
    );

    s.fly.set_api_down(false);
    awake.step(PROBE_EVERY);
    match s.daemon().auto_failover_check().await {
        Outcome::FailedOver(Ok(v)) => assert_eq!(v["path"], "waiting", "{v}"),
        o => panic!("{o:?}"),
    }
    assert_ne!(s.deployment().unwrap().app, old);
}

/// The Machine is still `started`, but its `describeServer` check fails (the runtime
/// is wedged): Fly reports it unhealthy, so the failover fires.
#[tokio::test]
async fn auto_failover_fires_when_fly_reports_check_failing() {
    let (s, awake) = rig(AFTER).await;
    let old = s.deployment().unwrap().app;
    s.fly.cut(&old);
    assert_eq!(s.fly.machines(&old)[0].1, "started");
    match probe_for(&s, &awake, AFTER).await {
        Outcome::FailedOver(Ok(v)) => assert_eq!(v["path"], "waiting", "{v}"),
        o => panic!("{o:?}"),
    }
    assert_ne!(s.deployment().unwrap().app, old);
    assert!(!s.fly.apps().contains(&old));
}

/// The outage ends while the automatic failover is under way: just before the old
/// Machines would be destroyed, Fly reports them healthy again, so the failover stops
/// with nothing of the old runtime destroyed, its new app removed and grants free.
#[tokio::test]
async fn auto_failover_aborts_if_healthy_before_destroy() {
    let (s, awake) = rig(AFTER).await;
    let old = s.deployment().unwrap();
    s.fly.cut(&old.app);
    // The certificate for the new app is asked for at stage 0, after the failover's
    // own check that the old runtime is silent.
    s.fly.heal_after("POST /v1/apps/*/certificates", &old.app);
    match probe_for(&s, &awake, AFTER).await {
        Outcome::FailedOver(Err(e)) => assert!(e.contains("healthy again"), "{e}"),
        o => panic!("{o:?}"),
    }
    assert!(s
        .fly
        .calls()
        .iter()
        .all(|c| !(c.method == "DELETE" && c.path.contains(&old.app))));
    assert_eq!(s.fly.machines(&old.app).len(), 1);
    assert_eq!(s.fly.apps(), vec![old.app.clone()], "the new app is gone");
    assert_eq!(s.deployment().unwrap().app, old.app);
    let st = s.w.store.lock().unwrap();
    assert!(st.deploy_journal().unwrap().is_none());
    assert_eq!(st.grants_held().unwrap(), None);
}

// ---------------------------------------------------------------------------
// Final review (2026-12-23): tests that fail on 604cd17.
// ---------------------------------------------------------------------------

/// A `Following` whose `op_ctx` fails: the Touch ID prompt cancelled, or any failure
/// before the nested identity operation is journalled.
struct NoCtx(Arc<Switcher>);

#[async_trait::async_trait]
impl pdsswarm_device::daemon::SwitchRuntime for NoCtx {
    async fn switch(
        &self,
        d: &pdsswarm_device::store::Deployment,
    ) -> Result<(), pdsswarm_device::daemon::DaemonError> {
        self.0.switch(d).await
    }
    async fn pause_following(&self) {
        self.0.pause_following().await
    }
    fn resume_following(&self) {
        self.0.resume_following()
    }
}

#[async_trait::async_trait]
impl pdsswarm_device::daemon::Following for NoCtx {
    async fn driver(&self) -> Arc<pdsswarm_device::lease_driver::LeaseDriver> {
        pdsswarm_device::daemon::Following::driver(&*self.0).await
    }
    async fn op_ctx(&self) -> Result<pdsswarm_device::identity::Ctx, String> {
        Err("test: the rotation did not start".into())
    }
    async fn lease_tick(
        &self,
    ) -> Result<pdsswarm_device::lease_driver::Tick, pdsswarm_device::lease_driver::DriverError>
    {
        pdsswarm_device::daemon::Following::lease_tick(&*self.0).await
    }
    async fn runtime_target(&self) -> (String, String) {
        pdsswarm_device::daemon::Following::runtime_target(&*self.0).await
    }
}

/// REVIEW S2. `failover --failover` on a waiting journal journals `escalate` before
/// the rotation starts. If that run stops before the rotation is journalled, the
/// daemon's 60 s check (which continues a waiting failover) starts the rotation
/// itself: a rotation-key signature and a PLC operation with no command.
#[tokio::test]
async fn review_daemon_check_never_starts_a_rotation() {
    use pdsswarm_device::provision::failover::{self, FailoverOpts};
    let (s, _awake) = rig(AFTER).await;
    kill(&s);
    let from_device = FailoverOpts {
        from_device: true,
        ..Default::default()
    };
    let out = failover::run(&s.deployer(), &*s.switch, from_device)
        .await
        .unwrap();
    assert_eq!(out["waiting"], true);
    let key = s.w.vault.public_keys().repo;
    // The escalation is asked for, and stops before its rotation starts.
    let fast = FailoverOpts {
        fast: true,
        ..Default::default()
    };
    assert!(failover::run(&s.deployer(), &NoCtx(s.switch.clone()), fast)
        .await
        .is_err());
    assert_eq!(s.w.vault.public_keys().repo, key);

    // The daemon's timer, no command.
    let out = s.daemon().auto_failover_check().await;
    assert_eq!(
        s.w.vault.public_keys().repo,
        key,
        "the daemon's check rotated the repo key by itself: {out:?}"
    );
}

/// REVIEW S4. An automatic failover that stops on a transient error after it took the
/// grant hold (here: Fly fails one Machine delete) is never continued by the daemon:
/// the journal blocks every later check, and the hold keeps the old runtime (if it
/// comes back) from ever being leased again.
#[tokio::test]
async fn review_auto_failover_continues_after_a_transient_error() {
    let (s, awake) = rig(AFTER).await;
    let old = kill(&s);
    s.fly.fail_next("DELETE /v1/apps/*/machines/*", 500);
    assert!(matches!(
        probe_for(&s, &awake, AFTER).await,
        Outcome::FailedOver(Err(_))
    ));
    // Fly is fine again; the daemon keeps checking for another hour.
    let out = probe_for(&s, &awake, 2 * AFTER).await;
    assert!(
        s.deployment().unwrap().app != old,
        "still following the dead app, grants held: {:?}; last check: {out:?}",
        s.w.store.lock().unwrap().grants_held().unwrap()
    );
}

/// REVIEW S5. A drill whose cleanup failed once leaves its journal; the schedule then
/// never runs it again, and the journal blocks automatic failover (and `failover`).
#[tokio::test]
async fn review_stuck_drill_is_finished_by_the_schedule() {
    let (s, awake) = rig(AFTER).await;
    let auto = Auto::new(s.deployer(), cfg(AFTER), awake.clone());
    s.fly.fail_next("DELETE /v1/apps/*$", 500);
    assert!(auto.maybe_drill().await.unwrap().is_err(), "cleanup failed");
    assert_eq!(s.fly.apps().len(), 2, "the drill app is still there");

    // The next minute's timer.
    let again = auto.maybe_drill().await;
    assert!(
        again.is_some() && s.fly.apps().len() == 1,
        "the schedule skipped the unfinished drill ({again:?}); apps: {:?}",
        s.fly.apps()
    );
}

// ---------------------------------------------------------------------------
// Mutant survivors (fd05e72, 604cd17).
// ---------------------------------------------------------------------------

/// A handle change started and not sent.
fn put_identity_journal(s: &Stack) {
    let j = pdsswarm_device::store::Journal {
        kind: pdsswarm_device::store::IdentityKind::Handle,
        did: Some(s.w.did.clone()),
        op: support::identity::genesis(&s.w.vault, &s.w.recovery.did_key()).into(),
        stage: pdsswarm_device::store::Stage::Signed,
        data: json!({}),
        plc: None,
        confirmed: None,
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_journal(&j))
        .unwrap();
}

/// The 24 h limit holds to the microsecond before, and not at, 24 h.
#[tokio::test]
async fn auto_failover_once_per_day_boundary() {
    let (s, awake) = rig(AFTER).await;
    kill(&s);
    assert!(matches!(
        probe_for(&s, &awake, AFTER).await,
        Outcome::FailedOver(Ok(_))
    ));
    let last =
        s.w.store
            .lock()
            .unwrap()
            .last_auto_failover()
            .unwrap()
            .unwrap();
    kill(&s);
    let now = s.w.clock.now_micros();
    // Spelled out: the constant itself is under test.
    let day = 24 * 3600 * support::SEC;
    s.w.clock.advance(last + day - 1 - now);
    blocked(&probe_for(&s, &awake, AFTER).await, "24 h");
    s.w.clock.advance(1);
    awake.step(PROBE_EVERY);
    match s.daemon().auto_failover_check().await {
        Outcome::FailedOver(Ok(v)) => assert_eq!(v["path"], "waiting", "{v}"),
        o => panic!("{o:?}"),
    }
}

/// Awake time moves with the monotonic clock.
#[test]
fn instant_awake_advances() {
    let a = InstantAwake::default();
    std::thread::sleep(Duration::from_millis(5));
    assert!(a.now() >= Duration::from_millis(5));
}

/// What stops it is shown, and the last outcome with it.
#[tokio::test]
async fn report_shows_why_blocked() {
    let s = Stack::provisioned().await;
    let auto = Arc::new(Auto::new(s.deployer(), cfg(0), Arc::new(Manual::default())));
    s.daemon().set_auto(Some(auto.clone()));
    blocked(&s.daemon().auto_failover_check().await, "off");
    let r = auto.report();
    assert!(r["blocked"].as_str().unwrap().contains("off"), "{r}");
    assert!(r["last"].as_str().unwrap().contains("Blocked"), "{r}");
    assert_eq!(r["after_secs"], 0);
}

/// Only a failover journal is continued unattended: a hostname move waiting is not,
/// and nothing is probed meanwhile (B1-R2).
#[tokio::test]
async fn a_waiting_move_is_not_continued_as_a_failover() {
    let (s, _awake) = rig(AFTER).await;
    let j = DeployJournal {
        kind: DeployKind::MoveHostname,
        stage: 0,
        data: json!({}),
        waiting: true,
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&j))
        .unwrap();
    blocked(&s.daemon().auto_failover_check().await, "in progress");
    let j2 = s.w.store.lock().unwrap().deploy_journal().unwrap();
    assert_eq!(j2, Some(j), "not continued");
}

/// A drill waits for an identity operation, and needs a deployment.
#[tokio::test]
async fn drill_waits_for_identity_operation_and_deployment() {
    let s = Stack::provisioned().await;
    put_identity_journal(&s);
    let auto = Auto::new(s.deployer(), cfg(AFTER), Arc::new(Manual::default()));
    assert!(auto.maybe_drill().await.is_none());
    assert_eq!(s.fly.apps().len(), 1);

    let bare = Stack::new().await;
    let auto = Auto::new(bare.deployer(), cfg(AFTER), Arc::new(Manual::default()));
    assert!(auto.maybe_drill().await.is_none());
}

/// The scheduled drill's log line says whether it passed.
#[test]
fn drill_message_says_whether_it_passed() {
    let rep = |ok| DrillReport {
        ok,
        checks: vec![("head".into(), ok)],
        duration_secs: 1,
        at: 0,
        error: None,
    };
    assert_eq!(
        drill_message(&Ok(rep(true))),
        "pdsswarm: rebuild drill passed"
    );
    assert!(drill_message(&Ok(rep(false))).contains("REBUILD DRILL FAILED"));
    assert!(drill_message(&Err("x".into())).contains("did not finish: x"));
}

/// A drill that passed a day ago is not overdue (every 7 days: overdue after 14).
#[tokio::test]
async fn drill_status_overdue_only_after_twice_the_interval() {
    let (s, _awake) = rig(AFTER).await;
    let day = 24 * 3600 * support::SEC;
    let at = s.w.clock.now_micros() - day;
    let rep = DrillReport {
        ok: true,
        checks: vec![("head".into(), true)],
        duration_secs: 1,
        at,
        error: None,
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_last_drill(&rep))
        .unwrap();
    let st = s.daemon().status().await.unwrap();
    assert!(st["drill"]["alert"].is_null(), "{st}");
    s.w.clock.advance(13 * day);
    let st = s.daemon().status().await.unwrap();
    assert!(st["drill"]["alert"].is_null(), "{st}");
    s.w.clock.advance(day + 1);
    let st = s.daemon().status().await.unwrap();
    assert_eq!(st["drill"]["alert"], "the rebuild drill is overdue", "{st}");
}

// ---------------------------------------------------------------------------
// Re-check at 6b8e313: tests that fail there.
// ---------------------------------------------------------------------------

/// RECHECK R4. The pre-destroy abort destroys the new app, and Fly's answer is lost.
/// The journal stays at stage 2 with its app gone. Before the daemon's retry the old
/// runtime is unhealthy again, so the retry goes on: it destroys the old Machines and
/// then can start nothing, because stage 0 (the app) is never run again.
#[tokio::test]
async fn recheck_interrupted_abort_then_unhealthy_again() {
    let (s, awake) = rig(AFTER).await;
    let old = s.deployment().unwrap();
    s.fly.cut(&old.app);
    s.fly.heal_after("POST /v1/apps/*/certificates", &old.app);
    s.fly.crash_after("DELETE /v1/apps/*$");
    match probe_for(&s, &awake, AFTER).await {
        Outcome::FailedOver(Err(_)) => {}
        o => panic!("{o:?}"),
    }
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_some());

    s.fly.cut(&old.app);
    let mut out = None;
    for _ in 0..6 {
        awake.step(PROBE_EVERY);
        s.w.clock.advance(61 * support::SEC);
        out = Some(s.daemon().auto_failover_check().await);
    }
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap();
    let old_machines = s.fly.machines(&old.app);
    assert!(
        j.is_none(),
        "the failover never ends: stage {:?}, old Machines {old_machines:?}, apps {:?}, \
         grants held {:?}, last check {out:?}",
        j.as_ref().map(|j| j.stage),
        s.fly.apps(),
        s.w.store.lock().unwrap().grants_held().unwrap(),
    );
}

/// RECHECK R5. The common outage of B2: the runtime dies, the user posts from the
/// device, the automatic failover fires and refuses, naming `--from-device`. The
/// refusal is one log line: a minute later `status` no longer names the command, and
/// the day's one automatic failover is spent though nothing was made.
#[tokio::test]
async fn recheck_auto_refusal_for_device_writes_stays_visible() {
    let (s, awake) = rig(AFTER).await;
    kill(&s);
    let driver = s.daemon().driver().await;
    driver.write(vec![support::post("offline")]).await.unwrap();
    let c = pdsswarm_core::lease::LeaseConfig::default();
    s.w.clock
        .advance(c.length_micros + c.skew_margin_micros + support::SEC);
    s.daemon().lease_tick().await.unwrap();
    match probe_for(&s, &awake, AFTER).await {
        Outcome::FailedOver(Err(e)) => assert!(e.contains("--from-device"), "{e}"),
        o => panic!("{o:?}"),
    }
    awake.step(PROBE_EVERY);
    s.daemon().auto_failover_check().await;
    let status = s.daemon().status().await.unwrap();
    let spent = s.w.store.lock().unwrap().last_auto_failover().unwrap();
    assert!(
        status["auto_failover"]
            .to_string()
            .contains("--from-device")
            && spent.is_none(),
        "a minute later: status {}; the day's automatic failover spent: {spent:?}",
        status["auto_failover"]
    );
}

/// RECHECK R6. A drill is stuck in its cleanup (Fly will not delete the drill app
/// just now) when the runtime dies. The automatic failover fires, spends the day's
/// limit, and fails inside the drill's cleanup before it journals anything, so nothing
/// retries it: the scheduled check has blocked the outage path for 24 h (S5).
#[tokio::test]
async fn recheck_stuck_drill_does_not_spend_the_days_failover() {
    let (s, awake) = rig(AFTER).await;
    let auto = Auto::new(s.deployer(), cfg(AFTER), awake.clone());
    s.fly.fail_next("DELETE /v1/apps/*$", 500);
    assert!(auto.maybe_drill().await.unwrap().is_err(), "cleanup failed");
    let old = kill(&s);
    s.fly.fail_next("DELETE /v1/apps/*$", 500);
    let first = probe_for(&s, &awake, AFTER).await;
    // Fly is fine again; the daemon's timer runs for another hour.
    let mut out = None;
    for _ in 0..60 {
        awake.step(PROBE_EVERY);
        s.w.clock.advance(61 * support::SEC);
        out = Some(s.daemon().auto_failover_check().await);
        auto.maybe_drill().await;
    }
    assert!(
        s.deployment().unwrap().app != old,
        "still following the dead app an hour later; the failover's one run: {first:?}; \
         last check: {out:?}"
    );
}

// ---------------------------------------------------------------------------
// Re-check at 0767020: tests that fail there.
// ---------------------------------------------------------------------------

/// RECHECK2 B (N1 with QB). The runtime is dead and stays dead. The automatic
/// failover journals (the day is spent), stops once in stage 0, and on its retry one
/// Fly API call (the health check before destroy) fails. That Unknown aborts the
/// failover, and the abort keeps the day spent: nothing fails over for 24 h though Fly
/// answers again a minute later.
#[tokio::test]
async fn recheck2_one_fly_error_before_destroy_does_not_end_the_days_failover() {
    let (s, awake) = rig(AFTER).await;
    let old = kill(&s);
    s.fly.fail_next("POST /v1/apps$", 500);
    let first = probe_for(&s, &awake, AFTER).await;
    assert!(matches!(first, Outcome::FailedOver(Err(_))), "{first:?}");
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_some());
    s.fly
        .fail_next(&format!("GET /v1/apps/{old}/machines$"), 500);
    let mut outs = Vec::new();
    for _ in 0..60 {
        awake.step(PROBE_EVERY);
        s.w.clock.advance(61 * support::SEC);
        let o = s.daemon().auto_failover_check().await;
        if outs.last() != Some(&format!("{o:?}")) {
            outs.push(format!("{o:?}"));
        }
    }
    assert!(
        s.deployment().unwrap().app != old,
        "still following the dead app an hour later; the checks: {outs:#?}"
    );
}

/// RECHECK2 C (RS1 on an automatic run). The device signs a write after the
/// automatic failover began; then the outage ends. The stage-2 stop for a device that
/// is ahead comes before the question to Fly, so the run never learns the old runtime
/// is healthy again: grants stay held on a serving runtime, the daemon no longer
/// resumes (`needs`), and the only command named builds a new runtime from the device.
#[tokio::test]
async fn recheck2_device_ahead_stop_still_aborts_when_the_runtime_is_back() {
    let (s, awake) = rig(AFTER).await;
    let old = s.deployment().unwrap();
    s.fly.cut(&old.app);
    s.fly.fail_next("POST /v1/apps$", 500);
    let first = probe_for(&s, &awake, AFTER).await;
    assert!(matches!(first, Outcome::FailedOver(Err(_))), "{first:?}");

    let driver = s.daemon().driver().await;
    driver.write(vec![support::post("offline")]).await.unwrap();
    let c = pdsswarm_core::lease::LeaseConfig::default();
    s.w.clock
        .advance(c.length_micros + c.skew_margin_micros + support::SEC);
    let t = s.daemon().lease_tick().await.unwrap();
    assert!(
        matches!(
            t,
            pdsswarm_device::lease_driver::Tick::Signed { commits: 1 }
        ),
        "{t:?}"
    );

    // The outage ends while the retry makes its app and certificate.
    s.fly.heal_after("POST /v1/apps/*/certificates", &old.app);
    let mut outs = Vec::new();
    for _ in 0..5 {
        awake.step(PROBE_EVERY);
        s.w.clock.advance(61 * support::SEC);
        outs.push(format!("{:?}", s.daemon().auto_failover_check().await));
    }
    let st = s.w.store.lock().unwrap();
    let j = st.deploy_journal().unwrap();
    assert!(
        j.is_none() && st.grants_held().unwrap().is_none(),
        "the old runtime answers again, but the failover holds on: stage {:?}, needs {:?}, \
         grants held {:?}, old Machines {:?}; the checks: {outs:#?}",
        j.as_ref().map(|j| j.stage),
        j.as_ref().map(|j| j.data["needs"].clone()),
        st.grants_held().unwrap(),
        s.fly.machines(&old.app),
    );
}

// ---------------------------------------------------------------------------
// Mutants at 0767020 (mut11).
// ---------------------------------------------------------------------------

/// A drill whose cleanup fails again when the failover takes over is recorded as a
/// failed drill whose duration runs from its start to the failover, in seconds.
#[tokio::test]
async fn stuck_drill_report_times_the_drill() {
    let (s, awake) = rig(AFTER).await;
    let auto = Auto::new(s.deployer(), cfg(AFTER), awake.clone());
    s.fly.fail_next("DELETE /v1/apps/*$", 500);
    assert!(auto.maybe_drill().await.unwrap().is_err(), "cleanup failed");
    let started =
        s.w.store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .unwrap()
            .data["started"]
            .as_u64()
            .unwrap();
    s.w.clock.advance(90 * support::SEC + 250_000);
    kill(&s);
    s.fly.fail_next("DELETE /v1/apps/*$", 500);
    probe_for(&s, &awake, AFTER).await;
    let st = s.w.store.lock().unwrap();
    let r = st.last_drill().unwrap().expect("the drill is recorded");
    assert!(!r.ok, "{r:?}");
    assert!(
        r.error
            .as_deref()
            .is_some_and(|e| e.contains("a failover took over")),
        "{r:?}"
    );
    assert_eq!(Some(r.at), st.last_auto_failover().unwrap(), "{r:?}");
    assert!(r.at >= started + 90 * support::SEC, "{r:?}");
    assert_eq!(r.duration_secs, (r.at - started) / 1_000_000, "{r:?}");
}

/// B1-R2. While a provision or a move is pending, the deployment record may already
/// name a hostname whose record is not there yet: a probe of it would cache the
/// NXDOMAIN ahead of `verify_hostname`'s nameserver gate. The check probes nothing.
#[tokio::test]
async fn no_probe_while_a_deployment_operation_is_pending() {
    for kind in [DeployKind::Provision, DeployKind::MoveHostname] {
        let (s, _) = rig(AFTER).await;
        let host = s.deployment().unwrap().hostname;
        s.net.answer_late(&host, 3);
        s.w.store
            .lock()
            .unwrap()
            .transaction(|tx| {
                tx.set_deploy_journal(&DeployJournal {
                    kind,
                    stage: 6,
                    data: json!({"hostname": host}),
                    waiting: false,
                })
            })
            .unwrap();
        let out = s.daemon().auto_failover_check().await;
        blocked(&out, "in progress");
        let log = s.net.log.lock().unwrap().clone();
        assert!(
            log.iter().all(|l| !l.starts_with("lookup ")),
            "{kind:?}: {log:?}"
        );
        assert!(s.net.poisoned.lock().unwrap().is_empty(), "{kind:?}");
    }
}

/// Mutants (B1 round 6, `probe`'s `afresh`): the hostname is probed as it resolves now
/// (B1, bug 3). A keep-alive connection to the hostname, pooled while it reached the
/// old app, stays on it after a failover moves the hostname: probed on that, a healthy
/// runtime whose Fly address fails would read as an outage.
#[tokio::test]
async fn the_hostname_probe_sees_where_it_points_now() {
    use pdsswarm_device::provision::failover::{self, FailoverOpts};
    use pdsswarm_device::provision::steps::describes;
    use support::cloud::{EdgeNet, MockEdge};
    let s = Stack::provisioned().await;
    let edge = MockEdge::start(s.net.clone(), HOSTNAME).await;
    let mut d = s.deployer();
    d.p.net = Arc::new(EdgeNet {
        edge: edge.clone(),
        inner: s.net.clone(),
    });
    let awake = Arc::new(Manual::default());
    s.daemon().set_auto(Some(Arc::new(Auto::new(
        d.clone(),
        cfg(AFTER),
        awake.clone(),
    ))));
    // A pooled connection to the old app, in the client a pooled probe uses.
    assert!(describes(&edge.url).await);
    let out = failover::run(&d, &*s.switch, FailoverOpts::default())
        .await
        .unwrap();
    assert_eq!(out["path"], "graceful", "{out}");
    let new = s.deployment().unwrap().app;
    assert_eq!(s.hostname_app().as_deref(), Some(new.as_str()));
    // The new runtime's Fly address fails; the hostname reaches it.
    s.net.set_down(&format!("{new}.fly.dev"), true);
    assert_eq!(probe_for(&s, &awake, 2 * AFTER).await, Outcome::Healthy);
    assert_eq!(s.deployment().unwrap().app, new);
}

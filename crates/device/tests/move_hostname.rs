//! Hostname change (plan 4b, Task 8) against the loopback cloud mocks.

mod support;

use std::sync::atomic::Ordering;
use std::sync::Arc;

use pdsswarm_device::provision::move_hostname::run;
use pdsswarm_device::provision::steps::DeployError;
use pdsswarm_device::provision::Net;
use support::deploy::*;
use support::invariants::{at_rest, RestView};
use support::sweep::{block, text, Sweep};

/// The tests here that build a stack per fault point take turns: run side by side they
/// leave more loopback connections in TIME_WAIT (30 s on macOS) than the ephemeral range
/// holds (P1 in the phase-0 ledger).
static ONE_SWEEP_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const NEW: &str = "pds2.example.com";

fn endpoint(s: &Stack) -> Option<String> {
    s.w.plc.get(&s.w.did).and_then(|d| d.pds_endpoint)
}

/// The relay's kept events from `host`, by kind.
fn kept(s: &Stack, host: &str, kind: &str) -> Vec<u64> {
    s.relay
        .accepted()
        .into_iter()
        .filter(|(h, k, _, _)| h == host && k == kind)
        .map(|(_, _, _, seq)| seq)
        .collect()
}

async fn eventually(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..200 {
        if f() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    false
}

/// A2-R3: the move's stage 4 stops the old follower before it rebuilds the new runtime
/// from the replica, not only at the switch after: a follower held in a blob fetch is
/// stopped there by the time the switch comes.
#[tokio::test]
async fn move_stops_the_old_follower_before_the_rebuild() {
    use std::sync::atomic::AtomicBool;
    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let s = Stack::provisioned().await;
    let driver = s.daemon().driver().await;
    let (entered, dropped) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let (e, d) = (entered.clone(), dropped.clone());
    driver.replica().set_before_fetch(Arc::new(move || {
        let (e, d) = (e.clone(), d.clone());
        Box::pin(async move {
            let _guard = Dropped(d);
            e.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await;
        })
    }));
    s.w.clock.advance(support::SEC);
    driver
        .client()
        .write(&[support::post("held")], None)
        .await
        .unwrap();
    support::until("the old follower is held in a blob fetch", || {
        entered.load(Ordering::SeqCst)
    })
    .await;
    let at_switch = Arc::new(std::sync::Mutex::new(None));
    let (a, d) = (at_switch.clone(), dropped.clone());
    *s.switch.on_switch.lock().unwrap() = Some(Box::pin(async move {
        *a.lock().unwrap() = Some(d.load(Ordering::SeqCst));
    }));
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert_eq!(
        *at_switch.lock().unwrap(),
        Some(true),
        "the old follower still ran when the new runtime was built"
    );
}

#[tokio::test]
async fn move_hostname_end_to_end() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let access = s.session().await;
    assert_eq!(s.post_with(&access, "before").await.0, 200);

    let out = run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert!(out["warnings"].to_string().contains("passkey"), "{out}");
    assert_eq!(
        endpoint(&s).as_deref(),
        Some(format!("https://{NEW}").as_str())
    );
    let dep = s.deployment().unwrap();
    assert_eq!(dep.hostname, NEW);
    assert_ne!(dep.app, old.app);
    assert_ne!(dep.bucket, old.bucket);
    assert_eq!(dep.previous, None);
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    assert_eq!(s.net.app_for(NEW).as_deref(), Some(dep.app.as_str()));
    assert!(s.w.store.lock().unwrap().journal().unwrap().is_none());
    assert!(s.leased().await);
    assert_eq!(s.daemon().runtime_target().await.1, NEW);

    // The relay keeps the new host's #identity and #account.
    assert!(eventually(|| !kept(&s, NEW, "identity").is_empty()).await);
    assert!(eventually(|| !kept(&s, NEW, "account").is_empty()).await);
    assert!(s.relay.dropped().iter().all(|(h, ..)| h != NEW));

    // The post made before the move is served at the new hostname.
    let url = s.net.url_for(NEW).await.unwrap();
    let (st, _) = support::App {
        http: reqwest::Client::new(),
        url,
    }
    .get(
        &format!(
            "/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey=before",
            s.w.did,
            support::POST
        ),
        None,
    )
    .await;
    assert_eq!(st, 200);
    // The old retired bucket is kept for `cleanup`.
    let retired = s.w.store.lock().unwrap().retired().unwrap();
    assert_eq!(retired[0].bucket, old.bucket);
}

#[tokio::test]
async fn move_events_follow_the_op() {
    let s = Stack::provisioned().await;
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert!(eventually(|| !kept(&s, NEW, "account").is_empty()).await);
    // Every event from the new host came after the directory named it: none dropped.
    assert!(s.relay.dropped().iter().all(|(h, ..)| h != NEW));
    let identity = kept(&s, NEW, "identity");
    let account = kept(&s, NEW, "account");
    assert!(!identity.is_empty() && !account.is_empty());
}

#[tokio::test]
async fn old_records_deleted_before_app() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert!(s.cloud.lookup(HOSTNAME, "CNAME").is_empty());
    assert!(s
        .cloud
        .lookup(&format!("_acme-challenge.{HOSTNAME}"), "CNAME")
        .is_empty());
    // The records went before the app: the last DNS delete precedes the app delete.
    let dns_deletes: Vec<u64> =
        s.cf.calls()
            .iter()
            .filter(|c| c.method == "DELETE")
            .map(|c| c.at)
            .collect();
    let app_delete = s
        .fly
        .calls_to("DELETE", &format!("/v1/apps/{}", old.app))
        .last()
        .map(|c| c.at)
        .unwrap();
    assert!(!dns_deletes.is_empty());
    assert!(dns_deletes.iter().all(|t| *t < app_delete));
}

#[tokio::test]
async fn move_refused_when_old_runtime_silent() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let e = run(&s.deployer(), &*s.switch, NEW).await.unwrap_err();
    assert!(
        matches!(e, DeployError::Refused(ref m) if m.contains("failover")),
        "{e}"
    );
    assert_eq!(s.fly.apps(), vec![old.app]);
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn move_crash_points_resume() {
    for point in [
        "fly:POST /v1/apps$",
        "fly:POST /v1/apps/*/certificates/acme",
        "tigris:CreateAccessKey",
        "fly:POST /v1/apps/*/machines$",
        "switch",
        "fly:DELETE /v1/apps/*$",
    ] {
        let s = Stack::provisioned().await;
        let old = s.deployment().unwrap();
        match point.split_once(':') {
            Some(("fly", p)) => s.fly.crash_after(p),
            Some(("tigris", p)) => s.tigris.crash_after(p),
            _ => s.switch.fail.store(1, Ordering::SeqCst),
        }
        assert!(
            run(&s.deployer(), &*s.switch, NEW).await.is_err(),
            "{point}: the crash fails the run"
        );
        run(&s.deployer(), &*s.switch, NEW)
            .await
            .unwrap_or_else(|e| panic!("{point}: {e}"));
        let dep = s.deployment().unwrap();
        assert_eq!(s.fly.apps(), vec![dep.app.clone()], "{point}");
        assert_eq!(s.fly.machines(&dep.app).len(), 1, "{point}");
        assert_eq!(
            endpoint(&s).as_deref(),
            Some(format!("https://{NEW}").as_str())
        );
        assert_eq!(
            s.net.app_for(NEW).as_deref(),
            Some(dep.app.as_str()),
            "{point}"
        );
        assert!(s.cloud.lookup(HOSTNAME, "CNAME").is_empty(), "{point}");
        let keys = s.tigris.keys();
        assert_eq!(keys.len(), 1, "{point}: {keys:?}");
        assert!(!s.fly.apps().contains(&old.app), "{point}");
        assert!(s.leased().await, "{point}");
    }
}

// ---------------------------------------------------------------------------
// Final review (2026-12-23): fails on 604cd17.
// ---------------------------------------------------------------------------

/// REVIEW B1. The endpoint operation is signed at stage 1 and sent at stage 5. If it
/// is dropped in between (`pdsswarm identity abort`, which `status` suggests for a
/// pending operation; a refused confirmation; the directory rejecting it), the next
/// run (or the daemon's start) finishes the move without it: the old hostname's
/// records and app are deleted while the DID still names the old hostname.
#[tokio::test]
async fn review_move_never_finishes_without_the_endpoint_op() {
    use pdsswarm_device::daemon::Following;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    // The move stops at its switch, with the endpoint operation signed and unsent.
    s.switch.fail.store(1, Ordering::SeqCst);
    // The move must stop at the failing switch, not at anything before it (a mock
    // timeout would otherwise surface as the assertion below).
    let e = run(&s.deployer(), &*s.switch, NEW)
        .await
        .expect_err("the move stops at the switch")
        .to_string();
    assert!(e.contains("test: the switch fails"), "{e}");
    assert!(s.w.store.lock().unwrap().journal().unwrap().is_some());
    // The user drops the pending identity operation.
    let ctx = s.switch.op_ctx().await.unwrap();
    pdsswarm_device::identity::abort(&ctx).await.unwrap();

    let r = run(&s.deployer(), &*s.switch, NEW).await;
    let names_new = endpoint(&s).as_deref() == Some(format!("https://{NEW}").as_str());
    let old_gone = !s.fly.apps().contains(&old.app);
    assert!(
        names_new || !old_gone,
        "the move ended ({r:?}) with the old app destroyed and the DID still naming {:?}",
        endpoint(&s)
    );
}

/// R2N4 (N3's path). The move stops with its endpoint operation signed and unsent; the
/// directory's head then moves (another operation lands first). Resumed, the move
/// reads the audit log, does not submit an operation that no longer extends the head,
/// and drops it; the next manual run signs a new one over the new head and finishes.
#[tokio::test]
async fn recheck2_move_drops_a_blocked_endpoint_operation_and_signs_again() {
    use pdsswarm_core::plc::{sign_op, update_from};
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.switch.fail.store(1, Ordering::SeqCst);
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    let pending = s.w.store.lock().unwrap().journal().unwrap().unwrap();
    assert_eq!(pending.kind, pdsswarm_device::store::IdentityKind::Endpoint);
    let blocked = pending.op.cid().unwrap();

    // Another operation lands first, moving the head the pending one was signed over.
    let state = s.w.plc_client().state(&s.w.did).await.unwrap();
    let mut op = update_from(&state);
    op.also_known_as = vec!["at://elsewhere.test".into()];
    let other = sign_op(op, &*s.w.vault.rotation_signer("test")).unwrap();
    s.w.plc_client().submit(&s.w.did, &other).await.unwrap();
    let ops = s.w.plc.ops(&s.w.did).len();

    let e = run(&s.deployer(), &*s.switch, NEW).await.unwrap_err();
    assert!(
        matches!(
            e,
            DeployError::Identity(pdsswarm_device::identity::IdentityError::Foreign { .. })
        ),
        "{e}"
    );
    assert!(
        s.w.store.lock().unwrap().journal().unwrap().is_none(),
        "dropped"
    );
    assert_eq!(s.w.plc.ops(&s.w.did).len(), ops, "not submitted");
    assert!(s.w.plc.ops(&s.w.did).iter().all(|x| x.cid != blocked));
    assert!(
        s.fly.apps().contains(&old.app),
        "the old app stays meanwhile"
    );

    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert_eq!(
        endpoint(&s).as_deref(),
        Some(format!("https://{NEW}").as_str())
    );
    let log = s.w.plc.ops(&s.w.did);
    assert_eq!(log.len(), ops + 1, "signed again, once");
    assert_eq!(
        log.last().unwrap().op.prev(),
        Some(other.cid().unwrap().to_string().as_str())
    );
    assert!(!s.fly.apps().contains(&old.app));
}

/// A hold the move did not place stays in force (R1): it refuses before it starts
/// anything, and its stage-5 release could not lift the hold.
#[tokio::test]
async fn a_foreign_hold_refuses_and_stays() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let why = "recovery overridden by did:key:zX";
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_grants_held(why))
        .unwrap();
    let e = run(&s.deployer(), &*s.switch, NEW).await.unwrap_err();
    assert!(e.to_string().contains(why), "{e}");
    let st = s.w.store.lock().unwrap();
    assert_eq!(st.grants_held().unwrap().as_deref(), Some(why));
    assert!(st.deploy_journal().unwrap().is_none());
    drop(st);
    assert_eq!(s.fly.apps(), vec![old.app]);
}

/// The move's endpoint operation, sent and then nullified by a higher key before it is
/// confirmed (S4, nested in a move): the move's resume drops it and says so, destroys
/// nothing of the old hostname, and stays at the stage that sends; the next run by
/// command signs a new one over the new head. It neither wedges on the dropped
/// journal nor reports the move done.
#[tokio::test]
async fn a_nullified_endpoint_operation_stops_the_move_and_a_new_run_signs_again() {
    use pdsswarm_core::crypto::{KeyAlg, SigningKey};
    use pdsswarm_core::plc::{sign_op, update_from};
    use pdsswarm_device::identity::IdentityError;
    use pdsswarm_device::store::{IdentityKind, Stage};
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    // The move stops at its switch with the endpoint operation signed; it is then sent
    // (a run cut off before the directory confirmed it).
    s.switch.fail.store(1, Ordering::SeqCst);
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    // Then a higher key than the device's is added: the one that will override the
    // move. (Added earlier, the rebuild would fail: only the primary issues leases.)
    let stranger = SigningKey::from_bytes(KeyAlg::P256, &[42u8; 32]).unwrap();
    let state = s.w.plc_client().state(&s.w.did).await.unwrap();
    let mut op = update_from(&state);
    op.rotation_keys.insert(0, stranger.public().to_did_key());
    let demote = sign_op(op, &*s.w.vault.rotation_signer("demote")).unwrap();
    s.w.clock.advance(10 * support::SEC);
    s.w.plc_client().submit(&s.w.did, &demote).await.unwrap();
    s.w.clock.advance(10 * support::SEC);

    // The journalled operation, re-signed over the new head so that it can be sent
    // and nullified. (Signed while the device is primary, nothing can nullify it; the
    // move cannot sign it after a demotion and still rebuild, so this state is forged.)
    let mut j = s.w.store.lock().unwrap().journal().unwrap().unwrap();
    assert_eq!(j.kind, IdentityKind::Endpoint);
    let before = s.w.plc_client().state(&s.w.did).await.unwrap();
    let mut op = update_from(&before);
    op.services = j.op.operation().unwrap().op.services.clone();
    let mine = sign_op(op, &*s.w.vault.rotation_signer("endpoint")).unwrap();
    let sent = mine.cid().unwrap();
    s.w.plc_client().submit(&s.w.did, &mine).await.unwrap();
    j.op = mine.into();
    j.stage = Stage::Submitted;
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_journal(&j))
        .unwrap();
    // The higher key overrides it within the window.
    s.w.clock.advance(10 * support::SEC);
    let over = sign_op(update_from(&before), &stranger).unwrap();
    s.w.plc_client().submit(&s.w.did, &over).await.unwrap();

    let e = run(&s.deployer(), &*s.switch, NEW).await.unwrap_err();
    match &e {
        DeployError::Identity(IdentityError::Nullified { cid, by }) => {
            assert_eq!(*cid, sent.to_string());
            assert!(by.contains(&over.cid().unwrap().to_string()), "{by}");
        }
        other => panic!("{other}"),
    }
    assert!(s.w.store.lock().unwrap().journal().unwrap().is_none());
    let dj = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(dj.stage, 5, "stays at the stage that sends");
    assert_ne!(
        endpoint(&s).as_deref(),
        Some(format!("https://{NEW}").as_str())
    );
    assert!(s.fly.apps().contains(&old.app), "the old app stays");
    assert!(
        !s.cloud.lookup(HOSTNAME, "CNAME").is_empty(),
        "so do its records"
    );

    // Run again by command: not wedged on the dropped journal, it signs a new
    // operation over the new head and the directory names the new hostname. (The
    // runtime then refuses this demoted device, so the move stops short of the old
    // hostname's removal, which waits for a run that gets through.)
    let ops = s.w.plc.ops(&s.w.did).len();
    let r = run(&s.deployer(), &*s.switch, NEW).await;
    assert_eq!(s.w.plc.ops(&s.w.did).len(), ops + 1, "{r:?}");
    assert_eq!(
        endpoint(&s).as_deref(),
        Some(format!("https://{NEW}").as_str()),
        "{r:?}"
    );
    if r.is_err() {
        assert!(s.fly.apps().contains(&old.app), "{r:?}");
    }
}

// ---------------------------------------------------------------------------
// State-machine survey (2026-12-25): a move stranded under its grant hold.
// ---------------------------------------------------------------------------

/// The old runtime goes silent after the begin probe, before stage 2 releases it.
async fn stranded_at_stage_2(s: &Stack) {
    let old = s.deployment().unwrap();
    let rt = s.fly.runtime(&old.app).unwrap();
    *s.switch.on_op_ctx.lock().unwrap() = Some(Box::new(move || rt.cut()));
    let e = run(&s.deployer(), &*s.switch, NEW).await.unwrap_err();
    assert!(matches!(e, DeployError::Refused(_)), "{e}");
    let st = s.w.store.lock().unwrap();
    assert_eq!(st.deploy_journal().unwrap().unwrap().stage, 2);
    assert!(st.grants_held().unwrap().is_some());
    assert!(st.journal().unwrap().is_some());
}

/// L1 reproduced: from a move stranded at stage 2 every way out but the move's own
/// abort is closed, and the hold stays.
#[tokio::test]
async fn survey_l1_a_stranded_move_has_no_other_way_out() {
    use pdsswarm_device::ipc::Handler;
    use pdsswarm_device::provision::failover::{self, FailoverOpts};
    let s = Stack::provisioned().await;
    stranded_at_stage_2(&s).await;
    let d = s.deployer();
    for opts in [
        FailoverOpts::default(),
        FailoverOpts {
            fast: true,
            ..Default::default()
        },
    ] {
        let e = failover::run(&d, &*s.switch, opts).await.unwrap_err();
        assert!(e.to_string().contains("move-hostname --abort"), "{e}");
    }
    let e = run(&d, &*s.switch, NEW).await.unwrap_err();
    assert!(e.to_string().contains("move-hostname --abort"), "{e}");
    let e = s
        .daemon()
        .handle("identity.abort".into(), serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(e.contains("move-hostname --abort"), "{e}");
    // The daemon's identity retry does not send the move's operation either.
    let v = s
        .daemon()
        .handle("identity.resume".into(), serde_json::json!({}))
        .await
        .unwrap();
    assert!(v["pending"]["owner"].is_string(), "{v}");
    assert_ne!(
        endpoint(&s).as_deref(),
        Some(format!("https://{NEW}").as_str())
    );
    let st = s.w.store.lock().unwrap();
    assert!(st.grants_held().unwrap().is_some());
    assert!(st.deploy_journal().unwrap().is_some());
}

/// After an abort: no hold, no journal of either kind, the new app gone, the old one
/// kept, and the device grants the old runtime again.
async fn aborted_cleanly(s: &Stack, old: &pdsswarm_device::store::Deployment) {
    {
        let st = s.w.store.lock().unwrap();
        assert_eq!(st.grants_held().unwrap(), None);
        assert!(st.deploy_journal().unwrap().is_none());
        assert!(st.journal().unwrap().is_none());
        assert_eq!(st.current_deployment().unwrap().as_ref(), Some(old));
    }
    assert_eq!(s.fly.apps(), vec![old.app.clone()]);
    assert!(s.cloud.lookup(NEW, "CNAME").is_empty());
    assert_eq!(s.tigris.keys().len(), 1, "only the old app's key");
    assert_ne!(
        endpoint(s).as_deref(),
        Some(format!("https://{NEW}").as_str())
    );
    s.fly.heal(&old.app);
    s.w.clock.advance(11 * support::SEC);
    s.daemon().lease_tick().await.unwrap();
    assert!(s.leased().await, "granted again");
}

/// No region has capacity: no new Machine starts.
fn no_capacity(s: &Stack) {
    for r in ["iad", "ewr", "ord", "lhr"] {
        s.fly.capacity_error(r);
    }
}

/// L1: aborted from stage 2, where the old runtime went silent after the hold.
#[tokio::test]
async fn abort_a_move_stranded_at_stage_2() {
    use pdsswarm_device::provision::move_hostname::abort;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    stranded_at_stage_2(&s).await;
    let out = abort(&s.deployer(), &*s.switch).await.unwrap();
    assert_eq!(out["aborted"], serde_json::json!(true), "{out}");
    aborted_cleanly(&s, &old).await;
    // And the move can start again from the beginning.
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert_eq!(
        endpoint(&s).as_deref(),
        Some(format!("https://{NEW}").as_str())
    );
}

/// MED-11: an abort records every app it leaves behind as unmanaged, a runtime set
/// aside as dead whose destruction fails included, not only the move's new app.
#[tokio::test]
async fn an_abort_records_a_dead_app_it_could_not_destroy() {
    use pdsswarm_device::provision::move_hostname::abort;
    let s = Stack::provisioned().await;
    stranded_at_stage_2(&s).await;
    {
        let mut st = s.w.store.lock().unwrap();
        let mut j = st.deploy_journal().unwrap().unwrap();
        j.data["dead"] = serde_json::json!([{"app": "pds-deaddeadde"}]);
        st.transaction(|tx| tx.set_deploy_journal(&j)).unwrap();
    }
    // The account cannot see it: Fly answers 403.
    s.fly.fail_next("GET /v1/apps/pds-deaddeadde$", 403);
    let out = abort(&s.deployer(), &*s.switch).await.unwrap();
    assert!(
        out["warnings"].to_string().contains("pds-deaddeadde"),
        "{out}"
    );
    let unmanaged = s.w.store.lock().unwrap().unmanaged().unwrap();
    assert_eq!(
        unmanaged.iter().map(|u| u.app.as_str()).collect::<Vec<_>>(),
        vec!["pds-deaddeadde"],
        "{out}"
    );
}

/// Survey item 3: a move holds for its own reason; a failover-reason hold a move wrote
/// before it had one is still the move's, and its abort lifts it.
#[tokio::test]
async fn a_moves_old_failover_reason_hold_is_still_the_moves() {
    use pdsswarm_device::provision::{failover, move_hostname};
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    stranded_at_stage_2(&s).await;
    assert_eq!(
        s.w.store.lock().unwrap().grants_held().unwrap().as_deref(),
        Some(move_hostname::HOLD_REASON)
    );
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_grants_held(failover::HOLD_REASON))
        .unwrap();
    // Not stale: a move's journal owns it.
    assert!(!matches!(
        s.daemon().lease_tick().await.unwrap(),
        pdsswarm_device::lease_driver::Tick::Renewed { .. }
    ));
    assert!(s.w.store.lock().unwrap().grants_held().unwrap().is_some());
    move_hostname::abort(&s.deployer(), &*s.switch)
        .await
        .unwrap();
    aborted_cleanly(&s, &old).await;
}

/// L1: aborted from stage 3, where the new runtime does not start.
#[tokio::test]
async fn abort_a_move_stuck_at_stage_3() {
    use pdsswarm_device::provision::move_hostname::abort;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    no_capacity(&s);
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    assert_eq!(
        s.w.store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .unwrap()
            .stage,
        3
    );
    assert!(s.w.store.lock().unwrap().grants_held().unwrap().is_some());
    abort(&s.deployer(), &*s.switch).await.unwrap();
    aborted_cleanly(&s, &old).await;
}

/// L1: aborted from stage 4, where the new runtime went silent before the rebuild.
#[tokio::test]
async fn abort_a_move_stuck_at_stage_4() {
    use pdsswarm_device::provision::move_hostname::{abort, resume};
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    no_capacity(&s);
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    s.fly.state.lock().unwrap().capacity.clear();
    // A stored device list that no longer verifies: unattended, the move stops before
    // the rebuild that would sign a new one, at stage 4.
    {
        let mut st = s.w.store.lock().unwrap();
        let mut list = st.device_list().unwrap().unwrap();
        list.body.devices.push(list.body.devices[0].clone());
        st.transaction(|tx| tx.set_device_list(&list)).unwrap();
    }
    let out = resume(&s.deployer(), &*s.switch).await.unwrap().unwrap();
    assert!(out["needs"].is_string(), "{out}");
    let new_app = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(new_app.stage, 4);
    let new_app = new_app.data["app"].as_str().unwrap().to_string();
    s.fly.cut(&new_app);
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    assert!(s.w.store.lock().unwrap().grants_held().unwrap().is_some());
    abort(&s.deployer(), &*s.switch).await.unwrap();
    aborted_cleanly(&s, &old).await;
}

/// L1: no abort once the move's stage 5 began, or once the operation was sent.
#[tokio::test]
async fn abort_refused_once_the_endpoint_operation_was_sent() {
    use pdsswarm_device::provision::move_hostname::abort;
    // Sent outside the move (a crash after the send, the journal still `Signed`).
    let s = Stack::provisioned().await;
    stranded_at_stage_2(&s).await;
    let j = s.w.store.lock().unwrap().journal().unwrap().unwrap();
    let op = j.op.operation().unwrap().clone();
    s.w.plc_client().submit(&s.w.did, &op).await.unwrap();
    let e = abort(&s.deployer(), &*s.switch).await.unwrap_err();
    assert!(e.to_string().contains("was sent"), "{e}");
    {
        let st = s.w.store.lock().unwrap();
        assert!(st.grants_held().unwrap().is_some());
        assert!(st.deploy_journal().unwrap().is_some());
        assert!(st.journal().unwrap().is_some());
    }

    // Rebuilt onto the new runtime (stage 4, its switch failed): finished, not undone.
    let s = Stack::provisioned().await;
    s.switch.fail.store(1, Ordering::SeqCst);
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    let e = abort(&s.deployer(), &*s.switch).await.unwrap_err();
    assert!(e.to_string().contains("rebuilt"), "{e}");
    // At stage 5 (the operation sent, the new runtime refusing to be told): refused.
    let new_app = s.deployment().unwrap().app;
    s.fly
        .runtime(&new_app)
        .unwrap()
        .fail_next("/control/v1/refresh-identity", 1000);
    let r = run(&s.deployer(), &*s.switch, NEW).await;
    let dj = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(dj.stage, 5, "{r:?}");
    let e = abort(&s.deployer(), &*s.switch).await.unwrap_err();
    assert!(e.to_string().contains("move-hostname pds2"), "{e}");
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_some());
}

/// L1: an abort cut off at each store write never leaves the hold without the journal
/// that names the way out; the next abort ends both.
#[tokio::test]
async fn abort_cut_off_at_every_store_write_never_strands_the_hold() {
    use pdsswarm_device::provision::move_hostname::abort;
    for k in 0.. {
        let s = Stack::provisioned().await;
        let old = s.deployment().unwrap();
        stranded_at_stage_2(&s).await;
        s.w.store.lock().unwrap().fail_after(k);
        let first = abort(&s.deployer(), &*s.switch).await;
        let fired = !s.w.store.lock().unwrap().faults_pending();
        s.w.store.lock().unwrap().clear_faults();
        {
            let st = s.w.store.lock().unwrap();
            let held = st.grants_held().unwrap().is_some();
            let journal = st.deploy_journal().unwrap().is_some();
            assert_eq!(held, journal, "cut at {k}: hold {held}, journal {journal}");
        }
        if !fired {
            first.unwrap();
            aborted_cleanly(&s, &old).await;
            break;
        }
        if s.w
            .store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .is_some()
        {
            abort(&s.deployer(), &*s.switch)
                .await
                .unwrap_or_else(|e| panic!("cut at {k} (first {first:?}): {e}"));
        }
        aborted_cleanly(&s, &old).await;
    }
}

/// Review N3: each of the abort's "sent" refusals is reached on its own. A pending
/// operation past `Signed` that the directory's log lacks is refused by its stage
/// alone; with no pending operation, a directory that names the new hostname is
/// refused by that alone.
#[tokio::test]
async fn abort_refused_by_each_sign_of_a_sent_operation_alone() {
    use pdsswarm_device::provision::move_hostname::abort;
    use pdsswarm_device::store::Stage;
    // The stage alone: the log lacks the operation, the directory names the old host.
    let s = Stack::provisioned().await;
    stranded_at_stage_2(&s).await;
    {
        let mut st = s.w.store.lock().unwrap();
        let mut j = st.journal().unwrap().unwrap();
        j.stage = Stage::Submitted;
        st.transaction(|tx| tx.set_journal(&j)).unwrap();
    }
    let e = abort(&s.deployer(), &*s.switch).await.unwrap_err();
    assert!(e.to_string().contains("was sent"), "{e}");
    assert_ne!(
        endpoint(&s).as_deref(),
        Some(format!("https://{NEW}").as_str())
    );
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_some());

    // The directory alone: the operation sent and its journal gone, so nothing is
    // pending; only the directory says the move's endpoint is in force.
    let s = Stack::provisioned().await;
    stranded_at_stage_2(&s).await;
    let j = s.w.store.lock().unwrap().journal().unwrap().unwrap();
    s.w.plc_client()
        .submit(&s.w.did, j.op.operation().unwrap())
        .await
        .unwrap();
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.clear_journal())
        .unwrap();
    let e = abort(&s.deployer(), &*s.switch).await.unwrap_err();
    assert!(e.to_string().contains("names https://"), "{e}");
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_some());
    assert!(s.w.store.lock().unwrap().grants_held().unwrap().is_some());
}

/// Review N3: the new hostname's records become the move's only once its journal
/// says so (`dns`). An abort before that leaves a record at the new name alone: it is
/// someone else's.
#[tokio::test]
async fn abort_before_the_records_are_the_moves_leaves_them() {
    use pdsswarm_device::provision::move_hostname::abort;
    let s = Stack::provisioned().await;
    let theirs = {
        let mut recs = s.cloud.records.lock().unwrap();
        let mut r = recs.iter().find(|r| r.name == HOSTNAME).unwrap().clone();
        r.id = "theirs".into();
        r.name = NEW.into();
        r.content = "elsewhere.example.net".into();
        recs.push(r.clone());
        r
    };
    for _ in 0..5 {
        s.fly.fail_next("POST /v1/apps$", 500);
    }
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    let dj = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(dj.stage, 0);
    assert_ne!(dj.data["dns"].as_bool(), Some(true), "{:?}", dj.data);
    abort(&s.deployer(), &*s.switch).await.unwrap();
    assert!(s.cloud.records.lock().unwrap().contains(&theirs));
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
}

/// Review N3: under an override's hold, a move's legacy failover-reason hold is still
/// the move's: its abort lifts it, and the override's hold stays.
#[tokio::test]
async fn a_moves_old_hold_is_lifted_by_its_abort_under_an_override() {
    use pdsswarm_device::provision::{failover, move_hostname};
    let s = Stack::provisioned().await;
    stranded_at_stage_2(&s).await;
    let over = format!(
        "{} did:key:zA",
        pdsswarm_device::identity::RECOVERY_OVERRIDDEN
    );
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            tx.set_grants_held(failover::HOLD_REASON)?;
            tx.set_override_hold(&over)
        })
        .unwrap();
    // A run resumed under the override renames it, as one without does.
    let _ = run(&s.deployer(), &*s.switch, NEW).await;
    assert_eq!(
        s.w.store
            .lock()
            .unwrap()
            .transaction(|tx| tx.operation_hold())
            .unwrap()
            .as_deref(),
        Some(move_hostname::HOLD_REASON)
    );
    move_hostname::abort(&s.deployer(), &*s.switch)
        .await
        .unwrap();
    let mut st = s.w.store.lock().unwrap();
    assert!(st.deploy_journal().unwrap().is_none());
    assert_eq!(
        st.transaction(|tx| tx.operation_hold()).unwrap(),
        None,
        "the move's hold is lifted"
    );
    assert_eq!(
        st.grants_held().unwrap(),
        Some(over),
        "the override's stays"
    );
}

/// Review S2 (decided 2026-12-26): with a stored cursor two days ahead, `status` says a
/// rebuild on this hostname is refused and names the move; the move to a new hostname
/// starts a fresh seq space (its first seq is the clock's, not the old cursor), and the
/// device's cursor is the new runtime's from the switch on.
#[tokio::test]
async fn a_move_starts_a_fresh_seq_space_past_a_cursor_beyond_the_clock() {
    use pdsswarm_core::clock::Clock;
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    const DAY: u64 = 24 * 3600 * 1_000_000;
    let s = Stack::provisioned().await;
    let far = s.w.clock.now_micros() + 2 * DAY;
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_cursor(HOSTNAME, far))
        .unwrap();
    let st = s.daemon().status().await.unwrap();
    assert!(
        st["rebuild_refused"]
            .as_str()
            .is_some_and(|m| m.contains("pdsswarm move-hostname")),
        "{st}"
    );
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert_eq!(
        endpoint(&s).as_deref(),
        Some(format!("https://{NEW}").as_str())
    );
    let now = s.w.clock.now_micros();
    let cursor = s.w.store.lock().unwrap().cursor().unwrap().unwrap();
    assert!(
        cursor <= now + MAX_FUTURE_SKEW && cursor + 3600 * 1_000_000 >= now,
        "the new hostname's seqs start near now: {cursor}, now {now}, old {far}"
    );
    let st = s.daemon().status().await.unwrap();
    assert!(st["rebuild_refused"].is_null(), "{st}");
}

/// Review S2: an hour ahead, `status` names when a rebuild on this hostname becomes
/// possible.
#[tokio::test]
async fn status_names_when_a_rebuild_is_possible() {
    use pdsswarm_core::clock::Clock;
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    let s = Stack::provisioned().await;
    let cursor = s.w.clock.now_micros() + MAX_FUTURE_SKEW + 3600 * 1_000_000;
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_cursor(HOSTNAME, cursor))
        .unwrap();
    let st = s.daemon().status().await.unwrap();
    let when = pdsswarm_core::plc::format_rfc3339_millis(cursor - MAX_FUTURE_SKEW);
    assert!(
        st["rebuild_refused"]
            .as_str()
            .is_some_and(|m| m.contains(&when)),
        "{st}"
    );
}

// ---------------------------------------------------------------------------
// Review S1 (decided 2026-12-26): the DID never names a host nothing serves.
// ---------------------------------------------------------------------------

/// A move rebuilt onto its new runtime at stage 4 (the switch failed): the device
/// follows the new app, the endpoint operation is signed and unsent. The new hostname
/// is given a seq mark a little ahead of the clock first (as if it served this DID
/// before), so the move floors there and a heal that floored at 0 would go backwards
/// (review N4). Returns that floor, the new app and the pending operation's CID.
async fn rebuilt_at_stage_4(s: &Stack) -> (u64, String, pdsswarm_core::Cid) {
    use pdsswarm_core::clock::Clock;
    let old = s.deployment().unwrap();
    let floor = s.w.clock.now_micros() + pdsswarm_core::tid::MAX_FUTURE_SKEW / 2;
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            let cursor = tx.cursor()?.unwrap_or(0);
            let mut there = old.clone();
            there.hostname = NEW.into();
            tx.set_deployment(&there)?;
            tx.set_cursor(NEW, floor)?;
            // Moving off it keeps its mark.
            tx.set_deployment(&old)?;
            tx.set_cursor(HOSTNAME, cursor)
        })
        .unwrap();
    assert_eq!(s.w.store.lock().unwrap().seq_mark(NEW).unwrap(), floor);
    s.switch.fail.store(1, Ordering::SeqCst);
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    let new_app = s.deployment().unwrap().app;
    assert_ne!(new_app, old.app);
    let st = s.w.store.lock().unwrap();
    assert_eq!(st.deploy_journal().unwrap().unwrap().stage, 4);
    let op = st.journal().unwrap().expect("the operation is pending");
    (floor, new_app, op.op.cid().unwrap())
}

/// The directory names the new hostname through `op` (signed once, sent once); the
/// device follows a fresh app, neither the old nor the dead one, both gone with their
/// keys; no hold, no journal; the device grants the fresh runtime.
/// The device's cursor is not below `floor`: seqs never went backwards on the new
/// hostname through the heal.
async fn healed(s: &Stack, dead: &str, op: pdsswarm_core::Cid, ops_before: usize, floor: u64) {
    assert_eq!(
        endpoint(s).as_deref(),
        Some(format!("https://{NEW}").as_str())
    );
    let log = s.w.plc.ops(&s.w.did);
    assert_eq!(log.len(), ops_before + 1, "one operation sent");
    assert_eq!(log.last().unwrap().cid, op, "the operation signed before");
    let dep = s.deployment().unwrap();
    assert_ne!(dep.app, dead);
    assert_eq!(dep.hostname, NEW);
    assert_eq!(
        s.fly.apps(),
        vec![dep.app.clone()],
        "old and dead apps destroyed"
    );
    assert_eq!(s.tigris.keys().len(), 1, "only the fresh app's key");
    let destroys = support::invariants::leased_set_asides(s);
    assert!(destroys.is_empty(), "I7: {destroys:?}");
    {
        let st = s.w.store.lock().unwrap();
        assert_eq!(st.grants_held().unwrap(), None);
        assert!(st.deploy_journal().unwrap().is_none());
        assert!(st.journal().unwrap().is_none());
        let cursor = st.cursor().unwrap().unwrap();
        assert!(
            cursor >= floor,
            "the cursor {cursor} went below the floor {floor}"
        );
    }
    s.w.clock.advance(11 * support::SEC);
    s.daemon().lease_tick().await.unwrap();
    assert!(s.leased().await, "the fresh runtime is granted");
}

/// S1: the new runtime dies for good after the stage-4 rebuild. A re-run that cannot
/// start a fresh runtime sends nothing; the next re-run rebuilds onto a fresh app on
/// the same hostname, and only then sends the operation signed before.
#[tokio::test]
async fn rerun_heals_a_move_whose_new_runtime_died_after_the_rebuild() {
    let s = Stack::provisioned().await;
    let (floor, dead, op) = rebuilt_at_stage_4(&s).await;
    let ops_before = s.w.plc.ops(&s.w.did).len();
    s.fly.kill(&dead);
    // A fresh runtime does not start: nothing is sent.
    no_capacity(&s);
    let e = run(&s.deployer(), &*s.switch, NEW).await.unwrap_err();
    assert_eq!(s.w.plc.ops(&s.w.did).len(), ops_before, "not sent: {e}");
    assert_ne!(
        endpoint(&s).as_deref(),
        Some(format!("https://{NEW}").as_str())
    );
    assert!(s.w.store.lock().unwrap().grants_held().unwrap().is_some());
    // The device follows the set-aside runtime on the new hostname, and the journal
    // names a fresh app it never followed: still not abortable (review N5).
    let e = pdsswarm_device::provision::move_hostname::abort(&s.deployer(), &*s.switch)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("rebuilt"), "{e}");
    s.fly.state.lock().unwrap().capacity.clear();
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    healed(&s, &dead, op, ops_before, floor).await;
}

/// S1: the new runtime dies after the operation was signed, as stage 5 begins, before
/// it is sent. The same run checks it, rebuilds onto a fresh app, and sends the same
/// operation (no second signature).
#[tokio::test]
async fn a_move_whose_new_runtime_dies_before_the_send_rebuilds_then_sends() {
    let s = Stack::provisioned().await;
    let (floor, dead, op) = rebuilt_at_stage_4(&s).await;
    let ops_before = s.w.plc.ops(&s.w.did).len();
    let rt = s.fly.runtime(&dead).unwrap();
    *s.switch.on_op_ctx.lock().unwrap() = Some(Box::new(move || rt.cut()));
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    healed(&s, &dead, op, ops_before, floor).await;
}

/// S1: unattended (the daemon's resume), a move whose new runtime is dead stops and
/// names the move: no new app is made without the command, and nothing is sent.
#[tokio::test]
async fn an_unattended_resume_names_the_move_and_sends_nothing() {
    use pdsswarm_device::provision::move_hostname::resume;
    let s = Stack::provisioned().await;
    let (_, dead, _) = rebuilt_at_stage_4(&s).await;
    let ops_before = s.w.plc.ops(&s.w.did).len();
    s.fly.kill(&dead);
    let apps = s.fly.apps();
    let out = resume(&s.deployer(), &*s.switch).await.unwrap().unwrap();
    assert!(
        out["needs"]
            .as_str()
            .is_some_and(|c| c.contains("move-hostname")),
        "{out}"
    );
    assert_eq!(s.fly.apps(), apps, "no app made unattended");
    assert_eq!(s.w.plc.ops(&s.w.did).len(), ops_before);
}

/// S1: a heal cut at each store write never sends before the fresh runtime answers,
/// never strands the device (the hold stays with the journal that names the way out),
/// and a re-run finishes it.
#[tokio::test]
async fn a_heal_cut_at_every_store_write_never_sends_early() {
    let _turn = ONE_SWEEP_AT_A_TIME.lock().await;
    for k in 0.. {
        let s = Stack::provisioned().await;
        let (floor, dead, op) = rebuilt_at_stage_4(&s).await;
        let ops_before = s.w.plc.ops(&s.w.did).len();
        s.fly.kill(&dead);
        s.w.store.lock().unwrap().fail_after(k);
        let first = run(&s.deployer(), &*s.switch, NEW).await;
        let fired = !s.w.store.lock().unwrap().faults_pending();
        s.w.store.lock().unwrap().clear_faults();
        {
            let st = s.w.store.lock().unwrap();
            let held = st.grants_held().unwrap().is_some();
            let journal = st.deploy_journal().unwrap().is_some();
            assert!(!held || journal, "cut at {k}: a hold without its journal");
        }
        if endpoint(&s).as_deref() == Some(format!("https://{NEW}").as_str()) {
            // Sent: the device follows a fresh runtime that answers.
            let dep = s.deployment().unwrap();
            assert_ne!(
                dep.app, dead,
                "cut at {k}: sent while following the dead app"
            );
            assert!(s.fly.runtime(&dep.app).is_some(), "cut at {k}");
        }
        if !fired {
            first.unwrap();
            healed(&s, &dead, op, ops_before, floor).await;
            assert!(k > 5, "the heal has store writes: {k}");
            break;
        }
        for _ in 0..3 {
            if s.w
                .store
                .lock()
                .unwrap()
                .deploy_journal()
                .unwrap()
                .is_none()
            {
                break;
            }
            // The runtime refuses an identity refresh within 10 s of the last.
            s.w.clock.advance(11 * support::SEC);
            if let Err(e) = run(&s.deployer(), &*s.switch, NEW).await {
                eprintln!("cut at {k}: re-run: {e}");
            }
        }
        healed(&s, &dead, op, ops_before, floor).await;
    }
}

/// The probe's call: the device asks nothing else of an unleased runtime under a hold.
const LATEST: &str = "/xrpc/com.atproto.sync.getLatestCommit";

/// Round 4: a probe that fails once is retried; the blip costs no new app.
#[tokio::test]
async fn a_probe_that_fails_once_sends_without_healing() {
    let s = Stack::provisioned().await;
    let (_, new_app, op) = rebuilt_at_stage_4(&s).await;
    let ops_before = s.w.plc.ops(&s.w.did).len();
    let rt = s.fly.runtime(&new_app).unwrap();
    *s.switch.on_op_ctx.lock().unwrap() = Some(Box::new(move || rt.fail_next(LATEST, 1)));
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    let log = s.w.plc.ops(&s.w.did);
    assert_eq!(log.len(), ops_before + 1);
    assert_eq!(log.last().unwrap().cid, op);
    assert_eq!(s.deployment().unwrap().app, new_app, "not healed");
    assert_eq!(s.fly.apps(), vec![new_app]);
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
}

/// Round 4: every runtime the move rebuilds onto dies before the send, run after run;
/// then the provider runs it again. No run sends, none leaves more than one app beside
/// the old one, each dead one is destroyed with its bucket retired, and the run after
/// the provider recovers finishes the move.
#[tokio::test]
async fn repeated_deaths_never_strand_and_never_pile_up() {
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    let (floor, dead1, op) = rebuilt_at_stage_4(&s).await;
    let ops_before = s.w.plc.ops(&s.w.did).len();
    // Every runtime the device follows is cut as stage 5 begins.
    let cut = s.fly.cutter();
    let store = s.w.store.clone();
    *s.switch.on_every_op_ctx.lock().unwrap() = Some(Arc::new(move || {
        let dep = store.lock().unwrap().current_deployment().unwrap();
        if let Some(dep) = dep {
            cut(&dep.app);
        }
    }));
    for i in 0..4 {
        // The runtime refuses an identity refresh within 10 s of the last.
        s.w.clock.advance(11 * support::SEC);
        let e = run(&s.deployer(), &*s.switch, NEW).await.unwrap_err();
        let msg = e.to_string();
        assert!(
            msg.contains("provider seems to be failing"),
            "run {i}: {msg}"
        );
        assert!(msg.contains("again to try once more"), "run {i}: {msg}");
        assert!(
            !msg.contains("--abort"),
            "run {i}: abort is not legal: {msg}"
        );
        assert_eq!(s.w.plc.ops(&s.w.did).len(), ops_before, "run {i}: sent");
        assert_ne!(
            endpoint(&s).as_deref(),
            Some(format!("https://{NEW}").as_str())
        );
        let apps = s.fly.apps();
        let beside = apps.iter().filter(|a| **a != old.app).count();
        assert!(beside <= 1, "run {i}: {apps:?}");
        let (dead, retired, held) = {
            let st = s.w.store.lock().unwrap();
            let dead = st.deploy_journal().unwrap().unwrap().data["dead"]
                .as_array()
                .cloned()
                .unwrap();
            let retired: Vec<String> = st
                .retired()
                .unwrap()
                .into_iter()
                .map(|r| r.bucket)
                .collect();
            (dead, retired, st.grants_held().unwrap().is_some())
        };
        assert!(held, "run {i}: the hold stays with its journal");
        assert_eq!(dead[0]["app"].as_str(), Some(dead1.as_str()));
        for d in &dead {
            let app = d["app"].as_str().unwrap();
            assert!(!apps.iter().any(|a| a == app), "run {i}: {app} destroyed");
            let b = d["bucket"].as_str().unwrap().to_string();
            assert!(retired.contains(&b), "run {i}: {b} retired");
        }
    }
    // The provider runs it again: the next run finishes.
    *s.switch.on_every_op_ctx.lock().unwrap() = None;
    s.w.clock.advance(11 * support::SEC);
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    healed(&s, &dead1, op, ops_before, floor).await;
}

// ---------------------------------------------------------------------------
// Review S5: the new runtime dies after the endpoint operation is sent.
// ---------------------------------------------------------------------------

/// The operation sent (the directory names the new hostname), then the runtime
/// refuses to be told and dies for good. Returns the dead app and the sent operation.
async fn sent_then_dead(s: &Stack) -> (String, pdsswarm_core::Cid, usize, u64) {
    let (floor, dead, op) = rebuilt_at_stage_4(s).await;
    let ops_before = s.w.plc.ops(&s.w.did).len();
    let rt = s.fly.runtime(&dead).unwrap();
    rt.fail_next("/control/v1/refresh-identity", 1000);
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    assert_eq!(
        endpoint(s).as_deref(),
        Some(format!("https://{NEW}").as_str()),
        "sent"
    );
    drop(rt);
    s.fly.kill(&dead);
    s.w.clock.advance(11 * support::SEC);
    (dead, op, ops_before, floor)
}

/// S5: a re-run heals a move whose new runtime died after the send: a fresh app on the
/// same hostname, no second operation, and the move finishes.
#[tokio::test]
async fn rerun_heals_a_move_whose_new_runtime_died_after_the_send() {
    use pdsswarm_device::provision::move_hostname::abort;
    let s = Stack::provisioned().await;
    let (dead, op, ops_before, floor) = sent_then_dead(&s).await;
    let e = abort(&s.deployer(), &*s.switch).await.unwrap_err();
    assert!(e.to_string().contains("move-hostname pds2"), "{e}");
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    healed(&s, &dead, op, ops_before, floor).await;
}

/// S5: unattended, a sent move whose runtime died names the move and makes nothing.
#[tokio::test]
async fn an_unattended_resume_after_the_send_names_the_move() {
    use pdsswarm_device::provision::move_hostname::resume;
    let s = Stack::provisioned().await;
    let (_, _, ops_before, _) = sent_then_dead(&s).await;
    let apps = s.fly.apps();
    let out = resume(&s.deployer(), &*s.switch).await.unwrap().unwrap();
    assert!(
        out["needs"]
            .as_str()
            .is_some_and(|c| c.contains("move-hostname")),
        "{out}"
    );
    assert_eq!(s.fly.apps(), apps, "no app made unattended");
    assert_eq!(s.w.plc.ops(&s.w.did).len(), ops_before + 1);
}

/// S5: a heal after the send cut at each store write never strands the device, never
/// signs or sends a second operation, and a re-run finishes it.
#[tokio::test]
async fn a_heal_after_the_send_cut_at_every_store_write_never_strands() {
    let _turn = ONE_SWEEP_AT_A_TIME.lock().await;
    for k in 0.. {
        let s = Stack::provisioned().await;
        let (dead, op, ops_before, floor) = sent_then_dead(&s).await;
        s.w.store.lock().unwrap().fail_after(k);
        let first = run(&s.deployer(), &*s.switch, NEW).await;
        let fired = !s.w.store.lock().unwrap().faults_pending();
        s.w.store.lock().unwrap().clear_faults();
        {
            let st = s.w.store.lock().unwrap();
            let held = st.grants_held().unwrap().is_some();
            let journal = st.deploy_journal().unwrap().is_some();
            assert!(!held || journal, "cut at {k}: a hold without its journal");
        }
        assert_eq!(s.w.plc.ops(&s.w.did).len(), ops_before + 1, "cut at {k}");
        if !fired {
            first.unwrap();
            healed(&s, &dead, op, ops_before, floor).await;
            assert!(k > 5, "the heal has store writes: {k}");
            break;
        }
        for _ in 0..3 {
            if s.w
                .store
                .lock()
                .unwrap()
                .deploy_journal()
                .unwrap()
                .is_none()
            {
                break;
            }
            s.w.clock.advance(11 * support::SEC);
            if let Err(e) = run(&s.deployer(), &*s.switch, NEW).await {
                eprintln!("cut at {k}: re-run: {e}");
            }
        }
        healed(&s, &dead, op, ops_before, floor).await;
    }
}

// ---------------------------------------------------------------------------
// CRIT-3 (decided 2026-12-26, D1): a move cut after it released the grants.
// ---------------------------------------------------------------------------

/// A move cut after it released the grants and leased its new runtime, before it
/// recorded stage 5 (found by cutting the store at each write in turn). Returns the
/// stack, the new app, the operation's CID, the directory's ops before it and the floor.
async fn released_then_cut() -> (Stack, String, pdsswarm_core::Cid, usize, u64) {
    for k in 0..200 {
        let s = Stack::provisioned().await;
        let (floor, new_app, op) = rebuilt_at_stage_4(&s).await;
        let ops_before = s.w.plc.ops(&s.w.did).len();
        s.w.store.lock().unwrap().fail_after(k);
        let first = run(&s.deployer(), &*s.switch, NEW).await;
        assert!(
            !s.w.store.lock().unwrap().faults_pending(),
            "no cut after the release: {first:?}"
        );
        s.w.store.lock().unwrap().clear_faults();
        let (stage, held) = {
            let st = s.w.store.lock().unwrap();
            let stage = st.deploy_journal().unwrap().map(|j| j.stage);
            (stage, st.grants_held().unwrap().is_some())
        };
        if first.is_err() && stage == Some(5) && !held && s.leased().await {
            assert_eq!(s.deployment().unwrap().app, new_app);
            return (s, new_app, op, ops_before, floor);
        }
    }
    unreachable!()
}

fn heal_after(out: &serde_json::Value) -> u64 {
    out["heal_after"]
        .as_u64()
        .unwrap_or_else(|| panic!("no heal_after: {out}"))
}

/// CRIT-3: the leased new runtime dies after the cut. A re-run sets nothing aside while
/// any lease it could hold may bind: it reports when (`heal_after`, also in `status`),
/// and the dead app stays. Just before that time it still waits; after it the move
/// heals onto a fresh app and finishes.
#[tokio::test]
async fn a_move_cut_after_the_release_heals_only_after_the_lease() {
    use pdsswarm_core::clock::Clock;
    let _turn = ONE_SWEEP_AT_A_TIME.lock().await;
    let (s, dead, op, ops_before, floor) = released_then_cut().await;
    s.fly.kill(&dead);
    s.w.clock.advance(11 * support::SEC);
    let out = run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert_eq!(out["waiting"], true, "{out}");
    assert!(
        !s.w.store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .unwrap()
            .waiting,
        "a move's wait is not one the daemon resumes"
    );
    let until = heal_after(&out);
    let cfg = pdsswarm_core::lease::LeaseConfig::default();
    assert!(
        until > s.w.clock.now_micros() + cfg.skew_margin_micros,
        "waits out the lease plus skew: {out}"
    );
    assert!(s.fly.apps().contains(&dead), "nothing set aside");
    let st = s.daemon().status().await.unwrap();
    assert_eq!(st["deployment_operation"]["heal_after"], until, "{st}");
    // Just before: still waiting, still nothing set aside.
    let now = s.w.clock.now_micros();
    s.w.clock.advance(until - now - support::SEC);
    let out = run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert_eq!(heal_after(&out), until, "{out}");
    assert!(s.fly.apps().contains(&dead), "nothing set aside");
    // After it: healed.
    s.w.clock.advance(2 * support::SEC);
    let out = run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert!(
        out["warnings"].to_string().contains(&format!(
            "{dead} did not answer after the endpoint operation was sent"
        )),
        "{out}"
    );
    healed(&s, &dead, op, ops_before, floor).await;
}

/// CRIT-3: unattended, the daemon's resume waits out the lease the same way, and after
/// it names the move's command and makes nothing.
#[tokio::test]
async fn an_unattended_resume_after_the_release_waits_then_names_the_move() {
    use pdsswarm_core::clock::Clock;
    use pdsswarm_device::provision::move_hostname::resume;
    let _turn = ONE_SWEEP_AT_A_TIME.lock().await;
    let (s, dead, _, ops_before, _) = released_then_cut().await;
    s.fly.kill(&dead);
    let apps = s.fly.apps();
    let out = resume(&s.deployer(), &*s.switch).await.unwrap().unwrap();
    let until = heal_after(&out);
    assert_eq!(s.fly.apps(), apps);
    let now = s.w.clock.now_micros();
    s.w.clock.advance(until - now + support::SEC);
    let out = resume(&s.deployer(), &*s.switch).await.unwrap().unwrap();
    assert!(
        out["needs"]
            .as_str()
            .is_some_and(|c| c.contains("move-hostname")),
        "{out}"
    );
    assert_eq!(s.fly.apps(), apps, "no app made or destroyed unattended");
    assert_eq!(s.w.plc.ops(&s.w.did).len(), ops_before + 1);
}

/// CRIT-3: a runtime that answers again before the lease runs out is no longer waited
/// on: the move finishes onto it.
#[tokio::test]
async fn a_move_whose_runtime_answers_again_finishes_onto_it() {
    let _turn = ONE_SWEEP_AT_A_TIME.lock().await;
    let (s, app, op, ops_before, _) = released_then_cut().await;
    s.fly.cut(&app);
    s.w.clock.advance(11 * support::SEC);
    let out = run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    heal_after(&out);
    s.fly.heal(&app);
    s.w.clock.advance(11 * support::SEC);
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert_eq!(s.deployment().unwrap().app, app);
    assert_eq!(s.fly.apps(), vec![app]);
    let log = s.w.plc.ops(&s.w.did);
    assert_eq!(log.len(), ops_before + 1);
    assert_eq!(log.last().unwrap().cid, op);
    let st = s.w.store.lock().unwrap();
    assert!(st.deploy_journal().unwrap().is_none());
}

// ---------------------------------------------------------------------------
// Review S6: seqs on a hostname the PDS moves away from and back to.
// ---------------------------------------------------------------------------

/// S6 (the reviewer's away-and-back): a cursor 2 h ahead on the first hostname, a move
/// away (a fresh seq space), and a move back: refused, before anything is journalled,
/// naming when it becomes possible; once the clock passes that, the return starts at
/// or above the old mark.
#[tokio::test]
async fn a_return_to_a_hostname_waits_past_its_mark() {
    use pdsswarm_core::clock::Clock;
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    let s = Stack::provisioned().await;
    let now = s.w.clock.now_micros();
    let far = now + 2 * 3600 * 1_000_000;
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_cursor(HOSTNAME, far))
        .unwrap();
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert!(s.w.store.lock().unwrap().cursor().unwrap().unwrap() < far);
    s.w.clock.advance(11 * support::SEC);
    let e = run(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap_err();
    let when = pdsswarm_core::plc::format_rfc3339_millis(far - MAX_FUTURE_SKEW);
    assert!(e.to_string().contains(&when), "{e}");
    {
        let st = s.w.store.lock().unwrap();
        assert!(st.deploy_journal().unwrap().is_none(), "nothing journalled");
        assert!(st.grants_held().unwrap().is_none());
    }
    assert_eq!(s.deployment().unwrap().hostname, NEW);
    // Once the clock has passed it.
    let until = far - MAX_FUTURE_SKEW;
    s.w.clock.advance(until - s.w.clock.now_micros());
    run(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    let dep = s.deployment().unwrap();
    assert_eq!(dep.hostname, HOSTNAME);
    let cursor = s.w.store.lock().unwrap().cursor().unwrap().unwrap();
    assert!(
        cursor >= far,
        "the return starts at {cursor}, below the mark {far}"
    );
}

/// S6: a cursor a little ahead of the clock (within the skew, as honest clock-derived
/// seqs can be) on the first hostname, away and straight back: the return succeeds,
/// and its first seq is not below the old hostname's last.
#[tokio::test]
async fn a_return_with_honest_seqs_never_goes_backwards() {
    use pdsswarm_core::clock::Clock;
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    let s = Stack::provisioned().await;
    let mark = s.w.clock.now_micros() + MAX_FUTURE_SKEW / 2;
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_cursor(HOSTNAME, mark))
        .unwrap();
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    s.w.clock.advance(11 * support::SEC);
    run(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    assert_eq!(s.deployment().unwrap().hostname, HOSTNAME);
    let cursor = s.w.store.lock().unwrap().cursor().unwrap().unwrap();
    assert!(
        cursor >= mark,
        "the return starts at {cursor}, below the mark {mark}"
    );
}

// ---------------------------------------------------------------------------
// Review N5: a stage-4 rebuild cut after the hydrate, before the store took it.
// ---------------------------------------------------------------------------

/// A first move run cut at a store write just after the new runtime was hydrated: the
/// journal is at stage 4, the device still follows the old app, and the new runtime
/// holds a repo (a re-run's hydrate gets 409 AlreadyHydrated). Returns the stack, the
/// old app, the hydrated app, the pending operation and the directory's operation count.
async fn cut_after_the_hydrate() -> (Stack, String, String, pdsswarm_core::Cid, usize) {
    for k in 0..200 {
        let s = Stack::provisioned().await;
        let old = s.deployment().unwrap();
        s.w.store.lock().unwrap().fail_after(k);
        let first = run(&s.deployer(), &*s.switch, NEW).await;
        s.w.store.lock().unwrap().clear_faults();
        assert!(
            first.is_err(),
            "no cut left the rebuild hydrated and unrecorded"
        );
        let Some(dj) = s.w.store.lock().unwrap().deploy_journal().unwrap() else {
            continue;
        };
        let Some(app) = dj.data["app"].as_str().map(str::to_string) else {
            continue;
        };
        let hydrated = s
            .fly
            .runtime(&app)
            .is_some_and(|rt| rt.state.writer.read().repo.is_some());
        if dj.stage == 4 && s.deployment().unwrap().app == old.app && hydrated {
            let op = s.w.store.lock().unwrap().journal().unwrap().unwrap();
            let ops = s.w.plc.ops(&s.w.did).len();
            return (s, old.app, app, op.op.cid().unwrap(), ops);
        }
    }
    unreachable!()
}

/// N5: the re-run sets the hydrated runtime aside (the AlreadyHydrated arm) and
/// finishes the move on a fresh one.
#[tokio::test]
async fn a_rebuild_cut_after_the_hydrate_heals_on_a_rerun() {
    let (s, _, app, op, ops) = cut_after_the_hydrate().await;
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    healed(&s, &app, op, ops, 0).await;
}

/// N5: an abort there drops the hydrated runtime, its key and the move; the old
/// runtime serves again.
#[tokio::test]
async fn a_rebuild_cut_after_the_hydrate_aborts() {
    use pdsswarm_device::provision::move_hostname::abort;
    let (s, old, _, _, ops) = cut_after_the_hydrate().await;
    abort(&s.deployer(), &*s.switch).await.unwrap();
    assert_eq!(s.fly.apps(), vec![old.clone()]);
    assert_eq!(s.tigris.keys().len(), 1);
    assert_eq!(s.deployment().unwrap().app, old);
    let st = s.w.store.lock().unwrap();
    assert!(st.deploy_journal().unwrap().is_none());
    assert!(st.grants_held().unwrap().is_none());
    assert_eq!(s.w.plc.ops(&s.w.did).len(), ops, "nothing sent");
}

/// N5: the re-run sets the hydrated runtime aside but its app cannot be destroyed, and
/// no fresh one starts; an abort then destroys the set-aside app too (the loop over
/// `dead`), and its bucket stays retired for `cleanup`.
#[tokio::test]
async fn an_abort_after_a_set_aside_destroys_the_dead_app() {
    use pdsswarm_device::provision::move_hostname::abort;
    let (s, old, app, _, ops) = cut_after_the_hydrate().await;
    s.fly.fail_next("DELETE /v1/apps/*$", 500);
    no_capacity(&s);
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    let dead = {
        let st = s.w.store.lock().unwrap();
        st.deploy_journal().unwrap().unwrap().data["dead"]
            .as_array()
            .cloned()
            .unwrap()
    };
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0]["app"].as_str(), Some(app.as_str()));
    assert!(dead[0].get("destroyed").is_none(), "{dead:?}");
    assert!(s.fly.apps().contains(&app), "not destroyed at set-aside");
    let bucket = dead[0]["bucket"].as_str().unwrap().to_string();
    s.fly.state.lock().unwrap().capacity.clear();
    abort(&s.deployer(), &*s.switch).await.unwrap();
    assert_eq!(s.fly.apps(), vec![old.clone()], "the dead app destroyed");
    assert_eq!(s.tigris.keys().len(), 1);
    let retired: Vec<String> =
        s.w.store
            .lock()
            .unwrap()
            .retired()
            .unwrap()
            .into_iter()
            .map(|r| r.bucket)
            .collect();
    assert!(retired.contains(&bucket), "{retired:?}");
    assert_eq!(s.w.plc.ops(&s.w.did).len(), ops, "nothing sent");
    s.fly.heal(&old);
    s.w.clock.advance(11 * support::SEC);
    s.daemon().lease_tick().await.unwrap();
    assert!(s.leased().await, "the old runtime is granted again");
}

/// Review N7: a heal does not pin the fresh app to the dead one's region. The dead
/// runtime started in the next region of its geo (its first had no capacity); once
/// capacity is back, the fresh app starts where the provision path picks first (the
/// configured region, here unset: Fly's nearest).
#[tokio::test]
async fn a_heal_starts_where_the_provision_path_would() {
    let s = Stack::provisioned().await;
    assert_eq!(s.deployment().unwrap().region, "iad");
    s.fly.capacity_error("iad");
    let (_, dead, _) = rebuilt_at_stage_4(&s).await;
    assert_eq!(s.deployment().unwrap().region, "ewr");
    s.fly.state.lock().unwrap().capacity.clear();
    s.fly.kill(&dead);
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    let dep = s.deployment().unwrap();
    assert_ne!(dep.app, dead);
    assert_eq!(dep.region, "iad");
}

// ---------------------------------------------------------------------------
// Crash sweeps (verification phase 0, Task 6).
// ---------------------------------------------------------------------------

/// A provisioned stack and the deployment it started on.
struct MRig {
    s: Stack,
    old: pdsswarm_device::store::Deployment,
}

/// Where the move is made to stop, for the sweeps that end in its abort.
#[derive(Clone, Copy)]
enum Stuck {
    No,
    /// The old runtime goes silent after the hold: its release fails.
    Stage2,
    /// No region has capacity for the new Machine.
    Stage3,
    /// Started, then unattended before the rebuild, then the new runtime goes silent.
    Stage4,
}

async fn mrig(stuck: Stuck) -> MRig {
    use pdsswarm_device::provision::move_hostname::resume;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    match stuck {
        Stuck::No => {}
        Stuck::Stage2 => {
            let rt = s.fly.runtime(&old.app).unwrap();
            *s.switch.on_op_ctx.lock().unwrap() = Some(Box::new(move || rt.cut()));
        }
        Stuck::Stage3 => no_capacity(&s),
        Stuck::Stage4 => {
            no_capacity(&s);
            assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
            s.fly.state.lock().unwrap().capacity.clear();
            {
                let mut st = s.w.store.lock().unwrap();
                let mut list = st.device_list().unwrap().unwrap();
                list.body.devices.push(list.body.devices[0].clone());
                st.transaction(|tx| tx.set_device_list(&list)).unwrap();
            }
            resume(&s.deployer(), &*s.switch).await.unwrap().unwrap();
            let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
            assert_eq!(j.stage, 4);
            s.fly.cut(j.data["app"].as_str().unwrap());
        }
    }
    MRig { s, old }
}

fn move_journalled(s: &Stack) -> bool {
    s.w.store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_some()
}

fn moved(s: &Stack) -> bool {
    endpoint(s).as_deref() == Some(format!("https://{NEW}").as_str())
}

async fn move_run(m: &MRig) -> Result<(), String> {
    text(run(&m.s.deployer(), &*m.s.switch, NEW).await)
}

/// The next run: the move again (it continues its journal) unless it finished.
///
/// A run whose fresh runtime fails after a heal (the heal's own run cut off after its
/// hydrate) sets both aside and refuses, naming the command: the next run is that
/// command, and must finish. Each run makes at most one new app.
async fn move_next(m: &MRig) -> Result<(), String> {
    match move_next_once(m).await {
        Err(e) if e.contains("both runtimes were set aside") => move_next_once(m).await,
        r => r,
    }
}

async fn move_next_once(m: &MRig) -> Result<(), String> {
    let made = || {
        m.s.fly
            .calls()
            .iter()
            .filter(|c| c.method == "POST" && c.path == "/v1/apps")
            .count()
    };
    let before = made();
    // The runtime refuses an identity refresh within 10 s of the last.
    m.s.w.clock.advance(11 * support::SEC);
    let r = if !move_journalled(&m.s) && moved(&m.s) {
        Ok(())
    } else {
        move_run(m).await
    };
    assert!(made() - before <= 1, "a run made more than one app");
    r
}

fn move_check(m: &MRig) {
    let s = &m.s;
    at_rest(&s.w.store, &s.w.plc, &s.w.did, &RestView::of_stack(s));
    assert!(moved(s), "the directory names the new hostname");
    let dep = s.deployment().unwrap();
    assert_eq!(dep.hostname, NEW);
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    s.w.clock.advance(11 * support::SEC);
    block(async {
        s.daemon().lease_tick().await.unwrap();
        assert!(s.leased().await, "the new runtime is granted");
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_move() {
    sweep_moving("move", false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (over 15 min here, and it runs a Mac out of ephemeral ports): a large build host"]
async fn sweep_move_double() {
    sweep_moving("move double", true).await;
}

async fn sweep_moving(name: &str, double: bool) {
    let _turn = ONE_SWEEP_AT_A_TIME.lock().await;
    let swept = Sweep::new(name, double)
        .run(
            || mrig(Stuck::No),
            |m: &MRig| m.s.w.store.clone(),
            |m| Box::pin(move_run(m)),
            |m| Box::pin(move_next(m)),
            |m, _| move_check(m),
        )
        .await;
    eprintln!("sweep {name}: {swept:?}");
}

/// The move, and its abort once it stops (not on a cut).
async fn move_or_abort(m: &MRig) -> Result<(), String> {
    match move_run(m).await {
        Err(_) if m.s.w.store.lock().unwrap().faults_pending() => abort_next(m).await,
        other => other,
    }
}

/// The next run of a stuck move (never sent, so always abortable): its abort.
async fn abort_next(m: &MRig) -> Result<(), String> {
    use pdsswarm_device::provision::move_hostname::abort;
    if !move_journalled(&m.s) {
        return Ok(());
    }
    m.s.w.clock.advance(11 * support::SEC);
    abort(&m.s.deployer(), &*m.s.switch)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn aborted_check(m: &MRig) {
    let s = &m.s;
    at_rest(&s.w.store, &s.w.plc, &s.w.did, &RestView::of_stack(s));
    block(aborted_cleanly(s, &m.old));
}

async fn sweep_stuck(name: &str, stuck: Stuck, double: bool) {
    let _turn = ONE_SWEEP_AT_A_TIME.lock().await;
    let swept = Sweep::new(name, double)
        .run(
            || mrig(stuck),
            |m: &MRig| m.s.w.store.clone(),
            |m| Box::pin(move_or_abort(m)),
            |m| Box::pin(abort_next(m)),
            |m, _| aborted_check(m),
        )
        .await;
    eprintln!("sweep {name}: {swept:?}");
}

/// The move cut at a store write, its new runtime then dead (CRIT-3, D1): from the
/// switch until the move records stage 5 (the send, and the release after it), the
/// runtime the journal names is killed.
async fn move_then_new_dies(m: &MRig) -> Result<(), String> {
    let r = move_run(m).await;
    let fired = !m.s.w.store.lock().unwrap().faults_pending();
    let j = m.s.w.store.lock().unwrap().deploy_journal().unwrap();
    if let Some(j) = j.filter(|j| fired && j.stage == 5) {
        if let Some(app) = j.data["app"].as_str() {
            m.s.fly.kill(app);
        }
    }
    r
}

/// The next runs of a move whose runtime died: each waits out any lease the dead one
/// could hold when the journal says to (`heal_after`), then runs again, until it
/// finishes.
async fn move_heal_next(m: &MRig) -> Result<(), String> {
    use pdsswarm_core::clock::Clock;
    let mut last = Ok(());
    for _ in 0..6 {
        last = move_next(m).await;
        let j = m.s.w.store.lock().unwrap().deploy_journal().unwrap();
        let Some(j) = j else { break };
        if let Some(until) = j.data["heal_after"].as_u64() {
            HEAL_WAITS.fetch_add(1, Ordering::SeqCst);
            // Nothing was set aside while it waits (I7 checks the destroys).
            let now = m.s.w.clock.now_micros();
            m.s.w
                .clock
                .advance(until.saturating_sub(now) + support::SEC);
        }
    }
    last
}

/// CRIT-3 (D1): the move cut at each store write, then its new runtime dead. No runtime
/// that may hold an unexpired lease is set aside (I7), and the runs after heal it.
#[tokio::test(flavor = "multi_thread")]
async fn sweep_move_new_dies_after_the_cut() {
    let _turn = ONE_SWEEP_AT_A_TIME.lock().await;
    let name = "move new_dies";
    let swept = Sweep::new(name, false)
        .run(
            || mrig(Stuck::No),
            |m: &MRig| m.s.w.store.clone(),
            |m| Box::pin(move_then_new_dies(m)),
            |m| Box::pin(move_heal_next(m)),
            |m, _| move_check(m),
        )
        .await;
    eprintln!("sweep {name}: {swept:?}");
    assert!(
        HEAL_WAITS.load(Ordering::SeqCst) > 0,
        "no cut left a leased runtime to wait out"
    );
}

/// Runs of `sweep_move_new_dies_after_the_cut` that waited out a dead runtime's lease.
static HEAL_WAITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[tokio::test(flavor = "multi_thread")]
async fn sweep_move_old_silent_at_stage_2() {
    sweep_stuck("move old_silent stage 2", Stuck::Stage2, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (part of the device suite's growth; every mutant runs it): a large build host"]
async fn sweep_move_old_silent_at_stage_2_double() {
    sweep_stuck("move old_silent stage 2 double", Stuck::Stage2, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_move_stuck_at_stage_3() {
    sweep_stuck("move stuck stage 3", Stuck::Stage3, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (part of the device suite's growth; every mutant runs it): a large build host"]
async fn sweep_move_stuck_at_stage_3_double() {
    sweep_stuck("move stuck stage 3 double", Stuck::Stage3, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_move_new_silent_at_stage_4() {
    sweep_stuck("move new_silent stage 4", Stuck::Stage4, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (part of the device suite's growth; every mutant runs it): a large build host"]
async fn sweep_move_new_silent_at_stage_4_double() {
    sweep_stuck("move new_silent stage 4 double", Stuck::Stage4, true).await;
}

/// A4-R6 in a move: a run that took the grants back to set a dead leased runtime aside,
/// cut off before it did, leaves its hold. The runtime answers again, and may hold
/// commits the replica has not followed, so its head is no test (here it serves none):
/// the next run lifts the hold and finishes onto it, setting nothing aside.
#[tokio::test]
async fn a_move_cut_after_it_held_the_grants_again_finishes_when_the_runtime_answers() {
    use pdsswarm_core::clock::Clock;
    let _turn = ONE_SWEEP_AT_A_TIME.lock().await;
    let (s, app, _, _, _) = released_then_cut().await;
    s.fly.cut(&app);
    s.w.clock.advance(11 * support::SEC);
    let out = run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    let until = heal_after(&out);
    let now = s.w.clock.now_micros();
    s.w.clock.advance(until - now + support::SEC);
    let mut found = false;
    for k in 0..30 {
        s.w.store.lock().unwrap().fail_after(k);
        let out = run(&s.deployer(), &*s.switch, NEW).await;
        s.w.store.lock().unwrap().clear_faults();
        let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
        let held = s.w.store.lock().unwrap().grants_held().unwrap().is_some();
        if j.data["granted"] == true && held && j.data["app"] == app.as_str() {
            assert!(out.is_err(), "{out:?}");
            found = true;
            break;
        }
        assert!(out.is_err(), "set aside with no cut between: {out:?}");
    }
    assert!(found, "no cut between the hold and the set-aside");
    s.fly.heal(&app);
    s.fly
        .runtime(&app)
        .unwrap()
        .fail_next("/xrpc/com.atproto.sync.getLatestCommit", 1000);
    s.w.clock.advance(11 * support::SEC);
    run(&s.deployer(), &*s.switch, NEW)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(s.deployment().unwrap().app, app);
    assert_eq!(s.fly.apps(), vec![app]);
    let st = s.w.store.lock().unwrap();
    assert!(st.deploy_journal().unwrap().is_none());
    assert!(st.grants_held().unwrap().is_none());
}

/// A6-R2-4: the move's stage 5, meeting a pending identity operation that is not its
/// endpoint operation, names that operation in words and the command that owns it.
#[tokio::test]
async fn stage_five_names_the_command_that_owns_a_pending_operation() {
    use pdsswarm_device::store::IdentityKind;
    let s = Stack::provisioned().await;
    // Stopped at its switch with the endpoint operation signed.
    s.switch.fail.store(1, Ordering::SeqCst);
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            let mut j = tx.journal()?.unwrap();
            assert_eq!(j.kind, IdentityKind::Endpoint);
            j.kind = IdentityKind::Join;
            tx.set_journal(&j)
        })
        .unwrap();
    let e = run(&s.deployer(), &*s.switch, NEW)
        .await
        .unwrap_err()
        .to_string();
    let dj = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!(dj.stage, 5, "{e}");
    assert!(e.contains("a join"), "{e}");
    assert!(e.contains("`pdsswarm join`"), "{e}");
    assert!(!e.contains("Join"), "{e}");
    // Past stage 5 the move cannot be aborted, so the refusal must not offer it.
    use pdsswarm_device::provision::move_hostname::{abort, ABORT_COMMAND};
    assert!(!e.contains(ABORT_COMMAND), "{e}");
    assert!(abort(&s.deployer(), &*s.switch).await.is_err());
}

/// B1-R1. A move starts its new runtime where the old one ran; a region closed since
/// falls back to the nearest open region of its geo, settled before anything is made.
#[tokio::test]
async fn a_move_leaves_a_region_closed_since_for_its_geos_nearest() {
    let s = Stack::provisioned().await;
    assert_eq!(s.deployment().unwrap().region, "iad");
    s.fly.state.lock().unwrap().deprecated.insert("iad".into());
    run(&s.deployer(), &*s.switch, NEW).await.unwrap();
    assert_eq!(s.deployment().unwrap().region, "ewr");
}

/// B1-R1-1. A move whose new runtime dies and is set aside starts the fresh one in the
/// region it settled, not the deployer's: here the configured region has closed
/// since, and the settled one is its geo's nearest open region.
#[tokio::test]
async fn a_healed_move_keeps_its_settled_region() {
    let s = Stack::provisioned().await;
    assert_eq!(s.deployment().unwrap().region, "iad");
    s.fly.state.lock().unwrap().deprecated.insert("iad".into());
    let (floor, dead, op) = rebuilt_at_stage_4(&s).await;
    let ops_before = s.w.plc.ops(&s.w.did).len();
    let rt = s.fly.runtime(&dead).unwrap();
    *s.switch.on_op_ctx.lock().unwrap() = Some(Box::new(move || rt.cut()));
    let mut d = s.deployer();
    d.region = Some("iad".into());
    run(&d, &*s.switch, NEW).await.unwrap();
    healed(&s, &dead, op, ops_before, floor).await;
    assert_eq!(s.deployment().unwrap().region, "ewr");
}

/// B1-R1-2. `move-hostname --region` starts the new Machine there; a closed one is
/// refused before anything is journalled or made.
#[tokio::test]
async fn a_move_starts_its_machine_in_the_region_asked_for() {
    use pdsswarm_device::provision::move_hostname::run_in;
    let s = Stack::provisioned().await;
    let apps = s.fly.apps();
    s.fly.state.lock().unwrap().deprecated.insert("ord".into());
    let e = run_in(&s.deployer(), &*s.switch, NEW, Some("ord"))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("ord is deprecated"), "{e}");
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
    assert_eq!(s.fly.apps(), apps);
    run_in(&s.deployer(), &*s.switch, NEW, Some("lhr"))
        .await
        .unwrap();
    let dep = s.deployment().unwrap();
    assert_eq!((dep.hostname.as_str(), dep.region.as_str()), (NEW, "lhr"));
}

// ---------------------------------------------------------------------------
// Mutant survivors (B1 round 7): the abort's destroy of the move's new app.
// ---------------------------------------------------------------------------

/// The new app named by a move stranded at stage 2.
async fn stranded_new_app(s: &Stack) -> String {
    stranded_at_stage_2(s).await;
    let st = s.w.store.lock().unwrap();
    let j = st.deploy_journal().unwrap().unwrap();
    j.data["app"].as_str().unwrap().to_string()
}

/// An abort whose destroy of the move's new app fails warns and records the app as
/// unmanaged.
#[tokio::test]
async fn an_abort_that_cannot_destroy_the_new_app_records_it() {
    use pdsswarm_device::provision::move_hostname::abort;
    let s = Stack::provisioned().await;
    let app = stranded_new_app(&s).await;
    s.fly.fail_next(&format!("DELETE /v1/apps/{app}$"), 500);
    let out = abort(&s.deployer(), &*s.switch).await.unwrap();
    assert!(out["warnings"].to_string().contains(&app), "{out}");
    let unmanaged = s.w.store.lock().unwrap().unmanaged().unwrap();
    assert_eq!(
        unmanaged.iter().map(|u| u.app.as_str()).collect::<Vec<_>>(),
        vec![app.as_str()],
        "{out}"
    );
}

/// The new app gone while the abort destroys it (Fly answers 404 to the Machines
/// list): it is gone, not left behind.
#[tokio::test]
async fn an_abort_whose_new_app_vanishes_mid_destroy_records_nothing() {
    use pdsswarm_device::provision::move_hostname::abort;
    let s = Stack::provisioned().await;
    let app = stranded_new_app(&s).await;
    s.fly
        .fail_next(&format!("GET /v1/apps/{app}/machines"), 404);
    let out = abort(&s.deployer(), &*s.switch).await.unwrap();
    assert!(!out["warnings"].to_string().contains(&app), "{out}");
    assert!(s.w.store.lock().unwrap().unmanaged().unwrap().is_empty());
}

/// B1-R4-2. A move cut before its new app, whose settled region has closed since,
/// names its own command with `--region`.
#[tokio::test]
async fn a_moves_closed_region_names_move_hostname() {
    let s = Stack::provisioned().await;
    for _ in 0..5 {
        s.fly.fail_next("POST /v1/apps$", 500);
    }
    assert!(run(&s.deployer(), &*s.switch, NEW).await.is_err());
    {
        let mut st = s.fly.state.lock().unwrap();
        st.fail_next.clear();
        st.deprecated.insert("iad".into());
    }
    let e = run(&s.deployer(), &*s.switch, NEW)
        .await
        .unwrap_err()
        .to_string();
    let want = format!("pdsswarm move-hostname {NEW} --region");
    assert!(e.contains(&want), "{e}");
}

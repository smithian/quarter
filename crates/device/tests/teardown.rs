//! `pdsswarm teardown` (spec § Tearing down a deployment), against the mock providers:
//! the hostname typed back after a summary, the replica checked before the bucket goes,
//! the deployment record removed, journalled and resumable.

mod support;

use std::sync::Arc;

use pdsswarm_device::commands;
use pdsswarm_device::provision::auto::{Auto, InstantAwake, Outcome};
use pdsswarm_device::provision::steps::DeployError;
use pdsswarm_device::provision::teardown::{self, teardown};
use pdsswarm_device::provision::ProviderConfig;
use pdsswarm_device::store::DeployKind;
use pdsswarm_device::tty::ScriptedTty;
use serde_json::{json, Value};
use support::deploy::*;
use support::invariants::{at_rest, grants_next_tick, RestView};
use support::sweep::{block, Sweep};
use support::SEC;

/// Nothing of the deployment is left: no app, bucket, key or record for the hostname,
/// no deployment record, no journal, no hold.
fn nothing_left(s: &Stack) {
    assert!(s.fly.apps().is_empty(), "{:?}", s.fly.apps());
    assert!(s.tigris.buckets().is_empty(), "{:?}", s.tigris.buckets());
    assert!(s.tigris.keys().is_empty(), "{:?}", s.tigris.keys());
    let left: Vec<_> = s
        .cloud
        .records
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.name.ends_with(HOSTNAME))
        .map(|r| format!("{} {}", r.kind, r.name))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    let st = s.w.store.lock().unwrap();
    assert!(st.current_deployment().unwrap().is_none());
    assert!(st.deploy_journal().unwrap().is_none());
    assert!(st.grants_held().unwrap().is_none());
}

/// The summary names what goes and warns that a live DID will point at a hostname with
/// no server; the teardown then destroys all of it.
#[tokio::test]
async fn full_teardown_leaves_nothing_behind() {
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    let records_before = s.cloud.records.lock().unwrap().len();
    assert!(records_before > 0);
    let d = s.deployer();
    let sum = teardown::summary(&d).await.unwrap();
    assert_eq!(sum["hostname"], json!(HOSTNAME), "{sum}");
    assert_eq!(sum["apps"], json!([dep.app]), "{sum}");
    assert_eq!(sum["bucket"], json!(dep.bucket), "{sum}");
    assert_eq!(sum["tombstoned"], json!(false), "{sum}");
    let warning = sum["warning"].as_str().unwrap();
    assert!(warning.contains("no server"), "{warning}");
    assert!(warning.contains(HOSTNAME), "{warning}");
    // The summary changed nothing.
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);

    let out = teardown(&d, &*s.switch, HOSTNAME).await.unwrap();
    assert_eq!(out["destroyed"]["apps"], json!([dep.app]), "{out}");
    nothing_left(&s);
}

/// Cut off after each destroying call: the next run (the command again, or the daemon's
/// resume) finishes the job.
#[tokio::test]
async fn resume_after_a_cut_off_finishes() {
    for (i, point) in [
        "tigris:DeleteAccessKey",
        "fly:DELETE /v1/apps/*$",
        "tigris:DELETE /pds-",
    ]
    .into_iter()
    .enumerate()
    {
        let s = Stack::provisioned().await;
        match point.split_once(':') {
            Some(("fly", p)) => s.fly.crash_after(p),
            Some(("tigris", p)) => s.tigris.crash_after(p),
            _ => unreachable!(),
        }
        let d = s.deployer();
        let first = teardown(&d, &*s.switch, HOSTNAME).await;
        assert!(first.is_err(), "{point}: the crash fails the run");
        let j = s.w.store.lock().unwrap().deploy_journal().unwrap();
        assert_eq!(j.map(|j| j.kind), Some(DeployKind::Teardown), "{point}");
        // The record went first: nothing for automatic failover to act on meanwhile.
        assert!(s.deployment().is_none(), "{point}");
        if i % 2 == 0 {
            teardown::resume(&d, &*s.switch)
                .await
                .unwrap_or_else(|e| panic!("{point}: {e}"))
                .unwrap();
        } else {
            // The command again: the summary says it resumes, and the same hostname
            // continues it.
            let sum = teardown::summary(&d).await.unwrap();
            assert_eq!(sum["resume"], json!(true), "{sum}");
            teardown(&d, &*s.switch, HOSTNAME)
                .await
                .unwrap_or_else(|e| panic!("{point}: {e}"));
        }
        nothing_left(&s);
        assert!(s.w.store.lock().unwrap().unmanaged().unwrap().is_empty());
    }
}

/// A replica that does not hold the runtime's head (halted), or a runtime it cannot
/// check, refuses: nothing is destroyed, and the runtime is granted again.
#[tokio::test]
async fn unsynced_replica_refuses() {
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_halt("a test fork"))
        .unwrap();
    let d = s.deployer();
    let e = teardown(&d, &*s.switch, HOSTNAME).await.unwrap_err();
    assert!(matches!(e, DeployError::Refused(_)), "{e}");
    assert!(e.to_string().contains("nothing destroyed"), "{e}");
    assert!(e.to_string().contains("Halted"), "{e}");
    untouched(&s, &dep);

    // Unreachable: the replica cannot be shown to hold everything.
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.clear_halt())
        .unwrap();
    s.fly.cut(&dep.app);
    let e = teardown(&d, &*s.switch, HOSTNAME).await.unwrap_err();
    assert!(e.to_string().contains("nothing destroyed"), "{e}");
    untouched(&s, &dep);
}

fn untouched(s: &Stack, dep: &pdsswarm_device::store::Deployment) {
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    assert_eq!(s.tigris.buckets(), vec![dep.bucket.clone()]);
    assert_eq!(s.tigris.keys().len(), 1);
    assert_eq!(s.deployment().as_ref(), Some(dep));
    let st = s.w.store.lock().unwrap();
    assert!(st.deploy_journal().unwrap().is_none());
    assert!(st.grants_held().unwrap().is_none(), "granted again");
}

/// A hostname typed wrong refuses before anything is journalled or destroyed, in the
/// daemon and on the CLI.
#[tokio::test]
async fn wrong_typed_hostname_refuses() {
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    let d = s.deployer();
    for typed in ["", "pds.example.org", "other.example.com"] {
        let e = teardown(&d, &*s.switch, typed).await.unwrap_err();
        assert!(e.to_string().contains("nothing destroyed"), "{e}");
        untouched(&s, &dep);
    }
    // The CLI: the summary is shown, and a wrong hostname never reaches the daemon.
    let tty = ScriptedTty::new(["nope.example.com".to_string()]);
    let calls = std::sync::Mutex::new(Vec::<Value>::new());
    let e = commands::teardown(&tty, |_c: String, a: Value| {
        calls.lock().unwrap().push(a.clone());
        let d = d.clone();
        async move {
            assert!(a.get("typed").is_none(), "only the summary is asked for");
            teardown::summary(&d)
                .await
                .map(|s| json!({"needs_hostname": s}))
                .map_err(|e| e.to_string())
        }
    })
    .await
    .unwrap_err();
    assert!(e.contains("nothing was destroyed"), "{e}");
    assert_eq!(calls.lock().unwrap().len(), 1);
    let shown = tty.shown().join("\n");
    assert!(shown.contains(&dep.app), "{shown}");
    assert!(shown.contains(&dep.bucket), "{shown}");
    assert!(shown.contains("no server"), "{shown}");
    assert!(
        shown.contains("pdsswarm provision"),
        "the way back: {shown}"
    );
    untouched(&s, &dep);
}

/// Afterwards automatic failover and the drill have nothing to act on.
#[tokio::test]
async fn no_automatic_failover_afterwards() {
    let s = Stack::provisioned().await;
    let auto = Auto::new(
        s.deployer(),
        ProviderConfig {
            fly_org: "personal".into(),
            region: None,
            zone: ZONE.into(),
            relays: None,
            auto_failover_after_secs: 1,
            drill_every_days: 1,
        },
        Arc::new(InstantAwake::default()),
    );
    teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    for _ in 0..3 {
        s.w.clock.advance(3600 * SEC);
        match auto.check(&*s.switch, None).await {
            Outcome::Blocked(why) => assert!(why.contains("no provisioned runtime"), "{why}"),
            o => panic!("{o:?}"),
        }
    }
    assert!(auto.maybe_drill().await.is_none());
    nothing_left(&s);
}

/// A hold another operation placed stays in force (R1): teardown refuses at stage 0,
/// replaces nothing, lifts nothing, destroys nothing. Both an operation's hold (here
/// with an overridden recovery's reason, as the review reproduced) and an override's.
#[tokio::test]
async fn teardown_leaves_a_foreign_hold_in_force() {
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    let d = s.deployer();
    let why = "recovery overridden by did:key:zX";
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_grants_held(why))
        .unwrap();
    let e = teardown(&d, &*s.switch, HOSTNAME).await.unwrap_err();
    assert!(e.to_string().contains(why), "{e}");
    assert_eq!(
        s.w.store.lock().unwrap().grants_held().unwrap().as_deref(),
        Some(why),
        "still held, for the same reason"
    );
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    assert_eq!(s.deployment(), Some(dep.clone()));
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());

    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            tx.clear_grants_held()?;
            tx.set_override_hold(why)
        })
        .unwrap();
    let e = teardown(&d, &*s.switch, HOSTNAME).await.unwrap_err();
    assert!(e.to_string().contains(why), "{e}");
    assert_eq!(
        s.w.store.lock().unwrap().grants_held().unwrap().as_deref(),
        Some(why)
    );
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
}

/// The sovereignty gate (T1): a blob the runtime stores that the replica cannot hold
/// (its bytes do not match its CID, so the store refuses them) refuses the teardown,
/// and nothing is destroyed.
#[tokio::test]
async fn a_blob_missing_from_the_replica_refuses() {
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    let rt = s.fly.runtime(&dep.app).unwrap();
    let cid = pdsswarm_core::dagcbor::cid_for_raw(b"the real bytes");
    rt.bucket
        .put_blob(&cid, b"other bytes".to_vec(), "image/png")
        .await
        .unwrap();
    let e = teardown(&s.deployer(), &*s.switch, HOSTNAME)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("nothing destroyed"), "{e}");
    assert!(e.to_string().contains("blobs"), "{e}");
    assert!(!s
        .w
        .store
        .lock()
        .unwrap()
        .blob_cids()
        .unwrap()
        .contains(&cid));
    untouched(&s, &dep);
}

/// The account state is pulled fresh (T2): one the runtime cannot give refuses.
#[tokio::test]
async fn account_state_that_cannot_be_pulled_refuses() {
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    let rt = s.fly.runtime(&dep.app).unwrap();
    rt.bucket
        .put_bytes("account/state.json", b"not json".to_vec())
        .await
        .unwrap();
    let e = teardown(&s.deployer(), &*s.switch, HOSTNAME)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("account state"), "{e}");
    untouched(&s, &dep);
}

/// The account state the teardown pulls is the runtime's latest.
#[tokio::test]
async fn account_state_is_pulled_before_the_bucket_goes() {
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    let rt = s.fly.runtime(&dep.app).unwrap();
    let mut st = rt.bucket.get_account_state().await.unwrap();
    st.settings.insert("pulled".into(), json!("fresh"));
    rt.bucket.put_account_state(&st).await.unwrap();
    teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    let a = s.w.store.lock().unwrap().account_state().unwrap().unwrap();
    assert_eq!(a["settings"]["pulled"], json!("fresh"), "{a}");
}

/// An app this Fly account does not see is recorded as unmanaged with a warning and
/// not reported destroyed (T3, S14 as in a failover); its key is left too.
#[tokio::test]
async fn an_app_the_token_cannot_see_is_left_unmanaged() {
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    let mut d = s.deployer();
    d.p.compute = Arc::new(
        pdsswarm_device::provision::fly::Fly::new(
            &s.fly.url,
            &format!("{}/graphql", s.fly.url),
            &s.fly.url,
            "another-org",
            zeroize::Zeroizing::new(support::cloud::FLY_TOKEN.into()),
        )
        .unwrap()
        .with_poll(std::time::Duration::from_millis(10)),
    );
    let out = teardown(&d, &*s.switch, HOSTNAME).await.unwrap();
    assert_eq!(out["destroyed"]["apps"], json!([]), "{out}");
    assert!(out["warnings"].to_string().contains(&dep.app), "{out}");
    let unmanaged = s.w.store.lock().unwrap().unmanaged().unwrap();
    assert_eq!(unmanaged.len(), 1);
    assert_eq!(unmanaged[0].app, dep.app);
    assert_eq!(s.fly.apps(), vec![dep.app.clone()], "not touched");
    assert_eq!(s.tigris.keys().len(), 1, "its key is left to the user");
    // So is its bucket (MED-11): the app may still be serving from it.
    assert_eq!(s.tigris.buckets(), vec![dep.bucket.clone()]);
    assert_eq!(out["destroyed"]["bucket"], json!(null), "{out}");
    assert!(out["warnings"].to_string().contains(&dep.bucket), "{out}");
    assert!(s.deployment().is_none());
}

/// Cut off after the runtime released, before stage 0 was journalled done (T4): the
/// runtime answers NotHolder, and the resume reads its head and goes on.
#[tokio::test]
async fn resume_after_the_release_goes_on() {
    use pdsswarm_device::daemon::Following;
    use pdsswarm_device::lease_driver::RotationRelease;
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    let d = s.deployer();
    // What stage 0 did before the cut: the journal, the hold, the release.
    let j = pdsswarm_device::store::DeployJournal {
        kind: DeployKind::Teardown,
        stage: 0,
        data: json!({
            "hostname": dep.hostname, "app": dep.app, "bucket": dep.bucket,
            "key_id": dep.key_id, "policy_arn": dep.policy_arn, "base_url": dep.base_url,
            "app_ours": true, "previous_app_ours": false, "tombstoned": false,
        }),
        waiting: false,
    };
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&j))
        .unwrap();
    let driver = s.switch.driver().await;
    driver.hold_grants(teardown::HOLD_REASON).await.unwrap();
    assert!(matches!(
        driver.release_for_rotation().await.unwrap(),
        RotationRelease::Released(_)
    ));
    teardown::resume(&d, &*s.switch).await.unwrap().unwrap();
    nothing_left(&s);
}

/// Cut off in the DNS step: the next run finishes it.
#[tokio::test]
async fn resume_after_a_cut_off_in_the_dns_step() {
    let s = Stack::provisioned().await;
    s.cf.fail_next("DELETE", 500, false);
    let d = s.deployer();
    assert!(teardown(&d, &*s.switch, HOSTNAME).await.is_err());
    let j = s.w.store.lock().unwrap().deploy_journal().unwrap().unwrap();
    assert_eq!((j.kind, j.stage), (DeployKind::Teardown, 5));
    teardown::resume(&d, &*s.switch).await.unwrap().unwrap();
    nothing_left(&s);
}

/// The summary names the previous app's key too (T5).
#[tokio::test]
async fn summary_names_the_previous_apps_key() {
    let s = Stack::provisioned().await;
    let mut dep = s.deployment().unwrap();
    dep.previous = Some(pdsswarm_device::store::PreviousApp {
        app: "pds-previous".into(),
        key_id: Some("tid_previous".into()),
        policy_arn: Some("arn:previous".into()),
    });
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deployment(&dep))
        .unwrap();
    let d = s.deployer();
    let sum = teardown::summary(&d).await.unwrap();
    assert_eq!(sum["apps"], json!([dep.app, "pds-previous"]), "{sum}");
    assert_eq!(sum["keys"], json!([dep.key_id, "tid_previous"]), "{sum}");
    let tty = ScriptedTty::new(["no".to_string()]);
    let _ = commands::teardown(&tty, |_c: String, _a: Value| {
        let d = d.clone();
        async move {
            teardown::summary(&d)
                .await
                .map(|s| json!({"needs_hostname": s}))
                .map_err(|e| e.to_string())
        }
    })
    .await;
    let shown = tty.shown().join("\n");
    assert!(shown.contains("tid_previous"), "{shown}");
    assert!(shown.contains(&dep.key_id), "{shown}");
}

/// After a teardown the daemon stops following the destroyed runtime and its periodic
/// runtime work idles (MED-11), and a daemon started again on the same store does not
/// follow it either. A provision afterwards follows the new runtime.
#[tokio::test]
async fn the_daemon_idles_after_a_teardown() {
    use pdsswarm_device::daemon::{Daemon, Intervals};
    use pdsswarm_device::provision::provision::provision;
    let s = Stack::provisioned().await;
    let daemon = s.daemon();
    until_following(&daemon).await;
    assert!(!daemon.idle());
    let d = s.deployer();
    teardown(&d, &*s.switch, HOSTNAME).await.unwrap();
    assert!(daemon.idle());
    assert!(!daemon.following().await);

    let again = Daemon::new(
        s.w.vault.clone(),
        s.w.store.clone(),
        s.w.clock.clone(),
        &s.switch.w_dir,
        s.switch.base.clone(),
        Intervals::default(),
    )
    .unwrap();
    let tasks = again.start();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(again.idle());
    assert!(
        !again.following().await,
        "a restarted daemon follows nothing"
    );
    again.shutdown();
    for t in tasks {
        let _ = t.await;
    }

    provision(&d, &*s.switch, HOSTNAME, None).await.unwrap();
    assert!(!daemon.idle());
    until_following(&daemon).await;
}

/// An app the token can see but not destroy keeps its bucket, and is reported as
/// neither destroyed nor emptied of its storage (A3-R6).
#[tokio::test]
async fn an_app_that_cannot_be_destroyed_keeps_its_bucket() {
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    s.fly
        .fail_next(&format!("DELETE /v1/apps/{}$", dep.app), 403);
    let out = teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    let unmanaged = s.w.store.lock().unwrap().unmanaged().unwrap();
    assert!(unmanaged.iter().any(|u| u.app == dep.app), "{unmanaged:?}");
    assert_eq!(s.tigris.buckets(), vec![dep.bucket.clone()]);
    assert_eq!(out["destroyed"]["bucket"], json!(null), "{out}");
    assert_eq!(out["destroyed"]["apps"], json!([]), "{out}");
}

/// An app kept on one run and destroyed on the resumed run is not kept: its bucket
/// goes and the report names both (A3-R12).
#[tokio::test]
async fn an_app_kept_then_destroyed_on_resume_loses_its_bucket() {
    let s = Stack::provisioned().await;
    let mut dep = s.deployment().unwrap();
    s.providers()
        .compute
        .create_app("pds-previous")
        .await
        .unwrap();
    dep.previous = Some(pdsswarm_device::store::PreviousApp {
        app: "pds-previous".into(),
        key_id: None,
        policy_arn: None,
    });
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deployment(&dep))
        .unwrap();
    s.fly
        .fail_next(&format!("DELETE /v1/apps/{}$", dep.app), 403);
    s.fly.fail_next("DELETE /v1/apps/pds-previous$", 500);
    teardown(&s.deployer(), &*s.switch, HOSTNAME)
        .await
        .unwrap_err();
    let out = teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    assert!(s.fly.apps().is_empty(), "{:?}", s.fly.apps());
    assert!(s.tigris.buckets().is_empty(), "{:?}", s.tigris.buckets());
    assert_eq!(out["destroyed"]["bucket"], json!(dep.bucket), "{out}");
    assert_eq!(
        out["destroyed"]["apps"],
        json!([dep.app, "pds-previous"]),
        "{out}"
    );
}

/// A teardown leaves no deployment's hold on the follower: a manual rebuild on the
/// same daemon follows its runtime again, and a resync is not refused (A3-R1).
#[tokio::test]
async fn a_rebuild_after_a_teardown_follows_again() {
    use pdsswarm_device::ipc::Handler;
    let s = Stack::provisioned().await;
    let daemon = s.daemon();
    until_following(&daemon).await;
    teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    assert!(daemon.idle());
    assert!(!daemon.following().await);

    let rt = s.w.runtime().await;
    daemon
        .handle(
            "rebuild".into(),
            json!({"runtime": rt.url, "hostname": rt.hostname}),
        )
        .await
        .unwrap();
    assert!(!daemon.idle());
    until_following(&daemon).await;
    // The runtime holds nothing newer, so the resync itself refuses, but not because a
    // deployment were under way.
    let r = daemon
        .handle("resync".into(), json!({"accept_runtime": true}))
        .await;
    if let Err(e) = r {
        assert!(!e.contains("under way"), "{e}");
    }
}

/// Wait (up to 5 s) until `d` follows its runtime.
async fn until_following(d: &pdsswarm_device::daemon::Daemon) {
    for _ in 0..500 {
        if d.following().await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("never held");
}

/// After a checked teardown on a live DID, `provision` builds from the replica: leased
/// at once under the recorded release, nothing lost (spec § Tearing down a
/// deployment). `failover --from-device` works too.
#[tokio::test]
async fn provision_after_teardown_loses_nothing() {
    use pdsswarm_device::provision::provision::provision;
    let s = Stack::provisioned().await;
    let access = s.session().await;
    assert_eq!(s.post_with(&access, "before").await.0, 200);
    let d = s.deployer();
    teardown(&d, &*s.switch, HOSTNAME).await.unwrap();
    assert_eq!(
        s.w.store
            .lock()
            .unwrap()
            .torn_down()
            .unwrap()
            .map(|t| t.hostname),
        Some(HOSTNAME.to_string())
    );
    assert!(
        s.w.store.lock().unwrap().issuer_state().unwrap().is_some(),
        "kept"
    );
    provision(&d, &*s.switch, HOSTNAME, None).await.unwrap();
    let dep = s.deployment().unwrap();
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    // The first tick grants, with no wait for the old lease: the release is recorded.
    s.daemon().lease_tick().await.unwrap();
    assert!(s.leased().await, "leased at once");
    assert!(s.has_post("before").await, "nothing lost");
    assert!(s.w.store.lock().unwrap().torn_down().unwrap().is_none());
}

/// Survey item 5: after a teardown, a provision for a different hostname is refused
/// (decided: refused, not rerouted). The DID still names the old hostname; the
/// message says to provision that one, and that `move-hostname` changes it later.
/// Nothing is journalled or created, and the same hostname still provisions.
#[tokio::test]
async fn survey_5_provision_of_another_hostname_after_teardown_refused() {
    use pdsswarm_device::provision::provision::provision;
    let s = Stack::provisioned().await;
    let d = s.deployer();
    teardown(&d, &*s.switch, HOSTNAME).await.unwrap();
    let e = provision(&d, &*s.switch, "pds2.example.com", None)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains(&format!("pdsswarm provision --hostname {HOSTNAME}")),
        "{e}"
    );
    assert!(e.contains("pdsswarm move-hostname"), "{e}");
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
    assert!(s.fly.apps().is_empty());
    provision(&d, &*s.switch, HOSTNAME, None).await.unwrap();
}

#[tokio::test]
async fn failover_from_device_after_teardown() {
    use pdsswarm_device::provision::failover::{self, FailoverOpts};
    let s = Stack::provisioned().await;
    let access = s.session().await;
    assert_eq!(s.post_with(&access, "before").await.0, 200);
    let d = s.deployer();
    teardown(&d, &*s.switch, HOSTNAME).await.unwrap();
    let opts = FailoverOpts {
        fast: false,
        from_device: true,
        region: None,
        auto: false,
    };
    let mut out = failover::run(&d, &*s.switch, opts).await.unwrap();
    for _ in 0..5 {
        if out["done"] == json!(true) {
            break;
        }
        s.w.clock.advance(3600 * SEC);
        out = failover::resume(&d, &*s.switch).await.unwrap().unwrap();
    }
    assert_eq!(out["done"], json!(true), "{out}");
    assert!(s.leased().await);
    assert!(s.has_post("before").await, "nothing lost");
}

/// Cut off at each store write of a teardown (stage 0's hold and release among them):
/// the next run, a resume or a new teardown, finishes with nothing left (T4).
#[tokio::test]
async fn cut_off_at_every_store_write_finishes() {
    let swept = Sweep::new("teardown", false)
        .run(
            Stack::provisioned,
            |s: &Stack| s.w.store.clone(),
            |s| Box::pin(run_teardown(s)),
            |s| Box::pin(resume_teardown(s)),
            |s, _| {
                nothing_left(s);
                at_rest(&s.w.store, &s.w.plc, &s.w.did, &RestView::of_stack(s));
            },
        )
        .await;
    assert_eq!(swept.points, 27);
}

async fn run_teardown(s: &Stack) -> Result<(), String> {
    teardown(&s.deployer(), &*s.switch, HOSTNAME)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// The next run: the daemon's resume if a journal is left, else the command again.
async fn resume_teardown(s: &Stack) -> Result<(), String> {
    let journal =
        s.w.store
            .lock()
            .unwrap()
            .deploy_journal()
            .unwrap()
            .is_some();
    if !journal {
        return run_teardown(s).await;
    }
    match teardown::resume(&s.deployer(), &*s.switch).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err("nothing resumed".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// A runtime attached by hand after a teardown (`pdsswarm rebuild`) ends the marker
/// (final re-check M1): `provision` then refuses with the ordinary message, so it never
/// builds a second runtime beside one this device follows and leases.
#[tokio::test]
async fn a_manual_rebuild_after_teardown_ends_the_way_back() {
    use pdsswarm_device::ipc::Handler;
    let s = Stack::provisioned().await;
    let d = s.deployer();
    teardown(&d, &*s.switch, HOSTNAME).await.unwrap();
    assert!(s.w.store.lock().unwrap().torn_down().unwrap().is_some());
    let rt = s.w.runtime().await;
    s.daemon()
        .handle(
            "rebuild".into(),
            json!({"runtime": rt.url, "hostname": rt.hostname}),
        )
        .await
        .unwrap();
    assert!(s.w.store.lock().unwrap().torn_down().unwrap().is_none());
    let apps = s.fly.apps();
    let e = pdsswarm_device::provision::provision::provision(&d, &*s.switch, HOSTNAME, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("did not provision"), "{e}");
    assert_eq!(s.fly.apps(), apps, "nothing created");
}

/// Provisioned, then the DID tombstoned, the directory's reply to it lost.
/// A tombstoned stack, and a client for the runtime it was on.
struct Tombstoned {
    s: Stack,
    client: Arc<pdsswarm_device::client::RuntimeClient>,
}

async fn tombstoned_stack() -> Tombstoned {
    tombstoned(Stack::provisioned().await).await
}

/// `s`, its DID tombstoned, the directory's reply to it lost.
async fn tombstoned(s: Stack) -> Tombstoned {
    let dep = s.deployment().unwrap();
    let client = Arc::new(s.deployer().client(&dep.base_url, &dep.hostname));
    s.w.plc.fail_next_post();
    pdsswarm_device::identity::tombstone(&s.w.ctx(Some(client.clone())), &s.w.did)
        .await
        .unwrap();
    assert!(s.w.store.lock().unwrap().tombstoned().unwrap().is_some());
    Tombstoned { s, client }
}

/// `_atproto.{handle}`'s TXT contents.
fn handle_record(s: &Stack) -> Vec<String> {
    s.cloud.lookup(&format!("_atproto.{HANDLE_IN_ZONE}"), "TXT")
}

/// A live DID's teardown keeps its handle record, an ended DID's deletes it, and a
/// record naming another DID stays either way (A3-R5).
#[tokio::test]
async fn the_handle_record_goes_only_for_an_ended_did() {
    let s = Stack::provisioned().await;
    let ours = vec![format!("did={}", s.w.did)];
    assert_eq!(handle_record(&s), ours);
    teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    assert_eq!(handle_record(&s), ours, "a live DID keeps it");

    let t = tombstoned_stack().await;
    let s = &t.s;
    teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    assert!(handle_record(s).is_empty(), "{:?}", handle_record(s));

    let t = tombstoned_stack().await;
    let s = &t.s;
    s.cloud
        .records
        .lock()
        .unwrap()
        .iter_mut()
        .filter(|r| r.name == format!("_atproto.{HANDLE_IN_ZONE}"))
        .for_each(|r| r.content = "\"did=did:plc:someoneelse\"".into());
    teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    assert_eq!(
        handle_record(s),
        vec!["did=did:plc:someoneelse".to_string()]
    );
}

/// The next run, later (so anything it did after the tombstone has a later time, which
/// I6 sees).
async fn resume_teardown_later(t: &Tombstoned) -> Result<(), String> {
    t.s.w.clock.advance(SEC);
    resume_teardown(&t.s).await
}

/// A teardown after a tombstone, double: nothing left, and nothing after the end (I6).
#[tokio::test(flavor = "multi_thread")]
async fn sweep_teardown_after_tombstone_lost_reply() {
    let swept = Sweep::new("teardown after tombstone lost_reply", true)
        .run(
            tombstoned_stack,
            |t: &Tombstoned| t.s.w.store.clone(),
            |t| Box::pin(run_teardown(&t.s)),
            |t| Box::pin(resume_teardown_later(t)),
            |t, _| {
                let s = &t.s;
                nothing_left(s);
                // The ended DID's handle record goes too (A3-R5).
                assert!(handle_record(s).is_empty(), "{:?}", handle_record(s));
                // Later still, the lease driver tries to grant: it must not.
                s.w.clock.advance(SEC);
                let driver = s.w.driver(t.client.clone());
                assert!(
                    !block(grants_next_tick(&driver)),
                    "no grant after a tombstone"
                );
                let view = RestView::of_stack(s).tombstoned();
                at_rest(&s.w.store, &s.w.plc, &s.w.did, &view);
            },
        )
        .await;
    eprintln!("sweep teardown after tombstone lost_reply: {swept:?}");
}

/// The records a summary lists.
fn listed(sum: &Value) -> Vec<String> {
    serde_json::from_value(sum["records"].clone()).unwrap()
}

/// A6-3: an ended DID's summary lists `_atproto.{handle}` only when the teardown will
/// delete it: in the hostname's zone, and every TXT record there exactly `did={did}`.
/// One naming another DID, or a handle in another zone, is not listed.
#[tokio::test]
async fn the_summary_lists_the_handle_record_only_when_it_goes() {
    let name = format!("_atproto.{HANDLE_IN_ZONE}");
    let t = tombstoned_stack().await;
    let sum = teardown::summary(&t.s.deployer()).await.unwrap();
    assert!(listed(&sum).contains(&name), "{sum}");

    // Beside a record naming another DID: kept, so not listed.
    let mut theirs =
        t.s.cloud
            .records
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.name == name)
            .unwrap()
            .clone();
    theirs.id = "someone-elses".into();
    theirs.content = "\"did=did:plc:someoneelse\"".into();
    t.s.cloud.records.lock().unwrap().push(theirs);
    let sum = teardown::summary(&t.s.deployer()).await.unwrap();
    assert!(!listed(&sum).contains(&name), "{sum}");
    teardown(&t.s.deployer(), &*t.s.switch, HOSTNAME)
        .await
        .unwrap();
    assert_eq!(handle_record(&t.s).len(), 2, "kept, as the summary said");

    // A handle in another zone: the teardown leaves its record alone, and so does the
    // summary.
    let other = "alice.other.net";
    let t = tombstoned(Stack::provisioned_with_handle(other).await).await;
    let sum = teardown::summary(&t.s.deployer()).await.unwrap();
    assert!(
        !listed(&sum).iter().any(|r| r.starts_with("_atproto.")),
        "{sum}"
    );
}

/// A6-4: an app kept on one run (its destroy refused) is recorded unmanaged; a resumed
/// run that destroys it takes the entry away.
#[tokio::test]
async fn an_app_destroyed_on_resume_is_no_longer_unmanaged() {
    let s = Stack::provisioned().await;
    let mut dep = s.deployment().unwrap();
    s.providers()
        .compute
        .create_app("pds-previous")
        .await
        .unwrap();
    dep.previous = Some(pdsswarm_device::store::PreviousApp {
        app: "pds-previous".into(),
        key_id: None,
        policy_arn: None,
    });
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deployment(&dep))
        .unwrap();
    s.fly
        .fail_next(&format!("DELETE /v1/apps/{}$", dep.app), 403);
    s.fly.fail_next("DELETE /v1/apps/pds-previous$", 500);
    let unmanaged = |s: &Stack| -> Vec<String> {
        s.w.store
            .lock()
            .unwrap()
            .unmanaged()
            .unwrap()
            .into_iter()
            .map(|u| u.app)
            .collect()
    };
    teardown(&s.deployer(), &*s.switch, HOSTNAME)
        .await
        .unwrap_err();
    assert_eq!(
        unmanaged(&s),
        vec![dep.app.clone()],
        "kept on the first run"
    );
    teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    assert!(s.fly.apps().is_empty(), "{:?}", s.fly.apps());
    assert!(unmanaged(&s).is_empty(), "{:?}", unmanaged(&s));
}

/// Decision 10 (2026-12-28): a live DID's teardown keeps `_atproto.{handle}`, and the
/// summary and the result both say so; an ended DID's keeps nothing.
#[tokio::test]
async fn a_live_teardown_says_the_handle_record_is_kept() {
    let name = format!("_atproto.{HANDLE_IN_ZONE}");
    let s = Stack::provisioned().await;
    let sum = teardown::summary(&s.deployer()).await.unwrap();
    assert_eq!(sum["kept"], json!([name]), "{sum}");
    let warning = sum["warning"].as_str().unwrap();
    assert!(warning.contains(&format!("`{name}` stays")), "{warning}");
    assert!(warning.contains(&s.w.did), "{warning}");
    let out = teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    assert_eq!(out["kept"], json!([name]), "{out}");

    let t = tombstoned_stack().await;
    let sum = teardown::summary(&t.s.deployer()).await.unwrap();
    assert_eq!(sum["kept"], json!([]), "{sum}");
    let out = teardown(&t.s.deployer(), &*t.s.switch, HOSTNAME)
        .await
        .unwrap();
    assert_eq!(out["kept"], json!([]), "{out}");
}

/// B2-P9: `kept` lists only a record that is there and this DID's: a handle in another
/// zone, or a record naming another DID, is not listed, and the warning names none.
#[tokio::test]
async fn a_handle_outside_the_zone_is_not_listed_kept() {
    let s = Stack::provisioned_with_handle("alice.other.net").await;
    let sum = teardown::summary(&s.deployer()).await.unwrap();
    assert_eq!(sum["kept"], json!([]), "{sum}");
    let warning = sum["warning"].as_str().unwrap();
    assert!(!warning.contains("_atproto."), "{warning}");
    let out = teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    assert_eq!(out["kept"], json!([]), "{out}");

    let name = format!("_atproto.{HANDLE_IN_ZONE}");
    let s = Stack::provisioned().await;
    s.cloud
        .records
        .lock()
        .unwrap()
        .iter_mut()
        .filter(|r| r.name == name)
        .for_each(|r| r.content = "\"did=did:plc:someoneelse\"".into());
    let sum = teardown::summary(&s.deployer()).await.unwrap();
    assert_eq!(sum["kept"], json!([]), "{sum}");
}

/// B2-R3: a teardown right after a tombstone, the fake clocks unmoved, is past the
/// tombstone for I7: judged by the directory's log at the destroy, not by its time
/// (the mock directory stamps the tombstone 1 ms after its last operation).
#[tokio::test]
async fn a_teardown_right_after_a_tombstone_is_past_it_for_i7() {
    use pdsswarm_device::ipc::Handler;
    let s = Stack::provisioned().await;
    s.fly.kill(&s.deployment().unwrap().app);
    s.daemon()
        .handle("identity.tombstone".into(), json!({"did": s.w.did}))
        .await
        .unwrap();
    teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    at_rest(
        &s.w.store,
        &s.w.plc,
        &s.w.did,
        &RestView::of_stack(&s).tombstoned(),
    );
}

/// B2-R2-1: once a teardown has cleared the deployment, a provision that journals and
/// then fails does not bring back the destroyed runtime's warnings.
#[tokio::test]
async fn a_failed_provision_after_a_teardown_shows_no_runtime_warning() {
    use pdsswarm_device::provision::provision::provision;
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    let d = s.daemon();
    s.fly
        .runtime(&dep.app)
        .unwrap()
        .report_version(Some("0.3.0"));
    d.check_saved_runtime().await;
    assert_eq!(
        d.status().await.unwrap()["warnings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    teardown(&s.deployer(), &*s.switch, HOSTNAME).await.unwrap();
    assert_eq!(d.status().await.unwrap()["warnings"], json!([]));
    s.fly.fail_next("POST /v1/apps$", 500);
    provision(&s.deployer(), &*s.switch, HOSTNAME, None)
        .await
        .unwrap_err();
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_some());
    assert_eq!(d.status().await.unwrap()["warnings"], json!([]));
}
/// B2-R2-2: I7 judges a destroy recorded without the directory's log as not past a
/// tombstone, whatever the times say: a tombstone after the destroy hides nothing.
#[tokio::test]
async fn a_destroy_without_a_log_probe_is_not_past_a_later_tombstone() {
    use pdsswarm_device::ipc::Handler;
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    s.w.clock.advance(support::SEC);
    s.fly.state.lock().unwrap().probe = None;
    s.providers().compute.destroy_app(&dep.app).await.unwrap();
    s.daemon()
        .handle("identity.tombstone".into(), json!({"did": s.w.did}))
        .await
        .unwrap();
    assert!(!support::invariants::leased_set_asides(&s).is_empty());
}

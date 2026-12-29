//! Plan 4b end to end (Task 10): every infrastructure command through the daemon's
//! command handler, against the loopback cloud mocks.

mod support;

use std::sync::Arc;

use pdsswarm_device::ipc::Handler;
use pdsswarm_device::provision::auto::{Auto, InstantAwake};
use pdsswarm_device::provision::ProviderConfig;
use pdsswarm_device::store::{DeployJournal, DeployKind};
use serde_json::{json, Value};
use support::deploy::*;

const NEW: &str = "pds2.example.com";

async fn cmd(s: &Stack, name: &str, args: Value) -> Value {
    s.daemon()
        .handle(name.into(), args)
        .await
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

async fn drill_passes(s: &Stack) {
    let r = cmd(s, "drill", json!({})).await;
    assert_eq!(r["ok"], true, "{r}");
}

/// The replica's head equals the runtime's, once the follower catches up.
async fn replica_equals_runtime(s: &Stack) {
    let dep = s.deployment().unwrap();
    let client = s.deployer().client(&dep.base_url, &dep.hostname);
    let runtime = client.get_latest_commit().await.unwrap().0;
    for _ in 0..300 {
        let head =
            s.w.store
                .lock()
                .unwrap()
                .replica_head()
                .unwrap()
                .map(|h| h.0);
        if head == Some(runtime) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the replica never reached the runtime's head {runtime}");
}

async fn write(s: &Stack, rkey: &str) {
    let access = s.session().await;
    assert_eq!(s.post_with(&access, rkey).await.0, 200, "{rkey}");
}

#[tokio::test]
async fn infra_lifecycle() {
    // Create with provision (identity::create, then provisioning with a new account).
    let s = Stack::provisioned().await;
    let cfg = ProviderConfig {
        fly_org: "personal".into(),
        region: None,
        zone: ZONE.into(),
        relays: None,
        auto_failover_after_secs: 1800,
        drill_every_days: 7,
    };
    s.daemon().set_auto(Some(Arc::new(Auto::new(
        s.deployer(),
        cfg,
        Arc::new(InstantAwake::default()),
    ))));
    let shown = cmd(&s, "deployment", json!({})).await;
    assert_eq!(shown["current"]["hostname"], HOSTNAME, "{shown}");
    assert_eq!(shown["drill"]["alert"], "no rebuild drill has run yet");

    write(&s, "one").await;
    replica_equals_runtime(&s).await;
    drill_passes(&s).await;

    // Graceful failover.
    let out = cmd(&s, "failover", json!({})).await;
    assert_eq!(out["path"], "graceful", "{out}");
    write(&s, "two").await;
    assert!(s.has_post("one").await);

    // Cut, then a waiting failover: nothing lost.
    write(&s, "accepted").await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let out = cmd(&s, "failover", json!({})).await;
    assert_eq!(out["path"], "waiting", "{out}");
    assert!(
        s.has_post("accepted").await,
        "nothing the old runtime accepted is lost"
    );
    assert!(s.leased().await);

    // Cut, then a fast failover.
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let out = cmd(&s, "failover", json!({"fast": true})).await;
    assert_eq!(out["path"], "fast", "{out}");
    assert!(s.leased().await);
    assert!(s.has_post("two").await);
    write(&s, "three").await;

    // Move the hostname.
    cmd(&s, "move_hostname", json!({"hostname": NEW})).await;
    assert_eq!(s.deployment().unwrap().hostname, NEW);
    assert!(s.leased().await);

    drill_passes(&s).await;
    let shown = cmd(&s, "deployment", json!({})).await;
    assert!(!shown["retired"].as_array().unwrap().is_empty(), "{shown}");
    assert!(s
        .daemon()
        .handle("cleanup".into(), json!({"typed": "no"}))
        .await
        .is_err());
    cmd(&s, "cleanup", json!({"typed": "delete"})).await;

    let dep = s.deployment().unwrap();
    assert_eq!(s.fly.apps(), vec![dep.app.clone()], "one app");
    assert_eq!(s.net.app_for(NEW).as_deref(), Some(dep.app.as_str()));
    assert_eq!(
        s.tigris.buckets(),
        vec![dep.bucket.clone()],
        "retired buckets gone"
    );
    let keys: Vec<String> = s.tigris.keys().into_iter().map(|(id, _)| id).collect();
    assert_eq!(keys, vec![dep.key_id.clone()], "no key outlives its app");
    let shown = cmd(&s, "deployment", json!({})).await;
    assert!(shown["retired"].as_array().unwrap().is_empty(), "{shown}");
    assert!(shown["operation"].is_null(), "{shown}");
    assert_eq!(shown["drill"]["last"]["ok"], true, "{shown}");
    assert!(shown["drill"]["alert"].is_null(), "{shown}");
    replica_equals_runtime(&s).await;
}

#[tokio::test]
async fn infra_commands_need_providers() {
    let s = Stack::provisioned().await;
    let e = s
        .daemon()
        .handle("drill".into(), json!({}))
        .await
        .unwrap_err();
    assert!(e.contains("no providers"), "{e}");
    let shown = cmd(&s, "deployment", json!({})).await;
    assert_eq!(shown["current"]["hostname"], HOSTNAME);
    assert!(shown["auto_failover"].is_null());
}

#[tokio::test]
async fn deployment_journal_resumes_at_start() {
    let s = Stack::provisioned().await;
    s.daemon().set_auto(Some(Arc::new(Auto::new(
        s.deployer(),
        ProviderConfig {
            fly_org: "personal".into(),
            region: None,
            zone: ZONE.into(),
            relays: None,
            auto_failover_after_secs: 1800,
            drill_every_days: 7,
        },
        Arc::new(InstantAwake::default()),
    ))));
    s.fly.crash_after("DELETE /v1/apps/*$");
    assert!(s.daemon().handle("drill".into(), json!({})).await.is_err());
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_some());

    let done = s.daemon().resume_deployment().await.unwrap().unwrap();
    assert_eq!(done["ok"], true, "{done}");
    let dep = s.deployment().unwrap();
    assert_eq!(s.fly.apps(), vec![dep.app.clone()]);
    assert!(s
        .w
        .store
        .lock()
        .unwrap()
        .deploy_journal()
        .unwrap()
        .is_none());
    assert_eq!(s.daemon().resume_deployment().await.unwrap(), None);
}

/// N4. A fast failover's rotation waits for the terminal confirmation on a public
/// directory: the daemon answers `needs_confirmation` (not an error), and the CLI's
/// loop confirms it on the terminal and runs the failover again to the end. Refused on
/// the terminal, the rotation is dropped and nothing is sent.
#[tokio::test]
async fn failover_confirms_its_rotation_on_the_terminal() {
    use pdsswarm_device::commands;
    use pdsswarm_device::tty::ScriptedTty;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let daemon = s.daemon();
    daemon.set_auto(Some(Arc::new(Auto::new(
        s.deployer(),
        ProviderConfig {
            fly_org: "personal".into(),
            region: None,
            zone: ZONE.into(),
            relays: None,
            auto_failover_after_secs: 1800,
            drill_every_days: 7,
        },
        Arc::new(InstantAwake::default()),
    ))));
    daemon.treat_directory_as_public();
    let did = s.deployer().did;
    let before = s.w.vault.public_keys().repo;

    let v = daemon
        .handle("failover".into(), json!({"fast": true}))
        .await
        .unwrap();
    assert_eq!(v["needs_confirmation"]["typed"], json!(did), "{v}");

    let no = ScriptedTty::new(["no"]);
    let e = commands::ask_confirming(
        &no,
        |c: String, a| {
            let d = daemon.clone();
            async move { d.handle(c, a).await }
        },
        "failover",
        json!({"fast": true}),
    )
    .await
    .unwrap_err();
    assert!(e.contains("dropped"), "{e}");
    assert!(s.w.store.lock().unwrap().journal().unwrap().is_none());
    assert_eq!(s.w.vault.public_keys().repo, before, "nothing rotated");

    let tty = ScriptedTty::new([did.clone(), did.clone()]);
    let out = commands::ask_confirming(
        &tty,
        |c: String, a| {
            let d = daemon.clone();
            async move { d.handle(c, a).await }
        },
        "failover",
        json!({"fast": true}),
    )
    .await
    .unwrap();
    assert_eq!(out["path"], "fast", "{out}");
    assert_ne!(s.deployment().unwrap().app, old.app, "{out}");
    assert_ne!(s.w.vault.public_keys().repo, before, "the repo key rotated");
}

// ---------------------------------------------------------------------------
// Re-check at 0767020: tests that fail there.
// ---------------------------------------------------------------------------

/// RECHECK2 A (N4 for the move). A hostname move's endpoint operation waits for the
/// terminal confirmation on a public directory. The CLI's loop confirms it and sends
/// `identity.confirm`, which records the confirmation and then calls
/// `identity::resume`; that refuses an Endpoint journal (the move owns it), so the loop
/// ends with that error and never asks the move again.
#[tokio::test]
async fn recheck2_move_confirms_its_endpoint_operation_on_the_terminal() {
    use pdsswarm_device::commands;
    use pdsswarm_device::tty::ScriptedTty;
    let s = Stack::provisioned().await;
    let daemon = s.daemon();
    daemon.set_auto(Some(Arc::new(Auto::new(
        s.deployer(),
        ProviderConfig {
            fly_org: "personal".into(),
            region: None,
            zone: ZONE.into(),
            relays: None,
            auto_failover_after_secs: 1800,
            drill_every_days: 7,
        },
        Arc::new(InstantAwake::default()),
    ))));
    daemon.treat_directory_as_public();
    let did = s.deployer().did;
    let tty = ScriptedTty::new([did.clone(), did.clone()]);
    let out = commands::ask_confirming(
        &tty,
        |c: String, a| {
            let d = daemon.clone();
            async move { d.handle(c, a).await }
        },
        "move_hostname",
        json!({"hostname": NEW}),
    )
    .await;
    let st = s.w.store.lock().unwrap();
    assert!(
        out.is_ok(),
        "the confirmed move stopped: {out:?}; deploy journal stage {:?}, identity journal \
         confirmed: {:?}",
        st.deploy_journal().unwrap().map(|j| j.stage),
        st.journal().unwrap().map(|j| j.confirmed),
    );
}

/// A handle change with providers configured sets `_atproto.{handle}` when the handle
/// is in the zone (plan 4b Task 4, HIGH-13.2), before the PLC operation; a handle
/// outside the zone gets no record.
#[tokio::test]
async fn set_handle_in_the_zone_sets_its_txt() {
    let s = Stack::provisioned().await;
    s.daemon().set_auto(Some(Arc::new(Auto::new(
        s.deployer(),
        ProviderConfig {
            fly_org: "personal".into(),
            region: None,
            zone: ZONE.into(),
            relays: None,
            auto_failover_after_secs: 1800,
            drill_every_days: 7,
        },
        Arc::new(InstantAwake::default()),
    ))));
    let done = cmd(
        &s,
        "identity.set_handle",
        json!({"handle": "Bob.Example.com"}),
    )
    .await;
    assert_eq!(
        s.cloud.lookup("_atproto.bob.example.com", "TXT"),
        vec![format!("did={}", s.w.did)],
        "{done}"
    );
    assert_eq!(
        s.w.plc.get(&s.w.did).unwrap().handle.as_deref(),
        Some("bob.example.com")
    );
    // The old handle's record goes (A3-R5).
    assert!(s
        .cloud
        .lookup(&format!("_atproto.{HANDLE_IN_ZONE}"), "TXT")
        .is_empty());

    cmd(&s, "identity.set_handle", json!({"handle": "carol.test"})).await;
    assert!(s.cloud.lookup("_atproto.carol.test", "TXT").is_empty());
    assert!(s.cloud.lookup("_atproto.bob.example.com", "TXT").is_empty());
    assert_eq!(
        s.w.plc.get(&s.w.did).unwrap().handle.as_deref(),
        Some("carol.test")
    );
}

/// Providers configured on `s`'s daemon, and `_atproto.other.example.com` naming
/// another account's DID.
async fn with_providers_and_a_neighbour(s: &Stack) {
    s.daemon().set_auto(Some(Arc::new(Auto::new(
        s.deployer(),
        ProviderConfig {
            fly_org: "personal".into(),
            region: None,
            zone: ZONE.into(),
            relays: None,
            auto_failover_after_secs: 1800,
            drill_every_days: 7,
        },
        Arc::new(InstantAwake::default()),
    ))));
    pdsswarm_device::provision::provision::handle_txt(
        &s.providers(),
        ZONE,
        "other.example.com",
        NEIGHBOUR,
    )
    .await
    .unwrap();
}

const NEIGHBOUR: &str = "did:plc:someoneelse";

fn neighbour_kept(s: &Stack) {
    assert_eq!(
        s.cloud.lookup("_atproto.other.example.com", "TXT"),
        vec![format!("did={NEIGHBOUR}")]
    );
}

/// A record naming another DID is never overwritten by a handle change: the change
/// goes on, warning that the handle will not verify (A3-R3).
#[tokio::test]
async fn set_handle_leaves_another_accounts_txt() {
    let s = Stack::provisioned().await;
    with_providers_and_a_neighbour(&s).await;
    let done = cmd(
        &s,
        "identity.set_handle",
        json!({"handle": "other.example.com"}),
    )
    .await;
    neighbour_kept(&s);
    assert!(
        done["warnings"]
            .to_string()
            .contains("_atproto.other.example.com"),
        "{done}"
    );
}

/// An ended DID's handle change is refused before any record is touched (A3-R3).
#[tokio::test]
async fn set_handle_after_a_tombstone_touches_no_record() {
    let s = Stack::provisioned().await;
    with_providers_and_a_neighbour(&s).await;
    cmd(&s, "identity.tombstone", json!({"did": s.w.did})).await;
    for handle in ["other.example.com", "dave.example.com"] {
        let e = s
            .daemon()
            .handle("identity.set_handle".into(), json!({ "handle": handle }))
            .await
            .unwrap_err();
        assert!(
            e.to_lowercase().contains("tombstone") || e.contains("ended"),
            "{e}"
        );
    }
    neighbour_kept(&s);
    assert!(s
        .cloud
        .lookup("_atproto.dave.example.com", "TXT")
        .is_empty());
}

/// The stored handle in another spelling (letter case, a trailing dot: what a DID made
/// elsewhere may carry) is the same handle: the cleanup never takes its record (A3-R8).
#[tokio::test]
async fn a_handle_in_another_spelling_keeps_its_txt() {
    let s = Stack::provisioned().await;
    with_providers_and_a_neighbour(&s).await;
    let mut id = s.w.identity().unwrap();
    id.handle = Some("Alice.Example.com.".into());
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_identity_state(&id))
        .unwrap();
    let ours = vec![format!("did={}", s.w.did)];
    // A refused change prunes nothing.
    let e = s
        .daemon()
        .handle(
            "identity.set_handle".into(),
            json!({"handle": "not a handle"}),
        )
        .await
        .unwrap_err();
    assert!(e.contains("handle"), "{e}");
    assert_eq!(s.cloud.lookup("_atproto.alice.example.com", "TXT"), ours);
    // Set to the same handle, normalised.
    cmd(
        &s,
        "identity.set_handle",
        json!({"handle": "alice.example.com"}),
    )
    .await;
    assert_eq!(s.cloud.lookup("_atproto.alice.example.com", "TXT"), ours);
}

/// A handle change refused before it starts (an ended DID) touches no record, a
/// record naming this DID included (A3-R8).
#[tokio::test]
async fn a_refused_handle_change_prunes_nothing() {
    let s = Stack::provisioned().await;
    with_providers_and_a_neighbour(&s).await;
    pdsswarm_device::provision::provision::handle_txt(
        &s.providers(),
        ZONE,
        "staged.example.com",
        &s.w.did,
    )
    .await
    .unwrap();
    cmd(&s, "identity.tombstone", json!({"did": s.w.did})).await;
    s.daemon()
        .handle(
            "identity.set_handle".into(),
            json!({"handle": "staged.example.com"}),
        )
        .await
        .unwrap_err();
    assert_eq!(
        s.cloud.lookup("_atproto.staged.example.com", "TXT"),
        vec![format!("did={}", s.w.did)]
    );
}

/// An abort's cleanup paused mid-delete, and a new change to the same handle sent
/// meanwhile: the change waits for the cleanup, so its record is not deleted under it
/// (A3-R9).
#[tokio::test]
async fn a_cleanup_and_a_new_change_do_not_interleave() {
    let s = Stack::provisioned().await;
    with_providers_and_a_neighbour(&s).await;
    s.daemon().treat_directory_as_public();
    let bob = json!({"handle": "bob.example.com"});
    let v = cmd(&s, "identity.set_handle", bob.clone()).await;
    assert!(v["needs_confirmation"].is_object(), "{v}");

    let (reached, reached_rx) = tokio::sync::oneshot::channel::<()>();
    let (go, go_rx) = tokio::sync::oneshot::channel::<()>();
    *s.dns.on_delete.lock().unwrap() = Some(Box::pin(async move {
        let _ = reached.send(());
        let _ = go_rx.await;
    }));
    let d = s.daemon();
    let abort = tokio::spawn(async move { d.handle("identity.abort".into(), json!({})).await });
    reached_rx.await.unwrap();
    let d = s.daemon();
    let again = tokio::spawn(async move { d.handle("identity.set_handle".into(), bob).await });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    go.send(()).unwrap();
    abort.await.unwrap().unwrap();
    let v = again.await.unwrap().unwrap();
    assert!(v["needs_confirmation"].is_object(), "{v}");
    assert_eq!(
        s.cloud.lookup("_atproto.bob.example.com", "TXT"),
        vec![format!("did={}", s.w.did)],
        "the pending change keeps its record"
    );
}

/// A handle change waiting for its confirmation and then aborted leaves no record for
/// the handle it never took (A3-R3).
#[tokio::test]
async fn an_aborted_handle_change_takes_its_txt_back() {
    let s = Stack::provisioned().await;
    with_providers_and_a_neighbour(&s).await;
    s.daemon().treat_directory_as_public();
    let v = cmd(
        &s,
        "identity.set_handle",
        json!({"handle": "dave.example.com"}),
    )
    .await;
    assert!(v["needs_confirmation"].is_object(), "{v}");
    assert_eq!(
        s.cloud.lookup("_atproto.dave.example.com", "TXT"),
        vec![format!("did={}", s.w.did)],
        "set while the change waits"
    );
    cmd(&s, "identity.abort", json!({})).await;
    assert!(s
        .cloud
        .lookup("_atproto.dave.example.com", "TXT")
        .is_empty());
    // The handle the DID keeps keeps its record.
    assert_eq!(
        s.cloud.lookup(&format!("_atproto.{HANDLE_IN_ZONE}"), "TXT"),
        vec![format!("did={}", s.w.did)]
    );
    neighbour_kept(&s);
}

/// A tombstone touches no cloud resource (spec § Ending an identity): the deployment
/// is as it was, nothing new is deployed for the ended DID, and `cleanup` still deletes
/// the retired buckets, and `teardown` the rest.
#[tokio::test]
async fn cleanup_still_works_after_a_tombstone() {
    let s = Stack::provisioned().await;
    s.daemon().set_auto(Some(Arc::new(Auto::new(
        s.deployer(),
        ProviderConfig {
            fly_org: "personal".into(),
            region: None,
            zone: ZONE.into(),
            relays: None,
            auto_failover_after_secs: 1800,
            drill_every_days: 7,
        },
        Arc::new(InstantAwake::default()),
    ))));
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let out = cmd(&s, "failover", json!({"fast": true})).await;
    assert_eq!(out["path"], "fast", "{out}");
    let shown = cmd(&s, "deployment", json!({})).await;
    let retired = shown["retired"].as_array().unwrap().clone();
    assert!(!retired.is_empty(), "{shown}");
    let (apps, buckets) = (s.fly.apps(), s.tigris.buckets());
    let dep = s.deployment().unwrap();

    let ask = cmd(&s, "identity.tombstone", json!({})).await;
    let ask = &ask["needs_did"];
    assert_eq!(ask["did"], json!(s.w.did), "{ask}");
    let done = cmd(&s, "identity.tombstone", json!({"did": s.w.did})).await;
    assert_eq!(done["did"], json!(s.w.did), "{done}");
    // No cloud call: every app and bucket is where it was.
    assert_eq!(s.fly.apps(), apps);
    assert_eq!(s.tigris.buckets(), buckets);
    assert_eq!(s.deployment(), Some(dep.clone()));
    let shown = cmd(&s, "deployment", json!({})).await;
    assert_eq!(shown["tombstoned"]["did"], json!(s.w.did), "{shown}");
    assert_eq!(shown["current"]["app"], json!(dep.app), "{shown}");

    // Nothing new for the ended DID.
    for (name, args) in [
        ("failover", json!({})),
        ("provision", json!({"hostname": "pds3.example.com"})),
        ("move_hostname", json!({"hostname": "pds3.example.com"})),
        ("drill", json!({})),
        (
            "rebuild",
            json!({"runtime": "https://pds3.example.com", "hostname": "pds3.example.com"}),
        ),
    ] {
        let e = s.daemon().handle(name.into(), args).await.unwrap_err();
        assert!(e.contains("tombstoned"), "{name}: {e}");
    }
    assert_eq!(s.fly.apps(), apps);
    // A journalled deployment is not resumed for it either (N5).
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            tx.set_deploy_journal(&DeployJournal {
                kind: DeployKind::Failover,
                stage: 0,
                data: json!({}),
                waiting: false,
            })
        })
        .unwrap();
    let e = s.daemon().resume_deployment().await.unwrap_err();
    assert!(e.contains("tombstoned"), "{e}");
    assert_eq!(s.fly.apps(), apps);
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.clear_deploy_journal())
        .unwrap();

    // Cleanup still works.
    let out = cmd(&s, "cleanup", json!({"typed": "delete"})).await;
    assert_eq!(
        out["deleted"].as_array().unwrap().len(),
        retired.len(),
        "{out}"
    );
    let shown = cmd(&s, "deployment", json!({})).await;
    assert!(shown["retired"].as_array().unwrap().is_empty(), "{shown}");
    assert_eq!(s.tigris.buckets(), vec![dep.bucket.clone()]);

    // And teardown, with no replica check for the ended DID: nothing is left.
    let sum = cmd(&s, "teardown", json!({})).await;
    let sum = &sum["needs_hostname"];
    assert_eq!(sum["tombstoned"], json!(true), "{sum}");
    assert!(
        sum["warning"].as_str().unwrap().contains("tombstoned"),
        "{sum}"
    );
    // The runtime cannot be reached: a live DID would refuse, a tombstoned one goes on.
    s.fly.cut(&dep.app);
    let out = cmd(&s, "teardown", json!({"typed": dep.hostname})).await;
    assert_eq!(out["tombstoned"], json!(true), "{out}");
    assert!(s.fly.apps().is_empty(), "{:?}", s.fly.apps());
    assert!(s.tigris.buckets().is_empty());
    assert!(s.tigris.keys().is_empty());
    let shown = cmd(&s, "deployment", json!({})).await;
    assert!(shown["current"].is_null(), "{shown}");
    assert!(shown["operation"].is_null(), "{shown}");
}

/// A3-R13. A failover waiting out the old lease at stage 7 holds the store's identity
/// lock and ticks the lease through the daemon as `Following`. A repo-key rotation is
/// pending meanwhile with its grant hold: that tick must not retry the rotation (whose
/// resume takes `handle_dns`, then the identity lock the failover holds), and the
/// rotation is still finished by the daemon's own tick once the failover lets go.
#[tokio::test]
async fn a_failover_tick_does_not_retry_an_identity_operation() {
    use pdsswarm_core::lease::LeaseConfig;
    use pdsswarm_device::provision::failover::{self, FailoverOpts};
    use std::time::Duration;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    let from_device = FailoverOpts {
        from_device: true,
        ..FailoverOpts::default()
    };
    let out = failover::run(&s.deployer(), &*s.daemon(), from_device)
        .await
        .unwrap();
    assert_eq!(out["waiting"], true, "{out}");

    // A rotation, allowed while the failover waits, cut off once it is sent.
    s.w.vault.fail_next_promote();
    let ctx = s.daemon().op_ctx().await.unwrap();
    pdsswarm_device::identity::rotate_repo_key(&ctx, true)
        .await
        .unwrap_err();
    assert!(s.w.journal().is_some(), "the rotation is pending");
    assert!(
        s.w.store.lock().unwrap().grants_held().unwrap().is_some(),
        "and holds grants"
    );

    let c = LeaseConfig::default();
    s.w.clock
        .advance(c.length_micros + c.skew_margin_micros + support::SEC);
    let resumed = tokio::time::timeout(
        Duration::from_secs(10),
        failover::resume(&s.deployer(), &*s.daemon()),
    )
    .await;
    assert!(
        resumed.is_ok(),
        "the failover's lease tick waits on the identity lock it holds"
    );
    assert!(s.w.journal().is_some(), "the failover's tick left it alone");

    // The daemon's tick, with no deployment holding the lock, finishes it.
    tokio::time::timeout(Duration::from_secs(10), s.daemon().lease_tick())
        .await
        .expect("the daemon's tick does not wait")
        .unwrap();
    assert!(s.w.journal().is_none(), "the rotation is finished");
}

/// A6-5: only `identity.set_handle` takes a handle. Another identity command's stray
/// `handle` argument steers no handle-record cleanup: a record naming this DID at that
/// handle stays.
#[tokio::test]
async fn a_stray_handle_argument_touches_no_record() {
    let s = Stack::provisioned().await;
    with_providers_and_a_neighbour(&s).await;
    pdsswarm_device::provision::provision::handle_txt(
        &s.providers(),
        ZONE,
        "stray.example.com",
        &s.w.did,
    )
    .await
    .unwrap();
    let ours = vec![format!("did={}", s.w.did)];
    assert_eq!(s.cloud.lookup("_atproto.stray.example.com", "TXT"), ours);
    // Without the DID typed back the tombstone only asks; with no pending operation the
    // abort only refuses.
    for (name, args) in [
        ("identity.tombstone", json!({"handle": "stray.example.com"})),
        ("identity.abort", json!({"handle": "stray.example.com"})),
    ] {
        let _ = s.daemon().handle(name.into(), args).await;
        assert_eq!(
            s.cloud.lookup("_atproto.stray.example.com", "TXT"),
            ours,
            "{name}"
        );
    }
    neighbour_kept(&s);
}

/// B2-R1: the old-runtime warning names the hostname of the runtime asked (the store's
/// deployment), not `config.toml`'s, which a switch leaves as it was (S8).
#[tokio::test]
async fn the_old_runtime_warning_names_the_runtime_asked() {
    use pdsswarm_device::daemon::{Daemon, Intervals};
    let s = Stack::provisioned().await;
    let dep = s.deployment().unwrap();
    s.fly
        .runtime(&dep.app)
        .unwrap()
        .report_version(Some("0.3.0"));
    let mut cfg = s.switch.base.clone();
    cfg.hostname = "original.example.com".into();
    let d = Daemon::new(
        s.w.vault.clone(),
        s.w.store.clone(),
        s.w.clock.clone(),
        &s.switch.w_dir,
        cfg,
        Intervals::default(),
    )
    .unwrap();
    d.check_saved_runtime().await;
    let status = d.status().await.unwrap();
    let w = status["warnings"][0]
        .as_str()
        .unwrap_or_else(|| panic!("{status}"));
    assert!(w.contains(&dep.hostname), "{w}");
    assert!(!w.contains("original.example.com"), "{w}");
}

/// The providers, for the commands that need them.
fn with_auto(s: &Stack) {
    with_auto_on(s, s.deployer());
}

/// The providers, as `d` has them.
fn with_auto_on(s: &Stack, d: pdsswarm_device::provision::steps::Deployer) {
    s.daemon().set_auto(Some(Arc::new(Auto::new(
        d,
        ProviderConfig {
            fly_org: "personal".into(),
            region: None,
            zone: ZONE.into(),
            relays: None,
            auto_failover_after_secs: 1800,
            drill_every_days: 7,
        },
        Arc::new(InstantAwake::default()),
    ))));
}

fn unmanaged_apps(shown: &Value) -> Vec<String> {
    shown["unmanaged"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["app"].as_str().unwrap().to_string())
        .collect()
}

/// B1, bug 7. An app Fly showed when it was left to the user (the token may see it but
/// not delete it) is recorded as seen; once the user deletes it, `deployment` sees the
/// 404 and drops the entry.
#[tokio::test]
async fn a_seen_unmanaged_app_is_dropped_once_deleted() {
    let s = Stack::provisioned().await;
    with_auto(&s);
    let old = s.deployment().unwrap().app;
    s.fly.fail_next("DELETE /v1/apps/*$", 403);
    let out = cmd(&s, "failover", json!({})).await;
    assert_eq!(out["path"], "graceful", "{out}");
    let shown = cmd(&s, "deployment", json!({})).await;
    assert_eq!(unmanaged_apps(&shown), vec![old.clone()], "{shown}");
    assert_eq!(shown["unmanaged"][0]["seen"], true, "{shown}");
    assert!(s.fly.apps().contains(&old));

    // The user deletes it by hand.
    s.deployer().p.compute.destroy_app(&old).await.unwrap();
    let shown = cmd(&s, "deployment", json!({})).await;
    assert!(unmanaged_apps(&shown).is_empty(), "{shown}");
}

/// B1, bug 7. A 404 does not prove an app never seen is gone (it may be in another
/// account): the entry stays until the user forgets it, which destroys nothing.
#[tokio::test]
async fn a_never_seen_entry_survives_a_404_until_forgotten() {
    let s = Stack::provisioned().await;
    with_auto(&s);
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            tx.add_unmanaged(
                "pds-elsewhere",
                "not in the configured Fly account",
                1,
                None,
            )
        })
        .unwrap();
    let shown = cmd(&s, "deployment", json!({})).await;
    assert_eq!(unmanaged_apps(&shown), vec!["pds-elsewhere"], "{shown}");
    assert_eq!(shown["unmanaged"][0]["seen"], false, "{shown}");

    let calls = s.fly.calls().len();
    cmd(&s, "unmanaged.forget", json!({"app": "pds-elsewhere"})).await;
    assert_eq!(s.fly.calls().len(), calls, "forget asks no provider");
    let shown = cmd(&s, "deployment", json!({})).await;
    assert!(unmanaged_apps(&shown).is_empty(), "{shown}");
    let e = s
        .daemon()
        .handle("unmanaged.forget".into(), json!({"app": "pds-elsewhere"}))
        .await
        .unwrap_err();
    assert!(e.contains("no unmanaged entry"), "{e}");
}

/// B1, bug 7. Forget refuses the current deployment's app and an app a pending
/// operation's journal names, and changes nothing.
#[tokio::test]
async fn forget_refuses_the_current_app_and_a_journalled_one() {
    let s = Stack::provisioned().await;
    let app = s.deployment().unwrap().app;
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            tx.add_unmanaged(&app, "left", 1, None)?;
            tx.add_unmanaged("pds-next", "left", 2, None)?;
            tx.set_deploy_journal(&DeployJournal {
                kind: DeployKind::Failover,
                stage: 3,
                data: json!({"dead": [{"app": "pds-next"}]}),
                waiting: true,
            })
        })
        .unwrap();
    for (a, why) in [
        (app.as_str(), "current deployment"),
        ("pds-next", "journal"),
    ] {
        let e = s
            .daemon()
            .handle("unmanaged.forget".into(), json!({ "app": a }))
            .await
            .unwrap_err();
        assert!(e.contains(why), "{a}: {e}");
    }
    let left = s.w.store.lock().unwrap().unmanaged().unwrap();
    assert_eq!(left.len(), 2, "{left:?}");
}

/// B1-R7. A `key <id>` entry is matched by its id: refused while the pending journal
/// names the key, or while it is the current deployment's key.
#[tokio::test]
async fn forget_refuses_a_key_the_journal_or_the_deployment_holds() {
    let s = Stack::provisioned().await;
    let key = s.deployment().unwrap().key_id;
    let live = format!("key {key}");
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            tx.add_unmanaged(&live, "left", 1, None)?;
            tx.add_unmanaged("key tid_123", "left", 2, None)?;
            tx.set_deploy_journal(&DeployJournal {
                kind: DeployKind::Failover,
                stage: 3,
                data: json!({"dead": [{"key_id": "tid_123"}]}),
                waiting: true,
            })
        })
        .unwrap();
    for (a, why) in [
        (live.as_str(), "current deployment"),
        ("key tid_123", "journal"),
    ] {
        let e = s
            .daemon()
            .handle("unmanaged.forget".into(), json!({ "app": a }))
            .await
            .unwrap_err();
        assert!(e.contains(why), "{a}: {e}");
    }
    let left = s.w.store.lock().unwrap().unmanaged().unwrap();
    assert_eq!(left.len(), 2, "{left:?}");
}

/// B1-R6. A seen entry goes on a 404 only from the org it was seen in: after the user
/// moves to another Fly account, that account's 404 says nothing of the old app.
#[tokio::test]
async fn a_seen_entry_survives_a_404_from_another_account() {
    let s = Stack::provisioned().await;
    with_auto(&s);
    let old = s.deployment().unwrap().app;
    s.fly.fail_next("DELETE /v1/apps/*$", 403);
    let out = cmd(&s, "failover", json!({})).await;
    assert_eq!(out["path"], "graceful", "{out}");
    let shown = cmd(&s, "deployment", json!({})).await;
    assert_eq!(unmanaged_apps(&shown), vec![old.clone()], "{shown}");
    assert_eq!(
        shown["unmanaged"][0]["seen_org"],
        support::cloud::FLY_ORG,
        "{shown}"
    );

    // Another account, which cannot see the old app.
    let fly2 = support::cloud::MockFly::start(s.cloud.clone(), s.w.clock.clone()).await;
    let mut d = s.deployer();
    d.p.compute = Arc::new(
        pdsswarm_device::provision::fly::Fly::new(
            &fly2.url,
            &format!("{}/graphql", fly2.url),
            &fly2.url,
            "org-b",
            zeroize::Zeroizing::new(support::cloud::FLY_TOKEN.into()),
        )
        .unwrap(),
    );
    with_auto_on(&s, d);
    let shown = cmd(&s, "deployment", json!({})).await;
    assert_eq!(unmanaged_apps(&shown), vec![old.clone()], "{shown}");
    assert!(
        s.fly.apps().contains(&old),
        "still running in the old account"
    );
}

/// System lookups, recorded.
#[derive(Default)]
struct Looked(std::sync::Mutex<Vec<String>>);

impl pdsswarm_device::identity::TxtLookup for Looked {
    fn txt<'a>(
        &'a self,
        name: &'a str,
    ) -> futures::future::BoxFuture<'a, Result<Vec<String>, String>> {
        self.0.lock().unwrap().push(name.to_string());
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// B1-R2. The `_atproto` record a handle change has just written is checked at the
/// zone's nameservers, not through the system resolver, which would cache its absence
/// for the zone's negative TTL while the record propagates.
#[tokio::test]
async fn set_handle_checks_its_new_txt_at_the_zones_nameservers() {
    let s = Stack::provisioned().await;
    with_auto(&s);
    let looked = Arc::new(Looked::default());
    s.daemon().set_txt(looked.clone());
    // The new record reaches the nameservers a little after it is written: they are
    // asked again, briefly, before the handle is warned about (B1-R2-1).
    s.net.answer_late("_atproto.bob.example.com", 2);
    let done = cmd(
        &s,
        "identity.set_handle",
        json!({"handle": "bob.example.com"}),
    )
    .await;
    assert!(looked.0.lock().unwrap().is_empty(), "{:?}", looked.0);
    assert_eq!(done["warnings"], json!([]), "{done}");
    // Outside the zone the user's own record is looked up as before.
    cmd(&s, "identity.set_handle", json!({"handle": "carol.test"})).await;
    assert_eq!(*looked.0.lock().unwrap(), vec!["_atproto.carol.test"]);
}

/// B1-R6-1. With no seen entry to prune, `deployment` does not ask Fly for its org.
#[tokio::test]
async fn deployment_asks_no_org_with_nothing_to_prune() {
    let s = Stack::provisioned().await;
    with_auto(&s);
    let before = s.fly.calls().len();
    cmd(&s, "deployment", json!({})).await;
    let graphql: Vec<_> = s.fly.calls()[before..]
        .iter()
        .filter(|c| c.path.contains("graphql"))
        .map(|c| c.path.clone())
        .collect();
    assert!(graphql.is_empty(), "{graphql:?}");
}

/// B1-R3-1. The CLI's loop sends a fast failover again, with the same `--region`,
/// after `identity.confirm` has published the rotation. A Machine that fell back to
/// another region of the geo (no capacity in the one asked for) must not turn that
/// re-send into a refusal, stranding a published rotation mid-failover.
#[tokio::test]
async fn a_confirmed_failover_goes_on_after_a_capacity_fallback() {
    use pdsswarm_device::commands;
    use pdsswarm_device::tty::ScriptedTty;
    let s = Stack::provisioned().await;
    let old = s.deployment().unwrap();
    s.fly.kill(&old.app);
    s.fly.capacity_error("iad");
    let daemon = s.daemon();
    daemon.set_auto(Some(Arc::new(Auto::new(
        s.deployer(),
        ProviderConfig {
            fly_org: "personal".into(),
            region: None,
            zone: ZONE.into(),
            relays: None,
            auto_failover_after_secs: 1800,
            drill_every_days: 7,
        },
        Arc::new(InstantAwake::default()),
    ))));
    daemon.treat_directory_as_public();
    let did = s.deployer().did;
    let before = s.w.vault.public_keys().repo;
    let tty = ScriptedTty::new([did.clone(), did.clone()]);
    let out = commands::ask_confirming(
        &tty,
        |c: String, a| {
            let d = daemon.clone();
            async move { d.handle(c, a).await }
        },
        "failover",
        json!({"fast": true, "region": "iad"}),
    )
    .await
    .unwrap();
    assert_eq!(out["path"], "fast", "{out}");
    assert_ne!(s.w.vault.public_keys().repo, before, "the repo key rotated");
    let dep = s.deployment().unwrap();
    assert_ne!(dep.app, old.app, "{out}");
    assert_eq!(dep.region, "ewr");
}

/// Mutants (B1 round 6): `pdsswarm provision` through the daemon (after a teardown)
/// provisions, in the region asked for.
#[tokio::test]
async fn provision_through_the_daemon_starts_in_the_region_asked() {
    let s = Stack::provisioned().await;
    s.daemon().set_auto(Some(Arc::new(Auto::new(
        s.deployer(),
        ProviderConfig {
            fly_org: "personal".into(),
            region: None,
            zone: ZONE.into(),
            relays: None,
            auto_failover_after_secs: 1800,
            drill_every_days: 7,
        },
        Arc::new(InstantAwake::default()),
    ))));
    let old = s.deployment().unwrap();
    cmd(&s, "teardown", json!({"typed": old.hostname})).await;
    assert!(s.deployment().is_none());
    let out = cmd(
        &s,
        "provision",
        json!({"hostname": HOSTNAME, "region": "lhr"}),
    )
    .await;
    let dep = s.deployment().expect("provisioned");
    assert_eq!(out["app"], json!(dep.app), "{out}");
    assert_eq!(dep.region, "lhr");
    assert_eq!(s.hostname_app().as_deref(), Some(dep.app.as_str()));
}

// ---------------------------------------------------------------------------
// Mutant survivors (B1 round 7): forget and prune.
// ---------------------------------------------------------------------------

/// B1-R7. Forget refuses the previous app and its key (the deployment still holds
/// them), and forgets what neither the deployment nor a pending journal names, even
/// while a journal is pending.
#[tokio::test]
async fn forget_refuses_the_previous_app_and_key_and_forgets_the_rest() {
    let s = Stack::provisioned().await;
    let mut dep = s.deployment().unwrap();
    dep.previous = Some(pdsswarm_device::store::PreviousApp {
        app: "pds-prev".into(),
        key_id: Some("tid_prev".into()),
        policy_arn: None,
    });
    s.w.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            tx.set_deployment(&dep)?;
            for a in ["pds-prev", "key tid_prev", "pds-other", "key tid_other"] {
                tx.add_unmanaged(a, "left", 1, None)?;
            }
            tx.set_deploy_journal(&DeployJournal {
                kind: DeployKind::Failover,
                stage: 3,
                data: json!({"dead": [{"app": "pds-next", "key_id": "tid_next"}]}),
                waiting: true,
            })
        })
        .unwrap();
    for a in ["pds-prev", "key tid_prev"] {
        let e = s
            .daemon()
            .handle("unmanaged.forget".into(), json!({ "app": a }))
            .await
            .unwrap_err();
        assert!(e.contains("current deployment"), "{a}: {e}");
    }
    for a in ["pds-other", "key tid_other"] {
        s.daemon()
            .handle("unmanaged.forget".into(), json!({ "app": a }))
            .await
            .unwrap_or_else(|e| panic!("{a}: {e}"));
    }
    let left: Vec<String> =
        s.w.store
            .lock()
            .unwrap()
            .unmanaged()
            .unwrap()
            .into_iter()
            .map(|u| u.app)
            .collect();
    assert_eq!(left, vec!["pds-prev", "key tid_prev"]);
}

/// B1-R6-1. An entry marked seen before `seen_org` existed has no org to prune from:
/// `deployment` does not ask Fly for its org on its account.
#[tokio::test]
async fn deployment_asks_no_org_for_a_legacy_seen_entry() {
    let s = Stack::provisioned().await;
    with_auto(&s);
    rusqlite::Connection::open(s.w.dev.dir.path().join("state").join("state.sqlite"))
        .unwrap()
        .execute(
            "INSERT OR REPLACE INTO kv (key, value) VALUES ('unmanaged', ?1)",
            [r#"[{"app":"pds-old","reason":"left","at":1,"seen":true}]"#],
        )
        .unwrap();
    let u = s.w.store.lock().unwrap().unmanaged().unwrap();
    assert_eq!(
        (u.len(), u[0].seen, u[0].seen_org.as_deref()),
        (1, true, None)
    );
    let before = s.fly.calls().len();
    let shown = cmd(&s, "deployment", json!({})).await;
    assert_eq!(unmanaged_apps(&shown), vec!["pds-old"], "{shown}");
    let graphql: Vec<_> = s.fly.calls()[before..]
        .iter()
        .filter(|c| c.path.contains("graphql"))
        .map(|c| c.path.clone())
        .collect();
    assert!(graphql.is_empty(), "{graphql:?}");
}

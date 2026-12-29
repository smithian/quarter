//! `pdsswarm tombstone` (spec § Ending an identity): identity only, the full DID typed
//! back, and the device treats the DID as ended once the directory confirms.

mod support;

use std::sync::Arc;

use pdsswarm_core::clock::Clock;
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_core::plc::{sign_op, sign_tombstone, update_from, PlcOp};
use pdsswarm_device::attach::{attach, AttachError, DidInfo};
use pdsswarm_device::client::RuntimeClient;
use pdsswarm_device::commands;
use pdsswarm_device::identity::{self, IdentityError};
use pdsswarm_device::ipc::Handler;
use pdsswarm_device::lease_driver::{DriverError, Tick};
use pdsswarm_device::recovery::RecoveryKey;
use pdsswarm_device::store::{DeployJournal, DeployKind, IdentityKind, Journal, Stage};
use pdsswarm_device::tty::ScriptedTty;
use pdsswarm_runtime::testkit::TestRuntime;
use reqwest::StatusCode;
use serde_json::json;
use support::identity::World;
use support::invariants::{at_rest, grants_next_tick};
use support::sweep::{block, text, IdRig, Sweep};
use support::*;

/// The DID made, a runtime attached to it, and a client for that runtime.
async fn attached() -> (World, TestRuntime, Arc<RuntimeClient>) {
    let w = World::new().await;
    let rt = w.runtime().await;
    let client = w.client(&rt);
    let keys = w.vault.public_keys();
    attach(
        &w.vault,
        &w.store,
        &client,
        &DidInfo {
            did: w.did.clone(),
            rotation_keys: vec![keys.rotation, w.recovery.did_key()],
            atproto_key: keys.repo,
        },
        DEVICE_ID,
        &*w.clock,
        LeaseConfig::default(),
        Some(json!({"password_hash": cheap_hash(PASSWORD)})),
    )
    .await
    .unwrap();
    w.clock.advance(10 * SEC);
    (w, rt, client)
}

/// Tick until the runtime holds a lease (past the attach's wait of length + skew).
async fn leased(w: &World, client: &Arc<RuntimeClient>) {
    let driver = w.driver(client.clone());
    loop {
        match driver.tick().await.unwrap() {
            Tick::Waiting { until } => w.clock.advance(until - w.clock.now_micros()),
            Tick::Renewed { .. } => return,
            t => panic!("{t:?}"),
        }
    }
}

async fn data_status(w: &World) -> StatusCode {
    reqwest::get(format!("{}/{}/data", w.plc.url, w.did))
        .await
        .unwrap()
        .status()
}

/// Every refusal the ended state makes, with nothing signed by any of them.
async fn assert_ended(w: &World, client: &Arc<RuntimeClient>) {
    let rec = w
        .store
        .lock()
        .unwrap()
        .tombstoned()
        .unwrap()
        .expect("ended");
    assert_eq!(rec.did, w.did);
    let signs = w.dev.hw.sign_count();
    // Commit signing is not counted by sign_count (N2): the replica's head and rev.
    let replica = w.store.lock().unwrap().replica_head().unwrap();
    let ctx = w.ctx(Some(client.clone()));
    let tombstoned = |r: &Result<identity::Done, IdentityError>| matches!(r, Err(IdentityError::Tombstoned { did, .. }) if *did == w.did);
    let r = identity::set_handle(&ctx, "carol.test").await;
    assert!(tombstoned(&r), "{r:?}");
    let mut ctx = w.ctx(Some(client.clone()));
    let driver = w.driver(client.clone());
    ctx.lease = Some(driver.clone());
    let r = identity::rotate_repo_key(&ctx, false).await;
    assert!(tombstoned(&r), "{r:?}");
    let r = identity::rotate_repo_key(&ctx, true).await;
    assert!(tombstoned(&r), "{r:?}");
    let r = identity::tombstone(&ctx, &w.did).await;
    assert!(tombstoned(&r), "{r:?}");
    assert!(matches!(
        identity::tombstone_ask(&ctx).await,
        Err(IdentityError::Tombstoned { .. })
    ));
    // The lease driver grants nothing, signs nothing, queues nothing.
    assert_eq!(
        driver.tick().await.unwrap(),
        Tick::Tombstoned(w.did.clone())
    );
    assert!(matches!(
        driver.write(vec![post("after")]).await,
        Err(DriverError::Tombstoned { .. })
    ));
    assert!(matches!(
        driver.resign_for_rotation().await,
        Err(DriverError::Tombstoned { .. })
    ));
    assert!(w.store.lock().unwrap().queued().unwrap().is_empty());
    assert!(w.journal().is_none());
    assert_eq!(w.dev.hw.sign_count(), signs, "nothing signed");
    assert_eq!(
        w.store.lock().unwrap().replica_head().unwrap(),
        replica,
        "no commit"
    );
}

/// Create, tombstone: the directory answers 410, and the device grants no lease, signs
/// no commit and starts no identity operation for the DID.
#[tokio::test]
async fn tombstone_ends_the_did_on_the_device() {
    let (w, _rt, client) = attached().await;
    let driver = w.driver(client.clone());
    let before = driver.tick().await.unwrap();
    assert_ne!(before, Tick::Tombstoned(w.did.clone()));
    let ctx = w.ctx(Some(client.clone()));
    let ask = identity::tombstone_ask(&ctx).await.unwrap();
    assert_eq!(ask.did, w.did);
    assert!(
        ask.warning.contains("not even the 72 h window"),
        "{}",
        ask.warning
    );
    let head = w.plc_client().state(&w.did).await.unwrap().head;
    let signs = w.dev.hw.sign_count();
    let done = identity::tombstone(&ctx, &w.did).await.unwrap();
    assert_eq!(
        w.dev.hw.sign_count(),
        signs + 1,
        "one signature, by Touch ID"
    );
    let ops = w.plc.ops(&w.did);
    let last = ops.last().unwrap();
    assert_eq!(last.cid, done.cid);
    match &last.op {
        PlcOp::Tombstone(t) => assert_eq!(t.prev, head.to_string()),
        other => panic!("{other:?}"),
    }
    assert_eq!(data_status(&w).await, StatusCode::GONE);
    let rec = w.store.lock().unwrap().tombstoned().unwrap().unwrap();
    assert_eq!(rec.op_cid, done.cid.to_string());
    assert_eq!(rec.created_at, last.created_at);
    assert_eq!(rec.signer, w.vault.public_keys().rotation);
    assert_eq!(rec.rank, 0);
    // The identity state stays, for `status`.
    assert_eq!(w.identity().unwrap().did, w.did);
    assert_ended(&w, &client).await;
}

/// Cut off and past the runtime's lease, the device would take the lease itself and
/// sign its queued ops; tombstoned, it does neither.
#[tokio::test]
async fn no_self_lease_or_takeover_after_a_tombstone() {
    let (w, rt, client) = attached().await;
    let driver = w.driver(client.clone());
    driver.tick().await.unwrap();
    // Queued before the end, while the runtime was away.
    w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.queue(&post("queued"), w.clock.now_micros()))
        .unwrap();
    identity::tombstone(&w.ctx(Some(client.clone())), &w.did)
        .await
        .unwrap();
    rt.cut();
    w.clock.advance(48 * 3600 * SEC);
    let issuer = json!(w.store.lock().unwrap().issuer_state().unwrap());
    let signs = w.dev.hw.sign_count();
    assert_eq!(
        driver.tick().await.unwrap(),
        Tick::Tombstoned(w.did.clone())
    );
    assert!(matches!(
        driver.write(vec![post("cut-off")]).await,
        Err(DriverError::Tombstoned { .. })
    ));
    assert_eq!(w.dev.hw.sign_count(), signs, "no lease, no commit");
    assert_eq!(
        json!(w.store.lock().unwrap().issuer_state().unwrap()),
        issuer
    );
    let (commits, _) = w.store.lock().unwrap().provisional().unwrap();
    assert!(commits.is_empty());
}

/// The ended state is in the store: a new process (vault and store read again) still
/// refuses everything, and nothing clears it.
#[tokio::test]
async fn ended_state_survives_a_restart() {
    let (mut w, _rt, client) = attached().await;
    identity::tombstone(&w.ctx(Some(client.clone())), &w.did)
        .await
        .unwrap();
    w.reopen();
    // Unattended paths never ask for Touch ID.
    w.dev.hw.forbid_presence(true);
    assert!(identity::resume(&w.ctx(Some(client.clone())))
        .await
        .unwrap()
        .is_none());
    assert_ended(&w, &client).await;
    w.dev.hw.forbid_presence(false);
}

/// A mistyped DID refuses before anything is signed, on the CLI's terminal and in the
/// operation itself (so no caller of the daemon skips it).
#[tokio::test]
async fn mistyped_did_signs_nothing() {
    let (w, _rt, client) = attached().await;
    let ctx = w.ctx(Some(client.clone()));
    let ask = serde_json::to_value(identity::tombstone_ask(&ctx).await.unwrap()).unwrap();
    let signs = w.dev.hw.sign_count();
    let ops = w.plc.ops(&w.did).len();
    let near = format!("{}x", w.did);
    for typed in [
        "",
        "yes",
        "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
        near.as_str(),
        &w.did[..w.did.len() - 1],
    ] {
        let tty = ScriptedTty::new([typed]);
        let e = commands::confirm_tombstone_did(&tty, &ask).unwrap_err();
        assert!(e.contains("nothing was signed"), "{e}");
        let r = identity::tombstone(&ctx, typed).await;
        assert!(
            matches!(&r, Err(IdentityError::DidMismatch { expected }) if *expected == w.did),
            "{r:?}"
        );
    }
    // The prompt says what the tombstone does, and the right DID passes it.
    let tty = ScriptedTty::new([format!("  {}  ", w.did)]);
    let args = commands::confirm_tombstone_did(&tty, &ask).unwrap();
    assert_eq!(args, json!({"did": w.did}));
    let shown = tty.shown().join("\n");
    assert!(shown.contains("not even the 72 h window"), "{shown}");
    assert!(shown.contains(&w.did), "{shown}");
    assert_eq!(w.dev.hw.sign_count(), signs, "nothing signed");
    assert_eq!(w.plc.ops(&w.did).len(), ops, "nothing sent");
    assert!(w.journal().is_none());
    assert!(w.store.lock().unwrap().tombstoned().unwrap().is_none());
}

/// Put a stranger's key first in the DID's rotation keys (signed by this device), so
/// this device's key is `rotationKeys[1]`. Returns the stranger's key.
async fn demote(w: &World) -> SigningKey {
    let stranger = SigningKey::from_bytes(KeyAlg::P256, &[42u8; 32]).unwrap();
    let state = w.plc_client().state(&w.did).await.unwrap();
    let mut op = update_from(&state);
    op.rotation_keys.insert(0, stranger.public().to_did_key());
    let signed = sign_op(op, &*w.vault.rotation_signer("demote")).unwrap();
    w.clock.advance(10 * SEC);
    w.plc_client().submit(&w.did, &signed).await.unwrap();
    w.clock.advance(10 * SEC);
    stranger
}

/// Only a final tombstone is signed (spec, decided 2026-12-25): a device whose key is
/// not `rotationKeys[0]` signs none, and says to ask the primary.
#[tokio::test]
async fn tombstone_refused_unless_first_key() {
    let (w, _rt, client) = attached().await;
    demote(&w).await;
    let ctx = w.ctx(Some(client.clone()));
    let signs = w.dev.hw.sign_count();
    let ops = w.plc.ops(&w.did).len();
    for e in [
        identity::tombstone_ask(&ctx).await.unwrap_err(),
        identity::tombstone(&ctx, &w.did).await.unwrap_err(),
    ] {
        assert!(e.to_string().contains("not rotationKeys[0]"), "{e}");
    }
    assert_eq!(w.dev.hw.sign_count(), signs, "nothing signed");
    assert_eq!(w.plc.ops(&w.did).len(), ops);
    assert!(w.journal().is_none());
}

/// The one warning says the tombstone is final.
#[test]
fn warning_says_final() {
    let w = identity::tombstone_warning("did:plc:x");
    assert!(w.contains("rotationKeys[0]") && w.contains("final"), "{w}");
    assert!(w.contains("not even the 72 h window"), "{w}");
    assert!(w.contains("did:plc:x"), "{w}");
}

/// A first send after a terminal confirmation is not a resend (S2): an operation signed
/// by a key other than `rotationKeys[0]` (here a handle change by a demoted device),
/// confirmed on the CLI and continued through `resume`, is sent, not dropped as
/// foreign.
#[tokio::test]
async fn first_send_after_confirmation_is_not_a_resend() {
    let (w, _rt, client) = attached().await;
    demote(&w).await;
    let mut ctx = w.ctx(Some(client.clone()));
    ctx.plc = w.plc_client().strict();
    let ops = w.plc.ops(&w.did).len();
    let r = identity::set_handle(&ctx, "bob.test").await;
    assert!(
        matches!(r, Err(IdentityError::NeedsConfirmation { .. })),
        "{r:?}"
    );
    let pending = identity::pending_confirmation(&w.store).unwrap().unwrap();
    let tty = ScriptedTty::new([w.did.clone()]);
    let cid = commands::confirm_pending(&tty, &pending).unwrap();
    identity::record_confirmation(&w.store, &cid).unwrap();
    let done = identity::resume(&ctx).await.unwrap().unwrap();
    assert_eq!(done.cid.to_string(), cid);
    assert_eq!(w.plc.ops(&w.did).len(), ops + 1, "sent");
    assert_eq!(w.identity().unwrap().handle.as_deref(), Some("bob.test"));
    assert!(w.journal().is_none());
}

/// A true resend keeps the rule: an operation by a non-first key whose send was tried
/// before a restart, and is missing from the log, is not sent again.
#[tokio::test]
async fn true_resend_by_a_lower_key_is_blocked() {
    let (w, _rt, client) = attached().await;
    demote(&w).await;
    let state = w.plc_client().state(&w.did).await.unwrap();
    let mut op = update_from(&state);
    op.also_known_as = vec!["at://bob.test".into()];
    let signed = sign_op(op, &*w.vault.rotation_signer("t")).unwrap();
    let j = Journal {
        kind: IdentityKind::Handle,
        did: Some(w.did.clone()),
        op: signed.into(),
        stage: Stage::Signed,
        data: json!({"handle": "bob.test", "submit_attempted": true}),
        plc: Some(w.plc_client().base().to_string()),
        confirmed: None,
    };
    w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_journal(&j))
        .unwrap();
    let ops = w.plc.ops(&w.did).len();
    let r = identity::resume(&w.ctx(Some(client.clone()))).await;
    assert!(matches!(r, Err(IdentityError::Foreign { .. })), "{r:?}");
    assert_eq!(w.plc.ops(&w.did).len(), ops, "not resent");
    assert!(w.journal().is_none());
}

/// A sent operation that a higher key nullifies is dropped, with what overrode it
/// named, instead of leaving every later operation busy (S4).
#[tokio::test]
async fn nullified_while_submitted_is_dropped() {
    let (w, _rt, client) = attached().await;
    let stranger = demote(&w).await;
    let state = w.plc_client().state(&w.did).await.unwrap();
    let mut op = update_from(&state);
    op.also_known_as = vec!["at://bob.test".into()];
    let mine = sign_op(op, &*w.vault.rotation_signer("t")).unwrap();
    w.plc_client().submit(&w.did, &mine).await.unwrap();
    let j = Journal {
        kind: IdentityKind::Handle,
        did: Some(w.did.clone()),
        op: mine.clone().into(),
        stage: Stage::Submitted,
        data: json!({"handle": "bob.test"}),
        plc: Some(w.plc_client().base().to_string()),
        confirmed: None,
    };
    w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_journal(&j))
        .unwrap();
    w.clock.advance(10 * SEC);
    let over = sign_op(update_from(&state), &stranger).unwrap();
    w.plc_client().submit(&w.did, &over).await.unwrap();
    let ctx = w.ctx(Some(client.clone()));
    let e = identity::resume(&ctx).await.unwrap_err();
    match &e {
        IdentityError::Nullified { cid, by } => {
            assert_eq!(*cid, mine.cid().unwrap().to_string());
            assert!(by.contains(&over.cid().unwrap().to_string()), "{by}");
            assert!(by.contains(&stranger.public().to_did_key()), "{by}");
        }
        other => panic!("{other:?}"),
    }
    assert!(w.journal().is_none(), "not busy forever");
    assert!(identity::resume(&ctx).await.unwrap().is_none());
}

/// Signed for a public directory and journalled, then the process stops before the
/// tombstone is sent: the next process sends the same operation, without a second
/// signature and without Touch ID.
#[tokio::test]
async fn crash_after_signing_resends_the_same_tombstone() {
    let (mut w, _rt, client) = attached().await;
    let mut ctx = w.ctx(Some(client.clone()));
    ctx.plc = w.plc_client().strict();
    let ops = w.plc.ops(&w.did).len();
    let r = identity::tombstone(&ctx, &w.did).await;
    assert!(
        matches!(r, Err(IdentityError::NeedsConfirmation { .. })),
        "{r:?}"
    );
    let j = w.journal().expect("journalled");
    assert_eq!(j.kind, IdentityKind::Tombstone);
    assert_eq!(j.stage, Stage::Signed);
    assert!(j.op.is_tombstone());
    assert_eq!(j.data["typed_did"], json!(w.did));
    let cid = j.op.cid().unwrap();
    assert_eq!(w.plc.ops(&w.did).len(), ops, "not sent");
    // The pending confirmation types the DID and is bound to the tombstone's CID.
    let pending = identity::pending_confirmation(&w.store).unwrap().unwrap();
    assert_eq!(pending["typed"], json!(w.did));
    assert_eq!(pending["cid"], json!(cid.to_string()));
    // Not yet ended: nothing is recorded until the directory confirms.
    assert!(w.store.lock().unwrap().tombstoned().unwrap().is_none());

    w.reopen();
    w.dev.hw.forbid_presence(true);
    let signs = w.dev.hw.sign_count();
    let mut ctx = w.ctx(Some(client.clone()));
    ctx.plc = w.plc_client().strict();
    // Unconfirmed, a resume only asks again.
    let r = identity::resume(&ctx).await;
    assert!(
        matches!(r, Err(IdentityError::NeedsConfirmation { .. })),
        "{r:?}"
    );
    let tty = ScriptedTty::new([w.did.clone()]);
    let confirmed = commands::confirm_pending(&tty, &pending).unwrap();
    assert_eq!(confirmed, cid.to_string());
    identity::record_confirmation(&w.store, &confirmed).unwrap();
    let done = identity::resume(&ctx).await.unwrap().unwrap();
    assert_eq!(done.cid, cid);
    assert_eq!(w.dev.hw.sign_count(), signs, "no second signature");
    let log = w.plc.ops(&w.did);
    assert_eq!(log.len(), ops + 1);
    assert_eq!(log.last().unwrap().cid, cid, "the same operation");
    assert!(w.journal().is_none());
    assert_eq!(
        w.store
            .lock()
            .unwrap()
            .tombstoned()
            .unwrap()
            .unwrap()
            .op_cid,
        cid.to_string()
    );
    w.dev.hw.forbid_presence(false);
}

/// Sent but not confirmed (the process stopped at `Submitted`): the next process finds
/// it in the audit log and records the end, signing nothing.
#[tokio::test]
async fn sent_but_unconfirmed_tombstone_resumes() {
    let (mut w, _rt, client) = attached().await;
    let state = w.plc_client().state(&w.did).await.unwrap();
    let t = sign_tombstone(
        &state.head.to_string(),
        &*w.vault.rotation_signer("test tombstone"),
    )
    .unwrap();
    w.plc_client().submit(&w.did, &t).await.unwrap();
    let j = Journal {
        kind: IdentityKind::Tombstone,
        did: Some(w.did.clone()),
        op: t.clone().into(),
        stage: Stage::Submitted,
        data: json!({
            "typed_did": w.did,
            "signer": w.vault.public_keys().rotation,
            "rank": 0,
        }),
        plc: Some(w.plc_client().base().to_string()),
        confirmed: None,
    };
    w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_journal(&j))
        .unwrap();
    // Journalled but not confirmed: the driver still runs (as for any pending
    // operation); only the confirmed end stops it.
    assert!(w.store.lock().unwrap().tombstoned().unwrap().is_none());
    w.reopen();
    w.dev.hw.forbid_presence(true);
    let signs = w.dev.hw.sign_count();
    let done = identity::resume(&w.ctx(Some(client.clone())))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(done.cid, t.cid().unwrap());
    assert_eq!(w.dev.hw.sign_count(), signs);
    w.dev.hw.forbid_presence(false);
    assert_ended(&w, &client).await;
}

/// No rebuild for an ended DID (S3): `attach::rebuild` onto a fresh runtime refuses
/// before anything reaches it, and the fresh runtime holds no repo for the DID.
#[tokio::test]
async fn rebuild_refused_after_a_tombstone() {
    let (w, _rt, client) = attached().await;
    w.driver(client.clone()).tick().await.unwrap();
    let rt2 = w.runtime().await;
    identity::tombstone(&w.ctx(Some(client.clone())), &w.did)
        .await
        .unwrap();
    w.clock.advance(60 * SEC);
    let c2 = w.client(&rt2);
    let signs = w.dev.hw.sign_count();
    let r = pdsswarm_device::attach::rebuild(
        &w.vault,
        &w.store,
        &c2,
        &w.info(),
        DEVICE_ID,
        &*w.clock,
        LeaseConfig::default(),
    )
    .await;
    assert!(
        matches!(&r, Err(AttachError::Tombstoned { did, .. }) if *did == w.did),
        "{r:?}"
    );
    assert_eq!(w.dev.hw.sign_count(), signs, "nothing signed");
    assert!(c2.identity().await.unwrap().needs_lease, "nothing granted");
}

/// A tombstone does not start while a failover is journalled, even one waiting for a
/// lease (N5, a call made in review): nothing is signed.
#[tokio::test]
async fn tombstone_refused_while_a_failover_is_journalled() {
    let (w, _rt, client) = attached().await;
    let ctx = w.ctx(Some(client.clone()));
    for waiting in [false, true] {
        w.store
            .lock()
            .unwrap()
            .transaction(|tx| {
                tx.set_deploy_journal(&DeployJournal {
                    kind: DeployKind::Failover,
                    stage: 3,
                    data: json!({}),
                    waiting,
                })
            })
            .unwrap();
        let signs = w.dev.hw.sign_count();
        for e in [
            identity::tombstone_ask(&ctx).await.unwrap_err(),
            identity::tombstone(&ctx, &w.did).await.unwrap_err(),
        ] {
            assert!(
                matches!(e, IdentityError::Deploying(ref m) if m.contains("failover")),
                "{e}"
            );
        }
        assert_eq!(w.dev.hw.sign_count(), signs, "nothing signed");
        assert!(w.journal().is_none());
    }
    w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.clear_deploy_journal())
        .unwrap();
    identity::tombstone(&ctx, &w.did).await.unwrap();
}

/// Once the directory confirms the tombstone, the leased runtime is asked to release
/// (spec, decided 2026-12-25): it stops signing at once, not when its lease runs out.
#[tokio::test]
async fn confirmed_tombstone_releases_the_runtime() {
    let (w, _rt, client) = attached().await;
    leased(&w, &client).await;
    assert!(!client.identity().await.unwrap().needs_lease, "leased");
    identity::tombstone(&w.ctx(Some(client.clone())), &w.did)
        .await
        .unwrap();
    assert!(
        client.identity().await.unwrap().needs_lease,
        "released at once"
    );
}

/// The release is best effort: an unreachable runtime leaves the tombstone recorded.
#[tokio::test]
async fn unreachable_runtime_still_leaves_the_tombstone_recorded() {
    let (w, rt, client) = attached().await;
    leased(&w, &client).await;
    rt.cut();
    let done = identity::tombstone(&w.ctx(Some(client.clone())), &w.did)
        .await
        .unwrap();
    let rec = w.store.lock().unwrap().tombstoned().unwrap().unwrap();
    assert_eq!(rec.op_cid, done.cid.to_string());
    assert!(w.journal().is_none());
    assert_eq!(data_status(&w).await, StatusCode::GONE);
}

// ---- crash sweeps ----

/// An attached world for a tombstone sweep, keeping its runtime up.
struct TRig {
    r: IdRig,
    _rt: TestRuntime,
}

async fn trig(lost_reply: bool) -> TRig {
    let (w, rt, client) = attached().await;
    if lost_reply {
        w.plc.fail_next_post();
    }
    let mut r = IdRig::new(w);
    r.runtime = Some(client);
    TRig { r, _rt: rt }
}

async fn tombstone_run(t: &TRig) -> Result<(), String> {
    text(identity::tombstone(&t.r.ctx(), &t.r.w.did).await)
}

/// The next run, later (so anything it did after the tombstone has a later time, which
/// I6 sees): the journal's resume, or the command again unless it took.
async fn tombstone_next(t: &TRig) -> Result<(), String> {
    t.r.w.clock.advance(SEC);
    if t.r.journalled() {
        return t.r.resume().await;
    }
    if t.r.w.store.lock().unwrap().tombstoned().unwrap().is_some() {
        return Ok(());
    }
    tombstone_run(t).await
}

/// The first run, and the next if it failed on the lost reply rather than a cut.
async fn tombstone_then_next(t: &TRig) -> Result<(), String> {
    match tombstone_run(t).await {
        Ok(()) => Ok(()),
        Err(_) if t.r.not_cut() => tombstone_next(t).await,
        Err(e) => Err(e),
    }
}

fn tombstone_check(t: &TRig) {
    // Later still, the lease driver tries to grant: it must not (I6 then sees any lease
    // it issued anyway, dated after the tombstone).
    t.r.w.clock.advance(SEC);
    let driver = t.r.w.driver(t.r.runtime.clone().unwrap());
    assert!(
        !block(grants_next_tick(&driver)),
        "no grant after a tombstone"
    );
    let view = t.r.view().tombstoned();
    at_rest(&t.r.w.store, &t.r.w.plc, &t.r.w.did, &view);
    let ops = t.r.w.plc.ops(&t.r.w.did);
    assert_eq!(ops.len(), t.r.from_op + 1, "one tombstone");
    assert!(matches!(ops.last().unwrap().op, PlcOp::Tombstone(_)));
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_tombstone() {
    let swept = Sweep::new("tombstone", true)
        .run(
            || trig(false),
            |t: &TRig| t.r.w.store.clone(),
            |t| Box::pin(tombstone_run(t)),
            |t| Box::pin(tombstone_next(t)),
            |t, _| tombstone_check(t),
        )
        .await;
    eprintln!("sweep tombstone: {swept:?}");
}

/// The directory takes the tombstone and the reply is lost.
#[tokio::test(flavor = "multi_thread")]
async fn sweep_tombstone_lost_reply() {
    let swept = Sweep::new("tombstone lost_reply", true)
        .run(
            || trig(true),
            |t: &TRig| t.r.w.store.clone(),
            |t| Box::pin(tombstone_then_next(t)),
            |t| Box::pin(tombstone_next(t)),
            |t, _| tombstone_check(t),
        )
        .await;
    eprintln!("sweep tombstone lost_reply: {swept:?}");
}

/// Wait (up to 5 s) until `d`'s follower has stopped.
async fn until_not_following(d: &pdsswarm_device::daemon::Daemon) {
    for _ in 0..500 {
        if !d.following().await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the follower never stopped");
}

/// Wait (up to 5 s) until `d` follows its runtime.
async fn until_following(d: &pdsswarm_device::daemon::Daemon) {
    for _ in 0..500 {
        if d.following().await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("never following");
}

/// Decision 9 (2026-12-28): a tombstone this device made idles the daemon even with
/// its deployment still recorded (a teardown after it skips the replica check), and
/// the running follower stops.
#[tokio::test]
async fn a_tombstoned_did_is_idle_with_its_deployment_still_recorded() {
    use support::deploy::Stack;
    let s = Stack::provisioned().await;
    let d = s.daemon();
    until_following(&d).await;
    let done = d
        .handle("identity.tombstone".into(), json!({"did": s.w.did}))
        .await
        .unwrap();
    assert_eq!(done["did"], json!(s.w.did), "{done}");
    assert!(s.deployment().is_some());
    assert!(d.idle());
    until_not_following(&d).await;
}

/// The tombstone that waited for the CLI's confirmation is recorded by
/// `identity.confirm`: the follower stops then (B2-P3).
#[tokio::test]
async fn a_confirmed_tombstone_stops_the_follower() {
    use support::deploy::Stack;
    let s = Stack::provisioned().await;
    let d = s.daemon();
    d.treat_directory_as_public();
    until_following(&d).await;
    let v = d
        .handle("identity.tombstone".into(), json!({"did": s.w.did}))
        .await
        .unwrap();
    let ask = v["needs_confirmation"].clone();
    assert!(!ask.is_null(), "{v}");
    assert!(!d.idle());
    let cid = commands::confirm_pending(&ScriptedTty::new([s.w.did.clone()]), &ask).unwrap();
    let done = d
        .handle("identity.confirm".into(), json!({ "cid": cid }))
        .await
        .unwrap();
    assert_eq!(done["did"], json!(s.w.did), "{done}");
    assert!(d.idle());
    until_not_following(&d).await;
}

/// A confirmed tombstone finished by `identity.resume` stops the follower too
/// (B2-P3).
#[tokio::test]
async fn a_resumed_tombstone_stops_the_follower() {
    use support::deploy::Stack;
    let s = Stack::provisioned().await;
    let d = s.daemon();
    d.treat_directory_as_public();
    until_following(&d).await;
    let v = d
        .handle("identity.tombstone".into(), json!({"did": s.w.did}))
        .await
        .unwrap();
    let ask = v["needs_confirmation"].clone();
    assert!(!ask.is_null(), "{v}");
    let cid = commands::confirm_pending(&ScriptedTty::new([s.w.did.clone()]), &ask).unwrap();
    identity::record_confirmation(&s.w.store, &cid).unwrap();
    d.handle("identity.resume".into(), json!({})).await.unwrap();
    assert!(d.idle());
    until_not_following(&d).await;
}

/// B2-R2: a tombstoned DID's daemon is idle, so status warns of no runtime: no
/// failover would be taken for it.
#[tokio::test]
async fn a_tombstone_ends_the_runtime_warnings() {
    use support::deploy::Stack;
    let s = Stack::provisioned().await;
    let d = s.daemon();
    let dep = s.deployment().unwrap();
    s.fly
        .runtime(&dep.app)
        .unwrap()
        .report_version(Some("0.3.0"));
    d.check_saved_runtime().await;
    let status = d.status().await.unwrap();
    assert_eq!(status["warnings"].as_array().unwrap().len(), 1, "{status}");
    d.handle("identity.tombstone".into(), json!({"did": s.w.did}))
        .await
        .unwrap();
    assert!(d.idle());
    assert_eq!(d.status().await.unwrap()["warnings"], json!([]));
    // Nor does a check after the tombstone warn.
    d.check_saved_runtime().await;
    assert_eq!(d.status().await.unwrap()["warnings"], json!([]));
}

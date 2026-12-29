//! Creating an account: genesis with the recovery key last, and "created in the same
//! run" lasting until the first attach (plan 4a, Task 5).

mod support;

use std::sync::{Arc, Mutex};

use pdsswarm_core::crypto::{KeyAlg, Signer, SigningKey};
use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_core::plc::UnsignedOp;
use pdsswarm_device::attach::{attach, DidInfo};
use pdsswarm_device::identity::{self, check_op, IdentityError};
use pdsswarm_device::lease_driver::{LeaseDriver, Tick};
use pdsswarm_device::plc::{Gate, PlcClient};
use pdsswarm_device::recovery::RecoveryKey;
use pdsswarm_device::replica::Replica;
use pdsswarm_device::store::{Stage, Store};
use pdsswarm_device::tty::ScriptedTty;
use pdsswarm_runtime::testkit::{self, TestRuntime};
use serde_json::json;
use support::identity::World;
use support::sweep::{text, IdRig, Sweep};
use support::*;

const DAY: u64 = 24 * 3600 * SEC;

fn endpoint() -> reqwest::Url {
    format!("https://{}", testkit::HOSTNAME).parse().unwrap()
}

async fn create(w: &mut World) -> String {
    let did = identity::create(&w.ctx(None), &w.recovery, "Alice.Test", &endpoint())
        .await
        .unwrap();
    w.did = did.clone();
    did
}

fn info(w: &World) -> DidInfo {
    let id = w.identity().unwrap();
    DidInfo {
        did: id.did,
        rotation_keys: id.rotation_keys,
        atproto_key: id.atproto_key,
    }
}

async fn attach_to(w: &World, store: &Arc<Mutex<Store>>, rt: &TestRuntime) {
    attach(
        &w.vault,
        store,
        &w.client(rt),
        &info(w),
        DEVICE_ID,
        &*w.clock,
        LeaseConfig::default(),
        Some(json!({"password_hash": cheap_hash(PASSWORD)})),
    )
    .await
    .unwrap();
}

fn driver(w: &World, store: &Arc<Mutex<Store>>, rt: &TestRuntime) -> LeaseDriver {
    let client = w.client(rt);
    let replica = Arc::new(Replica::new(
        store.clone(),
        client.clone(),
        w.vault.repo_signer().public(),
        w.clock.clone(),
    ));
    LeaseDriver::new(
        w.vault.clone(),
        store.clone(),
        client,
        replica,
        w.clock.clone(),
        LeaseConfig::default(),
        DEVICE_ID,
        info(w).rotation_keys,
    )
    .unwrap()
}

#[tokio::test]
async fn create_then_attach_leases_at_once() {
    let mut w = World::bare().await;
    let did = create(&mut w).await;
    assert!(did.starts_with("did:plc:"));
    let m = w.store.lock().unwrap().created_genesis().unwrap().unwrap();
    assert_eq!(m.did, did);
    assert_eq!(m.op_cid, w.plc.ops(&did)[0].cid.to_string());
    assert!(w.journal().is_none());

    let rt = w.runtime().await;
    attach_to(&w, &w.store, &rt).await;
    let d = driver(&w, &w.store, &rt);
    assert!(
        matches!(d.tick().await.unwrap(), Tick::Renewed { .. }),
        "no wait for a DID this device just made"
    );
}

#[tokio::test]
async fn create_marker_survives_restart() {
    let mut w = World::bare().await;
    let did = create(&mut w).await;
    // A new process, days later.
    let store = Arc::new(Mutex::new(
        Store::open(&w.dev.dir.path().join("state")).unwrap(),
    ));
    w.clock.advance(3 * DAY);
    assert_eq!(
        store
            .lock()
            .unwrap()
            .created_genesis()
            .unwrap()
            .unwrap()
            .did,
        did
    );
    let rt = w.runtime().await;
    attach_to(&w, &store, &rt).await;
    let d = driver(&w, &store, &rt);
    assert!(matches!(d.tick().await.unwrap(), Tick::Renewed { .. }));
}

#[tokio::test]
async fn marker_cleared_by_first_attach() {
    let mut w = World::bare().await;
    create(&mut w).await;
    let rt = w.runtime().await;
    attach_to(&w, &w.store, &rt).await;
    assert!(w.store.lock().unwrap().created_genesis().unwrap().is_none());

    // The lease state is lost; a rebuild onto a fresh runtime must now wait.
    rusqlite::Connection::open(w.dev.dir.path().join("state").join("state.sqlite"))
        .unwrap()
        .execute(
            "DELETE FROM kv WHERE key IN ('issuer_state', 'holder_state')",
            [],
        )
        .unwrap();
    rt.cut();
    let fresh = w.runtime().await;
    pdsswarm_device::attach::rebuild(
        &w.vault,
        &w.store,
        &w.client(&fresh),
        &info(&w),
        DEVICE_ID,
        &*w.clock,
        LeaseConfig::default(),
    )
    .await
    .unwrap();
    let d = driver(&w, &w.store, &fresh);
    assert!(
        matches!(d.tick().await.unwrap(), Tick::Waiting { .. }),
        "the marker is gone: an unknown lease may exist"
    );
}

#[tokio::test]
async fn genesis_has_recovery_key_last() {
    let mut w = World::bare().await;
    let did = create(&mut w).await;
    let ops = w.plc.ops(&did);
    assert_eq!(ops.len(), 1);
    let op = &ops[0].op.operation().expect("a plc_operation").op;
    let keys = w.vault.public_keys();
    assert_eq!(
        op.rotation_keys,
        vec![keys.rotation.clone(), w.recovery.did_key()]
    );
    assert_eq!(op.verification_methods["atproto"], keys.repo);
    assert_eq!(op.also_known_as, vec!["at://alice.test".to_string()]);
    assert_eq!(
        op.services["atproto_pds"].endpoint,
        format!("https://{}", testkit::HOSTNAME)
    );
    assert_eq!(op.services["atproto_pds"].kind, "AtprotoPersonalDataServer");
    let id = w.identity().unwrap();
    assert_eq!(id.did, did);
    assert_eq!(id.recovery_key, Some(w.recovery.did_key()));
    assert_eq!(id.handle.as_deref(), Some("alice.test"));
    assert_eq!(id.atproto_key, keys.repo);
    // A second create on this device is refused.
    let err = identity::create(&w.ctx(None), &w.recovery, "bob.test", &endpoint())
        .await
        .unwrap_err();
    assert!(matches!(err, IdentityError::Check(_)), "{err}");
    assert_eq!(w.plc.ops(&did).len(), 1);
}

/// A recovery key whose signer is not the key it names.
struct Mismatched(SigningKey, String);

impl RecoveryKey for Mismatched {
    fn did_key(&self) -> String {
        self.1.clone()
    }
    fn signer(&self) -> Box<dyn Signer> {
        Box::new(self.0.clone())
    }
}

#[tokio::test]
async fn genesis_without_recovery_key_refused_by_check_op() {
    let w = World::bare().await;
    let keys = w.vault.public_keys();
    let rec = w.recovery.did_key();
    let genesis = |rotation_keys: Vec<String>| UnsignedOp {
        rotation_keys,
        verification_methods: [("atproto".to_string(), keys.repo.clone())].into(),
        also_known_as: vec!["at://alice.test".into()],
        services: Default::default(),
        prev: None,
    };
    assert!(check_op(
        None,
        &genesis(vec![keys.rotation.clone(), rec.clone()]),
        &rec
    )
    .is_ok());
    assert!(check_op(None, &genesis(vec![keys.rotation.clone()]), &rec).is_err());
    assert!(check_op(
        None,
        &genesis(vec![rec.clone(), keys.rotation.clone()]),
        &rec
    )
    .is_err());

    // A recovery key that cannot sign as itself never reaches a genesis.
    let other = SigningKey::from_bytes(KeyAlg::P256, &[7u8; 32]).unwrap();
    let bad = Mismatched(other, rec);
    let err = identity::create(&w.ctx(None), &bad, "alice.test", &endpoint())
        .await
        .unwrap_err();
    assert!(matches!(err, IdentityError::Check(_)), "{err}");
    assert!(w.journal().is_none());
    assert!(w.identity().is_none());
    assert!(w.store.lock().unwrap().created_genesis().unwrap().is_none());
}

#[tokio::test]
async fn rejected_genesis_clears_marker_and_journal() {
    let w = World::bare().await;
    let fake = Fake::start(&[]).await;
    let mut ctx = w.ctx(None);
    ctx.plc = PlcClient::new(fake.url.parse().unwrap(), Gate::Loopback).unwrap();
    // The DID is not known before signing, so the fake has no route for it: it answers
    // the POST with a 404, a 4xx, which says the operation was not applied.
    let err = identity::create(&ctx, &w.recovery, "alice.test", &endpoint())
        .await
        .unwrap_err();
    assert!(matches!(err, IdentityError::Rejected(_)), "{err}");
    assert!(w.journal().is_none());
    assert!(w.identity().is_none());
    assert!(w.store.lock().unwrap().created_genesis().unwrap().is_none());
    // And a new create may follow.
    let did = identity::create(&w.ctx(None), &w.recovery, "alice.test", &endpoint())
        .await
        .unwrap();
    assert_eq!(w.plc.ops(&did).len(), 1);
}

/// A genesis for a directory treated as public waits for `create` typed back (there
/// is no DID to type yet), and tells a terminal elsewhere the same (mutants at
/// 37d56e7).
#[tokio::test]
async fn genesis_confirmation_types_create() {
    let w = World::bare().await;
    let mut ctx = w.ctx(None);
    ctx.plc = w.plc_client().strict();
    let err = identity::create(&ctx, &w.recovery, "alice.test", &endpoint())
        .await
        .unwrap_err();
    match &err {
        IdentityError::NeedsConfirmation { typed, .. } => assert_eq!(typed, "create"),
        e => panic!("{e}"),
    }
    let ask = identity::pending_confirmation(&w.store).unwrap().unwrap();
    assert_eq!(ask["typed"], json!("create"));
    let tty = Arc::new(ScriptedTty::new(["create"]));
    let mut ctx = w.ctx_with(None, Some(tty));
    ctx.plc = w.plc_client().strict();
    let did = identity::resume(&ctx).await.unwrap().unwrap().did;
    assert_eq!(w.plc.ops(&did).len(), 1);
}

#[tokio::test]
async fn create_crash_after_submit_resumes() {
    let mut w = World::bare().await;
    // The first transaction (journal, marker, identity state: 3 writes and the commit)
    // lands; the write that records `Submitted` fails, as a crash right after the POST.
    w.store.lock().unwrap().fail_after(4);
    let err = identity::create(&w.ctx(None), &w.recovery, "alice.test", &endpoint())
        .await
        .unwrap_err();
    assert!(matches!(err, IdentityError::Store(_)), "{err}");
    let j = w.journal().unwrap();
    assert_eq!(j.stage, Stage::Signed);
    let did = j.did.clone().unwrap();
    assert_eq!(
        w.plc.ops(&did).len(),
        1,
        "the genesis reached the directory"
    );

    // A new process resumes it to the end, sending nothing twice.
    let done = identity::resume(&w.ctx(None)).await.unwrap().unwrap();
    assert_eq!(done.did, did);
    assert_eq!(w.plc.ops(&did).len(), 1);
    assert!(w.journal().is_none());
    assert_eq!(w.identity().unwrap().did, did);
    w.did = did;

    // The marker is still there: the first attach leases at once.
    let rt = w.runtime().await;
    attach_to(&w, &w.store, &rt).await;
    assert!(matches!(
        driver(&w, &w.store, &rt).tick().await.unwrap(),
        Tick::Renewed { .. }
    ));
}

// ---- crash sweeps ----

async fn create_run(r: &IdRig) -> Result<(), String> {
    text(identity::create(&r.ctx(), &r.w.recovery, "alice.test", &endpoint()).await)
}

/// The next run: the journal's resume, or `create` again unless the DID exists.
async fn create_next(r: &IdRig) -> Result<(), String> {
    if r.journalled() {
        return r.resume().await;
    }
    if r.w.identity().is_some() {
        return Ok(());
    }
    create_run(r).await
}

fn create_check(r: &IdRig) {
    r.check();
    assert_eq!(r.w.plc.ops(&r.did()).len(), 1, "one genesis");
}

#[tokio::test]
async fn sweep_create() {
    let swept = Sweep::new("create", true)
        .run(
            || async { IdRig::new(World::bare().await) },
            |r: &IdRig| r.w.store.clone(),
            |r| Box::pin(create_run(r)),
            |r| Box::pin(create_next(r)),
            |r, _| create_check(r),
        )
        .await;
    eprintln!("sweep create: {swept:?}");
}

/// The directory takes the genesis and the reply is lost: the next run finds it in the
/// log and signs nothing more.
#[tokio::test]
async fn sweep_create_lost_reply() {
    let swept = Sweep::new("create lost_reply", true)
        .run(
            || async {
                let r = IdRig::new(World::bare().await);
                r.w.plc.fail_next_post();
                r
            },
            |r: &IdRig| r.w.store.clone(),
            |r| Box::pin(first_then_next(r)),
            |r| Box::pin(create_next(r)),
            |r, _| create_check(r),
        )
        .await;
    eprintln!("sweep create lost_reply: {swept:?}");
}

/// A create whose reply may be lost, then the next run if it failed on that rather than
/// a cut.
async fn first_then_next(r: &IdRig) -> Result<(), String> {
    match create_run(r).await {
        Ok(()) => Ok(()),
        Err(_) if r.not_cut() => create_next(r).await,
        Err(e) => Err(e),
    }
}

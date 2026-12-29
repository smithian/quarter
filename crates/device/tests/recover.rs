//! Recovery on a new device, join with the account reset, and the 72 h watch (plan 4a,
//! Task 7).

mod support;

use std::sync::Arc;

use pdsswarm_core::clock::Clock;
use pdsswarm_core::crypto::{KeyAlg, PublicKey, SigningKey};
use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_core::plc::{sign_op, update_from, PlcState};
use pdsswarm_core::repo::verify_commit;
use pdsswarm_device::attach::{self, attach};
use pdsswarm_device::client::RuntimeClient;
use pdsswarm_device::daemon::{Config, Daemon, Intervals};
use pdsswarm_device::identity::{
    self, Ctx, Done, IdentityError, RecoveryWatch, FINAL_MARGIN, RECOVERY_OVERRIDDEN,
};
use pdsswarm_device::lease_driver::{LeaseDriver, Tick, WriteOutcome};
use pdsswarm_device::plc::{Gate, PlcClient};
use pdsswarm_device::recovery::{PhraseKey, RecoveryKey, SoftRecovery};
use pdsswarm_device::store::{IdentityKind, RecoveryRecord, Stage};
use pdsswarm_device::tty::{ScriptedTty, Tty};
use pdsswarm_runtime::testkit::{self, TestRuntime};
use rand_core::OsRng;
use serde_json::json;
use support::identity::{World, HANDLE};
use support::invariants::{at_rest, grants_next_tick, RecordingTty, RestView};
use support::sweep::{block, text, Sweep};
use support::*;
use zeroize::Zeroizing;

const HOUR: u64 = 3600 * SEC;
const NEW_PASSWORD: &str = "a new password after recovery";

fn endpoint() -> reqwest::Url {
    format!("https://{}", testkit::HOSTNAME).parse().unwrap()
}

/// Device A: made the DID with a phrase recovery key, attached, leased, one post.
struct A {
    w: World,
    rt: TestRuntime,
    driver: Arc<LeaseDriver>,
    phrase: Zeroizing<String>,
}

async fn device_a() -> A {
    let mut w = World::bare().await;
    let (rec, phrase) = PhraseKey::generate();
    w.did = identity::create(&w.ctx(None), &rec, HANDLE, &endpoint())
        .await
        .unwrap();
    let rt = w.runtime().await;
    attach(
        &w.vault,
        &w.store,
        &w.client(&rt),
        &w.info(),
        DEVICE_ID,
        &*w.clock,
        LeaseConfig::default(),
        Some(json!({"password_hash": cheap_hash(PASSWORD)})),
    )
    .await
    .unwrap();
    let driver = w.driver(w.client(&rt));
    assert!(matches!(driver.tick().await.unwrap(), Tick::Renewed { .. }));
    let out = driver.write(vec![post("from-a")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Written(_)), "{out:?}");
    A {
        w,
        rt,
        driver,
        phrase,
    }
}

impl A {
    fn plc_state_now(&self) -> PlcState {
        let log = self.w.plc.ops(&self.w.did);
        pdsswarm_core::plc::validate_log(&self.w.did, &log).unwrap()
    }
}

/// Device B, a new Mac: recovers A's DID with A's phrase and a new phrase.
async fn recover_b(a: &A) -> (World, RecoveryRecord) {
    let b = a.w.sibling();
    let old = PhraseKey::from_phrase(&a.phrase).unwrap();
    let (new, _phrase) = PhraseKey::generate();
    let rec = identity::recover(&b.ctx(None), &b.did, &old, &new)
        .await
        .unwrap();
    (b, rec)
}

/// The join's context, with `NEW_PASSWORD` as the password typed in this run.
fn join_ctx(b: &World, rt: &TestRuntime) -> Ctx {
    join_ctx_with(b, rt, None, NEW_PASSWORD)
}

fn join_ctx_with(b: &World, rt: &TestRuntime, tty: Option<Arc<dyn Tty>>, password: &str) -> Ctx {
    let mut c = b.ctx_with(Some(b.client(rt)), tty);
    c.password_hash = Some(cheap_hash(password));
    c
}

async fn join_b(b: &World, rt: &TestRuntime) -> Result<Done, IdentityError> {
    join_b_with(b, &join_ctx(b, rt)).await
}

async fn join_b_with(b: &World, ctx: &Ctx) -> Result<Done, IdentityError> {
    b.clock.advance(11 * SEC); // past the runtime's refresh-identity rate limit
    attach::join(ctx, DEVICE_ID, LeaseConfig::default()).await
}

async fn login(rt: &TestRuntime, did: &str, password: &str) -> (u16, serde_json::Value) {
    App::new(rt)
        .post(
            "/xrpc/com.atproto.server.createSession",
            &json!({"identifier": did, "password": password}),
            None,
        )
        .await
}

/// The runtime serves a head signed with `key`, and holds a granted lease.
async fn serves_under(client: &RuntimeClient, key: &str) {
    use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
    let car = client.get_repo(None).await.unwrap();
    let (roots, blocks) = pdsswarm_core::car::read_car(&car).unwrap();
    let mut store = MemoryBlockStore::new();
    store.put_many(blocks).unwrap();
    verify_commit(&store, &roots[0], &PublicKey::from_did_key(key).unwrap())
        .expect("the runtime's head verifies under the key");
    assert!(!client.identity().await.unwrap().needs_lease);
}

#[tokio::test]
async fn recover_with_phrase_then_join() {
    let a = device_a().await;
    let did = a.w.did.clone();
    // A has a password session and a passkey; then A is lost.
    let (s, session) = login(&a.rt, &did, PASSWORD).await;
    assert_eq!(s, 200, "{session}");
    let access = session["accessJwt"].as_str().unwrap().to_string();
    let app = App::new(&a.rt);
    let mut passkey = Passkey::new();
    let link = a.w.client(&a.rt).passkey_enrol("laptop").await.unwrap();
    passkey.enrol(&app, &link).await;
    assert_eq!(passkey.sign_in(&app).await, Ok(200));

    let (b, rec) = recover_b(&a).await;
    let keys = b.vault.public_keys();
    let state = a.plc_state_now();
    let id = b.identity().unwrap();
    assert_eq!(state.rotation_keys[0], keys.rotation);
    assert_eq!(state.rotation_keys.len(), 2);
    assert_eq!(state.rotation_keys[1], id.recovery_key.clone().unwrap());
    assert_eq!(state.verification_methods["atproto"], keys.repo);
    assert_eq!(id.rotation_keys, state.rotation_keys);
    assert_eq!(rec.op_cid, state.head.to_string());
    assert_eq!(rec.final_at, state.head_created_at + 72 * HOUR);
    assert_eq!(rec.prior_atproto_key, a.w.vault.public_keys().repo);
    assert_eq!(
        b.store.lock().unwrap().recovery_record().unwrap(),
        Some(rec)
    );

    let done = join_b(&b, &a.rt).await.unwrap();
    assert!(
        done.warnings
            .iter()
            .any(|w| w.contains("no surviving device")),
        "{:?}",
        done.warnings
    );
    assert!(b.journal().is_none());
    // Leased at once, under B's repo key.
    let client = b.client(&a.rt);
    serves_under(&client, &keys.repo).await;
    // The account is reset: sessions ended, passkeys gone, the new password works.
    let (s, _) = app
        .get("/xrpc/com.atproto.server.getSession", Some(&access))
        .await;
    assert_ne!(s, 200, "the old session ended");
    assert_eq!(login(&a.rt, &did, PASSWORD).await.0, 401);
    assert_eq!(login(&a.rt, &did, NEW_PASSWORD).await.0, 200);
    let pks = client.passkeys().await.unwrap();
    assert_eq!(pks["passkeys"], json!([]), "{pks}");
    assert_ne!(passkey.sign_in(&app).await, Ok(200));
    // An app write lands on B's replica, and B's lease driver renews it.
    let driver = b.driver(client.clone());
    let f = Following::start(driver.replica().clone());
    let out = driver.write(vec![post("from-b")]).await.unwrap();
    let WriteOutcome::Written(h) = out else {
        panic!("{out:?}")
    };
    until("B's replica has the post", || {
        b.store.lock().unwrap().replica_head().unwrap().map(|x| x.0) == Some(h.commit)
    })
    .await;
    f.stop().await;
    assert!(b.store.lock().unwrap().halt().unwrap().is_none());
    // A's post came over with the repo.
    let s = b.store.lock().unwrap();
    let repo = pdsswarm_core::repo::Repo::load(&*s, h.commit).unwrap();
    assert!(repo
        .mst
        .get(&*s, &format!("{POST}/from-a"))
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn wrong_phrase_signs_nothing() {
    let a = device_a().await;
    let b = a.w.sibling();
    let ops = a.w.plc.ops(&b.did).len();
    let wrong = SoftRecovery::new(SigningKey::generate(KeyAlg::P256, &mut OsRng));
    let (new, _) = PhraseKey::generate();
    let signs = b.dev.hw.sign_count();
    let e = identity::recover(&b.ctx(None), &b.did, &wrong, &new)
        .await
        .unwrap_err();
    assert!(matches!(e, IdentityError::WrongKey(_)), "{e}");
    assert_eq!(b.dev.hw.sign_count(), signs, "nothing signed");
    assert_eq!(a.w.plc.ops(&b.did).len(), ops, "nothing sent");
    assert!(b.journal().is_none());
    assert!(b.identity().is_none());
    assert!(b.store.lock().unwrap().recovery_record().unwrap().is_none());
}

#[tokio::test]
async fn recovery_key_not_listed_refused() {
    let a = device_a().await;
    let (_b, _) = recover_b(&a).await;
    // The recovery replaced the recovery key: A's phrase is no longer listed.
    let c = a.w.sibling();
    let old = PhraseKey::from_phrase(&a.phrase).unwrap();
    assert!(!a.plc_state_now().rotation_keys.contains(&old.did_key()));
    let (new, _) = PhraseKey::generate();
    let ops = a.w.plc.ops(&c.did).len();
    let e = identity::recover(&c.ctx(None), &c.did, &old, &new)
        .await
        .unwrap_err();
    assert!(matches!(e, IdentityError::WrongKey(_)), "{e}");
    assert_eq!(a.w.plc.ops(&c.did).len(), ops);
}

#[tokio::test]
async fn old_device_refused_after_recovery() {
    let a = device_a().await;
    let (b, _) = recover_b(&a).await;
    // The runtime reads the recovery: A's device list is dropped.
    a.w.clock.advance(11 * SEC);
    a.driver.client().refresh_identity().await.unwrap();
    a.w.clock.advance(60 * SEC);
    let e = a.driver.tick().await.unwrap_err().to_string();
    assert!(e.contains("NoDeviceList"), "{e}");
    // A's own device list is refused: A no longer holds rotationKeys[0].
    let list = a.w.store.lock().unwrap().device_list().unwrap().unwrap();
    assert!(a.driver.client().put_devices(&list).await.is_err());

    join_b(&b, &a.rt).await.unwrap();
    // Past half of A's lease, A renews: B's list names another lease key.
    a.w.clock.advance(13 * HOUR);
    let e = a.driver.tick().await.unwrap_err().to_string();
    assert!(e.starts_with("403") && e.contains("lease key"), "{e}");
    serves_under(&b.client(&a.rt), &b.vault.public_keys().repo).await;
}

/// A's rotation key overrides the recovery from the state before it.
async fn override_by_a(a: &A, before: &PlcState) -> Result<(), String> {
    let op = update_from(before);
    let signed = sign_op(op, &*a.w.vault.rotation_signer("override")).unwrap();
    a.w.plc_client()
        .submit(&a.w.did, &signed)
        .await
        .map_err(|e| e.to_string())
}

/// A names B again: B's rotation key among the rotation keys, B's repo key as the
/// atproto key.
async fn name_b_again(a: &A, b: &World) {
    let now_state = a.plc_state_now();
    let mut op = update_from(&now_state);
    let mut keys = now_state.rotation_keys.clone();
    keys.insert(1, b.vault.public_keys().rotation);
    op.rotation_keys = keys;
    op.verification_methods
        .insert("atproto".into(), b.vault.public_keys().repo);
    let signed = sign_op(op, &*a.w.vault.rotation_signer("re-add b")).unwrap();
    a.w.plc_client().submit(&a.w.did, &signed).await.unwrap();
}

#[tokio::test]
async fn override_within_72h_detected() {
    let a = device_a().await;
    let before = a.plc_state_now();
    let (b, rec) = recover_b(&a).await;
    join_b(&b, &a.rt).await.unwrap();
    let plc = PlcClient::new(b.plc.url.parse().unwrap(), Gate::ReadOnly).unwrap();
    let now = b.clock.now_micros();
    assert_eq!(
        identity::watch_recovery(&b.store, &b.vault, &plc, now)
            .await
            .unwrap(),
        RecoveryWatch::Pending {
            final_at: rec.final_at
        }
    );

    b.clock.advance(70 * HOUR);
    override_by_a(&a, &before).await.unwrap();
    let a_key = a.w.vault.public_keys().rotation;
    let now = b.clock.now_micros();
    assert_eq!(
        identity::watch_recovery(&b.store, &b.vault, &plc, now)
            .await
            .unwrap(),
        RecoveryWatch::Overridden { by: a_key.clone() }
    );
    let halt = b.store.lock().unwrap().halt().unwrap().unwrap();
    assert_eq!(halt, format!("{RECOVERY_OVERRIDDEN} {a_key}"));
    // B stops granting.
    let driver = b.driver(b.client(&a.rt));
    assert!(matches!(driver.tick().await.unwrap(), Tick::GrantsHeld(_)));
    // Nor does a repo-key rotation start, which would lift the hold when it ended.
    let mut c = b.ctx(Some(b.client(&a.rt)));
    c.lease = Some(driver.clone());
    let e = identity::rotate_repo_key(&c, false).await.unwrap_err();
    assert!(e.to_string().contains(RECOVERY_OVERRIDDEN), "{e}");
    assert!(b.journal().is_none());
    // Seen again after the final time, it is still an override.
    b.clock.advance(3 * HOUR);
    assert!(matches!(
        identity::watch_recovery(&b.store, &b.vault, &plc, b.clock.now_micros())
            .await
            .unwrap(),
        RecoveryWatch::Overridden { .. }
    ));
    // No other hold is placed over the override's, and the end of a rotation lifts
    // only a rotation's hold, never the override's.
    assert!(matches!(
        driver.hold_grants("a repo-key rotation is running").await,
        Err(pdsswarm_device::lease_driver::DriverError::HeldElsewhere(_))
    ));
    driver
        .release_grants("a repo-key rotation is running")
        .await
        .unwrap();
    assert_eq!(
        b.store.lock().unwrap().grants_held().unwrap(),
        Some(format!("{RECOVERY_OVERRIDDEN} {a_key}"))
    );
    assert!(matches!(driver.tick().await.unwrap(), Tick::GrantsHeld(_)));

    // No command lifts it (decided 2026-12-22): it stays while the directory names
    // A's keys, read after read.
    for _ in 0..2 {
        b.clock.advance(HOUR);
        assert_eq!(
            identity::watch_recovery(&b.store, &b.vault, &plc, b.clock.now_micros())
                .await
                .unwrap(),
            RecoveryWatch::Overridden { by: a_key.clone() }
        );
        assert!(b.store.lock().unwrap().halt().unwrap().is_some());
        assert!(b.store.lock().unwrap().grants_held().unwrap().is_some());
    }
    // A names B again. The next read lifts the halt and the hold by itself.
    name_b_again(&a, &b).await;
    assert_eq!(
        identity::watch_recovery(&b.store, &b.vault, &plc, b.clock.now_micros())
            .await
            .unwrap(),
        RecoveryWatch::Restored { by: a_key.clone() }
    );
    assert!(b.store.lock().unwrap().halt().unwrap().is_none());
    assert!(b.store.lock().unwrap().grants_held().unwrap().is_none());
    assert!(!matches!(driver.tick().await.unwrap(), Tick::GrantsHeld(_)));
    // Nothing left to watch, and nothing held again.
    assert_eq!(
        identity::watch_recovery(&b.store, &b.vault, &plc, b.clock.now_micros())
            .await
            .unwrap(),
        RecoveryWatch::None
    );
    assert!(b.store.lock().unwrap().grants_held().unwrap().is_none());
    // B's identity state was not re-read from the directory: a rotation stays refused
    // until it is re-established (plan 6).
    let ops = b.plc.ops(&b.did).len();
    let e = identity::rotate_repo_key(&c, false).await.unwrap_err();
    assert!(
        e.to_string()
            .contains("refused until the identity state is re-established"),
        "{e}"
    );
    assert!(b.journal().is_none());
    assert_eq!(b.plc.ops(&b.did).len(), ops);
}

fn b_daemon(b: &World, rt: &TestRuntime) -> Arc<Daemon> {
    let info = b.info();
    let daemon = Daemon::new(
        b.vault.clone(),
        b.store.clone(),
        b.clock.clone(),
        &b.dev.dir.path().join("state"),
        Config {
            did: info.did,
            rotation_keys: info.rotation_keys,
            atproto_key: info.atproto_key,
            runtime: rt.url.clone(),
            hostname: rt.hostname.clone(),
            device_id: DEVICE_ID.into(),
            always_on: false,
            plc: Some(b.plc.url.to_string()),
            provider: None,
        },
        Intervals::default(),
    )
    .unwrap();
    daemon.set_txt(b.txt.clone());
    daemon
}

/// The daemon's periodic watch and its status (mutants at 37d56e7): a recovery not
/// yet final shows when it will be; an override shows who made it and holds grants;
/// once the directory names this device again, the override is gone from status, which
/// says plainly that rotation stays refused until the identity state is re-established.
#[tokio::test]
async fn daemon_reports_an_override_and_its_restore() {
    let a = device_a().await;
    let before = a.plc_state_now();
    let (b, rec) = recover_b(&a).await;
    join_b(&b, &a.rt).await.unwrap();
    let d = b_daemon(&b, &a.rt);
    d.watch_recovery().await;
    let st = d.status().await.unwrap();
    assert_eq!(st["recovery_final_at"], json!(rec.final_at), "{st}");
    assert!(st["recovery_overridden_by"].is_null(), "{st}");
    assert!(st["rotation_refused"].is_null(), "{st}");

    b.clock.advance(HOUR);
    override_by_a(&a, &before).await.unwrap();
    d.watch_recovery().await;
    let a_key = a.w.vault.public_keys().rotation;
    let st = d.status().await.unwrap();
    assert_eq!(st["recovery_overridden_by"], json!(a_key), "{st}");
    assert!(matches!(d.lease_tick().await.unwrap(), Tick::GrantsHeld(_)));

    name_b_again(&a, &b).await;
    d.watch_recovery().await;
    let st = d.status().await.unwrap();
    assert!(st["recovery_overridden_by"].is_null(), "{st}");
    assert!(st["recovery_final_at"].is_null(), "{st}");
    let why = st["rotation_refused"].as_str().unwrap_or_default();
    assert!(
        why.contains(&a_key) && why.contains("refused until the identity state is re-established"),
        "{st}"
    );
    assert!(!matches!(
        d.lease_tick().await.unwrap(),
        Tick::GrantsHeld(_)
    ));
}

/// A join does not replace an identity operation that is pending (mutants at
/// 37d56e7: the join's only check is inside its journal's transaction).
#[tokio::test]
async fn join_refused_while_an_operation_is_pending() {
    let a = device_a().await;
    let (b, _) = recover_b(&a).await;
    let mut c = b.ctx(None);
    c.plc = b.plc_client().strict();
    let e = identity::set_handle(&c, "carol.test").await.unwrap_err();
    assert!(matches!(e, IdentityError::NeedsConfirmation { .. }), "{e}");
    let e = join_b(&b, &a.rt).await.unwrap_err();
    assert!(matches!(e, IdentityError::Busy(_)), "{e}");
    assert_eq!(b.journal().unwrap().kind, IdentityKind::Handle);
}

/// A device that holds one DID does not recover another (mutants at 37d56e7).
#[tokio::test]
async fn recover_refused_on_a_device_holding_another_did() {
    let a = device_a().await;
    let other = device_a().await;
    let old = PhraseKey::from_phrase(&a.phrase).unwrap();
    let (new, _phrase) = PhraseKey::generate();
    let e = identity::recover(&other.w.ctx(None), &a.w.did, &old, &new)
        .await
        .unwrap_err();
    assert!(
        e.to_string()
            .contains(&format!("this device already holds {}", other.w.did)),
        "{e}"
    );
    assert_eq!(a.w.plc.ops(&a.w.did).len(), 1);
    assert!(other.w.journal().is_none());
}

/// The directory naming this device's rotation key but an atproto key its vault does
/// not hold is not enough: the halt stays.
#[tokio::test]
async fn override_stays_unless_the_repo_key_is_this_devices() {
    let a = device_a().await;
    let before = a.plc_state_now();
    let (b, _) = recover_b(&a).await;
    join_b(&b, &a.rt).await.unwrap();
    let plc = PlcClient::new(b.plc.url.parse().unwrap(), Gate::ReadOnly).unwrap();
    b.clock.advance(HOUR);
    override_by_a(&a, &before).await.unwrap();
    assert!(matches!(
        identity::watch_recovery(&b.store, &b.vault, &plc, b.clock.now_micros())
            .await
            .unwrap(),
        RecoveryWatch::Overridden { .. }
    ));
    let now_state = a.plc_state_now();
    let mut op = update_from(&now_state);
    let mut keys = now_state.rotation_keys.clone();
    keys.insert(1, b.vault.public_keys().rotation);
    op.rotation_keys = keys;
    let signed = sign_op(op, &*a.w.vault.rotation_signer("re-add b's key only")).unwrap();
    a.w.plc_client().submit(&a.w.did, &signed).await.unwrap();
    assert!(matches!(
        identity::watch_recovery(&b.store, &b.vault, &plc, b.clock.now_micros())
            .await
            .unwrap(),
        RecoveryWatch::Overridden { .. }
    ));
    assert!(b.store.lock().unwrap().halt().unwrap().is_some());
    assert!(b.store.lock().unwrap().grants_held().unwrap().is_some());
}

#[tokio::test]
async fn no_alert_after_final() {
    let a = device_a().await;
    let before = a.plc_state_now();
    let (b, rec) = recover_b(&a).await;
    join_b(&b, &a.rt).await.unwrap();
    let plc = PlcClient::new(b.plc.url.parse().unwrap(), Gate::ReadOnly).unwrap();
    let now = b.clock.now_micros();
    b.clock.advance(rec.final_at + FINAL_MARGIN - now);
    assert_eq!(
        identity::watch_recovery(&b.store, &b.vault, &plc, b.clock.now_micros())
            .await
            .unwrap(),
        RecoveryWatch::Final
    );
    let kept = b.store.lock().unwrap().recovery_record().unwrap().unwrap();
    assert!(kept.final_seen && kept.overridden_by.is_none());
    // Too late to override, and nothing left to watch.
    assert!(override_by_a(&a, &before).await.is_err());
    assert_eq!(
        identity::watch_recovery(&b.store, &b.vault, &plc, b.clock.now_micros())
            .await
            .unwrap(),
        RecoveryWatch::None
    );
    assert!(b.store.lock().unwrap().halt().unwrap().is_none());
    assert!(b.store.lock().unwrap().grants_held().unwrap().is_none());
}

#[tokio::test]
async fn join_crash_points_resume() {
    let mut n = 0;
    loop {
        let a = device_a().await;
        let (mut b, _) = recover_b(&a).await;
        b.store.lock().unwrap().fail_after(n);
        let r = join_b(&b, &a.rt).await;
        let fired = !b.store.lock().unwrap().faults_pending();
        b.store.lock().unwrap().clear_faults();
        if !fired {
            r.unwrap();
            break;
        }
        // A new process: resume the join, or (the fault came before the journal) join
        // again.
        b.reopen();
        if b.journal().is_none() && r.is_err() {
            join_b(&b, &a.rt).await.unwrap();
        }
        for _ in 0..5 {
            if b.journal().is_none() {
                break;
            }
            b.clock.advance(11 * SEC);
            if let Err(e) = identity::resume(&join_ctx(&b, &a.rt)).await {
                eprintln!("resume at n = {n}: {e}");
            }
        }
        assert!(b.journal().is_none(), "n = {n}: the join finished");
        // What the join left to the lease driver (a failed final tick is a warning).
        let client = b.client(&a.rt);
        if client.identity().await.unwrap().needs_lease {
            let t = b.driver(client).tick().await;
            assert!(matches!(t, Ok(Tick::HandedBack { .. })), "n = {n}: {t:?}");
        }
        let keys = b.vault.public_keys();
        serves_under(&b.client(&a.rt), &keys.repo).await;
        assert_eq!(login(&a.rt, &b.did, NEW_PASSWORD).await.0, 200, "n = {n}");
        assert!(b.store.lock().unwrap().halt().unwrap().is_none(), "n = {n}");
        n += 1;
    }
    assert!(n > 5, "the join has fault points: {n}");
}

/// The reset puts the new password and drops the passkeys before it ends the sessions
/// (final review SF1): ended first, a session opened with the old password in between
/// would outlive the reset. A runtime that refuses the password change gets no reset.
#[tokio::test]
async fn reset_sets_the_password_before_ending_sessions() {
    let fake = Fake::start(&[
        (
            "/control/v1/account-state",
            Reply::Json(500, json!({"error": "Down"})),
        ),
        (
            "/control/v1/passkeys",
            Reply::Json(200, json!({"passkeys": [{"id": "pk1"}]})),
        ),
        ("/control/v1/passkeys/pk1", Reply::Json(200, json!({}))),
        ("/control/v1/oauth/reset", Reply::Json(200, json!({}))),
    ])
    .await;
    let dev = Dev::new(clock());
    let c = RuntimeClient::new(
        &fake.url,
        testkit::HOSTNAME,
        DID,
        DEVICE_ID,
        dev.vault.control_signer().into(),
        dev.clock.clone() as Arc<dyn Clock>,
    );
    assert!(attach::reset_account(&c, &cheap_hash(NEW_PASSWORD))
        .await
        .is_err());
    assert_eq!(fake.calls("/control/v1/account-state"), 1);
    assert_eq!(
        fake.calls("/control/v1/oauth/reset"),
        0,
        "no reset before the password"
    );
    assert_eq!(fake.calls("/control/v1/passkeys/pk1"), 0);
    // With the password taken: the passkeys go, then the reset.
    fake.set("/control/v1/account-state", Reply::Json(200, json!({})));
    attach::reset_account(&c, &cheap_hash(NEW_PASSWORD))
        .await
        .unwrap();
    assert_eq!(fake.calls("/control/v1/passkeys/pk1"), 1);
    assert_eq!(fake.calls("/control/v1/oauth/reset"), 1);
}

/// A join resumed after a crash sets the password typed in the run that resumes it,
/// and no journal ever holds a password hash (final review SF6).
#[tokio::test]
async fn resumed_join_takes_the_password_typed_now() {
    const THIRD: &str = "the password typed after the crash";
    let mut n = 0;
    let (a, mut b) = loop {
        let a = device_a().await;
        let (b, _) = recover_b(&a).await;
        b.store.lock().unwrap().fail_after(n);
        let r = join_b(&b, &a.rt).await;
        b.store.lock().unwrap().clear_faults();
        let j = b.journal();
        if let Some(j) = &j {
            assert!(!j.data.to_string().contains("argon2"), "{}", j.data);
        }
        if r.is_err() && j.is_some_and(|j| j.stage == Stage::Applying(1)) {
            break (a, b);
        }
        assert!(n < 40, "no crash inside the join");
        n += 1;
    };
    b.reopen();
    b.clock.advance(11 * SEC);
    // No password in this run: nothing is reset, and the journal stays.
    let mut c = join_ctx(&b, &a.rt);
    c.password_hash = None;
    assert!(identity::resume(&c).await.is_err());
    assert!(b.journal().is_some());
    identity::resume(&join_ctx_with(&b, &a.rt, None, THIRD))
        .await
        .unwrap();
    assert_eq!(login(&a.rt, &b.did, THIRD).await.0, 200);
    assert_eq!(login(&a.rt, &b.did, NEW_PASSWORD).await.0, 401);
}

/// The watch latches "final" only on a read taken `FINAL_MARGIN` past `final_at`
/// (final review SF5): a device clock a little ahead of the directory's would
/// otherwise stop the watch while the directory still takes an override.
#[tokio::test]
async fn watch_keeps_reading_until_past_final_by_a_margin() {
    let a = device_a().await;
    let before = a.plc_state_now();
    let (b, rec) = recover_b(&a).await;
    join_b(&b, &a.rt).await.unwrap();
    let plc = PlcClient::new(b.plc.url.parse().unwrap(), Gate::ReadOnly).unwrap();
    // The directory's clock is 2 h short of final; the device's says final.
    b.clock.advance(70 * HOUR);
    // The margin is ten minutes: nine past is not final either.
    for now in [
        rec.final_at,
        rec.final_at + 9 * 60 * SEC,
        rec.final_at + FINAL_MARGIN - 1,
    ] {
        assert_eq!(
            identity::watch_recovery(&b.store, &b.vault, &plc, now)
                .await
                .unwrap(),
            RecoveryWatch::Pending {
                final_at: rec.final_at
            }
        );
    }
    override_by_a(&a, &before)
        .await
        .expect("the directory still takes the override");
    let w = identity::watch_recovery(&b.store, &b.vault, &plc, rec.final_at + FINAL_MARGIN)
        .await
        .unwrap();
    assert!(
        matches!(w, RecoveryWatch::Overridden { .. }),
        "the override went unseen: {w:?}"
    );
}

/// Device A fast-fails-over (cut off, rotation confirmed) and is lost before it rebuilds
/// a runtime: the only repo left is the old runtime's, signed by the key before A's
/// rotation. B's join takes it only after a warning naming that key and the user's
/// confirmation, and checks it before replacing the device list (decided 2026-12-22).
#[tokio::test]
async fn join_after_lost_devices_unfinished_failover() {
    let a = device_a().await;
    let k0 = a.w.vault.public_keys().repo;
    a.rt.cut();
    let mut c = a.w.ctx(Some(a.driver.client().clone()));
    c.lease = Some(a.driver.clone());
    identity::rotate_repo_key(&c, true).await.unwrap();
    a.rt.heal();
    // A is lost here. B recovers and joins the runtime that still has the repo.
    let (b, _) = recover_b(&a).await;
    // Declined: nothing changes, the device list included.
    let no = Arc::new(ScriptedTty::new(["no"]));
    let r = join_b_with(
        &b,
        &join_ctx_with(&b, &a.rt, Some(no.clone()), NEW_PASSWORD),
    )
    .await;
    assert!(r.is_err());
    assert!(b.journal().is_none());
    assert!(b.store.lock().unwrap().device_list().unwrap().is_none());
    let shown = no.shown().join("\n");
    assert!(shown.contains(&k0), "{shown}");
    assert!(shown.contains("compromised"), "{shown}");
    assert!(shown.contains("replaced"), "{shown}");
    // No terminal: refused as well.
    assert!(join_b(&b, &a.rt).await.is_err());
    assert!(b.journal().is_none());
    // Confirmed: the join takes the repo and re-signs it.
    let yes = Arc::new(ScriptedTty::new([b.did.clone()]));
    let done = join_b_with(&b, &join_ctx_with(&b, &a.rt, Some(yes), NEW_PASSWORD))
        .await
        .unwrap();
    assert!(
        done.warnings.iter().any(|w| w.contains(&k0)),
        "{:?}",
        done.warnings
    );
    let client = b.client(&a.rt);
    if client.identity().await.unwrap().needs_lease {
        let t = b.driver(client.clone()).tick().await;
        assert!(matches!(t, Ok(Tick::HandedBack { .. })), "{t:?}");
    }
    serves_under(&client, &b.vault.public_keys().repo).await;
}

/// A join keeps the lease config it was given, fetches every blob the runtime lists,
/// and numbers its device list past one dated in the future (mutants at 2e47195).
#[tokio::test]
async fn join_takes_blobs_config_and_numbers_the_device_list() {
    let a = device_a().await;
    let bytes = b"a picture".to_vec();
    let cid = pdsswarm_core::dagcbor::cid_for_raw(&bytes);
    a.rt.bucket
        .put_blob(&cid, bytes.clone(), "image/png")
        .await
        .unwrap();
    let (b, _) = recover_b(&a).await;
    // A device list from the future (a clock that ran ahead).
    let ahead = b.clock.now_micros() + 60 * SEC;
    let mut list = a.w.store.lock().unwrap().device_list().unwrap().unwrap();
    list.body.version = ahead;
    b.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_device_list(&list))
        .unwrap();
    let cfg = LeaseConfig {
        length_micros: 2 * HOUR,
        skew_margin_micros: 7 * SEC,
    };
    b.clock.advance(11 * SEC);
    attach::join(&join_ctx(&b, &a.rt), DEVICE_ID, cfg)
        .await
        .unwrap();
    let s = b.store.lock().unwrap();
    assert_eq!(s.blob(&cid).unwrap().map(|(_, b)| b), Some(bytes));
    assert_eq!(s.issuer_state().unwrap().unwrap().config(), &cfg);
    assert_eq!(s.holder_state().unwrap().unwrap().config(), &cfg);
    assert_eq!(s.device_list().unwrap().unwrap().body.version, ahead + 1);
}

/// A recovery the directory nullified (overridden) is not joined.
#[tokio::test]
async fn overridden_recovery_is_not_joined() {
    let a = device_a().await;
    let before = a.plc_state_now();
    let (b, _) = recover_b(&a).await;
    override_by_a(&a, &before).await.unwrap();
    let e = join_b(&b, &a.rt).await.unwrap_err();
    assert!(e.to_string().contains("does not have the recovery"), "{e}");
    assert!(b.journal().is_none());
    assert!(b.store.lock().unwrap().replica_head().unwrap().is_none());
}

/// The password hash is argon2id over the password typed.
#[test]
fn password_hash_verifies() {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    let h = attach::hash_password("correct horse");
    assert!(h.starts_with("$argon2id$"), "{h}");
    let parsed = PasswordHash::new(&h).unwrap();
    assert!(argon2::Argon2::default()
        .verify_password(b"correct horse", &parsed)
        .is_ok());
    assert!(argon2::Argon2::default()
        .verify_password(b"wrong", &parsed)
        .is_err());
}

/// A recovery never sent before a restart is dropped, not resubmitted, and the user is
/// told the phrase that run showed is void (review note).
#[tokio::test]
async fn unsent_recovery_says_its_phrase_is_void() {
    let a = device_a().await;
    let b = a.w.sibling();
    let old = PhraseKey::from_phrase(&a.phrase).unwrap();
    let (new, _phrase) = PhraseKey::generate();
    let ops = a.w.plc.ops(&a.w.did).len();
    let mut strict = b.ctx(None);
    strict.plc = b.plc_client().strict();
    let e = identity::recover(&strict, &b.did, &old, &new)
        .await
        .unwrap_err();
    assert!(matches!(e, IdentityError::NeedsConfirmation { .. }), "{e}");
    let e = identity::resume(&b.ctx(None)).await.unwrap_err();
    assert!(e.to_string().contains("Run recover again"), "{e}");
    assert!(e.to_string().contains("void"), "{e}");
    assert!(b.journal().is_none());
    assert_eq!(a.w.plc.ops(&a.w.did).len(), ops, "never sent");
}

/// Only a final tombstone is signed (spec, decided 2026-12-25; review S1): during the
/// recovery's 72 h the old device's higher key could nullify the recovery and every
/// operation after it, so a tombstone is refused, saying when it becomes possible; after
/// that it is signed, and stays final.
#[tokio::test]
async fn tombstone_refused_during_the_recoverys_72h_and_allowed_after() {
    use pdsswarm_core::plc::{format_rfc3339_millis, OVERRIDE_WINDOW};
    let a = device_a().await;
    let before = a.plc_state_now();
    let (b, _rec) = recover_b(&a).await;
    let ctx = b.ctx(None);
    let created = b.plc.ops(&b.did).last().unwrap().created_at;
    let after = created + OVERRIDE_WINDOW + FINAL_MARGIN;
    let signs = b.dev.hw.sign_count();
    let ops = b.plc.ops(&b.did).len();
    for e in [
        identity::tombstone_ask(&ctx).await.unwrap_err(),
        identity::tombstone(&ctx, &b.did).await.unwrap_err(),
    ] {
        assert!(
            matches!(e, IdentityError::NotYetFinal { after: t, .. } if t == after),
            "{e}"
        );
        assert!(e.to_string().contains(&format_rfc3339_millis(after)), "{e}");
    }
    // A microsecond before the margin ends, still refused.
    b.clock.advance(after - 1 - b.clock.now_micros());
    assert!(matches!(
        identity::tombstone(&ctx, &b.did).await,
        Err(IdentityError::NotYetFinal { .. })
    ));
    assert_eq!(b.dev.hw.sign_count(), signs, "nothing signed");
    assert_eq!(b.plc.ops(&b.did).len(), ops, "nothing sent");
    assert!(b.journal().is_none());
    b.clock.advance(1);
    identity::tombstone_ask(&ctx).await.unwrap();
    identity::tombstone(&ctx, &b.did).await.unwrap();
    assert!(b.store.lock().unwrap().tombstoned().unwrap().is_some());
    // The old device's key can no longer undo it.
    assert!(override_by_a(&a, &before).await.is_err());
    assert!(matches!(
        pdsswarm_core::plc::log_status(&b.did, &b.plc.ops(&b.did)),
        Ok(pdsswarm_core::plc::DidStatus::Tombstoned(_))
    ));
}

// ---------------------------------------------------------------------------
// State-machine survey (2026-12-25): one HALT key shared by the replica follower and
// the recovery override.
// ---------------------------------------------------------------------------

/// L2: under a recorded override, `rebuild` and `resync --accept-runtime` are refused
/// and the override's halt survives them; status shows both halts.
#[tokio::test]
async fn survey_l2_rebuild_and_resync_refused_under_an_override() {
    use pdsswarm_device::ipc::Handler;
    let a = device_a().await;
    let before = a.plc_state_now();
    let (b, _) = recover_b(&a).await;
    join_b(&b, &a.rt).await.unwrap();
    b.clock.advance(HOUR);
    override_by_a(&a, &before).await.unwrap();
    let d = b_daemon(&b, &a.rt);
    d.watch_recovery().await;
    let a_key = a.w.vault.public_keys().rotation;
    let halt = format!("{RECOVERY_OVERRIDDEN} {a_key}");
    assert_eq!(b.store.lock().unwrap().halt().unwrap(), Some(halt.clone()));

    // The runtime, still under B's unexpired lease, takes a write the halted follower
    // never sees: it is ahead of the replica, so a resync would adopt it.
    let (st, session) = login(&a.rt, &b.did, NEW_PASSWORD).await;
    assert_eq!(st, 200, "{session}");
    let (st, v) = App::new(&a.rt)
        .post(
            "/xrpc/com.atproto.repo.createRecord",
            &json!({"repo": b.did, "collection": POST, "rkey": "ahead",
                "record": {"$type": POST, "text": "ahead",
                           "createdAt": "2026-12-25T00:00:00.000Z"}}),
            session["accessJwt"].as_str(),
        )
        .await;
    assert_eq!(st, 200, "{v}");
    let e = d
        .handle("resync".into(), json!({"accept_runtime": true}))
        .await
        .unwrap_err();
    assert!(e.contains(RECOVERY_OVERRIDDEN), "{e}");
    assert_eq!(b.store.lock().unwrap().halt().unwrap(), Some(halt.clone()));

    let fresh = b.runtime().await;
    let e = d
        .handle(
            "rebuild".into(),
            json!({"runtime": fresh.url, "hostname": fresh.hostname}),
        )
        .await
        .unwrap_err();
    assert!(e.contains(RECOVERY_OVERRIDDEN), "{e}");
    assert_eq!(b.store.lock().unwrap().halt().unwrap(), Some(halt.clone()));
    let st = d.status().await.unwrap();
    assert_eq!(st["override_halt"], json!(halt), "{st}");
    assert!(st["replica_halt"].is_null(), "{st}");
}

/// L2: a replica halt survives an override and the override's restore.
#[tokio::test]
async fn survey_l2_a_replica_halt_survives_an_override_and_its_restore() {
    let a = device_a().await;
    let before = a.plc_state_now();
    let (b, _) = recover_b(&a).await;
    join_b(&b, &a.rt).await.unwrap();
    let diverged = "#commit 7: the replica diverged";
    b.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_halt(diverged))
        .unwrap();
    b.clock.advance(HOUR);
    override_by_a(&a, &before).await.unwrap();
    let plc = PlcClient::new(b.plc.url.parse().unwrap(), Gate::ReadOnly).unwrap();
    let w = identity::watch_recovery(&b.store, &b.vault, &plc, b.clock.now_micros())
        .await
        .unwrap();
    assert!(matches!(w, RecoveryWatch::Overridden { .. }), "{w:?}");
    name_b_again(&a, &b).await;
    let w = identity::watch_recovery(&b.store, &b.vault, &plc, b.clock.now_micros())
        .await
        .unwrap();
    assert!(matches!(w, RecoveryWatch::Restored { .. }), "{w:?}");
    assert_eq!(
        b.store.lock().unwrap().halt().unwrap().as_deref(),
        Some(diverged)
    );
}

/// Survey item 6c: a join onto a store that already has a replica of the DID (kept
/// from before, say). Step 1 must still set up the lease states (recovered, and
/// rotated to this vault's repo key) and the account state: its being done is
/// recorded in the join journal, not inferred from the replica head being present.
#[tokio::test]
async fn survey_6c_a_join_onto_a_store_with_a_replica_sets_up_its_lease_states() {
    use pdsswarm_core::blockstore::BlockStore;
    let a = device_a().await;
    let (b, _rec) = recover_b(&a).await;
    // B's store holds a replica of the runtime's repo already.
    let car = a.w.client(&a.rt).get_repo(None).await.unwrap();
    let (roots, blocks) = pdsswarm_core::car::read_car(&car).unwrap();
    let rev = a.w.store.lock().unwrap().replica_head().unwrap().unwrap().1;
    b.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            tx.put_many(blocks)
                .map_err(pdsswarm_device::store::StoreError::from)?;
            tx.set_replica_head(&roots[0], &rev)
        })
        .unwrap();
    let done = join_b(&b, &a.rt).await;
    let (issuer, holder, account) = {
        let s = b.store.lock().unwrap();
        (
            s.issuer_state().unwrap(),
            s.holder_state().unwrap(),
            s.account_state().unwrap(),
        )
    };
    assert!(issuer.is_some(), "no issuer state ({done:?})");
    assert!(holder.is_some(), "no holder state ({done:?})");
    assert!(account.is_some(), "no account state ({done:?})");
    let keys = b.vault.public_keys();
    done.unwrap();
    serves_under(&b.client(&a.rt), &keys.repo).await;
}

/// Review N3: the override check in `join_step` is reachable on its own. A join cut
/// after its journal was written, then overridden (the recovery watch records it),
/// is resumed through `identity::resume`, which goes straight to `join_step` and never
/// through `join`'s own check: the step refuses, and the journal stays.
#[tokio::test]
async fn a_resumed_join_stops_at_an_override_recorded_since() {
    for n in 0.. {
        let a = device_a().await;
        let before = a.plc_state_now();
        let (mut b, _) = recover_b(&a).await;
        b.store.lock().unwrap().fail_after(n);
        let r = join_b(&b, &a.rt).await;
        let fired = !b.store.lock().unwrap().faults_pending();
        b.store.lock().unwrap().clear_faults();
        assert!(fired, "no fault point leaves a join journal: {r:?}");
        b.reopen();
        if b.journal().is_none() {
            continue;
        }
        override_by_a(&a, &before).await.unwrap();
        let plc = PlcClient::new(b.plc.url.parse().unwrap(), Gate::ReadOnly).unwrap();
        let now = b.clock.now_micros();
        assert!(matches!(
            identity::watch_recovery(&b.store, &b.vault, &plc, now)
                .await
                .unwrap(),
            RecoveryWatch::Overridden { .. }
        ));
        b.clock.advance(11 * SEC);
        let e = identity::resume(&join_ctx(&b, &a.rt)).await.unwrap_err();
        // The step's own refusal, word for word (a held grant would also name the
        // override).
        let why = b.store.lock().unwrap().override_refusal().unwrap().unwrap();
        assert!(e.to_string().contains(&why), "n = {n}: {e}");
        assert!(b.journal().is_some(), "n = {n}: the journal stays");
        return;
    }
}

/// Review S9: a joined (recovered) device records no deployment; a cursor set there
/// names its hostname, so a cleared cursor keeps the mark.
#[tokio::test]
async fn joined_device_cleared_cursor_keeps_the_mark() {
    let a = device_a().await;
    let (b, _rec) = recover_b(&a).await;
    join_b(&b, &a.rt).await.unwrap();
    let hostname = b.client(&a.rt).hostname.clone();
    let mut st = b.store.lock().unwrap();
    let high = 1_800_000_000_000_000u64;
    st.transaction(|tx| tx.set_cursor(&hostname, high)).unwrap();
    let before = st.seq_mark(&hostname).unwrap();
    st.transaction(|tx| tx.clear_cursor()).unwrap();
    let after = st.seq_mark(&hostname).unwrap();
    assert_eq!((before, after), (high, high));
}

/// Review S9, end to end: a joined device follows the runtime (the follower names the
/// runtime's hostname with each cursor), its cursor reaches a seq ahead of the clock
/// within the skew, `resync --accept-runtime` clears it, and a rebuild on the same
/// hostname still floors at the mark.
#[tokio::test]
async fn joined_device_resync_then_rebuild_floors_at_the_mark() {
    let a = device_a().await;
    let (b, _rec) = recover_b(&a).await;
    join_b(&b, &a.rt).await.unwrap();
    let client = b.client(&a.rt);
    let hostname = client.hostname.clone();
    let driver = b.driver(client.clone());
    let f = Following::start(driver.replica().clone());
    let out = driver.write(vec![post("from-b")]).await.unwrap();
    let WriteOutcome::Written(h) = out else {
        panic!("{out:?}")
    };
    until("B's replica has the post", || {
        b.store.lock().unwrap().replica_head().unwrap().map(|x| x.0) == Some(h.commit)
    })
    .await;
    f.stop().await;
    assert_eq!(
        b.store.lock().unwrap().followed_hostname().unwrap(),
        Some(hostname.clone()),
        "the follower names the runtime's hostname"
    );
    let high = b.clock.now_micros() + 200 * SEC; // within MAX_FUTURE_SKEW
    b.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_cursor(&hostname, high))
        .unwrap();
    // The runtime moves past the replica, which then takes the runtime's repo.
    b.clock.advance(SEC);
    client.write(&[post("remote")], None).await.unwrap();
    driver.replica().adopt_runtime().await.unwrap();
    assert_eq!(b.store.lock().unwrap().cursor().unwrap(), None);
    assert_eq!(b.store.lock().unwrap().seq_mark(&hostname).unwrap(), high);
    a.rt.cut();
    let rt2 = b.runtime().await;
    let c2 = b.client(&rt2);
    assert_eq!(c2.hostname, hostname, "the same hostname");
    let seq = attach::rebuild(
        &b.vault,
        &b.store,
        &c2,
        &b.info(),
        DEVICE_ID,
        &*b.clock,
        LeaseConfig::default(),
    )
    .await
    .unwrap();
    assert!(seq >= high, "{seq} below the mark {high}");
}

// ---- crash sweeps ----

/// Device A, and device B about to recover A's DID and join its runtime, through a
/// strict PLC client and a recording terminal.
struct RcRig {
    a: A,
    b: World,
    old: PhraseKey,
    /// The new recovery key; a fresh one when an unsent recovery voids it.
    new: std::sync::Mutex<Arc<PhraseKey>>,
    tty: Arc<RecordingTty>,
    from_op: usize,
}

async fn rcrig() -> RcRig {
    let a = device_a().await;
    let b = a.w.sibling();
    let old = PhraseKey::from_phrase(&a.phrase).unwrap();
    let (new, _phrase) = PhraseKey::generate();
    let from_op = a.w.plc.ops(&a.w.did).len();
    RcRig {
        a,
        b,
        old,
        new: std::sync::Mutex::new(Arc::new(new)),
        tty: Arc::new(RecordingTty::default()),
        from_op,
    }
}

impl RcRig {
    fn ctx(&self) -> Ctx {
        let mut c = join_ctx_with(
            &self.b,
            &self.a.rt,
            Some(self.tty.clone() as Arc<dyn Tty>),
            NEW_PASSWORD,
        );
        c.plc = c.plc.strict();
        c
    }
}

async fn recover_run(r: &RcRig) -> Result<(), String> {
    let new = r.new.lock().unwrap().clone();
    text(identity::recover(&r.ctx(), &r.b.did, &r.old, &*new).await)?;
    join_run(r).await
}

async fn join_run(r: &RcRig) -> Result<(), String> {
    text(join_b_with(&r.b, &r.ctx()).await)
}

/// The next run: the journal's resume; else the recovery again if it left no record
/// (with a new phrase if the resume voided an unsent one); else the join again unless
/// it reset the password already.
async fn recover_next(r: &RcRig) -> Result<(), String> {
    r.b.clock.advance(11 * SEC);
    if r.b.journal().is_some() {
        match identity::resume(&r.ctx()).await {
            Ok(Some(_)) => {}
            Err(e) if e.to_string().contains("Run recover again") => {
                *r.new.lock().unwrap() = Arc::new(PhraseKey::generate().0);
            }
            other => return Err(format!("{other:?}")),
        }
    }
    if r.b
        .store
        .lock()
        .unwrap()
        .recovery_record()
        .unwrap()
        .is_none()
    {
        return recover_run(r).await;
    }
    if login(&r.a.rt, &r.b.did, NEW_PASSWORD).await.0 == 200 {
        return Ok(());
    }
    join_run(r).await
}

fn recover_check(r: &RcRig) {
    let b = &r.b;
    at_rest(
        &b.store,
        &b.plc,
        &b.did,
        &RestView::of_world(b).confirmed_by(&r.tty, r.from_op),
    );
    let ops = b.plc.ops(&b.did);
    assert_eq!(ops.len(), r.from_op + 1, "one recovery op");
    block(async {
        let client = b.client(&r.a.rt);
        assert!(
            grants_next_tick(&b.driver(client.clone())).await,
            "the next tick grants"
        );
        serves_under(&client, &b.vault.public_keys().repo).await;
        assert_eq!(login(&r.a.rt, &b.did, NEW_PASSWORD).await.0, 200);
    });
    assert!(b.store.lock().unwrap().halt().unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn sweep_recover_then_join() {
    sweep_recovering("recover then join", false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "deep sweep (6,625 runs, 14 min here): a large build host"]
async fn sweep_recover_then_join_double() {
    sweep_recovering("recover then join double", true).await;
}

async fn sweep_recovering(name: &str, double: bool) {
    let swept = Sweep::new(name, double)
        .run(
            rcrig,
            |r: &RcRig| r.b.store.clone(),
            |r| Box::pin(recover_run(r)),
            |r| Box::pin(recover_next(r)),
            |r, _| recover_check(r),
        )
        .await;
    eprintln!("sweep {name}: {swept:?}");
}

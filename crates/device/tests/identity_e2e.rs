//! Identity operations end to end, through the no-daemon commands and the daemon's
//! socket (plan 4a, Task 9).

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use pdsswarm_core::frame::Frame;
use pdsswarm_device::client::RuntimeClient;
use pdsswarm_device::commands::{self, Local};
use pdsswarm_device::daemon::{self, Config, Daemon, Intervals};
use pdsswarm_device::ipc;
use pdsswarm_device::recovery::{slip10, PhraseKey, RecoveryKey, PHRASE_PATH};
use pdsswarm_device::tty::{ScriptedTty, Tty};
use pdsswarm_runtime::testkit::{self, TestRuntime};
use serde_json::{json, Value};
use support::identity::{World, HANDLE};
use support::*;
use zeroize::Zeroizing;

const NEW_PASSWORD: &str = "a new password after recovery";

/// A phrase from fixed entropy, so the test knows what to look for.
fn chosen_phrase(byte: u8) -> String {
    bip39::Mnemonic::from_entropy(&[byte; 32])
        .unwrap()
        .to_string()
}

fn words(phrase: &str) -> Vec<String> {
    phrase.split(' ').map(str::to_string).collect()
}

/// The answers that read back `phrase`'s words at `picks`.
fn read_back(phrase: &str, picks: [usize; 3]) -> Vec<String> {
    let w = words(phrase);
    picks.iter().map(|&i| w[i].clone()).collect()
}

const PICKS: [usize; 3] = [2, 9, 17];

/// A recovery key made from `phrase` as `create` makes one: shown on `tty`, read back.
fn enrol(tty: &dyn Tty, phrase: &str) -> PhraseKey {
    let key = PhraseKey::from_phrase(phrase).unwrap();
    commands::new_phrase(tty, (key, Zeroizing::new(phrase.to_string())), PICKS).unwrap()
}

fn state_dir(w: &World) -> PathBuf {
    w.dev.dir.path().join("state")
}

fn local(w: &World, tty: Arc<dyn Tty>) -> Local {
    Local {
        dir: state_dir(w),
        vault: w.vault.clone(),
        store: w.store.clone(),
        tty,
        txt: w.txt.clone(),
        clock: w.clock.clone(),
        device_id: DEVICE_ID.into(),
    }
}

/// `create`: the DID first, then (the runtime deployed for it) `create` again, which
/// attaches. Returns the runtime and what `create` returned.
async fn create(w: &mut World, l: &Local, rec: &PhraseKey) -> (TestRuntime, Value) {
    w.did = l
        .create_did(&w.plc.url, testkit::HOSTNAME, HANDLE, |_| Ok(rec))
        .await
        .unwrap();
    let rt = w.runtime().await;
    let v = l
        .create(
            &w.plc.url,
            &rt.url,
            &rt.hostname,
            HANDLE,
            |_| Ok(rec),
            |_| Ok(cheap_hash(PASSWORD)),
        )
        .await
        .unwrap();
    assert_eq!(v["created"], json!(w.did));
    (rt, v)
}

/// A daemon over `w`'s vault and store, from the `config.toml` the commands wrote.
struct Running {
    daemon: Arc<Daemon>,
    sock: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    fn start(w: &World, edit: impl FnOnce(&mut Config)) -> Running {
        let mut cfg = Config::load(&state_dir(w)).unwrap();
        edit(&mut cfg);
        let sock = ipc::socket_path(w.dev.dir.path(), w.vault.vault_id());
        let daemon = Daemon::new(
            w.vault.clone(),
            w.store.clone(),
            w.clock.clone(),
            &state_dir(w),
            cfg,
            Intervals {
                lease_tick: Duration::from_millis(100),
                account_pull: Duration::from_secs(3600),
                blob_sweep: Duration::from_secs(3600),
                recovery_watch: Duration::from_secs(3600),
            },
        )
        .unwrap();
        daemon.set_txt(w.txt.clone());
        let (d, s) = (daemon.clone(), sock.clone());
        let task = tokio::spawn(async move { daemon::run(d, &s).await.unwrap() });
        Running { daemon, sock, task }
    }

    async fn call(&self, cmd: &str, args: Value) -> Result<Value, String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !self.sock.exists() {
            assert!(tokio::time::Instant::now() < deadline, "the socket appears");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        ipc::call(&self.sock, cmd, args)
            .await
            .map_err(|e| e.to_string())
    }

    async fn stop(self) {
        self.daemon.shutdown();
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("the daemon stops")
            .unwrap();
    }
}

/// Wait (in real time) until the runtime behind `client` holds a granted lease.
async fn until_leased(client: &RuntimeClient) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while client.identity().await.unwrap().needs_lease {
        assert!(tokio::time::Instant::now() < deadline, "timed out: leased");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The runtime behind `client` serves a head signed with `key`.
async fn serves_under(client: &RuntimeClient, key: &str) {
    use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
    use pdsswarm_core::crypto::PublicKey;
    let car = client.get_repo(None).await.unwrap();
    let (roots, blocks) = pdsswarm_core::car::read_car(&car).unwrap();
    let mut store = MemoryBlockStore::new();
    store.put_many(blocks).unwrap();
    pdsswarm_core::repo::verify_commit(&store, &roots[0], &PublicKey::from_did_key(key).unwrap())
        .expect("the runtime's head verifies under the key");
}

async fn login(rt: &TestRuntime, did: &str, password: &str) -> u16 {
    App::new(rt)
        .post(
            "/xrpc/com.atproto.server.createSession",
            &json!({"identifier": did, "password": password}),
            None,
        )
        .await
        .0
}

fn record(text: &str) -> Value {
    json!({"$type": POST, "text": text, "createdAt": "2026-12-22T00:00:00.000Z"})
}

async fn write(r: &Running, rkey: &str) -> Value {
    r.call(
        "write",
        json!({"action": "create", "collection": POST, "rkey": rkey, "record": record(rkey)}),
    )
    .await
    .unwrap()
}

fn plc_key(w: &World) -> String {
    w.plc.get(&w.did).unwrap().atproto_key
}

#[tokio::test]
async fn identity_lifecycle() {
    let phrase = chosen_phrase(0x5a);
    let mut w = World::bare().await;
    let tty = Arc::new(ScriptedTty::new(read_back(&phrase, PICKS)));
    let rec = enrol(&*tty, &phrase);
    let l = local(&w, tty);
    let (rt, _) = create(&mut w, &l, &rec).await;
    let cfg = Config::load(&state_dir(&w)).unwrap();
    assert_eq!(cfg.plc.as_deref(), Some(w.plc.url.as_str()));
    assert_eq!(cfg.did, w.did);

    // The daemon leases the new runtime at once.
    let r = Running::start(&w, |_| {});
    let client = w.client(&rt);
    until_leased(&client).await;

    // set-handle through the socket; the runtime announces it.
    w.txt
        .0
        .lock()
        .unwrap()
        .insert("_atproto.bob.test".into(), vec![format!("did={}", w.did)]);
    let v = r
        .call("identity.set_handle", json!({"handle": "bob.test"}))
        .await
        .unwrap();
    assert_eq!(v["warnings"], json!([]), "{v}");
    let state = w.plc_client().state(&w.did).await.unwrap();
    assert_eq!(state.also_known_as, vec!["at://bob.test".to_string()]);
    let mut frames = client.subscribe(Some(0)).await.unwrap();
    loop {
        let f = tokio::time::timeout(Duration::from_secs(5), frames.next())
            .await
            .expect("an #identity with the new handle")
            .unwrap()
            .unwrap();
        if let Frame::Identity { handle, .. } = f {
            if handle.as_deref() == Some("bob.test") {
                break;
            }
        }
    }
    drop(frames);
    let shown = r.call("identity.show", json!({})).await.unwrap();
    assert_eq!(shown["identity"]["handle"], json!("bob.test"), "{shown}");
    assert_eq!(shown["pending"], Value::Null);

    // Rotate with the runtime reachable; app writes land under the new key.
    let k0 = w.vault.public_keys().repo;
    w.clock.advance(11 * SEC);
    let v = r.call("identity.rotate_repo_key", json!({})).await.unwrap();
    assert_eq!(v["warnings"], json!([]), "{v}");
    let k1 = w.vault.public_keys().repo;
    assert_ne!(k1, k0);
    assert_eq!(plc_key(&w), k1);
    until_leased(&client).await;
    serves_under(&client, &k1).await;
    w.clock.advance(SEC);
    let out = write(&r, "after-rotate").await;
    assert_eq!(out["outcome"], json!("written"), "{out}");

    // Cut off: rotate again (fast failover), then rebuild onto a new runtime, leased
    // at once.
    rt.cut();
    let e = r
        .call("identity.rotate_repo_key", json!({}))
        .await
        .unwrap_err();
    assert!(e.contains("--failover"), "a routine rotation stops: {e}");
    assert_eq!(w.vault.public_keys().repo, k1);
    let v = r
        .call("identity.rotate_repo_key", json!({"failover": true}))
        .await
        .unwrap();
    let k2 = w.vault.public_keys().repo;
    assert_ne!(k2, k1);
    assert_eq!(plc_key(&w), k2, "{v}");
    let rt2 = w.runtime().await;
    r.call(
        "rebuild",
        json!({"runtime": rt2.url, "hostname": rt2.hostname}),
    )
    .await
    .unwrap();
    let c2 = w.client(&rt2);
    assert!(!c2.identity().await.unwrap().needs_lease, "leased at once");
    serves_under(&c2, &k2).await;
    let out = write(&r, "on-new").await;
    assert_eq!(out["outcome"], json!("written"), "{out}");
    r.stop().await;

    // The Mac is lost. A new one recovers with the phrase, then joins the runtime.
    let b = w.sibling();
    let new_phrase = chosen_phrase(0xa5);
    let mut answers = vec![phrase.clone()];
    answers.extend(read_back(&new_phrase, PICKS));
    let tty_b = Arc::new(ScriptedTty::new(answers));
    let old = commands::read_phrase(&*tty_b, "The recovery phrase: ").unwrap();
    let new = enrol(&*tty_b, &new_phrase);
    let lb = local(&b, tty_b);
    let v = lb
        .recover(&w.plc.url, &w.did, &old, |_| Ok(&new))
        .await
        .unwrap();
    assert_eq!(v["recovered"], json!(w.did));
    let state = w.plc_client().state(&w.did).await.unwrap();
    assert_eq!(state.rotation_keys[0], b.vault.public_keys().rotation);
    assert_eq!(state.rotation_keys[1], new.did_key());

    b.clock.advance(11 * SEC);
    let v = lb
        .join(
            &w.plc.url,
            &rt2.url,
            &rt2.hostname,
            &cheap_hash(NEW_PASSWORD),
        )
        .await
        .unwrap();
    assert!(
        v["warnings"].to_string().contains("no surviving device"),
        "{v}"
    );
    let cb = b.client(&rt2);
    assert!(!cb.identity().await.unwrap().needs_lease, "leased at once");
    serves_under(&cb, &b.vault.public_keys().repo).await;
    // The account was reset.
    assert_eq!(login(&rt2, &w.did, PASSWORD).await, 401);
    assert_eq!(login(&rt2, &w.did, NEW_PASSWORD).await, 200);
    let cfg = Config::load(&state_dir(&b)).unwrap();
    assert_eq!(cfg.runtime, rt2.url);
    assert_eq!(cfg.atproto_key, b.vault.public_keys().repo);

    // B's daemon runs from that config.
    let r = Running::start(&b, |_| {});
    let shown = r.call("identity.show", json!({})).await.unwrap();
    assert_eq!(shown["recovery"]["did"], json!(w.did), "{shown}");
    let out = write(&r, "from-b").await;
    assert_eq!(out["outcome"], json!("written"), "{out}");
    r.stop().await;
}

/// The daemon has no terminal (decided 2026-12-22): against a directory treated as
/// public it signs and journals the operation and asks; the CLI confirms on its own
/// terminal and sends the CID back, or aborts.
#[tokio::test]
async fn daemon_commands_confirm_on_the_cli_terminal() {
    let mut w = World::bare().await;
    let l = local(&w, Arc::new(ScriptedTty::new(Vec::<String>::new())));
    let rec = w.recovery_key.clone();
    let rec = pdsswarm_device::recovery::SoftRecovery::new(rec);
    w.did = l
        .create_did(&w.plc.url, testkit::HOSTNAME, HANDLE, |_| Ok(&rec))
        .await
        .unwrap();
    let rt = w.runtime().await;
    l.create(
        &w.plc.url,
        &rt.url,
        &rt.hostname,
        HANDLE,
        |_| Ok(&rec),
        |_| Ok(cheap_hash(PASSWORD)),
    )
    .await
    .unwrap();
    let ops = w.plc.ops(&w.did).len();
    let old = w.vault.public_keys().repo;
    let r = Running::start(&w, |_| {});
    r.daemon.treat_directory_as_public();

    let v = r
        .call("identity.set_handle", json!({"handle": "bob.test"}))
        .await
        .unwrap();
    let ask = v["needs_confirmation"].clone();
    assert_eq!(ask["typed"], json!(w.did));
    assert_eq!(
        w.plc.ops(&w.did).len(),
        ops,
        "nothing sent before the CLI confirms"
    );
    // The CLI's terminal: a wrong answer is refused there.
    assert!(commands::confirm_pending(&ScriptedTty::new(["no"]), &ask).is_err());
    let tty = ScriptedTty::new([w.did.clone()]);
    let cid = commands::confirm_pending(&tty, &ask).unwrap();
    assert!(tty.shown().iter().any(|s| s.contains("bob.test")));
    assert!(tty.shown().iter().any(|s| s.contains(&w.plc.url)));
    // A confirmation of another operation does not count.
    let other = w.plc.ops(&w.did)[0].cid.to_string();
    assert!(r
        .call("identity.confirm", json!({"cid": other}))
        .await
        .is_err());
    assert_eq!(w.plc.ops(&w.did).len(), ops);
    let v = r
        .call("identity.confirm", json!({"cid": cid}))
        .await
        .unwrap();
    assert_eq!(v["did"], json!(w.did));
    assert_eq!(w.plc.ops(&w.did).len(), ops + 1);

    // A rotation asks first: nothing is held meanwhile.
    let v = r.call("identity.rotate_repo_key", json!({})).await.unwrap();
    assert!(v["needs_confirmation"].is_object(), "{v}");
    assert!(w.store.lock().unwrap().grants_held().unwrap().is_none());
    // Resumed on demand, it still asks; aborted, nothing changed.
    let v = r.call("identity.resume", json!({})).await.unwrap();
    assert!(v["needs_confirmation"].is_object(), "{v}");
    r.call("identity.abort", json!({})).await.unwrap();
    assert!(w.journal().is_none());
    assert!(w.store.lock().unwrap().grants_held().unwrap().is_none());
    assert_eq!(w.plc.ops(&w.did).len(), ops + 1);
    assert_eq!(plc_key(&w), old);
    let v = r.call("identity.resume", json!({})).await.unwrap();
    assert_eq!(v, json!({"pending": null}));
    r.stop().await;
}

/// A new phrase is shown only on the run that uses it (final review BL1): a run that
/// finds the DID or the recovery made already (a resumed one too) asks for none, and
/// says the earlier phrase still stands.
#[tokio::test]
async fn phrase_shown_only_on_the_run_that_uses_it() {
    let mut w = World::bare().await;
    let phrase = chosen_phrase(0x11);
    let tty = Arc::new(ScriptedTty::new(read_back(&phrase, PICKS)));
    let l = local(&w, tty.clone());
    let asked = std::cell::Cell::new(0);
    let new_recovery = |t: &dyn Tty| {
        asked.set(asked.get() + 1);
        let key = PhraseKey::from_phrase(&phrase).unwrap();
        commands::new_phrase(t, (key, Zeroizing::new(phrase.clone())), PICKS)
    };
    // The genesis lands, and the run stops before the journal says so (fault points
    // 0-3 the journal, marker and identity state, 4 the move to Submitted).
    w.store.lock().unwrap().fail_after(4);
    assert!(l
        .create_did(&w.plc.url, testkit::HOSTNAME, HANDLE, new_recovery)
        .await
        .is_err());
    w.store.lock().unwrap().clear_faults();
    assert_eq!(asked.get(), 1);
    // How often a phrase was shown (its numbered word list).
    let listed = |p: &str| format!("24. {}\n", words(p)[23]);
    let shown = |t: &ScriptedTty| {
        t.shown()
            .iter()
            .filter(|s| s.contains(&listed(&phrase)))
            .count()
    };
    assert_eq!(shown(&tty), 1);

    // Run again: resumed and finished, with no new phrase.
    let never = |_: &dyn Tty| -> Result<PhraseKey, String> { panic!("a new phrase was asked for") };
    w.did = l
        .create_did(&w.plc.url, testkit::HOSTNAME, HANDLE, never)
        .await
        .unwrap();
    assert_eq!(w.plc.ops(&w.did).len(), 1);
    assert!(tty.shown().iter().any(|s| s.contains("still stands")));
    let rt = w.runtime().await;
    l.create(&w.plc.url, &rt.url, &rt.hostname, HANDLE, never, |_| {
        Ok(cheap_hash(PASSWORD))
    })
    .await
    .unwrap();
    assert_eq!(shown(&tty), 1, "the phrase was shown once");

    // A recovery: the new phrase once, and not on a second run.
    let b = w.sibling();
    let p2 = chosen_phrase(0x22);
    let tty_b = Arc::new(ScriptedTty::new(read_back(&p2, PICKS)));
    let lb = local(&b, tty_b.clone());
    let old = PhraseKey::from_phrase(&phrase).unwrap();
    let v = lb
        .recover(&w.plc.url, &w.did, &old, |t: &dyn Tty| {
            let key = PhraseKey::from_phrase(&p2).unwrap();
            commands::new_phrase(t, (key, Zeroizing::new(p2.clone())), PICKS)
        })
        .await
        .unwrap();
    let again = lb.recover(&w.plc.url, &w.did, &old, never).await.unwrap();
    assert_eq!(again["op"], v["op"]);
    assert_eq!(w.plc.ops(&w.did).len(), 2, "one recovery");
    assert_eq!(
        tty_b
            .shown()
            .iter()
            .filter(|s| s.contains(&listed(&p2)))
            .count(),
        1
    );
    assert!(tty_b.shown().iter().any(|s| s.contains("still stands")));
}

/// Journal a signed, unsent handle change on `w`'s DID, by its vault's rotation key.
async fn pending_handle_change(w: &World) {
    use pdsswarm_device::store::{IdentityKind, Journal, Stage};
    let state = w.plc_client().state(&w.did).await.unwrap();
    let mut op = pdsswarm_core::plc::update_from(&state);
    op.also_known_as = vec!["at://bob.test".into()];
    let op = pdsswarm_core::plc::sign_op(op, &*w.vault.rotation_signer("t")).unwrap();
    let j = Journal {
        kind: IdentityKind::Handle,
        did: Some(w.did.clone()),
        op: op.into(),
        stage: Stage::Signed,
        data: json!({"handle": "bob.test"}),
        plc: Some(w.plc_client().base().to_string()),
        confirmed: None,
    };
    w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_journal(&j))
        .unwrap();
}

/// The pending journal is the handle change, unsent.
fn handle_change_untouched(w: &World, ops: usize, e: &str) {
    assert!(e.contains("in progress"), "{e}");
    assert_eq!(w.plc.ops(&w.did).len(), ops, "nothing sent");
    let j = w.store.lock().unwrap().journal().unwrap().unwrap();
    assert_eq!(j.kind, pdsswarm_device::store::IdentityKind::Handle);
}

/// `recover` and `join` resume only their own operation: another pending one (a handle
/// change here) is refused untouched, before any phrase, key or directory step (A3-R2's
/// pattern).
#[tokio::test]
async fn recover_and_join_leave_another_pending_operation() {
    let never = |_: &dyn Tty| -> Result<PhraseKey, String> { panic!("a new phrase was asked for") };
    let mut a = World::bare().await;
    let p1 = chosen_phrase(0x44);
    let rec = PhraseKey::from_phrase(&p1).unwrap();
    let la = local(&a, Arc::new(ScriptedTty::new(Vec::<String>::new())));
    let (rt, _) = create(&mut a, &la, &rec).await;

    // A recover in front of the creating device's own pending change.
    pending_handle_change(&a).await;
    let ops = a.plc.ops(&a.did).len();
    let e = la
        .recover(&a.plc.url, &a.did, &rec, never)
        .await
        .unwrap_err();
    handle_change_untouched(&a, ops, &e);

    // A join in front of a pending change on the recovered device.
    let mut b = a.sibling();
    b.did = a.did.clone();
    let new = PhraseKey::from_phrase(&chosen_phrase(0x55)).unwrap();
    let lb = local(&b, Arc::new(ScriptedTty::new(Vec::<String>::new())));
    lb.recover(&b.plc.url, &b.did, &rec, |_| Ok(&new))
        .await
        .unwrap();
    pending_handle_change(&b).await;
    let ops = b.plc.ops(&b.did).len();
    b.clock.advance(11 * SEC);
    let e = lb
        .join(&b.plc.url, &rt.url, &rt.hostname, &cheap_hash(NEW_PASSWORD))
        .await
        .unwrap_err();
    handle_change_untouched(&b, ops, &e);
}

/// A handle that is not one is refused before the phrase is shown (A3-R7).
#[tokio::test]
async fn a_bad_handle_is_refused_before_the_phrase() {
    let w = World::bare().await;
    let l = local(&w, Arc::new(ScriptedTty::new(Vec::<String>::new())));
    let e = l
        .create_did(
            &w.plc.url,
            testkit::HOSTNAME,
            "notahandle",
            |_: &dyn Tty| -> Result<PhraseKey, String> {
                panic!("a phrase shown for a bad handle")
            },
        )
        .await
        .unwrap_err();
    assert!(e.contains("notahandle"), "{e}");
    assert!(w.store.lock().unwrap().identity_state().unwrap().is_none());
}

/// `create` cut off after its attach, before `config.toml` (CRIT-2): run again, it
/// saves `config.toml` for the runtime it attached to, with no new phrase and no
/// password. A runtime that does not serve the replica's head is refused.
#[tokio::test]
async fn create_cut_after_attach_saves_config_without_a_phrase() {
    let mut w = World::bare().await;
    let phrase = chosen_phrase(0x33);
    let tty = Arc::new(ScriptedTty::new(read_back(&phrase, PICKS)));
    let rec = enrol(&*tty, &phrase);
    let l = local(&w, tty);
    w.did = l
        .create_did(&w.plc.url, testkit::HOSTNAME, HANDLE, |_| Ok(&rec))
        .await
        .unwrap();
    let rt = w.runtime().await;
    pdsswarm_device::attach::attach(
        &w.vault,
        &w.store,
        &w.client(&rt),
        &w.info(),
        DEVICE_ID,
        &*w.clock,
        Default::default(),
        Some(json!({"password_hash": cheap_hash(PASSWORD)})),
    )
    .await
    .unwrap();
    assert!(Config::load(&state_dir(&w)).is_err());

    let never = |_: &dyn Tty| -> Result<PhraseKey, String> { panic!("a new phrase was asked for") };
    let no_password =
        |_: &dyn Tty| -> Result<String, String> { panic!("a password was asked for") };
    let other = w.runtime().await;
    let e = l
        .create(
            &w.plc.url,
            &other.url,
            &other.hostname,
            HANDLE,
            never,
            no_password,
        )
        .await
        .unwrap_err();
    assert!(e.contains(&w.did), "{e}");
    assert!(Config::load(&state_dir(&w)).is_err());
    // The right runtime under another hostname than the attach followed (A3-R7).
    let e = l
        .create(
            &w.plc.url,
            &rt.url,
            "wrong.example.com",
            HANDLE,
            never,
            no_password,
        )
        .await
        .unwrap_err();
    assert!(e.contains("--hostname"), "{e}");
    assert!(Config::load(&state_dir(&w)).is_err());

    let v = l
        .create(
            &w.plc.url,
            &rt.url,
            &rt.hostname,
            HANDLE,
            never,
            no_password,
        )
        .await
        .unwrap();
    assert_eq!(v["created"], json!(w.did), "{v}");
    let cfg = Config::load(&state_dir(&w)).unwrap();
    assert_eq!(
        (cfg.did.as_str(), cfg.runtime.as_str()),
        (w.did.as_str(), rt.url.as_str())
    );
    // Finished: run again, refused before any phrase.
    let e = l
        .create(
            &w.plc.url,
            &rt.url,
            &rt.hostname,
            HANDLE,
            never,
            no_password,
        )
        .await
        .unwrap_err();
    assert!(e.contains("already holds"), "{e}");
}

/// Every file under `dir`, with its bytes.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(files(&p));
        } else if let Ok(b) = std::fs::read(&p) {
            out.push((p, b));
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// What a phrase must never leave behind: each pair of adjacent words, its BIP39
/// seed, and the key derived from it (raw and hex).
fn needles(phrase: &str) -> Vec<(String, Vec<u8>)> {
    let w = words(phrase);
    let mut out: Vec<(String, Vec<u8>)> = w
        .windows(2)
        .map(|p| {
            let s = format!("{} {}", p[0], p[1]);
            (format!("words `{s}`"), s.into_bytes())
        })
        .collect();
    let seed = bip39::Mnemonic::parse(phrase).unwrap().to_seed("");
    let (key, _) = slip10::derive(&seed, &PHRASE_PATH);
    out.push(("the seed".into(), seed.to_vec()));
    out.push(("the key".into(), key.to_vec()));
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    out.push(("the key in hex".into(), hex.into_bytes()));
    out
}

#[tokio::test]
async fn secrets_never_written() {
    let p1 = chosen_phrase(0x5a);
    let p2 = chosen_phrase(0xa5);
    let mut out: Vec<String> = Vec::new();

    // create, as the CLI runs it: the phrase shown on the terminal and read back.
    let mut a = World::bare().await;
    let tty_a = Arc::new(ScriptedTty::new(read_back(&p1, PICKS)));
    let rec = enrol(&*tty_a, &p1);
    assert!(
        tty_a.shown().iter().any(|s| s.contains(&words(&p1)[0])),
        "the phrase went to the terminal"
    );
    let la = local(&a, tty_a);
    let (rt, v) = create(&mut a, &la, &rec).await;
    out.push(v.to_string());

    // recover and join on a new vault, the old phrase typed in and a new one shown.
    let b = a.sibling();
    let mut answers = vec![p1.clone()];
    answers.extend(read_back(&p2, PICKS));
    let tty_b = Arc::new(ScriptedTty::new(answers));
    let old = commands::read_phrase(&*tty_b, "The recovery phrase: ").unwrap();
    let new = enrol(&*tty_b, &p2);
    let lb = local(&b, tty_b);
    out.push(
        lb.recover(&a.plc.url, &a.did, &old, |_| Ok(&new))
            .await
            .unwrap()
            .to_string(),
    );
    b.clock.advance(11 * SEC);
    out.push(
        lb.join(&a.plc.url, &rt.url, &rt.hostname, &cheap_hash(NEW_PASSWORD))
            .await
            .unwrap()
            .to_string(),
    );
    // Errors are printed too: a wrong phrase's.
    let tty_c = ScriptedTty::new([format!("{p1} {}", words(&p1)[0])]);
    out.push(commands::read_phrase(&tty_c, "phrase: ").unwrap_err());

    let mut hay: Vec<(String, Vec<u8>)> = Vec::new();
    for w in [&a, &b] {
        for (p, bytes) in files(w.dev.dir.path()) {
            hay.push((p.display().to_string(), bytes));
        }
    }
    hay.push(("stdout and stderr".into(), out.join("\n").into_bytes()));
    // The search finds what is there: the DID is in the store and the output.
    assert!(
        hay.iter()
            .filter(|(_, h)| contains(h, a.did.as_bytes()))
            .count()
            >= 2
    );
    for phrase in [&p1, &p2] {
        for (what, needle) in needles(phrase) {
            for (name, h) in &hay {
                assert!(!contains(h, &needle), "{what} found in {name}");
            }
        }
    }
}

/// `pdsswarm tombstone` through the daemon, against a directory treated as public: the
/// CLI shows the warning and has the full DID typed (a mistyped one signs nothing),
/// then the usual confirmation bound to the CID. Afterwards writes, handle changes and
/// rotations are refused, `status` and `deployment` say tombstoned, and a restarted
/// daemon still does, without ever asking for Touch ID.
#[tokio::test]
async fn tombstone_through_the_daemon() {
    let mut w = World::bare().await;
    let l = local(&w, Arc::new(ScriptedTty::new(Vec::<String>::new())));
    let rec = pdsswarm_device::recovery::SoftRecovery::new(w.recovery_key.clone());
    w.did = l
        .create_did(&w.plc.url, testkit::HOSTNAME, HANDLE, |_| Ok(&rec))
        .await
        .unwrap();
    let rt = w.runtime().await;
    l.create(
        &w.plc.url,
        &rt.url,
        &rt.hostname,
        HANDLE,
        |_| Ok(&rec),
        |_| Ok(cheap_hash(PASSWORD)),
    )
    .await
    .unwrap();
    let r = Running::start(&w, |_| {});
    r.daemon.treat_directory_as_public();
    let client = w.client(&rt);
    until_leased(&client).await;
    w.clock.advance(SEC);
    assert_eq!(write(&r, "before").await["outcome"], json!("written"));
    let ops = w.plc.ops(&w.did).len();
    let signs = w.dev.hw.sign_count();

    // A mistyped DID: refused on the terminal, nothing signed or sent.
    let e = commands::tombstone(&ScriptedTty::new(["did:plc:nope"]), {
        let r = &r;
        move |c: String, a| async move { r.call(&c, a).await }
    })
    .await
    .unwrap_err();
    assert!(e.contains("nothing was signed"), "{e}");
    assert_eq!(w.dev.hw.sign_count(), signs);
    assert_eq!(w.plc.ops(&w.did).len(), ops);
    // Nor can a caller of the daemon skip the DID check.
    let e = r
        .call("identity.tombstone", json!({"did": "did:plc:nope"}))
        .await
        .unwrap_err();
    assert!(e.contains("nothing was signed"), "{e}");
    assert_eq!(w.dev.hw.sign_count(), signs);
    assert!(w.journal().is_none());

    // The DID, then the directory confirmation bound to the CID.
    let tty = ScriptedTty::new([w.did.clone(), w.did.clone()]);
    let v = commands::tombstone(&tty, {
        let r = &r;
        move |c: String, a| async move { r.call(&c, a).await }
    })
    .await
    .unwrap();
    assert_eq!(v["did"], json!(w.did), "{v}");
    let shown = tty.shown().join("\n");
    assert!(shown.contains("not even the 72 h window"), "{shown}");
    assert!(shown.contains("plc_tombstone"), "{shown}");
    assert_eq!(w.dev.hw.sign_count(), signs + 1);
    assert_eq!(w.plc.ops(&w.did).len(), ops + 1);
    let gone = reqwest::get(format!("{}/{}/data", w.plc.url, w.did))
        .await
        .unwrap()
        .status();
    assert_eq!(gone, reqwest::StatusCode::GONE);
    // Hand-attached (no deployment record): idle, and the follower stops once the
    // confirmed tombstone is recorded (decision 9, B2-P3).
    assert!(r.daemon.idle());
    let mut stopped = false;
    for _ in 0..500 {
        if !r.daemon.following().await {
            stopped = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(stopped, "the follower stops after a tombstone");

    let ended = |r: Result<Value, String>| {
        let e = r.unwrap_err();
        assert!(e.contains("tombstoned"), "{e}");
    };
    let did = w.did.clone();
    let check = move |status: Value, deployment: Value| {
        assert_eq!(status["tombstoned"]["did"], json!(did), "{status}");
        assert_eq!(status["tombstoned"]["rank"], json!(0), "{status}");
        assert_eq!(deployment["tombstoned"]["did"], json!(did), "{deployment}");
    };
    check(
        r.call("status", json!({})).await.unwrap(),
        r.call("deployment", json!({})).await.unwrap(),
    );
    ended(
        r.call(
            "write",
            json!({"action": "create", "collection": POST, "rkey": "after", "record": record("after")}),
        )
        .await,
    );
    ended(
        r.call("identity.set_handle", json!({"handle": "bob.test"}))
            .await,
    );
    ended(r.call("identity.rotate_repo_key", json!({})).await);
    ended(r.call("identity.tombstone", json!({})).await);
    r.stop().await;

    // A new process: still ended, and nothing unattended asks for Touch ID.
    w.reopen();
    w.dev.hw.forbid_presence(true);
    let r = Running::start(&w, |_| {});
    tokio::time::sleep(Duration::from_millis(300)).await;
    check(
        r.call("status", json!({})).await.unwrap(),
        r.call("deployment", json!({})).await.unwrap(),
    );
    assert_eq!(
        r.call("identity.resume", json!({})).await.unwrap(),
        json!({"pending": null})
    );
    ended(
        r.call(
            "write",
            json!({"action": "create", "collection": POST, "rkey": "later", "record": record("later")}),
        )
        .await,
    );
    ended(
        r.call("identity.set_handle", json!({"handle": "bob.test"}))
            .await,
    );
    r.stop().await;
    w.dev.hw.forbid_presence(false);
}

/// A6-1: `join` takes over a runtime the device did not build: it refuses one older than
/// the device needs (a missing version is older) before any journal, and a resumed join
/// refuses one too, its journal kept.
#[tokio::test]
async fn join_refuses_a_runtime_older_than_the_device_needs() {
    let mut a = World::bare().await;
    let rec = PhraseKey::from_phrase(&chosen_phrase(0x66)).unwrap();
    let la = local(&a, Arc::new(ScriptedTty::new(Vec::<String>::new())));
    let (rt, _) = create(&mut a, &la, &rec).await;
    let mut b = a.sibling();
    b.did = a.did.clone();
    let new = PhraseKey::from_phrase(&chosen_phrase(0x77)).unwrap();
    let lb = local(&b, Arc::new(ScriptedTty::new(Vec::<String>::new())));
    lb.recover(&b.plc.url, &b.did, &rec, |_| Ok(&new))
        .await
        .unwrap();
    b.clock.advance(11 * SEC);
    let hash = cheap_hash(NEW_PASSWORD);
    let join = || lb.join(&b.plc.url, &rt.url, &rt.hostname, &hash);
    let old = |e: &str| {
        assert!(e.contains("older than this device needs"), "{e}");
        assert!(e.contains("pdsswarm failover"), "{e}");
    };

    for v in [Some("0.2.0"), None] {
        rt.report_version(v);
        old(&join().await.unwrap_err());
        assert!(
            b.store.lock().unwrap().journal().unwrap().is_none(),
            "{v:?}"
        );
    }

    // A join cut off in step 0 (the device list refused once), resumed against a runtime
    // that now reports an older version: refused, the journal kept for a later run.
    rt.report_version(Some(pdsswarm_runtime::VERSION));
    rt.fail_next("/control/v1/devices", 1);
    join().await.unwrap_err();
    let kind = |b: &World| b.store.lock().unwrap().journal().unwrap().map(|j| j.kind);
    assert_eq!(kind(&b), Some(pdsswarm_device::store::IdentityKind::Join));
    rt.report_version(Some("0.2.0"));
    old(&join().await.unwrap_err());
    assert_eq!(kind(&b), Some(pdsswarm_device::store::IdentityKind::Join));
    rt.report_version(Some(pdsswarm_runtime::VERSION));
    // The runtime takes one anonymous identity refresh per 10 s.
    b.clock.advance(11 * SEC);
    join().await.unwrap();
    assert_eq!(kind(&b), None);
}

/// A6-2: a command refusing another command's pending identity operation names the
/// command that owns it: `create`, `recover` and `join` resume only their own, a hostname
/// move sends its endpoint operation, and `identity resume` the rest.
#[tokio::test]
async fn a_refused_pending_operation_names_the_command_that_owns_it() {
    use pdsswarm_device::store::IdentityKind;
    let never = |_: &dyn Tty| -> Result<PhraseKey, String> { panic!("a new phrase was asked for") };
    let mut a = World::bare().await;
    let rec = PhraseKey::from_phrase(&chosen_phrase(0x88)).unwrap();
    let la = local(&a, Arc::new(ScriptedTty::new(Vec::<String>::new())));
    let _rt = create(&mut a, &la, &rec).await;
    pending_handle_change(&a).await;
    let cases = [
        (IdentityKind::Create, "`pdsswarm create`"),
        (IdentityKind::Recover, "`pdsswarm recover`"),
        (IdentityKind::Join, "`pdsswarm join`"),
        (IdentityKind::Handle, "`pdsswarm identity resume`"),
        (IdentityKind::RotateRepoKey, "`pdsswarm identity resume`"),
        (IdentityKind::Tombstone, "`pdsswarm identity resume`"),
        (IdentityKind::Endpoint, "`pdsswarm move-hostname"),
    ];
    for (kind, owner) in cases {
        a.store
            .lock()
            .unwrap()
            .transaction(|tx| {
                let mut j = tx.journal()?.unwrap();
                j.kind = kind;
                tx.set_journal(&j)
            })
            .unwrap();
        // `recover` refuses every kind but its own; `create` refuses a recovery's.
        let e = if kind == IdentityKind::Recover {
            la.create_did(&a.plc.url, testkit::HOSTNAME, HANDLE, never)
                .await
                .unwrap_err()
        } else {
            la.recover(&a.plc.url, &a.did, &rec, never)
                .await
                .unwrap_err()
        };
        assert!(e.contains("in progress"), "{kind:?}: {e}");
        assert!(e.contains(owner), "{kind:?}: {e}");
        if !owner.contains("identity resume") {
            assert!(!e.contains("identity resume"), "{kind:?}: {e}");
        }
    }
}

/// A6-R2: `create` run again after a cut-off between its attach and `config.toml` saves
/// the runtime only once its version is checked: one older than the device needs (or
/// naming none) is refused and nothing is saved.
#[tokio::test]
async fn create_resumed_after_attach_refuses_an_old_runtime() {
    let mut w = World::bare().await;
    let phrase = chosen_phrase(0x99);
    let tty = Arc::new(ScriptedTty::new(read_back(&phrase, PICKS)));
    let rec = enrol(&*tty, &phrase);
    let l = local(&w, tty);
    w.did = l
        .create_did(&w.plc.url, testkit::HOSTNAME, HANDLE, |_| Ok(&rec))
        .await
        .unwrap();
    let rt = w.runtime().await;
    pdsswarm_device::attach::attach(
        &w.vault,
        &w.store,
        &w.client(&rt),
        &w.info(),
        DEVICE_ID,
        &*w.clock,
        Default::default(),
        Some(json!({"password_hash": cheap_hash(PASSWORD)})),
    )
    .await
    .unwrap();
    let never = |_: &dyn Tty| -> Result<PhraseKey, String> { panic!("a new phrase was asked for") };
    let no_password =
        |_: &dyn Tty| -> Result<String, String> { panic!("a password was asked for") };
    for v in [Some("0.2.0"), None] {
        rt.report_version(v);
        let e = l
            .create(
                &w.plc.url,
                &rt.url,
                &rt.hostname,
                HANDLE,
                never,
                no_password,
            )
            .await
            .unwrap_err();
        assert!(e.contains("older than this device needs"), "{v:?}: {e}");
        assert!(
            Config::load(&state_dir(&w)).is_err(),
            "{v:?}: nothing saved"
        );
    }
    rt.report_version(Some(pdsswarm_runtime::VERSION));
    l.create(
        &w.plc.url,
        &rt.url,
        &rt.hostname,
        HANDLE,
        never,
        no_password,
    )
    .await
    .unwrap();
    assert_eq!(Config::load(&state_dir(&w)).unwrap().runtime, rt.url);
}

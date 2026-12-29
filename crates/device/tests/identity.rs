//! Staged identity operations through the gated PLC client (plan 4a, Task 4).

mod support;

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use pdsswarm_core::frame::Frame;
use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_core::plc::{sign_op, update_from, PlcState, UnsignedOp};

use pdsswarm_device::attach::{attach, DidInfo};
use pdsswarm_device::identity::{self, check_op, IdentityError};
use pdsswarm_device::plc::{confirm_on_tty, Gate, PlcClient, PlcClientError};
use pdsswarm_device::recovery::RecoveryKey;
use pdsswarm_device::store::{IdentityKind, Journal, Stage};
use pdsswarm_device::tty::ScriptedTty;
use serde_json::json;
use support::identity::{World, HANDLE};
use support::sweep::{text, IdRig, Sweep};
use support::*;

/// The op `set_handle` would make: the head with `at://{handle}`.
async fn handle_op(w: &World, handle: &str) -> (PlcState, pdsswarm_core::plc::SignedOp) {
    let state = w.plc_client().state(&w.did).await.unwrap();
    let mut op = update_from(&state);
    op.also_known_as = vec![format!("at://{handle}")];
    let signed = sign_op(op, &*w.vault.rotation_signer("test")).unwrap();
    (state, signed)
}

fn journal(w: &World, op: pdsswarm_core::plc::SignedOp, stage: Stage, handle: &str) -> Journal {
    Journal {
        kind: IdentityKind::Handle,
        did: Some(w.did.clone()),
        op: op.into(),
        stage,
        data: json!({"handle": handle}),
        plc: Some(w.plc_client().base().to_string()),
        confirmed: None,
    }
}

fn put_journal(w: &World, j: &Journal) {
    w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_journal(j))
        .unwrap();
}

#[tokio::test]
async fn set_handle_end_to_end() {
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
    // The runtime takes one refresh per 10 s.
    w.clock.advance(10 * SEC);

    let done = identity::set_handle(&w.ctx(Some(client.clone())), "Bob.Test")
        .await
        .unwrap();
    // No `_atproto` TXT record: a warning, not a failure.
    assert!(
        done.warnings
            .iter()
            .any(|m| m.contains("_atproto.bob.test")),
        "{:?}",
        done.warnings
    );
    let state = w.plc_client().state(&w.did).await.unwrap();
    assert_eq!(state.also_known_as, vec!["at://bob.test".to_string()]);
    assert_eq!(state.head, done.cid);
    let id = w.identity().unwrap();
    assert_eq!(id.handle.as_deref(), Some("bob.test"));
    assert_eq!(id.recovery_key, Some(w.recovery.did_key()));
    assert!(w.journal().is_none());

    // The runtime announced it.
    let mut frames = client.subscribe(Some(0)).await.unwrap();
    loop {
        let f = tokio::time::timeout(Duration::from_secs(5), frames.next())
            .await
            .expect("an #identity with the new handle")
            .unwrap()
            .unwrap();
        if let Frame::Identity { handle, did, .. } = f {
            if handle.as_deref() == Some("bob.test") {
                assert_eq!(did, w.did);
                break;
            }
        }
    }

    // With the TXT record in place there is no warning.
    w.txt
        .0
        .lock()
        .unwrap()
        .insert("_atproto.carol.test".into(), vec![format!("did={}", w.did)]);
    w.clock.advance(10 * SEC);
    let done = identity::set_handle(&w.ctx(Some(client)), "carol.test")
        .await
        .unwrap();
    assert!(done.warnings.is_empty(), "{:?}", done.warnings);
}

/// Two operations started together: both pass the first idle check before either is
/// journalled; the second, under the identity lock, finds the first's journal and is
/// refused as busy, and the journal stays the first's.
#[tokio::test]
async fn second_operation_started_together_is_busy() {
    let w = World::new().await;
    let strict = || {
        let mut c = w.ctx(None);
        c.plc = w.plc_client().strict();
        c
    };
    let (c1, c2) = (strict(), strict());
    let (a, b) = tokio::join!(
        identity::set_handle(&c1, "bob.test"),
        identity::set_handle(&c2, "carol.test")
    );
    let waits =
        |r: &Result<_, IdentityError>| matches!(r, Err(IdentityError::NeedsConfirmation { .. }));
    let busy = |r: &Result<_, IdentityError>| matches!(r, Err(IdentityError::Busy(_)));
    assert!(
        (waits(&a) && busy(&b)) || (busy(&a) && waits(&b)),
        "{a:?} {b:?}"
    );
    let kept = w.journal().unwrap().data["handle"].clone();
    let first = if waits(&a) { "bob.test" } else { "carol.test" };
    assert_eq!(kept, json!(first));
    assert_eq!(w.plc.ops(&w.did).len(), 1);
}

#[tokio::test]
async fn journal_written_before_submit() {
    let w = World::new().await;
    // The journal write is the first store write: fail it, and nothing is sent.
    w.store.lock().unwrap().fail_after(0);
    let err = identity::set_handle(&w.ctx(None), "bob.test")
        .await
        .unwrap_err();
    assert!(matches!(err, IdentityError::Store(_)), "{err}");
    assert_eq!(w.plc.ops(&w.did).len(), 1, "nothing reached the directory");
    assert!(w.journal().is_none());

    // A directory that reads, then drops the POST unapplied: the journal is there,
    // at Signed.
    let audit: serde_json::Value = reqwest::get(format!("{}/{}/log/audit", w.plc.url, w.did))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fake = Fake::start(&[
        (&format!("/{}/log/audit", w.did), Reply::Json(200, audit)),
        (&format!("/{}", w.did), Reply::Drop),
    ])
    .await;
    let mut ctx = w.ctx(None);
    ctx.plc = PlcClient::new(fake.url.parse().unwrap(), Gate::Loopback).unwrap();
    let err = identity::set_handle(&ctx, "bob.test").await.unwrap_err();
    assert!(matches!(err, IdentityError::Plc(_)), "{err}");
    let j = w.journal().expect("the journal outlives the failure");
    assert_eq!(j.stage, Stage::Signed);
    assert_eq!(j.kind, IdentityKind::Handle);
    assert_eq!(fake.calls(&format!("/{}", w.did)), 1);
    // A second operation waits for it.
    let err = identity::set_handle(&w.ctx(None), "carol.test")
        .await
        .unwrap_err();
    assert!(matches!(err, IdentityError::Busy(_)), "{err}");
    // It goes only to the directory it was made for.
    let err = identity::resume(&w.ctx(None)).await.unwrap_err();
    assert!(err.to_string().contains(&fake.url), "{err}");
    // Made for the mock instead, resume finishes it.
    let mut j = w.journal().unwrap();
    j.plc = Some(w.plc_client().base().to_string());
    put_journal(&w, &j);
    identity::resume(&w.ctx(None)).await.unwrap().unwrap();
    assert_eq!(w.identity().unwrap().handle.as_deref(), Some("bob.test"));
    assert_eq!(w.plc.ops(&w.did).len(), 2);
}

#[tokio::test]
async fn lost_response_resolves_from_audit_log() {
    let w = World::new().await;
    w.plc.fail_next_post();
    let done = identity::set_handle(&w.ctx(None), "bob.test")
        .await
        .unwrap();
    let ops = w.plc.ops(&w.did);
    assert_eq!(ops.len(), 2, "applied once, not resubmitted");
    assert_eq!(ops[1].cid, done.cid);
    assert_eq!(done.created_at, ops[1].created_at);
    assert_eq!(w.identity().unwrap().handle.as_deref(), Some("bob.test"));
    assert!(w.journal().is_none());
}

#[tokio::test]
async fn resume_at_every_stage() {
    // (stage, whether the op reached the directory first)
    let cases = [
        (Stage::Signed, false),
        (Stage::Signed, true),
        (Stage::Submitted, true),
        (Stage::Confirmed { at: 0 }, true),
        (Stage::Applying(0), true),
    ];
    for (stage, sent) in cases {
        let w = World::new().await;
        let (_, op) = handle_op(&w, "bob.test").await;
        if sent {
            w.plc_client().submit(&w.did, &op).await.unwrap();
        }
        let cid = op.cid().unwrap();
        put_journal(&w, &journal(&w, op, stage, "bob.test"));
        let done = identity::resume(&w.ctx(None))
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{stage:?}: a journal to resume"));
        assert_eq!(done.cid, cid, "{stage:?}");
        let ops = w.plc.ops(&w.did);
        assert_eq!(ops.len(), 2, "{stage:?}: exactly one operation");
        assert_eq!(ops[1].cid, cid, "{stage:?}");
        assert_eq!(
            w.identity().unwrap().handle.as_deref(),
            Some("bob.test"),
            "{stage:?}"
        );
        assert!(w.journal().is_none(), "{stage:?}");
        // Nothing left to resume.
        assert!(identity::resume(&w.ctx(None)).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn resume_drops_op_behind_a_foreign_head() {
    let w = World::new().await;
    let (state, mine) = handle_op(&w, "bob.test").await;
    put_journal(&w, &journal(&w, mine, Stage::Signed, "bob.test"));
    // Meanwhile the recovery key moved the DID on.
    let mut other = update_from(&state);
    other.also_known_as = vec!["at://mallory.test".into()];
    let other = sign_op(other, &w.recovery_key).unwrap();
    w.plc_client().submit(&w.did, &other).await.unwrap();

    let err = identity::resume(&w.ctx(None)).await.unwrap_err();
    let head = other.cid().unwrap().to_string();
    match &err {
        IdentityError::Foreign { head: h } => assert_eq!(h, &head),
        e => panic!("{e}"),
    }
    assert!(err.to_string().contains(&head));
    assert!(w.journal().is_none());
    assert_eq!(w.plc.ops(&w.did).len(), 2, "not resubmitted over it");
    assert_eq!(w.identity().unwrap().handle.as_deref(), Some(HANDLE));
}

#[tokio::test]
async fn directory_rejection_clears_journal() {
    let w = World::new().await;
    let state = w.plc_client().state(&w.did).await.unwrap();
    // Extends a CID the directory never saw.
    let mut op = update_from(&state);
    op.prev = Some(pdsswarm_core::dagcbor::cid_for_cbor(b"elsewhere").to_string());
    op.also_known_as = vec!["at://bob.test".into()];
    let op = sign_op(op, &*w.vault.rotation_signer("test")).unwrap();
    let j = journal(&w, op, Stage::Signed, "bob.test");
    put_journal(&w, &j);
    let err = identity::run(&w.ctx(None), j).await.unwrap_err();
    assert!(matches!(err, IdentityError::Rejected(_)), "{err}");
    assert!(w.journal().is_none());
    assert_eq!(w.plc.ops(&w.did).len(), 1);
    assert_eq!(w.identity().unwrap().handle.as_deref(), Some(HANDLE));
}

#[tokio::test]
async fn non_loopback_without_confirmation_refused() {
    let w = World::new().await;
    let real: reqwest::Url = "https://plc.directory".parse().unwrap();
    assert!(matches!(
        PlcClient::new(real.clone(), Gate::Loopback),
        Err(PlcClientError::BadBase(_))
    ));
    assert!(PlcClient::new("http://plc.example".parse().unwrap(), Gate::ReadOnly).is_err());
    assert!(PlcClient::new("ftp://127.0.0.1".parse().unwrap(), Gate::Loopback).is_err());

    let (_, op) = handle_op(&w, "bob.test").await;
    let (_, other) = handle_op(&w, "carol.test").await;
    // Read-only: refused before anything is sent.
    let ro = PlcClient::new(real.clone(), Gate::ReadOnly).unwrap();
    assert!(matches!(
        ro.submit(&w.did, &op).await,
        Err(PlcClientError::NotConfirmed)
    ));

    // The confirmation must be the DID, typed on the terminal.
    let tty = ScriptedTty::new(["yes"]);
    assert!(matches!(
        confirm_on_tty(&tty, &op, &w.did, real.as_str()),
        Err(PlcClientError::ConfirmRefused(_))
    ));
    assert!(tty.shown().iter().any(|s| s.contains("bob.test")));
    assert!(tty.shown().iter().any(|s| s.contains(real.as_str())));
    let tty = ScriptedTty::new([w.did.clone()]);
    let c = confirm_on_tty(&tty, &op, &w.did, real.as_str()).unwrap();
    assert_eq!(c.cid(), op.cid().unwrap());
    // It covers that operation only.
    let gated = PlcClient::new(real, Gate::Confirmed(c)).unwrap();
    assert!(matches!(
        gated.submit(&w.did, &other).await,
        Err(PlcClientError::NotConfirmed)
    ));
}

/// A directory treated as public (decided 2026-12-22): with no terminal the operation
/// waits, journalled and unconfirmed, and nothing is sent; on a terminal the text names
/// the directory, and a refusal drops the operation.
#[tokio::test]
async fn confirmation_waits_for_a_terminal_and_names_the_directory() {
    let w = World::new().await;
    let (_, op) = handle_op(&w, "bob.test").await;
    let strict = || w.plc_client().strict();
    let mut ctx = w.ctx(None);
    ctx.plc = strict();
    let j = journal(&w, op.clone(), Stage::Signed, "bob.test");
    put_journal(&w, &j);
    let err = identity::run(&ctx, j.clone()).await.unwrap_err();
    match &err {
        IdentityError::NeedsConfirmation { typed, directory } => {
            assert_eq!(typed, &w.did);
            assert_eq!(directory, strict().base().as_str());
        }
        e => panic!("{e}"),
    }
    assert_eq!(w.plc.ops(&w.did).len(), 1, "nothing sent");
    let kept = w.journal().expect("kept for a run with a terminal");
    assert_eq!(kept.confirmed, None);
    assert_eq!(kept.stage, Stage::Signed);
    // Resumed with no terminal: still waiting.
    assert!(matches!(
        identity::resume(&ctx).await,
        Err(IdentityError::NeedsConfirmation { .. })
    ));

    // Refused on the terminal: dropped, nothing sent.
    let tty = Arc::new(ScriptedTty::new(["no"]));
    let mut ctx = w.ctx_with(None, Some(tty.clone()));
    ctx.plc = strict();
    assert!(identity::resume(&ctx).await.is_err());
    assert!(tty.shown().iter().any(|s| s.contains(&w.plc.url)));
    assert!(w.journal().is_none());
    assert_eq!(w.plc.ops(&w.did).len(), 1);

    // Confirmed: recorded in the journal, then sent.
    put_journal(&w, &j);
    let tty = Arc::new(ScriptedTty::new([w.did.clone()]));
    let mut ctx = w.ctx_with(None, Some(tty));
    ctx.plc = strict();
    identity::resume(&ctx).await.unwrap().unwrap();
    assert_eq!(w.plc.ops(&w.did).len(), 2);
}

/// A journalled operation is sent only to the directory it was made for.
#[tokio::test]
async fn resume_refuses_another_directory() {
    let w = World::new().await;
    let (_, op) = handle_op(&w, "bob.test").await;
    let mut j = journal(&w, op, Stage::Signed, "bob.test");
    j.plc = Some("https://plc.example.com/".into());
    put_journal(&w, &j);
    let err = identity::resume(&w.ctx(None)).await.unwrap_err();
    assert!(err.to_string().contains("plc.example.com"), "{err}");
    assert!(w.journal().is_some());
    assert_eq!(w.plc.ops(&w.did).len(), 1);
}

#[tokio::test]
async fn redirect_refused() {
    let w = World::new().await;
    let fake = Fake::start(&[]).await;
    fake.set(
        &format!("/{}", w.did),
        Reply::Redirect(307, format!("{}/{}", w.plc.url, w.did)),
    );
    let c = PlcClient::new(fake.url.parse().unwrap(), Gate::Loopback).unwrap();
    let (_, op) = handle_op(&w, "bob.test").await;
    assert!(matches!(
        c.submit(&w.did, &op).await,
        Err(PlcClientError::Redirect(307))
    ));
    assert_eq!(fake.calls(&format!("/{}", w.did)), 1);
    assert_eq!(w.plc.ops(&w.did).len(), 1, "not followed");
}

fn key(n: u8) -> String {
    use pdsswarm_core::crypto::{KeyAlg, SigningKey};
    SigningKey::from_bytes(KeyAlg::P256, &[n; 32])
        .unwrap()
        .public()
        .to_did_key()
}

#[test]
fn check_op_rejects_dropped_recovery_key_and_six_keys() {
    let rec = key(99);
    let op = |keys: Vec<String>, prev: Option<String>| UnsignedOp {
        rotation_keys: keys,
        verification_methods: [("atproto".to_string(), key(50))].into(),
        also_known_as: vec![],
        services: Default::default(),
        prev,
    };
    let ok = |keys: Vec<String>| check_op(None, &op(keys, None), &rec).is_ok();
    assert!(ok(vec![key(1), rec.clone()]));
    assert!(ok(vec![rec.clone()]));
    assert!(ok(vec![key(1), key(2), key(3), key(4), rec.clone()]));
    // Dropped, not last, six keys, a duplicate, none, not a key.
    assert!(!ok(vec![key(1), key(2)]));
    assert!(!ok(vec![rec.clone(), key(1)]));
    assert!(!ok(vec![
        key(1),
        key(2),
        key(3),
        key(4),
        key(5),
        rec.clone()
    ]));
    assert!(!ok(vec![key(1), key(1), rec.clone()]));
    assert!(!ok(vec![]));
    assert!(!ok(vec!["did:key:nope".into(), rec.clone()]));
    let err = check_op(None, &op(vec![key(1)], None), &rec).unwrap_err();
    assert!(matches!(err, IdentityError::Check(_)), "{err}");

    // An update must extend the state's head; a genesis has no prev.
    let state = PlcState {
        did: "did:plc:abcdefghijklmnopqrstuvwx".into(),
        rotation_keys: vec![key(1), rec.clone()],
        verification_methods: Default::default(),
        also_known_as: vec![],
        services: Default::default(),
        head: pdsswarm_core::dagcbor::cid_for_cbor(b"head"),
        head_created_at: 0,
    };
    let head = state.head.to_string();
    let keys = vec![key(1), rec.clone()];
    assert!(check_op(Some(&state), &op(keys.clone(), Some(head)), &rec).is_ok());
    assert!(check_op(Some(&state), &op(keys.clone(), None), &rec).is_err());
    assert!(check_op(
        Some(&state),
        &op(
            keys.clone(),
            Some(pdsswarm_core::dagcbor::cid_for_cbor(b"x").to_string())
        ),
        &rec
    )
    .is_err());
    assert!(check_op(None, &op(keys, Some("x".into())), &rec).is_err());
}

/// Handle rules at their edges (mutants at 2e47195).
#[test]
fn handle_edges() {
    let ok = |h: &str| identity::normalise_handle(h).is_ok();
    let label63 = "a".repeat(63);
    assert_eq!(
        identity::normalise_handle(" Bob.Example.COM. ").unwrap(),
        "bob.example.com"
    );
    assert!(ok(&format!("{label63}.test")));
    assert!(!ok(&format!("{label63}a.test")), "a 64-character label");
    // 253 characters in all is the most.
    let long = |n: usize| {
        let mut labels = vec![label63.clone(); 3];
        labels.push("a".repeat(n - 3 * 64));
        labels.join(".")
    };
    assert_eq!(long(253).len(), 253);
    assert!(ok(&long(253)));
    assert!(!ok(&long(254)));
    assert!(ok("a.b"));
    assert!(!ok("localhost"), "one label");
    assert!(!ok("a..b"));
    assert!(ok("a-b.test"));
    assert!(ok("0a.test"), "a digit first is fine but in the last label");
    assert!(!ok("-a.test"));
    assert!(!ok("a-.test"));
    assert!(!ok("a_b.test"));
    assert!(!ok("a.1test"));
    assert!(ok("a.t1"));
}

/// The atproto key must be a did:key.
#[test]
fn check_op_wants_a_did_key_atproto_key() {
    let rec = key(99);
    let op = |atproto: String| UnsignedOp {
        rotation_keys: vec![key(1), rec.clone()],
        verification_methods: [("atproto".to_string(), atproto)].into(),
        also_known_as: vec![],
        services: Default::default(),
        prev: None,
    };
    assert!(check_op(None, &op(key(50)), &rec).is_ok());
    assert!(check_op(None, &op("did:key:nope".into()), &rec).is_err());
}

/// A second operation is refused before anything is signed: no Touch ID prompt.
#[tokio::test]
async fn busy_refused_before_signing() {
    let w = World::new().await;
    let (_, op) = handle_op(&w, "bob.test").await;
    put_journal(&w, &journal(&w, op, Stage::Signed, "bob.test"));
    // A prompt would fail: the error is Busy, so none was made.
    w.dev.hw.cancel_presence(true);
    let err = identity::set_handle(&w.ctx(None), "carol.test")
        .await
        .unwrap_err();
    assert!(matches!(err, IdentityError::Busy(_)), "{err}");
}

/// After a restart, an operation missing from the log is sent again only if it still
/// extends the head and is signed by the first rotation key.
#[tokio::test]
async fn resubmit_only_first_key_ops_on_the_head() {
    let w = World::new().await;
    // Signed by this vault's key (the first), on the head: sent.
    let (_, mine) = handle_op(&w, "bob.test").await;
    put_journal(&w, &journal(&w, mine, Stage::Signed, "bob.test"));
    identity::resume(&w.ctx(None)).await.unwrap().unwrap();
    assert_eq!(w.plc.ops(&w.did).len(), 2);
    // Signed by the recovery key (the second), on the head: not sent.
    let state = w.plc_client().state(&w.did).await.unwrap();
    let mut op = update_from(&state);
    op.also_known_as = vec!["at://carol.test".into()];
    let theirs = sign_op(op, &w.recovery_key).unwrap();
    put_journal(&w, &journal(&w, theirs, Stage::Signed, "carol.test"));
    let err = identity::resume(&w.ctx(None)).await.unwrap_err();
    assert!(matches!(err, IdentityError::Foreign { .. }), "{err}");
    assert_eq!(w.plc.ops(&w.did).len(), 2);
    assert!(w.journal().is_none());
}

/// A genesis journalled but not in the directory (it has no log for the DID) is sent
/// on resume only when it is signed by its first rotation key (mutants at 37d56e7).
#[tokio::test]
async fn unsent_genesis_resubmitted_only_under_its_first_key() {
    let w = World::bare().await;
    let recovery = w.recovery_key.public().to_did_key();
    let genesis_journal = |op: pdsswarm_core::plc::SignedOp| Journal {
        kind: IdentityKind::Create,
        did: None,
        op: op.into(),
        stage: Stage::Signed,
        data: json!({"recovery_key": recovery}),
        plc: Some(w.plc_client().base().to_string()),
        confirmed: None,
    };
    // Signed by the last key (the recovery key): not sent.
    let mine = support::identity::genesis(&w.vault, &recovery);
    let theirs = sign_op(mine.op.clone(), &w.recovery_key).unwrap();
    let theirs_did = pdsswarm_core::plc::did_for_genesis(&theirs).unwrap();
    put_journal(&w, &genesis_journal(theirs));
    let err = identity::resume(&w.ctx(None)).await.unwrap_err();
    assert!(matches!(err, IdentityError::Foreign { .. }), "{err}");
    assert!(w.plc.ops(&theirs_did).is_empty());
    assert!(w.journal().is_none());
    // Signed by the first key (this vault's): sent.
    let did = pdsswarm_core::plc::did_for_genesis(&mine).unwrap();
    put_journal(&w, &genesis_journal(mine));
    let done = identity::resume(&w.ctx(None)).await.unwrap().unwrap();
    assert_eq!(done.did, did);
    assert_eq!(w.plc.ops(&did).len(), 1);
}

/// A did:plc only, with nothing that changes the path.
#[tokio::test]
async fn directory_urls_take_a_did_plc_only() {
    let w = World::new().await;
    let c = w.plc_client();
    for bad in [
        "did:web:example.com",
        "did:plc:a/b",
        "did:plc:a?b",
        "did:plc:a#b",
    ] {
        assert!(
            matches!(c.audit_log(bad).await, Err(PlcClientError::BadBase(_))),
            "{bad}"
        );
    }
    assert!(c.audit_log(&w.did).await.is_ok());
}

/// A context whose directory cannot be reached: an operation that reads it before
/// its refusal fails with a directory error, not the refusal.
fn dead_directory(w: &World) -> identity::Ctx {
    let mut ctx = w.ctx(None);
    ctx.plc = PlcClient::new("http://127.0.0.1:9".parse().unwrap(), Gate::Loopback).unwrap();
    ctx
}

/// An unrelated operation is refused while another is pending, before the directory
/// is read or anything signed (mutant at 604cd17: `ensure_idle`).
#[tokio::test]
async fn busy_refused_before_reading_the_directory() {
    let w = World::new().await;
    let (_, op) = handle_op(&w, "bob.test").await;
    put_journal(&w, &journal(&w, op, Stage::Signed, "bob.test"));
    let err = identity::set_handle(&dead_directory(&w), "carol.test")
        .await
        .unwrap_err();
    assert!(matches!(err, IdentityError::Busy(_)), "{err}");
}

/// A deployment operation in progress refuses an identity operation the same way.
#[tokio::test]
async fn deploying_refused_before_reading_the_directory() {
    use pdsswarm_device::store::{DeployJournal, DeployKind};
    let w = World::new().await;
    let j = DeployJournal {
        kind: DeployKind::Provision,
        stage: 2,
        data: json!({}),
        waiting: false,
    };
    w.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_deploy_journal(&j))
        .unwrap();
    let err = identity::set_handle(&dead_directory(&w), "carol.test")
        .await
        .unwrap_err();
    assert!(matches!(err, IdentityError::Deploying(_)), "{err}");
}

// ---- crash sweeps ----

async fn handle_run(r: &IdRig) -> Result<(), String> {
    text(identity::set_handle(&r.ctx(), "bob.test").await)
}

/// The next run: the journal's resume, or the command again unless it took.
async fn handle_next(r: &IdRig) -> Result<(), String> {
    if r.journalled() {
        return r.resume().await;
    }
    if r.w.identity().unwrap().handle.as_deref() == Some("bob.test") {
        return Ok(());
    }
    handle_run(r).await
}

/// The first run, and the next if it failed on the lost reply rather than a cut.
async fn handle_then_next(r: &IdRig) -> Result<(), String> {
    match handle_run(r).await {
        Ok(()) => Ok(()),
        Err(_) if r.not_cut() => handle_next(r).await,
        Err(e) => Err(e),
    }
}

fn handle_check(r: &IdRig) {
    r.check();
    assert_eq!(r.w.identity().unwrap().handle.as_deref(), Some("bob.test"));
    assert_eq!(r.w.plc.ops(&r.w.did).len(), 2, "one handle op");
}

#[tokio::test]
async fn sweep_set_handle() {
    let swept = Sweep::new("set_handle", true)
        .run(
            || async { IdRig::new(World::new().await) },
            |r: &IdRig| r.w.store.clone(),
            |r| Box::pin(handle_run(r)),
            |r| Box::pin(handle_next(r)),
            |r, _| handle_check(r),
        )
        .await;
    eprintln!("sweep set_handle: {swept:?}");
}

/// The directory takes the op and the reply is lost.
#[tokio::test]
async fn sweep_set_handle_lost_reply() {
    let swept = Sweep::new("set_handle lost_reply", true)
        .run(
            || async {
                let r = IdRig::new(World::new().await);
                r.w.plc.fail_next_post();
                r
            },
            |r: &IdRig| r.w.store.clone(),
            |r| Box::pin(handle_then_next(r)),
            |r| Box::pin(handle_next(r)),
            |r, _| handle_check(r),
        )
        .await;
    eprintln!("sweep set_handle lost_reply: {swept:?}");
}

/// `attach --plc URL/DID` takes the DID's keys from its validated audit log, through
/// the bounded directory client (HIGH-12.2), never from an unverified `/data`: a
/// directory forging `/data` beside the true log is not believed.
#[tokio::test]
async fn attach_resolves_the_did_from_its_audit_log() {
    use pdsswarm_device::commands::{plc_base, resolve_did};
    let w = World::new().await;
    let log = reqwest::get(format!("{}/{}/log/audit", w.plc.url, w.did))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let forged = json!({
        "did": w.did,
        "rotationKeys": ["did:key:zForged"],
        "verificationMethods": {"atproto": "did:key:zForged"},
        "alsoKnownAs": [],
        "services": {},
    });
    let did = w.did.clone();
    let router = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        let (log, forged, did) = (log.clone(), forged.clone(), did.clone());
        async move {
            match uri.path() {
                p if p == format!("/{did}/log/audit") => log.into_response_json(),
                p if p == format!("/{did}/data") => forged.to_string().into_response_json(),
                _ => (axum::http::StatusCode::NOT_FOUND, String::new()),
            }
        }
    });
    let (url, _task) = support::cloud::serve(router).await;

    let info = resolve_did(&format!("{url}/{}", w.did)).await.unwrap();
    let id = w.identity().unwrap();
    assert_eq!(info.did, w.did);
    assert_eq!(info.rotation_keys, id.rotation_keys);
    assert_eq!(info.atproto_key, id.atproto_key);
    assert_eq!(plc_base(&format!("{url}/{}/", w.did)), url);
    let e = resolve_did(&url).await.unwrap_err();
    assert!(e.contains("--plc"), "{e}");
}

trait JsonBody {
    fn into_response_json(self) -> (axum::http::StatusCode, String);
}

impl JsonBody for String {
    fn into_response_json(self) -> (axum::http::StatusCode, String) {
        (axum::http::StatusCode::OK, self)
    }
}

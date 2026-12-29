mod support;

use std::sync::Arc;

use pdsswarm_core::blockstore::BlockStore;
use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::crypto::{sign_checked, KeyAlg, SigningKey};
use pdsswarm_core::dagcbor::{atjson_to_ipld, to_dag_cbor};
use pdsswarm_core::repo::{Commit, WriteOp};
use pdsswarm_core::tid::Tid;
use pdsswarm_core::Cid;
use pdsswarm_runtime::bucket::{Bucket, LogEntryKind};
use pdsswarm_runtime::repo_state::RepoState;
use pdsswarm_runtime::writer::{Write, WriteError};
use reqwest::StatusCode;
use serde::Serialize;
use serde_json::{json, Value};
use support::*;

const PUSH: &str = "/control/v1/push";

struct World {
    clock: Arc<FakeClock>,
    device: TestDevice,
    bucket: Bucket,
    rt: TestRuntime,
}

async fn world_on(bucket: Bucket) -> World {
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(bucket.clone(), clock.clone(), resolver_for(&device)).await;
    rt.ready(&mut device).await;
    World {
        clock,
        device,
        bucket,
        rt,
    }
}

async fn world() -> World {
    world_on(Bucket::memory()).await
}

fn write(rkey: &str) -> Write {
    let rec = json!({"$type": "app.bsky.feed.post", "text": rkey, "createdAt": "2026-12-14T00:00:00.000Z"});
    Write::new(WriteOp::Create {
        collection: "app.bsky.feed.post".into(),
        rkey: rkey.into(),
        record: atjson_to_ipld(&rec).unwrap(),
    })
}

impl World {
    async fn push(&self, body: &Value) -> (StatusCode, Value) {
        let tok = self.device.device_token(&format!("POST {PUSH}"));
        self.rt.post(PUSH, body, Some(&tok)).await
    }
    fn n(&self) -> u64 {
        self.rt.state.writer.read().n
    }
    fn head(&self) -> String {
        self.rt
            .state
            .writer
            .read()
            .repo
            .as_ref()
            .unwrap()
            .head
            .to_string()
    }
    /// The runtime commits once, releases, and the device takes over at its head.
    async fn hand_over(&mut self) -> pdsswarm_core::lease::Lease {
        self.rt
            .state
            .writer
            .apply(vec![write("r1")], None)
            .await
            .unwrap();
        let v = self.device.release_self(&self.rt).await;
        let rev = pdsswarm_core::tid::Tid::parse(v["head"]["rev"].as_str().unwrap()).unwrap();
        self.clock.advance(SEC);
        self.device.takeover(Some(rev))
    }
}

#[tokio::test]
async fn push_applies_chain_and_emits_commits() {
    let mut w = world().await;
    let lease = w.hand_over().await;
    w.clock.advance(SEC);
    let base = w.rt.state.writer.read().clone();
    let commits = w.device.offline_commits(&base, 2, &w.device.keys.repo);
    let mut events = w.rt.state.writer.subscribe();
    let n0 = w.n();
    // A device token is required.
    let body = w.device.push_body(&lease, &commits);
    assert_eq!(
        w.rt.post(PUSH, &body, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (s, v) = w.push(&body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["head"]["commit"], commits[1].commit.to_string());
    assert_eq!(v["head"]["rev"], commits[1].rev.to_string());
    assert_eq!(w.head(), commits[1].commit.to_string());
    assert_eq!(w.n(), n0 + 2);
    let mut seqs = Vec::new();
    for c in &commits {
        let e = events.try_recv().unwrap();
        let LogEntryKind::Commit { event, .. } = &e.kind else {
            panic!("{e:?}")
        };
        assert_eq!(event.commit, c.commit);
        seqs.push(e.seq);
    }
    assert_eq!(v["head"]["seq"], seqs[1]);
    assert!(seqs[0] < seqs[1]);
    // The pushed records are readable.
    let rkey = commits[0].ops[0].path.rsplit('/').next().unwrap();
    let (s, _) = w
        .rt
        .get(&format!("/xrpc/com.atproto.repo.getRecord?repo={DID}&collection=app.bsky.feed.post&rkey={rkey}"), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    // The same push again is a no-op success (idempotent).
    let (s, v) = w.push(&body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["head"]["commit"], commits[1].commit.to_string());
    assert_eq!(w.n(), n0 + 2);
}

#[tokio::test]
async fn push_while_runtime_lease_valid_rejected() {
    let w = world().await;
    // Another issuer state (say, a restored primary) signs a newer lease for the device
    // while the runtime's lease is still valid.
    w.clock.advance(SEC);
    let mut rogue = w.device.keys.issuer();
    let lease = rogue
        .takeover("mac", w.clock.now_micros(), None, &w.device.keys.lease)
        .unwrap();
    w.clock.advance(SEC);
    let base = w.rt.state.writer.read().clone();
    let commits = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    let n0 = w.n();
    let (s, v) = w.push(&w.device.push_body(&lease, &commits)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("LeaseStillHeld")),
        "{v}"
    );
    assert_eq!(w.n(), n0);
    // The runtime still holds its lease.
    w.rt.state
        .writer
        .apply(vec![write("still")], None)
        .await
        .unwrap();
}

#[tokio::test]
async fn push_with_stale_device_lease_rejected() {
    let clock = Arc::new(FakeClock::new(T - 10 * SEC));
    let mut device = TestDevice::new(clock.clone());
    // A lease the device took earlier, then lost track of.
    let old = device
        .keys
        .issuer()
        .takeover("mac", clock.now_micros(), None, &device.keys.lease)
        .unwrap();
    clock.set(T);
    let rt = spawn_runtime(Bucket::memory(), clock.clone(), resolver_for(&device)).await;
    rt.ready(&mut device).await;
    let mut w = World {
        clock,
        device,
        bucket: Bucket::memory(),
        rt,
    };
    let base = w.rt.state.writer.read().clone();
    let v = w.device.release_self(&w.rt).await;
    assert!(v["head"].is_object());
    w.clock.advance(SEC);
    let commits = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    let n0 = w.n();
    let (s, v) = w.push(&w.device.push_body(&old, &commits)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("StaleLease")),
        "{v}"
    );
    assert_eq!(w.n(), n0);
    let _ = &w.bucket;
}

#[tokio::test]
async fn push_not_chaining_from_head_rejected_nothing_written() {
    let mut w = world().await;
    let stale_base = w.rt.state.writer.read().clone();
    let lease = w.hand_over().await;
    w.clock.advance(SEC);
    // Built on the state before the runtime's last commit.
    let commits = w
        .device
        .offline_commits(&stale_base, 2, &w.device.keys.repo);
    let mut events = w.rt.state.writer.subscribe();
    let n0 = w.n();
    let log0 = w.bucket.log_bounds().await.unwrap();
    let (s, v) = w.push(&w.device.push_body(&lease, &commits)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidChain")),
        "{v}"
    );
    assert_eq!(w.n(), n0);
    assert_eq!(w.bucket.log_bounds().await.unwrap(), log0);
    assert!(events.try_recv().is_err(), "nothing broadcast");
    // A good first commit followed by a bad one: still nothing written.
    let base = w.rt.state.writer.read().clone();
    let mut good = w.device.offline_commits(&base, 2, &w.device.keys.repo);
    good[1] = commits[1].clone();
    let (s, _) = w.push(&w.device.push_body(&lease, &good)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(w.n(), n0);
}

#[tokio::test]
async fn push_with_bad_signature_rejected() {
    let mut w = world().await;
    let lease = w.hand_over().await;
    w.clock.advance(SEC);
    let base = w.rt.state.writer.read().clone();
    let other = SigningKey::from_bytes(KeyAlg::K256, &[9u8; 32]).unwrap();
    let commits = w.device.offline_commits(&base, 1, &other);
    let n0 = w.n();
    let (s, v) = w.push(&w.device.push_body(&lease, &commits)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidChain")),
        "{v}"
    );
    assert_eq!(w.n(), n0);
}

#[tokio::test]
async fn push_rev_outside_device_lease_rejected() {
    let mut w = world().await;
    let lease = w.hand_over().await;
    // Revs before the lease's not_before.
    let base = w.rt.state.writer.read().clone();
    w.clock.set(lease.body.not_before - 1);
    let early = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    w.clock.set(lease.body.not_before + SEC);
    let (s, v) = w.push(&w.device.push_body(&lease, &early)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("RevOutsideLease")),
        "{v}"
    );
    // The window's edges: a rev at `not_before` is in; one at `expires − skew` is out,
    // one microsecond before it is in.
    w.clock.set(lease.body.not_before);
    let at_start = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    w.clock.set(lease.body.not_before + SEC);
    let (s, v) = w.push(&w.device.push_body(&lease, &at_start)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let end = lease.body.expires - w.device.issuer.config().skew_margin_micros;
    let base = w.rt.state.writer.read().clone();
    w.clock.set(end);
    let at_end = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    let (s, v) = w.push(&w.device.push_body(&lease, &at_end)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("RevOutsideLease")),
        "{v}"
    );
    w.clock.set(end - 1);
    let before_end = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    w.clock.set(end);
    let (s, v) = w.push(&w.device.push_body(&lease, &before_end)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // An expired device lease.
    w.clock.set(lease.body.expires);
    let late = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    let (s, v) = w.push(&w.device.push_body(&lease, &late)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
}

#[tokio::test]
async fn runtime_cannot_sign_after_push_until_new_grant() {
    let mut w = world().await;
    let lease = w.hand_over().await;
    w.clock.advance(SEC);
    let base = w.rt.state.writer.read().clone();
    let commits = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    assert_eq!(
        w.push(&w.device.push_body(&lease, &commits)).await.0,
        StatusCode::OK
    );
    assert!(matches!(
        w.rt.state.writer.apply(vec![write("x")], None).await,
        Err(WriteError::ReadOnly)
    ));
    // The device ends its own lease at the pushed head and hands it back.
    w.clock.advance(SEC);
    let mac = w.device.id.clone();
    w.device
        .issuer
        .release(&mac, Some(commits[0].rev), &w.device.keys.repo)
        .unwrap();
    let id = w.rt.identity().await;
    let next = w
        .device
        .issuer
        .issue(
            id["holder_id"].as_str().unwrap(),
            w.clock.now_micros(),
            Some(commits[0].rev),
            &w.device.keys.lease,
        )
        .unwrap();
    let (s, v) =
        w.rt.post(
            "/control/v1/grant",
            &json!({"lease": pdsswarm_runtime::wire::to_json(&next).unwrap()}),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let out =
        w.rt.state
            .writer
            .apply(vec![write("x")], None)
            .await
            .unwrap();
    assert!(out.rev > commits[0].rev);
}

#[tokio::test]
async fn push_failing_at_commit_2_then_retry_completes() {
    push_fails_then_retry_completes(Fault::Fail).await;
}

/// The put of commit 2 landed though it reported failure: the retry adopts it.
#[tokio::test]
async fn push_landed_at_commit_2_then_retry_adopts_and_completes() {
    push_fails_then_retry_completes(Fault::LandThenFail).await;
}

async fn push_fails_then_retry_completes(fault: Fault) {
    let store = FlakyStore::new();
    let mut w = world_on(Bucket::new(store.clone())).await;
    let lease = w.hand_over().await;
    w.clock.advance(SEC);
    let base = w.rt.state.writer.read().clone();
    let commits = w.device.offline_commits(&base, 3, &w.device.keys.repo);
    let n0 = w.n();
    store.fail_log_put_at(n0 + 2, fault);
    let body = w.device.push_body(&lease, &commits);
    let (s, v) = w.push(&body).await;
    assert!(s.is_server_error(), "{s} {v}");
    assert_eq!(
        v["head"]["commit"],
        commits[0].commit.to_string(),
        "the head reached"
    );
    assert_eq!(w.n(), n0 + 1);
    let (s, v) = w.push(&body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["head"]["commit"], commits[2].commit.to_string());
    assert_eq!(w.n(), n0 + 3, "no commit was written twice");
    let mut commits_in_log = Vec::new();
    for n in n0 + 1..=n0 + 3 {
        let e = w.bucket.get_log(n).await.unwrap().unwrap();
        let LogEntryKind::Commit { event, .. } = e.kind else {
            panic!()
        };
        commits_in_log.push(event.commit);
    }
    assert_eq!(
        commits_in_log,
        commits.iter().map(|c| c.commit).collect::<Vec<_>>()
    );
}

#[derive(Serialize)]
struct Unsigned<'a> {
    did: &'a str,
    version: u8,
    data: Cid,
    rev: Tid,
    prev: Option<Cid>,
}

/// F3 (final review): `verify_and_apply` allows `prev: null`, but boot requires
/// `prev` = the head. A pushed commit must meet boot's rule, or it bricks the bucket.
#[tokio::test]
async fn push_rejects_a_commit_whose_prev_is_not_the_head() {
    let mut w = world().await;
    w.rt.state
        .writer
        .apply(vec![write("r1")], None)
        .await
        .unwrap();
    let v = w.device.release_self(&w.rt).await;
    let rev = Tid::parse(v["head"]["rev"].as_str().unwrap()).unwrap();
    w.clock.advance(SEC);
    let lease = w.device.takeover(Some(rev));
    w.clock.advance(SEC);
    let base = w.rt.state.writer.read().clone();
    let head = base.repo.as_ref().unwrap().head;
    // One valid commit, re-signed with prev = null.
    let mut store = base.store.clone();
    let repo = base.repo.clone().unwrap();
    let rec = atjson_to_ipld(&json!({"$type": "app.bsky.feed.post", "text": "p"})).unwrap();
    let op = WriteOp::Create {
        collection: "app.bsky.feed.post".into(),
        rkey: "off1".into(),
        record: rec,
    };
    let nrev = Tid::from_parts(w.clock.now_micros(), 7);
    let (next, mut diff) = repo
        .apply_writes(&mut store, &[op], &w.device.keys.repo, nrev)
        .unwrap();
    let unsigned = to_dag_cbor(&Unsigned {
        did: DID,
        version: next.commit.version,
        data: next.commit.data,
        rev: nrev,
        prev: None,
    })
    .unwrap();
    let sig = sign_checked(&w.device.keys.repo, &unsigned)
        .unwrap()
        .to_vec();
    let c2 = Commit {
        prev: None,
        sig,
        ..next.commit.clone()
    };
    let cid = store.put(to_dag_cbor(&c2).unwrap()).unwrap();
    diff.blocks.remove(&diff.commit);
    diff.commit = cid;
    diff.blocks.insert(cid);
    let mut ev = diff.to_event(&store).unwrap();
    ev.since = None;
    let body = w.device.push_body(&lease, &[ev]);
    let tok = w.device.device_token(&format!("POST {PUSH}"));
    let (s, v) = w.rt.post(PUSH, &body, Some(&tok)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "InvalidChain");
    assert_eq!(v["head"]["commit"], head.to_string());
    let booted = RepoState::boot(&w.bucket, DID).await.unwrap();
    assert_eq!(booted.repo.unwrap().head, head);
}

/// N-g (final review): a push takes up to `MAX_PUSH_BODY` (the hydrate limit, not
/// axum's 2 MiB default), and is authenticated before its body is read.
#[tokio::test]
async fn push_takes_large_bodies_but_authenticates_first() {
    use pdsswarm_runtime::push::MAX_PUSH_BODY;
    assert_eq!(MAX_PUSH_BODY, pdsswarm_runtime::control::MAX_HYDRATE_BODY);
    let mut w = world().await;
    assert_eq!(
        w.rt.send_unfinished("POST", PUSH, None, 100 * 1024 * 1024)
            .await,
        Some(401)
    );
    let lease = w.hand_over().await;
    w.clock.advance(SEC);
    let base = w.rt.state.writer.read().clone();
    let commits = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    let mut body = w.device.push_body(&lease, &commits);
    // Unknown fields are ignored: pad past 2 MiB.
    body["pad"] = json!("x".repeat(3 * 1024 * 1024));
    let (s, v) = w.push(&body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["head"]["commit"], commits[0].commit.to_string());
}

// ---- Plan 3: the lease key (Review Focus 1) ----

/// A device lease signed by the primary's rotation key, not its lease key, is refused.
#[tokio::test]
async fn push_signed_by_rotation_key_rejected() {
    let mut w = world().await;
    let good = w.hand_over().await;
    let mut body = good.body.clone();
    body.issuer = w.device.keys.primary.public().to_did_key();
    body.epoch += 1;
    let forged = pdsswarm_core::lease::Lease::sign(body, &w.device.keys.primary).unwrap();
    w.clock.advance(SEC);
    let base = w.rt.state.writer.read().clone();
    let commits = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    let n0 = w.n();
    let (s, v) = w.push(&w.device.push_body(&forged, &commits)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("InvalidLease")),
        "{v}"
    );
    assert_eq!(w.n(), n0);
}

/// A device lease the runtime recorded before a new list replaced the lease key is
/// verified again on every push, and refused.
#[tokio::test]
async fn push_with_lease_from_old_list_rejected() {
    let mut w = world().await;
    let lease = w.hand_over().await;
    w.clock.advance(SEC);
    let base = w.rt.state.writer.read().clone();
    let commits = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    let (s, v) = w.push(&w.device.push_body(&lease, &commits)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The primary replaces its lease key.
    w.clock.advance(SEC);
    let new_key = SigningKey::from_bytes(KeyAlg::P256, &[46u8; 32]).unwrap();
    let list = w.device.device_list_with(w.clock.now_micros(), &new_key);
    let (s, v) =
        w.rt.post(
            "/control/v1/devices",
            &pdsswarm_runtime::wire::to_json(&list).unwrap(),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    w.clock.advance(SEC);
    let base = w.rt.state.writer.read().clone();
    let more = w.device.offline_commits(&base, 1, &w.device.keys.repo);
    let n0 = w.n();
    let (s, v) = w.push(&w.device.push_body(&lease, &more)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("InvalidLease")),
        "{v}"
    );
    assert_eq!(w.n(), n0);
    // Even the push it already applied is refused now.
    let (s, _) = w.push(&w.device.push_body(&lease, &commits)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

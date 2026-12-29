mod support;

use std::collections::BTreeMap;

use pdsswarm_core::blockstore::BlockStore;
use pdsswarm_core::car::write_car;
use pdsswarm_core::clock::Clock;
use pdsswarm_core::dagcbor::{atjson_to_ipld, cid_for_raw};
use pdsswarm_core::rebase::{ProvisionalCommit, Side};
use pdsswarm_core::repo::{Repo, WriteOp};
use pdsswarm_core::tid::Tid;
use pdsswarm_core::Cid;
use pdsswarm_device::replica::{Replica, ReplicaError};
use pdsswarm_runtime::bucket::LogEntryKind;
use pdsswarm_runtime::testkit::delete_log_before;
use serde_json::json;
use std::sync::Arc;
use support::*;

/// A post that embeds an image blob.
fn post_with_image(rkey: &str, cid: &Cid, size: usize) -> WriteOp {
    WriteOp::Create {
        collection: POST.into(),
        rkey: rkey.into(),
        record: atjson_to_ipld(&json!({
            "$type": POST,
            "text": rkey,
            "createdAt": "2026-12-21T00:00:00.000Z",
            "embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "", "image": {
                "$type": "blob", "ref": {"$link": cid.to_string()},
                "mimeType": "image/png", "size": size,
            }}]},
        }))
        .unwrap(),
    }
}

/// A commit the device makes on its replica head, outside the follower: a stand-in
/// for a replica that has diverged from the runtime.
fn local_commit(a: &Attached, ops: &[WriteOp], rev: Tid) -> (Cid, Tid) {
    let signer = a.dev.vault.repo_signer();
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| {
            let (head, _) = tx.replica_head()?.unwrap();
            let repo = Repo::load(&*tx, head).unwrap();
            let (next, _) = repo.apply_writes(tx, ops, &*signer, rev).unwrap();
            tx.set_replica_head(&next.head, &next.commit.rev)?;
            Ok((next.head, next.commit.rev))
        })
        .unwrap()
}

fn now_tid(a: &Attached) -> Tid {
    Tid::from_parts(a.dev.clock.now_micros(), 0)
}

/// Follow until the replica head is the runtime's.
async fn caught_up(a: &Attached) {
    let (want, _) = a.client.get_latest_commit().await.unwrap();
    until("replica catches up", || a.head().map(|h| h.0) == Some(want)).await;
}

/// The follower halts on whatever `provoke` does, and head and cursor stay put.
async fn assert_halts(a: &Attached, replica: Arc<Replica>, contains: &str) {
    let before = (a.head(), a.cursor());
    let f = Following::start(replica.clone());
    f.ended().await;
    let halt = a.halt().expect("halted");
    assert!(halt.contains(contains), "{halt}");
    assert_eq!((a.head(), a.cursor()), before);
    assert_eq!(replica.health().halted, Some(halt));
}

#[tokio::test]
async fn follows_commits_and_blobs() {
    let a = Attached::new().await;
    let f = Following::start(a.replica());
    let img = b"\x89PNG image".to_vec();
    let cid = cid_for_raw(&img);
    a.rt.bucket
        .put_blob(&cid, img.clone(), "image/png")
        .await
        .unwrap();
    a.client.write(&[post("one")], None).await.unwrap();
    a.dev.clock.advance(SEC);
    let h = a
        .client
        .write(&[post_with_image("two", &cid, img.len())], None)
        .await
        .unwrap();
    until("head", || a.head() == Some((h.commit, h.rev))).await;
    until("blob", || {
        a.store.lock().unwrap().blob(&cid).unwrap() == Some(("image/png".into(), img.clone()))
    })
    .await;
    let health = f.replica.health();
    assert_eq!(health.halted, None);
    assert_eq!(health.lag_micros, 0);
    assert!(health.last_event.is_some());
    // The replica holds the whole repo.
    let (head, _) = a.head().unwrap();
    {
        let store = a.store.lock().unwrap();
        let repo = Repo::load(&*store, head).unwrap();
        repo.export_car(&*store).unwrap();
    }
    f.stop().await;
}

#[tokio::test]
async fn resumes_after_restart_no_gap_no_dup() {
    let a = Attached::new().await;
    let f = Following::start(a.replica());
    let h = a.client.write(&[post("a")], None).await.unwrap();
    until("first", || a.head().map(|x| x.0) == Some(h.commit)).await;
    f.stop().await;
    let cursor = a.cursor().unwrap();
    // While the follower is down the runtime moves on.
    for k in ["b", "c", "d"] {
        a.dev.clock.advance(SEC);
        a.client.write(&[post(k)], None).await.unwrap();
    }
    // A new follower on the same store resumes from the cursor: each commit applies
    // once (a duplicate would not extend the head, and would halt).
    let f = Following::start(a.replica());
    caught_up(&a).await;
    assert!(a.cursor().unwrap() > cursor);
    assert_eq!(a.halt(), None);
    // And restarting at the tip replays nothing.
    f.stop().await;
    let f = Following::start(a.replica());
    a.dev.clock.advance(SEC);
    a.client.write(&[post("e")], None).await.unwrap();
    caught_up(&a).await;
    assert_eq!(a.halt(), None);
    f.stop().await;
}

#[tokio::test]
async fn cursor_advances_on_identity_and_account() {
    let a = Attached::new().await;
    let f = Following::start(a.replica());
    let before = a.cursor().unwrap();
    let head = a.head();
    // activate emits #identity, #account and a #sync to the current head.
    let v = a.client.activate().await;
    v.unwrap();
    until("cursor", || a.cursor() > Some(before)).await;
    until("account state", || {
        a.store.lock().unwrap().account_state().unwrap().is_some()
    })
    .await;
    assert_eq!(a.head(), head);
    assert_eq!(a.halt(), None);
    assert_eq!(f.replica.health().inactive, None);
    f.stop().await;
}

#[tokio::test]
async fn forged_signature_halts() {
    let a = Attached::new().await;
    a.client.write(&[post("x")], None).await.unwrap();
    // The follower expects another key than the one that signed the commit.
    use pdsswarm_core::crypto::{KeyAlg, SigningKey};
    let other = SigningKey::generate(KeyAlg::K256, &mut rand_core::OsRng);
    let r = Arc::new(Replica::new(
        a.store.clone(),
        a.client.clone(),
        other.public(),
        a.dev.clock.clone(),
    ));
    assert_halts(&a, r, "signature").await;
}

#[tokio::test]
async fn wrong_prev_halts() {
    let a = Attached::new().await;
    // The replica has a commit the runtime never saw, at an earlier rev.
    local_commit(&a, &[post("local")], now_tid(&a));
    a.dev.clock.advance(SEC);
    a.client.write(&[post("remote")], None).await.unwrap();
    assert_halts(&a, a.replica(), "prev").await;
}

#[tokio::test]
async fn rev_not_increasing_halts() {
    let a = Attached::new().await;
    // The replica's head is at a later rev than the runtime's next commit.
    local_commit(
        &a,
        &[post("local")],
        Tid::from_parts(a.dev.clock.now_micros() + 3600 * SEC, 0),
    );
    a.client.write(&[post("remote")], None).await.unwrap();
    assert_halts(&a, a.replica(), "not after").await;
}

#[tokio::test]
async fn sync_to_older_head_halts() {
    let a = Attached::new().await;
    let (old, old_rev) = a.head().unwrap();
    let f = Following::start(a.replica());
    let h = a.client.write(&[post("a")], None).await.unwrap();
    until("head", || a.head().map(|x| x.0) == Some(h.commit)).await;
    f.stop().await;
    // The runtime announces the older head as current.
    let block = a.store.lock().unwrap().get(&old).unwrap().unwrap();
    a.rt.state
        .writer
        .emit(LogEntryKind::Sync {
            did: DID.into(),
            blocks: write_car(&[old], [(old, block)]),
            rev: old_rev,
        })
        .await
        .unwrap();
    assert_halts(&a, a.replica(), "not the replica head").await;
}

#[tokio::test]
async fn future_cursor_halts() {
    let a = Attached::new().await;
    // The device has seen further than this runtime (restored from an older bucket).
    let far = a.rt.state.writer.read().last_seq + 1_000_000;
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_cursor(&a.rt.hostname, far))
        .unwrap();
    assert_halts(&a, a.replica(), "FutureCursor").await;
}

#[tokio::test]
async fn outdated_cursor_halts() {
    let a = Attached::new().await;
    let f = Following::start(a.replica());
    let h = a.client.write(&[post("a")], None).await.unwrap();
    until("head", || a.head().map(|x| x.0) == Some(h.commit)).await;
    f.stop().await;
    let mut last = 0;
    for k in ["b", "c"] {
        a.dev.clock.advance(SEC);
        last = a
            .client
            .write(&[post(k)], None)
            .await
            .unwrap()
            .seq
            .unwrap_or(0);
    }
    let last = if last == 0 {
        a.rt.state.writer.read().last_seq
    } else {
        last
    };
    delete_log_before(&a.rt.bucket, last).await.unwrap();
    assert_halts(&a, a.replica(), "OutdatedCursor").await;
}

#[tokio::test]
async fn adopt_runtime_refuses_older_head() {
    let a = Attached::new().await;
    let ahead = local_commit(
        &a,
        &[post("local")],
        Tid::from_parts(a.dev.clock.now_micros() + 3600 * SEC, 0),
    );
    a.client.write(&[post("remote")], None).await.unwrap();
    let r = a.replica();
    assert_halts(&a, r.clone(), "not after").await;
    let halt = a.halt();
    match r.adopt_runtime().await {
        Err(ReplicaError::Refused(m)) => assert!(m.contains("not after"), "{m}"),
        x => panic!("{x:?}"),
    }
    assert_eq!(a.head(), Some(ahead));
    assert_eq!(a.halt(), halt);
}

#[tokio::test]
async fn adopt_runtime_keeps_blocks_and_queue() {
    let a = Attached::new().await;
    let (local, _) = local_commit(&a, &[post("local")], now_tid(&a));
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.queue(&post("queued"), 1))
        .unwrap();
    a.dev.clock.advance(SEC);
    let h = a.client.write(&[post("remote")], None).await.unwrap();
    let r = a.replica();
    assert_halts(&a, r.clone(), "prev").await;
    r.adopt_runtime().await.unwrap();
    assert_eq!(a.head(), Some((h.commit, h.rev)));
    assert_eq!(a.halt(), None);
    {
        let store = a.store.lock().unwrap();
        // No block is deleted: the diverged commit is still there.
        assert!(store.get(&local).unwrap().is_some());
        assert_eq!(store.queued().unwrap().len(), 1);
        // The record the replica's tree lost is kept.
        let lost = store.overwritten().unwrap();
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].path, format!("{POST}/local"));
        assert_eq!(lost[0].side, Side::Local);
        assert!(lost[0].cid.is_some());
    }
    // The follower resumes from the snapshot: history is passed over, new commits apply.
    let f = Following::start(r);
    a.dev.clock.advance(SEC);
    a.client.write(&[post("after")], None).await.unwrap();
    caught_up(&a).await;
    assert_eq!(a.halt(), None);
    assert!(a.cursor().is_some());
    f.stop().await;
}

#[tokio::test]
async fn unreferenced_blob_found_by_sweep() {
    let a = Attached::new().await;
    let bytes = b"never referenced".to_vec();
    let cid = cid_for_raw(&bytes);
    a.rt.bucket
        .put_blob(&cid, bytes.clone(), "text/plain")
        .await
        .unwrap();
    let r = a.replica();
    r.sweep_blobs().await.unwrap();
    assert_eq!(
        a.store.lock().unwrap().blob(&cid).unwrap(),
        Some(("text/plain".into(), bytes))
    );
}

/// HIGH-10: a blob whose row survived but whose file did not (a power cut before the
/// directory was synced) is fetched again by the sweep, not taken as held forever.
#[tokio::test]
async fn sweep_refetches_a_blob_whose_file_is_missing() {
    let a = Attached::new().await;
    let bytes = b"kept by the runtime".to_vec();
    let cid = cid_for_raw(&bytes);
    a.rt.bucket
        .put_blob(&cid, bytes.clone(), "text/plain")
        .await
        .unwrap();
    a.store
        .lock()
        .unwrap()
        .put_blob(&cid, "text/plain", &bytes)
        .unwrap();
    let path = a.dev.dir.path().join("state/blobs").join(cid.to_string());
    std::fs::remove_file(&path).unwrap();
    a.replica().sweep_blobs().await.unwrap();
    assert_eq!(
        a.store.lock().unwrap().blob(&cid).unwrap(),
        Some(("text/plain".into(), bytes))
    );
}

/// MED-7: a firehose that accepts and then says nothing, not even a pong (a half-open
/// socket after sleep), is dropped after the idle limit and reconnected, and the
/// follower's lag does not read 0 meanwhile.
#[tokio::test]
async fn silent_firehose_is_reconnected_and_shows_lag() {
    use axum::extract::ws::WebSocketUpgrade;
    use pdsswarm_device::client::{Liveness, RuntimeClient};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    let a = Attached::new().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    let n = accepted.clone();
    let app = axum::Router::new().route(
        "/xrpc/com.atproto.sync.subscribeRepos",
        axum::routing::get(move |ws: WebSocketUpgrade| {
            let n = n.clone();
            async move {
                ws.on_upgrade(move |socket| async move {
                    n.fetch_add(1, Ordering::SeqCst);
                    // Held, never read or written.
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    drop(socket);
                })
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = RuntimeClient::new(
        &url,
        &a.rt.hostname,
        DID,
        DEVICE_ID,
        a.dev.vault.control_signer().into(),
        a.dev.clock.clone(),
    )
    .with_liveness(Liveness {
        ping_every: Duration::from_millis(50),
        idle: Duration::from_millis(200),
    });
    let f = Following::start(a.replica_with(Arc::new(client)));
    until("the follower connects", || {
        accepted.load(Ordering::SeqCst) >= 1
    })
    .await;
    a.dev.clock.advance(SEC);
    assert!(
        f.replica.health().lag_micros > 0,
        "a connection that carries nothing is not heard"
    );
    until("the follower reconnects", || {
        accepted.load(Ordering::SeqCst) >= 2
    })
    .await;
    assert!(f.replica.health().lag_micros > 0);
    f.stop().await;
    server.abort();
}

/// A2-R5: a firehose that accepts and at once closes (a proxy mid-restart) ends the
/// stream; its Close frame is not contact, so the lag grows across the reconnects.
#[tokio::test]
async fn closing_firehose_is_not_heard() {
    use axum::extract::ws::WebSocketUpgrade;
    use pdsswarm_device::client::RuntimeClient;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    let a = Attached::new().await;
    let closed = Arc::new(AtomicUsize::new(0));
    let n = closed.clone();
    let app = axum::Router::new().route(
        "/xrpc/com.atproto.sync.subscribeRepos",
        axum::routing::get(move |ws: WebSocketUpgrade| {
            let n = n.clone();
            async move {
                ws.on_upgrade(move |mut socket| async move {
                    let _ = socket.send(axum::extract::ws::Message::Close(None)).await;
                    n.fetch_add(1, Ordering::SeqCst);
                })
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = RuntimeClient::new(
        &url,
        &a.rt.hostname,
        DID,
        DEVICE_ID,
        a.dev.vault.control_signer().into(),
        a.dev.clock.clone(),
    );
    let f = Following::start(a.replica_with(Arc::new(client)));
    until("the first close", || closed.load(Ordering::SeqCst) >= 1).await;
    a.dev.clock.advance(10 * SEC);
    until("a reconnect is closed too", || {
        closed.load(Ordering::SeqCst) >= 2
    })
    .await;
    // Time for the follower to take the Close in.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let lag = f.replica.health().lag_micros;
    assert!(
        lag >= 10 * SEC,
        "a Close frame was taken as contact: lag {lag}"
    );
    f.stop().await;
    server.abort();
}

#[tokio::test]
async fn own_pushed_commit_echo_is_applied_once() {
    let mut a = Attached::new().await;
    let f = Following::start(a.replica());
    // The device takes the lease back and commits on its own.
    a.dev.clock.advance(SEC);
    let (rel, head) = a.client.release().await.unwrap();
    let head = head.unwrap();
    a.issuer.record_release(&rel).unwrap();
    let lease = a
        .issuer
        .takeover(
            DEVICE_ID,
            a.dev.clock.now_micros(),
            Some(head.rev),
            &*a.dev.vault.lease_signer(),
        )
        .unwrap();
    let signer = a.dev.vault.repo_signer();
    let mut events = Vec::new();
    let mut commits = Vec::new();
    let mut pushed = BTreeMap::new();
    let mut tip = head.commit;
    for (i, k) in ["p", "q"].into_iter().enumerate() {
        a.dev.clock.advance(SEC);
        let rev = now_tid(&a);
        let op = post(k);
        let (cid, ev) = a
            .store
            .lock()
            .unwrap()
            .transaction(|tx| {
                let repo = Repo::load(&*tx, tip).unwrap();
                let (next, diff) = repo
                    .apply_writes(tx, std::slice::from_ref(&op), &*signer, rev)
                    .unwrap();
                Ok((next.head, diff.to_event(&*tx).unwrap()))
            })
            .unwrap();
        tip = cid;
        events.push(ev);
        commits.push(ProvisionalCommit {
            ops: vec![(op, a.dev.clock.now_micros())],
            rev,
        });
        pushed.insert(cid, i);
    }
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_provisional(&tip, &commits, &pushed))
        .unwrap();
    // The replica head has not moved: the provisional commits are not the replica's.
    assert_eq!(a.head().map(|h| h.0), Some(head.commit));
    // The first comes back: the chain is not accepted until its last commit is in.
    let first = a.client.push(&lease, &events[..1]).await.unwrap();
    until("first echo applied", || {
        a.head().map(|h| h.0) == Some(first.commit)
    })
    .await;
    assert_eq!(
        a.store.lock().unwrap().provisional_head().unwrap(),
        Some(tip)
    );
    let out = a.client.push(&lease, &events[1..]).await.unwrap();
    assert_eq!(out.commit, tip);
    until("echo applied", || a.head().map(|h| h.0) == Some(tip)).await;
    until("provisional accepted", || {
        a.store
            .lock()
            .unwrap()
            .provisional_head()
            .unwrap()
            .is_none()
    })
    .await;
    assert_eq!(a.halt(), None);
    // A restarted follower does not apply them again.
    f.stop().await;
    let f = Following::start(a.replica());
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(a.halt(), None);
    assert_eq!(a.head().map(|h| h.0), Some(tip));
    f.stop().await;
}

/// F1: after `adopt_runtime` the follower replays the runtime's whole log: activation
/// frames and several commits at or below the adopted head are history, passed over;
/// the first commit above it is followed.
#[tokio::test]
async fn adopt_with_history_then_follow_reaches_no_halt() {
    let a = Attached::new().await;
    // The runtime's log opens with #identity, #account and #sync; the follower takes
    // them before the replica diverges.
    a.client.activate().await.unwrap();
    let before = a.cursor();
    let f = Following::start(a.replica());
    until("activation frames", || a.cursor() >= before.map(|c| c + 3)).await;
    f.stop().await;
    local_commit(&a, &[post("local")], now_tid(&a));
    for rkey in ["remote1", "remote2", "remote3"] {
        a.dev.clock.advance(SEC);
        a.client.write(&[post(rkey)], None).await.unwrap();
    }
    let r = a.replica();
    assert_halts(&a, r.clone(), "").await;
    r.adopt_runtime().await.unwrap();
    let adopted = a.head().unwrap();
    assert_eq!(
        a.store.lock().unwrap().snapshot_rev().unwrap(),
        Some(adopted.1)
    );
    let f = Following::start(r);
    a.dev.clock.advance(SEC);
    let h = a.client.write(&[post("after")], None).await.unwrap();
    until("the replica follows past the snapshot", || {
        a.halt().is_some() || a.head() == Some((h.commit, h.rev))
    })
    .await;
    assert_eq!(a.halt(), None);
    assert_eq!(a.head(), Some((h.commit, h.rev)));
    // Past the snapshot, the marker is gone and the cursor is the log's.
    assert_eq!(a.store.lock().unwrap().snapshot_rev().unwrap(), None);
    assert!(a.cursor().is_some());
    f.stop().await;
}

/// A frame the follower cannot decode halts it, durably: a restarted follower stays
/// halted.
#[tokio::test]
async fn undecodable_frame_halts_durably() {
    use futures::SinkExt;
    let a = Attached::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut ws = tokio_tungstenite::accept_async(sock).await.unwrap();
                let _ = ws
                    .send(tokio_tungstenite::tungstenite::Message::Binary(
                        vec![0xff, 0x00, 0x13].into(),
                    ))
                    .await;
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            });
        }
    });
    let before = (a.head(), a.cursor());
    let replica = a.replica_with(a.client_at(&url));
    Following::start(replica.clone()).ended().await;
    let halt = a.halt().expect("halted");
    assert!(halt.contains("undecodable"), "{halt}");
    assert_eq!((a.head(), a.cursor()), before);
    // A new follower (a restart) does not resume.
    Following::start(a.replica()).ended().await;
    assert_eq!(a.halt(), Some(halt));
    server.abort();
}

/// A halted follower does not start: nothing more is applied.
#[tokio::test]
async fn halted_follower_does_not_start() {
    let a = Attached::new().await;
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_halt("test"))
        .unwrap();
    let head = a.head();
    a.client.write(&[post("after")], None).await.unwrap();
    Following::start(a.replica()).ended().await;
    assert_eq!(a.head(), head);
}

/// Reconnects back off: a runtime that refuses every connection is not hammered.
#[tokio::test]
async fn reconnects_back_off() {
    let a = Attached::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = count.clone();
    let server = tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(sock);
        }
    });
    let f = Following::start(a.replica_with(a.client_at(&url)));
    // Attempts at 0 s, 1 s, 3 s, 7 s ... (doubling from MIN_BACKOFF).
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    f.stop().await;
    let n = count.load(std::sync::atomic::Ordering::SeqCst);
    assert!((1..=3).contains(&n), "{n} connection attempts in 2.5 s");
    server.abort();
}

/// A #sync above the snapshot rev ends the snapshot's history: it is checked, and the
/// marker is cleared.
#[tokio::test]
async fn sync_above_snapshot_rev_clears_it() {
    let a = Attached::new().await;
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_snapshot_rev(&Tid::from_parts(1, 0)))
        .unwrap();
    let before = a.cursor().unwrap();
    let f = Following::start(a.replica());
    // activate emits #identity, #account and a #sync to the current head.
    a.client.activate().await.unwrap();
    until("activation frames", || a.cursor() >= Some(before + 3)).await;
    assert_eq!(a.store.lock().unwrap().snapshot_rev().unwrap(), None);
    assert_eq!(a.halt(), None);
    f.stop().await;
}

/// A #sync whose commit has another rev than the frame says halts.
#[tokio::test]
async fn sync_with_mismatched_rev_halts() {
    let a = Attached::new().await;
    let (head, rev) = a.head().unwrap();
    let block = a.store.lock().unwrap().get(&head).unwrap().unwrap();
    let other = Tid::from_parts(rev.micros() + 1, 0);
    a.rt.state
        .writer
        .emit(LogEntryKind::Sync {
            did: DID.into(),
            blocks: write_car(&[head], [(head, block)]),
            rev: other,
        })
        .await
        .unwrap();
    assert_halts(&a, a.replica(), "does not match the frame").await;
}

/// An #account frame saying the account is inactive shows in health.
#[tokio::test]
async fn inactive_account_shows_in_health() {
    let a = Attached::new().await;
    let f = Following::start(a.replica());
    let before = a.cursor().unwrap();
    a.rt.state
        .writer
        .emit(LogEntryKind::Account {
            did: DID.into(),
            active: false,
            status: Some("deactivated".into()),
        })
        .await
        .unwrap();
    until("account frame", || a.cursor() > Some(before)).await;
    assert_eq!(f.replica.health().inactive.as_deref(), Some("deactivated"));
    f.stop().await;
}

/// Survey item 8: a frame seq beyond the clock (now + the future skew TIDs allow) or at
/// or above 2^53 halts the follower like any other bad frame, and the cursor stays: a
/// compromised runtime cannot poison it, and with it the next rebuild's `seq_floor`. A
/// seq at the bound itself is applied.
#[tokio::test]
async fn frame_seq_beyond_the_clock_halts() {
    use futures::SinkExt;
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    use pdsswarm_runtime::bucket::LogEntry;
    use pdsswarm_runtime::firehose::entry_frame;
    type Far = fn(u64) -> u64;
    let cases: [(Far, bool); 3] = [
        (|now| now + MAX_FUTURE_SKEW + 1, true),
        (|_| 1u64 << 53, false),
        (|_| u64::MAX, false),
    ];
    for (far, at_bound_first) in cases {
        let a = Attached::new().await;
        let now = a.dev.clock.now_micros();
        let did = a.client.did.clone();
        let identity = |seq: u64| {
            entry_frame(&LogEntry {
                n: 1,
                seq,
                time: "2023-11-14T22:13:20.000Z".into(),
                snapshot: None,
                kind: LogEntryKind::Identity {
                    did: did.clone(),
                    handle: None,
                },
            })
            .unwrap()
        };
        let far = far(now);
        let mut frames = Vec::new();
        if at_bound_first {
            frames.push(identity(now + MAX_FUTURE_SKEW));
        }
        frames.push(identity(far));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                let frames = frames.clone();
                tokio::spawn(async move {
                    // Other requests (the account-state pull) are not WebSockets.
                    let Ok(mut ws) = tokio_tungstenite::accept_async(sock).await else {
                        return;
                    };
                    for f in frames {
                        let _ = ws
                            .send(tokio_tungstenite::tungstenite::Message::Binary(f.into()))
                            .await;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                });
            }
        });
        let before = a.cursor();
        let replica = a.replica_with(a.client_at(&url));
        Following::start(replica).ended().await;
        let halt = a.halt().expect("halted");
        assert!(halt.contains(&far.to_string()), "{halt}");
        let want = at_bound_first.then_some(now + MAX_FUTURE_SKEW);
        if want.is_some() {
            assert_eq!(a.cursor(), want, "the seq at the bound is applied");
        } else {
            assert_eq!(a.cursor(), before, "the cursor stays");
        }
        server.abort();
    }
}

/// Review N1: a halt for a frame's seq (an `#identity` with no commit after it) is
/// lifted by `resync --accept-runtime` when the runtime's repo is the replica's: there
/// is nothing to adopt, so the runtime's whole log is replayed from 0 and every seq is
/// checked against the bound again. A runtime still serving the bad seq halts the
/// follower again; one within the bound is followed.
#[tokio::test]
async fn resync_lifts_a_seq_halt_on_the_same_repo() {
    use futures::SinkExt;
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    use pdsswarm_runtime::bucket::LogEntry;
    use pdsswarm_runtime::firehose::entry_frame;
    let a = Attached::new().await;
    let far = a.dev.clock.now_micros() + MAX_FUTURE_SKEW + 1;
    let frame = entry_frame(&LogEntry {
        n: 1,
        seq: far,
        time: "2023-11-14T22:13:20.000Z".into(),
        snapshot: None,
        kind: LogEntryKind::Identity {
            did: a.client.did.clone(),
            handle: None,
        },
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let frame = frame.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(sock).await else {
                    return;
                };
                let _ = ws
                    .send(tokio_tungstenite::tungstenite::Message::Binary(
                        frame.into(),
                    ))
                    .await;
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            });
        }
    });
    let head = a.head();
    let bad = a.replica_with(a.client_at(&url));
    Following::start(bad.clone()).ended().await;
    assert!(a.halt().expect("halted").starts_with("frame seq"));

    // The runtime's repo is the replica's: lifted. A log still serving the bad seq
    // halts the replay again.
    a.replica().adopt_runtime().await.unwrap();
    assert_eq!(a.halt(), None);
    assert_eq!(a.head(), head, "nothing adopted");
    Following::start(bad).ended().await;
    assert!(a.halt().expect("halted again").starts_with("frame seq"));
    server.abort();

    // The runtime's own log, within the bound: lifted and followed.
    let r = a.replica();
    r.adopt_runtime().await.unwrap();
    assert_eq!(a.halt(), None);
    assert_eq!(a.head(), head);
    let f = Following::start(r);
    a.dev.clock.advance(SEC);
    let h = a.client.write(&[post("after")], None).await.unwrap();
    until("the replica follows", || {
        a.halt().is_some() || a.head() == Some((h.commit, h.rev))
    })
    .await;
    assert_eq!(a.halt(), None);
    assert_eq!(a.head(), Some((h.commit, h.rev)));
    f.stop().await;
}

/// Review N1: only a seq halt on the same repo is lifted that way; any other halt on
/// a runtime not ahead of the replica is still refused.
#[tokio::test]
async fn resync_refuses_another_halt_on_the_same_repo() {
    let a = Attached::new().await;
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_halt("#commit 3: bad"))
        .unwrap();
    match a.replica().adopt_runtime().await {
        Err(ReplicaError::Refused(m)) => assert!(m.contains("not after"), "{m}"),
        x => panic!("{x:?}"),
    }
    assert_eq!(a.halt().as_deref(), Some("#commit 3: bad"));
}

/// Review N3: every kind of frame that carries a seq is checked against the bound, not
/// only `#identity`: a `#commit`, `#sync` or `#account` beyond the clock halts on its
/// seq before its content is read, and the cursor stays.
#[tokio::test]
async fn every_frame_kind_beyond_the_clock_halts_on_its_seq() {
    use futures::SinkExt;
    use pdsswarm_core::sync::CommitEvent;
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    use pdsswarm_runtime::bucket::LogEntry;
    use pdsswarm_runtime::firehose::entry_frame;
    for kind in ["commit", "sync", "account"] {
        let a = Attached::new().await;
        let did = a.client.did.clone();
        let (head, rev) = a.head().unwrap();
        let far = a.dev.clock.now_micros() + MAX_FUTURE_SKEW + 1;
        let entry = match kind {
            "commit" => LogEntryKind::Commit {
                did,
                event: Box::new(CommitEvent {
                    commit: head,
                    rev,
                    since: None,
                    prev_data: None,
                    blocks: vec![],
                    ops: vec![],
                }),
                blobs: vec![],
            },
            "sync" => LogEntryKind::Sync {
                did,
                blocks: vec![],
                rev,
            },
            _ => LogEntryKind::Account {
                did,
                active: true,
                status: None,
            },
        };
        let frame = entry_frame(&LogEntry {
            n: 1,
            seq: far,
            time: "2023-11-14T22:13:20.000Z".into(),
            snapshot: None,
            kind: entry,
        })
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                let frame = frame.clone();
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(sock).await else {
                        return;
                    };
                    let _ = ws
                        .send(tokio_tungstenite::tungstenite::Message::Binary(
                            frame.into(),
                        ))
                        .await;
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                });
            }
        });
        let before = a.cursor();
        Following::start(a.replica_with(a.client_at(&url)))
            .ended()
            .await;
        let halt = a.halt().expect("halted");
        assert!(
            halt.starts_with(&format!("frame seq {far}")),
            "{kind}: {halt}"
        );
        assert_eq!(a.cursor(), before, "{kind}: the cursor stays");
        server.abort();
    }
}

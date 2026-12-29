mod support;

use std::sync::Arc;

use futures::StreamExt;
use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::car::read_car;
use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::dagcbor::cid_for_raw;
use pdsswarm_core::frame::Frame;
use pdsswarm_core::repo::Repo;
use pdsswarm_core::tid::Tid;
use pdsswarm_device::client::seal_key;
use reqwest::Method;
use support::*;

/// A hydrated, registered runtime with no lease, and the device.
async fn hydrated() -> (Dev, pdsswarm_runtime::testkit::TestRuntime) {
    let dev = Dev::new(clock());
    let rt = dev.runtime().await;
    dev.hydrate(&rt).await;
    (dev, rt)
}

fn can_sign(rt: &pdsswarm_runtime::testkit::TestRuntime) -> bool {
    let rev = rt.state.writer.read().repo.as_ref().map(|r| r.commit.rev);
    rt.state.keyslot.signer().is_some()
        && rt
            .state
            .lease
            .lock()
            .unwrap()
            .may_sign(&rt.state.holder_id, &*rt.clock, rev.as_ref())
}

#[tokio::test]
async fn client_grant_with_sealed_key_enables_signing() {
    let (dev, rt) = hydrated().await;
    let c = dev.client(&rt);
    let id = c.identity().await.unwrap();
    assert_eq!(id.did, DID);
    assert!(id.needs_lease);
    assert_eq!(id.holder_id, rt.state.holder_id);
    assert_eq!(id.instance_id, rt.state.instance_id);
    let mut issuer = dev.issuer();
    let lease = issuer
        .issue(
            &id.holder_id,
            dev.clock.now_micros(),
            None,
            &*dev.vault.lease_signer(),
        )
        .unwrap();
    // Sealed for another epoch: refused.
    let wrong = seal_key(&id, lease.body.epoch + 1, &dev.vault.repo_key_bytes()).unwrap();
    let e = c.grant(&lease, Some(&wrong)).await.unwrap_err();
    assert_eq!(e.error_name(), Some("BadSealedKey"), "{e}");
    let sealed = seal_key(&id, lease.body.epoch, &dev.vault.repo_key_bytes()).unwrap();
    assert_eq!(
        c.grant(&lease, Some(&sealed)).await.unwrap(),
        lease.body.epoch
    );
    assert!(can_sign(&rt));
    let id = c.identity().await.unwrap();
    assert!(!id.needs_lease);
    assert_eq!(id.holder_epoch, Some(lease.body.epoch));
    // A renewal needs no key.
    dev.clock.advance(60 * SEC);
    let next = issuer
        .issue(
            &id.holder_id,
            dev.clock.now_micros(),
            None,
            &*dev.vault.lease_signer(),
        )
        .unwrap();
    c.grant(&next, None).await.unwrap();
    assert!(can_sign(&rt));
}

#[tokio::test]
async fn client_tokens_accepted_with_runtime_clock_25s_behind() {
    let (dev, rt) = hydrated().await;
    // The device's clock runs 25 s ahead of the runtime's.
    let ahead = Arc::new(FakeClock::new(dev.clock.now_micros() + 25 * SEC));
    let c = dev.client_with_clock(&rt, ahead.clone());
    c.account_state().await.unwrap();
    // 40 s ahead is too far: `exp` would be 70 s past the runtime's now.
    ahead.set(dev.clock.now_micros() + 40 * SEC);
    let e = c.account_state().await.unwrap_err();
    assert_eq!(e.error_name(), Some("InvalidToken"), "{e}");
}

/// Decision 7 (2026-12-28): the client reads the runtime's maximum lease.
#[tokio::test]
async fn client_identity_reads_the_maximum_lease() {
    let (dev, rt) = hydrated().await;
    let max = rt.state.lease.lock().unwrap().max_length();
    assert_eq!(
        dev.client(&rt).identity().await.unwrap().max_lease_micros,
        Some(max)
    );
}

#[tokio::test]
async fn client_mints_fresh_jti_each_call() {
    let (dev, rt) = hydrated().await;
    let c = dev.client(&rt);
    // Same endpoint, same second: each call has its own jti, so none is a replay.
    for _ in 0..5 {
        c.account_state().await.unwrap();
    }
    let a = c.token(&Method::GET, "/control/v1/account-state").unwrap();
    let b = c.token(&Method::GET, "/control/v1/account-state").unwrap();
    assert_ne!(a, b);
}

/// MED-4 (spec, "The control channel checks the device before it reads"): a device
/// token names the method and the full path.
#[tokio::test]
async fn client_token_names_the_method_and_path() {
    use base64::Engine;
    let (dev, rt) = hydrated().await;
    let c = dev.client(&rt);
    let t = c.token(&Method::PUT, "/control/v1/blob/bafyx").unwrap();
    let payload = t.split('.').nth(1).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["lxm"], "PUT /control/v1/blob/bafyx");
}

/// LOW-6: the device's refresh carries its token, so an outsider's refresh a second
/// earlier does not hold it to the shared 10 s limit.
#[tokio::test]
async fn client_refresh_is_not_held_by_an_outsider() {
    let (dev, rt) = hydrated().await;
    let c = dev.client(&rt);
    let r = reqwest::Client::new()
        .post(format!("{}/control/v1/refresh-identity", rt.url))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    dev.clock.advance(SEC);
    tokio::time::timeout(std::time::Duration::from_secs(5), c.refresh_identity())
        .await
        .expect("no wait for the shared limit")
        .unwrap();
}

/// A5-R5: a passkey id from the runtime is one base64url segment, or the client
/// refuses it before it signs or sends anything; `../release` would otherwise be
/// signed as `DELETE /control/v1/release`.
#[tokio::test]
async fn client_refuses_a_passkey_id_that_is_not_one_segment() {
    let (dev, rt) = hydrated().await;
    let c = dev.client(&rt);
    for id in ["../release", "..", "a/b", "a?x", "a#x", "a%2Fb", "a b", ""] {
        let e = c.delete_passkey(id, true).await.unwrap_err();
        assert!(
            matches!(e, pdsswarm_device::client::ClientError::Bad(_)),
            "{id:?}: {e}"
        );
    }
    // A well-formed id still reaches the runtime.
    c.delete_passkey("AbC-_09", true).await.unwrap();
}

#[tokio::test]
async fn client_blob_and_passkey_lxm() {
    let (dev, rt) = hydrated().await;
    let c = dev.client(&rt);
    let bytes = b"\x89PNG not really".to_vec();
    let cid = cid_for_raw(&bytes);
    c.put_blob(&cid, "image/png", bytes.clone()).await.unwrap();
    assert_eq!(c.get_blob(&cid).await.unwrap(), ("image/png".into(), bytes));
    // A body that does not hash to the CID is refused by the runtime.
    let e = c
        .put_blob(&cid, "image/png", b"other".to_vec())
        .await
        .unwrap_err();
    assert_eq!(e.error_name(), Some("BlobHashMismatch"));
    // Passkey endpoints: list, enrol, delete (its lxm names the passkey).
    assert_eq!(
        c.passkeys().await.unwrap()["passkeys"],
        serde_json::json!([])
    );
    let url = c.passkey_enrol("laptop").await.unwrap();
    assert!(
        url.starts_with("https://pds.test/account/passkeys/enrol#"),
        "{url}"
    );
    let e = c.delete_passkey("nope", false).await.unwrap_err();
    assert_eq!(e.error_name(), Some("NotFound"), "{e}");
    c.delete_passkey("nope", true).await.unwrap();
    c.oauth_reset().await.unwrap();
}

#[tokio::test]
async fn client_push_roundtrip() {
    let (dev, rt) = hydrated().await;
    let c = dev.client(&rt);
    let mut issuer = dev.issuer();
    dev.grant(&rt, &mut issuer).await;
    c.write(&[post("online")], None).await.unwrap();
    // The device takes the lease back and commits on its own.
    dev.clock.advance(SEC);
    let (rel, head) = c.release().await.unwrap();
    let head = head.unwrap();
    issuer.record_release(&rel).unwrap();
    assert!(!can_sign(&rt));
    let lease = issuer
        .takeover(
            DEVICE_ID,
            dev.clock.now_micros(),
            Some(head.rev),
            &*dev.vault.lease_signer(),
        )
        .unwrap();
    let car = c.get_repo(None).await.unwrap();
    let (roots, blocks) = read_car(&car).unwrap();
    assert_eq!(roots, vec![head.commit]);
    let mut store = MemoryBlockStore::new();
    store.put_many(blocks).unwrap();
    let repo = Repo::load(&store, head.commit).unwrap();
    dev.clock.advance(SEC);
    let (_, diff) = repo
        .apply_writes(
            &mut store,
            &[post("offline")],
            &*dev.vault.repo_signer(),
            Tid::from_parts(dev.clock.now_micros(), 0),
        )
        .unwrap();
    let ev = diff.to_event(&store).unwrap();
    let pushed = c.push(&lease, std::slice::from_ref(&ev)).await.unwrap();
    assert_eq!(pushed.commit, ev.commit);
    assert_eq!(pushed.rev, ev.rev);
    assert!(pushed.seq.is_some());
    assert_eq!(c.get_latest_commit().await.unwrap(), (ev.commit, ev.rev));
    // Pushing it again changes nothing: the runtime already has it.
    assert_eq!(
        c.push(&lease, std::slice::from_ref(&ev)).await.unwrap(),
        pushed
    );
    // A commit that does not extend the head is refused, with the runtime's head.
    let e = c
        .push(&lease, &[ev_on(&repo, &mut store, &dev)])
        .await
        .unwrap_err();
    match e {
        pdsswarm_device::client::ClientError::Api { body, .. } => {
            assert_eq!(body["head"]["commit"], ev.commit.to_string());
        }
        e => panic!("{e}"),
    }
}

/// Another commit on `repo` (a sibling of the one pushed).
fn ev_on(repo: &Repo, store: &mut MemoryBlockStore, dev: &Dev) -> pdsswarm_core::sync::CommitEvent {
    dev.clock.advance(SEC);
    let (_, diff) = repo
        .apply_writes(
            store,
            &[post("sibling")],
            &*dev.vault.repo_signer(),
            Tid::from_parts(dev.clock.now_micros(), 0),
        )
        .unwrap();
    diff.to_event(store).unwrap()
}

#[tokio::test]
async fn client_write_roundtrip() {
    let (dev, rt) = hydrated().await;
    let c = dev.client(&rt);
    // Without a lease the runtime cannot sign.
    let e = c.write(&[post("a")], None).await.unwrap_err();
    assert_eq!(e.error_name(), Some("RepoReadOnly"));
    let mut issuer = dev.issuer();
    dev.grant(&rt, &mut issuer).await;
    let h = c.write(&[post("a"), post("b")], None).await.unwrap();
    assert_eq!(c.get_latest_commit().await.unwrap(), (h.commit, h.rev));
    // A delete, swapped on the head just written.
    let del = pdsswarm_core::repo::WriteOp::Delete {
        collection: POST.into(),
        rkey: "a".into(),
    };
    let h2 = c
        .write(std::slice::from_ref(&del), Some(&h.commit))
        .await
        .unwrap();
    assert!(h2.rev > h.rev);
    let e = c.write(&[del], Some(&h.commit)).await.unwrap_err();
    assert_eq!(e.error_name(), Some("InvalidSwap"));
}

#[tokio::test]
async fn client_subscribe_sees_commit() {
    let (dev, rt) = hydrated().await;
    let c = dev.client(&rt);
    let mut issuer = dev.issuer();
    dev.grant(&rt, &mut issuer).await;
    let mut frames = c.subscribe(Some(0)).await.unwrap();
    let h = c.write(&[post("seen")], None).await.unwrap();
    let ev = loop {
        let f = tokio::time::timeout(std::time::Duration::from_secs(5), frames.next())
            .await
            .expect("a frame within 5 s")
            .expect("stream open")
            .unwrap();
        if let Frame::Commit { event, repo, .. } = f {
            assert_eq!(repo, DID);
            if event.commit == h.commit {
                break event;
            }
        }
    };
    assert_eq!(ev.rev, h.rev);
    assert_eq!(ev.ops.len(), 1);
    // A cut drops the stream with an error, not silence.
    rt.cut();
    let end = tokio::time::timeout(std::time::Duration::from_secs(5), frames.next())
        .await
        .expect("the stream ends within 5 s");
    assert!(matches!(end, None | Some(Err(_))), "{end:?}");
    assert!(c.identity().await.unwrap_err().is_unreachable());
    rt.heal();
    c.identity().await.unwrap();
}

/// Decision 1 (2026-12-28): the follower subscribes as a device, into the runtime's
/// device slots, so it is served with every public slot taken.
#[tokio::test]
async fn the_follower_subscribes_as_a_device() {
    let (dev, rt) = hydrated().await;
    let c = dev.client(&rt);
    let mut issuer = dev.issuer();
    dev.grant(&rt, &mut issuer).await;
    let public = rt.state.firehose_subscribers.clone();
    let _all = public
        .clone()
        .try_acquire_many_owned(public.available_permits() as u32)
        .unwrap();
    let mut frames = c.subscribe(Some(0)).await.unwrap();
    let h = c.write(&[post("seen")], None).await.unwrap();
    loop {
        let f = tokio::time::timeout(std::time::Duration::from_secs(5), frames.next())
            .await
            .expect("a frame within 5 s")
            .expect("stream open")
            .unwrap();
        if matches!(f, Frame::Commit { ref event, .. } if event.commit == h.commit) {
            break;
        }
    }
}

/// B2-P10: a runtime that refuses the device's token answers 401 with its own error
/// name, and the client does not fall back to an anonymous subscription.
#[tokio::test]
async fn a_refused_device_token_is_a_401_from_one_attempt() {
    let dev = Dev::new(clock());
    // No device list registered: the runtime knows no control key.
    let rt = dev.runtime().await;
    let public = rt.state.firehose_subscribers.available_permits();
    let e = match dev.client(&rt).subscribe(Some(0)).await {
        Ok(_) => panic!("subscribed with a token the runtime cannot check"),
        Err(e) => e,
    };
    assert!(
        matches!(&e, pdsswarm_device::client::ClientError::Api { status: 401, error, .. } if error == "InvalidToken"),
        "{e:?}"
    );
    assert_eq!(rt.state.firehose_subscribers.available_permits(), public);
}

#[tokio::test]
async fn client_list_blobs_pages() {
    let (dev, rt) = hydrated().await;
    let c = dev.client(&rt);
    let mut want = Vec::new();
    for i in 0..1203u32 {
        let bytes = i.to_be_bytes().to_vec();
        let cid = cid_for_raw(&bytes);
        rt.bucket.put_blob(&cid, bytes, "image/png").await.unwrap();
        want.push(cid);
    }
    want.sort_by_key(|c| c.to_string());
    let mut got = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let (cids, next) = c.list_blobs(None, cursor.as_deref()).await.unwrap();
        got.extend(cids);
        pages += 1;
        match next {
            Some(n) => cursor = Some(n),
            None => break,
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(got, want);
}

/// B2-P10: only a 401 on the firehose upgrade is the runtime's own refusal; any other
/// answer (a proxy's 404 or 503) is an unreachable runtime, not an API error.
#[tokio::test]
async fn a_non_401_upgrade_refusal_is_unreachable() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dev = Dev::new(clock());
    for status in ["404 Not Found", "503 Service Unavailable"] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let reply = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: 40\r\n\
             connection: close\r\n\r\n{{\"error\":\"Refused\",\"message\":\"by proxy\"}}"
        );
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            sock.write_all(reply.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;
        });
        let client = pdsswarm_device::client::RuntimeClient::new(
            &url,
            "pds.test",
            DID,
            DEVICE_ID,
            dev.vault.control_signer().into(),
            dev.clock.clone(),
        );
        let e = match client.subscribe(Some(0)).await {
            Ok(_) => panic!("{status}: subscribed"),
            Err(e) => e,
        };
        assert!(e.is_unreachable(), "{status}: {e:?}");
        server.await.unwrap();
    }
}

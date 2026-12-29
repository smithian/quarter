mod support;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use pdsswarm_core::lease::DEFAULT_SKEW_MARGIN;
use pdsswarm_device::daemon::{self, Config, Daemon, Intervals};
use pdsswarm_device::ipc::{self, IpcError};
use pdsswarm_device::lease_driver::Tick;
use pdsswarm_device::vault::Vault;
use pdsswarm_runtime::oauth::store::OAuthSession;
use pdsswarm_runtime::oauth::tokens;
use serde_json::{json, Value};
use support::*;

const HOUR: u64 = 3600 * SEC;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// A daemon over an attached, not yet leased device, listening on its socket.
struct Running {
    a: Attached,
    daemon: Arc<Daemon>,
    sock: PathBuf,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Running {
    async fn start() -> Running {
        Running::start_with(|_, _| {}).await
    }

    /// As `start`, with the config (and the store, before the daemon opens it)
    /// changed first.
    async fn start_with(edit: impl FnOnce(&mut Config, &Attached)) -> Running {
        let a = Attached::ungranted().await;
        let vault = Arc::new(
            Vault::open(
                &a.dev.dir.path().join("vault"),
                a.dev.secrets.clone(),
                a.dev.hw.clone(),
            )
            .unwrap(),
        );
        let info = did_info(&a.dev);
        let cfg = Config {
            did: info.did,
            rotation_keys: info.rotation_keys,
            atproto_key: info.atproto_key,
            runtime: a.rt.url.clone(),
            hostname: a.rt.hostname.clone(),
            device_id: DEVICE_ID.into(),
            always_on: false,
            plc: None,
            provider: None,
        };
        let mut cfg = cfg;
        edit(&mut cfg, &a);
        let sock = ipc::socket_path(a.dev.dir.path(), vault.vault_id());
        let daemon = Daemon::new(
            vault,
            a.store.clone(),
            a.dev.clock.clone(),
            &a.dev.dir.path().join("state"),
            cfg,
            Intervals {
                lease_tick: Duration::from_millis(100),
                account_pull: Duration::from_secs(3600),
                blob_sweep: Duration::from_secs(3600),
                recovery_watch: Duration::from_secs(3600),
            },
        )
        .unwrap();
        let (d, s) = (daemon.clone(), sock.clone());
        let task = tokio::spawn(async move { daemon::run(d, &s).await.unwrap() });
        let r = Running {
            a,
            daemon,
            sock,
            task: Some(task),
        };
        // The first tick leases the runtime.
        let holder = r.a.client.identity().await.unwrap().holder_id;
        r.until_status("the first lease", |s| s["holder"] == holder)
            .await;
        r
    }

    async fn call(&self, cmd: &str, args: Value) -> Result<Value, IpcError> {
        ipc::call(&self.sock, cmd, args).await
    }

    async fn status(&self) -> Value {
        self.call("status", json!({})).await.unwrap()
    }

    async fn until_status(&self, what: &str, f: impl Fn(&Value) -> bool) -> Value {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if self.sock.exists() {
                if let Ok(s) = self.call("status", json!({})).await {
                    if f(&s) {
                        return s;
                    }
                }
            }
            assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stop(mut self) {
        self.daemon.shutdown();
        tokio::time::timeout(Duration::from_secs(10), self.task.take().unwrap())
            .await
            .expect("the daemon stops")
            .unwrap();
        assert!(!self.sock.exists(), "the socket is removed");
    }

    async fn enrol(&self, pk: &mut Passkey) -> String {
        let link = self.a.client.passkey_enrol("a key").await.unwrap();
        pk.enrol(&App::new(&self.a.rt), &link).await
    }
}

#[tokio::test]
async fn socket_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let r = Running::start().await;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&r.sock), 0o600);
    assert_eq!(mode(r.sock.parent().unwrap()), 0o700);
    assert!(r.sock.starts_with(r.a.dev.dir.path().join(".pdsswarm")));
    // A second daemon on the same vault does not take the socket over.
    assert!(ipc::bind(&r.sock).await.is_err());
    r.call("status", json!({})).await.unwrap();
    r.stop().await;
}

#[tokio::test]
async fn status_reports_lag_lease_and_halt() {
    let r = Running::start().await;
    let s = r
        .until_status("the follower connects", |s| s["lag_micros"] == 0)
        .await;
    assert!(s["expires"].as_u64().unwrap() > T);
    assert_eq!(s["waiting_until"], Value::Null);
    assert_eq!(s["queued"], 0);
    assert_eq!(s["provisional"], 0);
    assert_eq!(s["stale_state"], false);
    assert_eq!(s["halted"], Value::Null);
    assert_eq!(s["did"], DID);

    // Cut off, the follower falls behind by as long as it has been away.
    r.a.rt.cut();
    let clock = r.a.dev.clock.clone();
    let s = r
        .until_status("lag shows", |s| {
            clock.advance(SEC);
            s["lag_micros"].as_u64().unwrap() >= SEC
        })
        .await;
    assert!(s["lag_micros"].as_u64().unwrap() >= SEC);
    r.a.rt.heal();
    r.until_status("the follower reconnects", |s| s["lag_micros"] == 0)
        .await;

    // A halt is reported with its reason.
    r.a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_halt("test: a commit that does not verify"))
        .unwrap();
    let s = r.status().await;
    assert_eq!(s["halted"], "test: a commit that does not verify");
    r.stop().await;
}

#[tokio::test]
async fn write_command_reaches_firehose() {
    let r = Running::start().await;
    let record = json!({"$type": POST, "text": "hi", "createdAt": "2026-12-21T00:00:00.000Z"});
    let mut last = String::new();
    for (action, rec) in [
        ("create", Some(record.clone())),
        (
            "put",
            Some(json!({"$type": POST, "text": "edited", "createdAt": "2026-12-21T00:00:00.000Z"})),
        ),
        ("delete", None),
    ] {
        let mut args = json!({"action": action, "collection": POST, "rkey": "hi"});
        if let Some(rec) = rec {
            args["record"] = rec;
        }
        let v = r.call("write", args).await.unwrap();
        assert_eq!(v["outcome"], "written", "{action}: {v}");
        last = v["commit"].as_str().unwrap().to_string();
        // The replica follows the firehose to the runtime's commit.
        let store = r.a.store.clone();
        let want = last.clone();
        until("the replica has the commit", || {
            store
                .lock()
                .unwrap()
                .replica_head()
                .unwrap()
                .unwrap()
                .0
                .to_string()
                == want
        })
        .await;
    }
    let (latest, _) = r.a.client.get_latest_commit().await.unwrap();
    assert_eq!(latest.to_string(), last);
    // A create without an rkey takes a fresh TID.
    let v = r
        .call(
            "write",
            json!({"action": "create", "collection": POST, "record": record}),
        )
        .await
        .unwrap();
    assert_eq!(v["outcome"], "written");
    r.stop().await;
}

/// MED-7b: offline, a put on a record the device created offline replaces it: it is
/// decided against the provisional head, not the replica's, so it is an update and
/// nothing is set aside.
#[tokio::test]
async fn offline_put_after_offline_create_updates_it() {
    use pdsswarm_core::blockstore::BlockStore;
    use pdsswarm_core::clock::Clock;
    use pdsswarm_core::repo::Repo;
    let r = Running::start().await;
    let s = r
        .until_status("the follower connects", |s| s["lag_micros"] == 0)
        .await;
    r.a.rt.cut();
    let end = s["expires"].as_u64().unwrap() + DEFAULT_SKEW_MARGIN;
    r.a.dev.clock.advance(end + 1 - r.a.dev.clock.now_micros());
    let rec =
        |text: &str| json!({"$type": POST, "text": text, "createdAt": "2026-12-21T00:00:00.000Z"});
    for (action, text) in [("create", "made offline"), ("put", "edited offline")] {
        let v = r
            .call(
                "write",
                json!({"action": action, "collection": POST, "rkey": "off", "record": rec(text)}),
            )
            .await
            .unwrap();
        assert_eq!(v["outcome"], "provisional", "{action}: {v}");
    }
    let st = r.status().await;
    assert_eq!(
        (st["queued"].clone(), st["provisional"].clone()),
        (json!(0), json!(2))
    );
    {
        let store = r.a.store.lock().unwrap();
        assert!(store.overwritten().unwrap().is_empty(), "nothing set aside");
        let head = store.provisional_head().unwrap().unwrap();
        let repo = Repo::load(&*store, head).unwrap();
        let cid = repo
            .mst
            .get(&*store, &format!("{POST}/off"))
            .unwrap()
            .unwrap();
        let bytes = store.get(&cid).unwrap().unwrap();
        assert!(
            bytes.windows(14).any(|w| w == b"edited offline"),
            "the provisional head holds the put's value"
        );
    }
    r.stop().await;
}

/// The text of the runtime's record `post/{rkey}`, if it has one.
async fn runtime_text(a: &Attached, rkey: &str) -> Option<String> {
    let v: Value = reqwest::get(format!(
        "{}/xrpc/com.atproto.repo.getRecord?repo={DID}&collection={POST}&rkey={rkey}",
        a.rt.url
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    v["value"]["text"].as_str().map(str::to_string)
}

fn post_record(text: &str) -> Value {
    json!({"$type": POST, "text": text, "createdAt": "2026-12-21T00:00:00.000Z"})
}

/// A daemon whose follower never gets past the firehose handshake, so its replica
/// stays where it started; everything else reaches the runtime through `fake`.
async fn stale_replica(fake: &Fake) -> Running {
    fake.set(
        "/xrpc/com.atproto.sync.subscribeRepos",
        Reply::Slow(Duration::from_secs(600), Box::new(Reply::Drop)),
    );
    let url = fake.url.clone();
    Running::start_with(|cfg, a| {
        fake.set("*", Reply::Forward(a.rt.url.clone()));
        cfg.runtime = url;
    })
    .await
}

/// A2-R4: a put is decided against the head it is applied to, not the device's view
/// when it was asked for. With the replica behind, a second put on a key the first one
/// created is an update on the runtime, not a create it refuses.
#[tokio::test]
async fn put_is_decided_against_the_runtime_not_a_stale_replica() {
    let fake = Fake::start(&[]).await;
    let r = stale_replica(&fake).await;
    for text in ["first", "second"] {
        let v = r
            .call(
                "write",
                json!({"action": "put", "collection": POST, "rkey": "new", "record": post_record(text)}),
            )
            .await
            .unwrap_or_else(|e| panic!("put {text}: {e}"));
        assert_eq!(v["outcome"], "written", "{text}: {v}");
    }
    assert_eq!(runtime_text(&r.a, "new").await.as_deref(), Some("second"));
    r.stop().await;
}

/// A2-R4: a put queued while a hand-back is pending, on a record the runtime made that
/// the provisional head (branched before it) lacks, is applied as an update when the
/// queue is flushed, not refused as a create and set aside.
#[tokio::test]
async fn put_queued_behind_a_hand_back_updates_the_runtime_record() {
    use pdsswarm_core::clock::Clock;
    let r = Running::start().await;
    let s = r
        .until_status("the follower connects", |s| s["lag_micros"] == 0)
        .await;
    let write = |action: &'static str, rkey: &'static str, text: &'static str| {
        r.call(
            "write",
            json!({"action": action, "collection": POST, "rkey": rkey, "record": post_record(text)}),
        )
    };
    // Cut off, the runtime commits post/remote under its lease; the device never sees it.
    r.a.rt.cut();
    r.a.rt
        .state
        .writer
        .apply(
            vec![pdsswarm_runtime::writer::Write::new(post("remote"))],
            None,
        )
        .await
        .unwrap();
    // The lease runs out and the device signs P1 on the head it has, without it.
    let end = s["expires"].as_u64().unwrap() + DEFAULT_SKEW_MARGIN;
    r.a.dev.clock.advance(end + 1 - r.a.dev.clock.now_micros());
    assert_eq!(
        write("create", "off", "made offline").await.unwrap()["outcome"],
        "provisional"
    );
    // Back: the follower catches up to post/remote, but the hand-back cannot start, so
    // the provisional head (which lacks it) stays and the put waits in the queue.
    let latest = "/xrpc/com.atproto.sync.getLatestCommit";
    r.a.rt.fail_next(latest, usize::MAX);
    r.a.rt.heal();
    let store = r.a.store.clone();
    until("the replica has post/remote", || {
        use pdsswarm_core::repo::Repo;
        let s = store.lock().unwrap();
        let head = s.replica_head().unwrap().unwrap().0;
        let repo = Repo::load(&*s, head).unwrap();
        repo.mst
            .get(&*s, &format!("{POST}/remote"))
            .unwrap()
            .is_some()
    })
    .await;
    let v = write("put", "remote", "edited").await.unwrap();
    assert_eq!(v["outcome"], "queued", "{v}");
    r.a.rt.fail_next(latest, 0);
    r.until_status("the hand-back and the queue are done", |s| {
        s["queued"] == 0 && s["provisional"] == 0
    })
    .await;
    assert!(
        r.a.store.lock().unwrap().overwritten().unwrap().is_empty(),
        "the put was set aside"
    );
    assert_eq!(
        runtime_text(&r.a, "remote").await.as_deref(),
        Some("edited")
    );
    assert_eq!(
        runtime_text(&r.a, "off").await.as_deref(),
        Some("made offline")
    );
    r.stop().await;
}

/// A2-R7: a put is one atomic upsert on the runtime. A create of the same record that
/// lands just before the device's write reaches it does not turn the put into a refused
/// create, online or flushed from the queue.
#[tokio::test]
async fn put_lands_when_a_create_races_it() {
    use std::sync::atomic::{AtomicBool, Ordering};
    for queued in [true, false] {
        let fake = Fake::start(&[]).await;
        let r = stale_replica(&fake).await;
        let (state, once) = (r.a.rt.state.clone(), Arc::new(AtomicBool::new(false)));
        let hook: Hook = Arc::new(move || {
            let (state, once) = (state.clone(), once.clone());
            Box::pin(async move {
                if !once.swap(true, Ordering::SeqCst) {
                    state
                        .writer
                        .apply(
                            vec![pdsswarm_runtime::writer::Write::new(post("raced"))],
                            None,
                        )
                        .await
                        .unwrap();
                }
            })
        });
        fake.set(
            pdsswarm_runtime::control::WRITE,
            Reply::Before(hook, Box::new(Reply::Forward(r.a.rt.url.clone()))),
        );
        let driver = daemon::Following::driver(&*r.daemon).await;
        if queued {
            driver.hold_grants("test: queue the put").await.unwrap();
        }
        let v = r
            .call(
                "write",
                json!({"action": "put", "collection": POST, "rkey": "raced", "record": post_record("from-device")}),
            )
            .await
            .unwrap_or_else(|e| panic!("queued {queued}: {e}"));
        if queued {
            assert_eq!(v["outcome"], "queued", "{v}");
            driver.release_grants("test: queue the put").await.unwrap();
            r.until_status("the queue is flushed", |s| s["queued"] == 0)
                .await;
        } else {
            assert_eq!(v["outcome"], "written", "{v}");
        }
        assert!(
            r.a.store.lock().unwrap().overwritten().unwrap().is_empty(),
            "queued {queued}: the put was set aside"
        );
        assert_eq!(
            runtime_text(&r.a, "raced").await.as_deref(),
            Some("from-device"),
            "queued {queued}"
        );
        r.stop().await;
    }
}

/// A2-R8: a deployment's pause holds. A `resync` while a failover or move has the
/// follower paused is refused: it neither takes the old runtime's repo into the store
/// the deployment is rebuilding nor starts the old follower again. Only the
/// deployment's resume (or its switch) lifts the pause.
#[tokio::test]
async fn resync_is_refused_under_a_deployment_pause() {
    use pdsswarm_device::daemon::SwitchRuntime;
    let r = Running::start().await;
    r.until_status("the follower connects", |s| s["lag_micros"] == 0)
        .await;
    r.daemon.pause_following().await;
    // The runtime moves ahead of the paused replica, so `resync` has something to take.
    r.a.rt
        .state
        .writer
        .apply(
            vec![pdsswarm_runtime::writer::Write::new(post("ahead"))],
            None,
        )
        .await
        .unwrap();
    let before = r.a.store.lock().unwrap().replica_head().unwrap();
    r.a.dev.clock.advance(10 * SEC);
    let e = r
        .call("resync", json!({"accept_runtime": true}))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("a deployment"), "{e}");
    assert_eq!(r.a.store.lock().unwrap().replica_head().unwrap(), before);
    // Time for a restarted follower to connect, were it restarted.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let lag = r.status().await["lag_micros"].as_u64().unwrap();
    assert!(
        lag >= 10 * SEC,
        "the follower ran under the pause: lag {lag}"
    );
    r.daemon.resume_following();
    r.until_status("the follower connects again", |s| s["lag_micros"] == 0)
        .await;
    r.stop().await;
}

/// The enrol link the runtime hands back is opened only if it is `https` on the
/// runtime's own hostname (HIGH-6): never a file, an app, another host, plain http,
/// credentials in the URL, or another port.
#[test]
fn only_an_https_link_on_the_runtime_host_is_opened() {
    use pdsswarm_device::ipc::check_enrol_link;
    let h = "pds.example.com";
    let ok = "https://pds.example.com/account/passkeys/enrol#tok";
    assert_eq!(check_enrol_link(ok, h).unwrap().as_str(), ok);
    assert!(check_enrol_link("https://PDS.Example.com/account/passkeys/enrol#t", h).is_ok());
    assert!(check_enrol_link(ok, "PDS.example.com.").is_ok());
    for bad in [
        "file:///Applications/Calculator.app",
        "-a Calculator",
        "--args x",
        "http://pds.example.com/account/passkeys/enrol#t",
        "https://evil.example/account/passkeys/enrol#t",
        "https://pds.example.com.evil.example/x",
        "https://user:pw@pds.example.com/x",
        "https://pds.example.com@evil.example/x",
        "https://pds.example.com:8443/x",
        "x-apple.systempreferences:com.apple.preference",
        "",
    ] {
        assert!(check_enrol_link(bad, h).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn passkey_enrol_mirrors_account_state() {
    let r = Running::start().await;
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let sock = r.sock.clone();
    let enrol = tokio::spawn(async move {
        ipc::enrol_passkey(
            &sock,
            "laptop",
            move |url| tx.send(url.to_string()).unwrap(),
            Duration::from_millis(50),
            Duration::from_secs(10),
        )
        .await
    });
    let url = tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .expect("the link is opened");
    assert!(
        url.starts_with(&format!("https://{}/", r.a.rt.hostname)),
        "{url}"
    );
    let mut pk = Passkey::new();
    let id = pk.enrol(&App::new(&r.a.rt), &url).await;
    assert_eq!(enrol.await.unwrap().unwrap(), id);
    // The device's copy has it, as a rebuild would restore it.
    let state = r.a.store.lock().unwrap().account_state().unwrap().unwrap();
    assert_eq!(state["passkeys"].as_array().unwrap().len(), 1);
    assert_eq!(state["passkeys"][0]["id"], id);
    let list = r.call("passkey.list", json!({})).await.unwrap();
    assert_eq!(list["passkeys"][0]["id"], id);
    r.stop().await;
}

fn session(sid: &str, authorized_by: &str) -> OAuthSession {
    let now = T / SEC;
    OAuthSession {
        sid: sid.into(),
        client_id: "https://app.example.com/md.json".into(),
        jkt: "jkt".into(),
        granted_scope: "atproto".into(),
        expanded_scope: "atproto".into(),
        client_auth: None,
        refresh_hash: Some(tokens::refresh_token(sid).1),
        authorized_by: authorized_by.into(),
        created_at: now,
        refreshed_at: None,
        refresh_expires_at: now + 86_400,
        session_expires_at: now + 86_400,
    }
}

#[tokio::test]
async fn passkey_remove_lost_revokes_sessions() {
    let r = Running::start().await;
    let (mut lost, mut kept) = (Passkey::new(), Passkey::new());
    let lost_id = r.enrol(&mut lost).await;
    let kept_id = r.enrol(&mut kept).await;
    let store = &r.a.rt.state.oauth.store;
    assert!(store
        .create_session(&session("s-lost", &lost_id))
        .await
        .unwrap());
    assert!(store
        .create_session(&session("s-kept", &kept_id))
        .await
        .unwrap());
    let sids = || async {
        let mut v: Vec<String> = store
            .sessions_list()
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.sid)
            .collect();
        v.sort();
        v
    };
    assert_eq!(sids().await, ["s-kept", "s-lost"]);

    // The lost key's sessions go with it; the other key's stay.
    let v = r
        .call("passkey.remove", json!({"id": lost_id, "lost": true}))
        .await
        .unwrap();
    assert_eq!(v["revokedSessions"], 1);
    assert_eq!(sids().await, ["s-kept"]);
    let app = App::new(&r.a.rt);
    assert!(
        lost.sign_in(&app).await.is_err(),
        "the runtime no longer asks for the removed passkey"
    );
    assert_eq!(kept.sign_in(&app).await, Ok(200));
    // The device's copy no longer has it.
    let state = r.a.store.lock().unwrap().account_state().unwrap().unwrap();
    let ids: Vec<&str> = state["passkeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [kept_id.as_str()]);

    // Without --lost, a removal leaves the sessions it approved.
    let v = r
        .call("passkey.remove", json!({"id": kept_id, "lost": false}))
        .await
        .unwrap();
    assert_eq!(v["revokedSessions"], 0);
    assert_eq!(sids().await, ["s-kept"]);
    r.stop().await;
}

#[tokio::test]
async fn unknown_command_errors() {
    let r = Running::start().await;
    match r.call("frobnicate", json!({})).await {
        Err(IpcError::Daemon(e)) => assert!(e.contains("unknown command: frobnicate"), "{e}"),
        other => panic!("{other:?}"),
    }
    match r
        .call("write", json!({"action": "upsert", "collection": POST}))
        .await
    {
        Err(IpcError::Daemon(e)) => assert!(e.contains("action"), "{e}"),
        other => panic!("{other:?}"),
    }
    match r.call("resync", json!({})).await {
        Err(IpcError::Daemon(e)) => assert!(e.contains("accept_runtime"), "{e}"),
        other => panic!("{other:?}"),
    }
    // A line that is not a request is answered, and the connection stays usable.
    let stream = tokio::net::UnixStream::connect(&r.sock).await.unwrap();
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    write.write_all(b"not json\n").await.unwrap();
    let v: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(v["ok"], false);
    assert!(
        v["error"].as_str().unwrap().starts_with("bad request"),
        "{v}"
    );
    write.write_all(b"{\"cmd\":\"status\"}\n").await.unwrap();
    let v: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(v["ok"], true, "{v}");

    // MED-8: a request past the limit, with no newline, is refused before it ends: the
    // daemon does not buffer it whole waiting for one.
    let stream = tokio::net::UnixStream::connect(&r.sock).await.unwrap();
    let (read, mut write) = stream.into_split();
    let sender = tokio::spawn(async move {
        let _ = write.write_all(&vec![b'x'; 2 << 20]).await;
        write
    });
    let answer = tokio::time::timeout(Duration::from_secs(10), async {
        BufReader::new(read).lines().next_line().await
    })
    .await
    .expect("answered before the request ends")
    .unwrap()
    .unwrap();
    let v: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(v["error"], "request too long", "{v}");
    drop(sender.await.unwrap());
    r.stop().await;
}

/// F6: after a rebuild, the new holder is leased no earlier than the old runtime's
/// lease allows by the monotonic clock: a wall clock stepped forward right after the
/// rebuild grants nothing early.
#[tokio::test]
async fn wall_step_after_rebuild_grants_nothing_early() {
    let r = Running::start().await;
    let old_end = r.status().await["expires"].as_u64().unwrap() + DEFAULT_SKEW_MARGIN;
    r.a.rt.cut();
    let fresh = pdsswarm_runtime::testkit::spawn(
        r.a.dev.did_data(),
        r.a.dev.clock.clone(),
        pdsswarm_runtime::bucket::Bucket::memory(),
    )
    .await;
    r.call(
        "rebuild",
        json!({"runtime": fresh.url, "hostname": fresh.hostname}),
    )
    .await
    .unwrap();
    // The wall clock jumps past the old lease; monotonic time does not move.
    r.a.dev.clock.step_wall((old_end - T + HOUR) as i64);
    for _ in 0..3 {
        match r.daemon.lease_tick().await.unwrap() {
            Tick::Waiting { .. } => {}
            t => panic!("leased early: {t:?}"),
        }
    }
    let c = r.a.dev.client_with_clock(&fresh, r.a.dev.clock.clone());
    assert!(c.identity().await.unwrap().needs_lease);
    // Once the old lease has run out by both clocks, the new holder is leased. The
    // daemon's own 100 ms lease loop may renew before this tick does (then this one
    // finds it `Held`), so the check is on the runtime, not on which tick won.
    r.a.dev.clock.advance(old_end - T);
    let t = r.daemon.lease_tick().await.unwrap();
    assert!(matches!(t, Tick::Renewed { .. } | Tick::Held), "{t:?}");
    assert!(!c.identity().await.unwrap().needs_lease);
    r.stop().await;
}

/// HIGH-11: a rebuild returns only once the old follower has exited: a follower held
/// in a blob fetch is stopped there (the fetch dropped, never finished), before the
/// rebuild builds from the replica, and it does nothing after. Its exit takes a while
/// (blocking work as it stops), and the rebuild waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebuild_waits_for_the_old_follower_to_exit() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            std::thread::sleep(Duration::from_secs(2));
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let r = Running::start().await;
    r.until_status("the follower connects", |s| s["lag_micros"] == 0)
        .await;
    let entered = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    let passed = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let (e, d, p, g) = (
        entered.clone(),
        dropped.clone(),
        passed.clone(),
        gate.clone(),
    );
    r.daemon
        .driver()
        .await
        .replica()
        .set_before_fetch(Arc::new(move || {
            let (e, d, p, g) = (e.clone(), d.clone(), p.clone(), g.clone());
            Box::pin(async move {
                let _guard = Dropped(d);
                e.store(true, Ordering::SeqCst);
                g.acquire().await.unwrap().forget();
                p.store(true, Ordering::SeqCst);
            })
        }));
    // A commit: the follower applies it, then fetches its blobs, and is held there.
    r.a.dev.clock.advance(SEC);
    r.a.client.write(&[post("held")], None).await.unwrap();
    until("the follower is held in a blob fetch", || {
        entered.load(Ordering::SeqCst)
    })
    .await;
    r.a.rt.cut();
    let fresh = pdsswarm_runtime::testkit::spawn(
        r.a.dev.did_data(),
        r.a.dev.clock.clone(),
        pdsswarm_runtime::bucket::Bucket::memory(),
    )
    .await;
    let (sock, url, host) = (r.sock.clone(), fresh.url.clone(), fresh.hostname.clone());
    let rebuild = tokio::spawn(async move {
        ipc::call(&sock, "rebuild", json!({"runtime": url, "hostname": host})).await
    });
    tokio::time::timeout(Duration::from_secs(10), rebuild)
        .await
        .expect("the rebuild finishes")
        .unwrap()
        .unwrap();
    assert!(
        dropped.load(Ordering::SeqCst),
        "rebuilt with the old follower still in its fetch"
    );
    // Let go now, the old follower's fetch does not go on: it was stopped.
    gate.add_permits(1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!passed.load(Ordering::SeqCst), "the old follower ran on");
    r.stop().await;
}

/// A2-R1: a follower stuck in the firehose handshake (the runtime accepts and never
/// upgrades) does not hold a rebuild, nor every other command behind it: the pause
/// stops it at once.
#[tokio::test]
async fn rebuild_is_not_held_by_a_follower_stuck_in_the_handshake() {
    let fake = Fake::start(&[]).await;
    let firehose = "/xrpc/com.atproto.sync.subscribeRepos";
    fake.set(
        firehose,
        Reply::Slow(Duration::from_secs(120), Box::new(Reply::Drop)),
    );
    let url = fake.url.clone();
    let r = Running::start_with(|cfg, a| {
        fake.set("*", Reply::Forward(a.rt.url.clone()));
        cfg.runtime = url;
    })
    .await;
    until("the follower is in the handshake", || {
        fake.calls(firehose) >= 1
    })
    .await;
    let fresh = pdsswarm_runtime::testkit::spawn(
        r.a.dev.did_data(),
        r.a.dev.clock.clone(),
        pdsswarm_runtime::bucket::Bucket::memory(),
    )
    .await;
    let (sock, url, host) = (r.sock.clone(), fresh.url.clone(), fresh.hostname.clone());
    let rebuild = tokio::spawn(async move {
        ipc::call(&sock, "rebuild", json!({"runtime": url, "hostname": host})).await
    });
    let status = tokio::time::timeout(Duration::from_secs(5), r.call("status", json!({}))).await;
    assert!(status.is_ok(), "status held behind the rebuild");
    tokio::time::timeout(Duration::from_secs(10), rebuild)
        .await
        .expect("the rebuild is not held by the stuck follower")
        .unwrap()
        .unwrap();
    r.stop().await;
}

/// `--runtime` and `rebuild`'s runtime must be https; loopback is allowed for tests.
#[tokio::test]
async fn runtime_url_must_be_https_except_loopback() {
    for ok in [
        "https://pds.example.com",
        "http://127.0.0.1:8080",
        "http://localhost:3000",
        "http://[::1]:1",
    ] {
        daemon::check_runtime_url(ok).unwrap();
    }
    for bad in [
        "http://pds.example.com",
        "ftp://x",
        "pds.example.com",
        "http://127.0.0.1.evil.com",
    ] {
        assert!(daemon::check_runtime_url(bad).is_err(), "{bad}");
    }
    let r = Running::start().await;
    match r
        .call(
            "rebuild",
            json!({"runtime": "http://pds.example.com", "hostname": "pds.example.com"}),
        )
        .await
    {
        Err(IpcError::Daemon(e)) => assert!(e.contains("https"), "{e}"),
        other => panic!("{other:?}"),
    }
    r.stop().await;
}

/// The DID's keys come from the store's identity state, which the daemon seeds from
/// `config.toml` once; after that `config.toml`'s keys are not read.
#[tokio::test]
async fn did_keys_come_from_the_store() {
    use pdsswarm_device::store::IdentityState;
    // Seeded from the config on first open.
    let r = Running::start().await;
    let info = did_info(&r.a.dev);
    let id = r.a.store.lock().unwrap().identity_state().unwrap().unwrap();
    assert_eq!(id.did, info.did);
    assert_eq!(id.rotation_keys, info.rotation_keys);
    assert_eq!(id.atproto_key, info.atproto_key);
    assert_eq!(id.recovery_key, None);
    r.stop().await;

    // Stale keys in config.toml: the store's are used, so a rebuild still passes
    // `attach`'s vault check.
    let stale = pdsswarm_core::crypto::SigningKey::from_bytes(
        pdsswarm_core::crypto::KeyAlg::P256,
        &[3u8; 32],
    )
    .unwrap()
    .public()
    .to_did_key();
    let r = Running::start_with(|cfg, a| {
        let id = IdentityState {
            did: cfg.did.clone(),
            rotation_keys: cfg.rotation_keys.clone(),
            atproto_key: cfg.atproto_key.clone(),
            handle: None,
            recovery_key: None,
        };
        a.store
            .lock()
            .unwrap()
            .transaction(|tx| tx.set_identity_state(&id))
            .unwrap();
        cfg.rotation_keys = vec![stale.clone()];
        cfg.atproto_key = stale.clone();
    })
    .await;
    r.a.rt.cut();
    let fresh = pdsswarm_runtime::testkit::spawn(
        r.a.dev.did_data(),
        r.a.dev.clock.clone(),
        pdsswarm_runtime::bucket::Bucket::memory(),
    )
    .await;
    r.call(
        "rebuild",
        json!({"runtime": fresh.url, "hostname": fresh.hostname}),
    )
    .await
    .unwrap();
    r.stop().await;
}

/// A store that holds another DID than config.toml is refused.
#[tokio::test]
async fn store_for_another_did_refused() {
    use pdsswarm_device::store::IdentityState;
    let a = Attached::ungranted().await;
    let info = did_info(&a.dev);
    let id = IdentityState {
        did: "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz".into(),
        rotation_keys: info.rotation_keys.clone(),
        atproto_key: info.atproto_key.clone(),
        handle: None,
        recovery_key: None,
    };
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_identity_state(&id))
        .unwrap();
    let vault = Arc::new(
        Vault::open(
            &a.dev.dir.path().join("vault"),
            a.dev.secrets.clone(),
            a.dev.hw.clone(),
        )
        .unwrap(),
    );
    let cfg = Config {
        did: info.did,
        rotation_keys: info.rotation_keys,
        atproto_key: info.atproto_key,
        runtime: a.rt.url.clone(),
        hostname: a.rt.hostname.clone(),
        device_id: DEVICE_ID.into(),
        always_on: false,
        plc: None,
        provider: None,
    };
    let err = Daemon::new(
        vault,
        a.store.clone(),
        a.dev.clock.clone(),
        &a.dev.dir.path().join("state"),
        cfg,
        Intervals::default(),
    )
    .err()
    .expect("refused");
    assert!(err.to_string().contains("zzzz"), "{err}");
}

/// HIGH-9: one process per vault. The lock names its holder to a second opener, and
/// goes with it.
#[test]
fn vault_lock_refuses_a_second_holder() {
    use pdsswarm_device::lock::{LockError, VaultLock};
    let dir = tempfile::tempdir().unwrap();
    let first = VaultLock::acquire(dir.path(), "attach").unwrap();
    match VaultLock::acquire(dir.path(), "create") {
        Err(e @ LockError::Held { .. }) => {
            let msg = e.to_string();
            assert!(msg.contains("`attach`"), "{msg}");
            assert!(msg.contains(&std::process::id().to_string()), "{msg}");
        }
        other => panic!("{other:?}"),
    }
    drop(first);
    let daemon = VaultLock::acquire(dir.path(), "daemon").unwrap();
    match VaultLock::acquire(dir.path(), "join") {
        Err(e @ LockError::HeldByDaemon { .. }) => {
            assert!(e.to_string().contains("through it"), "{e}")
        }
        other => panic!("{other:?}"),
    }
    drop(daemon);
    VaultLock::acquire(dir.path(), "join").unwrap();
}

/// Choice A (B2): a saved runtime image older than the device needs leaves the daemon
/// running, and every provider command names the remedy instead of claiming no
/// providers are configured.
#[tokio::test]
async fn an_old_saved_image_names_the_rebuild_on_provider_commands() {
    use pdsswarm_device::ipc::Handler;
    use pdsswarm_device::provision::{self, image};
    use pdsswarm_device::vault::SecretStore;
    let dev = Dev::new(clock());
    let dir = dev.dir.path().join("vault");
    let info = did_info(&dev);
    Config {
        did: info.did,
        rotation_keys: info.rotation_keys,
        atproto_key: info.atproto_key,
        runtime: "http://127.0.0.1:9".into(),
        hostname: "pds.example.com".into(),
        device_id: DEVICE_ID.into(),
        always_on: false,
        plc: None,
        provider: Some(provision::ProviderConfig {
            fly_org: "personal".into(),
            region: None,
            zone: "example.com".into(),
            relays: None,
            auto_failover_after_secs: 0,
            drill_every_days: 0,
        }),
    }
    .save(&dir)
    .unwrap();
    let list = dev.device_list_at(1);
    pdsswarm_device::store::Store::open(&dir)
        .unwrap()
        .transaction(|tx| tx.set_device_list(&list))
        .unwrap();
    for account in [
        provision::FLY_ACCOUNT,
        provision::TIGRIS_ID_ACCOUNT,
        provision::TIGRIS_SECRET_ACCOUNT,
        provision::CLOUDFLARE_ACCOUNT,
    ] {
        dev.secrets.put(account, b"token").unwrap();
    }
    // A 0.3.0 image saved by an older device, where the daemon looks for it.
    let src = dev.dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("bin"), b"\x7fELF not really").unwrap();
    std::fs::write(src.join("ca.pem"), b"-----BEGIN CERTIFICATE-----\n").unwrap();
    image::pack(
        &src.join("bin"),
        &src.join("ca.pem"),
        Some("0.3.0"),
        &image::StoredImage::installed_dir(provision::images_dir(&dir)),
    )
    .unwrap();
    let d = Daemon::open(&dir, dev.secrets.clone(), dev.hw.clone(), dev.clock.clone())
        .expect("the daemon starts");
    for cmd in ["provision", "failover", "drill"] {
        let e = d.handle(cmd.into(), json!({})).await.unwrap_err();
        assert!(e.contains("pdsswarm image build"), "{cmd}: {e}");
        assert!(!e.contains("no providers are configured"), "{cmd}: {e}");
    }
}

/// HIGH-9: a second daemon on the same vault (another `--socket`) is refused before it
/// builds a lease driver, and so is a command that opens the vault itself; once the
/// first daemon is gone, the vault opens again.
#[tokio::test]
async fn second_daemon_open_on_the_same_vault_fails() {
    use pdsswarm_device::lock::VaultLock;
    let dev = Dev::new(clock());
    let dir = dev.dir.path().join("vault");
    let info = did_info(&dev);
    Config {
        did: info.did,
        rotation_keys: info.rotation_keys,
        atproto_key: info.atproto_key,
        runtime: "http://127.0.0.1:9".into(),
        hostname: "pds.example.com".into(),
        device_id: DEVICE_ID.into(),
        always_on: false,
        plc: None,
        provider: None,
    }
    .save(&dir)
    .unwrap();
    // An attached device's store: the lease driver needs the list.
    let list = dev.device_list_at(1);
    pdsswarm_device::store::Store::open(&dir)
        .unwrap()
        .transaction(|tx| tx.set_device_list(&list))
        .unwrap();
    let open = || Daemon::open(&dir, dev.secrets.clone(), dev.hw.clone(), dev.clock.clone());
    let first = open().unwrap();
    let e = open().err().expect("a second daemon is refused");
    assert!(e.to_string().contains("daemon"), "{e}");
    let e = VaultLock::acquire(&dir, "create").unwrap_err();
    assert!(e.to_string().contains("daemon"), "{e}");
    drop(first);
    open().unwrap();
}

/// B2 (2026-12-28): a saved runtime older than the device needs is reported, not
/// refused: the daemon still leases it, and status names the version and the minimum.
#[tokio::test]
async fn a_saved_runtime_older_than_the_minimum_warns_and_runs() {
    use pdsswarm_device::provision::image::MIN_RUNTIME_VERSION;
    let r = Running::start().await;
    r.a.rt.report_version(Some("0.2.0"));
    r.daemon.check_saved_runtime().await;
    let w = r.status().await["warnings"].clone();
    let w = w.as_array().unwrap();
    assert_eq!(w.len(), 1, "{w:?}");
    let m = w[0].as_str().unwrap();
    assert!(
        m.contains("0.2.0") && m.contains(MIN_RUNTIME_VERSION),
        "{m}"
    );
    assert!(m.contains("pdsswarm failover"), "{m}");
    let t = r.daemon.lease_tick().await.unwrap();
    assert!(matches!(t, Tick::Renewed { .. } | Tick::Held), "{t:?}");
    r.stop().await;
}

#[tokio::test]
async fn a_current_runtime_gives_no_warnings() {
    let r = Running::start().await;
    r.daemon.check_saved_runtime().await;
    assert_eq!(r.status().await["warnings"], json!([]));
    r.stop().await;
}

/// Decision 7 (2026-12-28): a runtime booted on a shorter lease than the configured
/// one caps the leases, and status says so and names the remedy.
#[tokio::test]
async fn a_capped_lease_is_a_status_warning() {
    use pdsswarm_core::lease::LeaseConfig;
    let r = Running::start().await;
    r.a.rt.cut();
    let short = pdsswarm_runtime::testkit::spawn_with_lease(
        r.a.dev.did_data(),
        r.a.dev.clock.clone(),
        pdsswarm_runtime::bucket::Bucket::memory(),
        LeaseConfig::with_renewer(),
    )
    .await;
    r.call(
        "rebuild",
        json!({"runtime": short.url, "hostname": short.hostname}),
    )
    .await
    .unwrap();
    r.a.dev
        .clock
        .advance(2 * LeaseConfig::default().length_micros);
    let s = r
        .until_status("the capped lease shows", |s| {
            s["warnings"].as_array().is_some_and(|w| !w.is_empty())
        })
        .await;
    let m = s["warnings"][0].as_str().unwrap().to_string();
    assert!(m.contains("15 min 30 s"), "{m}");
    assert!(m.contains("24 h"), "{m}");
    assert!(m.contains("pdsswarm failover"), "{m}");
    r.stop().await;
}

/// B2-P5: a rebuild onto a current runtime clears the warning about the old one.
#[tokio::test]
async fn a_rebuild_onto_a_current_runtime_clears_the_version_warning() {
    let r = Running::start().await;
    r.a.rt.report_version(Some("0.2.0"));
    r.daemon.check_saved_runtime().await;
    assert_eq!(r.status().await["warnings"].as_array().unwrap().len(), 1);
    r.a.rt.cut();
    let fresh = pdsswarm_runtime::testkit::spawn(
        r.a.dev.did_data(),
        r.a.dev.clock.clone(),
        pdsswarm_runtime::bucket::Bucket::memory(),
    )
    .await;
    r.call(
        "rebuild",
        json!({"runtime": fresh.url, "hostname": fresh.hostname}),
    )
    .await
    .unwrap();
    assert_eq!(r.status().await["warnings"], json!([]));
    r.stop().await;
}

/// B2-R2: a version check whose runtime a rebuild replaced while it was asking is not
/// a warning about the new runtime, though nothing is gone.
#[tokio::test]
async fn a_version_check_overtaken_by_a_rebuild_leaves_no_warning() {
    let r = Running::start().await;
    r.a.rt.report_version(Some("0.2.0"));
    let (arrived, release) = r.a.rt.hold_health();
    let d = r.daemon.clone();
    let check = tokio::spawn(async move { d.check_saved_runtime().await });
    arrived.await.unwrap();
    let fresh = pdsswarm_runtime::testkit::spawn(
        r.a.dev.did_data(),
        r.a.dev.clock.clone(),
        pdsswarm_runtime::bucket::Bucket::memory(),
    )
    .await;
    r.call(
        "rebuild",
        json!({"runtime": fresh.url, "hostname": fresh.hostname}),
    )
    .await
    .unwrap();
    release.send(()).unwrap();
    check.await.unwrap();
    assert_eq!(r.status().await["warnings"], json!([]));
    r.stop().await;
}

/// Decision 7 (2026-12-28): a runtime whose longest lease (its length plus the skew
/// margin) is exactly the configured length caps nothing, so status shows no warning.
#[tokio::test]
async fn a_lease_capped_at_exactly_the_configured_length_is_no_warning() {
    use pdsswarm_core::lease::LeaseConfig;
    let r = Running::start().await;
    r.a.rt.cut();
    let want = LeaseConfig::default();
    let exact = pdsswarm_runtime::testkit::spawn_with_lease(
        r.a.dev.did_data(),
        r.a.dev.clock.clone(),
        pdsswarm_runtime::bucket::Bucket::memory(),
        LeaseConfig {
            length_micros: want.length_micros - want.skew_margin_micros,
            ..want
        },
    )
    .await;
    r.call(
        "rebuild",
        json!({"runtime": exact.url, "hostname": exact.hostname}),
    )
    .await
    .unwrap();
    // A tick asks the new runtime its identity, and so its longest lease.
    let t = r.daemon.lease_tick().await.unwrap();
    assert!(
        matches!(t, Tick::Renewed { .. } | Tick::Held | Tick::Waiting { .. }),
        "{t:?}"
    );
    assert_eq!(r.status().await["warnings"], json!([]));
    r.stop().await;
}

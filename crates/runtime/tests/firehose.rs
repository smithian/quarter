mod support;

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use object_store::{path::Path, ObjectStoreExt};
use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::car::read_car;
use pdsswarm_core::clock::FakeClock;
use pdsswarm_core::dagcbor::{atjson_to_ipld, from_dag_cbor, ipld_to_atjson, to_dag_cbor};
use pdsswarm_core::mst::Mst;
use pdsswarm_core::repo::{verify_commit, Repo, WriteOp};
use pdsswarm_core::sync::{verify_and_apply, CommitEvent};
use pdsswarm_core::Ipld;
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::firehose::decode_frame;
use pdsswarm_runtime::writer::{CommitOutcome, Write};
use reqwest::StatusCode;
use serde_json::{json, Value};
use support::*;
use tokio_tungstenite::tungstenite::Message;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

const POST: &str = "app.bsky.feed.post";

struct World {
    clock: Arc<FakeClock>,
    device: TestDevice,
    bucket: Bucket,
    rt: TestRuntime,
}

async fn world() -> World {
    world_on(Bucket::memory()).await
}

async fn world_on(bucket: Bucket) -> World {
    world_with(bucket, Opts::default()).await
}

async fn world_with(bucket: Bucket, opts: Opts) -> World {
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let rt = spawn_runtime_with(bucket.clone(), clock.clone(), resolver_for(&device), opts).await;
    rt.ready(&mut device).await;
    World {
        clock,
        device,
        bucket,
        rt,
    }
}

impl World {
    async fn commit(&self, rkey: &str) -> CommitOutcome {
        let rec = json!({"$type": POST, "text": rkey, "createdAt": "2026-12-14T00:00:00.000Z"});
        self.rt
            .state
            .writer
            .apply(
                vec![Write::new(WriteOp::Create {
                    collection: POST.into(),
                    rkey: rkey.into(),
                    record: atjson_to_ipld(&rec).unwrap(),
                })],
                None,
            )
            .await
            .unwrap()
    }

    async fn ws(&self, cursor: Option<u64>) -> Ws {
        let q = cursor.map(|c| format!("?cursor={c}")).unwrap_or_default();
        let url = format!(
            "{}/xrpc/com.atproto.sync.subscribeRepos{q}",
            self.rt.url.replace("http://", "ws://")
        );
        tokio_tungstenite::connect_async(url).await.unwrap().0
    }
}

/// The next frame as (header JSON, body IPLD), or `None` once the socket closes.
async fn next(ws: &mut Ws) -> Option<(Value, Ipld)> {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("frame within 5 s");
        match msg {
            None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return None,
            Some(Ok(Message::Binary(b))) => {
                let (h, body) = decode_frame(&b).unwrap();
                return Some((ipld_to_atjson(&h).unwrap(), body));
            }
            Some(Ok(_)) => continue,
        }
    }
}

fn json_of(b: &Ipld) -> Value {
    ipld_to_atjson(b).unwrap()
}

fn seq_of(b: &Ipld) -> u64 {
    json_of(b)["seq"].as_u64().unwrap()
}

#[tokio::test]
async fn live_commit_frame_shape() {
    let w = world().await;
    let before = w.rt.state.writer.read().clone();
    let mut ws = w.ws(None).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let out = w.commit("a").await;
    let (h, body) = next(&mut ws).await.unwrap();
    assert_eq!(h, json!({"op": 1, "t": "#commit"}));
    let v = json_of(&body);
    assert_eq!(v["seq"], out.seq);
    assert_eq!(v["rebase"], false);
    assert_eq!(v["tooBig"], false);
    assert_eq!(v["repo"], DID);
    assert_eq!(v["commit"], json!({"$link": out.commit.to_string()}));
    assert_eq!(v["rev"], out.rev.to_string());
    let prev = before.repo.as_ref().unwrap();
    assert_eq!(v["since"], prev.commit.rev.to_string());
    assert_eq!(
        v["prevData"],
        json!({"$link": prev.commit.data.to_string()})
    );
    assert_eq!(v["blobs"], json!([]));
    assert!(v["time"].as_str().unwrap().ends_with('Z'));
    assert_eq!(v["ops"][0]["action"], "create");
    assert_eq!(v["ops"][0]["path"], format!("{POST}/a"));
    assert!(v["ops"][0].get("prev").is_none(), "creates carry no prev");
    // The blocks verify against the state before the commit.
    let ev: CommitEvent = from_dag_cbor(&to_dag_cbor(&body).unwrap()).unwrap();
    let mut store = before.store.clone();
    let repo = verify_and_apply(
        &mut store,
        prev,
        &ev,
        &w.device.keys.repo.public(),
        &*w.clock,
    )
    .unwrap();
    assert_eq!(repo.head, out.commit);
}

#[tokio::test]
async fn cursor_replay_then_live_no_gap_no_dup() {
    let w = Arc::new(world().await);
    let mut seqs = Vec::new();
    for i in 0..5 {
        seqs.push(w.commit(&format!("c{i}")).await.seq);
    }
    let racer = {
        let w = w.clone();
        tokio::spawn(async move {
            let mut s = Vec::new();
            for i in 5..8 {
                s.push(w.commit(&format!("c{i}")).await.seq);
                tokio::task::yield_now().await;
            }
            s
        })
    };
    let mut ws = w.ws(Some(seqs[1])).await;
    seqs.extend(racer.await.unwrap());
    let mut got = Vec::new();
    while got.len() < 6 {
        let (h, body) = next(&mut ws).await.unwrap();
        assert_eq!(h["t"], "#commit");
        got.push(seq_of(&body));
    }
    assert_eq!(got, seqs[2..].to_vec());
    // Nothing more arrives.
    let extra = tokio::time::timeout(Duration::from_millis(200), ws.next()).await;
    assert!(extra.is_err(), "no duplicate after the replay");
    // cursor=0 replays everything from the oldest, without the internal hydrate entry
    // and without an OutdatedCursor.
    let mut ws = w.ws(Some(0)).await;
    let mut all = Vec::new();
    while all.len() < 8 {
        let (h, body) = next(&mut ws).await.unwrap();
        assert_eq!(h["t"], "#commit");
        all.push(seq_of(&body));
    }
    assert_eq!(all, seqs);
}

#[tokio::test]
async fn backfill_sends_the_first_frame_after_one_batch() {
    // HIGH-4: a replay from cursor 0 streams the log in bounded batches rather than
    // reading it all before the first frame.
    use pdsswarm_runtime::firehose::BACKFILL_BATCH;
    let store = FlakyStore::new();
    let w = world_on(Bucket::new(store.clone())).await;
    let total = 3 * BACKFILL_BATCH + 5;
    let mut seqs = Vec::new();
    for i in 0..total {
        seqs.push(w.commit(&format!("c{i}")).await.seq);
    }
    // Enough log reads for one batch and a few probes, no more.
    let gate = store.gate_log_reads(BACKFILL_BATCH + 4);
    let mut ws = w.ws(Some(0)).await;
    let (h, body) = next(&mut ws).await.expect("frame 1 before the gate opens");
    assert_eq!(h["t"], "#commit");
    assert_eq!(seq_of(&body), seqs[0]);
    gate.add_permits(10 * total);
    let mut got = vec![seqs[0]];
    while got.len() < total {
        got.push(seq_of(&next(&mut ws).await.unwrap().1));
    }
    assert_eq!(got, seqs);
    // A cursor partway in replays from just after it, still in order.
    let mut ws = w.ws(Some(seqs[total - 3])).await;
    let mut tail = Vec::new();
    while tail.len() < 2 {
        tail.push(seq_of(&next(&mut ws).await.unwrap().1));
    }
    assert_eq!(tail, seqs[total - 2..].to_vec());
}

#[tokio::test]
async fn subscribers_past_the_cap_are_refused() {
    use pdsswarm_runtime::config::MAX_FIREHOSE_SUBSCRIBERS;
    let w = world().await;
    // Every permit but one is taken.
    let held =
        w.rt.state
            .firehose_subscribers
            .clone()
            .try_acquire_many_owned((MAX_FIREHOSE_SUBSCRIBERS - 1) as u32)
            .unwrap();
    let ws = w.ws(None).await;
    let url = format!(
        "{}/xrpc/com.atproto.sync.subscribeRepos",
        w.rt.url.replace("http://", "ws://")
    );
    match tokio_tungstenite::connect_async(url.as_str()).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE)
        }
        other => panic!("expected a 503, got {:?}", other.map(|_| ())),
    }
    // A closed subscriber frees its permit.
    drop(ws);
    let mut freed = false;
    for _ in 0..50 {
        if w.rt.state.firehose_subscribers.available_permits() == 1 {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(freed, "the permit comes back");
    assert!(tokio_tungstenite::connect_async(url.as_str()).await.is_ok());
    drop(held);
}

/// A subscription from `ip` (through the trusted proxy header): the socket, or the
/// refusal's status.
async fn ws_from(w: &World, ip: &str) -> Result<Ws, StatusCode> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let url = format!(
        "{}/xrpc/com.atproto.sync.subscribeRepos",
        w.rt.url.replace("http://", "ws://")
    );
    let mut req = url.into_client_request().unwrap();
    req.headers_mut()
        .insert("x-forwarded-for", ip.parse().unwrap());
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            Err(StatusCode::from_u16(resp.status().as_u16()).unwrap())
        }
        Err(e) => panic!("{e}"),
    }
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..250 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{what}");
}

#[tokio::test]
async fn one_address_cannot_take_every_firehose_slot() {
    // A1-R1: idle sockets from one client address stop at the per-address cap, well
    // short of the global one; another address still subscribes.
    use pdsswarm_runtime::config::{MAX_FIREHOSE_SUBSCRIBERS, MAX_FIREHOSE_SUBSCRIBERS_PER_IP};
    const { assert!(MAX_FIREHOSE_SUBSCRIBERS_PER_IP * 4 <= MAX_FIREHOSE_SUBSCRIBERS) };
    let opts = Opts {
        vars: vec![("PDSSWARM_CLIENT_IP_HEADER", "X-Forwarded-For".into())],
        ..Opts::default()
    };
    let w = world_with(Bucket::memory(), opts).await;
    let mut held = Vec::new();
    for _ in 0..MAX_FIREHOSE_SUBSCRIBERS_PER_IP {
        held.push(ws_from(&w, "203.0.113.10").await.expect("within the cap"));
    }
    assert_eq!(
        ws_from(&w, "203.0.113.10").await.err(),
        Some(StatusCode::TOO_MANY_REQUESTS)
    );
    let other = ws_from(&w, "198.51.100.20").await.expect("another address");
    // IPv6 addresses count by /64, the block one host is routinely given.
    let mut v6 = Vec::new();
    for i in 0..MAX_FIREHOSE_SUBSCRIBERS_PER_IP {
        v6.push(
            ws_from(&w, &format!("2001:db8:0:1::{:x}", i + 1))
                .await
                .expect("within the cap"),
        );
    }
    assert_eq!(
        ws_from(&w, "2001:db8:0:1::ff").await.err(),
        Some(StatusCode::TOO_MANY_REQUESTS)
    );
    let v6_other = ws_from(&w, "2001:db8:0:2::1").await.expect("another /64");
    // A closed socket gives its address's slot back.
    drop(held.pop());
    let mut again = None;
    for _ in 0..250 {
        if let Ok(ws) = ws_from(&w, "203.0.113.10").await {
            again = Some(ws);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(again.is_some(), "the slot comes back");
    drop((held, other, v6, v6_other));
}

#[test]
fn address_slots_count_back_to_zero() {
    // A1-R1: a dropped slot gives back exactly one, every time, so an address refills
    // to the cap and no further, again and again.
    use pdsswarm_runtime::config::MAX_FIREHOSE_SUBSCRIBERS_PER_IP as CAP;
    use pdsswarm_runtime::firehose::SubscriberSlots;
    let slots = Arc::new(SubscriberSlots::default());
    let ip: std::net::IpAddr = "203.0.113.10".parse().unwrap();
    for _ in 0..3 {
        let mut held: Vec<_> = (0..CAP)
            .map(|_| slots.take(ip).expect("within the cap"))
            .collect();
        assert!(slots.take(ip).is_none(), "at the cap");
        // One back: one more, and no more.
        held.pop();
        held.push(slots.take(ip).expect("the slot came back"));
        assert!(slots.take(ip).is_none(), "one back is one more");
        drop(held);
    }
    // IPv6 counts by /64; a mapped IPv4 address as itself.
    let mut v6: Vec<_> = (1..=CAP)
        .map(|i| {
            slots
                .take(format!("2001:db8:0:1::{i:x}").parse().unwrap())
                .unwrap()
        })
        .collect();
    assert!(slots
        .take("2001:db8:0:1:ffff::1".parse().unwrap())
        .is_none());
    v6.push(slots.take("2001:db8:0:2::1".parse().unwrap()).unwrap());
    let v4: Vec<_> = (0..CAP).map(|_| slots.take(ip).unwrap()).collect();
    assert!(slots.take("::ffff:203.0.113.10".parse().unwrap()).is_none());
    drop((v6, v4));
}

#[tokio::test]
async fn a_stalled_subscriber_gives_its_slot_back() {
    // A1-R1: a socket that stops reading (so answers no ping) is closed after two ping
    // intervals; one that reads stays subscribed.
    use pdsswarm_runtime::config::MAX_FIREHOSE_SUBSCRIBERS;
    let opts = Opts {
        vars: vec![("PDSSWARM_FIREHOSE_PING_SECS", "1".into())],
        ..Opts::default()
    };
    let w = world_with(Bucket::memory(), opts).await;
    let permits = || w.rt.state.firehose_subscribers.available_permits();
    let mut reading = w.ws(None).await;
    let stalled = w.ws(None).await;
    until("both subscribed", || {
        permits() == MAX_FIREHOSE_SUBSCRIBERS - 2
    })
    .await;
    // The reader sees pings, and its client answers them, for longer than the stall
    // limit.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3500);
    let mut pings = 0;
    while let Ok(m) = tokio::time::timeout_at(deadline, reading.next()).await {
        assert!(matches!(m, Some(Ok(Message::Ping(_)))), "{m:?}");
        pings += 1;
    }
    assert!(pings >= 2, "{pings} pings");
    until("the stalled socket is closed", || {
        permits() == MAX_FIREHOSE_SUBSCRIBERS - 1
    })
    .await;
    let c = w.commit("still-live").await;
    let (_, body) = next(&mut reading)
        .await
        .expect("the reader is still subscribed");
    assert_eq!(seq_of(&body), c.seq);
    drop(stalled);
}

#[tokio::test]
async fn future_cursor_errors() {
    let w = world().await;
    let out = w.commit("a").await;
    let mut ws = w.ws(Some(out.seq + 1_000_000)).await;
    let (h, body) = next(&mut ws).await.unwrap();
    assert_eq!(h, json!({"op": -1}));
    assert_eq!(json_of(&body)["error"], "FutureCursor");
    assert!(next(&mut ws).await.is_none(), "then the socket closes");
    // The current seq itself is not in the future: nothing to replay, then live.
    let mut ws = w.ws(Some(out.seq)).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let b = w.commit("b").await;
    let (_, body) = next(&mut ws).await.unwrap();
    assert_eq!(seq_of(&body), b.seq);
}

#[tokio::test]
async fn a_long_backfill_hands_over_to_live_without_consumer_too_slow() {
    // A1-R4: more entries than the live channel holds arrive while the backfill is
    // paused. The backfill delivers them all; the subscriber stays connected for the
    // next one, with no gap and no duplicate.
    let store = FlakyStore::new();
    let w = world_on(Bucket::new(store.clone())).await;
    let mut seqs = vec![w.commit("c0").await.seq];
    let gate = store.gate_log_reads(0);
    let mut ws = w.ws(Some(0)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    for i in 1..=1025 {
        seqs.push(w.commit(&format!("c{i}")).await.seq);
    }
    gate.add_permits(1 << 20);
    let mut got = Vec::new();
    while got.len() < seqs.len() {
        let (h, body) = next(&mut ws).await.expect("backfill frame");
        assert_eq!(h["t"], "#commit", "{}", json_of(&body));
        got.push(seq_of(&body));
    }
    assert_eq!(got, seqs);
    let after = w.commit("after").await.seq;
    let (h, body) = next(&mut ws).await.expect("still connected");
    assert_eq!(h["t"], "#commit", "{}", json_of(&body));
    assert_eq!(seq_of(&body), after);
}

#[tokio::test]
async fn the_hand_over_sends_a_new_live_entry_once_and_stays_live() {
    // The backfill stops at `end`; before its re-probe of the oldest entry returns, the
    // next entry is written at exactly `end` and everything older is pruned. The log's
    // oldest entry is then `end` itself: that is no pruning past the backfill, so no
    // OutdatedCursor, and the entry (first in `live`, new) is sent, once, then the
    // subscriber stays live.
    let store = FlakyStore::new();
    let w = world_on(Bucket::new(store.clone())).await;
    let mut seqs = Vec::new();
    for i in 0..4 {
        seqs.push(w.commit(&format!("c{i}")).await.seq);
    }
    let delete = |n: u64| {
        let b = w.bucket.clone();
        async move {
            b.store()
                .delete(&Path::from(format!("log/{n:020}")))
                .await
                .unwrap()
        }
    };
    // Only the last commit (n = 5) is retained; the subscriber has seen it.
    for n in 1..=4 {
        delete(n).await;
    }
    // The start's listing passes; the re-probe's waits.
    let lists = store.gate_log_lists(1);
    let mut ws = w.ws(Some(seqs[3])).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let c4 = w.commit("c4").await.seq;
    delete(5).await;
    lists.add_permits(1000);
    let (h, body) = next(&mut ws).await.expect("the new entry");
    assert_eq!(h["t"], "#commit", "{}", json_of(&body));
    assert_eq!(seq_of(&body), c4);
    let c5 = w.commit("c5").await.seq;
    let (h, body) = next(&mut ws).await.expect("still live");
    assert_eq!(h["t"], "#commit", "{}", json_of(&body));
    assert_eq!(seq_of(&body), c5);
}

#[tokio::test]
async fn the_hand_over_drops_a_live_entry_the_backfill_sent() {
    // One entry written while the backfill waits is both backfilled and first in
    // `live` (seq == last): it is sent once, and the next entry follows it.
    let store = FlakyStore::new();
    let w = world_on(Bucket::new(store.clone())).await;
    let c0 = w.commit("c0").await.seq;
    let gate = store.gate_log_reads(0);
    let mut ws = w.ws(Some(0)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let c1 = w.commit("c1").await.seq;
    gate.add_permits(1 << 20);
    let mut got = Vec::new();
    while got.len() < 2 {
        got.push(seq_of(&next(&mut ws).await.unwrap().1));
    }
    assert_eq!(got, vec![c0, c1]);
    let c2 = w.commit("c2").await.seq;
    assert_eq!(
        seq_of(&next(&mut ws).await.unwrap().1),
        c2,
        "no duplicate of c1"
    );
}

#[tokio::test]
async fn pruning_before_a_cursor_zero_backfill_sends_is_no_outdated_cursor() {
    // A1-R7: cursor = 0 asks for the oldest retained entry on; pruned before any frame
    // went out, it just starts from the new oldest (design review N2).
    let store = FlakyStore::new();
    let w = world_on(Bucket::new(store.clone())).await;
    let mut seqs = Vec::new();
    for i in 0..4 {
        seqs.push(w.commit(&format!("c{i}")).await.seq);
    }
    let delete = |n: u64| {
        let b = w.bucket.clone();
        async move {
            b.store()
                .delete(&Path::from(format!("log/{n:020}")))
                .await
                .unwrap()
        }
    };
    delete(1).await;
    let gate = store.gate_log_reads(0);
    let mut ws = w.ws(Some(0)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    delete(2).await;
    gate.add_permits(1000);
    let mut got = Vec::new();
    while got.len() < 3 {
        let (h, body) = next(&mut ws).await.expect("a frame");
        assert_eq!(h["t"], "#commit", "{}", json_of(&body));
        got.push(seq_of(&body));
    }
    assert_eq!(got, seqs[1..].to_vec());
}

#[tokio::test]
async fn pruning_during_the_backfill_start_is_an_outdated_cursor() {
    // A1-R5: retention deletes the oldest entry between the probe for it and the read
    // of it. The backfill must not end there and drop the rest.
    let store = FlakyStore::new();
    let w = world_on(Bucket::new(store.clone())).await;
    let mut seqs = Vec::new();
    for i in 0..4 {
        seqs.push(w.commit(&format!("c{i}")).await.seq);
    }
    let delete = |n: u64| {
        let b = w.bucket.clone();
        async move {
            b.store()
                .delete(&Path::from(format!("log/{n:020}")))
                .await
                .unwrap()
        }
    };
    // The hydrate entry is gone; the first commit (n = 2) is the oldest.
    delete(1).await;
    let gate = store.gate_log_reads(0);
    let mut ws = w.ws(Some(1)).await;
    // The backfill has found n = 2 and waits to read it; retention takes it.
    tokio::time::sleep(Duration::from_millis(200)).await;
    delete(2).await;
    gate.add_permits(1000);
    let (h, body) = next(&mut ws).await.expect("a frame, not a silent gap");
    assert_eq!(h, json!({"op": 1, "t": "#info"}));
    assert_eq!(json_of(&body)["name"], "OutdatedCursor");
    let mut got = Vec::new();
    while got.len() < 3 {
        got.push(seq_of(&next(&mut ws).await.unwrap().1));
    }
    assert_eq!(got, seqs[1..].to_vec());
}

#[tokio::test]
async fn outdated_cursor_boundaries() {
    // OutdatedCursor exactly when the log is pruned (first > 1) and the cursor is
    // below the oldest entry's seq.
    let w = world().await;
    let mut seqs = Vec::new();
    for i in 0..4 {
        seqs.push(w.commit(&format!("c{i}")).await.seq);
    }
    let frames = |cursor: u64, count: usize| {
        let w = &w;
        async move {
            let mut ws = w.ws(Some(cursor)).await;
            let mut out = Vec::new();
            while out.len() < count {
                let (h, body) = next(&mut ws).await.unwrap();
                out.push(if h["t"] == "#info" {
                    json_of(&body)["name"].as_str().unwrap().to_string()
                } else {
                    seq_of(&body).to_string()
                });
            }
            out
        }
    };
    let s = |i: usize| seqs[i].to_string();
    // Unpruned (first == 1): a cursor below every seq is no outdated cursor.
    assert_eq!(frames(1, 4).await, vec![s(0), s(1), s(2), s(3)]);
    // Retention drops the hydrate entry and the first commit: the oldest is c1.
    for n in [1u64, 2] {
        w.bucket
            .store()
            .delete(&Path::from(format!("log/{n:020}")))
            .await
            .unwrap();
    }
    // At the oldest seq, nothing retained was missed.
    assert_eq!(frames(seqs[1], 2).await, vec![s(2), s(3)]);
    // One below it, the subscriber may have missed something.
    assert_eq!(
        frames(seqs[1] - 1, 4).await,
        vec!["OutdatedCursor".to_string(), s(1), s(2), s(3)]
    );
}

#[tokio::test]
async fn outdated_cursor_info_then_oldest() {
    let w = world().await;
    let mut seqs = Vec::new();
    for i in 0..4 {
        seqs.push(w.commit(&format!("c{i}")).await.seq);
    }
    // Retention dropped the hydrate entry and the first commit.
    for n in [1u64, 2] {
        w.bucket
            .store()
            .delete(&Path::from(format!("log/{n:020}")))
            .await
            .unwrap();
    }
    let mut ws = w.ws(Some(1)).await;
    let (h, body) = next(&mut ws).await.unwrap();
    assert_eq!(h, json!({"op": 1, "t": "#info"}));
    assert_eq!(json_of(&body)["name"], "OutdatedCursor");
    let mut got = Vec::new();
    while got.len() < 3 {
        got.push(seq_of(&next(&mut ws).await.unwrap().1));
    }
    assert_eq!(got, seqs[1..].to_vec());
    // cursor=0 never gets OutdatedCursor.
    let mut ws = w.ws(Some(0)).await;
    let (h, body) = next(&mut ws).await.unwrap();
    assert_eq!(h["t"], "#commit");
    assert_eq!(seq_of(&body), seqs[1]);
}

#[tokio::test]
async fn activate_emits_identity_account_sync_in_order() {
    let w = world().await;
    let out = w.commit("a").await;
    let mut ws = w.ws(None).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let path = "/control/v1/activate";
    let (s, _) = w.rt.post(path, &json!({}), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, v) =
        w.rt.post(
            path,
            &json!({}),
            Some(&w.device.device_token(&format!("POST {path}"))),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut frames = Vec::new();
    for _ in 0..3 {
        let (h, body) = next(&mut ws).await.unwrap();
        frames.push((h["t"].as_str().unwrap().to_string(), json_of(&body), body));
    }
    let kinds: Vec<&str> = frames.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(kinds, ["#identity", "#account", "#sync"]);
    let seqs: Vec<u64> = frames
        .iter()
        .map(|f| f.1["seq"].as_u64().unwrap())
        .collect();
    assert!(seqs.windows(2).all(|p| p[0] < p[1]) && seqs[0] > out.seq);
    assert_eq!(frames[0].1["did"], DID);
    assert_eq!(frames[0].1["handle"], "alice.test");
    assert_eq!(frames[1].1["active"], true);
    assert!(frames[1].1.get("status").is_none());
    let sync = &frames[2].1;
    assert_eq!(sync["did"], DID);
    assert_eq!(sync["rev"], out.rev.to_string());
    let Ipld::Map(m) = &frames[2].2 else { panic!() };
    let Some(Ipld::Bytes(car)) = m.get("blocks") else {
        panic!()
    };
    let (roots, blocks) = read_car(car).unwrap();
    assert_eq!(roots, vec![out.commit]);
    let mut store = MemoryBlockStore::new();
    store.put_many(blocks).unwrap();
    verify_commit(&store, &out.commit, &w.device.keys.repo.public()).unwrap();
}

async fn car(w: &World, path: &str) -> Vec<u8> {
    let resp =
        w.rt.http
            .get(format!("{}{path}", w.rt.url))
            .send()
            .await
            .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{path}");
    assert_eq!(resp.headers()["content-type"], "application/vnd.ipld.car");
    resp.bytes().await.unwrap().to_vec()
}

#[tokio::test]
async fn get_record_proof_verifies() {
    let w = world().await;
    w.commit("a").await;
    let out = w.commit("b").await;
    for (rkey, present) in [("b", true), ("zzz", false)] {
        let bytes = car(
            &w,
            &format!("/xrpc/com.atproto.sync.getRecord?did={DID}&collection={POST}&rkey={rkey}"),
        )
        .await;
        let (roots, blocks) = read_car(&bytes).unwrap();
        assert_eq!(roots, vec![out.commit]);
        let mut store = MemoryBlockStore::new();
        store.put_many(blocks).unwrap();
        let commit = verify_commit(&store, &out.commit, &w.device.keys.repo.public()).unwrap();
        let got = Mst::load(commit.data)
            .get(&store, &format!("{POST}/{rkey}"))
            .unwrap();
        assert_eq!(got.is_some(), present, "{rkey}");
        if let Some(cid) = got {
            assert!(store.get(&cid).unwrap().is_some(), "record block included");
        }
    }
}

#[tokio::test]
async fn get_repo_since_returns_later_commits() {
    let w = world().await;
    let a = w.commit("a").await;
    let b = w.commit("b").await;
    let c = w.commit("c").await;
    let rec_cid = |out: &CommitOutcome| out.results[0].1.unwrap();
    // Full repo.
    let full = car(&w, &format!("/xrpc/com.atproto.sync.getRepo?did={DID}")).await;
    let (roots, blocks) = read_car(&full).unwrap();
    assert_eq!(roots, vec![c.commit]);
    let mut store = MemoryBlockStore::new();
    store.put_many(blocks).unwrap();
    let repo = Repo::load(&store, c.commit).unwrap();
    assert_eq!(repo.mst.entries(&store).unwrap().len(), 3);
    // Since a: b's and c's commits and records, not a's record.
    let diff = car(
        &w,
        &format!("/xrpc/com.atproto.sync.getRepo?did={DID}&since={}", a.rev),
    )
    .await;
    let (roots, blocks) = read_car(&diff).unwrap();
    assert_eq!(roots, vec![c.commit]);
    let cids: Vec<_> = blocks.iter().map(|(c, _)| *c).collect();
    for want in [b.commit, c.commit, rec_cid(&b), rec_cid(&c)] {
        assert!(cids.contains(&want));
    }
    assert!(!cids.contains(&rec_cid(&a)) && !cids.contains(&a.commit));
}

#[tokio::test]
async fn sync_status_reads() {
    let w = world().await;
    let out = w.commit("a").await;
    let (s, v) =
        w.rt.get(
            &format!("/xrpc/com.atproto.sync.getLatestCommit?did={DID}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        v,
        json!({"cid": out.commit.to_string(), "rev": out.rev.to_string()})
    );
    let (_, v) =
        w.rt.get(
            &format!("/xrpc/com.atproto.sync.getRepoStatus?did={DID}"),
            None,
        )
        .await;
    assert_eq!(
        v,
        json!({"did": DID, "active": true, "rev": out.rev.to_string()})
    );
    let (_, v) = w.rt.get("/xrpc/com.atproto.sync.listRepos", None).await;
    assert_eq!(
        v,
        json!({"repos": [{"did": DID, "head": out.commit.to_string(), "rev": out.rev.to_string(), "active": true}]})
    );
    let (s, _) =
        w.rt.get(
            "/xrpc/com.atproto.sync.getLatestCommit?did=did:plc:zzzzzzzzzzzzzzzzzzzzzzzz",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// Plan 3 Task 2: core's frame decoder reads every frame this firehose writes.
#[test]
fn core_frame_decodes_every_runtime_frame() {
    use pdsswarm_core::frame::Frame;
    use pdsswarm_core::sync::{Action, RepoOp};
    use pdsswarm_core::tid::Tid;
    use pdsswarm_runtime::bucket::{LogEntry, LogEntryKind};
    use pdsswarm_runtime::firehose::{entry_frame, error_frame, info_frame};
    let ev = CommitEvent {
        commit: pdsswarm_core::dagcbor::cid_for_cbor(b"c"),
        rev: Tid::from_parts(T, 1),
        since: Some(Tid::from_parts(T - 1, 1)),
        prev_data: Some(pdsswarm_core::dagcbor::cid_for_cbor(b"d")),
        blocks: vec![1, 2],
        ops: vec![RepoOp {
            action: Action::Delete,
            path: "app.bsky.feed.post/x".into(),
            cid: None,
            prev: Some(pdsswarm_core::dagcbor::cid_for_cbor(b"p")),
        }],
    };
    let entry = |seq, kind| LogEntry {
        n: seq,
        seq,
        time: "2026-12-21T00:00:00.000Z".into(),
        snapshot: None,
        kind,
    };
    let time = "2026-12-21T00:00:00.000Z".to_string();
    let cases = [
        (
            entry(
                1,
                LogEntryKind::Commit {
                    did: DID.into(),
                    event: Box::new(ev.clone()),
                    blobs: vec![],
                },
            ),
            Frame::Commit {
                seq: 1,
                repo: DID.into(),
                event: Box::new(ev.clone()),
                time: time.clone(),
            },
        ),
        (
            entry(
                2,
                LogEntryKind::Sync {
                    did: DID.into(),
                    blocks: vec![3],
                    rev: ev.rev,
                },
            ),
            Frame::Sync {
                seq: 2,
                did: DID.into(),
                blocks: vec![3],
                rev: ev.rev,
                time: time.clone(),
            },
        ),
        (
            entry(
                3,
                LogEntryKind::Identity {
                    did: DID.into(),
                    handle: Some("alice.test".into()),
                },
            ),
            Frame::Identity {
                seq: 3,
                did: DID.into(),
                handle: Some("alice.test".into()),
                time: time.clone(),
            },
        ),
        (
            entry(
                4,
                LogEntryKind::Account {
                    did: DID.into(),
                    active: true,
                    status: None,
                },
            ),
            Frame::Account {
                seq: 4,
                did: DID.into(),
                active: true,
                status: None,
                time: time.clone(),
            },
        ),
    ];
    for (e, want) in cases {
        assert_eq!(Frame::decode(&entry_frame(&e).unwrap()).unwrap(), want);
    }
    assert_eq!(
        Frame::decode(&error_frame("FutureCursor", "m")).unwrap(),
        Frame::Error {
            error: "FutureCursor".into(),
            message: Some("m".into())
        }
    );
    assert_eq!(
        Frame::decode(&info_frame("OutdatedCursor", "m")).unwrap(),
        Frame::Info {
            name: "OutdatedCursor".into(),
            message: Some("m".into())
        }
    );
}

const SUBSCRIBE: &str = "GET /xrpc/com.atproto.sync.subscribeRepos";

/// A subscription from `ip` with `auth` as its Authorization header: the socket, or
/// the refusal's status.
async fn ws_auth(w: &World, ip: &str, auth: Option<&str>) -> Result<Ws, StatusCode> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let url = format!(
        "{}/xrpc/com.atproto.sync.subscribeRepos",
        w.rt.url.replace("http://", "ws://")
    );
    let mut req = url.into_client_request().unwrap();
    req.headers_mut()
        .insert("x-forwarded-for", ip.parse().unwrap());
    if let Some(a) = auth {
        req.headers_mut()
            .insert("authorization", a.parse().unwrap());
    }
    match tokio_tungstenite::connect_async(req).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            Err(StatusCode::from_u16(resp.status().as_u16()).unwrap())
        }
        Err(e) => panic!("{e}"),
    }
}

async fn proxied_world() -> World {
    let opts = Opts {
        vars: vec![("PDSSWARM_CLIENT_IP_HEADER", "X-Forwarded-For".into())],
        ..Opts::default()
    };
    world_with(Bucket::memory(), opts).await
}

fn bearer(w: &World, lxm: &str) -> String {
    format!("Bearer {}", w.device.device_token(lxm))
}

#[tokio::test]
async fn a_device_subscribes_with_the_public_pool_full() {
    // Decision 1 (2026-12-28): a device-authenticated subscriber has its own slots, so
    // a full public pool and a full address leave the device's follower connected.
    use pdsswarm_runtime::config::{DEVICE_FIREHOSE_SLOTS, MAX_FIREHOSE_SUBSCRIBERS_PER_IP};
    let w = proxied_world().await;
    let mut held = Vec::new();
    for _ in 0..MAX_FIREHOSE_SUBSCRIBERS_PER_IP {
        held.push(ws_from(&w, "203.0.113.10").await.expect("within the cap"));
    }
    let public = w.rt.state.firehose_subscribers.clone();
    let rest = public
        .clone()
        .try_acquire_many_owned(public.available_permits() as u32)
        .unwrap();
    assert_eq!(public.available_permits(), 0);
    let dev = ws_auth(&w, "203.0.113.10", Some(&bearer(&w, SUBSCRIBE)))
        .await
        .expect("a device subscribes past both caps");
    assert_eq!(
        w.rt.state.firehose_devices.available_permits(),
        DEVICE_FIREHOSE_SLOTS - 1
    );
    drop((dev, rest, held));
}

#[tokio::test]
async fn device_firehose_slots_are_four() {
    use pdsswarm_runtime::config::DEVICE_FIREHOSE_SLOTS;
    assert_eq!(DEVICE_FIREHOSE_SLOTS, 4);
    let w = proxied_world().await;
    let mut devs = Vec::new();
    for i in 0..DEVICE_FIREHOSE_SLOTS {
        devs.push(
            ws_auth(&w, &format!("198.51.100.{i}"), Some(&bearer(&w, SUBSCRIBE)))
                .await
                .expect("a device slot"),
        );
    }
    assert_eq!(
        ws_auth(&w, "198.51.100.9", Some(&bearer(&w, SUBSCRIBE)))
            .await
            .err(),
        Some(StatusCode::SERVICE_UNAVAILABLE)
    );
    let anon = ws_from(&w, "198.51.100.9").await.expect("the public pool");
    drop(devs.pop());
    let devices = w.rt.state.firehose_devices.clone();
    until("the device slot comes back", || {
        devices.available_permits() == 1
    })
    .await;
    let again = ws_auth(&w, "198.51.100.9", Some(&bearer(&w, SUBSCRIBE)))
        .await
        .expect("the freed slot");
    drop((devs, anon, again));
}

#[tokio::test]
async fn a_failing_device_token_is_401_not_the_public_pool() {
    let w = proxied_world().await;
    let public = w.rt.state.firehose_subscribers.available_permits();
    let replayed = bearer(&w, SUBSCRIBE);
    let first = ws_auth(&w, "198.51.100.1", Some(&replayed))
        .await
        .expect("the token's first use");
    for auth in [
        "Bearer garbage".to_string(),
        bearer(&w, "GET /control/v1/identity"),
        replayed.clone(),
        "Basic x".to_string(),
    ] {
        assert_eq!(
            ws_auth(&w, "198.51.100.2", Some(&auth)).await.err(),
            Some(StatusCode::UNAUTHORIZED),
            "{auth}"
        );
        assert_eq!(w.rt.state.firehose_subscribers.available_permits(), public);
    }
    drop(first);
}

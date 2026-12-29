mod support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use futures::FutureExt;
use pdsswarm_core::blockstore::{BlockStore, MemoryBlockStore};
use pdsswarm_core::car::read_car;
use pdsswarm_core::clock::Clock;
use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_core::lease::DEFAULT_SKEW_MARGIN;
use pdsswarm_core::repo::Repo;
use pdsswarm_core::repo::WriteOp;
use pdsswarm_core::tid::Tid;
use pdsswarm_core::Cid;
use pdsswarm_device::attach::rebuild;
use pdsswarm_device::lease_driver::{Carried, LeaseDriver, RotationRelease, Tick, WriteOutcome};
use pdsswarm_device::store::StoreError;
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::testkit::{self, respawn, TestRuntime};
use serde_json::json;
use support::*;

const HOUR: u64 = 3600 * SEC;
const SKEW: u64 = DEFAULT_SKEW_MARGIN;
const LENGTH: u64 = 24 * HOUR;

/// A device with a lease driver over an attached, not yet leased runtime, and its
/// follower running.
struct Rig {
    a: Attached,
    follow: Option<Following>,
    driver: Arc<LeaseDriver>,
}

impl Rig {
    async fn new() -> Rig {
        Self::with_follower(true).await
    }

    async fn with_follower(follow: bool) -> Rig {
        let a = Attached::ungranted().await;
        let replica = a.replica();
        let driver = a.driver(replica.clone());
        let follow = follow.then(|| Following::start(replica));
        Rig { a, follow, driver }
    }

    /// The first tick leases the runtime.
    async fn leased() -> Rig {
        let r = Self::new().await;
        assert!(matches!(
            r.driver.tick().await.unwrap(),
            Tick::Renewed { .. }
        ));
        r
    }

    fn clock(&self) -> &Arc<pdsswarm_core::clock::FakeClock> {
        &self.a.dev.clock
    }

    async fn status(&self) -> pdsswarm_device::lease_driver::LeaseStatus {
        self.driver.status().await.unwrap()
    }

    /// Cut the runtime off and let its lease run out (expiry plus skew).
    async fn cut_and_expire(&self) {
        let expires = self.status().await.expires.unwrap();
        self.a.rt.cut();
        let now = self.clock().now_micros();
        self.clock().advance(expires + SKEW - now);
    }

    /// Cut off, wait out the lease, and sign `rkeys` on the device.
    async fn offline_writes(&self, rkeys: &[&str]) {
        self.cut_and_expire().await;
        for k in rkeys {
            self.clock().advance(SEC);
            let out = self.driver.write(vec![post(k)]).await.unwrap();
            assert!(matches!(out, WriteOutcome::Provisional { .. }), "{out:?}");
        }
    }

    fn holder_id(&self) -> String {
        self.a.rt.state.holder_id.clone()
    }
}

/// The runtime's repo, loaded from `getRepo`.
async fn runtime_repo(a: &Attached) -> (MemoryBlockStore, Repo) {
    let car = a.client.get_repo(None).await.unwrap();
    let (roots, blocks) = read_car(&car).unwrap();
    let mut store = MemoryBlockStore::new();
    store.put_many(blocks).unwrap();
    let repo = Repo::load(&store, roots[0]).unwrap();
    (store, repo)
}

fn path(rkey: &str) -> String {
    format!("{POST}/{rkey}")
}

async fn runtime_has(a: &Attached, rkey: &str) -> bool {
    let (store, repo) = runtime_repo(a).await;
    repo.mst.get(&store, &path(rkey)).unwrap().is_some()
}

/// How many commits in the runtime's chain created `rkey`.
async fn times_created(a: &Attached, rkey: &str) -> usize {
    let car = a.client.get_repo(None).await.unwrap();
    let (roots, blocks) = read_car(&car).unwrap();
    let mut store = MemoryBlockStore::new();
    store.put_many(blocks).unwrap();
    // getRepo carries the current tree only; walk the chain through the replica's store,
    // which keeps every commit.
    let replica = a.store.lock().unwrap();
    let mut n = 0;
    let mut cur: Option<Cid> = Some(roots[0]);
    while let Some(c) = cur {
        let repo = Repo::load(&*replica, c).unwrap();
        let has = repo.mst.get(&*replica, &path(rkey)).unwrap().is_some();
        let prev = repo.commit.prev;
        let had = match prev {
            Some(p) => {
                let pr = Repo::load(&*replica, p).unwrap();
                pr.mst.get(&*replica, &path(rkey)).unwrap().is_some()
            }
            None => false,
        };
        if has && !had {
            n += 1;
        }
        cur = prev;
    }
    n
}

#[tokio::test]
async fn renews_at_half_life() {
    let r = Rig::new().await;
    let Tick::Renewed { epoch: e1 } = r.driver.tick().await.unwrap() else {
        panic!()
    };
    r.clock().advance(11 * HOUR);
    assert_eq!(r.driver.tick().await.unwrap(), Tick::Held);
    r.clock().advance(2 * HOUR);
    let Tick::Renewed { epoch: e2 } = r.driver.tick().await.unwrap() else {
        panic!()
    };
    assert!(e2 > e1);
    let id = r.a.client.identity().await.unwrap();
    assert_eq!(id.holder_epoch, Some(e2));
    assert!(!id.needs_lease);
}

#[tokio::test]
async fn restarted_runtime_regranted_at_once() {
    let r = Rig::leased().await;
    let before = r.status().await;
    let rt2 = respawn(&r.a.rt).await;
    // The same bucket, so the same holder: it needs only the key.
    assert_eq!(rt2.state.holder_id, r.holder_id());
    assert!(r.a.client.identity().await.unwrap().needs_lease);
    let Tick::Renewed { .. } = r.driver.tick().await.unwrap() else {
        panic!()
    };
    assert!(!r.a.client.identity().await.unwrap().needs_lease);
    let after = r.status().await;
    assert_eq!(after.holder, before.holder);
    assert_eq!(after.waiting_until, None);
    r.a.client
        .write(&[post("after-restart")], None)
        .await
        .unwrap();
}

#[tokio::test]
async fn online_write_goes_through_runtime() {
    let r = Rig::leased().await;
    let before = r.status().await;
    let WriteOutcome::Written(h) = r.driver.write(vec![post("online")]).await.unwrap() else {
        panic!()
    };
    assert_eq!(
        r.a.client.get_latest_commit().await.unwrap(),
        (h.commit, h.rev)
    );
    // No device lease was issued: the issuer's lease is still the runtime's.
    let after = r.status().await;
    assert_eq!(after.holder, Some(r.holder_id()));
    assert_eq!(after.expires, before.expires);
    assert_eq!(after.provisional, 0);
    assert!(r
        .a
        .store
        .lock()
        .unwrap()
        .holder_state()
        .unwrap()
        .unwrap()
        .current()
        .is_none());
}

#[tokio::test]
async fn cut_off_waits_for_expiry_plus_skew() {
    let r = Rig::leased().await;
    let expires = r.status().await.expires.unwrap();
    r.a.rt.cut();
    assert_eq!(
        r.driver.write(vec![post("cut")]).await.unwrap(),
        WriteOutcome::Queued
    );
    let now = r.clock().now_micros();
    r.clock().advance(expires + SKEW - 1 - now);
    assert!(matches!(
        r.driver.tick().await.unwrap(),
        Tick::Waiting { .. }
    ));
    let s = r.status().await;
    assert_eq!((s.queued, s.provisional), (1, 0));
    r.clock().advance(1);
    assert_eq!(r.driver.tick().await.unwrap(), Tick::Signed { commits: 1 });
    let s = r.status().await;
    assert_eq!((s.queued, s.provisional), (0, 1));
    assert_eq!(s.holder.as_deref(), Some(DEVICE_ID));
}

#[tokio::test]
async fn wall_clock_forward_step_does_not_shorten_wait() {
    let r = Rig::leased().await;
    r.a.rt.cut();
    r.driver.write(vec![post("cut")]).await.unwrap();
    // The wall clock jumps past the lease; the monotonic clock has not moved.
    r.clock().step_wall((25 * HOUR) as i64);
    let Tick::Waiting { until } = r.driver.tick().await.unwrap() else {
        panic!()
    };
    assert!(until > r.clock().now_micros());
    assert_eq!(r.status().await.provisional, 0);
    r.clock().advance(24 * HOUR + SKEW);
    assert_eq!(r.driver.tick().await.unwrap(), Tick::Signed { commits: 1 });
}

#[tokio::test]
async fn device_signs_only_while_may_sign() {
    let r = Rig::leased().await;
    r.offline_writes(&["a"]).await;
    // The wall clock steps back before the device lease's start: no signing, and no
    // renewal either (the issuer will not issue before its floor).
    r.clock().step_wall(-(2 * HOUR as i64));
    assert_eq!(
        r.driver.write(vec![post("b")]).await.unwrap(),
        WriteOutcome::Queued
    );
    assert_eq!(r.status().await.provisional, 1);
    assert!(matches!(
        r.driver.tick().await.unwrap(),
        Tick::Waiting { .. }
    ));
    r.clock().step_wall((2 * HOUR) as i64);
    assert_eq!(r.driver.tick().await.unwrap(), Tick::Signed { commits: 1 });
    assert_eq!(r.status().await.provisional, 2);
}

#[tokio::test]
async fn restart_while_holding_reaccepts_before_signing() {
    let r = Rig::leased().await;
    r.offline_writes(&["a"]).await;
    let epoch = |r: &Rig| {
        r.a.store
            .lock()
            .unwrap()
            .issuer_state()
            .unwrap()
            .unwrap()
            .highest_epoch()
    };
    let before = epoch(&r);
    // A restarted daemon: same store, no monotonic deadline.
    let holder = r.a.store.lock().unwrap().holder_state().unwrap().unwrap();
    assert!(!holder.may_sign(DEVICE_ID, &*r.a.dev.clock, None));
    let d2 = r.a.driver(r.a.replica());
    r.clock().advance(SEC);
    let out = d2.write(vec![post("b")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Provisional { .. }), "{out:?}");
    assert!(epoch(&r) > before, "renewed its own lease before signing");
    assert_eq!(d2.status().await.unwrap().provisional, 2);
}

#[tokio::test]
async fn reconnect_rebases_over_runtime_tail() {
    let mut r = Rig::leased().await;
    // The follower stops; an app writes two records the replica does not see.
    r.follow.take().unwrap().stop().await;
    for k in ["app1", "app2"] {
        r.clock().advance(SEC);
        r.a.client.write(&[post(k)], None).await.unwrap();
    }
    r.offline_writes(&["dev1", "dev2"]).await;
    r.a.rt.heal();
    r.follow = Some(Following::start(r.a.replica()));
    let Tick::HandedBack { head, epoch } = r.driver.tick().await.unwrap() else {
        panic!()
    };
    for k in ["app1", "app2", "dev1", "dev2"] {
        assert!(runtime_has(&r.a, k).await, "{k}");
    }
    assert_eq!(r.a.client.get_latest_commit().await.unwrap().0, head);
    let id = r.a.client.identity().await.unwrap();
    assert!(!id.needs_lease);
    assert_eq!(id.holder_epoch, Some(epoch));
    let s = r.status().await;
    assert_eq!((s.queued, s.provisional), (0, 0));
    until("replica has the pushed head", || {
        r.a.head().map(|h| h.0) == Some(head)
    })
    .await;
    assert_eq!(r.a.halt(), None);
}

#[tokio::test]
async fn regrant_follows_device_release() {
    let r = Rig::leased().await;
    r.offline_writes(&["dev"]).await;
    let device_epoch = r.status().await;
    assert_eq!(device_epoch.holder.as_deref(), Some(DEVICE_ID));
    r.a.rt.heal();
    let Tick::HandedBack { epoch, .. } = r.driver.tick().await.unwrap() else {
        panic!()
    };
    // The device released (it no longer may sign) and the runtime holds a newer lease.
    let holder = r.a.store.lock().unwrap().holder_state().unwrap().unwrap();
    assert!(!holder.may_sign(DEVICE_ID, &*r.a.dev.clock, None));
    let issuer = r.a.store.lock().unwrap().issuer_state().unwrap().unwrap();
    let cur = issuer.current().unwrap();
    assert_eq!(cur.holder, r.holder_id());
    assert_eq!(cur.epoch, epoch);
    assert!(epoch > holder.current().unwrap().epoch);
    let live =
        r.a.rt
            .state
            .lease
            .lock()
            .unwrap()
            .current()
            .cloned()
            .unwrap();
    assert_eq!(live.epoch, epoch);
    // Online writes go through the runtime again.
    r.clock().advance(SEC);
    let out = r.driver.write(vec![post("online")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Written(_)), "{out:?}");
}

#[tokio::test]
async fn reconnect_after_device_lease_expired_self_renews() {
    let r = Rig::leased().await;
    r.offline_writes(&["dev"]).await;
    let device_lease = r.status().await.expires.unwrap();
    // The device's own lease runs out while it is still cut off.
    let now = r.clock().now_micros();
    r.clock().advance(device_lease + HOUR - now);
    r.a.rt.heal();
    let Tick::HandedBack { .. } = r.driver.tick().await.unwrap() else {
        panic!()
    };
    assert!(runtime_has(&r.a, "dev").await);
}

#[tokio::test]
async fn push_head_moved_rebases_again() {
    let r = Rig::leased().await;
    r.offline_writes(&["dev"]).await;
    r.a.rt.heal();
    // Just before the push, a commit lands on the runtime (one that was in flight).
    let fired = Arc::new(AtomicBool::new(false));
    {
        let fired = fired.clone();
        let state = r.a.rt.state.clone();
        let client = r.a.client.clone();
        let signer: Arc<dyn pdsswarm_core::crypto::Signer> = r.a.dev.vault.repo_signer().into();
        let clock = r.a.dev.clock.clone();
        r.driver.set_before_push(Box::new(move || {
            let (fired, state, client, signer, clock) = (
                fired.clone(),
                state.clone(),
                client.clone(),
                signer.clone(),
                clock.clone(),
            );
            async move {
                if fired.swap(true, Ordering::SeqCst) {
                    return;
                }
                let car = client.get_repo(None).await.unwrap();
                let (roots, blocks) = read_car(&car).unwrap();
                let mut store = MemoryBlockStore::new();
                store.put_many(blocks).unwrap();
                let repo = Repo::load(&store, roots[0]).unwrap();
                let (_, diff) = repo
                    .apply_writes(
                        &mut store,
                        &[post("late")],
                        &*signer,
                        Tid::from_parts(clock.now_micros(), 0),
                    )
                    .unwrap();
                let ev = diff.to_event(&store).unwrap();
                let key = signer.public();
                state
                    .writer
                    .push(&[ev], &key, || Ok::<(), ()>(()))
                    .await
                    .unwrap();
            }
            .boxed()
        }));
    }
    r.clock().advance(SEC);
    let Tick::HandedBack { .. } = r.driver.tick().await.unwrap() else {
        panic!()
    };
    assert!(fired.load(Ordering::SeqCst));
    assert!(runtime_has(&r.a, "late").await);
    assert!(runtime_has(&r.a, "dev").await);
}

#[tokio::test]
async fn crash_between_remote_effect_and_record() {
    let mut finished_clean = false;
    for n in 0..60 {
        let mut r = Rig::with_follower(false).await;
        assert!(matches!(
            r.driver.tick().await.unwrap(),
            Tick::Renewed { .. }
        ));
        r.offline_writes(&["dev"]).await;
        r.a.rt.heal();
        r.a.store.lock().unwrap().fail_after(n);
        let first = r.driver.tick().await;
        r.a.store.lock().unwrap().clear_faults();
        if let Ok(Tick::HandedBack { .. }) = first {
            finished_clean = true;
        } else {
            assert!(
                matches!(
                    first,
                    Err(pdsswarm_device::lease_driver::DriverError::Store(
                        StoreError::Fault
                    ))
                ),
                "fault point {n}: {first:?}"
            );
        }
        // A restarted daemon finishes the job.
        r.follow = Some(Following::start(r.a.replica()));
        let d2 = r.a.driver(r.a.replica());
        let mut done = false;
        for _ in 0..4 {
            match d2.tick().await.unwrap() {
                Tick::HandedBack { .. } | Tick::Held | Tick::Renewed { .. } => {
                    done = true;
                    break;
                }
                t => eprintln!("fault point {n}: {t:?}"),
            }
        }
        assert!(done, "fault point {n}: not finished");
        let id = r.a.client.identity().await.unwrap();
        assert!(!id.needs_lease, "fault point {n}");
        let s = d2.status().await.unwrap();
        assert_eq!((s.queued, s.provisional), (0, 0), "fault point {n}");
        assert_eq!(s.holder, Some(r.holder_id()), "fault point {n}");
        let (latest, _) = r.a.client.get_latest_commit().await.unwrap();
        until("replica caught up", || {
            r.a.head().map(|h| h.0) == Some(latest)
        })
        .await;
        assert_eq!(times_created(&r.a, "dev").await, 1, "fault point {n}");
        if finished_clean {
            assert!(n > 3, "the hand-back has several fault points");
            return;
        }
    }
    panic!("the hand-back never finished without a fault");
}

#[tokio::test]
async fn missing_lease_state_starts_recovered() {
    // The store has the device list but no issuer state (lost, or never written).
    let a = Attached::ungranted_with(false).await;
    assert!(a.store.lock().unwrap().issuer_state().unwrap().is_none());
    let d = a.driver(a.replica());
    let now = a.dev.clock.now_micros();
    let Tick::Waiting { until } = d.tick().await.unwrap() else {
        panic!()
    };
    assert_eq!(until, now + 24 * HOUR + SKEW);
    assert_eq!(d.status().await.unwrap().waiting_until, Some(until));
    assert!(a.client.identity().await.unwrap().needs_lease);
    a.dev.clock.advance(until - 1 - now);
    assert!(matches!(d.tick().await.unwrap(), Tick::Waiting { .. }));
    a.dev.clock.advance(1);
    assert!(matches!(d.tick().await.unwrap(), Tick::Renewed { .. }));
}

#[tokio::test]
async fn lease_is_durable_before_it_is_sent() {
    let r = Rig::new().await;
    r.a.store.lock().unwrap().fail_after(0);
    let e = r.driver.tick().await.unwrap_err();
    assert!(
        matches!(
            e,
            pdsswarm_device::lease_driver::DriverError::Store(StoreError::Fault)
        ),
        "{e}"
    );
    // The lease that could not be recorded was never sent.
    let id = r.a.client.identity().await.unwrap();
    assert!(id.needs_lease);
    assert_eq!(id.holder_epoch, None);
    let Tick::Renewed { epoch } = r.driver.tick().await.unwrap() else {
        panic!()
    };
    let stored = r.a.store.lock().unwrap().issuer_state().unwrap().unwrap();
    assert_eq!(stored.current().unwrap().epoch, epoch);
    assert_eq!(
        r.a.client.identity().await.unwrap().holder_epoch,
        Some(epoch)
    );
}

/// F3: a queued op the runtime rejects (here a create replayed after a lost write
/// answer) neither blocks the half-life renewal nor later writes: it is moved to
/// `overwritten` with the runtime's reason.
#[tokio::test]
async fn rejected_queued_op_does_not_block_renewal_or_writes() {
    let a = Attached::ungranted().await;
    let replica = a.replica();
    let driver = a.driver(replica.clone());
    let _f = Following::start(replica);
    assert!(matches!(driver.tick().await.unwrap(), Tick::Renewed { .. }));
    // A record exists on the runtime.
    a.client.write(&[post("dup")], None).await.unwrap();
    // Cut off: the same create is queued.
    a.rt.cut();
    let out = driver.write(vec![post("dup")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Queued), "{out:?}");
    a.rt.heal();
    // Past half the lease: the renewal is due, and happens.
    a.dev.clock.advance(13 * HOUR);
    let epoch = match driver.tick().await.unwrap() {
        Tick::Renewed { epoch } => epoch,
        t => panic!("{t:?}"),
    };
    assert_eq!(a.client.identity().await.unwrap().holder_epoch, Some(epoch));
    let st = driver.status().await.unwrap();
    assert_eq!(st.queued, 0);
    // The rejected op is kept, with why.
    let lost = a.store.lock().unwrap().overwritten_entries().unwrap();
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].0.path, format!("{POST}/dup"));
    assert!(lost[0].0.cid.is_some());
    assert!(
        lost[0]
            .1
            .as_deref()
            .unwrap_or("")
            .contains("already exists"),
        "{lost:?}"
    );
    // Later writes go through.
    let out = driver.write(vec![post("next")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Written(_)), "{out:?}");
    assert!(matches!(driver.tick().await.unwrap(), Tick::Held));
}

/// A push refused for a reason other than a moved head surfaces in status instead
/// of reading as "catching up".
#[tokio::test]
async fn push_refused_surfaces_in_status() {
    let r = Rig::leased().await;
    r.offline_writes(&["dev"]).await;
    r.a.rt.heal();
    // Just before the push, the wall clock passes the device's lease: the runtime
    // refuses the push with LeaseExpired.
    let fired = Arc::new(AtomicBool::new(false));
    {
        let fired = fired.clone();
        let clock = r.a.dev.clock.clone();
        r.driver.set_before_push(Box::new(move || {
            let (fired, clock) = (fired.clone(), clock.clone());
            async move {
                if !fired.swap(true, Ordering::SeqCst) {
                    clock.step_wall((25 * HOUR) as i64);
                }
            }
            .boxed()
        }));
    }
    match r.driver.tick().await.unwrap() {
        Tick::PushRefused(e) => assert!(e.contains("403"), "{e}"),
        t => panic!("{t:?}"),
    }
    let st = r.status().await;
    assert!(
        st.push_error.as_deref().unwrap_or("").contains("403"),
        "{st:?}"
    );
    assert_eq!(st.provisional, 1);
}

/// The runtime replaced by one on a new bucket (a new holder), rebuilt from the device,
/// and a new driver over it, as the daemon's rebuild makes.
async fn rebuilt(r: &mut Rig) -> (TestRuntime, Arc<LeaseDriver>) {
    rebuilt_with(r, LeaseConfig::default()).await
}

/// [`rebuilt`], with the new driver on `cfg` (a daemon restarted with other settings).
async fn rebuilt_with(r: &mut Rig, cfg: LeaseConfig) -> (TestRuntime, Arc<LeaseDriver>) {
    rebuilt_on(r, cfg, LeaseConfig::default()).await
}

/// [`rebuilt_with`], the new runtime booted on `runtime` (its lease settings, as the
/// Machine's environment sets them).
async fn rebuilt_on(
    r: &mut Rig,
    cfg: LeaseConfig,
    runtime: LeaseConfig,
) -> (TestRuntime, Arc<LeaseDriver>) {
    rebuilt_from(r, cfg, runtime, None).await
}

/// [`rebuilt`], the new driver replacing the one `carried` came from, as the daemon's
/// rebuild makes it in the same process.
async fn rebuilt_carrying(r: &mut Rig, carried: Carried) -> (TestRuntime, Arc<LeaseDriver>) {
    let d = LeaseConfig::default();
    rebuilt_from(r, d, d, Some(carried)).await
}

async fn rebuilt_from(
    r: &mut Rig,
    cfg: LeaseConfig,
    runtime: LeaseConfig,
    carried: Option<Carried>,
) -> (TestRuntime, Arc<LeaseDriver>) {
    if let Some(f) = r.follow.take() {
        f.stop().await;
    }
    r.a.rt.cut();
    let rt2 = testkit::spawn_with_lease(
        r.a.dev.did_data(),
        r.a.dev.clock.clone(),
        Bucket::memory(),
        runtime,
    )
    .await;
    let client = Arc::new(r.a.dev.client(&rt2));
    rebuild(
        &r.a.dev.vault,
        &r.a.store,
        &client,
        &did_info(&r.a.dev),
        DEVICE_ID,
        &*r.a.dev.clock,
        cfg,
    )
    .await
    .unwrap();
    let replica = r.a.replica_with(client.clone());
    let driver = r.a.driver_from(client, replica, cfg, carried);
    (rt2, driver)
}

/// HIGH-1 (1), the verifier's fork: a daemon restarted with an always-on renewer (a
/// 15 min lease) while the old runtime's 24 h lease runs. The restart keeps the stored
/// lease's bounds (D2): the new holder waits out the old lease, not 15.5 min.
#[tokio::test]
async fn restart_with_a_shorter_lease_keeps_the_stored_bound() {
    let mut r = Rig::leased().await;
    let old = r.status().await;
    let old_end = old.expires.unwrap() + SKEW;
    let (rt2, d2) = rebuilt_with(&mut r, LeaseConfig::with_renewer()).await;
    let stored = r.a.store.lock().unwrap().issuer_state().unwrap().unwrap();
    assert_eq!(stored.current().map(|c| c.expires), old.expires);
    assert_eq!(d2.tick().await.unwrap(), Tick::Waiting { until: old_end });
    // 15.5 min in: the old lease still has most of a day to run.
    r.clock().advance(15 * 60 * SEC + 30 * SEC);
    assert_eq!(d2.tick().await.unwrap(), Tick::Waiting { until: old_end });
    assert!(r.a.dev.client(&rt2).identity().await.unwrap().needs_lease);
    // A wall clock stepped forward past it does not end the wait either.
    r.clock().step_wall((2 * LENGTH) as i64);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Waiting { .. }));
    assert!(r.a.dev.client(&rt2).identity().await.unwrap().needs_lease);
    r.clock().step_wall(-((2 * LENGTH) as i64));
    let now = r.clock().now_micros();
    r.clock().advance(old_end - 1 - now);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Waiting { .. }));
    r.clock().advance(1);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Renewed { .. }));
}

/// A4-R7: the same restart, the new runtime booted with the shorter lease (as
/// `push_and_start` boots it from the new config). Past the old lease, the device
/// leases it with the new, shorter length: the stored config follows a shortening.
#[tokio::test]
async fn restart_with_a_shorter_lease_leases_a_runtime_booted_with_it() {
    let mut r = Rig::leased().await;
    let old_end = r.status().await.expires.unwrap() + SKEW;
    let short = LeaseConfig::with_renewer();
    let (rt2, d2) = rebuilt_on(&mut r, short, short).await;
    assert_eq!(d2.tick().await.unwrap(), Tick::Waiting { until: old_end });
    let now = r.clock().now_micros();
    r.clock().advance(old_end - now);
    let tick = d2.tick().await;
    assert!(matches!(tick, Ok(Tick::Renewed { .. })), "{tick:?}");
    assert!(!r.a.dev.client(&rt2).identity().await.unwrap().needs_lease);
    let st = d2.status().await.unwrap();
    let now = r.clock().now_micros();
    assert_eq!(st.expires, Some(now + short.length_micros));
}

/// A4-R7, the other way (24 h asked for, a runtime booted on 15 min): the device
/// issues the longest lease that runtime accepts, its length plus skew, and renewal
/// goes by the lease issued (decision 7, 2026-12-28). A failover onto a runtime booted
/// on 24 h then gets 24 h leases.
#[tokio::test]
async fn restart_with_a_longer_lease_keeps_issuing_what_the_runtime_accepts() {
    let a = Attached::ungranted().await;
    let short = LeaseConfig::with_renewer();
    let mut r = {
        let replica = a.replica();
        let driver = a.driver_cfg(a.client.clone(), replica.clone(), short);
        let follow = Some(Following::start(replica));
        Rig { a, follow, driver }
    };
    assert!(matches!(
        r.driver.tick().await.unwrap(),
        Tick::Renewed { .. }
    ));
    // The lease ran out unseen (the daemon was down), and the daemon restarts on 24 h.
    let (_rt2, d2) = rebuilt_on(&mut r, LeaseConfig::default(), short).await;
    let now = r.clock().now_micros();
    let end = r.status().await.expires.unwrap() + SKEW;
    r.clock().advance(end.max(now + LENGTH + SKEW) - now);
    let tick = d2.tick().await;
    assert!(matches!(tick, Ok(Tick::Renewed { .. })), "{tick:?}");
    let now = r.clock().now_micros();
    let max = short.length_micros + short.skew_margin_micros;
    let st = d2.status().await.unwrap();
    assert_eq!(st.expires, Some(now + max));
    assert_eq!(st.configured_length, LENGTH);
    assert_eq!(st.runtime_max_lease, Some(max));
    r.clock().advance(30 * SEC);
    assert_eq!(d2.tick().await.unwrap(), Tick::Held);
    // A failover onto a runtime booted on 24 h: past the 15 min claim, 24 h leases.
    r.driver = d2;
    let (_rt3, d3) = rebuilt_on(&mut r, LeaseConfig::default(), LeaseConfig::default()).await;
    let now = r.clock().now_micros();
    let end = r.status().await.expires.unwrap() + SKEW;
    r.clock().advance(end.max(now + LENGTH + SKEW) - now);
    let tick = d3.tick().await;
    assert!(matches!(tick, Ok(Tick::Renewed { .. })), "{tick:?}");
    let now = r.clock().now_micros();
    let st = d3.status().await.unwrap();
    assert_eq!(st.expires, Some(now + LENGTH));
    assert_eq!(st.runtime_max_lease, Some(LENGTH + SKEW));
}

/// Decision 7 (2026-12-28): the issuing length, by what the runtime reports and what
/// is stored; floored at two skews (B2-P2).
#[test]
fn issue_config_caps_at_the_runtime_and_floors_at_two_skews() {
    use pdsswarm_device::lease_driver::issue_config;
    let c = |length_micros, skew_margin_micros| LeaseConfig {
        length_micros,
        skew_margin_micros,
    };
    let d24 = c(LENGTH, SKEW);
    let d15 = c(15 * 60 * SEC, SKEW);
    for stored in [d15, d24] {
        for (max, want) in [
            (Some(930 * SEC), 930 * SEC),
            (Some(u64::MAX), LENGTH),
            (Some(1), 2 * SKEW),
        ] {
            assert_eq!(issue_config(&d24, &stored, max), c(want, SKEW), "{max:?}");
        }
    }
    assert_eq!(issue_config(&d24, &d15, None), d15);
    assert_eq!(issue_config(&d24, &d24, None), d24);
    // A stored length below two skews is floored too.
    assert_eq!(
        issue_config(&c(LENGTH, 60 * SEC), &c(20 * SEC, 10 * SEC), None),
        c(120 * SEC, 60 * SEC)
    );
}

/// Decision 7: the holder state, stored on 15 min, takes the device's 24 h self-lease
/// once the config is 24 h and the runtime accepts 24 h.
#[tokio::test]
async fn a_self_lease_on_a_lengthened_config_is_accepted() {
    let a = Attached::ungranted().await;
    let short = LeaseConfig::with_renewer();
    let replica = a.replica();
    let d1 = a.driver_cfg(a.client.clone(), replica.clone(), short);
    assert!(matches!(d1.tick().await.unwrap(), Tick::Renewed { .. }));
    let d2 = a.driver_cfg(a.client.clone(), replica, LeaseConfig::default());
    // The 15 min lease is held; the config becomes 24 h.
    assert_eq!(d2.tick().await.unwrap(), Tick::Held);
    // Cut off, past the runtime's lease and the restarted driver's window.
    let expires = d2.status().await.unwrap().expires.unwrap();
    a.rt.cut();
    let now = a.dev.clock.now_micros();
    a.dev
        .clock
        .advance((expires + SKEW).max(now + LENGTH + SKEW) - now + SEC);
    let out = d2.write(vec![post("offline")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Provisional { .. }), "{out:?}");
    let st = d2.status().await.unwrap();
    assert_eq!(st.holder.as_deref(), Some(DEVICE_ID));
    assert_eq!(st.expires, Some(a.dev.clock.now_micros() + LENGTH));
}

/// Decision 7: renewal goes by the lease in force. A 24 h lease held while the daemon
/// restarts on 15 min is renewed once half of it (12 h) is gone, not 7.5 min before
/// its end; the renewal is 15 min.
#[tokio::test]
async fn renewal_goes_by_the_lease_issued() {
    let r = Rig::leased().await;
    let short = LeaseConfig::with_renewer();
    let d2 = r.a.driver_cfg(r.a.client.clone(), r.a.replica(), short);
    assert_eq!(d2.tick().await.unwrap(), Tick::Held);
    r.clock().advance(LENGTH / 2 - SEC);
    assert_eq!(d2.tick().await.unwrap(), Tick::Held);
    r.clock().advance(2 * SEC);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Renewed { .. }));
    let now = r.clock().now_micros();
    assert_eq!(
        d2.status().await.unwrap().expires,
        Some(now + short.length_micros)
    );
}

/// A4-R9: a restart on a wall clock 30 days behind (before NTP), corrected a moment
/// later. The monotonic wait is no longer than any lease issued before the restart
/// could run (one window, plus the furthest an issuer's clock may run ahead), not the
/// 30 days the stale wall clock made the bound look.
#[tokio::test]
async fn a_restart_before_ntp_waits_no_longer_than_a_lease_could_run() {
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    let r = Rig::leased().await;
    let month = (30 * 24 * HOUR) as i64;
    r.clock().step_wall(-month);
    let d2 = r.a.driver(r.a.replica());
    r.a.rt.cut();
    r.clock().advance(SEC);
    r.clock().step_wall(month);
    assert_eq!(
        d2.write(vec![post("x")]).await.unwrap(),
        WriteOutcome::Queued
    );
    assert!(matches!(d2.tick().await.unwrap(), Tick::Waiting { .. }));
    r.clock().advance(LENGTH + SKEW + MAX_FUTURE_SKEW);
    assert_eq!(d2.tick().await.unwrap(), Tick::Signed { commits: 1 });
}

/// A4-R3: the same restart with the wall clock stepped forward across it. The wait
/// runs the longest window an outstanding lease could have (the stored lease's span,
/// the stored config's), not the new config's 15 min, on the monotonic clock from the
/// restart.
#[tokio::test]
async fn restart_with_a_shorter_lease_across_a_wall_step_waits_the_longest_window() {
    let mut r = Rig::leased().await;
    r.clock().step_wall((20 * HOUR) as i64);
    let (rt2, d2) = rebuilt_with(&mut r, LeaseConfig::with_renewer()).await;
    assert!(matches!(d2.tick().await.unwrap(), Tick::Waiting { .. }));
    // The old lease's bound is 4 h away on the stepped wall clock, but it was issued a
    // moment ago by real time.
    r.clock().advance(4 * HOUR + 60 * SEC);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Waiting { .. }));
    assert!(r.a.dev.client(&rt2).identity().await.unwrap().needs_lease);
    r.clock().advance(LENGTH + SKEW - 4 * HOUR - 60 * SEC - 1);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Waiting { .. }));
    r.clock().advance(1);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Renewed { .. }));
}

/// F6: the lease this process issued, carried over to the rebuilt runtime's driver,
/// binds the new holder by the monotonic clock from when it was issued: no sooner,
/// whatever the wall clock does, and no later.
#[tokio::test]
async fn rebuilt_runtime_waits_out_the_carried_lease_by_the_monotonic_clock() {
    let mut r = Rig::leased().await;
    let issued_at = r.clock().now_micros();
    let old_end = r.status().await.expires.unwrap() + SKEW;
    let span = old_end - issued_at;
    r.clock().advance(HOUR);
    assert!(r.driver.issued().await.is_some());
    let carried = r.driver.carry().await;
    let (rt2, d2) = rebuilt_carrying(&mut r, carried).await;
    // The wall clock jumps past the old lease; monotonic time does not move.
    r.clock().step_wall((span + HOUR) as i64);
    let left = span - HOUR;
    let now = r.clock().now_micros();
    assert_eq!(
        d2.tick().await.unwrap(),
        Tick::Waiting { until: now + left }
    );
    assert!(r.a.dev.client(&rt2).identity().await.unwrap().needs_lease);
    r.clock().advance(left - 1);
    let now = r.clock().now_micros();
    assert_eq!(d2.tick().await.unwrap(), Tick::Waiting { until: now + 1 });
    r.clock().advance(1);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Renewed { .. }));
}

/// F6, with D2: with no record of the old lease's issue (it was issued before this
/// process started), the new holder waits one full window from the restart, by the wall
/// clock and by the monotonic clock. The store keeps the old lease and its bounds.
#[tokio::test]
async fn rebuilt_runtime_without_the_issue_record_waits_a_recovered_window() {
    let mut r = Rig::leased().await;
    let old = r.status().await.expires;
    r.clock().advance(HOUR);
    let (rt2, d2) = rebuilt(&mut r).await;
    let start = r.clock().now_micros();
    let end = start + LENGTH + SKEW;
    assert_eq!(d2.tick().await.unwrap(), Tick::Waiting { until: end });
    // A restart never forgets a lease's bounds: the store still holds the old lease.
    let stored = r.a.store.lock().unwrap().issuer_state().unwrap().unwrap();
    assert_eq!(stored.current().map(|c| c.expires), old);
    assert_eq!(stored.binds_until(), old.map(|e| e + SKEW));
    // Later ticks keep the same end.
    r.clock().advance(HOUR);
    assert_eq!(d2.tick().await.unwrap(), Tick::Waiting { until: end });
    // A wall clock stepped forward does not shorten it.
    r.clock().step_wall((2 * LENGTH) as i64);
    let now = r.clock().now_micros();
    let left = LENGTH + SKEW - HOUR;
    assert_eq!(
        d2.tick().await.unwrap(),
        Tick::Waiting { until: now + left }
    );
    assert!(r.a.dev.client(&rt2).identity().await.unwrap().needs_lease);
    r.clock().advance(left);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Renewed { .. }));
}

/// A runtime holding an epoch above every one the stored state knows (an older state
/// restored): the issuer starts recovered, durably, and says so.
#[tokio::test]
async fn runtime_epoch_above_stored_state_starts_recovered() {
    let a = Attached::ungranted().await;
    let mut other = a.issuer.clone();
    a.dev.clock.advance(SEC);
    a.dev.grant(&a.rt, &mut other).await;
    let d = a.driver(a.replica());
    let now = a.dev.clock.now_micros();
    assert_eq!(
        d.tick().await.unwrap(),
        Tick::Waiting {
            until: now + LENGTH + SKEW
        }
    );
    assert!(d.status().await.unwrap().stale_state);
}

/// A grant refused as stale (the runtime has seen a higher epoch, from an issuer whose
/// clock ran ahead) waits until the device's epochs pass it.
#[tokio::test]
async fn grant_refused_as_stale_waits_past_the_runtime_epoch() {
    let r = Rig::leased().await;
    let mut other = r.a.issuer.clone();
    r.clock().step_wall((48 * HOUR) as i64);
    r.a.dev.grant(&r.a.rt, &mut other).await;
    r.clock().step_wall(-((48 * HOUR) as i64));
    let theirs = r.a.client.identity().await.unwrap().holder_epoch.unwrap();
    // Half the lease gone: a renewal is due, and refused.
    r.clock().advance(13 * HOUR);
    assert!(theirs > r.clock().now_micros());
    assert_eq!(
        r.driver.tick().await.unwrap(),
        Tick::Waiting { until: theirs + 1 }
    );
    assert_eq!(r.status().await.waiting_until, Some(theirs + 1));
}

/// A driver restarted while the runtime holds the lease did not issue that lease:
/// when cut off, it takes over once the lease's expiry plus skew has passed by the
/// wall clock and by the monotonic clock (D2).
#[tokio::test]
async fn restarted_driver_takes_over_at_expiry_by_both_clocks() {
    let r = Rig::leased().await;
    let end = r.status().await.expires.unwrap() + SKEW;
    let d2 = r.a.driver(r.a.replica());
    r.a.rt.cut();
    let now = r.clock().now_micros();
    r.clock().advance(end - now);
    let out = d2.write(vec![post("x")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Provisional { .. }), "{out:?}");
}

/// HIGH-1 (2), D2: a cut-off device that restarts queues writes for one full window
/// before it signs offline. A wall clock stepped forward past the old lease does not
/// end the wait (the monotonic clock binds), and one stepped back does not shorten it
/// (the wall clock binds).
#[tokio::test]
async fn restarted_cut_off_device_waits_a_full_window_on_both_clocks() {
    let r = Rig::leased().await;
    r.clock().advance(HOUR);
    let d2 = r.a.driver(r.a.replica());
    r.a.rt.cut();
    assert_eq!(
        d2.write(vec![post("x")]).await.unwrap(),
        WriteOutcome::Queued
    );
    let start = r.clock().now_micros();
    assert_eq!(
        d2.tick().await.unwrap(),
        Tick::Waiting {
            until: start + LENGTH + SKEW
        }
    );
    // Forward past the old lease's end: the monotonic clock has not moved.
    r.clock().step_wall((2 * LENGTH) as i64);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Waiting { .. }));
    assert_eq!(d2.status().await.unwrap().provisional, 0);
    // Back again, and further back: a full window of real time is not enough while the
    // wall clock is behind the bound it set.
    r.clock().step_wall(-((2 * LENGTH + HOUR) as i64));
    r.clock().advance(LENGTH + SKEW);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Waiting { .. }));
    assert_eq!(d2.status().await.unwrap().provisional, 0);
    r.clock().advance(HOUR);
    assert_eq!(d2.tick().await.unwrap(), Tick::Signed { commits: 1 });
}

/// HIGH-1 (3), D2: the recovered window a stale state starts binds on the monotonic
/// clock too, and keeps the stored state's bounds.
#[tokio::test]
async fn stale_state_window_binds_on_both_clocks() {
    let a = Attached::ungranted().await;
    let mut other = a.issuer.clone();
    a.dev.clock.advance(SEC);
    a.dev.grant(&a.rt, &mut other).await;
    let d = a.driver(a.replica());
    let now = a.dev.clock.now_micros();
    let end = now + LENGTH + SKEW;
    assert_eq!(d.tick().await.unwrap(), Tick::Waiting { until: end });
    a.dev.clock.step_wall((2 * LENGTH) as i64);
    assert!(matches!(d.tick().await.unwrap(), Tick::Waiting { .. }));
    assert!(a.client.identity().await.unwrap().needs_lease);
    a.dev.clock.step_wall(-((2 * LENGTH) as i64));
    a.dev.clock.advance(LENGTH + SKEW);
    assert!(matches!(d.tick().await.unwrap(), Tick::Renewed { .. }));
}

/// HIGH-1 (3), D2: a missing issuer state's recovered window binds on the monotonic
/// clock too.
#[tokio::test]
async fn missing_state_window_binds_on_both_clocks() {
    let a = Attached::ungranted_with(false).await;
    let d = a.driver(a.replica());
    let now = a.dev.clock.now_micros();
    assert_eq!(
        d.tick().await.unwrap(),
        Tick::Waiting {
            until: now + LENGTH + SKEW
        }
    );
    a.dev.clock.step_wall((2 * LENGTH) as i64);
    assert!(matches!(d.tick().await.unwrap(), Tick::Waiting { .. }));
    a.dev.clock.step_wall(-((2 * LENGTH) as i64));
    a.dev.clock.advance(LENGTH + SKEW);
    assert!(matches!(d.tick().await.unwrap(), Tick::Renewed { .. }));
}

/// HIGH-1 (3), D2: a recovered window written by attach (or by an earlier process) and
/// loaded by a new driver binds on the monotonic clock from the driver's start, for
/// one full window, whatever the wall clock does.
#[tokio::test]
async fn stored_recovered_window_binds_on_both_clocks() {
    let a = Attached::ungranted_with(false).await;
    let mut st = pdsswarm_core::lease::LeaseState::recovered(
        DID,
        vec![a.dev.vault.public_keys().rotation],
        a.dev.vault.repo_signer().public(),
        LeaseConfig::default(),
        a.dev.clock.now_micros(),
    );
    st.set_device_list(&a.dev.device_list_at(1), a.dev.clock.now_micros())
        .unwrap();
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_issuer_state(&st))
        .unwrap();
    a.dev.clock.advance(HOUR);
    let d = a.driver(a.replica());
    a.dev.clock.step_wall((2 * LENGTH) as i64);
    assert!(matches!(d.tick().await.unwrap(), Tick::Waiting { .. }));
    assert!(a.client.identity().await.unwrap().needs_lease);
    a.dev.clock.step_wall(-((2 * LENGTH) as i64));
    a.dev.clock.advance(LENGTH + SKEW - 1);
    assert!(matches!(d.tick().await.unwrap(), Tick::Waiting { .. }));
    a.dev.clock.advance(1);
    assert!(matches!(d.tick().await.unwrap(), Tick::Renewed { .. }));
}

/// A4-R2: a stored recovered window not yet ended by an issue binds a new driver for
/// one full window on the monotonic clock even when the wall clock jumped past it
/// across the restart.
#[tokio::test]
async fn stored_recovered_window_survives_a_wall_clock_step_across_the_restart() {
    let a = Attached::ungranted_with(false).await;
    let mut st = pdsswarm_core::lease::LeaseState::recovered(
        DID,
        vec![a.dev.vault.public_keys().rotation],
        a.dev.vault.repo_signer().public(),
        LeaseConfig::default(),
        a.dev.clock.now_micros(),
    );
    st.set_device_list(&a.dev.device_list_at(1), a.dev.clock.now_micros())
        .unwrap();
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_issuer_state(&st))
        .unwrap();
    a.dev.clock.step_wall((2 * LENGTH) as i64);
    let d = a.driver(a.replica());
    assert!(matches!(d.tick().await.unwrap(), Tick::Waiting { .. }));
    assert!(a.client.identity().await.unwrap().needs_lease);
    a.dev.clock.advance(LENGTH + SKEW - 1);
    assert!(matches!(d.tick().await.unwrap(), Tick::Waiting { .. }));
    a.dev.clock.advance(1);
    assert!(matches!(d.tick().await.unwrap(), Tick::Renewed { .. }));
}

/// The device keeps its own lease while it has signing time to spare, and renews it
/// before it signs in the last minute.
#[tokio::test]
async fn device_renews_its_own_lease_only_near_its_end() {
    let r = Rig::leased().await;
    r.offline_writes(&["a"]).await;
    let own = r.status().await.expires.unwrap();
    r.clock().advance(SEC);
    let out = r.driver.write(vec![post("b")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Provisional { .. }), "{out:?}");
    assert_eq!(r.status().await.expires, Some(own));
    let now = r.clock().now_micros();
    r.clock().advance(own - SKEW - 30 * SEC - now);
    let out = r.driver.write(vec![post("c")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Provisional { .. }), "{out:?}");
    assert!(r.status().await.expires.unwrap() > own);
}

/// A push that fails because the runtime went away is "unreachable", and the
/// provisional commits are kept for the next try.
#[tokio::test]
async fn push_cut_off_is_unreachable() {
    let r = Rig::leased().await;
    r.offline_writes(&["dev"]).await;
    r.a.rt.heal();
    let proxy = r.a.rt.proxy.clone();
    r.driver.set_before_push(Box::new(move || {
        let proxy = proxy.clone();
        async move { proxy.cut() }.boxed()
    }));
    assert_eq!(r.driver.tick().await.unwrap(), Tick::Unreachable);
    assert_eq!(r.status().await.provisional, 1);
}

/// While the runtime holds the lease but the device is cut off, writes queue; once it
/// is back, a new write queues behind them, and the queue goes out in order.
#[tokio::test]
async fn writes_queue_behind_earlier_queued_ops() {
    let r = Rig::leased().await;
    r.a.rt.cut();
    let out = r.driver.write(vec![post("first")]).await.unwrap();
    assert_eq!(out, WriteOutcome::Queued);
    r.a.rt.heal();
    r.clock().advance(SEC);
    let out = r.driver.write(vec![post("second")]).await.unwrap();
    assert_eq!(out, WriteOutcome::Queued);
    assert!(!runtime_has(&r.a, "second").await);
    assert_eq!(r.driver.tick().await.unwrap(), Tick::Held);
    assert_eq!(r.status().await.queued, 0);
    assert!(runtime_has(&r.a, "first").await);
    assert!(runtime_has(&r.a, "second").await);
}

/// An online write the runtime refuses is an error, not queued.
#[tokio::test]
async fn refused_online_write_is_an_error() {
    let r = Rig::leased().await;
    let out = r.driver.write(vec![post("dup")]).await.unwrap();
    assert!(matches!(out, WriteOutcome::Written(_)), "{out:?}");
    let e = r.driver.write(vec![post("dup")]).await.unwrap_err();
    assert!(e.to_string().contains("already exists"), "{e}");
    assert_eq!(r.status().await.queued, 0);
}

/// While the runtime cannot sign (no lease yet), queued ops stay queued: they are not
/// set aside as refused, and go out once it is leased.
#[tokio::test]
async fn queued_ops_wait_for_the_lease() {
    let a = Attached::ungranted_with(false).await;
    let d = a.driver(a.replica());
    let out = d.write(vec![post("q")]).await.unwrap();
    assert_eq!(out, WriteOutcome::Queued);
    let Tick::Waiting { until } = d.tick().await.unwrap() else {
        panic!()
    };
    assert_eq!(d.status().await.unwrap().queued, 1);
    assert!(a.store.lock().unwrap().overwritten().unwrap().is_empty());
    let now = a.dev.clock.now_micros();
    a.dev.clock.advance(until - now);
    assert!(matches!(d.tick().await.unwrap(), Tick::Renewed { .. }));
    assert_eq!(d.status().await.unwrap().queued, 0);
    assert!(runtime_has(&a, "q").await);
}

/// An op signed while cut off that cannot apply (a delete of nothing) makes no commit:
/// it is set aside with why. The device still holds the lease, so reconnecting hands
/// it back.
#[tokio::test]
async fn offline_op_that_cannot_apply_is_set_aside() {
    let r = Rig::leased().await;
    r.cut_and_expire().await;
    let op = WriteOp::Delete {
        collection: POST.into(),
        rkey: "nothing".into(),
    };
    assert_eq!(
        r.driver.write(vec![op]).await.unwrap(),
        WriteOutcome::Queued
    );
    let lost = {
        let s = r.a.store.lock().unwrap();
        assert_eq!(s.provisional_head().unwrap(), None);
        assert!(s.queued().unwrap().is_empty());
        s.overwritten_entries().unwrap()
    };
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].0.path, format!("{POST}/nothing"));
    assert_eq!(lost[0].0.cid, None);
    assert!(
        lost[0].1.as_deref().unwrap().contains("not present"),
        "{lost:?}"
    );
    assert_eq!(r.status().await.holder.as_deref(), Some(DEVICE_ID));
    r.a.rt.heal();
    let Tick::HandedBack { epoch, .. } = r.driver.tick().await.unwrap() else {
        panic!()
    };
    let id = r.a.client.identity().await.unwrap();
    assert_eq!(id.holder_epoch, Some(epoch));
    assert_eq!(r.status().await.holder, Some(id.holder_id));
}

/// A store fault while signing a queued op fails the signing and keeps the op
/// queued: it is never set aside, whichever write the fault hits. Each fault point is
/// tried from the same state: the device holds its own lease and has the op queued.
#[tokio::test]
async fn store_fault_while_signing_keeps_the_op() {
    for n in 0..80 {
        let r = Rig::leased().await;
        r.offline_writes(&["warm"]).await;
        // Queued without signing: the store refuses the signing transaction's commit.
        r.a.store.lock().unwrap().fail_after(2);
        assert!(r.driver.write(vec![post("q")]).await.is_err());
        r.a.store.lock().unwrap().clear_faults();
        assert_eq!(r.a.store.lock().unwrap().queued().unwrap().len(), 1);
        r.a.store.lock().unwrap().fail_after(n);
        let t = r.driver.tick().await;
        r.a.store.lock().unwrap().clear_faults();
        assert!(
            r.a.store.lock().unwrap().overwritten().unwrap().is_empty(),
            "fault {n} set the op aside"
        );
        if let Ok(Tick::Signed { commits: 1 }) = t {
            assert!(n > 0, "the first fault point must fail the tick");
            assert!(r.a.store.lock().unwrap().queued().unwrap().is_empty());
            return;
        }
        assert!(t.is_err(), "fault {n}: {t:?}");
        assert_eq!(
            r.a.store.lock().unwrap().queued().unwrap().len(),
            1,
            "fault {n}"
        );
    }
    panic!("never signed without a fault");
}

/// The identity call answered with an error is an error, not a cut-off.
#[tokio::test]
async fn identity_error_is_not_a_cut_off() {
    let a = Attached::ungranted().await;
    let fake = Fake::start(&[(
        "/control/v1/identity",
        Reply::Json(
            500,
            json!({"error": "InternalServerError", "message": "boom"}),
        ),
    )])
    .await;
    let c = a.client_at(&fake.url);
    let d = a.driver_with(c.clone(), a.replica_with(c));
    let e = d.tick().await.unwrap_err();
    assert!(e.to_string().contains("boom"), "{e}");
}

async fn fake_for(a: &Attached, grant: Reply) -> Fake {
    let id = identity_json(&a.client).await;
    Fake::start(&[
        ("/control/v1/identity", Reply::Json(200, id)),
        ("/control/v1/grant", grant),
    ])
    .await
}

/// A grant whose connection drops is "unreachable".
#[tokio::test]
async fn grant_cut_off_is_unreachable() {
    let a = Attached::ungranted().await;
    let fake = fake_for(&a, Reply::Drop).await;
    let c = a.client_at(&fake.url);
    let d = a.driver_with(c.clone(), a.replica_with(c));
    assert_eq!(d.tick().await.unwrap(), Tick::Unreachable);
    assert_eq!(fake.calls("/control/v1/grant"), 1);
}

/// A grant refused for any reason but a stale epoch is an error, tried once.
#[tokio::test]
async fn grant_refused_is_an_error_tried_once() {
    let a = Attached::ungranted().await;
    let fake = fake_for(
        &a,
        Reply::Json(400, json!({"error": "InvalidRequest", "message": "no"})),
    )
    .await;
    let c = a.client_at(&fake.url);
    let d = a.driver_with(c.clone(), a.replica_with(c));
    let t = tokio::time::timeout(std::time::Duration::from_secs(10), d.tick())
        .await
        .expect("the tick ends");
    assert!(t.is_err(), "{t:?}");
    assert_eq!(fake.calls("/control/v1/grant"), 1);
}

/// F3: which refusals of a queued op set it aside (the op itself is wrong) and which
/// leave it queued for the next tick (lease, auth, rate limits, server trouble).
#[tokio::test]
async fn queued_op_refusals_classified() {
    let cases = [
        (400, "InvalidRequest", true),
        (409, "Conflict", true),
        (404, "NotFound", true),
        (401, "AuthRequired", false),
        (403, "Forbidden", false),
        (408, "RequestTimeout", false),
        (429, "RateLimited", false),
        (500, "InternalServerError", false),
        (502, "UpstreamFailure", false),
        (503, "RepoReadOnly", false),
        (400, "RepoReadOnly", false),
    ];
    for (status, error, set_aside) in cases {
        let a = Attached::ungranted().await;
        let id = identity_json(&a.client).await;
        let fake = Fake::start(&[
            ("/control/v1/identity", Reply::Json(200, id)),
            ("/control/v1/grant", Reply::Json(200, json!({"epoch": 1}))),
            (
                "/control/v1/write",
                Reply::Json(status, json!({"error": error, "message": "refused"})),
            ),
        ])
        .await;
        a.store
            .lock()
            .unwrap()
            .transaction(|tx| tx.queue(&post("q"), 1))
            .unwrap();
        let c = a.client_at(&fake.url);
        let d = a.driver_with(c.clone(), a.replica_with(c));
        d.tick().await.unwrap();
        assert_eq!(fake.calls("/control/v1/write"), 1, "{status} {error}");
        let s = a.store.lock().unwrap();
        let queued = s.queued().unwrap().len();
        let lost = s.overwritten_entries().unwrap();
        if set_aside {
            assert_eq!(queued, 0, "{status} {error}");
            assert_eq!(lost.len(), 1, "{status} {error}");
            assert!(lost[0].1.as_deref().unwrap().contains("refused"));
        } else {
            assert_eq!(queued, 1, "{status} {error}");
            assert!(lost.is_empty(), "{status} {error}");
        }
    }
}

/// F6: a wait carried over from before the current lease was issued (an older one's)
/// says nothing about how long the current one binds: the new holder gets a full
/// window from now, not a floor reckoned from the older issue.
#[tokio::test]
async fn carried_wait_of_an_older_lease_is_not_used() {
    let mut r = Rig::leased().await;
    let older = r.driver.carry().await;
    r.clock().advance(13 * HOUR);
    assert!(matches!(
        r.driver.tick().await.unwrap(),
        Tick::Renewed { .. }
    ));
    let (_rt2, d2) = rebuilt_carrying(&mut r, older).await;
    let now = r.clock().now_micros();
    assert_eq!(
        d2.tick().await.unwrap(),
        Tick::Waiting {
            until: now + LENGTH + SKEW
        }
    );
}

/// A hand-back cut off at the grant, after the runtime's lease was issued, leaves only
/// the provisional record (the push landed): the next tick clears it and grants again
/// (mutants at 37d56e7). No follower runs: a follower that sees the pushed commits come
/// back on the firehose accepts the chain and clears the record itself (by design,
/// `replica.rs` "the device's own pushed commits come back once"), racing the
/// assertion that only the driver's next tick clears it.
#[tokio::test]
async fn hand_back_cut_off_at_the_grant_clears_the_record_next_tick() {
    let r = Rig::with_follower(false).await;
    assert!(matches!(
        r.driver.tick().await.unwrap(),
        Tick::Renewed { .. }
    ));
    r.offline_writes(&["p"]).await;
    r.a.rt.heal();
    let fake = Fake::start(&[
        ("*", Reply::Forward(r.a.rt.url.clone())),
        ("/control/v1/grant", Reply::Drop),
    ])
    .await;
    let c = r.a.client_at(&fake.url);
    let d = r.a.driver_with(c.clone(), r.a.replica_with(c));
    let t = d.tick().await;
    assert!(fake.calls("/control/v1/grant") > 0, "{t:?}");
    assert!(runtime_has(&r.a, "p").await, "the push landed");
    assert!(r
        .a
        .store
        .lock()
        .unwrap()
        .provisional_head()
        .unwrap()
        .is_some());
    fake.unset("/control/v1/grant");
    let t = d.tick().await.unwrap();
    assert!(matches!(t, Tick::Renewed { .. }), "{t:?}");
    assert_eq!(r.a.store.lock().unwrap().provisional_head().unwrap(), None);
    assert!(!r.a.client.identity().await.unwrap().needs_lease);
}

/// B1: a release the issuer recorded ends the old lease's claim, so the rebuilt
/// runtime's driver, carrying this process's issue record, leases at once: no
/// monotonic wait.
#[tokio::test]
async fn release_lifts_monotonic_wait() {
    let mut r = Rig::leased().await;
    r.clock().advance(HOUR);
    assert!(r.driver.issued().await.is_some());
    r.driver.hold_grants("a graceful failover").await.unwrap();
    let rel = r.driver.release_for_rotation().await.unwrap();
    assert!(matches!(rel, RotationRelease::Released(_)), "{rel:?}");
    assert!(r
        .a
        .store
        .lock()
        .unwrap()
        .issuer_state()
        .unwrap()
        .unwrap()
        .released());
    let carried = r.driver.carry().await;
    let (rt2, d2) = rebuilt_carrying(&mut r, carried).await;
    d2.release_grants("a graceful failover").await.unwrap();
    assert!(matches!(d2.tick().await.unwrap(), Tick::Renewed { .. }));
    assert!(!r.a.dev.client(&rt2).identity().await.unwrap().needs_lease);
}

/// B1: a new process (no issue record) after a recorded release keeps the release: it
/// neither starts a recovered window nor forgets the lease, and leases at once.
#[tokio::test]
async fn release_survives_daemon_restart() {
    let mut r = Rig::leased().await;
    r.clock().advance(HOUR);
    r.driver.hold_grants("a graceful failover").await.unwrap();
    let rel = r.driver.release_for_rotation().await.unwrap();
    assert!(matches!(rel, RotationRelease::Released(_)), "{rel:?}");
    // The rebuilt runtime's driver is a new one, as after a restart: no issue record.
    let (rt2, d2) = rebuilt(&mut r).await;
    assert!(d2.issued().await.is_none());
    d2.release_grants("a graceful failover").await.unwrap();
    assert!(matches!(d2.tick().await.unwrap(), Tick::Renewed { .. }));
    assert!(!r.a.dev.client(&rt2).identity().await.unwrap().needs_lease);
}

/// A4-R1: a recorded release ends the lease it names, not a recovered window entered
/// after it. Here another issuer (an older state restored elsewhere) leases the
/// runtime past the release; a new driver finds the unknown epoch and recovers. Cut
/// off, with the wall clock stepped past the window, it still queues: the window binds
/// on the monotonic clock.
#[tokio::test]
async fn recovered_window_after_a_release_binds_on_both_clocks() {
    let r = Rig::leased().await;
    r.clock().advance(HOUR);
    r.driver.hold_grants("a graceful failover").await.unwrap();
    let rel = r.driver.release_for_rotation().await.unwrap();
    assert!(matches!(rel, RotationRelease::Released(_)), "{rel:?}");
    r.driver
        .release_grants("a graceful failover")
        .await
        .unwrap();
    let mut other = r.a.issuer.clone();
    r.clock().advance(SEC);
    r.a.dev.grant(&r.a.rt, &mut other).await;
    let d2 = r.a.driver(r.a.replica());
    // The runtime holds the other issuer's lease: nothing to issue, but the unknown
    // epoch starts the recovered window.
    assert_eq!(d2.tick().await.unwrap(), Tick::Held);
    assert!(d2.status().await.unwrap().stale_state);
    r.a.rt.cut();
    assert_eq!(
        d2.write(vec![post("x")]).await.unwrap(),
        WriteOutcome::Queued
    );
    r.clock().step_wall((2 * LENGTH) as i64);
    assert!(matches!(d2.tick().await.unwrap(), Tick::Waiting { .. }));
    assert_eq!(d2.status().await.unwrap().provisional, 0);
    r.clock().step_wall(-((2 * LENGTH) as i64));
    r.clock().advance(LENGTH + SKEW);
    assert_eq!(d2.tick().await.unwrap(), Tick::Signed { commits: 1 });
}

/// B2: while grants are held, the runtime that released is not leased again, by this
/// driver or by a new one.
#[tokio::test]
async fn graceful_release_is_not_regranted() {
    let r = Rig::leased().await;
    r.driver.hold_grants("a graceful failover").await.unwrap();
    let rel = r.driver.release_for_rotation().await.unwrap();
    assert!(matches!(rel, RotationRelease::Released(_)), "{rel:?}");
    assert!(r.a.client.identity().await.unwrap().needs_lease);
    for _ in 0..2 {
        r.clock().advance(HOUR);
        assert!(matches!(
            r.driver.tick().await.unwrap(),
            Tick::GrantsHeld(_)
        ));
    }
    let d2 = r.a.driver(r.a.replica());
    assert!(matches!(d2.tick().await.unwrap(), Tick::GrantsHeld(_)));
    assert!(r.a.client.identity().await.unwrap().needs_lease);
}

/// Survey item 4: provisional commits are cleared only on evidence that the push
/// landed, never because the issuer no longer names the device. Forced here: the
/// device signed offline, then its issuer state is replaced by a recovered one (no
/// current lease, as after lost state or a lease-key change). The hand-back keeps the
/// commits until it has pushed them.
#[tokio::test]
async fn survey_4_provisional_commits_kept_when_the_issuer_names_no_holder() {
    use pdsswarm_core::crypto::PublicKey;
    use pdsswarm_core::lease::LeaseState;
    let r = Rig::with_follower(false).await;
    assert!(matches!(
        r.driver.tick().await.unwrap(),
        Tick::Renewed { .. }
    ));
    r.offline_writes(&["p"]).await;
    {
        let mut s = r.a.store.lock().unwrap();
        let old = s.issuer_state().unwrap().unwrap();
        let info = did_info(&r.a.dev);
        let now = r.clock().now_micros();
        let mut st = LeaseState::recovered(
            &info.did,
            info.rotation_keys.clone(),
            PublicKey::from_did_key(&info.atproto_key).unwrap(),
            *old.config(),
            now,
        );
        st.set_device_list(&s.device_list().unwrap().unwrap(), now)
            .unwrap();
        assert!(st.current().is_none());
        s.transaction(|tx| tx.set_issuer_state(&st)).unwrap();
    }
    r.a.rt.heal();
    let d = r.a.driver(r.a.replica());
    let t = d.tick().await;
    let kept =
        r.a.store
            .lock()
            .unwrap()
            .provisional_head()
            .unwrap()
            .is_some();
    assert!(
        kept || runtime_has(&r.a, "p").await,
        "the offline commit was dropped unpushed ({t:?})"
    );
    assert!(kept, "nothing was pushed yet: {t:?}");
}

/// Review S4: a hand-back cut after the lease went back to the runtime and before the
/// provisional record was cleared; the runtime then commits, and the device resyncs
/// (`adopt_runtime`) instead of following the pushed commits back. The record is
/// cleared on evidence: by the adoption when the adopted head's chain reaches the
/// last pushed commit (one runtime commit after it), or by the follower when it
/// passes over that commit as history (two runtime commits after it, so the chain
/// leaves the blocks the device holds). Queued writes are never held up for good.
#[tokio::test]
async fn review_provisional_record_after_a_cut_hand_back() {
    for late in [1usize, 2] {
        let mut found = false;
        for n in 0..60 {
            let r = Rig::with_follower(false).await;
            assert!(matches!(
                r.driver.tick().await.unwrap(),
                Tick::Renewed { .. }
            ));
            r.offline_writes(&["dev"]).await;
            r.a.rt.heal();
            r.a.store.lock().unwrap().fail_after(n);
            let first = r.driver.tick().await;
            r.a.store.lock().unwrap().clear_faults();
            if first.is_ok() {
                break;
            }
            let id = r.a.client.identity().await.unwrap();
            let (prov, holder) = {
                let s = r.a.store.lock().unwrap();
                (
                    s.provisional_head().unwrap().is_some(),
                    s.issuer_state()
                        .unwrap()
                        .unwrap()
                        .current()
                        .map(|c| c.holder.clone()),
                )
            };
            if !(prov && holder.as_deref() == Some(id.holder_id.as_str()) && !id.needs_lease) {
                continue;
            }
            found = true;
            assert!(runtime_has(&r.a, "dev").await, "the push landed");
            // The runtime, leased again, takes writes of its own.
            for i in 0..late {
                r.clock().advance(SEC);
                r.a.client
                    .write(&[post(&format!("late{i}"))], None)
                    .await
                    .unwrap();
            }
            let replica = r.a.replica();
            replica.adopt_runtime().await.unwrap();
            let kept = || {
                r.a.store
                    .lock()
                    .unwrap()
                    .provisional_head()
                    .unwrap()
                    .is_some()
            };
            let follow = if late == 1 {
                assert!(!kept(), "the adopted chain reaches the pushed commit");
                None
            } else {
                assert!(
                    kept(),
                    "no evidence yet: the chain leaves the device's blocks"
                );
                let f = Following::start(replica.clone());
                until("the follower passes the pushed commit", || !kept()).await;
                Some(f)
            };
            let d2 = r.a.driver(replica);
            r.clock().advance(31 * SEC);
            let t = d2.tick().await.unwrap();
            assert!(matches!(t, Tick::Held | Tick::Renewed { .. }), "{t:?}");
            let out = d2.write(vec![post("after")]).await.unwrap();
            assert!(matches!(out, WriteOutcome::Written(_)), "{out:?}");
            assert!(runtime_has(&r.a, "after").await);
            assert!(r.a.store.lock().unwrap().queued().unwrap().is_empty());
            if let Some(f) = follow {
                f.stop().await;
            }
            break;
        }
        assert!(
            found,
            "no fault point leaves the record with the runtime leased"
        );
    }
}

/// Review S4: while a kept record waits under the runtime's lease, queued writes are
/// flushed through the runtime on each tick, not held behind the record.
#[tokio::test]
async fn queued_writes_flush_while_a_record_waits_under_the_runtimes_lease() {
    for n in 0..60 {
        let r = Rig::with_follower(false).await;
        assert!(matches!(
            r.driver.tick().await.unwrap(),
            Tick::Renewed { .. }
        ));
        r.offline_writes(&["dev"]).await;
        r.a.rt.heal();
        r.a.store.lock().unwrap().fail_after(n);
        let first = r.driver.tick().await;
        r.a.store.lock().unwrap().clear_faults();
        if first.is_ok() {
            panic!("no fault point leaves the record with the runtime leased");
        }
        let id = r.a.client.identity().await.unwrap();
        let (prov, holder) = {
            let s = r.a.store.lock().unwrap();
            (
                s.provisional_head().unwrap().is_some(),
                s.issuer_state()
                    .unwrap()
                    .unwrap()
                    .current()
                    .map(|c| c.holder.clone()),
            )
        };
        if !(prov && holder.as_deref() == Some(id.holder_id.as_str()) && !id.needs_lease) {
            continue;
        }
        // The runtime moves on, so its head is not the pushed commit: no evidence.
        r.clock().advance(SEC);
        r.a.client.write(&[post("late")], None).await.unwrap();
        let d2 = r.a.driver(r.a.replica());
        let out = d2.write(vec![post("queued")]).await.unwrap();
        assert!(matches!(out, WriteOutcome::Queued), "{out:?}");
        r.clock().advance(31 * SEC);
        let t = d2.tick().await.unwrap();
        assert!(matches!(t, Tick::Held | Tick::Renewed { .. }), "{t:?}");
        assert!(
            r.a.store
                .lock()
                .unwrap()
                .provisional_head()
                .unwrap()
                .is_some(),
            "kept: no evidence"
        );
        assert!(r.a.store.lock().unwrap().queued().unwrap().is_empty());
        assert!(runtime_has(&r.a, "queued").await);
        return;
    }
    panic!("no fault point leaves the record with the runtime leased");
}

/// A stored 24 h recovered window (current = none), as attach leaves it.
fn store_recovered_window(a: &Attached) {
    let mut st = pdsswarm_core::lease::LeaseState::recovered(
        DID,
        vec![a.dev.vault.public_keys().rotation],
        a.dev.vault.repo_signer().public(),
        LeaseConfig::default(),
        a.dev.clock.now_micros(),
    );
    st.set_device_list(&a.dev.device_list_at(1), a.dev.clock.now_micros())
        .unwrap();
    a.store
        .lock()
        .unwrap()
        .transaction(|tx| tx.set_issuer_state(&st))
        .unwrap();
}

/// A4-R10: a restart onto a shorter lease (always-on turned on) inside a stored 24 h
/// recovered window keeps the window's length on the monotonic clock: 21 min in, with
/// the wall clock stepped past the window, nothing is leased.
#[tokio::test]
async fn a_shorter_lease_does_not_shorten_a_stored_recovered_window() {
    let a = Attached::ungranted_with(false).await;
    store_recovered_window(&a);
    let d = a.driver_cfg(a.client.clone(), a.replica(), LeaseConfig::with_renewer());
    a.dev.clock.advance(21 * 60 * SEC);
    a.dev.clock.step_wall((2 * LENGTH) as i64);
    let tick = d.tick().await.unwrap();
    assert!(matches!(tick, Tick::Waiting { .. }), "{tick:?}");
    assert!(a.client.identity().await.unwrap().needs_lease);
}

/// A4-R10, with the wall clock stepped past the window before the restart: the window
/// entered again runs the stored 24 h, not the new 15 min.
#[tokio::test]
async fn a_shorter_lease_after_a_wall_step_still_waits_the_stored_window() {
    let a = Attached::ungranted_with(false).await;
    store_recovered_window(&a);
    a.dev.clock.step_wall((2 * LENGTH) as i64);
    let d = a.driver_cfg(a.client.clone(), a.replica(), LeaseConfig::with_renewer());
    a.dev.clock.advance(16 * 60 * SEC);
    let tick = d.tick().await.unwrap();
    assert!(matches!(tick, Tick::Waiting { .. }), "{tick:?}");
    // A second restart, still inside the window, reads the stored state: no shorter.
    drop(d);
    let d = a.driver_cfg(a.client.clone(), a.replica(), LeaseConfig::with_renewer());
    a.dev.clock.advance(16 * 60 * SEC);
    let tick = d.tick().await.unwrap();
    assert!(matches!(tick, Tick::Waiting { .. }), "{tick:?}");
    assert!(a.client.identity().await.unwrap().needs_lease);
}

/// A4-R13: a restart onto the always-on config renews the runtime with a 15 min lease
/// the runtime never takes (its grant lost; or refused, its clock behind the device's
/// stepped one), so it signs on under its 24 h lease. That renewal does not lower the
/// floor of the 24 h claim: 16 min later, cut off, the device does not sign.
#[tokio::test]
async fn a_shorter_renewal_never_lowers_the_floor_of_a_longer_lease() {
    let r = Rig::leased().await;
    let fake = Fake::start(&[
        ("*", Reply::Forward(r.a.rt.url.clone())),
        ("/control/v1/grant", Reply::Drop),
    ])
    .await;
    let c = r.a.client_at(&fake.url);
    let d =
        r.a.driver_cfg(c.clone(), r.a.replica_with(c), LeaseConfig::with_renewer());
    r.clock().step_wall(LENGTH as i64);
    let t = d.tick().await;
    assert!(fake.calls("/control/v1/grant") > 0, "{t:?}");
    let stored = r.a.store.lock().unwrap().issuer_state().unwrap().unwrap();
    let cur = stored.current().unwrap();
    assert_eq!(
        cur.expires - cur.not_before,
        15 * 60 * SEC,
        "the renewal is 15 min"
    );
    r.clock().advance(16 * 60 * SEC);
    fake.set("*", Reply::Drop);
    assert!(d.lease_bound().await.unwrap().is_some());
    let out = d.write(vec![post("x")]).await.unwrap();
    assert_eq!(out, WriteOutcome::Queued);
}

/// The bound for setting the runtime aside is its lease's end to the instant (the
/// stored bound, by the wall clock, when that is behind), and the hold waits for it:
/// before, the bound and no hold; at the end, nothing binds and the grants are held.
#[tokio::test]
async fn the_set_aside_bound_is_the_lease_end_and_holds_only_after_it() {
    let r = Rig::leased().await;
    let stored = r.a.store.lock().unwrap().issuer_state().unwrap().unwrap();
    let end = stored.binds_until().unwrap();
    assert!(end > r.clock().now_micros());
    assert_eq!(r.driver.lease_bound().await.unwrap(), Some(end));
    r.clock().step_wall(-(HOUR as i64));
    assert_eq!(r.driver.lease_bound().await.unwrap(), Some(end));
    assert_eq!(
        r.driver
            .hold_grants_unless_bound("set aside")
            .await
            .unwrap(),
        Some(end)
    );
    assert_eq!(r.a.store.lock().unwrap().grants_held().unwrap(), None);
    r.clock().step_wall(HOUR as i64);
    let now = r.clock().now_micros();
    r.clock().advance(end - now);
    assert_eq!(r.driver.lease_bound().await.unwrap(), None);
    assert_eq!(
        r.driver
            .hold_grants_unless_bound("set aside")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        r.a.store.lock().unwrap().grants_held().unwrap().as_deref(),
        Some("set aside")
    );
}

/// A confirmed rotation is recorded in both stored lease states: releases verify with
/// the new key, and no earlier lease binds.
#[tokio::test]
async fn rotate_states_records_the_rotation_in_both_states() {
    use pdsswarm_core::crypto::{KeyAlg, SigningKey};
    let r = Rig::leased().await;
    assert!(r.driver.lease_bound().await.unwrap().is_some());
    let new = SigningKey::from_bytes(KeyAlg::K256, &[77; 32])
        .unwrap()
        .public();
    let at = r.clock().now_micros();
    r.driver.rotate_states(new.clone(), at).await.unwrap();
    {
        let st = r.a.store.lock().unwrap();
        let issuer = st.issuer_state().unwrap().unwrap();
        let holder = st.holder_state().unwrap().unwrap();
        assert_eq!(issuer.repo_key(), new.to_did_key());
        assert_eq!(holder.repo_key(), new.to_did_key());
        assert!(issuer.ended_by_rotation());
    }
    assert_eq!(r.driver.lease_bound().await.unwrap(), None);
}

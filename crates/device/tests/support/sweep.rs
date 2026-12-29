//! A crash sweep: run an operation cut off at each store fault point in turn, finish it
//! with the next run, and check what is left (the loop `teardown.rs` began with,
//! generalised).
//!
//! For `k` in 0..: set up, arm `fail_after(k)`, run, disarm. If the fault never fired,
//! the run must have succeeded: check, and stop (there must have been more than
//! `min_points` points). Otherwise call `resume` (the next run: it resumes a journal if
//! one exists, or runs the operation again), which must succeed, then check.
//!
//! With `double`, each cut is also followed by a second cut on the resumed run, at
//! each of its fault points `j`, and a third run that must finish.
//!
//! Every failure names the sweep, `k` and `j`.

use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use pdsswarm_device::client::RuntimeClient;
use pdsswarm_device::identity::{self, Ctx};
use pdsswarm_device::lease_driver::LeaseDriver;
use pdsswarm_device::store::Store;
use pdsswarm_device::tty::Tty;

use super::identity::World;
use super::invariants::{at_rest, RecordingTty, RestView};

/// Where a sweep is when it checks.
#[derive(Clone, Copy, Debug)]
pub struct At {
    pub k: u64,
    pub j: Option<u64>,
}

/// How many fault points a sweep found on its first run, and how many runs it made.
#[derive(Clone, Copy, Debug)]
pub struct Swept {
    pub points: u64,
    pub runs: u64,
}

pub struct Sweep<'n> {
    pub name: &'n str,
    pub double: bool,
    /// The sweep fails if it finds this many fault points or fewer.
    pub min_points: u64,
}

impl Sweep<'_> {
    pub fn new(name: &str, double: bool) -> Sweep<'_> {
        Sweep {
            name,
            double,
            min_points: 3,
        }
    }

    pub fn min_points(mut self, n: u64) -> Self {
        self.min_points = n;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run<S, Fut>(
        &self,
        setup: impl Fn() -> Fut,
        store: impl Fn(&S) -> Arc<Mutex<Store>>,
        run: impl for<'a> Fn(&'a S) -> BoxFuture<'a, Result<(), String>>,
        resume: impl for<'a> Fn(&'a S) -> BoxFuture<'a, Result<(), String>>,
        check: impl Fn(&S, At),
    ) -> Swept
    where
        Fut: Future<Output = S>,
    {
        let name = self.name;
        // Double sweeps take turns within a test binary: side by side they run a host out
        // of ephemeral ports (P1 in the phase-0 ledger) and starve each other's runtimes.
        let _turn = match self.double {
            true => Some(DOUBLE_SWEEPS.lock().await),
            false => None,
        };
        let mut runs = 0;
        // Run `f` cut at fault point `n`: its result, and whether the fault fired.
        let cut = |s: &S, n: u64| {
            let st = store(s);
            st.lock().unwrap().fail_after(n);
            st
        };
        let fired = |st: &Arc<Mutex<Store>>| {
            let st = st.lock().unwrap();
            let fired = !st.faults_pending();
            st.clear_faults();
            fired
        };
        let checked = |s: &S, at: At| {
            if let Err(e) = catch_unwind(AssertUnwindSafe(|| check(s, at))) {
                let msg = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                panic!("sweep {name}: k {} j {:?}: {msg}", at.k, at.j);
            }
        };
        for k in 0.. {
            let s = setup().await;
            let st = cut(&s, k);
            let first = run(&s).await;
            runs += 1;
            if !fired(&st) {
                first.unwrap_or_else(|e| panic!("sweep {name}: uncut run failed: {e}"));
                checked(&s, At { k, j: None });
                assert!(k > self.min_points, "sweep {name}: only {k} fault points");
                return Swept { points: k, runs };
            }
            resume(&s).await.unwrap_or_else(|e| {
                panic!("sweep {name}: k {k}: resume failed: {e} (first {first:?})")
            });
            runs += 1;
            checked(&s, At { k, j: None });
            if !self.double {
                continue;
            }
            for j in 0.. {
                // Late in a run the count of store writes can vary with timing (a
                // daemon switched to the new runtime writes its lease ticks too): a
                // few fresh stacks before the point counts as gone.
                let mut again = None;
                for _ in 0..3 {
                    let s = setup().await;
                    let st = cut(&s, k);
                    let r = run(&s).await;
                    runs += 1;
                    if fired(&st) {
                        again = Some(s);
                        break;
                    }
                    r.unwrap_or_else(|e| panic!("sweep {name}: k {k}: uncut run failed: {e}"));
                }
                let s = again.unwrap_or_else(|| panic!("sweep {name}: k {k} did not fire again"));
                let st = cut(&s, j);
                let second = resume(&s).await;
                runs += 1;
                if !fired(&st) {
                    second.unwrap_or_else(|e| {
                        panic!("sweep {name}: k {k} j {j}: uncut resume failed: {e}")
                    });
                    checked(&s, At { k, j: Some(j) });
                    break;
                }
                resume(&s).await.unwrap_or_else(|e| {
                    panic!("sweep {name}: k {k} j {j}: resume failed: {e} (second {second:?})")
                });
                runs += 1;
                checked(&s, At { k, j: Some(j) });
            }
        }
        unreachable!()
    }
}

static DOUBLE_SWEEPS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A device world for sweeping identity operations: a strict PLC client (it submits
/// only what was confirmed) and a terminal that confirms and records.
pub struct IdRig {
    pub w: World,
    pub tty: Arc<RecordingTty>,
    /// Log entries made before the sweep's operation.
    pub from_op: usize,
    pub runtime: Option<Arc<RuntimeClient>>,
    pub lease: Option<Arc<LeaseDriver>>,
}

impl IdRig {
    pub fn new(w: World) -> IdRig {
        let from_op = if w.did.is_empty() {
            0
        } else {
            w.plc.ops(&w.did).len()
        };
        IdRig {
            w,
            tty: Arc::new(RecordingTty::default()),
            from_op,
            runtime: None,
            lease: None,
        }
    }

    pub fn ctx(&self) -> Ctx {
        let mut c = self
            .w
            .ctx_with(self.runtime.clone(), Some(self.tty.clone() as Arc<dyn Tty>));
        c.plc = c.plc.strict();
        c.lease = self.lease.clone();
        c
    }

    /// The DID: the world's, or the one the store has made.
    pub fn did(&self) -> String {
        self.w
            .identity()
            .map(|i| i.did)
            .unwrap_or_else(|| self.w.did.clone())
    }

    pub fn view(&self) -> RestView {
        RestView::of_world(&self.w).confirmed_by(&self.tty, self.from_op)
    }

    /// The invariants at rest.
    pub fn check(&self) {
        at_rest(&self.w.store, &self.w.plc, &self.did(), &self.view());
    }

    /// The daemon's resume of the identity journal: it must finish something.
    pub async fn resume(&self) -> Result<(), String> {
        match identity::resume(&self.ctx()).await {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err("no journal to resume".into()),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn journalled(&self) -> bool {
        self.w.journal().is_some()
    }

    /// The sweep's armed fault has not fired yet: a failure so far was not the cut.
    pub fn not_cut(&self) -> bool {
        self.w.store.lock().unwrap().faults_pending()
    }
}

/// `Ok(())` or the error's text.
pub fn text<T, E: std::fmt::Display>(r: Result<T, E>) -> Result<(), String> {
    r.map(|_| ()).map_err(|e| e.to_string())
}

/// Await `f` inside a sweep's synchronous `check` (the test runs multi-threaded).
pub fn block<F: Future>(f: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}

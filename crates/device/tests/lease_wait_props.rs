//! The lease driver's decisions before it issues ([`LeaseWait`] over a real
//! [`LeaseState`]), over random sequences of issues and renewals to two runtimes,
//! takeovers by the device, releases (recorded or lost), repo-key rotations, config
//! changes (length and skew), restarts (a new process loading the store), in-process
//! switches and rebuilds, a runtime showing a lease the state never issued (the epoch
//! check), the store changed behind the driver before a switch or restart (a recovered
//! window entered, as a primary change does, or a lease issued), wall-clock steps
//! either way, and real time passing.
//!
//! The device's monotonic clock is true time. The oracle is the ground truth, kept
//! by the test, not by `lease_driver.rs`: every lease issued could be valid until its
//! issue plus its own length plus skew, by true time, unless a release the issuer
//! recorded or a rotation ended it; a lost state's unknown lease (the store starts
//! empty) could be valid for one default window. The device must never issue to a
//! new holder, nor take the lease itself, while a lease to another holder could be
//! valid; and its bound for setting a runtime aside (`LeaseDriver::lease_bound`) is
//! never `None` while a lease to a runtime could be valid. And a switch or rebuild in
//! the same process, onto the store its driver left, changes no decision: the
//! replacing driver waits exactly as the one it replaces would have.

use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::devices::{Device, DeviceList, DeviceListBody, DEVICE_LIST_TYPE};
use pdsswarm_core::lease::{
    LeaseBody, LeaseConfig, LeaseState, Release, ReleaseBody, DEFAULT_LEASE_NO_RENEWER,
    DEFAULT_LEASE_WITH_RENEWER, DEFAULT_SKEW_MARGIN, RELEASE_TYPE,
};
use pdsswarm_core::tid::MAX_FUTURE_SKEW;
use pdsswarm_device::lease_driver::{issue_config, LeaseWait};
use proptest::prelude::*;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const T: u64 = 1_700_000_000_000_000;
const SEC: u64 = 1_000_000;
const HOUR: u64 = 3600 * SEC;
const SKEW: u64 = DEFAULT_SKEW_MARGIN;
const LONG: u64 = DEFAULT_LEASE_NO_RENEWER;
const SHORT: u64 = DEFAULT_LEASE_WITH_RENEWER;
const DEV: &str = "device";
const RT: [&str; 2] = ["runtime-a", "runtime-b"];
const GHOST: &str = "a lost state's holder";

#[derive(Clone, Debug)]
enum Act {
    /// Lease runtime `to` (a grant or a renewal); `delivered`: the runtime took it.
    /// The runtime reports `MAXES[max]` as its longest lease, which the device adopts
    /// first (decision 7, 2026-12-28).
    Issue {
        to: usize,
        delivered: bool,
        max: usize,
    },
    /// The device takes the lease for itself, to sign while cut off.
    Takeover,
    /// Runtime `from` releases the lease it holds; `delivered`: the issuer records it.
    Release {
        from: usize,
        delivered: bool,
    },
    /// A repo-key rotation lands.
    Rotate,
    /// The next driver runs on the short (always-on) config or the default, with
    /// skew margin `SKEWS[skew]`.
    Config {
        short: bool,
        skew: usize,
    },
    /// The runtime shows an epoch above every one the state knows: a lease from lost
    /// or older state (the driver's epoch check).
    Observe,
    /// The store is changed behind the driver, then a new driver loads it: by a
    /// restart, or by a switch carrying the old driver's wait.
    External {
        change: Change,
        restart: bool,
    },
    /// A new process: the driver loads the store.
    Restart,
    /// A switch or rebuild in the same process: the driver is replaced.
    Switch,
    StepWall {
        delta: i64,
    },
    Advance {
        micros: u64,
    },
}

#[derive(Clone, Debug)]
enum Change {
    /// A recovered window entered, as a primary change does (`set_rotation_keys`).
    Recovery,
    /// A lease issued to runtime `to` by the stored state's own rules.
    Issue { to: usize },
}

const SKEWS: [u64; 3] = [SKEW, 10 * SEC, 60 * SEC];

/// What a runtime reports as its longest lease: nothing (older than 0.4.0), a lie too
/// small to use, a 15 min or 24 h runtime's, and a lie too large to matter.
const MAXES: [Option<u64>; 5] = [
    None,
    Some(1),
    Some(SHORT + SKEW),
    Some(LONG + SKEW),
    Some(u64::MAX),
];

fn arb_advance() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(SEC),
        Just(SKEW),
        Just(SHORT),
        Just(SHORT + SKEW),
        Just(SHORT + SKEW + SEC),
        Just(HOUR),
        Just(LONG),
        Just(LONG + SKEW),
        Just(LONG + SKEW + MAX_FUTURE_SKEW),
        0..2 * LONG,
    ]
}

fn arb_delta() -> impl Strategy<Value = i64> {
    let (h, l) = (HOUR as i64, LONG as i64);
    prop_oneof![
        Just(-l - h),
        Just(-l),
        Just(-2 * h),
        Just(-h),
        Just(h),
        Just(2 * h),
        Just(l),
        Just(l + h),
        -2 * l..=2 * l,
    ]
}

fn arb_act() -> impl Strategy<Value = Act> {
    prop_oneof![
        4 => (0..2usize, any::<bool>(), 0..MAXES.len())
            .prop_map(|(to, delivered, max)| Act::Issue { to, delivered, max }),
        2 => Just(Act::Takeover),
        1 => (0..2usize, any::<bool>())
            .prop_map(|(from, delivered)| Act::Release { from, delivered }),
        1 => Just(Act::Rotate),
        1 => (any::<bool>(), 0..3usize).prop_map(|(short, skew)| Act::Config { short, skew }),
        1 => Just(Act::Observe),
        1 => (
            prop_oneof![Just(Change::Recovery), (0..2usize).prop_map(|to| Change::Issue { to })],
            any::<bool>(),
        )
            .prop_map(|(change, restart)| Act::External { change, restart }),
        1 => Just(Act::Restart),
        1 => Just(Act::Switch),
        2 => arb_delta().prop_map(|delta| Act::StepWall { delta }),
        4 => arb_advance().prop_map(|micros| Act::Advance { micros }),
    ]
}

fn arb_acts() -> impl Strategy<Value = Vec<Act>> {
    proptest::collection::vec(arb_act(), 0..=40)
}

/// Acts that start past the first recovered window with runtime A leased.
fn arb_from_leased() -> impl Strategy<Value = Vec<Act>> {
    proptest::collection::vec(arb_act(), 0..=38).prop_map(|rest| {
        let mut acts = vec![
            Act::Advance {
                micros: LONG + SKEW,
            },
            Act::Issue {
                to: 0,
                delivered: true,
                max: 0,
            },
        ];
        acts.extend(rest);
        acts
    })
}

fn key(alg: KeyAlg, b: u8) -> SigningKey {
    SigningKey::from_bytes(alg, &[b; 32]).unwrap()
}

fn did_key(k: &SigningKey) -> String {
    k.public().to_did_key()
}

/// The repo key of generation `g`: each rotation moves to the next.
fn repo_key(g: u8) -> SigningKey {
    key(KeyAlg::K256, 20 + g)
}

fn cfg(short: bool, skew: usize) -> LeaseConfig {
    LeaseConfig {
        length_micros: if short { SHORT } else { LONG },
        skew_margin_micros: SKEWS[skew],
    }
}

/// A lease issued, and until when (true time) it could be valid.
#[derive(Debug)]
struct Truth {
    holder: String,
    epoch: u64,
    until: u64,
    ended: bool,
}

struct Sim {
    lease_key: SigningKey,
    clock: FakeClock,
    /// The issuer state as stored: what a new driver loads.
    store: String,
    issuer: LeaseState,
    wait: LeaseWait,
    cfg: LeaseConfig,
    next_cfg: LeaseConfig,
    gen: u8,
    /// What each runtime holds, with the repo-key generation it signs with.
    held: [Option<(LeaseBody, u8)>; 2],
    truth: Vec<Truth>,
    log: Vec<String>,
}

impl Sim {
    /// A device whose store has no issuer state: it starts recovered, as the driver
    /// does, and an unknown lease may be valid for one default window.
    fn new() -> Sim {
        let primary = key(KeyAlg::P256, 1);
        let lease_key = key(KeyAlg::P256, 7);
        let rotation = vec![did_key(&primary), did_key(&key(KeyAlg::P256, 2))];
        let clock = FakeClock::new(T);
        let c = cfg(false, 0);
        let mut issuer = LeaseState::recovered(DID, rotation, repo_key(0).public(), c, T);
        let list = DeviceList::sign(
            DeviceListBody {
                ty: DEVICE_LIST_TYPE.into(),
                did: DID.into(),
                version: 1,
                devices: vec![Device {
                    id: DEV.into(),
                    control_key: did_key(&key(KeyAlg::P256, 10)),
                }],
                lease_key: did_key(&lease_key),
                issuer: did_key(&primary),
            },
            &primary,
        )
        .unwrap();
        issuer.set_device_list(&list, T).unwrap();
        let wait = LeaseWait::load(&mut issuer, &c, T, clock.monotonic_micros(), None);
        let store = serde_json::to_string(&issuer).unwrap();
        Sim {
            lease_key,
            clock,
            store,
            issuer,
            wait,
            cfg: c,
            next_cfg: c,
            gen: 0,
            held: [None, None],
            truth: vec![Truth {
                holder: GHOST.into(),
                epoch: 0,
                until: LONG + SKEW,
                ended: false,
            }],
            log: vec![],
        }
    }

    fn persist(&mut self) {
        self.store = serde_json::to_string(&self.issuer).unwrap();
    }

    fn loaded(&self) -> LeaseState {
        serde_json::from_str(&self.store).unwrap()
    }

    fn until(&self, holder: &str, now: u64, mono: u64) -> Option<u64> {
        self.wait.until(&self.issuer, holder, DEV, now, mono)
    }

    /// Issue to `holder` as the driver would: only when its wait allows, then by the
    /// issuer state's own rules. The lease issued, if any.
    fn issue(&mut self, holder: &str) -> Result<Option<LeaseBody>, String> {
        let (now, mono) = (self.clock.now_micros(), self.clock.monotonic_micros());
        if self.until(holder, now, mono).is_some() {
            return Ok(None);
        }
        let before = self.issuer.clone();
        let Ok(lease) = self.issuer.issue(holder, now, None, &self.lease_key) else {
            return Ok(None);
        };
        self.wait.issued(&before, &lease.body, mono);
        self.persist();
        let b = lease.body;
        // The property: no lease to another holder could still be valid.
        for t in &self.truth {
            if !t.ended && t.holder != holder && t.holder != DEV && mono < t.until {
                return Err(format!(
                    "issued epoch {} to {holder} at {mono} µs while {}'s epoch {} could be \
                     valid until {} µs",
                    b.epoch, t.holder, t.epoch, t.until
                ));
            }
        }
        // B2-P2: never too short to renew.
        let skew = self.issuer.config().skew_margin_micros;
        if b.expires.saturating_sub(b.not_before) < 2 * skew {
            return Err(format!("issued {b:?}, shorter than two skews ({skew} µs)"));
        }
        let span = b.expires.saturating_sub(b.not_before) + b.skew_micros;
        self.truth.push(Truth {
            holder: holder.into(),
            epoch: b.epoch,
            until: mono + span,
            ended: false,
        });
        Ok(Some(b))
    }

    /// Adopt the config the driver's tick would against a runtime reporting `max`
    /// (decision 7): the waits for every holder are unchanged, and the set-aside bound
    /// never goes down.
    fn adopt(&mut self, max: Option<u64>) -> Result<(), String> {
        let (now, mono) = (self.clock.now_micros(), self.clock.monotonic_micros());
        let before = (
            self.decisions(),
            self.wait.bound(&self.issuer, DEV, now, mono),
        );
        let want = issue_config(&self.cfg, self.issuer.config(), max);
        if self.issuer.adopt_config(want) {
            self.persist();
        }
        let after = (
            self.decisions(),
            self.wait.bound(&self.issuer, DEV, now, mono),
        );
        if before.0 != after.0 {
            return Err(format!(
                "adopting {want:?} changed the waits: before {:?}, after {:?}",
                before.0, after.0
            ));
        }
        if before.1 > after.1 {
            return Err(format!(
                "adopting {want:?} lowered the bound: {:?} to {:?}",
                before.1, after.1
            ));
        }
        Ok(())
    }

    /// A lease this state never issued, seen now: it could run one window of
    /// `state`'s longest config from now.
    fn ghost(&mut self, state: &LeaseState) {
        let b = state.bound_config();
        let mono = self.clock.monotonic_micros();
        self.truth.push(Truth {
            holder: GHOST.into(),
            epoch: 0,
            until: mono + b.length_micros + b.skew_margin_micros,
            ended: false,
        });
    }

    /// The bound for setting a runtime aside is never before a lease to a runtime
    /// could stop being valid (as a wall time now): never `None` while one could be.
    fn check_bound(&self) -> Result<(), String> {
        let (now, mono) = (self.clock.now_micros(), self.clock.monotonic_micros());
        let bound = self.wait.bound(&self.issuer, DEV, now, mono);
        for t in &self.truth {
            if t.ended || t.holder == DEV || mono >= t.until {
                continue;
            }
            let end = now + (t.until - mono);
            if bound.is_none_or(|b| b < end) {
                return Err(format!(
                    "bound {bound:?} at {now} µs (mono {mono}) while {}'s epoch {} could be \
                     valid until {end} µs",
                    t.holder, t.epoch
                ));
            }
        }
        Ok(())
    }

    /// A new driver on the store: by a restart, or by a switch carrying this one's
    /// wait. A switch onto the store this driver left (`check`) changes no decision.
    fn reload(&mut self, restart: bool, check: bool) -> Result<(), String> {
        let (now, mono) = (self.clock.now_micros(), self.clock.monotonic_micros());
        let same = check && self.next_cfg == self.cfg;
        let before = self.decisions();
        let mut issuer = self.loaded();
        let carried = (!restart).then(|| self.wait.clone());
        self.wait = LeaseWait::load(&mut issuer, &self.next_cfg, now, mono, carried);
        self.issuer = issuer;
        self.cfg = self.next_cfg;
        self.persist();
        if same && !restart {
            let after = self.decisions();
            if before != after {
                return Err(format!(
                    "a switch changed the waits: before {before:?}, after {after:?}"
                ));
            }
        }
        Ok(())
    }

    /// The decisions for every holder at a few instants ahead, for comparing waits.
    fn decisions(&self) -> Vec<Option<u64>> {
        let (now, mono) = (self.clock.now_micros(), self.clock.monotonic_micros());
        let ahead = [
            0,
            1,
            SKEW,
            SHORT + SKEW,
            HOUR,
            LONG,
            LONG + SKEW,
            LONG + SKEW + MAX_FUTURE_SKEW + 1,
            2 * LONG,
        ];
        let mut out = vec![];
        for d in ahead {
            for h in [RT[0], RT[1], DEV] {
                out.push(self.until(h, now + d, mono + d));
            }
        }
        out
    }

    fn step(&mut self, act: &Act) -> Result<(), String> {
        self.log.push(format!("{act:?}"));
        match act {
            Act::Issue { to, delivered, max } => {
                let holder = RT[*to];
                self.adopt(MAXES[*max])?;
                // The device hands the lease back before it leases a runtime: it
                // releases its own first (`release_and_regrant`).
                if self.issuer.current().is_some_and(|c| c.holder == DEV) {
                    let cur = self.issuer.current().unwrap().clone();
                    let r = release(&cur, self.gen);
                    self.issuer.record_release(&r).unwrap();
                    self.persist();
                }
                if let Some(b) = self.issue(holder)? {
                    if *delivered {
                        self.held[*to] = Some((b, self.gen));
                    }
                }
            }
            Act::Takeover => {
                self.issue(DEV)?;
            }
            Act::Release { from, delivered } => {
                if let Some((b, gen)) = self.held[*from].take() {
                    // A release lost on the way changes nothing at the issuer; the
                    // runtime has stopped all the same.
                    if *delivered && self.issuer.record_release(&release(&b, gen)).is_ok() {
                        self.persist();
                        // The holder took `b`, the issuer's latest: it signs under
                        // none of its leases any more.
                        for t in &mut self.truth {
                            if t.holder == RT[*from] {
                                t.ended = true;
                            }
                        }
                    }
                }
            }
            Act::Rotate => {
                self.gen += 1;
                let now = self.clock.now_micros();
                self.issuer
                    .rotate_repo_key(repo_key(self.gen).public(), now);
                self.wait.rotated();
                self.persist();
                for t in &mut self.truth {
                    t.ended = true;
                }
                self.held = [None, None];
            }
            Act::Config { short, skew } => self.next_cfg = cfg(*short, *skew),
            Act::Observe => {
                // After a rotation no earlier lease binds, known or not.
                if !self.issuer.ended_by_rotation() {
                    let state = self.issuer.clone();
                    self.ghost(&state);
                    let (now, mono) = (self.clock.now_micros(), self.clock.monotonic_micros());
                    self.wait
                        .observed_unknown(&mut self.issuer, &self.cfg, now, mono);
                    self.persist();
                }
            }
            Act::External { change, restart } => {
                let mut stored = self.loaded();
                let (now, mono) = (self.clock.now_micros(), self.clock.monotonic_micros());
                match change {
                    Change::Recovery => {
                        let state = stored.clone();
                        self.ghost(&state);
                        let length = stored.config().length_micros;
                        stored.enter_recovery(now, length);
                    }
                    Change::Issue { to } => {
                        // Another driver's decision, taken correctly (no other lease
                        // could be valid): only what this one then does is checked.
                        let clear = !self.truth.iter().any(|t| {
                            !t.ended && t.holder != RT[*to] && t.holder != DEV && mono < t.until
                        });
                        let issued = clear
                            .then(|| stored.issue(RT[*to], now, None, &self.lease_key).ok())
                            .flatten();
                        if let Some(l) = issued {
                            let b = l.body;
                            let span = b.expires.saturating_sub(b.not_before) + b.skew_micros;
                            self.truth.push(Truth {
                                holder: RT[*to].into(),
                                epoch: b.epoch,
                                until: mono + span,
                                ended: false,
                            });
                            self.held[*to] = Some((b, self.gen));
                        }
                    }
                }
                self.store = serde_json::to_string(&stored).unwrap();
                self.reload(*restart, false)?;
            }
            Act::Restart => self.reload(true, false)?,
            Act::Switch => self.reload(false, true)?,
            Act::StepWall { delta } => self.clock.step_wall(*delta),
            Act::Advance { micros } => self.clock.advance(*micros),
        }
        self.check_bound()
    }
}

/// `body`'s holder's release of it, signed with repo key generation `gen`.
fn release(body: &LeaseBody, gen: u8) -> Release {
    Release::sign(
        ReleaseBody {
            ty: RELEASE_TYPE.into(),
            did: DID.into(),
            holder: body.holder.clone(),
            epoch: body.epoch,
            last_rev: None,
        },
        &repo_key(gen),
    )
    .unwrap()
}

fn run(acts: &[Act]) -> Result<(), TestCaseError> {
    let mut sim = Sim::new();
    for act in acts {
        if let Err(e) = sim.step(act) {
            return Err(TestCaseError::fail(format!("{e}\nafter {:#?}", sim.log)));
        }
    }
    Ok(())
}

proptest! {
    #[test]
    fn the_device_never_leases_over_a_live_lease(acts in arb_acts()) {
        run(&acts)?;
    }

    #[test]
    fn the_device_never_leases_over_a_live_lease_once_leased(acts in arb_from_leased()) {
        run(&acts)?;
    }
}

fn sim_after(acts: &[Act]) -> Sim {
    let mut sim = Sim::new();
    for act in acts {
        sim.step(act)
            .unwrap_or_else(|e| panic!("{e}\nafter {:#?}", sim.log));
    }
    sim
}

/// A4-R15: a window entered behind the driver 30 s after the first (both its bound and
/// its count move) is entered by the switch, not taken for the first.
#[test]
fn a_switch_enters_a_window_entered_behind_it() {
    run(&[
        Act::Advance { micros: 30 * SEC },
        Act::External {
            change: Change::Recovery,
            restart: false,
        },
        Act::StepWall { delta: HOUR as i64 },
        Act::Advance { micros: LONG },
    ])
    .unwrap();
}

/// A4-R15: a window entered behind the driver under a wall clock stepped back leaves
/// the stored bound as it was; its count still shows it, and the switch enters it.
#[test]
fn a_switch_enters_a_window_whose_bound_did_not_move() {
    let back = (LONG + HOUR) as i64;
    run(&[
        Act::Advance { micros: LONG },
        Act::StepWall { delta: -back },
        Act::External {
            change: Change::Recovery,
            restart: false,
        },
        Act::StepWall { delta: back },
        Act::Advance { micros: 30 * SEC },
    ])
    .unwrap();
}

/// A recovered state on the short config, its window entered on the long one at
/// (`T`, mono 0): the window's floor is one long window, past what the short config's
/// cap alone allows.
fn entered_long() -> (LeaseState, LeaseWait) {
    let rotation = vec![did_key(&key(KeyAlg::P256, 1))];
    let mut issuer = LeaseState::recovered(DID, rotation, repo_key(0).public(), cfg(true, 0), T);
    let wait = LeaseWait::load(&mut issuer, &cfg(false, 0), T, 0, None);
    const { assert!(SHORT + SKEW + MAX_FUTURE_SKEW < LONG) };
    (issuer, wait)
}

/// A window floor carried into a driver that enters the window again (another count)
/// on a shorter config is never lowered (A4-R15).
#[test]
fn a_window_entered_again_on_a_shorter_config_keeps_the_carried_floor() {
    let (mut issuer, wait) = entered_long();
    issuer.enter_recovery(T, SHORT);
    let w = LeaseWait::load(&mut issuer, &cfg(true, 0), T, 0, Some(wait));
    let mono = LONG + SKEW - 1;
    assert_eq!(w.until(&issuer, RT[0], DEV, T, mono), Some(T + 1));
    assert_eq!(w.until(&issuer, RT[0], DEV, T, mono + 1), None);
}

/// A runtime seen with an unknown lease on a shorter config never lowers the window's
/// floor (D2).
#[test]
fn an_unknown_lease_on_a_shorter_config_keeps_the_window_floor() {
    let (mut issuer, mut wait) = entered_long();
    wait.observed_unknown(&mut issuer, &cfg(true, 0), T, 0);
    let mono = LONG + SKEW - 1;
    assert_eq!(wait.until(&issuer, RT[0], DEV, T, mono), Some(T + 1));
}

/// A hand-over (another holder, no release) starts a new claim: the old claim's wall
/// floor (one window from a restart) does not carry to it, so once the new lease has
/// ended the wait is over, a wall clock stepped back notwithstanding.
#[test]
fn a_hand_over_drops_the_old_claims_wall_floor() {
    let sim = sim_after(&[
        Act::Advance {
            micros: LONG + SKEW,
        },
        Act::Issue {
            to: 0,
            delivered: true,
            max: 0,
        },
        Act::Restart,
        Act::Advance { micros: 2 * LONG },
        Act::Issue {
            to: 1,
            delivered: true,
            max: 0,
        },
        Act::Advance { micros: 2 * LONG },
    ]);
    assert_eq!(sim.issuer.current().unwrap().holder, RT[1]);
    sim.clock.step_wall(-4 * LONG as i64);
    let (now, mono) = (sim.clock.now_micros(), sim.clock.monotonic_micros());
    assert_eq!(sim.until(RT[0], now, mono), None);
}

/// The set-aside bound is the leased runtime's lease end to the instant: the stored
/// bound when the wall clock is behind, and nothing at the end itself.
#[test]
fn the_set_aside_bound_is_the_lease_end() {
    let sim = sim_after(&[
        Act::Advance {
            micros: LONG + SKEW,
        },
        Act::Issue {
            to: 0,
            delivered: true,
            max: 0,
        },
    ]);
    let end = sim.issuer.binds_until().unwrap();
    let bound = |sim: &Sim| {
        let (now, mono) = (sim.clock.now_micros(), sim.clock.monotonic_micros());
        sim.wait.bound(&sim.issuer, DEV, now, mono)
    };
    assert_eq!(end, sim.clock.now_micros() + LONG + SKEW);
    assert_eq!(bound(&sim), Some(end));
    sim.clock.step_wall(-(HOUR as i64));
    assert_eq!(
        bound(&sim),
        Some(end),
        "the stored bound, by the wall clock"
    );
    sim.clock.step_wall(HOUR as i64);
    sim.clock.advance(LONG + SKEW - 1);
    assert_eq!(bound(&sim), Some(end));
    sim.clock.advance(1);
    assert_eq!(bound(&sim), None);
}

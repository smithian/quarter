//! Lease properties over a simulated issuer and two holders, each with its own clock.
//!
//! True time moves with `Advance`; each party's wall clock sits within
//! ±`DEFAULT_SKEW_MARGIN` of it (the spec's clock assumption), stepped by `StepWall`.
//! `Restart` reloads a party's state from serde with a fresh monotonic clock, as the
//! store and a new process would. The oracle is written from the spec's rules (one
//! valid signer; a takeover waits out expiry plus skew, a release or a rotation; a
//! lease-key change waits like any takeover), not from `lease.rs`.

use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::devices::{Device, DeviceList, DeviceListBody, DEVICE_LIST_TYPE};
use pdsswarm_core::lease::{
    Lease, LeaseBody, LeaseConfig, LeaseState, DEFAULT_LEASE_WITH_RENEWER, DEFAULT_SKEW_MARGIN,
};
use proptest::prelude::*;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const T: u64 = 1_700_000_000_000_000;
const SKEW: u64 = DEFAULT_SKEW_MARGIN;
const LEN: u64 = DEFAULT_LEASE_WITH_RENEWER;
const SEC: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum H {
    A,
    B,
}

impl H {
    fn i(self) -> usize {
        self as usize
    }
    fn id(self) -> &'static str {
        match self {
            H::A => "holder-a",
            H::B => "holder-b",
        }
    }
}

/// A party: the issuer or a holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum P {
    Issuer,
    Holder(H),
}

#[derive(Clone, Debug)]
enum Act {
    Issue { to: H },
    Takeover { to: H },
    Deliver { to: H },
    Release { from: H, delivered: bool },
    RotateRepo,
    ChangeLeaseKey { deliver_to: Vec<H> },
    Advance { micros: u64 },
    StepWall { party: P, delta: i64 },
    Restart { party: P },
}

fn arb_h() -> impl Strategy<Value = H> {
    prop_oneof![Just(H::A), Just(H::B)]
}

fn arb_p() -> impl Strategy<Value = P> {
    prop_oneof![Just(P::Issuer), arb_h().prop_map(P::Holder)]
}

/// Steps either side of the margins that matter: the skew, and the lease length.
fn arb_advance() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(1),
        Just(SEC),
        Just(SKEW - 1),
        Just(SKEW),
        Just(SKEW + 1),
        Just(LEN - SKEW),
        Just(LEN),
        Just(LEN + SKEW),
        0..2 * LEN,
    ]
}

fn arb_delta() -> impl Strategy<Value = i64> {
    let s = SKEW as i64;
    prop_oneof![
        Just(-2 * s),
        Just(-s),
        Just(-1),
        Just(1),
        Just(s),
        Just(2 * s),
        -s..=s
    ]
}

fn arb_act() -> impl Strategy<Value = Act> {
    prop_oneof![
        4 => arb_h().prop_map(|to| Act::Issue { to }),
        1 => arb_h().prop_map(|to| Act::Takeover { to }),
        5 => arb_h().prop_map(|to| Act::Deliver { to }),
        1 => (arb_h(), any::<bool>()).prop_map(|(from, delivered)| Act::Release { from, delivered }),
        1 => Just(Act::RotateRepo),
        1 => proptest::sample::subsequence(vec![H::A, H::B], 0..=2)
            .prop_map(|deliver_to| Act::ChangeLeaseKey { deliver_to }),
        4 => arb_advance().prop_map(|micros| Act::Advance { micros }),
        2 => (arb_p(), arb_delta()).prop_map(|(party, delta)| Act::StepWall { party, delta }),
        1 => arb_p().prop_map(|party| Act::Restart { party }),
    ]
}

fn arb_acts() -> impl Strategy<Value = Vec<Act>> {
    proptest::collection::vec(arb_act(), 0..=40)
}

/// Acts that start with a lease delivered to A and an undelivered lease-key change.
fn arb_after_key_change() -> impl Strategy<Value = Vec<Act>> {
    proptest::collection::vec(arb_act(), 0..=37).prop_map(|rest| {
        let mut acts = vec![
            Act::Issue { to: H::A },
            Act::Deliver { to: H::A },
            Act::ChangeLeaseKey { deliver_to: vec![] },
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

struct Keys {
    primary: SigningKey,
    second: SigningKey,
    /// Lease keys, used in turn by each lease-key change.
    lease: Vec<SigningKey>,
}

fn keys() -> Keys {
    Keys {
        primary: key(KeyAlg::P256, 1),
        second: key(KeyAlg::P256, 2),
        lease: (7..=9).map(|b| key(KeyAlg::P256, b)).collect(),
    }
}

/// The repo key of generation `g`: each rotation moves to the next.
fn repo_key(g: u8) -> SigningKey {
    key(KeyAlg::K256, 20 + g)
}

/// A device list from the primary naming `lease_key`.
fn list(issuer: &SigningKey, lease_key: &SigningKey, version: u64) -> DeviceList {
    DeviceList::sign(
        DeviceListBody {
            ty: DEVICE_LIST_TYPE.into(),
            did: DID.into(),
            version,
            devices: vec![Device {
                id: "mac".into(),
                control_key: did_key(&key(KeyAlg::P256, 10)),
            }],
            lease_key: did_key(lease_key),
            issuer: did_key(issuer),
        },
        issuer,
    )
    .unwrap()
}

/// A party's state, clock, wall offset from true time, and repo-key generation.
struct Party {
    state: LeaseState,
    clock: FakeClock,
    offset: i64,
    gen: u8,
}

impl Party {
    fn reloaded(&self) -> LeaseState {
        serde_json::from_str(&serde_json::to_string(&self.state).unwrap()).unwrap()
    }
}

/// One `issue` or `takeover`, and what the oracle knew when it was asked.
#[derive(Debug)]
struct Issued {
    to: H,
    ok: bool,
    epoch: Option<u64>,
    /// A lease went to another holder before, and none of the spec's reasons to lease
    /// a new holder held: its expiry plus skew passed on the issuer's clock, a release
    /// was recorded, or the repo key was rotated since.
    unjustified: bool,
}

#[derive(Default, Debug)]
struct Trace {
    /// After each act, how many holders may sign with the current repo key.
    valid_signers: Vec<usize>,
    issues: Vec<Issued>,
    /// Decisions that differed after a reload from serde, described.
    serde_diffs: Vec<String>,
}

struct Sim {
    k: Keys,
    truth: u64,
    issuer: Party,
    holders: [Party; 2],
    /// The lease key index in force at the issuer, and the list version.
    lease_idx: usize,
    version: u64,
    /// The last lease issued to each holder, with the repo generation it carries.
    pending: [Option<(Lease, u8)>; 2],
    /// The last lease the issuer granted, and whether a release of it was recorded or
    /// a rotation happened since.
    last: Option<LeaseBody>,
    released: bool,
    rotated: bool,
}

impl Sim {
    fn new() -> Sim {
        let k = keys();
        let rotation = vec![did_key(&k.primary), did_key(&k.second)];
        let party = || {
            let mut state = LeaseState::genesis(
                DID,
                rotation.clone(),
                repo_key(0).public(),
                LeaseConfig::with_renewer(),
            );
            state
                .set_device_list(&list(&k.primary, &k.lease[0], 1), T)
                .unwrap();
            Party {
                state,
                clock: FakeClock::new(T),
                offset: 0,
                gen: 0,
            }
        };
        let (issuer, holders) = (party(), [party(), party()]);
        Sim {
            k,
            truth: T,
            issuer,
            holders,
            lease_idx: 0,
            version: 1,
            pending: [None, None],
            last: None,
            released: false,
            rotated: false,
        }
    }

    fn party(&mut self, p: P) -> &mut Party {
        match p {
            P::Issuer => &mut self.issuer,
            P::Holder(h) => &mut self.holders[h.i()],
        }
    }

    fn valid_signers(&self) -> usize {
        [H::A, H::B]
            .into_iter()
            .filter(|&h| {
                let p = &self.holders[h.i()];
                p.gen == self.issuer.gen && p.state.may_sign(h.id(), &p.clock, None)
            })
            .count()
    }

    fn issue(&mut self, to: H, takeover: bool) -> Issued {
        let now = self.issuer.clock.now_micros();
        let unjustified = match &self.last {
            Some(old) if old.holder != to.id() => {
                let skew = old.skew_micros.max(SKEW);
                now < old.expires + skew && !self.released && !self.rotated
            }
            _ => false,
        };
        let signer = &self.k.lease[self.lease_idx];
        let got = if takeover {
            self.issuer.state.takeover(to.id(), now, None, signer)
        } else {
            self.issuer.state.issue(to.id(), now, None, signer)
        };
        let epoch = got.as_ref().ok().map(|l| l.body.epoch);
        if let Ok(lease) = got.as_ref() {
            // Renewing the same holder keeps the claim; a new holder starts one.
            let same = self.last.as_ref().is_some_and(|o| o.holder == to.id());
            if !same || self.released || self.rotated {
                self.released = false;
                self.rotated = false;
            }
            self.last = Some(lease.body.clone());
            self.pending[to.i()] = Some((lease.clone(), self.issuer.gen));
        }
        Issued {
            to,
            ok: got.is_ok(),
            epoch,
            unjustified,
        }
    }

    /// Compare each party's decisions with those of its state reloaded from serde, at
    /// the same instant and on the same clocks: the issuer's `issue` to either holder,
    /// and every party's `may_sign`. A reloaded state keeps no monotonic deadline (by
    /// design: a restored holder signs nothing until it accepts a fresh lease), so it
    /// may sign only where the live state may, not exactly where.
    fn serde_check(&self, out: &mut Vec<String>) {
        let parties = [
            (P::Issuer, &self.issuer),
            (P::Holder(H::A), &self.holders[0]),
            (P::Holder(H::B), &self.holders[1]),
        ];
        let signer = &self.k.lease[self.lease_idx];
        for (p, party) in parties {
            let back = party.reloaded();
            for h in [H::A, H::B] {
                let live = party.state.may_sign(h.id(), &party.clock, None);
                let reloaded = back.may_sign(h.id(), &party.clock, None);
                if reloaded && !live {
                    out.push(format!(
                        "{p:?} may_sign({h:?}): reloaded signs, live does not"
                    ));
                }
                if p != P::Issuer {
                    continue;
                }
                let now = party.clock.now_micros();
                let a = party.state.clone().issue(h.id(), now, None, signer);
                let b = back.clone().issue(h.id(), now, None, signer);
                let (a, b) = (a.map(|l| l.body), b.map(|l| l.body));
                if a != b {
                    out.push(format!("{p:?} issue({h:?}): live {a:?}, reloaded {b:?}"));
                }
            }
        }
    }

    fn step(&mut self, act: &Act, trace: &mut Trace) {
        match act {
            Act::Issue { to } => {
                let i = self.issue(*to, false);
                trace.issues.push(i);
            }
            Act::Takeover { to } => {
                let i = self.issue(*to, true);
                trace.issues.push(i);
            }
            Act::Deliver { to } => {
                if let Some((lease, gen)) = self.pending[to.i()].clone() {
                    let p = &mut self.holders[to.i()];
                    if gen > p.gen {
                        // The new repo key arrives with the first lease issued under it.
                        let now = p.clock.now_micros();
                        p.state.rotate_repo_key(repo_key(gen).public(), now);
                        p.gen = gen;
                    }
                    let _ = p.state.accept(lease, &p.clock);
                }
            }
            Act::Release { from, delivered } => {
                let p = &mut self.holders[from.i()];
                if let Ok(r) = p.state.release(from.id(), None, &repo_key(p.gen)) {
                    if *delivered && self.issuer.state.record_release(&r).is_ok() {
                        self.released = true;
                    }
                }
            }
            Act::RotateRepo => {
                let gen = self.issuer.gen + 1;
                let now = self.issuer.clock.now_micros();
                self.issuer
                    .state
                    .rotate_repo_key(repo_key(gen).public(), now);
                self.issuer.gen = gen;
                self.rotated = true;
            }
            Act::ChangeLeaseKey { deliver_to } => {
                self.lease_idx = (self.lease_idx + 1) % self.k.lease.len();
                self.version += 1;
                let l = list(&self.k.primary, &self.k.lease[self.lease_idx], self.version);
                let now = self.issuer.clock.now_micros();
                self.issuer.state.set_device_list(&l, now).unwrap();
                for h in deliver_to {
                    let p = &mut self.holders[h.i()];
                    let now = p.clock.now_micros();
                    p.state.set_device_list(&l, now).unwrap();
                }
            }
            Act::Advance { micros } => {
                self.truth += micros;
                for p in [P::Issuer, P::Holder(H::A), P::Holder(H::B)] {
                    self.party(p).clock.advance(*micros);
                }
            }
            Act::StepWall { party, delta } => {
                let p = self.party(*party);
                let s = SKEW as i64;
                let to = (p.offset + delta).clamp(-s, s);
                p.clock.step_wall(to - p.offset);
                p.offset = to;
            }
            Act::Restart { party } => {
                let p = self.party(*party);
                p.state = p.reloaded();
                p.clock = FakeClock::new(p.clock.now_micros());
            }
        }
    }
}

fn simulate(acts: &[Act], serde: bool) -> Trace {
    let mut sim = Sim::new();
    let mut trace = Trace::default();
    for act in acts {
        sim.step(act, &mut trace);
        trace.valid_signers.push(sim.valid_signers());
    }
    if serde {
        sim.serde_check(&mut trace.serde_diffs);
    }
    trace
}

proptest! {
    #[test]
    fn one_valid_signer(acts in arb_acts()) {
        let t = simulate(&acts, false);
        if let Some(i) = t.valid_signers.iter().position(|&n| n > 1) {
            prop_assert!(false, "two valid signers after act {}: {:?}", i, acts[i]);
        }
    }

    #[test]
    fn epochs_strictly_increase(acts in arb_acts()) {
        let t = simulate(&acts, false);
        let mut highest = 0;
        for i in &t.issues {
            if let Some(e) = i.epoch {
                prop_assert!(e > highest, "epoch {} after {}", e, highest);
                highest = e;
            }
        }
    }

    #[test]
    fn takeover_waits(acts in arb_acts()) {
        let t = simulate(&acts, false);
        for i in &t.issues {
            prop_assert!(!(i.ok && i.unjustified), "lease to {:?} before the old one ended", i.to);
        }
    }

    /// Ian, 2026-12-25: after a lease-key change A never sees, B is leased only past
    /// A's expiry plus skew, after A's recorded release, or after a rotation.
    #[test]
    fn lease_key_change_waits(acts in arb_after_key_change()) {
        let t = simulate(&acts, false);
        for i in &t.issues {
            prop_assert!(!(i.ok && i.unjustified), "lease to {:?} before the old one ended", i.to);
        }
        prop_assert!(t.valid_signers.iter().all(|&n| n <= 1));
    }

    #[test]
    fn serde_roundtrip_preserves_decisions(acts in arb_acts()) {
        let t = simulate(&acts, true);
        prop_assert!(t.serde_diffs.is_empty(), "{:?}", t.serde_diffs);
    }
}

/// The simulation's lease is the spec's: 15 min, with the 30 s margin.
#[test]
fn the_simulated_config_is_the_spec_default() {
    let c = LeaseConfig::with_renewer();
    assert_eq!((c.length_micros, c.skew_margin_micros), (LEN, SKEW));
}

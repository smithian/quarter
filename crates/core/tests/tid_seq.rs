use std::sync::Arc;

use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::seq::{check_seq, SeqError, SeqGenerator, SEQ_BOUND};
use pdsswarm_core::tid::{Tid, TidError, TidGenerator, MAX_FUTURE_SKEW};
use rand_core::OsRng;

const T: u64 = 1_700_000_000_000_000;
const HOUR: u64 = 3_600_000_000;

fn gen(clock: &Arc<FakeClock>) -> TidGenerator {
    TidGenerator::with_clock_id(clock.clone(), 7)
}

#[test]
fn tid_roundtrip_and_sort() {
    let t = Tid::from_parts(T, 7);
    assert_eq!(t.to_string(), "3ke6kg3wk222b");
    assert_eq!(Tid::parse("3ke6kg3wk222b").unwrap(), t);
    assert_eq!(t.micros(), T);
    assert_eq!(t.clock_id(), 7);
    let mut tids: Vec<Tid> = [5u64, 1 << 40, 3, T, 1 << 52, 0]
        .iter()
        .flat_map(|&m| [Tid::from_parts(m, 0), Tid::from_parts(m, 1023)])
        .collect();
    tids.sort();
    let strings: Vec<String> = tids.iter().map(|t| t.to_string()).collect();
    let mut sorted = strings.clone();
    sorted.sort();
    assert_eq!(strings, sorted);
    for s in &strings {
        assert_eq!(&Tid::parse(s).unwrap().to_string(), s);
    }
    assert!(Tid::from_parts(T, 1023) < Tid::from_parts(T + 1, 0));
}

#[test]
fn tid_parse_rejects_bad_syntax() {
    for bad in [
        "",
        "3ke6kg3wk222",   // 12 chars
        "3ke6kg3wk222bb", // 14 chars
        "3ke6kg3wk222B",  // uppercase
        "3ke6kg3wk2221",  // '1' not in alphabet
        "cke6kg3wk222b",  // top bit set
        "zzzzzzzzzzzzz",
    ] {
        assert!(matches!(Tid::parse(bad), Err(TidError::Syntax(_))), "{bad}");
    }
    assert!(Tid::parse("bzzzzzzzzzzzz").is_ok());
    assert!(Tid::parse("2222222222222").is_ok());
}

#[test]
fn tid_serde_is_string() {
    let t = Tid::from_parts(T, 7);
    let json = serde_json::to_string(&t).unwrap();
    assert_eq!(json, "\"3ke6kg3wk222b\"");
    assert_eq!(serde_json::from_str::<Tid>(&json).unwrap(), t);
    let cbor = pdsswarm_core::dagcbor::to_dag_cbor(&t).unwrap();
    let back: Tid = pdsswarm_core::dagcbor::from_dag_cbor(&cbor).unwrap();
    assert_eq!(back, t);
    assert!(serde_json::from_str::<Tid>("\"nope\"").is_err());
}

#[test]
fn tid_monotonic_when_clock_steps_back() {
    let clock = Arc::new(FakeClock::new(T));
    let mut g = gen(&clock);
    let a = g.next().unwrap();
    assert_eq!(a, Tid::from_parts(T, 7));
    clock.set(T - 5_000_000);
    let b = g.next().unwrap();
    assert!(b > a);
    let c = g.next().unwrap();
    assert!(c > b);
    // Same instant: still strictly increasing.
    clock.set(T + 10);
    let d = g.next().unwrap();
    let e = g.next().unwrap();
    assert_eq!(d, Tid::from_parts(T + 10, 7));
    assert!(e > d);
}

#[test]
fn tid_next_after_floor_in_future() {
    let clock = Arc::new(FakeClock::new(T));
    let mut g = gen(&clock);
    let floor = Tid::from_parts(T + 60_000_000, 0);
    let t = g.next_after(&floor).unwrap();
    assert!(t > floor);
    assert!(g.next().unwrap() > t);
    // A floor in the past changes nothing: the clock wins.
    let past = Tid::from_parts(T - HOUR, 1023);
    clock.set(T + 120_000_000);
    assert_eq!(
        g.next_after(&past).unwrap(),
        Tid::from_parts(T + 120_000_000, 7)
    );
}

#[test]
fn random_clock_id_is_in_range() {
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::new(T));
    let ids: std::collections::BTreeSet<u16> = (0..64)
        .map(|_| {
            TidGenerator::new(clock.clone(), &mut OsRng)
                .next()
                .unwrap()
                .clock_id()
        })
        .collect();
    assert!(ids.iter().all(|&i| i < 1024));
    assert!(ids.len() > 1, "clock ids should be random");
}

#[test]
fn clock_jump_forward_then_back() {
    let clock = Arc::new(FakeClock::new(T));
    let mut g = gen(&clock);
    let sane = g.next().unwrap();
    clock.set(T + 24 * HOUR);
    let future = g.next().unwrap();
    clock.set(T + 1_000_000);
    assert!(matches!(
        g.next_after(&future),
        Err(TidError::FutureRev { .. })
    ));
    assert!(matches!(g.next(), Err(TidError::FutureRev { .. })));
    g.resync(&sane);
    let t = g.next().unwrap();
    assert!(t > sane);
    assert!(t.micros() <= clock.now_micros() + MAX_FUTURE_SKEW);
}

#[test]
fn future_bound_is_inclusive() {
    let clock = Arc::new(FakeClock::new(T));
    let mut g = gen(&clock);
    let edge = Tid::from_parts(T + MAX_FUTURE_SKEW - 1, 1023);
    assert_eq!(
        g.next_after(&edge).unwrap(),
        Tid::from_parts(T + MAX_FUTURE_SKEW, 7)
    );
    let mut g = gen(&clock);
    let over = Tid::from_parts(T + MAX_FUTURE_SKEW, 0);
    assert_eq!(
        g.next_after(&over),
        Err(TidError::FutureRev {
            proposed_micros: T + MAX_FUTURE_SKEW + 1,
            limit_micros: T + MAX_FUTURE_SKEW,
        })
    );
    // A failed call does not move the generator.
    assert_eq!(g.next().unwrap(), Tid::from_parts(T, 7));
}

#[test]
fn seq_formula_and_monotonic_on_clock_step_back() {
    let clock = Arc::new(FakeClock::new(1000));
    let mut s = SeqGenerator::new(clock.clone());
    assert_eq!(s.next(), Ok(1000));
    clock.set(10);
    assert_eq!(s.next(), Ok(1001));
    clock.set(5000);
    assert_eq!(s.next(), Ok(5000));
    assert_eq!(s.next(), Ok(5001));
}

#[test]
fn seq_with_floor_never_goes_below() {
    let clock = Arc::new(FakeClock::new(1000));
    let floor = 1u64 << 52;
    let mut s = SeqGenerator::new(clock.clone()).with_floor(floor);
    assert_eq!(s.next(), Ok(floor + 1));
    assert_eq!(s.next(), Ok(floor + 2));
}

#[test]
fn seq_stays_below_2_pow_53_until_2200() {
    // 2200-01-01T00:00:00Z
    let micros_2200 = 7_258_118_400_000_000u64;
    let clock = Arc::new(FakeClock::new(micros_2200));
    let mut s = SeqGenerator::new(clock);
    let seq = s.next().unwrap();
    assert_eq!(seq, micros_2200);
    assert!(seq < 1u64 << 53);
}

/// Survey item 8: the increment is checked. The last seq below 2^53 is emitted; the
/// next is refused with nothing changed, again and again, and never wraps.
#[test]
fn seq_increment_is_checked_at_the_bound() {
    let clock = Arc::new(FakeClock::new(1000));
    let mut s = SeqGenerator::new(clock.clone()).with_floor(SEQ_BOUND - 2);
    assert_eq!(s.next(), Ok(SEQ_BOUND - 1));
    let refused = Err(SeqError::Exhausted {
        last: SEQ_BOUND - 1,
    });
    assert_eq!(s.next(), refused);
    assert_eq!(s.next(), refused);
    // A floor at the top of u64 (a forged one) is refused, not wrapped to 0.
    let mut top = SeqGenerator::new(clock.clone()).with_floor(u64::MAX);
    assert_eq!(top.next(), Err(SeqError::Exhausted { last: u64::MAX }));
    // A clock at 2^53 (about 2255) is refused too.
    let mut late = SeqGenerator::new(Arc::new(FakeClock::new(SEQ_BOUND - 1)));
    assert_eq!(late.next(), Ok(SEQ_BOUND - 1));
    assert_eq!(
        late.next(),
        Err(SeqError::Exhausted {
            last: SEQ_BOUND - 1
        })
    );
    let mut later = SeqGenerator::new(Arc::new(FakeClock::new(SEQ_BOUND)));
    assert_eq!(later.next(), Err(SeqError::Exhausted { last: 0 }));
}

/// Survey item 8: a seq from elsewhere is refused beyond now + MAX_FUTURE_SKEW, and at
/// or above 2^53 even where the clock would allow it.
#[test]
fn seq_from_elsewhere_is_bounded_by_the_clock_and_2_pow_53() {
    assert_eq!(check_seq(0, T), Ok(()));
    assert_eq!(check_seq(T + MAX_FUTURE_SKEW, T), Ok(()));
    assert_eq!(
        check_seq(T + MAX_FUTURE_SKEW + 1, T),
        Err(SeqError::Future {
            seq: T + MAX_FUTURE_SKEW + 1,
            limit: T + MAX_FUTURE_SKEW
        })
    );
    assert_eq!(
        check_seq(u64::MAX, u64::MAX - 1),
        Err(SeqError::TooLarge { seq: u64::MAX })
    );
    let late = SEQ_BOUND;
    assert_eq!(check_seq(SEQ_BOUND - 1, late), Ok(()));
    assert_eq!(
        check_seq(SEQ_BOUND, late),
        Err(SeqError::TooLarge { seq: SEQ_BOUND })
    );
    assert_eq!(SEQ_BOUND, 9_007_199_254_740_992);
}

mod props {
    use super::*;
    use proptest::prelude::*;

    /// A wall step back or forward by up to two days, or real time passing.
    #[derive(Clone, Debug)]
    enum Step {
        Wall(i64),
        Advance(u64),
    }

    fn arb_step() -> impl Strategy<Value = Step> {
        let day = 24 * HOUR as i64;
        prop_oneof![
            (-2 * day..=2 * day).prop_map(Step::Wall),
            prop_oneof![Just(-1i64), Just(-(MAX_FUTURE_SKEW as i64))].prop_map(Step::Wall),
            (0..HOUR).prop_map(Step::Advance),
        ]
    }

    proptest! {
        #[test]
        fn seq_strictly_increases(
            floor in 0..=T + MAX_FUTURE_SKEW,
            steps in proptest::collection::vec(arb_step(), 0..64),
        ) {
            let clock = Arc::new(FakeClock::new(T));
            let mut g = SeqGenerator::new(clock.clone()).with_floor(floor);
            let mut last = floor;
            for step in std::iter::once(Step::Advance(0)).chain(steps) {
                match step {
                    Step::Wall(d) => clock.step_wall(d),
                    Step::Advance(d) => clock.advance(d),
                }
                let seq = g.next().unwrap();
                prop_assert!(seq > last, "seq {} after {}", seq, last);
                prop_assert!(seq < SEQ_BOUND);
                last = seq;
            }
        }

        /// A floor from elsewhere is accepted exactly when it is no later than the clock
        /// plus `MAX_FUTURE_SKEW` and below 2^53.
        #[test]
        fn seq_floor_beyond_clock_refused(
            now in prop_oneof![0..=SEQ_BOUND + MAX_FUTURE_SKEW, Just(T), any::<u64>()],
            floor in prop_oneof![any::<u64>(), 0..=SEQ_BOUND + MAX_FUTURE_SKEW + 1],
            near in -2i64..=2,
        ) {
            // Two thirds of the cases sit on the clock's bound or on 2^53, give or take
            // 2 µs.
            let floor = match floor % 3 {
                0 => now.saturating_add(MAX_FUTURE_SKEW).saturating_add_signed(near),
                1 => SEQ_BOUND.saturating_add_signed(near),
                _ => floor,
            };
            let allowed = floor <= now.saturating_add(MAX_FUTURE_SKEW) && floor < SEQ_BOUND;
            prop_assert_eq!(check_seq(floor, now).is_ok(), allowed, "floor {} now {}", floor, now);
        }
    }
}

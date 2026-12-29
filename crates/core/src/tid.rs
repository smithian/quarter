//! Timestamp identifiers (TIDs): 64-bit `micros << 10 | clock_id` with the top bit 0,
//! written as 13 base32-sortable characters. Commit revs are TIDs.

use std::fmt;
use std::sync::Arc;

use rand_core::CryptoRngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::clock::Clock;

const ALPHABET: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
const LEN: usize = 13;

/// How far ahead of the local clock a generated TID may be: 300 s.
pub const MAX_FUTURE_SKEW: u64 = 300_000_000;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TidError {
    #[error("invalid TID: {0:?}")]
    Syntax(String),
    #[error("TID at {proposed_micros} µs is beyond the future bound {limit_micros} µs")]
    FutureRev {
        proposed_micros: u64,
        limit_micros: u64,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tid(u64);

impl Tid {
    /// `micros` is truncated to 53 bits and `clock_id` to 10.
    pub fn from_parts(micros: u64, clock_id: u16) -> Tid {
        Tid(((micros & ((1 << 53) - 1)) << 10) | u64::from(clock_id & 0x3ff))
    }

    pub fn micros(&self) -> u64 {
        self.0 >> 10
    }

    pub fn clock_id(&self) -> u16 {
        (self.0 & 0x3ff) as u16
    }

    pub fn parse(s: &str) -> Result<Tid, TidError> {
        let bad = || TidError::Syntax(s.to_string());
        if s.len() != LEN {
            return Err(bad());
        }
        let mut v: u128 = 0;
        for c in s.bytes() {
            let d = ALPHABET.iter().position(|&a| a == c).ok_or_else(bad)?;
            v = (v << 5) | d as u128;
        }
        if v >> 63 != 0 {
            return Err(bad());
        }
        Ok(Tid(v as u64))
    }
}

impl fmt::Display for Tid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = [0u8; LEN];
        let mut v = self.0;
        for slot in out.iter_mut().rev() {
            *slot = ALPHABET[(v & 31) as usize];
            v >>= 5;
        }
        f.write_str(std::str::from_utf8(&out).expect("ascii"))
    }
}

impl fmt::Debug for Tid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tid({self})")
    }
}

impl Serialize for Tid {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Tid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Tid, D::Error> {
        let s = String::deserialize(d)?;
        Tid::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Issues strictly increasing TIDs from a clock, even when the clock steps backwards,
/// and refuses to run more than [`MAX_FUTURE_SKEW`] ahead of it.
pub struct TidGenerator {
    clock: Arc<dyn Clock>,
    clock_id: u16,
    /// The highest micros issued, or the floor set by `resync`.
    last_micros: Option<u64>,
}

impl TidGenerator {
    /// With a random 10-bit clock id, as the TID spec asks (a fixed id fingerprints).
    pub fn new(clock: Arc<dyn Clock>, rng: &mut impl CryptoRngCore) -> TidGenerator {
        let id = (rng.next_u32() & 0x3ff) as u16;
        Self::with_clock_id(clock, id)
    }

    pub fn with_clock_id(clock: Arc<dyn Clock>, clock_id: u16) -> TidGenerator {
        TidGenerator {
            clock,
            clock_id: clock_id & 0x3ff,
            last_micros: None,
        }
    }

    /// A TID greater than every TID this generator has issued.
    // The plan names this `next`; it is fallible (tid) or never-ending (seq), not an iterator.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Tid, TidError> {
        self.issue(None)
    }

    /// A TID greater than `floor` and than every TID this generator has issued.
    pub fn next_after(&mut self, floor: &Tid) -> Result<Tid, TidError> {
        self.issue(Some(floor.micros()))
    }

    /// Reset the high-water mark to `floor`, discarding any later (future) one.
    pub fn resync(&mut self, floor: &Tid) {
        self.last_micros = Some(floor.micros());
    }

    fn issue(&mut self, floor_micros: Option<u64>) -> Result<Tid, TidError> {
        let now = self.clock.now_micros();
        let micros = [self.last_micros, floor_micros]
            .into_iter()
            .flatten()
            .map(|m| m + 1)
            .fold(now, u64::max);
        let limit = now + MAX_FUTURE_SKEW;
        if micros > limit {
            return Err(TidError::FutureRev {
                proposed_micros: micros,
                limit_micros: limit,
            });
        }
        self.last_micros = Some(micros);
        Ok(Tid::from_parts(micros, self.clock_id))
    }
}

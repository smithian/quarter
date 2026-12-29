//! Firehose sequence numbers: `max(last + 1, unix_micros)`. They never go backwards and
//! stay below 2^53 (the event-stream bound) until about 2255.
//!
//! A seq is never wrapped or emitted at or above 2^53: the increment is checked, and
//! [`check_seq`] refuses a seq from beyond the clock (decided 2026-12-25), so a
//! compromised runtime cannot poison a cursor or the next rebuild's floor.

use std::sync::Arc;

use thiserror::Error;

use crate::clock::Clock;
use crate::tid::MAX_FUTURE_SKEW;

/// Every seq is below this: 2^53, the event-stream spec's bound.
pub const SEQ_BOUND: u64 = 1 << 53;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SeqError {
    #[error("no seq after {last} stays below 2^53")]
    Exhausted { last: u64 },
    #[error("seq {seq} is beyond the future bound {limit}")]
    Future { seq: u64, limit: u64 },
    #[error("seq {seq} is not below 2^53")]
    TooLarge { seq: u64 },
}

/// A seq from elsewhere (a hydrate's floor, a firehose frame) is no later than `now`
/// plus the future skew TIDs allow ([`MAX_FUTURE_SKEW`]) and below 2^53.
pub fn check_seq(seq: u64, now: u64) -> Result<(), SeqError> {
    let limit = now.saturating_add(MAX_FUTURE_SKEW);
    if seq > limit {
        return Err(SeqError::Future { seq, limit });
    }
    if seq >= SEQ_BOUND {
        return Err(SeqError::TooLarge { seq });
    }
    Ok(())
}

pub struct SeqGenerator {
    clock: Arc<dyn Clock>,
    last: u64,
}

impl SeqGenerator {
    pub fn new(clock: Arc<dyn Clock>) -> SeqGenerator {
        SeqGenerator { clock, last: 0 }
    }

    /// Resume after `last`, the highest seq already emitted on this hostname.
    pub fn with_floor(mut self, last: u64) -> SeqGenerator {
        self.last = self.last.max(last);
        self
    }

    /// The next seq, above every one before. Refused, with nothing changed, when it
    /// would reach 2^53 (or past `u64::MAX`): it never wraps.
    // The plan names this `next`; it is fallible (tid, seq), not an iterator.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<u64, SeqError> {
        let exhausted = SeqError::Exhausted { last: self.last };
        let next = self
            .last
            .checked_add(1)
            .ok_or(exhausted.clone())?
            .max(self.clock.now_micros());
        if next >= SEQ_BOUND {
            return Err(exhausted);
        }
        self.last = next;
        Ok(next)
    }
}

//! Time, behind a trait so core logic never reads the OS clock directly.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// A source of wall time and monotonic time, both in microseconds.
pub trait Clock: Send + Sync {
    /// Wall-clock time, unix microseconds. May step backwards.
    fn now_micros(&self) -> u64;
    /// Monotonic time in microseconds from an arbitrary origin. Never steps backwards.
    fn monotonic_micros(&self) -> u64;
}

/// The operating system's clocks.
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        SystemClock {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_micros(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0)
    }

    fn monotonic_micros(&self) -> u64 {
        self.origin.elapsed().as_micros() as u64
    }
}

/// A test clock. `set` and `step_wall` move wall time only; `advance` moves both.
pub struct FakeClock {
    wall: AtomicU64,
    mono: AtomicU64,
}

impl FakeClock {
    pub fn new(micros: u64) -> Self {
        FakeClock {
            wall: AtomicU64::new(micros),
            mono: AtomicU64::new(0),
        }
    }

    /// Set wall time, as an NTP correction or a user would.
    pub fn set(&self, micros: u64) {
        self.wall.store(micros, Ordering::SeqCst);
    }

    /// Move wall time by `delta` microseconds, leaving monotonic time alone.
    pub fn step_wall(&self, delta: i64) {
        let w = self.wall.load(Ordering::SeqCst);
        self.wall
            .store(w.saturating_add_signed(delta), Ordering::SeqCst);
    }

    /// Let `micros` of real time pass: wall and monotonic time both move.
    pub fn advance(&self, micros: u64) {
        self.wall.fetch_add(micros, Ordering::SeqCst);
        self.mono.fetch_add(micros, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_micros(&self) -> u64 {
        self.wall.load(Ordering::SeqCst)
    }

    fn monotonic_micros(&self) -> u64 {
        self.mono.load(Ordering::SeqCst)
    }
}

//! The device's clock. Holder deadlines in `lease.rs` are monotonic, and a laptop
//! sleeps: on macOS the monotonic source is `mach_continuous_time`, which keeps counting
//! through sleep (S8), unlike `Instant` (`mach_absolute_time`).

use pdsswarm_core::clock::Clock;
#[cfg(not(target_os = "macos"))]
pub use pdsswarm_core::clock::SystemClock as ContinuousClock;

#[cfg(target_os = "macos")]
mod mach {
    #[repr(C)]
    #[derive(Default)]
    pub struct TimebaseInfo {
        pub numer: u32,
        pub denom: u32,
    }

    extern "C" {
        pub fn mach_continuous_time() -> u64;
        pub fn mach_timebase_info(info: *mut TimebaseInfo) -> i32;
    }
}

/// Wall time from `SystemTime`; monotonic time from `mach_continuous_time`, in µs.
#[cfg(target_os = "macos")]
pub struct ContinuousClock {
    numer: u64,
    denom: u64,
}

#[cfg(target_os = "macos")]
impl ContinuousClock {
    pub fn new() -> Self {
        let mut info = mach::TimebaseInfo::default();
        // SAFETY: `info` is a valid, writable `mach_timebase_info_data_t`.
        let rc = unsafe { mach::mach_timebase_info(&mut info) };
        assert!(rc == 0 && info.denom != 0, "mach_timebase_info failed");
        ContinuousClock {
            numer: info.numer as u64,
            denom: info.denom as u64,
        }
    }
}

#[cfg(target_os = "macos")]
impl Default for ContinuousClock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "macos")]
impl Clock for ContinuousClock {
    fn now_micros(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0)
    }

    fn monotonic_micros(&self) -> u64 {
        // SAFETY: no arguments, no preconditions.
        let ticks = unsafe { mach::mach_continuous_time() } as u128;
        (ticks * self.numer as u128 / self.denom as u128 / 1_000) as u64
    }
}

/// The clock the daemon runs on.
pub fn device_clock() -> std::sync::Arc<dyn Clock> {
    std::sync::Arc::new(ContinuousClock::new())
}

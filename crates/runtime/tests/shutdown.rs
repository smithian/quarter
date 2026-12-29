//! MED-1: graceful shutdown on SIGTERM, and a health route for the platform's checks.
//! A test binary of its own, since it signals its own process.

mod support;

use std::sync::Arc;
use std::time::Duration;

use pdsswarm_core::clock::FakeClock;
use pdsswarm_runtime::bucket::Bucket;
use reqwest::StatusCode;
use support::*;

#[tokio::test]
async fn sigterm_starts_the_graceful_shutdown() {
    // Fly and most platforms stop a machine with SIGTERM, not SIGINT.
    let signal = pdsswarm_runtime::shutdown_signal().unwrap();
    // SAFETY: signalling our own pid; the handler above is already installed.
    assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
    tokio::time::timeout(Duration::from_secs(5), signal)
        .await
        .expect("the shutdown future completes on SIGTERM");
}

#[tokio::test]
async fn health_answers_without_auth() {
    let clock = Arc::new(FakeClock::new(T));
    let device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock, resolver_for(&device)).await;
    let (s, v) = rt.get("/xrpc/_health", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
}

/// A6-R1: the runtime binary carries its version marker, which `pdsswarm image build`
/// reads instead of trusting a flag.
#[test]
fn the_binary_carries_its_version_marker() {
    let bin = std::fs::read(env!("CARGO_BIN_EXE_pdsswarm-runtime")).unwrap();
    let marker = pdsswarm_runtime::VERSION_MARKER.as_bytes();
    assert!(
        bin.windows(marker.len()).any(|w| w == marker),
        "no {} in the binary",
        pdsswarm_runtime::VERSION_MARKER
    );
    assert_eq!(
        pdsswarm_runtime::VERSION_MARKER,
        format!(
            "{}{};",
            pdsswarm_runtime::VERSION_MARKER_PREFIX,
            pdsswarm_runtime::VERSION
        )
    );
}

//! The runtime binary. It starts with no key and no lease: a device grants both over
//! the control channel. Configuration is `PDSSWARM_*` (see `config.rs`); bucket
//! credentials come from the backend's own variables (`AWS_*` for `s3://`).

use std::process::ExitCode;
use std::sync::Arc;

use pdsswarm_core::clock::SystemClock;
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::config::Config;
use pdsswarm_runtime::identity::{DidDocResolver, DidResolver, PlcResolver};
use pdsswarm_runtime::keyslot::disable_core_dumps;
use pdsswarm_runtime::oauth::lexicon::HickoryTxt;
use pdsswarm_runtime::oauth::server::OAuthDeps;
use pdsswarm_runtime::proxy::{DidServiceResolver, ProxyTargets};
use pdsswarm_runtime::{router, AppState, Deps};

/// Snapshot the repo every this many log entries.
const SNAPSHOT_EVERY: u64 = 1000;

fn main() -> ExitCode {
    // First, before any key material can exist in this process.
    if let Err(e) = disable_core_dumps() {
        eprintln!("pdsswarm-runtime: cannot disable core dumps: {e}");
        return ExitCode::FAILURE;
    }
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("pdsswarm-runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pdsswarm-runtime: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = Config::from_env()?;
    if cfg.bucket_url.starts_with("memory:") {
        eprintln!("pdsswarm-runtime: warning: in-memory bucket, nothing survives a restart");
    }
    let bucket = Bucket::open(&cfg.bucket_url, std::env::vars())?;
    let resolver: Arc<dyn DidResolver> = Arc::new(PlcResolver::new(&cfg.plc_url));
    let oauth = OAuthDeps {
        txt: Arc::new(HickoryTxt::system()?),
        lexicon_dids: Arc::new(DidDocResolver::new(
            resolver.clone(),
            ProxyTargets::PublicOnly,
        )),
        client_mock: None,
        allow_http: false,
        resolve_timeout: pdsswarm_runtime::oauth::server::RESOLVE_TIMEOUT,
    };
    let deps = Deps {
        services: Arc::new(DidServiceResolver::new(resolver.clone())),
        resolver,
        clock: Arc::new(SystemClock::new()),
        snapshot_every: SNAPSHOT_EVERY,
        proxy_targets: ProxyTargets::PublicOnly,
        oauth,
    };
    let listen = cfg.listen.clone();
    let state = AppState::boot(cfg, bucket, deps).await?;
    state.spawn_identity_poll();
    state.spawn_secrets_poll();
    let shutdown = pdsswarm_runtime::shutdown_signal()?;
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    eprintln!(
        "pdsswarm-runtime: instance {} (holder {}) listening on {listen}",
        state.instance_id, state.holder_id
    );
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await?;
    Ok(())
}

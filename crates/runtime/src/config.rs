//! Runtime configuration, from `PDSSWARM_*` environment variables.

use pdsswarm_core::lease::LeaseConfig;

/// 60 s: the default hydrate body deadline (final review F5, option b).
pub const DEFAULT_HYDRATE_BODY: u64 = 60_000_000;
/// S4: how often a process checks the secrets generation (µs), 15 min.
pub const DEFAULT_SECRETS_CHECK: u64 = 900_000_000;

/// HIGH-4: the most firehose subscribers served at once. A single-account PDS needs a
/// few relays and devices; past this, `subscribeRepos` answers 503.
pub const MAX_FIREHOSE_SUBSCRIBERS: usize = 64;

/// A1-R1: the most firehose subscribers one client address (an IPv6 /64) holds at
/// once. A relay or a device holds one socket; a reconnect can overlap a dead socket
/// until the liveness check reclaims it, and one NAT can front a user's few devices.
/// Four covers that, and filling the global cap then takes sixteen addresses.
pub const MAX_FIREHOSE_SUBSCRIBERS_PER_IP: usize = 4;

/// Decision 1 (2026-12-28): firehose slots kept for device-authenticated subscribers,
/// apart from [`MAX_FIREHOSE_SUBSCRIBERS`] and the per-address cap, so anonymous
/// sockets can never shut the device's follower out. A device holds one socket; four
/// covers a reconnect overlapping a dead socket on two devices.
pub const DEVICE_FIREHOSE_SLOTS: usize = 4;

/// A1-R1: how often the firehose pings a subscriber (µs), 30 s. A subscriber that
/// answers nothing for two intervals, or takes that long to accept a frame, is closed.
pub const DEFAULT_FIREHOSE_PING: u64 = 30_000_000;

pub const DEFAULT_PLC_URL: &str = "https://plc.directory";
pub const DEFAULT_APPVIEW: &str = "did:web:api.bsky.app#bsky_appview";
pub const DEFAULT_LISTEN: &str = "0.0.0.0:2583";

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is required")]
    Missing(&'static str),
    #[error("{0} is not valid")]
    Invalid(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub did: String,
    /// The public hostname, without a scheme: the service endpoint is `https://{hostname}`.
    pub hostname: String,
    pub plc_url: String,
    /// The default proxy target, `did#service`.
    pub appview: String,
    /// An `object_store` URL: `s3://…`, `file://…`, or `memory://` (tests). Required.
    pub bucket_url: String,
    pub listen: String,
    /// The holder-side lease settings; only `skew_margin_micros` limits this runtime.
    pub lease_cfg: LeaseConfig,
    /// The total time a hydrate body may take to arrive (µs): past it, 408, and the
    /// hydrate slot is free again. `PDSSWARM_HYDRATE_BODY_SECS`, default 60.
    pub hydrate_body_micros: u64,
    /// S4: how often to check whether another process reset the secrets (µs).
    /// `PDSSWARM_SECRETS_CHECK_SECS`, default 900.
    pub secrets_check_micros: u64,
    /// S5: behind a proxy, the header that carries the client's address
    /// (`X-Forwarded-For`, `Fly-Client-IP`); its rightmost valid IP is used for
    /// rate limits. `PDSSWARM_CLIENT_IP_HEADER`, off by default.
    pub client_ip_header: Option<axum::http::HeaderName>,
    /// A1-R1: the firehose's ping interval (µs); two of them without a word from a
    /// subscriber, or to send it one frame, close its socket.
    /// `PDSSWARM_FIREHOSE_PING_SECS`, default 30, at least 1.
    pub firehose_ping_micros: u64,
    /// Decision 5 (2026-12-28): the lowest device-list version this runtime accepts,
    /// the device's at deploy time, so a list from before it (in the bucket, or sent
    /// by anyone) is refused. `PDSSWARM_MIN_DEVICE_LIST_VERSION`, a plain number,
    /// default 0 (any).
    pub min_device_list_version: u64,
}

impl Config {
    pub fn from_env() -> Result<Config, ConfigError> {
        Self::from_vars(|k| std::env::var(k).ok())
    }

    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<Config, ConfigError> {
        let req = |k: &'static str| get(k).ok_or(ConfigError::Missing(k));
        let or = |k: &str, d: &str| get(k).unwrap_or_else(|| d.to_string());
        // `d` is already in microseconds.
        let secs = |k: &'static str, d: u64| match get(k) {
            None => Ok(d),
            Some(v) => v
                .parse::<u64>()
                .ok()
                .and_then(|s| s.checked_mul(1_000_000))
                .ok_or(ConfigError::Invalid(k)),
        };
        let defaults = LeaseConfig::default();
        Ok(Config {
            did: req("PDSSWARM_DID")?,
            hostname: req("PDSSWARM_HOSTNAME")?,
            plc_url: or("PDSSWARM_PLC_URL", DEFAULT_PLC_URL),
            appview: or("PDSSWARM_APPVIEW", DEFAULT_APPVIEW),
            // No default: an in-memory bucket loses everything on restart, so it must
            // be asked for (`memory://`, tests only).
            bucket_url: req("PDSSWARM_BUCKET_URL")?,
            listen: or("PDSSWARM_LISTEN", DEFAULT_LISTEN),
            hydrate_body_micros: secs("PDSSWARM_HYDRATE_BODY_SECS", DEFAULT_HYDRATE_BODY)?,
            secrets_check_micros: secs("PDSSWARM_SECRETS_CHECK_SECS", DEFAULT_SECRETS_CHECK)?,
            firehose_ping_micros: match secs("PDSSWARM_FIREHOSE_PING_SECS", DEFAULT_FIREHOSE_PING)?
            {
                0 => return Err(ConfigError::Invalid("PDSSWARM_FIREHOSE_PING_SECS")),
                p => p,
            },
            min_device_list_version: match get("PDSSWARM_MIN_DEVICE_LIST_VERSION") {
                None => 0,
                Some(v) => v
                    .parse()
                    .map_err(|_| ConfigError::Invalid("PDSSWARM_MIN_DEVICE_LIST_VERSION"))?,
            },
            client_ip_header: get("PDSSWARM_CLIENT_IP_HEADER")
                .map(|h| {
                    axum::http::HeaderName::from_bytes(h.trim().to_ascii_lowercase().as_bytes())
                        .map_err(|_| ConfigError::Invalid("PDSSWARM_CLIENT_IP_HEADER"))
                })
                .transpose()?,
            lease_cfg: LeaseConfig {
                length_micros: secs("PDSSWARM_LEASE_LENGTH_SECS", defaults.length_micros)?,
                skew_margin_micros: secs("PDSSWARM_LEASE_SKEW_SECS", defaults.skew_margin_micros)?,
            },
        })
    }
}

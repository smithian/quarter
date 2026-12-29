//! Shared HTTP clients: one `reqwest::Client`, and so one connection pool, per builder
//! configuration for the whole process. Adapters and runtime clients are built per call
//! (a `Deployer` per command, a `RuntimeClient` per runtime it names); each building its
//! own client opened fresh connections every time, and a test process running many
//! loopback stacks ran out of ephemeral ports to the sockets left in TIME_WAIT.
//! A pooled connection never resolves its host again, so whatever must see where a
//! hostname resolves now uses a configuration [`Config::resolving_afresh`].

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// How a client is built. Every field maps to one `ClientBuilder` setting; anything
/// left `None` (or `true` for redirects) keeps reqwest's default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Config {
    pub connect_timeout: Option<Duration>,
    pub read_timeout: Option<Duration>,
    pub timeout: Option<Duration>,
    /// Whether redirects are followed (reqwest's default policy) or refused.
    pub redirects: bool,
    /// No idle connection is kept: each request connects, and so resolves the host,
    /// afresh. For whatever must see where a hostname resolves *now* (B1, bug 3): a
    /// pooled keep-alive connection stays on the address it was opened to.
    pub afresh: bool,
}

impl Config {
    /// reqwest's defaults.
    pub const DEFAULT: Config = Config {
        connect_timeout: None,
        read_timeout: None,
        timeout: None,
        redirects: true,
        afresh: false,
    };

    /// A runtime's or a directory's API: connect 10 s, read 60 s, no redirects.
    pub const SERVICE: Config = Config {
        connect_timeout: Some(Duration::from_secs(10)),
        read_timeout: Some(Duration::from_secs(60)),
        timeout: None,
        redirects: false,
        afresh: false,
    };

    /// A provider's API: connect 10 s, each call within `total`.
    pub const fn provider(total: Duration) -> Config {
        Config {
            connect_timeout: Some(Duration::from_secs(10)),
            read_timeout: None,
            timeout: Some(total),
            redirects: true,
            afresh: false,
        }
    }

    /// This configuration with no idle connection kept ([`Config::afresh`]).
    pub const fn resolving_afresh(self) -> Config {
        Config {
            afresh: true,
            ..self
        }
    }

    fn build(self) -> Result<reqwest::Client, reqwest::Error> {
        let mut b = reqwest::Client::builder();
        if let Some(t) = self.connect_timeout {
            b = b.connect_timeout(t);
        }
        if let Some(t) = self.read_timeout {
            b = b.read_timeout(t);
        }
        if let Some(t) = self.timeout {
            b = b.timeout(t);
        }
        if self.afresh {
            b = b.pool_max_idle_per_host(0);
        }
        if !self.redirects {
            b = b.redirect(reqwest::redirect::Policy::none());
        }
        b.build()
    }
}

/// The process's client for `config` (a cheap clone of one shared pool).
pub fn client(config: Config) -> Result<reqwest::Client, reqwest::Error> {
    static CLIENTS: OnceLock<Mutex<HashMap<Config, reqwest::Client>>> = OnceLock::new();
    let mut clients = CLIENTS.get_or_init(Default::default).lock().unwrap();
    if let Some(c) = clients.get(&config) {
        return Ok(c.clone());
    }
    let c = config.build()?;
    clients.insert(config, c.clone());
    Ok(c)
}

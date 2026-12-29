//! Provisioning, failover, hostname moves and the rebuild drill (plan 4b): one adapter
//! per service behind a narrow trait, the runtime image, and the journalled
//! orchestrations built from shared idempotent steps.

pub mod auto;
pub mod cloudflare;
pub mod drill;
pub mod failover;
pub mod fly;
pub mod image;
pub mod move_hostname;
pub mod net;
#[allow(clippy::module_inception)]
pub mod provision;
pub mod relay;
pub mod steps;
pub mod teardown;
pub mod tigris;

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The Fly organization `provider set fly` checks a token against (HIGH-13.3): `flag`
/// (`--fly-org`), else the `[provider]` of `config.toml` in `dir` (the vault's
/// directory, when there is one). A token is only worth saving if it can see the
/// organization provisioning will use, so there is no default slug.
pub fn fly_org(flag: Option<&str>, dir: Option<&std::path::Path>) -> Result<String, String> {
    let from_config = || {
        dir.and_then(|d| crate::daemon::Config::load(d).ok())
            .and_then(|c| c.provider)
            .map(|p| p.fly_org)
    };
    match flag {
        Some(o) => Some(o.to_string()),
        None => from_config(),
    }
    .filter(|o| !o.trim().is_empty())
    .ok_or_else(|| {
        "name the Fly organization the token is for with --fly-org O (the same one \
         `create --provision --fly-org` will use)"
            .to_string()
    })
}

/// A URL an adapter may call: `https`, or plain `http` only to loopback (the mocks).
pub fn check_base(base: &str) -> Result<url::Url, String> {
    let u = url::Url::parse(base).map_err(|e| format!("{base}: {e}"))?;
    match u.scheme() {
        "https" => Ok(u),
        "http" if crate::daemon::is_loopback(&u) => Ok(u),
        _ => Err(format!("{base}: needs https (plain http only to loopback)")),
    }
}

/// `sha256:{hex}` of `bytes`.
pub fn sha256_digest(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!(
        "sha256:{}",
        data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(bytes))
    )
}

/// How long a runtime may take to receive a hydrate body (N4: 512 MB Machines).
pub const HYDRATE_BODY_SECS: u64 = 300;

/// Decision 5 (2026-12-28): the runtime's minimum device-list version, the store's
/// list's at deploy time. Set by [`steps::push_and_start`] beside [`runtime_env`],
/// and left out when the store has no list yet (a new account's first deploy).
pub const MIN_DEVICE_LIST_VERSION_VAR: &str = "PDSSWARM_MIN_DEVICE_LIST_VERSION";

/// A runtime Machine's env: exactly these names (S7; `object_store` ignores a
/// misspelt key silently). The Tigris key goes in [`runtime_secrets`], never here.
pub fn runtime_env(
    did: &str,
    hostname: &str,
    bucket: &str,
    plc_url: &str,
    s3_endpoint: &str,
    lease: &pdsswarm_core::lease::LeaseConfig,
) -> BTreeMap<String, String> {
    [
        ("PDSSWARM_DID", did.to_string()),
        ("PDSSWARM_HOSTNAME", hostname.to_string()),
        ("PDSSWARM_BUCKET_URL", format!("s3://{bucket}")),
        ("PDSSWARM_PLC_URL", plc_url.to_string()),
        ("PDSSWARM_CLIENT_IP_HEADER", "Fly-Client-IP".to_string()),
        (
            "PDSSWARM_LEASE_LENGTH_SECS",
            (lease.length_micros / 1_000_000).to_string(),
        ),
        (
            "PDSSWARM_LEASE_SKEW_SECS",
            (lease.skew_margin_micros / 1_000_000).to_string(),
        ),
        ("PDSSWARM_HYDRATE_BODY_SECS", HYDRATE_BODY_SECS.to_string()),
        ("AWS_ENDPOINT_URL_S3", s3_endpoint.to_string()),
        ("AWS_REGION", "auto".to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

/// The runtime's bucket-scoped key, as Fly secrets.
pub fn runtime_secrets(key_id: &str, secret: &str) -> BTreeMap<String, Zeroizing<String>> {
    BTreeMap::from([
        (
            "AWS_ACCESS_KEY_ID".to_string(),
            Zeroizing::new(key_id.to_string()),
        ),
        (
            "AWS_SECRET_ACCESS_KEY".to_string(),
            Zeroizing::new(secret.to_string()),
        ),
    ])
}

/// What a cloud adapter call can fail with.
#[derive(Debug, thiserror::Error)]
pub enum CloudError {
    #[error("{0}: unreachable: {1}")]
    Unreachable(&'static str, String),
    /// The service answered with an error status. `code` is its machine-readable code,
    /// when it gives one (Fly's `status`, an S3 `Code`, a Cloudflare error code).
    #[error("{service}: {status} {code:?}: {body}")]
    Api {
        service: &'static str,
        status: u16,
        code: Option<String>,
        body: String,
    },
    #[error("{0}")]
    Invalid(String),
    /// No new Machine can start in the region: `why` names it and why; `advice` is
    /// what to do where the region came from the configuration or the command line. A
    /// journalled run replaces `advice` with its own command (B1-R4-2).
    #[error("{why}: {advice}")]
    RegionClosed { why: String, advice: &'static str },
    #[error("timed out: {0}")]
    Timeout(String),
}

impl CloudError {
    pub fn status(&self) -> Option<u16> {
        match self {
            CloudError::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    pub fn code(&self) -> Option<&str> {
        match self {
            CloudError::Api { code, .. } => code.as_deref(),
            _ => None,
        }
    }

    pub fn is_unreachable(&self) -> bool {
        matches!(self, CloudError::Unreachable(..))
    }
}

/// What the provider says of an app's runtime (Q1, decided 2026-12-24): automatic
/// failover fires only on [`Health::Unhealthy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Health {
    /// A Machine is started and its health check passes.
    Healthy,
    /// No Machine is started, or the check is not passing.
    Unhealthy(String),
    /// The provider could not say: an API error, a 404, or no check reported.
    Unknown(String),
}

/// One Fly Machine as the API reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    pub id: String,
    pub name: String,
    pub state: String,
    pub region: String,
    /// `image_ref.digest`: the manifest the Machine actually runs.
    pub image_digest: Option<String>,
}

/// What a runtime Machine runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineSpec {
    /// The image reference in `config.image` (`{registry}/{app}:{tag}`).
    pub image: String,
    /// The pushed manifest digest; pinned with `image_pins` and checked after create.
    pub image_digest: String,
    pub env: BTreeMap<String, String>,
    /// The region to try first; `None` is Fly's nearest.
    pub region: Option<String>,
    pub min_secrets_version: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Region {
    pub code: String,
    pub geo: String,
    /// Where it is: the order a geo's regions are tried in is by distance.
    pub latitude: f64,
    pub longitude: f64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ip {
    pub ip: String,
    /// `shared_v4`, `v6`, or another Fly type.
    pub kind: String,
}

/// A custom hostname's certificate and the DNS records it needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertStatus {
    /// Ownership verified and a certificate active (S15).
    pub ready: bool,
    pub cname_target: Option<String>,
    /// The `_acme-challenge` CNAME: `(name, target)`.
    pub acme_challenge: Option<(String, String)>,
    /// The `_fly-ownership` TXT: `(name, app_value)`.
    pub ownership: Option<(String, String)>,
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub errors: Vec<String>,
}

/// The compute provider (Fly Machines).
#[async_trait]
pub trait Compute: Send + Sync {
    /// Create the app in our org. An app of that name already ours is done.
    async fn create_app(&self, name: &str) -> Result<(), CloudError>;
    /// Whether the app exists in our org.
    async fn app_exists(&self, name: &str) -> Result<bool, CloudError>;
    /// Whether Fly answers for the app at all, in any org: false only on a 404.
    async fn app_found(&self, name: &str) -> Result<bool, CloudError>;
    /// The canonical name of the org apps are made in (Fly's own slug, never an alias).
    async fn account(&self) -> Result<String, CloudError>;
    /// Destroy every Machine (forced), delete the app, and wait until it is gone.
    async fn destroy_app(&self, name: &str) -> Result<(), CloudError>;
    /// Set the app's secrets; returns the secrets version.
    async fn set_secrets(
        &self,
        app: &str,
        secrets: BTreeMap<String, Zeroizing<String>>,
    ) -> Result<u64, CloudError>;
    async fn machines(&self, app: &str) -> Result<Vec<Machine>, CloudError>;
    /// Create the app's Machine (named `runtime`). Callers list first. A capacity error
    /// tries the next region in the same geo; a Machine whose image digest is not the
    /// pushed one is destroyed and the call fails.
    async fn create_machine(&self, app: &str, spec: &MachineSpec) -> Result<Machine, CloudError>;
    /// What the provider reports of the app's runtime: its Machine's state and its
    /// `describeServer` health check.
    async fn machine_health(&self, app: &str) -> Health;
    /// Destroy every Machine of the app; returns once each is `destroyed`.
    async fn destroy_machines(&self, app: &str) -> Result<(), CloudError>;
    async fn wait(
        &self,
        app: &str,
        id: &str,
        state: &str,
        timeout: Duration,
    ) -> Result<(), CloudError>;
    async fn ips(&self, app: &str) -> Result<Vec<Ip>, CloudError>;
    /// One `shared_v4` and one `v6`, each only if missing.
    async fn assign_ips(&self, app: &str) -> Result<Vec<Ip>, CloudError>;
    /// Ask for a certificate for `hostname` (only if the app has none for it).
    async fn add_cert(&self, app: &str, hostname: &str) -> Result<CertStatus, CloudError>;
    async fn cert(&self, app: &str, hostname: &str) -> Result<Option<CertStatus>, CloudError>;
    /// The app's own hostname (`{app}.fly.dev`), reached through [`Net`] for control.
    fn app_host(&self, app: &str) -> String;
    /// The image reference a Machine of `app` runs for `tag`.
    fn image_ref(&self, app: &str, tag: &str) -> String;
    fn registry(&self) -> Result<image::Registry, image::ImageError>;
    /// Every region and Fly's nearest.
    async fn regions(&self) -> Result<(Vec<Region>, String), CloudError>;
    /// Whether a Machine can be started with `region` (`None`: Fly's nearest): a
    /// configured region that is deprecated, paid-only or unknown is refused, and so is
    /// a nearest whose geo has no open region. Asked before anything is made.
    async fn check_region(&self, region: Option<&str>) -> Result<(), CloudError>;
    /// The region an operation starts its Machine in, settled before it journals or
    /// makes anything (B1-R1): `asked` if a Machine can start there (refused if not);
    /// else the `old` deployment's region, or, if that has closed since, the nearest
    /// open region of its geo; else `None`, Fly's nearest (checked as
    /// [`check_region`](Compute::check_region) does).
    async fn settle_region(
        &self,
        asked: Option<&str>,
        old: Option<&str>,
    ) -> Result<Option<String>, CloudError>;
    async fn check_token(&self) -> Result<(), CloudError>;
}

/// A runtime's bucket-scoped key. The device keeps the id and policy ARN, never the
/// secret, which goes straight to Fly secrets.
pub struct ScopedKey {
    pub id: String,
    pub policy_arn: String,
    pub secret: Zeroizing<String>,
}

/// What listing by name found of a key and its policy (either may be missing after a
/// crash between the calls that make them).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FoundKey {
    pub key_id: Option<String>,
    pub policy_arn: Option<String>,
}

/// Object storage (Tigris).
#[async_trait]
pub trait Storage: Send + Sync {
    /// Create the bucket; one we already own is done.
    async fn create_bucket(&self, name: &str) -> Result<(), CloudError>;
    /// Empty the bucket, then delete it; a missing bucket is done.
    async fn delete_bucket(&self, name: &str) -> Result<(), CloudError>;
    async fn bucket_exists(&self, name: &str) -> Result<bool, CloudError>;
    /// A `no_default_allow` key named `name` with one policy (also `name`) on `bucket`.
    async fn scoped_key(&self, name: &str, bucket: &str) -> Result<ScopedKey, CloudError>;
    /// The key and policy named `name`, as far as they exist.
    async fn find_key(&self, name: &str) -> Result<FoundKey, CloudError>;
    /// Detach, delete the policy, delete the key; whatever is missing is done.
    async fn delete_key(
        &self,
        key_id: Option<&str>,
        policy_arn: Option<&str>,
    ) -> Result<(), CloudError>;
    /// `ListBuckets` with the admin key.
    async fn check_credentials(&self) -> Result<(), CloudError>;
    /// The S3 endpoint a runtime is given (`AWS_ENDPOINT_URL_S3`).
    fn s3_endpoint(&self) -> String;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordKind {
    Cname,
    A,
    Aaaa,
    Txt,
}

impl RecordKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            RecordKind::Cname => "CNAME",
            RecordKind::A => "A",
            RecordKind::Aaaa => "AAAA",
            RecordKind::Txt => "TXT",
        }
    }

    pub fn parse(s: &str) -> Option<RecordKind> {
        Some(match s {
            "CNAME" => RecordKind::Cname,
            "A" => RecordKind::A,
            "AAAA" => RecordKind::Aaaa,
            "TXT" => RecordKind::Txt,
            _ => return None,
        })
    }
}

/// A record to put in place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordSpec {
    pub kind: RecordKind,
    pub name: String,
    pub content: String,
    pub ttl: u64,
}

/// A record the zone holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub id: String,
    pub kind: RecordKind,
    pub name: String,
    pub content: String,
    pub ttl: u64,
    pub proxied: bool,
}

/// A zone of the DNS account: the id records are addressed by, its name (the apex),
/// and its authoritative nameservers when the provider reports them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    pub id: String,
    pub name: String,
    pub name_servers: Vec<String>,
}

impl Zone {
    /// Whether `hostname` is in this zone (the apex or below it), in any letter case.
    pub fn holds(&self, hostname: &str) -> bool {
        let h = hostname.trim_end_matches('.').to_ascii_lowercase();
        let z = self.name.trim_end_matches('.').to_ascii_lowercase();
        h == z || h.ends_with(&format!(".{z}"))
    }

    /// Whether `hostname` is this zone's apex, in any letter case.
    pub fn is_apex(&self, hostname: &str) -> bool {
        hostname
            .trim_end_matches('.')
            .eq_ignore_ascii_case(self.name.trim_end_matches('.'))
    }
}

/// DNS (Cloudflare). Records are never proxied.
#[async_trait]
pub trait Dns: Send + Sync {
    /// The zone holding `hostname`: the longest suffix among the account's zones.
    async fn zone(&self, hostname: &str) -> Result<Zone, CloudError>;
    /// The id of [`Dns::zone`].
    async fn zone_for(&self, hostname: &str) -> Result<String, CloudError> {
        Ok(self.zone(hostname).await?.id)
    }
    async fn records(&self, zone: &str, name: &str) -> Result<Vec<Record>, CloudError>;
    /// Put the record in place: update the existing one of that kind by id, else create.
    async fn upsert(&self, zone: &str, spec: &RecordSpec) -> Result<Record, CloudError>;
    /// Delete every record of `kind` named `name`.
    async fn delete(&self, zone: &str, name: &str, kind: RecordKind) -> Result<(), CloudError>;
    /// Delete the record with this id (gone already is done).
    async fn delete_record(&self, zone: &str, id: &str) -> Result<(), CloudError>;
    async fn check_token(&self) -> Result<(), CloudError>;
}

/// The relays a host announces itself to.
#[async_trait]
pub trait Relays: Send + Sync {
    async fn request_crawl(&self, hostname: &str) -> Vec<(String, Result<(), String>)>;
    async fn host_status(&self, hostname: &str) -> Vec<(String, Result<String, String>)>;
}

/// How the device reaches a hostname (S6).
#[async_trait]
pub trait Net: Send + Sync {
    /// The base URL that reaches `hostname`, or an error while it does not resolve to a
    /// serving runtime.
    async fn url_for(&self, hostname: &str) -> Result<String, CloudError>;
    /// Whether every one of `zone`'s authoritative nameservers answers `name`'s `kind`
    /// record with `content` now, each asked directly with nothing cached (B1, bug 4).
    /// The nameservers are `zone.name_servers`, or an NS lookup of the zone when the
    /// provider reported none.
    async fn authoritative(
        &self,
        zone: &Zone,
        name: &str,
        kind: RecordKind,
        content: &str,
    ) -> Result<bool, CloudError>;
}

/// The keychain accounts holding the device's provider credentials. They never leave
/// the device: the runtime gets only a bucket-scoped storage key.
pub const FLY_ACCOUNT: &str = "provider/fly";
pub const TIGRIS_ID_ACCOUNT: &str = "provider/tigris-id";
pub const TIGRIS_SECRET_ACCOUNT: &str = "provider/tigris-secret";
pub const CLOUDFLARE_ACCOUNT: &str = "provider/cloudflare";

/// The relays announced to when `[provider] relays` is not set.
pub const DEFAULT_RELAYS: &[&str] = &[
    "https://bsky.network",
    "https://relay1.us-east.bsky.network",
];

fn default_auto_failover_after_secs() -> u64 {
    1800
}

fn default_drill_every_days() -> u64 {
    7
}

/// `config.toml`'s `[provider]` table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub fly_org: String,
    /// The Fly region to start in; the nearest one when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// The Cloudflare zone the hostname lives in.
    pub zone: String,
    /// The relays to announce to; [`DEFAULT_RELAYS`] when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relays: Option<Vec<String>>,
    /// Awake seconds of a total outage before an automatic failover; 0 turns it off.
    #[serde(default = "default_auto_failover_after_secs")]
    pub auto_failover_after_secs: u64,
    /// Days between rebuild drills; 0 turns them off.
    #[serde(default = "default_drill_every_days")]
    pub drill_every_days: u64,
}

/// Where each provider's API lives: the real services, or the loopback mocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoints {
    pub fly_api: String,
    /// Fly's GraphQL API (an organization alias resolved to its slug).
    pub fly_graphql: String,
    pub fly_registry: String,
    pub tigris_s3: String,
    pub tigris_iam: String,
    pub cloudflare: String,
    /// How often the Fly adapter polls a wait.
    pub fly_poll: Duration,
}

impl Endpoints {
    pub fn real() -> Endpoints {
        Endpoints {
            fly_api: "https://api.machines.dev".into(),
            fly_graphql: "https://api.fly.io/graphql".into(),
            fly_registry: "https://registry.fly.io".into(),
            tigris_s3: "https://t3.storage.dev".into(),
            tigris_iam: "https://iam.storage.dev".into(),
            cloudflare: "https://api.cloudflare.com/client/v4".into(),
            fly_poll: Duration::from_secs(2),
        }
    }
}

/// Why the providers could not be made.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("missing provider credentials in the keychain: {}; run `pdsswarm provider set`", .0.join(", "))]
    Missing(Vec<&'static str>),
    #[error("the keychain item {0} is not UTF-8")]
    NotText(&'static str),
    #[error(transparent)]
    Vault(#[from] crate::vault::VaultError),
    #[error(transparent)]
    Cloud(#[from] CloudError),
    #[error("{0}")]
    Config(String),
}

/// One adapter per service: what every deployment operation works with.
#[derive(Clone)]
pub struct Providers {
    pub compute: std::sync::Arc<dyn Compute>,
    pub storage: std::sync::Arc<dyn Storage>,
    pub dns: std::sync::Arc<dyn Dns>,
    pub relays: std::sync::Arc<dyn Relays>,
    pub net: std::sync::Arc<dyn Net>,
}

impl Providers {
    /// The adapters for `cfg`, with every credential read from the keychain. All four
    /// are needed; the error names each one missing.
    pub fn from_keychain(
        secrets: &dyn crate::vault::SecretStore,
        cfg: &ProviderConfig,
        endpoints: &Endpoints,
    ) -> Result<Providers, ProviderError> {
        let mut missing = Vec::new();
        let mut read = |account: &'static str| -> Result<Option<Zeroizing<String>>, ProviderError> {
            match secrets.get(account)? {
                Some(b) => String::from_utf8(b.to_vec())
                    .map(|s| Some(Zeroizing::new(s)))
                    .map_err(|_| ProviderError::NotText(account)),
                None => {
                    missing.push(account);
                    Ok(None)
                }
            }
        };
        let fly = read(FLY_ACCOUNT)?;
        let tigris_id = read(TIGRIS_ID_ACCOUNT)?;
        let tigris_secret = read(TIGRIS_SECRET_ACCOUNT)?;
        let cloudflare = read(CLOUDFLARE_ACCOUNT)?;
        let (Some(fly), Some(tigris_id), Some(tigris_secret), Some(cloudflare)) =
            (fly, tigris_id, tigris_secret, cloudflare)
        else {
            return Err(ProviderError::Missing(missing));
        };
        let relays = match &cfg.relays {
            Some(r) => r.clone(),
            None => DEFAULT_RELAYS.iter().map(|r| r.to_string()).collect(),
        };
        Ok(Providers {
            compute: std::sync::Arc::new(
                fly::Fly::new(
                    &endpoints.fly_api,
                    &endpoints.fly_graphql,
                    &endpoints.fly_registry,
                    &cfg.fly_org,
                    fly,
                )?
                .with_poll(endpoints.fly_poll),
            ),
            storage: std::sync::Arc::new(tigris::Tigris::new(
                &endpoints.tigris_s3,
                &endpoints.tigris_iam,
                &tigris_id,
                tigris_secret,
            )?),
            dns: std::sync::Arc::new(cloudflare::Cloudflare::new(
                &endpoints.cloudflare,
                cloudflare,
            )?),
            relays: std::sync::Arc::new(
                relay::RelayList::new(&relays).map_err(ProviderError::Config)?,
            ),
            net: std::sync::Arc::new(net::RealNet),
        })
    }
}

impl steps::Deployer {
    /// The deployer for the vault in `dir` with `cfg`'s `[provider]` section: the
    /// provider credentials from the keychain, the image installed beside the vaults
    /// (`image install`), real timing. An error says what is missing.
    pub fn from_config(
        dir: &std::path::Path,
        cfg: &crate::daemon::Config,
        vault: std::sync::Arc<crate::vault::Vault>,
        store: std::sync::Arc<std::sync::Mutex<crate::store::Store>>,
        clock: std::sync::Arc<dyn pdsswarm_core::clock::Clock>,
        secrets: &dyn crate::vault::SecretStore,
        endpoints: &Endpoints,
    ) -> Result<steps::Deployer, String> {
        let pc = cfg
            .provider
            .as_ref()
            .ok_or("config.toml has no [provider] section")?;
        let p = Providers::from_keychain(secrets, pc, endpoints).map_err(|e| e.to_string())?;
        let image = image::StoredImage::open(&image::StoredImage::installed_dir(images_dir(dir)))
            .map_err(|e| match e {
            image::ImageError::TooOld { .. } => format!("the installed runtime image: {e}"),
            e => format!("no runtime image installed (`pdsswarm image install`): {e}"),
        })?;
        Ok(steps::Deployer {
            store,
            vault,
            clock,
            p,
            did: cfg.did.clone(),
            device_id: cfg.device_id.clone(),
            lease: cfg.lease(),
            plc_url: cfg
                .plc
                .clone()
                .unwrap_or_else(|| "https://plc.directory".into()),
            image,
            region: pc.region.clone(),
            timing: steps::Timing::real(),
        })
    }
}

/// Where the runtime image is installed for the vault in `dir`: beside the vaults.
pub fn images_dir(dir: &std::path::Path) -> &std::path::Path {
    dir.parent().unwrap_or(dir)
}

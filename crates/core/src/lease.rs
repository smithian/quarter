//! Signing leases: the primary device grants one party at a time the right to sign
//! commits until a deadline (spec § The lease protocol).
//!
//! - Only the primary, `rotation_keys[0]`, issues leases: grants, renewals, takeovers.
//!   It signs them with its lease key, which the current device list (signed by the
//!   primary's rotation key) names (decided 2026-12-21). A lease signed by any other
//!   key, the rotation key included, is rejected.
//! - A device list that changes the lease key ends the current lease for its holder,
//!   which stops signing at once. The issuer still waits the old lease out (expiry plus
//!   skew, a release, or a repo-key rotation) before leasing a new holder: a holder cut
//!   off from the device never sees the new list. Every party refuses a
//!   lease longer than its configured length plus skew, so a leaked lease key cannot
//!   issue one that never ends.
//! - `epoch` strictly increases across every lease for the DID; holders reject any
//!   lease at or below the highest epoch they have seen.
//! - A lease goes to a new holder only once every lease issued since the last hand-over
//!   has expired (plus skew), or its holder has signed a release with the repo key.
//!   Renewing the same holder is allowed, but never at a wall time before the current
//!   lease's start, so a clock stepped back cannot shorten the wait.
//! - A release names the holder's head (`last_rev`). Until the next lease is recorded,
//!   nothing is issued on a head behind it, so the next holder starts where the last
//!   one stopped and cannot fork its final commits.
//! - Epochs are time-derived, so a lease whose epoch is more than [`MAX_FUTURE_SKEW`]
//!   past the verifier's clock is rejected: one far-future epoch would otherwise make
//!   every later lease stale.
//! - A state that cannot know the current lease (rebuilt, or newly promoted to primary)
//!   issues nothing, renewals included, until `length + skew` has passed. A lease seen
//!   in that window can only extend it. Rotating the repo key ends every earlier claim,
//!   because commits signed with the old key no longer verify, and so lifts the wait.
//! - "skew" is the larger of the lease's own `skew_micros` (the issuer's margin, signed
//!   with the lease; decided 2026-12-18) and the local config's margin, so holder and
//!   issuer agree on it whatever their configs say.
//! - A holder signs only inside `not_before <= now < expires − skew` on the wall clock,
//!   before a deadline on the monotonic clock (so a wall clock stepped back cannot extend
//!   it), and only on a head at or after the lease's `last_rev`.
//!
//! Issuing and holding are separate roles. `issue` records the lease it grants but not a
//! holder's deadline; a party that issues to itself (a takeover) passes the lease to the
//! `accept` of its holder-side state.

use serde::{Deserialize, Serialize};

use crate::clock::Clock;
use crate::crypto::{sign_checked, CryptoError, PublicKey, Signer};
use crate::dagcbor::{to_dag_cbor, EncodeError};
use crate::devices::DeviceList;
use crate::tid::{Tid, MAX_FUTURE_SKEW};

/// 24 h: the lease length when no always-on renewer exists.
pub const DEFAULT_LEASE_NO_RENEWER: u64 = 86_400_000_000;
/// 15 min: the lease length with an always-on renewer.
pub const DEFAULT_LEASE_WITH_RENEWER: u64 = 900_000_000;
/// 30 s: the clock-skew margin. The plan's choice; the spec leaves it to the builder.
pub const DEFAULT_SKEW_MARGIN: u64 = 30_000_000;

/// Domain tags, so a lease or release signed by a rotation key can never be mistaken for
/// a PLC operation or for each other.
pub const LEASE_TYPE: &str = "pdsswarm.lease.v1";
pub const RELEASE_TYPE: &str = "pdsswarm.lease-release.v1";

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LeaseError {
    #[error("lease epoch {got} is not above the highest seen, {highest}")]
    StaleEpoch { got: u64, highest: u64 },
    #[error("issuer is not a rotation key")]
    UnknownIssuer,
    #[error("signature does not verify")]
    BadSignature,
    #[error("only the primary rotation key issues leases")]
    NotPrimary,
    #[error("the lease is not signed by the current device list's lease key")]
    NotLeaseKey,
    #[error("no device list names a lease key")]
    NoDeviceList,
    #[error("lease length {length} exceeds the cap {max}")]
    TooLong { length: u64, max: u64 },
    #[error("lease expires at {expires}, not after its start {not_before}")]
    Inverted { not_before: u64, expires: u64 },
    #[error("lease skew {skew} exceeds the cap {max}")]
    SkewTooLarge { skew: u64, max: u64 },
    #[error("device list version {got} is not above the highest accepted, {highest}")]
    StaleDeviceList { got: u64, highest: u64 },
    #[error("the lease key must be a P-256 did:key other than the repo key")]
    BadLeaseKey,
    #[error("the current lease is held until {until}")]
    NotExpired { until: u64 },
    #[error("the issuer's clock is behind the current lease's start, {not_before}")]
    ClockBehind { not_before: u64 },
    #[error("wrong $type")]
    WrongType,
    #[error("lease or release is for another DID")]
    WrongDid,
    #[error("signer does not match the lease's issuer")]
    IssuerMismatch,
    #[error("release does not match the current lease")]
    ReleaseMismatch,
    #[error("the released holder's head {last_rev} is ahead of the head given")]
    BehindRelease { last_rev: Tid },
    #[error("epoch or version {epoch} is beyond the future bound {limit}")]
    FutureEpoch { epoch: u64, limit: u64 },
    #[error("lease starts at {not_before}, beyond the future bound {limit}")]
    FutureStart { not_before: u64, limit: u64 },
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Encode(#[from] EncodeError),
}

/// What a lease says. Times are unix microseconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseBody {
    #[serde(rename = "$type")]
    pub ty: String,
    pub did: String,
    pub holder: String,
    pub epoch: u64,
    pub not_before: u64,
    pub expires: u64,
    pub last_rev: Option<Tid>,
    /// The issuer's clock-skew margin: the holder stops signing at `expires − skew`,
    /// and no other holder gets a lease before `expires + skew`. Each party uses the
    /// larger of this and its own configured margin.
    pub skew_micros: u64,
    /// The issuing lease key, as a did:key.
    pub issuer: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub body: LeaseBody,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

impl Lease {
    /// Sign `body` with `signer`, which must be the key named in `body.issuer`.
    pub fn sign(body: LeaseBody, signer: &dyn Signer) -> Result<Lease, LeaseError> {
        if signer.public().to_did_key() != body.issuer {
            return Err(LeaseError::IssuerMismatch);
        }
        let sig = sign_checked(signer, &to_dag_cbor(&body)?)?.to_vec();
        Ok(Lease { body, sig })
    }

    /// The type tag is right, the issuer is `lease_key` (the current device list's),
    /// the signature verifies, neither the epoch nor the start is past `now` +
    /// [`MAX_FUTURE_SKEW`], and the lease ends after it starts and is no longer than `max_length`, and its skew is
    /// no longer than `max_length` either.
    pub fn verify(&self, lease_key: &str, max_length: u64, now: u64) -> Result<(), LeaseError> {
        if self.body.ty != LEASE_TYPE {
            return Err(LeaseError::WrongType);
        }
        if self.body.issuer != lease_key {
            return Err(LeaseError::NotLeaseKey);
        }
        PublicKey::from_did_key(lease_key)?
            .verify(&to_dag_cbor(&self.body)?, &self.sig)
            .map_err(|_| LeaseError::BadSignature)?;
        check_not_future(self.body.epoch, now)?;
        // The start is bounded like the epoch (an issuer sets it to its `now`, never
        // above the epoch), so with the length cap no lease ends past `now` +
        // MAX_FUTURE_SKEW + `max_length`: a post-dated one from a leaked lease key
        // would raise `floor` and refuse every later issue until then (A1-R2).
        let limit = now.saturating_add(MAX_FUTURE_SKEW);
        if self.body.not_before > limit {
            return Err(LeaseError::FutureStart {
                not_before: self.body.not_before,
                limit,
            });
        }
        if self.body.expires <= self.body.not_before {
            return Err(LeaseError::Inverted {
                not_before: self.body.not_before,
                expires: self.body.expires,
            });
        }
        // The skew is signed with the lease and lengthens every wait for it (the next
        // holder's starts at `expires + skew`), so it is capped like the length: the
        // longest lease accepted is already the longest wait one lease may impose. A
        // larger skew is no clock margin, and an unbounded one from a leaked lease key
        // would hold every later hand-over off for good.
        if self.body.skew_micros > max_length {
            return Err(LeaseError::SkewTooLarge {
                skew: self.body.skew_micros,
                max: max_length,
            });
        }
        let length = self.body.expires - self.body.not_before;
        if length > max_length {
            return Err(LeaseError::TooLong {
                length,
                max: max_length,
            });
        }
        Ok(())
    }
}

/// The type tag is `expected`, `issuer` is the primary, and `sig` over the DAG-CBOR of
/// `body` verifies with it. Shared by leases and device lists.
pub(crate) fn verify_primary_signed<B: Serialize>(
    body: &B,
    ty: &str,
    expected: &str,
    issuer: &str,
    sig: &[u8],
    rotation_keys: &[String],
) -> Result<(), LeaseError> {
    if ty != expected {
        return Err(LeaseError::WrongType);
    }
    check_primary(rotation_keys, issuer)?;
    PublicKey::from_did_key(issuer)?
        .verify(&to_dag_cbor(body)?, sig)
        .map_err(|_| LeaseError::BadSignature)
}

/// A time-derived counter (an epoch or a device-list version) may not be more than
/// [`MAX_FUTURE_SKEW`] past `now`.
pub(crate) fn check_not_future(epoch: u64, now: u64) -> Result<(), LeaseError> {
    let limit = now.saturating_add(MAX_FUTURE_SKEW);
    if epoch > limit {
        return Err(LeaseError::FutureEpoch { epoch, limit });
    }
    Ok(())
}

/// `NotPrimary` for a rotation key other than the first, `UnknownIssuer` for any other.
pub(crate) fn check_primary(rotation_keys: &[String], issuer: &str) -> Result<(), LeaseError> {
    match rotation_keys.iter().position(|k| k == issuer) {
        Some(0) => Ok(()),
        Some(_) => Err(LeaseError::NotPrimary),
        None => Err(LeaseError::UnknownIssuer),
    }
}

/// A holder's statement that it has stopped signing under lease `epoch`, with its head
/// at that moment. Signed with the repo signing key, which every holder has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseBody {
    #[serde(rename = "$type")]
    pub ty: String,
    pub did: String,
    pub holder: String,
    pub epoch: u64,
    /// The rev of the holder's head when it released: the last commit it signed.
    pub last_rev: Option<Tid>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub body: ReleaseBody,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

impl Release {
    pub fn sign(body: ReleaseBody, signer: &dyn Signer) -> Result<Release, LeaseError> {
        let sig = sign_checked(signer, &to_dag_cbor(&body)?)?.to_vec();
        Ok(Release { body, sig })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseConfig {
    pub length_micros: u64,
    pub skew_margin_micros: u64,
}

impl Default for LeaseConfig {
    fn default() -> Self {
        LeaseConfig {
            length_micros: DEFAULT_LEASE_NO_RENEWER,
            skew_margin_micros: DEFAULT_SKEW_MARGIN,
        }
    }
}

impl LeaseConfig {
    /// The short lease used when an always-on renewer keeps it rolling.
    pub fn with_renewer() -> Self {
        LeaseConfig {
            length_micros: DEFAULT_LEASE_WITH_RENEWER,
            ..Self::default()
        }
    }
}

/// One party's view of the lease for a DID: as issuer (the primary) or as holder.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseState {
    did: String,
    rotation_keys: Vec<String>,
    /// The repo signing key, as a did:key; it signs releases.
    repo_key: String,
    cfg: LeaseConfig,
    highest_epoch: u64,
    current: Option<LeaseBody>,
    /// The holder of `current` has signed a release.
    released: bool,
    /// The head named by that release: nothing is issued on a head behind it until the
    /// next lease is recorded.
    #[serde(default)]
    release_last_rev: Option<Tid>,
    /// While set, this state cannot know the current lease: it issues nothing before
    /// this wall time (µs).
    recovered_until: Option<u64>,
    /// How many times a recovered window was entered or extended, ever: an entry the
    /// wall bound does not show (made under a wall clock stepped back) still shows
    /// here, to a driver tracking the window on the monotonic clock (A4-R15).
    #[serde(default)]
    recoveries: u64,
    /// The latest expiry of any lease recorded since the last hand-over.
    max_expires: u64,
    /// The largest `skew_micros` of those leases.
    #[serde(default)]
    max_skew: u64,
    /// No lease is issued at a wall time before this: the latest `not_before` recorded,
    /// or the time of the last repo-key rotation.
    floor: u64,
    /// The lease key named by the device list in force, as a did:key. `None` until a
    /// list is set, and again after the primary changes.
    #[serde(default)]
    lease_key: Option<String>,
    /// The highest device-list version ever accepted. Never reset, so an old list
    /// cannot come back even if the primary changes and changes back.
    #[serde(default)]
    list_version: u64,
    /// Wall time (µs) of the last repo-key rotation recorded, if any.
    #[serde(default)]
    rotated_at: Option<u64>,
    /// The highest epoch seen when that rotation was recorded: every lease at or below
    /// it was issued before the rotation (epochs only grow), so the rotation ended it.
    #[serde(default)]
    rotated_epoch: u64,
    /// The longest config (length and skew, each the largest) a lease or recovered
    /// window still outstanding may run on, kept when the config is shortened
    /// (A4-R10): every bound uses it, while leases are issued on `cfg`. Dropped at
    /// the next hand-over, when nothing issued before can bind any more.
    #[serde(default)]
    longest: Option<LeaseConfig>,
    /// Holder side: monotonic deadline for `current`. Not persisted: monotonic time
    /// restarts with the process, so a restored state signs nothing until it accepts a
    /// fresh lease.
    #[serde(skip)]
    mono_deadline: Option<u64>,
}

impl LeaseState {
    /// For a brand-new account, where no lease can exist yet.
    pub fn genesis(
        did: &str,
        rotation_keys: Vec<String>,
        repo_key: PublicKey,
        cfg: LeaseConfig,
    ) -> LeaseState {
        LeaseState {
            did: did.to_string(),
            rotation_keys,
            repo_key: repo_key.to_did_key(),
            cfg,
            highest_epoch: 0,
            current: None,
            released: false,
            release_last_rev: None,
            recovered_until: None,
            recoveries: 0,
            max_expires: 0,
            max_skew: 0,
            floor: 0,
            lease_key: None,
            list_version: 0,
            rotated_at: None,
            rotated_epoch: 0,
            longest: None,
            mono_deadline: None,
        }
    }

    /// For lost or unknown state: an unknown lease may exist, so no lease is issued to
    /// any holder before `now + length + skew`.
    pub fn recovered(
        did: &str,
        rotation_keys: Vec<String>,
        repo_key: PublicKey,
        cfg: LeaseConfig,
        now: u64,
    ) -> LeaseState {
        let mut s = Self::genesis(did, rotation_keys, repo_key, cfg);
        s.start_recovery(now);
        s
    }

    /// Enter (or extend) the recovered window from wall time `now`, keeping every
    /// stored bound (`max_expires`, `max_skew`, `highest_epoch`, the current lease):
    /// nothing is issued before `now` plus the longer of `length` (the caller's
    /// configured length) and this state's own, plus skew, nor to another holder before
    /// the current lease's bound. The window never shrinks.
    pub fn enter_recovery(&mut self, now: u64, length: u64) {
        self.start_recovery(now);
        let until = now
            .saturating_add(length)
            .saturating_add(self.bound_config().skew_margin_micros);
        self.recovered_until = self.recovered_until.max(Some(until));
    }

    /// The wall time (µs) before which this state issues nothing, while it cannot know
    /// the current lease. `None` outside a recovered window.
    pub fn recovered_until(&self) -> Option<u64> {
        self.recovered_until
    }

    /// How many times a recovered window was entered or extended, ever.
    pub fn recoveries(&self) -> u64 {
        self.recoveries
    }

    /// The wall time (µs) before which the lease in force binds every holder but its
    /// own: the latest expiry recorded since the last hand-over, plus the largest skew.
    /// `None` with no lease, or once it was released (a repo-key rotation counts).
    pub fn binds_until(&self) -> Option<u64> {
        if self.released || self.current.is_none() {
            return None;
        }
        let skew = self.max_skew.max(self.bound_config().skew_margin_micros);
        Some(self.max_expires.saturating_add(skew))
    }

    fn start_recovery(&mut self, now: u64) {
        let b = self.bound_config();
        let until = now
            .saturating_add(b.length_micros)
            .saturating_add(b.skew_margin_micros);
        self.recovered_until = self.recovered_until.max(Some(until));
        self.recoveries = self.recoveries.saturating_add(1);
    }

    pub fn highest_epoch(&self) -> u64 {
        self.highest_epoch
    }

    pub fn current(&self) -> Option<&LeaseBody> {
        self.current.as_ref()
    }

    pub fn config(&self) -> &LeaseConfig {
        &self.cfg
    }

    /// The config every bound uses: the issuing config, or the longer one a lease or
    /// window still outstanding may run on, if it was shortened since (A4-R10).
    pub fn bound_config(&self) -> LeaseConfig {
        let l = self.longest.unwrap_or(self.cfg);
        LeaseConfig {
            length_micros: l.length_micros.max(self.cfg.length_micros),
            skew_margin_micros: l.skew_margin_micros.max(self.cfg.skew_margin_micros),
        }
    }

    /// The largest skew of the leases recorded since the last hand-over.
    pub fn max_skew(&self) -> u64 {
        self.max_skew
    }

    /// The repo key (a `did:key`) releases verify with: the one the holder signs with.
    pub fn repo_key(&self) -> &str {
        &self.repo_key
    }

    /// Issue on `cfg` from now on, longer or shorter (decision 7, 2026-12-28: the
    /// device issues `min(desired, the runtime's maximum)`, so the runtime accepts
    /// it); true if it changed. Every bound already recorded (`max_expires`,
    /// `max_skew`, a recovered window) is kept, and so is the config before, for the
    /// bounds of what was issued or entered on it: `bound_config` never decreases
    /// until the next hand-over (A4-R10).
    pub fn adopt_config(&mut self, cfg: LeaseConfig) -> bool {
        if cfg == self.cfg {
            return false;
        }
        self.longest = Some(self.bound_config());
        self.cfg = cfg;
        true
    }

    /// The lease key of the device list in force, if any.
    pub fn lease_key(&self) -> Option<&str> {
        self.lease_key.as_deref()
    }

    /// The highest device-list version accepted.
    pub fn list_version(&self) -> u64 {
        self.list_version
    }

    /// Refuse every device list at or below `version` from now on (decision 5,
    /// 2026-12-28): `list_version` becomes the larger of the two, so a floor never
    /// lowers it.
    pub fn raise_list_floor(&mut self, version: u64) {
        self.list_version = self.list_version.max(version);
    }

    /// The longest lease this party accepts: its configured length plus skew.
    pub fn max_length(&self) -> u64 {
        self.cfg
            .length_micros
            .saturating_add(self.cfg.skew_margin_micros)
    }

    /// Adopt a device list confirmed at wall time `now`: it verifies against the
    /// rotation keys (signed by the primary, version not in the future), is for this
    /// DID, is newer than every list accepted before, and names a P-256 lease key that
    /// is not the repo key. If it changes the lease key, the current lease ends for its
    /// holder (decided 2026-12-21): it stops signing at once. The issuer keeps the old
    /// lease's bound (decided 2026-12-25): a holder cut off from the device never sees
    /// the new list, so a new holder is leased only as for any takeover, past the old
    /// lease's expiry plus skew, after its release, or after a repo-key rotation.
    /// Epochs carry on.
    pub fn set_device_list(&mut self, list: &DeviceList, now: u64) -> Result<(), LeaseError> {
        list.verify(&self.rotation_keys, now)?;
        if list.body.did != self.did {
            return Err(LeaseError::WrongDid);
        }
        if list.body.version <= self.list_version {
            return Err(LeaseError::StaleDeviceList {
                got: list.body.version,
                highest: self.list_version,
            });
        }
        let key =
            PublicKey::from_did_key(&list.body.lease_key).map_err(|_| LeaseError::BadLeaseKey)?;
        let repo = PublicKey::from_did_key(&self.repo_key)?;
        if !matches!(key, PublicKey::P256(_))
            || key == repo
            || key.to_did_key() != list.body.lease_key
        {
            return Err(LeaseError::BadLeaseKey);
        }
        if self.lease_key.as_deref() != Some(list.body.lease_key.as_str()) {
            // Holder side: nothing more is signed under the old lease. `current`,
            // `released` and the `max_expires`/`max_skew` bound stay for the issuer.
            self.mono_deadline = None;
        }
        self.lease_key = Some(list.body.lease_key.clone());
        self.list_version = list.body.version;
        Ok(())
    }

    /// `lease` verifies under the device list in force and this party's cap, and is
    /// for this DID. Also used to re-check a lease already recorded.
    pub fn verify_lease(&self, lease: &Lease, now: u64) -> Result<(), LeaseError> {
        let key = self.lease_key.as_deref().ok_or(LeaseError::NoDeviceList)?;
        lease.verify(key, self.max_length(), now)?;
        if lease.body.did != self.did {
            return Err(LeaseError::WrongDid);
        }
        Ok(())
    }

    /// The skew margin for `body`: the larger of its own and this party's config.
    pub fn skew_for(&self, body: &LeaseBody) -> u64 {
        body.skew_micros.max(self.cfg.skew_margin_micros)
    }

    /// The skew margin for the current lease, if any.
    pub fn signing_skew(&self) -> Option<u64> {
        self.current.as_ref().map(|c| self.skew_for(c))
    }

    /// Apply a PLC change to the rotation keys, confirmed at wall time `now`. The epoch
    /// counter carries on. If the primary changes, the new primary cannot know the old
    /// one's latest lease, so this state enters the recovered window from `now`, and
    /// forgets the lease key until the new primary's device list arrives (the highest
    /// list version is kept).
    pub fn set_rotation_keys(&mut self, keys: Vec<String>, now: u64) {
        if keys.first() != self.rotation_keys.first() {
            self.start_recovery(now);
            self.lease_key = None;
        }
        self.rotation_keys = keys;
    }

    /// Fast failover: the PLC update that rotates `verificationMethods.atproto` to
    /// `new_key` was confirmed at wall time `now`. Commits signed with the old key no
    /// longer verify, so every earlier lease's claim ends: the current one counts as
    /// released, the recovered window is lifted, a held deadline is dropped, and no lease
    /// is issued at a wall time before `now`.
    pub fn rotate_repo_key(&mut self, new_key: PublicKey, now: u64) {
        self.repo_key = new_key.to_did_key();
        self.released = true;
        self.release_last_rev = None;
        self.recovered_until = None;
        self.mono_deadline = None;
        self.floor = self.floor.max(now);
        self.rotated_at = Some(now);
        self.rotated_epoch = self.highest_epoch;
    }

    /// Whether the lease in force was ended by its holder's release (one
    /// [`Self::record_release`] verified, or a repo-key rotation, which counts the
    /// current lease as released): it binds no other holder. False with no lease.
    pub fn released(&self) -> bool {
        self.released && self.current.is_some()
    }

    /// Whether the lease in force, if any, was issued before the last repo-key
    /// rotation: its holder's commits no longer verify, so it holds nothing back. False
    /// when no rotation was ever recorded.
    pub fn ended_by_rotation(&self) -> bool {
        match (self.rotated_at, &self.current) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(_), Some(cur)) => cur.epoch <= self.rotated_epoch,
        }
    }

    /// Issue (grant or renew) a lease to `holder`. The signer must be the lease key of
    /// the device list in force.
    pub fn issue(
        &mut self,
        holder: &str,
        now: u64,
        head_rev: Option<Tid>,
        signer: &dyn Signer,
    ) -> Result<Lease, LeaseError> {
        let issuer = signer.public().to_did_key();
        let lease_key = self.lease_key.as_deref().ok_or(LeaseError::NoDeviceList)?;
        if issuer != lease_key {
            return Err(LeaseError::NotLeaseKey);
        }
        if now < self.floor {
            return Err(LeaseError::ClockBehind {
                not_before: self.floor,
            });
        }
        let held = match &self.current {
            Some(cur) if cur.holder != holder => self.binds_until(),
            _ => None,
        };
        let hand_over = self.released || self.current.as_ref().is_none_or(|c| c.holder != holder);
        if let Some(until) = held.max(self.recovered_until).filter(|&u| now < u) {
            return Err(LeaseError::NotExpired { until });
        }
        if let Some(last_rev) = self.release_last_rev {
            if head_rev.is_none_or(|h| h < last_rev) {
                return Err(LeaseError::BehindRelease { last_rev });
            }
        }
        // Time-derived (spec, "The lease protocol"): strictly above every epoch seen,
        // and at least `now`, so a primary that lost its records still outranks any
        // earlier lease once it has waited out `length + skew`. Checked: an epoch at
        // the top (a corrupt store) is beyond every bound, and never wraps.
        let epoch = self
            .highest_epoch
            .checked_add(1)
            .ok_or(LeaseError::FutureEpoch {
                epoch: self.highest_epoch,
                limit: now.saturating_add(MAX_FUTURE_SKEW),
            })?
            .max(now);
        let body = LeaseBody {
            ty: LEASE_TYPE.to_string(),
            did: self.did.clone(),
            holder: holder.to_string(),
            epoch,
            not_before: now,
            expires: now.saturating_add(self.cfg.length_micros),
            last_rev: head_rev,
            skew_micros: self.cfg.skew_margin_micros,
            issuer,
        };
        let lease = Lease::sign(body, signer)?;
        // The window (if any) has passed.
        self.recovered_until = None;
        if hand_over {
            // Every earlier lease and window has passed: only this one, on `cfg`, binds.
            self.longest = None;
        }
        self.record(&lease.body);
        Ok(lease)
    }

    /// The primary taking the lease for itself: `issue` with its own holder ID.
    pub fn takeover(
        &mut self,
        holder: &str,
        now: u64,
        head_rev: Option<Tid>,
        signer: &dyn Signer,
    ) -> Result<Lease, LeaseError> {
        self.issue(holder, now, head_rev, signer)
    }

    /// Holder side: stop signing under the current lease and return the release to send
    /// to the primary, signed with the repo key. `head_rev` is the holder's head: the
    /// caller must hold off every commit while it releases, so no later one exists.
    pub fn release(
        &mut self,
        holder_id: &str,
        head_rev: Option<Tid>,
        signer: &dyn Signer,
    ) -> Result<Release, LeaseError> {
        let cur = self
            .current
            .as_ref()
            .filter(|c| c.holder == holder_id)
            .ok_or(LeaseError::ReleaseMismatch)?;
        let r = Release::sign(
            ReleaseBody {
                ty: RELEASE_TYPE.to_string(),
                did: self.did.clone(),
                holder: cur.holder.clone(),
                epoch: cur.epoch,
                last_rev: head_rev,
            },
            signer,
        )?;
        self.record_release(&r)?;
        self.mono_deadline = None;
        Ok(r)
    }

    /// Record a release of the current lease, signed with the repo key. From then on the
    /// holder may not sign under it, and no lease is issued on a head behind its
    /// `last_rev`.
    pub fn record_release(&mut self, r: &Release) -> Result<(), LeaseError> {
        if r.body.ty != RELEASE_TYPE {
            return Err(LeaseError::WrongType);
        }
        if r.body.did != self.did {
            return Err(LeaseError::WrongDid);
        }
        PublicKey::from_did_key(&self.repo_key)?
            .verify(&to_dag_cbor(&r.body)?, &r.sig)
            .map_err(|_| LeaseError::BadSignature)?;
        match &self.current {
            Some(cur) if cur.epoch == r.body.epoch && cur.holder == r.body.holder => {
                self.released = true;
                self.release_last_rev = r.body.last_rev;
                Ok(())
            }
            _ => Err(LeaseError::ReleaseMismatch),
        }
    }

    /// Holder side: take a lease from the primary. Records a monotonic deadline of
    /// `mono_now + (expires − skew − wall_now)`.
    pub fn accept(&mut self, lease: Lease, clock: &dyn Clock) -> Result<(), LeaseError> {
        self.verify_lease(&lease, clock.now_micros())?;

        if lease.body.epoch <= self.highest_epoch {
            return Err(LeaseError::StaleEpoch {
                got: lease.body.epoch,
                highest: self.highest_epoch,
            });
        }
        let remaining = lease
            .body
            .expires
            .saturating_sub(self.skew_for(&lease.body))
            .saturating_sub(clock.now_micros());
        self.record(&lease.body);
        self.mono_deadline = Some(clock.monotonic_micros().saturating_add(remaining));
        Ok(())
    }

    /// Whether `holder_id` may sign a commit on `head_rev` now.
    pub fn may_sign(&self, holder_id: &str, clock: &dyn Clock, head_rev: Option<&Tid>) -> bool {
        let (Some(cur), Some(deadline)) = (&self.current, self.mono_deadline) else {
            return false;
        };
        let now = clock.now_micros();
        let rev_ok = match &cur.last_rev {
            None => true,
            Some(last) => head_rev.is_some_and(|h| h >= last),
        };
        cur.holder == holder_id
            && !self.released
            && cur.not_before <= now
            && now < cur.expires.saturating_sub(self.skew_for(cur))
            && clock.monotonic_micros() < deadline
            && rev_ok
    }

    fn record(&mut self, body: &LeaseBody) {
        let same_claim = !self.released
            && self
                .current
                .as_ref()
                .is_some_and(|c| c.holder == body.holder);
        if same_claim {
            self.max_expires = self.max_expires.max(body.expires);
            self.max_skew = self.max_skew.max(body.skew_micros);
        } else {
            // A hand-over: whatever this party held, it no longer does.
            self.mono_deadline = None;
            self.max_expires = body.expires;
            self.max_skew = body.skew_micros;
        }
        // A lease seen while recovering can only extend the window.
        if let Some(until) = self.recovered_until {
            let seen = body.expires.saturating_add(self.skew_for(body));
            self.recovered_until = Some(until.max(seen));
        }
        self.floor = self.floor.max(body.not_before);
        // Never lowered: every caller records an epoch above it, and a record is no
        // place to learn otherwise.
        self.highest_epoch = self.highest_epoch.max(body.epoch);
        self.current = Some(body.clone());
        self.released = false;
        self.release_last_rev = None;
    }
}

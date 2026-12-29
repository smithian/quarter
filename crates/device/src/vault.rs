//! The device's keys.
//!
//! - Rotation key (P-256, hardware, user presence on every use): signs PLC operations
//!   and device lists only.
//! - Lease key (P-256, hardware, no presence): signs leases, so an always-on primary
//!   renews unattended (spec § Keys, "Lease key").
//! - Repo key (K-256, software): the DID's atproto key, sealed to a runtime in a grant
//!   and used to sign when cut off.
//! - Control key (P-256, software): signs device tokens for the control channel.
//!
//! Hardware keys live as handles in `{dir}/se/{rotation,lease}.handle`; on macOS a
//! handle is CryptoKit's `dataRepresentation`, usable only on this Mac's Secure
//! Enclave. Software keys live in a [`SecretStore`] (the login keychain on macOS),
//! never in `dir`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use pdsswarm_core::crypto::{CryptoError, KeyAlg, PublicKey, Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub mod enclave;
#[cfg(target_os = "macos")]
pub mod keychain;

pub use enclave::EnclaveKeys;
#[cfg(target_os = "macos")]
pub use keychain::KeychainSecretStore;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault io: {0}")]
    Io(#[from] std::io::Error),
    #[error("secret store: {0}")]
    Secrets(String),
    #[error("hardware key: {0}")]
    Hardware(String),
    #[error("vault is corrupt: {0}")]
    Corrupt(String),
    #[error("a vault already exists in {0}")]
    Exists(PathBuf),
    #[error("no vault in {0}")]
    Missing(PathBuf),
}

/// Where software secrets live: the login keychain on macOS, memory in tests.
pub trait SecretStore: Send + Sync {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError>;
    fn put(&self, account: &str, secret: &[u8]) -> Result<(), VaultError>;
    fn delete(&self, account: &str) -> Result<(), VaultError>;
}

/// A [`SecretStore`] in memory.
#[derive(Default)]
pub struct MemorySecretStore {
    items: std::sync::Mutex<std::collections::BTreeMap<String, Zeroizing<Vec<u8>>>>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        Ok(self.items.lock().unwrap().get(account).cloned())
    }

    fn put(&self, account: &str, secret: &[u8]) -> Result<(), VaultError> {
        self.items
            .lock()
            .unwrap()
            .insert(account.to_string(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), VaultError> {
        self.items.lock().unwrap().remove(account);
        Ok(())
    }
}

/// P-256 keys held by hardware, addressed by opaque handles.
pub trait HardwareKeys: Send + Sync {
    /// A new key; `presence` requires the user (Touch ID or password) on every use.
    /// Returns its handle and public key.
    fn create(&self, presence: bool) -> Result<(Vec<u8>, PublicKey), VaultError>;
    /// A signer for the key `handle`; `reason` is shown if the key asks for the user.
    fn signer(&self, handle: Vec<u8>, public: PublicKey, reason: String) -> Box<dyn Signer>;
}

/// A software stand-in for the Secure Enclave, for tests and non-macOS builds: the
/// "handle" is the private key itself. It counts signatures, and remembers which keys
/// asked for presence.
#[derive(Default)]
pub struct SoftHardwareKeys {
    signs: Arc<std::sync::atomic::AtomicU64>,
    presence: std::sync::Mutex<Vec<String>>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    forbid: Arc<std::sync::atomic::AtomicBool>,
}

impl SoftHardwareKeys {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many signatures every signer from this source has made.
    pub fn sign_count(&self) -> u64 {
        self.signs.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the key with this did:key was created with `presence`.
    pub fn requires_presence(&self, did_key: &str) -> bool {
        self.presence.lock().unwrap().iter().any(|k| k == did_key)
    }

    /// While set, every key that asks for the user fails as a cancelled Touch ID.
    pub fn cancel_presence(&self, on: bool) {
        self.cancel.store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// While set, a key that asks for the user panics when it signs: for proving that
    /// an unattended path never reaches Touch ID.
    pub fn forbid_presence(&self, on: bool) {
        self.forbid.store(on, std::sync::atomic::Ordering::SeqCst);
    }
}

impl HardwareKeys for SoftHardwareKeys {
    fn create(&self, presence: bool) -> Result<(Vec<u8>, PublicKey), VaultError> {
        let key = SigningKey::generate(KeyAlg::P256, &mut OsRng);
        if presence {
            self.presence
                .lock()
                .unwrap()
                .push(key.public().to_did_key());
        }
        Ok((key.to_bytes().to_vec(), key.public()))
    }

    fn signer(&self, handle: Vec<u8>, public: PublicKey, _reason: String) -> Box<dyn Signer> {
        Box::new(SoftSigner {
            key: SigningKey::from_bytes(KeyAlg::P256, &handle).ok(),
            presence: self.requires_presence(&public.to_did_key()),
            public,
            signs: self.signs.clone(),
            cancel: self.cancel.clone(),
            forbid: self.forbid.clone(),
        })
    }
}

struct SoftSigner {
    key: Option<SigningKey>,
    public: PublicKey,
    signs: Arc<std::sync::atomic::AtomicU64>,
    presence: bool,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    forbid: Arc<std::sync::atomic::AtomicBool>,
}

impl Signer for SoftSigner {
    fn public(&self) -> PublicKey {
        self.public.clone()
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], CryptoError> {
        let key = self.key.as_ref().ok_or(CryptoError::Unavailable)?;
        if self.presence && self.forbid.load(std::sync::atomic::Ordering::SeqCst) {
            panic!("a key that asks for the user signed on a path that must not ask");
        }
        if self.presence && self.cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(CryptoError::UserCancelled);
        }
        if key.public() != self.public {
            return Err(CryptoError::InvalidKey);
        }
        self.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Signer::sign(key, msg)
    }
}

/// The vault's public keys, as did:keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeys {
    pub rotation: String,
    pub lease: String,
    pub repo: String,
    pub control: String,
}

/// `{dir}/vault.json`: everything about the vault that is not secret.
#[derive(Clone, Serialize, Deserialize)]
struct VaultFile {
    vault_id: String,
    keys: VaultKeys,
    /// A repo key made for a rotation that is not yet confirmed: its secret is in the
    /// secret store under `{vault_id}/repo-key-pending`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_repo: Option<String>,
    /// Repo keys rotated away, oldest first. Their secrets are deleted; the did:keys
    /// verify history signed before each rotation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired_repo: Vec<String>,
}

const VAULT_FILE: &str = "vault.json";
const VAULT_TMP: &str = "vault.json.tmp";
const ROTATION_HANDLE: &str = "se/rotation.handle";
const LEASE_HANDLE: &str = "se/lease.handle";

/// The repo keys, which a rotation changes in place.
struct RepoKeys {
    file: VaultFile,
    repo: SigningKey,
    pending: Option<SigningKey>,
}

pub struct Vault {
    dir: PathBuf,
    vault_id: String,
    secrets: Arc<dyn SecretStore>,
    hw: Arc<dyn HardwareKeys>,
    rotation_handle: Vec<u8>,
    lease_handle: Vec<u8>,
    repo: RwLock<RepoKeys>,
    control: SigningKey,
    #[cfg(any(test, feature = "testkit"))]
    fail_promote: std::sync::atomic::AtomicBool,
}

fn repo_account(vault_id: &str) -> String {
    format!("{vault_id}/repo-key")
}

fn pending_account(vault_id: &str) -> String {
    format!("{vault_id}/repo-key-pending")
}

fn control_account(vault_id: &str) -> String {
    format!("{vault_id}/control-key")
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn file_bytes(file: &VaultFile) -> Result<Vec<u8>, VaultError> {
    serde_json::to_vec_pretty(file).map_err(|e| VaultError::Corrupt(e.to_string()))
}

/// Replace `vault.json` atomically: a temp file, fsync, rename, fsync of the directory.
fn rewrite_file(dir: &Path, file: &VaultFile) -> Result<(), VaultError> {
    let tmp = dir.join(VAULT_TMP);
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    write_private(&tmp, &file_bytes(file)?)?;
    std::fs::rename(&tmp, dir.join(VAULT_FILE))?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// The software key in `account`, which must be `want` if given.
fn software_key(
    secrets: &dyn SecretStore,
    account: &str,
    alg: KeyAlg,
) -> Result<Option<SigningKey>, VaultError> {
    let Some(secret) = secrets.get(account)? else {
        return Ok(None);
    };
    SigningKey::from_bytes(alg, &secret)
        .map(Some)
        .map_err(|_| VaultError::Corrupt(format!("{account} is not a key")))
}

impl Vault {
    /// Make every key and a random vault id. Hardware keys first, so a failure there
    /// leaves no software secret behind.
    pub fn create(
        dir: &Path,
        secrets: Arc<dyn SecretStore>,
        hw: Arc<dyn HardwareKeys>,
    ) -> Result<Vault, VaultError> {
        if dir.join(VAULT_FILE).exists() {
            return Err(VaultError::Exists(dir.to_path_buf()));
        }
        let (rotation_handle, rotation) = hw.create(true)?;
        let (lease_handle, lease) = hw.create(false)?;
        let repo = SigningKey::generate(KeyAlg::K256, &mut OsRng);
        let control = SigningKey::generate(KeyAlg::P256, &mut OsRng);
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let vault_id = data_encoding::BASE32_NOPAD.encode(&id).to_ascii_lowercase();
        secrets.put(
            &repo_account(&vault_id),
            &Zeroizing::new(repo.to_bytes())[..],
        )?;
        secrets.put(
            &control_account(&vault_id),
            &Zeroizing::new(control.to_bytes())[..],
        )?;
        write_private(&dir.join(ROTATION_HANDLE), &rotation_handle)?;
        write_private(&dir.join(LEASE_HANDLE), &lease_handle)?;
        let keys = VaultKeys {
            rotation: rotation.to_did_key(),
            lease: lease.to_did_key(),
            repo: repo.public().to_did_key(),
            control: control.public().to_did_key(),
        };
        let file = VaultFile {
            vault_id: vault_id.clone(),
            keys,
            pending_repo: None,
            retired_repo: Vec::new(),
        };
        // Written last: a vault exists only once everything it names does.
        write_private(&dir.join(VAULT_FILE), &file_bytes(&file)?)?;
        Ok(Vault {
            dir: dir.to_path_buf(),
            vault_id,
            secrets,
            hw,
            rotation_handle,
            lease_handle,
            repo: RwLock::new(RepoKeys {
                file,
                repo,
                pending: None,
            }),
            control,
            #[cfg(any(test, feature = "testkit"))]
            fail_promote: Default::default(),
        })
    }

    /// Open the vault in `dir`, reading the software keys once (N1). A repo-key
    /// promotion a crash interrupted is finished here: the secret store already holds
    /// the pending key as the repo key, `vault.json` does not yet.
    pub fn open(
        dir: &Path,
        secrets: Arc<dyn SecretStore>,
        hw: Arc<dyn HardwareKeys>,
    ) -> Result<Vault, VaultError> {
        let bytes = match std::fs::read(dir.join(VAULT_FILE)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(VaultError::Missing(dir.to_path_buf()))
            }
            Err(e) => return Err(e.into()),
        };
        let mut file: VaultFile =
            serde_json::from_slice(&bytes).map_err(|e| VaultError::Corrupt(e.to_string()))?;
        for k in [&file.keys.rotation, &file.keys.lease] {
            if !PublicKey::from_did_key(k).is_ok_and(|p| p.alg() == KeyAlg::P256) {
                return Err(VaultError::Corrupt(format!("{k} is not a P-256 did:key")));
            }
        }
        let id = file.vault_id.clone();
        let mismatch =
            |account: String| VaultError::Corrupt(format!("{account} does not match vault.json"));
        let missing = |account: String| VaultError::Secrets(format!("{account} is missing"));
        let repo = software_key(&*secrets, &repo_account(&id), KeyAlg::K256)?
            .ok_or_else(|| missing(repo_account(&id)))?;
        let repo_did = repo.public().to_did_key();
        let mut pending = None;
        if repo_did == file.keys.repo {
            if let Some(p) = &file.pending_repo {
                let key = software_key(&*secrets, &pending_account(&id), KeyAlg::K256)?
                    .ok_or_else(|| missing(pending_account(&id)))?;
                if &key.public().to_did_key() != p {
                    return Err(mismatch(pending_account(&id)));
                }
                pending = Some(key);
            } else {
                // A pending secret vault.json does not name: a rotation begun and not
                // recorded, or a promotion whose last step did not run.
                secrets.delete(&pending_account(&id))?;
            }
        } else if file.pending_repo.as_ref() == Some(&repo_did) {
            // Promoted in the secret store, not yet in vault.json.
            let old = std::mem::replace(&mut file.keys.repo, repo_did);
            file.retired_repo.push(old);
            file.pending_repo = None;
            rewrite_file(dir, &file)?;
            secrets.delete(&pending_account(&id))?;
        } else {
            return Err(mismatch(repo_account(&id)));
        }
        let control = software_key(&*secrets, &control_account(&id), KeyAlg::P256)?
            .ok_or_else(|| missing(control_account(&id)))?;
        if control.public().to_did_key() != file.keys.control {
            return Err(mismatch(control_account(&id)));
        }
        Ok(Vault {
            dir: dir.to_path_buf(),
            rotation_handle: std::fs::read(dir.join(ROTATION_HANDLE))?,
            lease_handle: std::fs::read(dir.join(LEASE_HANDLE))?,
            vault_id: id,
            secrets,
            hw,
            repo: RwLock::new(RepoKeys {
                file,
                repo,
                pending,
            }),
            control,
            #[cfg(any(test, feature = "testkit"))]
            fail_promote: Default::default(),
        })
    }

    fn repo_keys(&self) -> std::sync::RwLockReadGuard<'_, RepoKeys> {
        self.repo.read().unwrap_or_else(|e| e.into_inner())
    }

    fn repo_keys_mut(&self) -> std::sync::RwLockWriteGuard<'_, RepoKeys> {
        self.repo.write().unwrap_or_else(|e| e.into_inner())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    pub fn public_keys(&self) -> VaultKeys {
        self.repo_keys().file.keys.clone()
    }

    fn hw_public(did_key: &str) -> PublicKey {
        PublicKey::from_did_key(did_key).expect("vault.json keys were checked when written")
    }

    /// The rotation key; `reason` appears in the Touch ID prompt.
    pub fn rotation_signer(&self, reason: &str) -> Box<dyn Signer> {
        let keys = self.public_keys();
        self.hw.signer(
            self.rotation_handle.clone(),
            Self::hw_public(&keys.rotation),
            reason.to_string(),
        )
    }

    pub fn lease_signer(&self) -> Box<dyn Signer> {
        let keys = self.public_keys();
        self.hw.signer(
            self.lease_handle.clone(),
            Self::hw_public(&keys.lease),
            "pdsswarm: sign a lease".to_string(),
        )
    }

    pub fn repo_signer(&self) -> Box<dyn Signer> {
        Box::new(self.repo_keys().repo.clone())
    }

    pub fn control_signer(&self) -> Box<dyn Signer> {
        Box::new(self.control.clone())
    }

    /// The repo key's secret, only to seal it to a runtime in a grant.
    pub fn repo_key_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.repo_keys().repo.to_bytes())
    }

    /// Start a repo-key rotation: the new key's did:key. Idempotent: a pending key is
    /// reused. Its secret is stored before `vault.json` names it.
    pub fn begin_repo_rotation(&self) -> Result<String, VaultError> {
        let mut k = self.repo_keys_mut();
        if let Some(p) = &k.file.pending_repo {
            return Ok(p.clone());
        }
        let key = SigningKey::generate(KeyAlg::K256, &mut OsRng);
        let did = key.public().to_did_key();
        self.secrets.put(
            &pending_account(&self.vault_id),
            &Zeroizing::new(key.to_bytes())[..],
        )?;
        let mut file = k.file.clone();
        file.pending_repo = Some(did.clone());
        rewrite_file(&self.dir, &file)?;
        k.file = file;
        k.pending = Some(key);
        Ok(did)
    }

    /// The pending repo key, if a rotation has begun.
    pub fn pending_repo_key(&self) -> Option<String> {
        self.repo_keys().file.pending_repo.clone()
    }

    /// Whether `did_key` is this vault's repo key or its pending one.
    pub fn holds_repo_key(&self, did_key: &str) -> bool {
        let k = self.repo_keys();
        k.file.keys.repo == did_key || k.file.pending_repo.as_deref() == Some(did_key)
    }

    /// The repo keys rotated away, oldest first.
    pub fn retired_repo_keys(&self) -> Vec<String> {
        self.repo_keys().file.retired_repo.clone()
    }

    /// Make the pending key `want` the repo key: the secret store first, then
    /// `vault.json`, then the pending secret is deleted. The old key's secret is
    /// overwritten; its did:key is kept as retired. Done already (the repo key is
    /// `want`) is success; [`Vault::open`] finishes a promotion cut short.
    pub fn promote_repo_key(&self, want: &str) -> Result<(), VaultError> {
        let mut k = self.repo_keys_mut();
        if k.file.keys.repo == want {
            return Ok(());
        }
        let key = match (&k.file.pending_repo, &k.pending) {
            (Some(p), Some(key)) if p == want => key.clone(),
            _ => {
                return Err(VaultError::Corrupt(format!(
                    "{want} is neither the repo key nor the pending one"
                )))
            }
        };
        self.secrets.put(
            &repo_account(&self.vault_id),
            &Zeroizing::new(key.to_bytes())[..],
        )?;
        #[cfg(any(test, feature = "testkit"))]
        if self
            .fail_promote
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(VaultError::Io(std::io::Error::other("injected fault")));
        }
        let mut file = k.file.clone();
        let old = std::mem::replace(&mut file.keys.repo, want.to_string());
        file.retired_repo.push(old);
        file.pending_repo = None;
        rewrite_file(&self.dir, &file)?;
        k.file = file;
        k.repo = key;
        k.pending = None;
        self.secrets.delete(&pending_account(&self.vault_id))?;
        Ok(())
    }

    /// Make the next `promote_repo_key` fail after the secret store is updated and
    /// before `vault.json` is (tests: a crash inside the promotion).
    #[cfg(any(test, feature = "testkit"))]
    pub fn fail_next_promote(&self) {
        self.fail_promote
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

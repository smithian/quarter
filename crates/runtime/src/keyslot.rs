//! The in-memory repo signing key.
//!
//! The key arrives HPKE-sealed inside a lease grant and lives only here: it is never
//! written to the bucket, the disk or logs, and `Debug` never prints it. After a restart
//! the slot is empty until a device delivers a new grant.
//!
//! Threat model of the sealing (design review N7): HPKE to the process's ephemeral key
//! protects the repo key against *passive* interception on the path, including a
//! TLS-terminating proxy or CDN that logs bodies. It does not protect against an
//! *active* proxy that substitutes its own `instance_id` and `hpke_pub` in
//! `/control/v1/identity`. Pinning those out of band (the provisioner reads them from
//! the VM console through the provider API) is plan 4's job.

use std::fmt;
use std::sync::{Arc, RwLock};

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, Serializable};
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use zeroize::Zeroizing;

/// The HPKE info prefix; the full info is `prefix ‖ instance_id ‖ epoch (u64 BE)`, so a
/// sealed key opens only in the process and for the lease it was sealed for.
pub const GRANT_INFO_PREFIX: &[u8] = b"pdsswarm.key-grant.v1";

type GrantKem = X25519HkdfSha256;

#[derive(Default)]
pub struct KeySlot {
    key: RwLock<Option<Arc<SigningKey>>>,
}

impl KeySlot {
    pub fn new() -> KeySlot {
        KeySlot::default()
    }

    pub fn put(&self, key: SigningKey) {
        *self.key.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(key));
    }

    pub fn signer(&self) -> Option<Arc<SigningKey>> {
        self.key.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn clear(&self) {
        *self.key.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl fmt::Debug for KeySlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = if self.signer().is_some() {
            "present"
        } else {
            "empty"
        };
        write!(f, "KeySlot(<{state}>)")
    }
}

/// The HPKE info string for a key sealed to `instance_id` under lease `epoch`.
pub fn grant_info(instance_id: &str, epoch: u64) -> Vec<u8> {
    let mut info = GRANT_INFO_PREFIX.to_vec();
    info.extend_from_slice(instance_id.as_bytes());
    info.extend_from_slice(&epoch.to_be_bytes());
    info
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("sealed key does not open")]
pub struct OpenError;

/// This process's ephemeral X25519 key, published at `/control/v1/identity`. It is
/// generated at boot and never leaves memory.
pub struct HpkeIdentity {
    sk: <GrantKem as Kem>::PrivateKey,
    pk: <GrantKem as Kem>::PublicKey,
}

impl HpkeIdentity {
    pub fn generate() -> HpkeIdentity {
        let (sk, pk) = GrantKem::gen_keypair();
        HpkeIdentity { sk, pk }
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        self.pk.to_bytes().to_vec()
    }

    /// Open a repo key sealed to this process for `instance_id` and `epoch`. The
    /// plaintext is zeroized when dropped, and so is the key built from it.
    pub fn open_key(
        &self,
        instance_id: &str,
        epoch: u64,
        enc: &[u8],
        ct: &[u8],
        alg: KeyAlg,
    ) -> Result<SigningKey, OpenError> {
        let enc = <GrantKem as Kem>::EncappedKey::from_bytes(enc).map_err(|_| OpenError)?;
        let pt = Zeroizing::new(
            hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, GrantKem>(
                &OpModeR::Base,
                &self.sk,
                &enc,
                &grant_info(instance_id, epoch),
                ct,
                b"",
            )
            .map_err(|_| OpenError)?,
        );
        SigningKey::from_bytes(alg, &pt).map_err(|_| OpenError)
    }
}

impl fmt::Debug for HpkeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HpkeIdentity(<redacted>)")
    }
}

/// Keep the repo key out of core files (design review N8): no core dumps, and on Linux
/// the process is not dumpable (no ptrace attach by same-uid processes either).
pub fn disable_core_dumps() -> std::io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit reads a valid, initialised rlimit.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    // SAFETY: PR_SET_DUMPABLE takes plain integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

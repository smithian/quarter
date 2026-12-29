use std::path::{Path, PathBuf};
use std::sync::Arc;

use pdsswarm_core::crypto::{sign_checked, CryptoError, PublicKey, Signer};
use pdsswarm_device::vault::{
    HardwareKeys, MemorySecretStore, SecretStore, SoftHardwareKeys, Vault, VaultError,
};

fn soft() -> (Arc<MemorySecretStore>, Arc<SoftHardwareKeys>) {
    (
        Arc::new(MemorySecretStore::new()),
        Arc::new(SoftHardwareKeys::new()),
    )
}

fn verifies(signer: &dyn Signer, did_key: &str) {
    let msg = b"pdsswarm vault test";
    let sig = sign_checked(signer, msg).unwrap();
    PublicKey::from_did_key(did_key)
        .unwrap()
        .verify(msg, &sig)
        .unwrap();
}

#[test]
fn vault_create_then_open_same_keys() {
    let dir = tempfile::tempdir().unwrap();
    let (secrets, hw) = soft();
    let v = Vault::create(dir.path(), secrets.clone(), hw.clone()).unwrap();
    let keys = v.public_keys();
    assert!(keys.rotation.starts_with("did:key:zDn"), "P-256");
    assert!(keys.lease.starts_with("did:key:zDn"), "P-256");
    assert!(keys.control.starts_with("did:key:zDn"), "P-256");
    assert!(keys.repo.starts_with("did:key:zQ3s"), "K-256");
    assert_ne!(keys.rotation, keys.lease);
    // The rotation key asks for the user; the lease key does not.
    assert!(hw.requires_presence(&keys.rotation));
    assert!(!hw.requires_presence(&keys.lease));
    let id = v.vault_id().to_string();
    assert_eq!(id.len(), 26);
    drop(v);

    let v = Vault::open(dir.path(), secrets.clone(), hw.clone()).unwrap();
    assert_eq!(v.public_keys(), keys);
    assert_eq!(v.vault_id(), id);
    verifies(&*v.rotation_signer("pdsswarm: test"), &keys.rotation);
    verifies(&*v.lease_signer(), &keys.lease);
    verifies(&*v.repo_signer(), &keys.repo);
    verifies(&*v.control_signer(), &keys.control);
    assert!(secrets.get(&format!("{id}/repo-key")).unwrap().is_some());
    assert!(secrets.get(&format!("{id}/control-key")).unwrap().is_some());

    // One vault per directory.
    assert!(matches!(
        Vault::create(dir.path(), secrets.clone(), hw.clone()),
        Err(VaultError::Exists(_))
    ));
    // Without its software keys, a vault does not open.
    secrets.delete(&format!("{id}/repo-key")).unwrap();
    assert!(matches!(
        Vault::open(dir.path(), secrets, hw.clone()),
        Err(VaultError::Secrets(_))
    ));
    let empty = tempfile::tempdir().unwrap();
    assert!(matches!(
        Vault::open(empty.path(), Arc::new(MemorySecretStore::new()), hw),
        Err(VaultError::Missing(_))
    ));
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p, out);
        } else {
            out.push(p);
        }
    }
}

#[test]
fn repo_key_never_written_to_state_dir() {
    let dir = tempfile::tempdir().unwrap();
    let (secrets, hw) = soft();
    let v = Vault::create(dir.path(), secrets.clone(), hw.clone()).unwrap();
    let secret = v.repo_key_bytes();
    // The store shares the directory.
    let mut store = pdsswarm_device::store::Store::open(dir.path()).unwrap();
    store.transaction(|tx| tx.set_cursor("h", 1)).unwrap();
    drop(store);
    drop(v);
    // Reopening reads the keys again; it writes no secret either.
    drop(Vault::open(dir.path(), secrets, hw).unwrap());
    let mut all = Vec::new();
    files(dir.path(), &mut all);
    assert!(all.len() >= 4, "{all:?}");
    for f in all {
        let bytes = std::fs::read(&f).unwrap();
        assert!(
            !bytes.windows(32).any(|w| w == &secret[..]),
            "{} holds the repo key",
            f.display()
        );
    }
}

// ---- The enclave signer, against a fake helper ----

#[cfg(unix)]
mod enclave {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use pdsswarm_core::crypto::{KeyAlg, SigningKey};
    use pdsswarm_device::vault::EnclaveKeys;

    /// A helper script that ignores its request, counts its runs, and answers `answer`.
    fn helper(dir: &Path, answer: &serde_json::Value) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let count = dir.join("runs");
        let path = dir.join("fake-se");
        let script = format!(
            "#!/bin/sh\ncat > /dev/null\necho run >> '{}'\nprintf '%s' '{}'\n",
            count.display(),
            answer
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        (path, count)
    }

    fn runs(count: &Path) -> usize {
        std::fs::read_to_string(count)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }

    /// A DER signature over `msg` by `key`, with S flipped high, as CryptoKit may give.
    fn high_s_der(key: &SigningKey, msg: &[u8]) -> Vec<u8> {
        let compact = sign_checked(key, msg).unwrap();
        let sig = p256::ecdsa::Signature::from_slice(&compact).unwrap();
        let (r, s) = sig.split_scalars();
        let high = p256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
        assert!(high.normalize_s().is_some(), "S is high");
        high.to_der().as_bytes().to_vec()
    }

    #[test]
    fn enclave_signer_normalizes_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(KeyAlg::P256, &[3; 32]).unwrap();
        let msg = b"a lease body";
        let der = high_s_der(&key, msg);
        let (path, count) = helper(
            dir.path(),
            &serde_json::json!({"der": STANDARD.encode(&der)}),
        );
        let signer = EnclaveKeys::new(path).signer(vec![1, 2, 3], key.public(), "test".into());
        let sig = sign_checked(&*signer, msg).unwrap();
        key.public().verify(msg, &sig).unwrap();
        assert_eq!(runs(&count), 1);
    }

    #[test]
    fn enclave_signer_rejects_bad_signature() {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(KeyAlg::P256, &[3; 32]).unwrap();
        // The helper signs another message.
        let der = high_s_der(&key, b"something else");
        let (path, count) = helper(
            dir.path(),
            &serde_json::json!({"der": STANDARD.encode(&der)}),
        );
        let signer = EnclaveKeys::new(path).signer(vec![1], key.public(), "test".into());
        assert_eq!(
            sign_checked(&*signer, b"a lease body"),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(runs(&count), 1, "never a second prompt");
    }

    #[test]
    fn enclave_helper_errors_and_create() {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(KeyAlg::P256, &[4; 32]).unwrap();
        let (path, _) = helper(
            dir.path(),
            &serde_json::json!({
                "handle": STANDARD.encode(b"opaque"),
                "public": STANDARD.encode(key.public().to_compressed()),
            }),
        );
        let (handle, public) = EnclaveKeys::new(path).create(false).unwrap();
        assert_eq!(handle, b"opaque");
        assert_eq!(public, key.public());

        let other = tempfile::tempdir().unwrap();
        let (path, _) = helper(other.path(), &serde_json::json!({"error": "cancelled"}));
        let signer = EnclaveKeys::new(path).signer(vec![1], key.public(), "test".into());
        assert_eq!(signer.sign(b"m"), Err(CryptoError::UserCancelled));
        let missing = EnclaveKeys::new(other.path().join("nope"));
        assert!(matches!(missing.create(true), Err(VaultError::Hardware(_))));
    }

    /// A helper script with `body` after it has read its request.
    fn script(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("fake-se");
        std::fs::write(&path, format!("#!/bin/sh\ncat > /dev/null\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// HIGH-8(c): a helper that never answers is killed after the timeout, and one that
    /// answers without end is cut off at the cap: each is the unavailable error, not a
    /// hang or an unbounded buffer.
    #[test]
    fn enclave_helper_is_bounded_in_time_and_answer() {
        use std::time::{Duration, Instant};
        assert_eq!(
            pdsswarm_device::vault::enclave::HELPER_TIMEOUT,
            Duration::from_secs(120)
        );
        let key = SigningKey::from_bytes(KeyAlg::P256, &[5; 32]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = script(dir.path(), "exec sleep 60");
        let hw = EnclaveKeys::new(path).with_timeout(Duration::from_millis(300));
        let started = Instant::now();
        assert!(matches!(hw.create(false), Err(VaultError::Hardware(_))));
        let signer = hw.signer(vec![1], key.public(), "test".into());
        assert_eq!(signer.sign(b"m"), Err(CryptoError::Unavailable));
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );

        let dir = tempfile::tempdir().unwrap();
        let path = script(dir.path(), "exec yes");
        let hw = EnclaveKeys::new(path).with_timeout(Duration::from_secs(30));
        let started = Instant::now();
        match hw.create(false) {
            Err(VaultError::Hardware(e)) => assert!(e.contains("too long"), "{e}"),
            other => panic!("{other:?}"),
        }
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// A2-R6: a helper's own child (a wrapper script that does not `exec`) is killed
    /// with it, so it cannot hold the answer pipe open past the timeout.
    #[test]
    fn enclave_helper_timeout_kills_its_children() {
        use std::time::{Duration, Instant};
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("child.pid");
        // The pid is written whole (a rename), long before the timeout even on a loaded
        // machine: the kill comes after the child exists, never before.
        let path = script(
            dir.path(),
            &format!(
                "sleep 60 &\necho $! > {p}.tmp\nmv {p}.tmp {p}\nwait",
                p = pidfile.display()
            ),
        );
        let hw = EnclaveKeys::new(path).with_timeout(Duration::from_secs(5));
        assert!(matches!(hw.create(false), Err(VaultError::Hardware(_))));
        let pid = std::fs::read_to_string(&pidfile)
            .expect("the helper wrote its child's pid within the timeout")
            .trim()
            .to_string();
        let alive = || {
            std::process::Command::new("/bin/kill")
                .args(["-0", &pid])
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while alive() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let survived = alive();
        if survived {
            let _ = std::process::Command::new("/bin/kill")
                .args(["-KILL", &pid])
                .status();
        }
        assert!(!survived, "the helper's child outlived the timeout");
    }
}

/// Manual: needs a Mac with a Secure Enclave, the helper built by
/// `scripts/build-se-helper.sh` (or `PDSSWARM_SE_HELPER`), and Touch ID for the
/// rotation key. Run with `cargo test -p pdsswarm-device --test vault -- --ignored`.
#[cfg(target_os = "macos")]
#[test]
#[ignore]
fn real_secure_enclave_roundtrip() {
    use pdsswarm_device::vault::EnclaveKeys;
    let helper = std::env::var_os("PDSSWARM_SE_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/se-helper/pdsswarm-se")
        });
    let hw = EnclaveKeys::new(helper.clone());
    let msg = b"pdsswarm secure enclave test";
    // The lease key: no prompt.
    let (handle, public) = hw.create(false).unwrap();
    let sig = sign_checked(
        &*hw.signer(handle.clone(), public.clone(), "test".into()),
        msg,
    )
    .unwrap();
    public.verify(msg, &sig).unwrap();
    // The documented exposure (spec § Keys): another binary, running as the user, can
    // use a copied lease handle.
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("another-binary");
    std::fs::copy(&helper, &copy).unwrap();
    let sig = sign_checked(
        &*EnclaveKeys::new(copy).signer(handle, public.clone(), "x".into()),
        msg,
    )
    .unwrap();
    public.verify(msg, &sig).unwrap();
    // The rotation key: Touch ID (or the login password) once.
    let (handle, public) = hw.create(true).unwrap();
    let sig = sign_checked(
        &*hw.signer(handle, public.clone(), "pdsswarm: test signature".into()),
        msg,
    )
    .unwrap();
    public.verify(msg, &sig).unwrap();
}

/// Plan 4a Task 6: a repo-key rotation begins idempotently, promotes atomically, keeps
/// the retired did:key and deletes its secret, and a promotion cut between the secret
/// store and `vault.json` is finished by `open`.
#[test]
fn repo_key_rotation_promotes_and_survives_a_cut_promotion() {
    let dir = tempfile::tempdir().unwrap();
    let (secrets, hw) = soft();
    let v = Vault::create(dir.path(), secrets.clone(), hw.clone()).unwrap();
    let old = v.public_keys().repo;
    let p = v.begin_repo_rotation().unwrap();
    assert_eq!(v.begin_repo_rotation().unwrap(), p, "reused");
    assert_ne!(p, old);
    assert!(v.holds_repo_key(&old) && v.holds_repo_key(&p));
    // Reopened before promotion: the pending key survives, the repo key is unchanged.
    let v = Vault::open(dir.path(), secrets.clone(), hw.clone()).unwrap();
    assert_eq!(v.pending_repo_key(), Some(p.clone()));
    assert_eq!(v.public_keys().repo, old);
    assert!(v.promote_repo_key("did:key:zQ3shnotthependingkey").is_err());

    // Cut after the secret store, before vault.json.
    v.fail_next_promote();
    assert!(v.promote_repo_key(&p).is_err());
    let v = Vault::open(dir.path(), secrets.clone(), hw.clone()).unwrap();
    assert_eq!(v.public_keys().repo, p);
    assert_eq!(v.pending_repo_key(), None);
    assert_eq!(v.retired_repo_keys(), vec![old.clone()]);
    assert!(!v.holds_repo_key(&old));
    verifies(&*v.repo_signer(), &p);
    // Done already is success.
    v.promote_repo_key(&p).unwrap();
    // Only the current repo key's secret is left.
    let id = v.vault_id().to_string();
    assert!(secrets
        .get(&format!("{id}/repo-key-pending"))
        .unwrap()
        .is_none());
    let v = Vault::open(dir.path(), secrets, hw).unwrap();
    assert_eq!(v.public_keys().repo, p);
    assert!(!dir.path().join("vault.json.tmp").exists());
}

/// Vaults sharing a secret store keep their pending keys apart (mutants at 2e47195).
#[test]
fn pending_keys_are_per_vault() {
    let (secrets, hw) = soft();
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let v1 = Vault::create(d1.path(), secrets.clone(), hw.clone()).unwrap();
    let v2 = Vault::create(d2.path(), secrets.clone(), hw.clone()).unwrap();
    let p1 = v1.begin_repo_rotation().unwrap();
    let p2 = v2.begin_repo_rotation().unwrap();
    drop((v1, v2));
    let v1 = Vault::open(d1.path(), secrets.clone(), hw.clone()).unwrap();
    let v2 = Vault::open(d2.path(), secrets.clone(), hw.clone()).unwrap();
    assert_eq!(v1.pending_repo_key(), Some(p1));
    assert_eq!(v2.pending_repo_key(), Some(p2));
}

/// Only a missing vault.json is "missing"; another read error is reported as itself.
#[test]
fn unreadable_vault_file_is_not_missing() {
    let (secrets, hw) = soft();
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        Vault::open(dir.path(), secrets.clone(), hw.clone()),
        Err(VaultError::Missing(_))
    ));
    std::fs::create_dir(dir.path().join("vault.json")).unwrap();
    let e = Vault::open(dir.path(), secrets, hw).err().unwrap();
    assert!(!matches!(e, VaultError::Missing(_)), "{e}");
}

/// The guard behind the unattended-path tests: while `forbid_presence` is set, a key
/// that asks for the user panics when it signs; keys that do not ask still sign, and
/// once lifted the rotation key signs again (mutants at 0767020).
#[test]
fn forbidden_presence_prompt_panics() {
    let dir = tempfile::tempdir().unwrap();
    let (secrets, hw) = soft();
    let v = Vault::create(dir.path(), secrets, hw.clone()).unwrap();
    let keys = v.public_keys();
    hw.forbid_presence(true);
    verifies(&*v.lease_signer(), &keys.lease);
    verifies(&*v.repo_signer(), &keys.repo);
    let signer = v.rotation_signer("pdsswarm: test");
    let hit = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = signer.sign(b"must not ask");
    }));
    assert!(hit.is_err(), "a forbidden prompt panics");
    hw.forbid_presence(false);
    verifies(&*v.rotation_signer("pdsswarm: test"), &keys.rotation);
}

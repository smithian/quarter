//! Secure Enclave keys through `pdsswarm-se`, a small Swift helper (CryptoKit) run as a
//! subprocess, one JSON request per run on stdin, one JSON answer on stdout:
//!
//! - `{"op": "create", "presence": bool}` → `{"handle": b64, "public": b64}`: the
//!   handle is CryptoKit's `dataRepresentation`, the public key compressed SEC1.
//! - `{"op": "sign", "handle": b64, "message": b64, "reason": str}` → `{"der": b64}`:
//!   ECDSA P-256 over SHA-256(message), DER, S not normalized.
//! - On failure: `{"error": str}` and a non-zero exit; `"cancelled"` when the user
//!   dismissed the prompt.
//!
//! Every signature is normalized to compact low-S and verified before it is returned.
//! A signature that does not verify is an error: the helper is never run a second
//! time, since each run may cost the user a Touch ID prompt (N8). Signing blocks:
//! async callers run it on a blocking thread.
//!
//! A run is bounded (HIGH-8): a helper with no answer after [`HELPER_TIMEOUT`] is
//! killed, and an answer past [`MAX_ANSWER`] bytes is refused; either is the same
//! error as a helper that cannot run.

use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pdsswarm_core::crypto::{normalize_der, CryptoError, KeyAlg, PublicKey, Signer};
use serde_json::{json, Value};

use super::{HardwareKeys, VaultError};

/// How long one helper run may take: long enough for a Touch ID prompt the user reads
/// before answering, short enough that a hung helper does not hold the caller forever.
pub const HELPER_TIMEOUT: Duration = Duration::from_secs(120);

/// The most a helper's answer may be; real ones are a few hundred bytes.
pub const MAX_ANSWER: usize = 64 * 1024;

/// Keys in the Secure Enclave, through the helper at `helper`.
#[derive(Clone, Debug)]
pub struct EnclaveKeys {
    pub helper: PathBuf,
    timeout: Duration,
}

impl EnclaveKeys {
    pub fn new(helper: PathBuf) -> Self {
        EnclaveKeys {
            helper,
            timeout: HELPER_TIMEOUT,
        }
    }

    /// With another limit on each helper run (tests use short ones).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// Kill `child` and everything it started (its process group), reap it, and report
/// `why`: a child of a wrapper script that does not `exec` would otherwise hold the
/// answer pipe open and the reader thread with it (A2-R6).
fn kill(child: &mut std::process::Child, why: String) -> Result<Value, String> {
    let _ = Command::new("/bin/kill")
        .args(["-KILL", "--", &format!("-{}", child.id())])
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
    Err(why)
}

/// Run the helper once with `req`; its answer, or the error it reported. A run past
/// `timeout`, or an answer past [`MAX_ANSWER`], kills the helper and is an error.
fn run(helper: &PathBuf, req: &Value, timeout: Duration) -> Result<Value, String> {
    let mut child = Command::new(helper)
        // Its own process group, which `kill` ends whole.
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot run {}: {e}", helper.display()))?;
    let deadline = Instant::now() + timeout;
    // Read on a thread, so the wait for it can time out; never more than the cap.
    let stdout = child.stdout.take().expect("stdout is piped");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let read = stdout
            .take(MAX_ANSWER as u64 + 1)
            .read_to_end(&mut out)
            .map(|_| out);
        let _ = tx.send(read);
    });
    let written = child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(req.to_string().as_bytes());
    if let Err(e) = written {
        return kill(&mut child, e.to_string());
    }
    // The answer ends when the helper closes stdout, or at the cap.
    let out = match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(out)) if out.len() > MAX_ANSWER => {
            return kill(
                &mut child,
                format!("helper answer too long (over {MAX_ANSWER} bytes)"),
            )
        }
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return kill(&mut child, e.to_string()),
        Err(_) => {
            return kill(
                &mut child,
                format!("helper gave no answer within {timeout:?}"),
            )
        }
    };
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                return kill(
                    &mut child,
                    format!("helper did not exit within {timeout:?}"),
                )
            }
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    let v: Value =
        serde_json::from_slice(&out).map_err(|e| format!("helper answered with bad JSON ({e})"))?;
    if let Some(err) = v.get("error").and_then(Value::as_str) {
        return Err(err.to_string());
    }
    if !status.success() {
        return Err(format!("helper exited with {status}"));
    }
    Ok(v)
}

fn b64_field(v: &Value, name: &str) -> Result<Vec<u8>, String> {
    v.get(name)
        .and_then(Value::as_str)
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or_else(|| format!("helper answer has no base64 `{name}`"))
}

impl HardwareKeys for EnclaveKeys {
    fn create(&self, presence: bool) -> Result<(Vec<u8>, PublicKey), VaultError> {
        let v = run(
            &self.helper,
            &json!({"op": "create", "presence": presence}),
            self.timeout,
        )
        .map_err(VaultError::Hardware)?;
        let handle = b64_field(&v, "handle").map_err(VaultError::Hardware)?;
        let public = b64_field(&v, "public").map_err(VaultError::Hardware)?;
        let public = PublicKey::from_sec1(KeyAlg::P256, &public)
            .map_err(|_| VaultError::Hardware("helper returned a bad public key".into()))?;
        Ok((handle, public))
    }

    fn signer(&self, handle: Vec<u8>, public: PublicKey, reason: String) -> Box<dyn Signer> {
        Box::new(EnclaveSigner {
            helper: self.helper.clone(),
            timeout: self.timeout,
            handle,
            public,
            reason,
        })
    }
}

struct EnclaveSigner {
    helper: PathBuf,
    timeout: Duration,
    handle: Vec<u8>,
    public: PublicKey,
    reason: String,
}

impl Signer for EnclaveSigner {
    fn public(&self) -> PublicKey {
        self.public.clone()
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], CryptoError> {
        let req = json!({
            "op": "sign",
            "handle": STANDARD.encode(&self.handle),
            "message": STANDARD.encode(msg),
            "reason": self.reason,
        });
        let v = run(&self.helper, &req, self.timeout).map_err(|e| {
            if e == "cancelled" {
                CryptoError::UserCancelled
            } else {
                CryptoError::Unavailable
            }
        })?;
        let der = b64_field(&v, "der").map_err(|_| CryptoError::InvalidSignature)?;
        let sig = normalize_der(KeyAlg::P256, &der)?;
        // Verified here, once: an error, not a retry (sign_checked passes it through).
        self.public.verify(msg, &sig)?;
        Ok(sig)
    }
}

//! One process per vault (HIGH-9): whatever opens the store to write — the daemon, and
//! the commands that open the vault themselves (`create`, `recover`, `join`, `attach`)
//! — first takes an exclusive advisory lock on `{dir}/vault.lock` and holds it for as
//! long as it runs. Commands that ask the daemon over its socket take no lock.
//!
//! The lock is `flock(2)`, so it goes with the process however it ends; the file keeps
//! the holder's pid and role only to name it to the next opener.

use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::Path;

pub const LOCK_FILE: &str = "vault.lock";

/// The role the daemon records: an opener that finds it is told to go through it.
pub const DAEMON: &str = "daemon";

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error(
        "the pdsswarm daemon{} holds this vault: run the command through it, or stop the \
         daemon first",
        pid_note(.pid)
    )]
    HeldByDaemon { pid: Option<u32> },
    #[error("another pdsswarm process{} (`{role}`) holds this vault: wait for it to finish", pid_note(.pid))]
    Held { pid: Option<u32>, role: String },
    #[error("vault lock: {0}")]
    Io(#[from] std::io::Error),
}

fn pid_note(pid: &Option<u32>) -> String {
    pid.map(|p| format!(" (pid {p})")).unwrap_or_default()
}

/// The vault's lock, held until dropped.
#[derive(Debug)]
pub struct VaultLock {
    _file: File,
}

impl VaultLock {
    /// Take the lock on the vault in `dir` for `role` (`daemon`, or the command), or
    /// say who holds it.
    pub fn acquire(dir: &Path, role: &str) -> Result<VaultLock, LockError> {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::create_dir_all(dir)?;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join(LOCK_FILE))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(holder(&mut file)),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        file.set_len(0)?;
        file.rewind()?;
        file.write_all(format!("{} {role}\n", std::process::id()).as_bytes())?;
        Ok(VaultLock { _file: file })
    }
}

/// Who the lock file names: `{pid} {role}`, as the holder wrote it.
fn holder(file: &mut File) -> LockError {
    let mut text = String::new();
    let _ = file.read_to_string(&mut text);
    let (pid, role) = match text.trim().split_once(' ') {
        Some((p, r)) => (p.parse().ok(), r.to_string()),
        None => (None, "unknown".to_string()),
    };
    if role == DAEMON {
        LockError::HeldByDaemon { pid }
    } else {
        LockError::Held { pid, role }
    }
}

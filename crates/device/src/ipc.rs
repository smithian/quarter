//! The daemon's unix socket: one JSON request per line, `{cmd, args}`, one JSON answer
//! per line, `{ok: true, result}` or `{ok: false, error}`.
//!
//! The socket is the daemon's whole authority (it can write to the repo and remove
//! passkeys), so it is owner-only: mode 0600 in a 0700 directory.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

/// The longest request line the daemon reads.
const MAX_LINE: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("socket: {0}")]
    Io(#[from] std::io::Error),
    #[error("the daemon is not running (no socket at {0})")]
    NotRunning(PathBuf),
    #[error("{0}")]
    Daemon(String),
    #[error("bad answer from the daemon: {0}")]
    BadAnswer(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    pub cmd: String,
    #[serde(default)]
    pub args: Value,
}

/// What answers requests: the daemon.
pub trait Handler: Send + Sync + 'static {
    fn handle(
        &self,
        cmd: String,
        args: Value,
    ) -> impl Future<Output = Result<Value, String>> + Send;
}

/// `~/.pdsswarm/{first 8 of vault_id}.sock` (N2: `sun_path` holds 103 bytes).
pub fn socket_path(home: &Path, vault_id: &str) -> PathBuf {
    let prefix: String = vault_id.chars().take(8).collect();
    home.join(".pdsswarm").join(format!("{prefix}.sock"))
}

/// Listen at `path`: its directory 0700, the socket 0600. A socket file no daemon
/// answers on is stale and replaced; a live one is an error.
pub async fn bind(path: &Path) -> Result<UnixListener, IpcError> {
    use std::os::unix::fs::PermissionsExt;
    let dir = path
        .parent()
        .ok_or_else(|| IpcError::Daemon("the socket path has no directory".into()))?;
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            return Err(IpcError::Daemon(format!(
                "a daemon is already listening at {}",
                path.display()
            )));
        }
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Answer requests on `listener` until `shutdown` turns true.
pub async fn serve<H: Handler>(
    listener: UnixListener,
    handler: Arc<H>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let conn = tokio::select! {
            _ = shutdown.changed() => return,
            c = listener.accept() => c,
        };
        match conn {
            Ok((stream, _)) => {
                let h = handler.clone();
                tokio::spawn(async move {
                    if let Err(e) = connection(stream, h).await {
                        eprintln!("pdsswarm: socket connection failed: {e}");
                    }
                });
            }
            Err(e) => {
                eprintln!("pdsswarm: socket accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        if *shutdown.borrow() {
            return;
        }
    }
}

async fn connection<H: Handler>(stream: UnixStream, handler: Arc<H>) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    loop {
        // At most MAX_LINE bytes and the newline are buffered (MED-8): a longer
        // request is refused unread, and the connection closed, since the rest of it
        // cannot be told from the next request.
        let mut buf = Vec::new();
        let n = (&mut reader)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut buf)
            .await?;
        if n == 0 {
            return Ok(());
        }
        let too_long = buf.last() != Some(&b'\n') && buf.len() > MAX_LINE;
        let answer = if too_long {
            json!({"ok": false, "error": "request too long"})
        } else {
            match std::str::from_utf8(&buf) {
                Ok(line) if line.trim().is_empty() => continue,
                Ok(line) => match serde_json::from_str::<Request>(line) {
                    Ok(req) => match handler.handle(req.cmd, req.args).await {
                        Ok(result) => json!({"ok": true, "result": result}),
                        Err(error) => json!({"ok": false, "error": error}),
                    },
                    Err(e) => json!({"ok": false, "error": format!("bad request: {e}")}),
                },
                Err(e) => json!({"ok": false, "error": format!("bad request: {e}")}),
            }
        };
        let mut out = answer.to_string();
        out.push('\n');
        write.write_all(out.as_bytes()).await?;
        if too_long {
            return Ok(());
        }
    }
}

/// Send one request to the daemon at `path` and wait for its answer.
pub async fn call(path: &Path, cmd: &str, args: Value) -> Result<Value, IpcError> {
    let stream = UnixStream::connect(path)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                IpcError::NotRunning(path.to_path_buf())
            }
            _ => IpcError::Io(e),
        })?;
    let (read, mut write) = stream.into_split();
    let mut line = json!({"cmd": cmd, "args": args}).to_string();
    line.push('\n');
    write.write_all(line.as_bytes()).await?;
    let answer = BufReader::new(read)
        .lines()
        .next_line()
        .await?
        .ok_or_else(|| IpcError::BadAnswer("the daemon closed the socket".into()))?;
    let v: Value = serde_json::from_str(&answer).map_err(|e| IpcError::BadAnswer(e.to_string()))?;
    match v["ok"].as_bool() {
        Some(true) => Ok(v["result"].clone()),
        Some(false) => Err(IpcError::Daemon(
            v["error"].as_str().unwrap_or("unknown error").to_string(),
        )),
        None => Err(IpcError::BadAnswer(answer)),
    }
}

fn passkey_ids(v: &Value) -> Vec<String> {
    v["passkeys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p["id"].as_str().map(str::to_string))
        .collect()
}

/// `pdsswarm passkey enrol`: ask the daemon for a link, hand it to `open` (the
/// browser), poll the runtime's passkeys every `poll` until a new one appears or
/// `timeout` passes, then have the daemon pull the account state so the replica holds
/// the new credential. Returns the new passkey's id.
/// The passkey enrol link a runtime handed back, if it may be opened (HIGH-6): `https`
/// on the runtime's own `hostname` (any letter case), on the default port, with no
/// credentials in it. Anything else (a file, an app, another host, a flag for `open`)
/// is refused.
pub fn check_enrol_link(link: &str, hostname: &str) -> Result<url::Url, String> {
    let refuse = |why: &str| format!("the runtime's enrol link {link:?} was not opened: {why}");
    let u = url::Url::parse(link).map_err(|e| refuse(&e.to_string()))?;
    if u.scheme() != "https" {
        return Err(refuse("it is not https"));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(refuse("it carries credentials"));
    }
    if u.port().is_some() {
        return Err(refuse("it names a port"));
    }
    let want = hostname.trim_end_matches('.');
    match u.host_str() {
        Some(h) if h.eq_ignore_ascii_case(want) => Ok(u),
        _ => Err(refuse(&format!("it is not on {want}"))),
    }
}

pub async fn enrol_passkey(
    socket: &Path,
    name: &str,
    open: impl FnOnce(&str),
    poll: Duration,
    timeout: Duration,
) -> Result<String, IpcError> {
    let before = passkey_ids(&call(socket, "passkey.list", json!({})).await?);
    let link = call(socket, "passkey.enrol", json!({"name": name})).await?;
    let url = link["url"]
        .as_str()
        .ok_or_else(|| IpcError::BadAnswer(link.to_string()))?;
    open(url);
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::time::sleep(poll).await;
        let now = passkey_ids(&call(socket, "passkey.list", json!({})).await?);
        if let Some(id) = now.into_iter().find(|id| !before.contains(id)) {
            call(socket, "account.pull", json!({})).await?;
            return Ok(id);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(IpcError::Daemon(
                "no new passkey was enrolled before the link ran out".into(),
            ));
        }
    }
}

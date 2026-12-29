//! `pdsswarm`: the device CLI and daemon.
//!
//! ```text
//! pdsswarm keys create
//! pdsswarm create --plc URL --runtime URL --hostname H --handle h --recovery phrase
//! pdsswarm recover --did D --plc URL --with phrase --new-recovery phrase
//! pdsswarm join --plc URL --runtime URL --hostname H
//! pdsswarm attach --plc URL/DID --runtime URL --hostname H
//! pdsswarm daemon
//! pdsswarm status
//! pdsswarm write create|put|delete <collection> [rkey] [json]
//! pdsswarm passkey enrol --name N | list | remove <id> [--lost]
//! pdsswarm oauth reset
//! pdsswarm rebuild --runtime URL --hostname H
//! pdsswarm resync --accept-runtime
//! pdsswarm identity show | set-handle H | rotate-repo-key
//! pdsswarm provider set fly [--fly-org O] | tigris | cloudflare
//! pdsswarm image build --binary P [--ca /etc/ssl/cert.pem] [--out DIR] | install DIR | show
//! pdsswarm create --provision --plc URL --hostname H --handle h --recovery phrase --zone Z --fly-org O [--region R]
//! pdsswarm provision --hostname H [--region R]
//! pdsswarm failover [--failover] [--from-device] [--region R]
//! pdsswarm move-hostname H [--region R] | --abort
//! pdsswarm drill | cleanup | deployment
//! pdsswarm unmanaged forget <app>
//! pdsswarm tombstone | teardown
//! ```
//!
//! Every command takes `--vault ID` when more than one vault exists. `keys create`,
//! `create`, `recover`, `join`, `attach` and `daemon` open the vault themselves (stop
//! the daemon first): all but `keys create`, which makes a new one, hold the vault's lock
//! while they run, so a second one is refused, naming the holder. The rest ask the
//! daemon. A PLC directory that is not loopback
//! takes an operation only once it is confirmed on the terminal. Recovery phrases are
//! shown and read on the terminal only.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pdsswarm_device::attach::{attach, hash_password};
use pdsswarm_device::commands::{self, Local};
use pdsswarm_device::daemon::{check_runtime_url, Config, Daemon};
use pdsswarm_device::identity::SystemTxt;
use pdsswarm_device::ipc;
use pdsswarm_device::lock::VaultLock;
use pdsswarm_device::provision::cloudflare::Cloudflare;
use pdsswarm_device::provision::fly::Fly;
use pdsswarm_device::provision::image;
use pdsswarm_device::provision::tigris::Tigris;
use pdsswarm_device::provision::{
    Compute, Dns, Endpoints, ProviderConfig, Storage, CLOUDFLARE_ACCOUNT, FLY_ACCOUNT,
    TIGRIS_ID_ACCOUNT, TIGRIS_SECRET_ACCOUNT,
};
use pdsswarm_device::recovery::PhraseKey;
use pdsswarm_device::store::Store;
use pdsswarm_device::tty::{DevTty, Tty};
use pdsswarm_device::vault::{HardwareKeys, SecretStore, Vault};
use serde_json::{json, Value};
use zeroize::Zeroizing;

type Fallible<T> = Result<T, String>;

fn home() -> Fallible<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_string())
}

/// `~/Library/Application Support/pdsswarm`.
fn state_root() -> Fallible<PathBuf> {
    Ok(home()?.join("Library/Application Support/pdsswarm"))
}

#[cfg(target_os = "macos")]
fn platform() -> Fallible<(Arc<dyn SecretStore>, Arc<dyn HardwareKeys>)> {
    use pdsswarm_device::vault::{EnclaveKeys, KeychainSecretStore};
    let helper = match std::env::var_os("PDSSWARM_SE_HELPER") {
        Some(p) => PathBuf::from(p),
        None => std::env::current_exe()
            .map_err(|e| e.to_string())?
            .with_file_name("pdsswarm-se"),
    };
    Ok((
        Arc::new(KeychainSecretStore::new()),
        Arc::new(EnclaveKeys::new(helper)),
    ))
}

#[cfg(not(target_os = "macos"))]
fn platform() -> Fallible<(Arc<dyn SecretStore>, Arc<dyn HardwareKeys>)> {
    Err("the pdsswarm vault needs macOS (keychain and Secure Enclave)".into())
}

/// Parsed arguments: positionals, `--flag value` options and bare `--switch`es.
struct Args {
    pos: Vec<String>,
    opts: Vec<(String, Option<String>)>,
}

const SWITCHES: &[&str] = &[
    "--lost",
    "--accept-runtime",
    "--yes",
    "--failover",
    "--from-device",
    "--provision",
    "--abort",
];

impl Args {
    fn parse(raw: impl Iterator<Item = String>) -> Fallible<Args> {
        let mut pos = Vec::new();
        let mut opts = Vec::new();
        let mut raw = raw.peekable();
        while let Some(a) = raw.next() {
            if a.starts_with("--") {
                if SWITCHES.contains(&a.as_str()) {
                    opts.push((a, None));
                } else {
                    let v = raw.next().ok_or_else(|| format!("{a} needs a value"))?;
                    opts.push((a, Some(v)));
                }
            } else {
                pos.push(a);
            }
        }
        Ok(Args { pos, opts })
    }

    fn opt(&self, name: &str) -> Option<&str> {
        self.opts
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| v.as_deref())
    }

    fn need(&self, name: &str) -> Fallible<&str> {
        self.opt(name).ok_or_else(|| format!("{name} is required"))
    }

    fn has(&self, name: &str) -> bool {
        self.opts.iter().any(|(k, _)| k == name)
    }

    fn pos(&self, i: usize) -> Option<&str> {
        self.pos.get(i).map(String::as_str)
    }
}

/// The vault's directory: `--vault ID`, or the only vault there is.
fn vault_dir(args: &Args) -> Fallible<PathBuf> {
    let root = state_root()?;
    if let Some(id) = args.opt("--vault") {
        return Ok(root.join(id));
    }
    let mut found = Vec::new();
    for e in std::fs::read_dir(&root).map_err(|e| format!("{}: {e}", root.display()))? {
        let e = e.map_err(|e| e.to_string())?;
        if e.path().join("vault.json").exists() {
            found.push(e.path());
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err("no vault: run `pdsswarm keys create`".into()),
        _ => Err("more than one vault: pass --vault ID".into()),
    }
}

fn socket(args: &Args) -> Fallible<PathBuf> {
    let dir = vault_dir(args)?;
    let id = dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("bad vault directory")?
        .to_string();
    Ok(ipc::socket_path(&home()?, &id))
}

async fn ask(args: &Args, cmd: &str, a: Value) -> Fallible<Value> {
    ipc::call(&socket(args)?, cmd, a)
        .await
        .map_err(|e| e.to_string())
}

fn print(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// Read a line from the terminal without echo.
fn read_secret(prompt: &str) -> Fallible<Zeroizing<String>> {
    DevTty.read_secret(prompt).map_err(|e| e.to_string())
}

/// A new account password, typed twice; its hash.
fn new_password(prompt: &str) -> Fallible<String> {
    let p = read_secret(prompt)?;
    if p.len() < 8 {
        return Err("the password must have at least 8 characters".into());
    }
    if *read_secret("Again: ")? != *p {
        return Err("the passwords differ".into());
    }
    Ok(hash_password(&p))
}

/// The vault's lock for a command that opens the store itself (`cmd`), held while it
/// runs: refused, naming the holder, while the daemon or another command has it.
fn lock_vault(dir: &std::path::Path, cmd: &str) -> Fallible<VaultLock> {
    VaultLock::acquire(dir, cmd).map_err(|e| e.to_string())
}

/// The vault (the only one, or `--vault`), its store and the terminal, with the vault's
/// lock for `cmd`.
fn local(args: &Args, cmd: &str) -> Fallible<(Local, VaultLock)> {
    let (secrets, hw) = platform()?;
    let dir = vault_dir(args)?;
    let lock = lock_vault(&dir, cmd)?;
    let vault = Vault::open(&dir, secrets, hw).map_err(|e| e.to_string())?;
    let store = Store::open(&dir).map_err(|e| e.to_string())?;
    let local = Local {
        dir,
        vault: Arc::new(vault),
        store: Arc::new(Mutex::new(store)),
        tty: Arc::new(DevTty),
        txt: Arc::new(SystemTxt::new()?),
        clock: pdsswarm_device::clock::device_clock(),
        device_id: "mac".into(),
    };
    Ok((local, lock))
}

/// A new recovery phrase, shown once and read back.
/// A new phrase, shown and read back on the terminal; `Local` calls it only on the run
/// that uses it.
fn new_recovery(tty: &dyn Tty) -> Fallible<PhraseKey> {
    commands::new_phrase(tty, PhraseKey::generate(), commands::random_picks())
}

async fn cmd_create(args: &Args) -> Fallible<()> {
    if args.has("--provision") {
        return cmd_create_provisioned(args).await;
    }
    let (l, _lock) = local(args, "create")?;
    commands::check_recovery_kind(args.need("--recovery")?)?;
    let v = l
        .create(
            args.need("--plc")?,
            args.need("--runtime")?,
            args.need("--hostname")?,
            args.need("--handle")?,
            new_recovery,
            |_| new_password("Password for the new account: "),
        )
        .await?;
    print(&v);
    eprintln!("pdsswarm: start the daemon to take the first lease");
    Ok(())
}

/// `create --provision`: the DID, then a runtime on the user's own providers. Refused
/// while the daemon answers on its socket (N11): two writers on one vault.
async fn cmd_create_provisioned(args: &Args) -> Fallible<()> {
    if ask(args, "status", json!({})).await.is_ok() {
        return Err("the daemon is running: stop it first".into());
    }
    let (l, _lock) = local(args, "create --provision")?;
    commands::check_recovery_kind(args.need("--recovery")?)?;
    let provider = ProviderConfig {
        fly_org: args.need("--fly-org")?.to_string(),
        region: args.opt("--region").map(str::to_string),
        zone: args.need("--zone")?.to_string(),
        relays: None,
        auto_failover_after_secs: 1800,
        drill_every_days: 7,
    };
    let (secrets, _) = platform()?;
    // The password is asked for only by the run that makes the account: a resumed run
    // past the attach needs none.
    let v = l
        .create_provisioned(
            args.need("--plc")?,
            args.need("--hostname")?,
            args.need("--handle")?,
            new_recovery,
            |_| new_password("Password for the new account: "),
            provider,
            &*secrets,
            &Endpoints::real(),
        )
        .await?;
    print(&v);
    eprintln!("pdsswarm: start the daemon to take the first lease");
    Ok(())
}

/// `provider set fly|tigris|cloudflare`: read the credentials on the terminal, check
/// them with an authenticated read, then keep them in the keychain. They never leave
/// the device.
async fn cmd_provider(args: &Args) -> Fallible<()> {
    let (secrets, _) = platform()?;
    let e = Endpoints::real();
    let err = |e: pdsswarm_device::provision::CloudError| e.to_string();
    let saved: Vec<(&str, Zeroizing<String>)> = match (args.pos(1), args.pos(2)) {
        (Some("set"), Some("fly")) => {
            // `config.toml` lives in the vault's directory; before there is one, only
            // the flag names the organization.
            let dir = vault_dir(args).ok();
            let org = pdsswarm_device::provision::fly_org(args.opt("--fly-org"), dir.as_deref())?;
            let t = read_secret("Fly API token: ")?;
            Fly::new(&e.fly_api, &e.fly_graphql, &e.fly_registry, &org, t.clone())
                .map_err(err)?
                .check_token()
                .await
                .map_err(err)?;
            vec![(FLY_ACCOUNT, t)]
        }
        (Some("set"), Some("tigris")) => {
            let id = read_secret("Tigris access key id: ")?;
            let secret = read_secret("Tigris secret access key: ")?;
            Tigris::new(&e.tigris_s3, &e.tigris_iam, &id, secret.clone())
                .map_err(err)?
                .check_credentials()
                .await
                .map_err(err)?;
            vec![(TIGRIS_ID_ACCOUNT, id), (TIGRIS_SECRET_ACCOUNT, secret)]
        }
        (Some("set"), Some("cloudflare")) => {
            let t = read_secret("Cloudflare API token (Zone.DNS edit): ")?;
            Cloudflare::new(&e.cloudflare, t.clone())
                .map_err(err)?
                .check_token()
                .await
                .map_err(err)?;
            vec![(CLOUDFLARE_ACCOUNT, t)]
        }
        _ => return Err("provider set fly|tigris|cloudflare".into()),
    };
    for (account, v) in &saved {
        secrets
            .put(account, v.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    print(&json!({"saved": saved.iter().map(|(a, _)| *a).collect::<Vec<_>>()}));
    Ok(())
}

/// `image build | install | show`: the runtime image the provisioner pushes.
async fn cmd_image(args: &Args) -> Fallible<()> {
    let root = state_root()?;
    let err = |e: pdsswarm_device::provision::image::ImageError| e.to_string();
    match args.pos(1) {
        Some("build") => {
            let out = PathBuf::from(args.opt("--out").unwrap_or("runtime-image"));
            let meta = image::pack(
                std::path::Path::new(args.need("--binary")?),
                std::path::Path::new(args.opt("--ca").unwrap_or("/etc/ssl/cert.pem")),
                args.opt("--version"),
                &out,
            )
            .map_err(err)?;
            print(&json!({"built": out, "image": meta}));
        }
        Some("install") => {
            let from = args.pos(2).ok_or("image install DIR")?;
            // The daemon re-verifies the image at each operation, but one swapped under a
            // running operation is refused outright (S3).
            if ask(args, "status", json!({})).await.is_ok() {
                return Err("the daemon is running: stop it, install the image, start it".into());
            }
            std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
            let img =
                image::StoredImage::install(std::path::Path::new(from), &root).map_err(err)?;
            print(&json!({"installed": img.dir, "image": img.meta}));
        }
        Some("show") => {
            let img =
                image::StoredImage::open(&image::StoredImage::installed_dir(&root)).map_err(err)?;
            print(&json!({"installed": img.dir, "image": img.meta}));
        }
        _ => return Err("image build --binary P [--ca F] [--out DIR] | install DIR | show".into()),
    }
    Ok(())
}

async fn cmd_recover(args: &Args) -> Fallible<()> {
    let (l, _lock) = local(args, "recover")?;
    commands::check_recovery_kind(args.need("--with")?)?;
    commands::check_recovery_kind(args.need("--new-recovery")?)?;
    let old = commands::read_phrase(&*l.tty, "The recovery phrase: ")?;
    let v = l
        .recover(args.need("--plc")?, args.need("--did")?, &old, new_recovery)
        .await?;
    print(&v);
    Ok(())
}

async fn cmd_join(args: &Args) -> Fallible<()> {
    let (l, _lock) = local(args, "join")?;
    let hash = new_password("A new password for the account (the old one stops working): ")?;
    let v = l
        .join(
            args.need("--plc")?,
            args.need("--runtime")?,
            args.need("--hostname")?,
            &hash,
        )
        .await?;
    for w in v["warnings"].as_array().into_iter().flatten() {
        eprintln!("pdsswarm: warning: {}", w.as_str().unwrap_or_default());
    }
    print(&v);
    eprintln!("pdsswarm: start the daemon");
    Ok(())
}

const IDENTITY_USAGE: &str =
    "identity show | set-handle H | rotate-repo-key [--failover] | confirm | resume | abort";

async fn cmd_identity(args: &Args) -> Fallible<()> {
    let v = match args.pos(1) {
        Some("show") => ask(args, "identity.show", json!({})).await?,
        Some("set-handle") => {
            let h = args.pos(2).ok_or("identity set-handle <handle>")?;
            ask(args, "identity.set_handle", json!({"handle": h})).await?
        }
        Some("rotate-repo-key") => {
            let failover = args.has("--failover");
            ask(
                args,
                "identity.rotate_repo_key",
                json!({"failover": failover}),
            )
            .await?
        }
        // The same call: an operation waiting for a confirmation asks for it below.
        Some("resume" | "confirm") => ask(args, "identity.resume", json!({})).await?,
        Some("abort") => ask(args, "identity.abort", json!({})).await?,
        _ => return Err(IDENTITY_USAGE.into()),
    };
    // The daemon has no terminal: an operation for a public directory is confirmed
    // here, or aborted.
    let v = match v.get("needs_confirmation") {
        Some(pending) => match commands::confirm_pending(&DevTty, pending) {
            Ok(cid) => ask(args, "identity.confirm", json!({"cid": cid})).await?,
            Err(e) => {
                ask(args, "identity.abort", json!({})).await?;
                return Err(format!("{e}; the operation was dropped"));
            }
        },
        None => v,
    };
    for w in v["warnings"].as_array().into_iter().flatten() {
        eprintln!("pdsswarm: warning: {}", w.as_str().unwrap_or_default());
    }
    print(&v);
    Ok(())
}

/// A yes or no typed on the terminal: never read from stdin, which a pipe can answer
/// (MED-8).
fn confirm(prompt: &str) -> Fallible<bool> {
    let line = DevTty
        .read_line(&format!("{prompt} [y/N] "))
        .map_err(|e| e.to_string())?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

fn keys_create() -> Fallible<()> {
    let (secrets, hw) = platform()?;
    let root = state_root()?;
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    // Made aside, then moved to its id once it has one.
    let tmp = root.join(format!(".new-{}", std::process::id()));
    let vault = Vault::create(&tmp, secrets, hw).map_err(|e| e.to_string())?;
    let dir = root.join(vault.vault_id());
    std::fs::rename(&tmp, &dir).map_err(|e| e.to_string())?;
    // State that can be rebuilt from the runtime has no place in a backup that could
    // be restored over a newer replica.
    let _ = std::process::Command::new("tmutil")
        .arg("addexclusion")
        .arg(&dir)
        .status();
    let k = vault.public_keys();
    print(&json!({
        "vault": vault.vault_id(),
        "rotation": k.rotation,
        "lease": k.lease,
        "repo": k.repo,
        "control": k.control,
    }));
    Ok(())
}

async fn cmd_attach(args: &Args) -> Fallible<()> {
    let (secrets, hw) = platform()?;
    let dir = vault_dir(args)?;
    let _lock = lock_vault(&dir, "attach")?;
    let vault = Vault::open(&dir, secrets, hw).map_err(|e| e.to_string())?;
    // The repo key is sealed to the runtime: never over plain http to a remote host.
    check_runtime_url(args.need("--runtime")?)?;
    let did = commands::resolve_did(args.need("--plc")?).await?;
    let cfg = Config {
        did: did.did.clone(),
        rotation_keys: did.rotation_keys.clone(),
        atproto_key: did.atproto_key.clone(),
        runtime: args.need("--runtime")?.to_string(),
        hostname: args.need("--hostname")?.to_string(),
        device_id: "mac".into(),
        always_on: false,
        plc: Some(commands::plc_base(args.need("--plc")?)),
        provider: None,
    };
    let store = Arc::new(Mutex::new(Store::open(&dir).map_err(|e| e.to_string())?));
    let new = store
        .lock()
        .unwrap()
        .replica_head()
        .map_err(|e| e.to_string())?
        .is_none();
    let account = if new {
        let p = read_secret("Password for the new account: ")?;
        if p.len() < 8 {
            return Err("the password must have at least 8 characters".into());
        }
        if *read_secret("Again: ")? != *p {
            return Err("the passwords differ".into());
        }
        Some(json!({"password_hash": hash_password(&p)}))
    } else {
        None
    };
    let clock = pdsswarm_device::clock::device_clock();
    let client = pdsswarm_device::client::RuntimeClient::new(
        &cfg.runtime,
        &cfg.hostname,
        &cfg.did,
        &cfg.device_id,
        vault.control_signer().into(),
        clock.clone(),
    );
    let seq = attach(
        &vault,
        &store,
        &client,
        &did,
        &cfg.device_id,
        &*clock,
        cfg.lease(),
        account,
    )
    .await
    .map_err(|e| e.to_string())?;
    cfg.save(&dir).map_err(|e| e.to_string())?;
    print(&json!({"attached": cfg.did, "runtime": cfg.runtime, "seq": seq}));
    eprintln!("pdsswarm: start the daemon to take the first lease");
    Ok(())
}

async fn cmd_daemon(args: &Args) -> Fallible<()> {
    let (secrets, hw) = platform()?;
    let dir = vault_dir(args)?;
    let daemon = Daemon::open(&dir, secrets, hw, pdsswarm_device::clock::device_clock())
        .map_err(|e| e.to_string())?;
    let sock = socket(args)?;
    let d = daemon.clone();
    tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        d.shutdown();
    });
    eprintln!("pdsswarm: daemon listening on {}", sock.display());
    pdsswarm_device::daemon::run(daemon, &sock)
        .await
        .map_err(|e| e.to_string())
}

async fn cmd_write(args: &Args) -> Fallible<()> {
    let action = args
        .pos(1)
        .ok_or("write create|put|delete <collection> [rkey] [json]")?;
    let collection = args.pos(2).ok_or("write needs a collection")?;
    let mut a = json!({"action": action, "collection": collection});
    // `create <collection> <json>` takes a fresh rkey.
    let (rkey, record) = match (action, args.pos(3), args.pos(4)) {
        ("create", Some(r), None) if r.trim_start().starts_with('{') => (None, Some(r)),
        (_, rkey, record) => (rkey, record),
    };
    if let Some(r) = rkey {
        a["rkey"] = json!(r);
    }
    if let Some(r) = record {
        a["record"] = serde_json::from_str(r).map_err(|e| format!("bad record JSON: {e}"))?;
    }
    print(&ask(args, "write", a).await?);
    Ok(())
}

async fn cmd_passkey(args: &Args) -> Fallible<()> {
    match args.pos(1) {
        Some("enrol") => {
            let name = args.need("--name")?;
            let id = ipc::enrol_passkey(
                &socket(args)?,
                name,
                |url| {
                    println!("{url}");
                    // The daemon passes on only an https link on the runtime's own host
                    // (ipc::check_enrol_link). `-u` binds the URL as open's argument, so
                    // it can never be read as a flag, and opens it as a URL, never a file.
                    if url.starts_with("https://") {
                        let _ = std::process::Command::new("/usr/bin/open")
                            .args(["-u", url])
                            .status();
                    }
                },
                Duration::from_secs(3),
                Duration::from_secs(10 * 60),
            )
            .await
            .map_err(|e| e.to_string())?;
            print(&json!({"enrolled": id}));
        }
        Some("list") => print(&ask(args, "passkey.list", json!({})).await?),
        Some("remove") => {
            let id = args.pos(2).ok_or("passkey remove <id> [--lost]")?;
            let lost = args.has("--lost");
            print(&ask(args, "passkey.remove", json!({"id": id, "lost": lost})).await?);
        }
        _ => return Err("passkey enrol --name N | list | remove <id> [--lost]".into()),
    }
    Ok(())
}

async fn run(args: Args) -> Fallible<()> {
    match (args.pos(0), args.pos(1)) {
        (Some("keys"), Some("create")) => keys_create(),
        (Some("create"), _) => cmd_create(&args).await,
        (Some("recover"), _) => cmd_recover(&args).await,
        (Some("join"), _) => cmd_join(&args).await,
        (Some("identity"), _) => cmd_identity(&args).await,
        (Some("attach"), _) => cmd_attach(&args).await,
        (Some("daemon"), _) => cmd_daemon(&args).await,
        (Some("status"), _) => {
            let status = ask(&args, "status", json!({})).await?;
            for w in status["warnings"].as_array().into_iter().flatten() {
                if let Some(w) = w.as_str() {
                    eprintln!("warning: {w}");
                }
            }
            print(&status);
            Ok(())
        }
        (Some("write"), _) => cmd_write(&args).await,
        (Some("passkey"), _) => cmd_passkey(&args).await,
        (Some("oauth"), Some("reset")) => {
            if !args.has("--yes") && !confirm("End every OAuth session and sign every app out?")? {
                return Err("cancelled".into());
            }
            print(&ask(&args, "oauth.reset", json!({})).await?);
            Ok(())
        }
        (Some("rebuild"), _) => {
            let a = json!({
                "runtime": args.need("--runtime")?,
                "hostname": args.need("--hostname")?,
            });
            print(&ask(&args, "rebuild", a).await?);
            Ok(())
        }
        (Some("provider"), _) => cmd_provider(&args).await,
        (Some("image"), _) => cmd_image(&args).await,
        (Some("provision"), _) => {
            let a = json!({"hostname": args.need("--hostname")?, "region": args.opt("--region")});
            print(&ask(&args, "provision", a).await?);
            Ok(())
        }
        (Some("failover"), _) => {
            let a = json!({
                "fast": args.has("--failover"),
                "from_device": args.has("--from-device"),
                "region": args.opt("--region"),
            });
            let ctx = &args;
            let v = commands::ask_confirming(
                &DevTty,
                move |c: String, a| async move { ask(ctx, &c, a).await },
                "failover",
                a,
            )
            .await?;
            for w in v["warnings"].as_array().into_iter().flatten() {
                eprintln!("pdsswarm: warning: {}", w.as_str().unwrap_or_default());
            }
            print(&v);
            Ok(())
        }
        (Some("move-hostname"), _) if args.has("--abort") => {
            // Nothing is signed: no confirmation.
            print(&ask(&args, "move_hostname", json!({"abort": true})).await?);
            Ok(())
        }
        (Some("move-hostname"), _) => {
            let h = args
                .pos(1)
                .ok_or("move-hostname H [--region R] | --abort")?;
            let ctx = &args;
            let v = commands::ask_confirming(
                &DevTty,
                move |c: String, a| async move { ask(ctx, &c, a).await },
                "move_hostname",
                json!({"hostname": h, "region": args.opt("--region")}),
            )
            .await?;
            print(&v);
            Ok(())
        }
        (Some("tombstone"), _) => {
            // Identity only: no cloud call. The deployment stays until `teardown`.
            let ctx = &args;
            let v =
                commands::tombstone(
                    &DevTty,
                    move |c: String, a| async move { ask(ctx, &c, a).await },
                )
                .await?;
            print(&v);
            Ok(())
        }
        (Some("teardown"), _) => {
            let ctx = &args;
            let v =
                commands::teardown(
                    &DevTty,
                    move |c: String, a| async move { ask(ctx, &c, a).await },
                )
                .await?;
            print(&v);
            Ok(())
        }
        (Some("drill"), _) => {
            print(&ask(&args, "drill", json!({})).await?);
            Ok(())
        }
        (Some("deployment"), _) => {
            print(&ask(&args, "deployment", json!({})).await?);
            Ok(())
        }
        (Some("cleanup"), _) => {
            let shown = ask(&args, "deployment", json!({})).await?;
            print(&json!({"retired": shown["retired"]}));
            // Typed on the terminal, not piped in on stdin (MED-8).
            let typed = DevTty
                .read_line("Type delete to delete these buckets and everything in them: ")
                .map_err(|e| e.to_string())?;
            let a = json!({"typed": typed.trim()});
            print(&ask(&args, "cleanup", a).await?);
            Ok(())
        }
        // The entry only: the app itself is the user's to delete (B1, bug 7).
        (Some("unmanaged"), Some("forget")) => {
            let app = args
                .pos(2)
                .ok_or("unmanaged forget <app>: name the app whose entry goes")?;
            print(&ask(&args, "unmanaged.forget", json!({ "app": app })).await?);
            Ok(())
        }
        (Some("resync"), _) => {
            if !args.has("--accept-runtime") {
                return Err(
                    "resync --accept-runtime: take the runtime's repo over the replica".into(),
                );
            }
            print(&ask(&args, "resync", json!({"accept_runtime": true})).await?);
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

const USAGE: &str = "usage: pdsswarm [--vault ID] <command>
  keys create
  create --plc URL --runtime URL --hostname H --handle h --recovery phrase
  recover --did D --plc URL --with phrase --new-recovery phrase
  join --plc URL --runtime URL --hostname H
  attach --plc URL/DID --runtime URL --hostname H
  daemon
  status
  write create|put|delete <collection> [rkey] [json]
  passkey enrol --name N | list | remove <id> [--lost]
  oauth reset
  rebuild --runtime URL --hostname H
  resync --accept-runtime
  identity show | set-handle H | rotate-repo-key [--failover] | confirm | resume | abort
  provider set fly [--fly-org O] | tigris | cloudflare
  image build --binary P [--ca F] [--out DIR] | install DIR | show
  create --provision --plc URL --hostname H --handle h --recovery phrase --zone Z --fly-org O [--region R]
  provision --hostname H [--region R]
  failover [--failover] [--from-device] [--region R]
  move-hostname H [--region R] | --abort
  drill | cleanup | deployment
  unmanaged forget <app>
  tombstone | teardown";

fn main() {
    let args = match Args::parse(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pdsswarm: {e}");
            std::process::exit(2);
        }
    };
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    if let Err(e) = rt.block_on(run(args)) {
        eprintln!("pdsswarm: {e}");
        std::process::exit(1);
    }
}

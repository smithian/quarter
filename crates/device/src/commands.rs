//! The identity commands that run without the daemon (plan 4a, Task 9): `create`,
//! `recover` and `join`. Each first finishes an operation a crash interrupted. The CLI
//! prints what these return and nothing else; secrets (the phrase, and anything derived
//! from it) reach only the terminal ([`Tty`]).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use pdsswarm_core::clock::Clock;
use pdsswarm_core::lease::LeaseConfig;
use pdsswarm_core::plc::PlcOp;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::attach::{self, attach, DidInfo};
use crate::client::RuntimeClient;
use crate::daemon::{check_runtime_url, Config};
use crate::identity::{self, Ctx, Done, TxtLookup};
use crate::plc::{confirm_on_tty, Gate, PlcClient};
use crate::recovery::{confirm_words, PhraseKey, RecoveryKey, PHRASE_WORDS};
use crate::store::{IdentityKind, Store};
use crate::tty::Tty;
use crate::vault::Vault;

/// A directory client. It submits to a loopback directory as is, and to any other only
/// with the operation confirmed on the terminal (the gate is in [`PlcClient`]).
pub fn directory(url: &str) -> Result<PlcClient, String> {
    let u = reqwest::Url::parse(url).map_err(|e| format!("directory {url}: {e}"))?;
    PlcClient::new(u, Gate::ReadOnly).map_err(|e| e.to_string())
}

/// The directory of a DID's PLC URL (`{base}/did:plc:…`): the URL without the DID.
pub fn plc_base(url: &str) -> String {
    let url = url.trim_end_matches('/');
    match url.rsplit_once('/') {
        Some((base, did)) if did.starts_with("did:plc:") => base.to_string(),
        _ => url.to_string(),
    }
}

/// The DID a PLC URL names (`{base}/did:plc:…`), with its rotation keys and atproto
/// key from its validated audit log, read through the directory's bounded client
/// (HIGH-12.2): never from an unverified `/data`.
pub async fn resolve_did(url: &str) -> Result<crate::attach::DidInfo, String> {
    let did = url
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|d| d.starts_with("did:plc:"))
        .ok_or("--plc must be the DID's PLC URL, e.g. https://plc.directory/did:plc:…")?
        .to_string();
    let state = directory(&plc_base(url))?
        .state(&did)
        .await
        .map_err(|e| format!("resolving {did}: {e}"))?;
    let atproto_key = state
        .verification_methods
        .get("atproto")
        .cloned()
        .ok_or_else(|| format!("{did} has no atproto key"))?;
    Ok(crate::attach::DidInfo {
        did,
        rotation_keys: state.rotation_keys,
        atproto_key,
    })
}

/// The recovery-key kind a command was given. Only the phrase exists: the YubiKey form
/// waits on a `yubikey` crate that builds here (plan 4a, Task 8).
pub fn check_recovery_kind(kind: &str) -> Result<(), String> {
    match kind {
        "phrase" => Ok(()),
        "yubikey" => Err("YubiKey recovery keys are not available yet: use a phrase".into()),
        k => Err(format!("unknown recovery key kind {k}: phrase")),
    }
}

/// Show a new phrase once on the terminal, then read back its words at `picks`
/// (0-based). Returns its key if they match.
pub fn new_phrase(
    tty: &dyn Tty,
    (key, phrase): (PhraseKey, Zeroizing<String>),
    picks: [usize; 3],
) -> Result<PhraseKey, String> {
    let tty_err = |e: std::io::Error| format!("terminal: {e}");
    let mut text = Zeroizing::new(String::from(
        "Your new recovery phrase. Write it down and keep it off this Mac: it is shown \
         once, stored nowhere, and it outranks every device.\n\n",
    ));
    for (i, w) in phrase.split(' ').enumerate() {
        text.push_str(&format!("{:>2}. {w}\n", i + 1));
    }
    tty.show(&text).map_err(tty_err)?;
    let mut answers: Vec<Zeroizing<String>> = Vec::new();
    for i in picks {
        answers.push(
            tty.read_secret(&format!("Word {}: ", i + 1))
                .map_err(tty_err)?,
        );
    }
    let a = [
        answers[0].as_str(),
        answers[1].as_str(),
        answers[2].as_str(),
    ];
    if !confirm_words(&phrase, picks, a) {
        return Err("the words do not match the phrase: nothing was signed".into());
    }
    Ok(key)
}

/// Three distinct word positions to read back.
pub fn random_picks() -> [usize; 3] {
    use rand_core::{OsRng, RngCore};
    let mut picks = [0usize; 3];
    let mut n = 0;
    while n < 3 {
        let p = (OsRng.next_u32() as usize) % PHRASE_WORDS;
        if !picks[..n].contains(&p) {
            picks[n] = p;
            n += 1;
        }
    }
    picks.sort_unstable();
    picks
}

/// Read a phrase from the terminal without echo.
pub fn read_phrase(tty: &dyn Tty, prompt: &str) -> Result<PhraseKey, String> {
    let p = tty
        .read_secret(prompt)
        .map_err(|e| format!("terminal: {e}"))?;
    PhraseKey::from_phrase(&p).map_err(|e| e.to_string())
}

/// Confirm on this terminal the operation the daemon waits on (its
/// `needs_confirmation`): the operation is shown with its directory, and the CID is
/// computed here from what was shown, not taken from the daemon. Returns the CID to
/// send back with `identity.confirm`.
pub fn confirm_pending(tty: &dyn Tty, ask: &Value) -> Result<String, String> {
    let op = PlcOp::from_json(&ask["op"]).map_err(|e| format!("the pending operation: {e}"))?;
    let typed = ask["typed"]
        .as_str()
        .ok_or("the pending operation: no `typed`")?;
    let directory = ask["directory"]
        .as_str()
        .ok_or("the pending operation: no `directory`")?;
    let c = confirm_on_tty(tty, &op, typed, directory).map_err(|e| e.to_string())?;
    let cid = c.cid().to_string();
    if ask["cid"].as_str() != Some(cid.as_str()) {
        return Err("the daemon's CID is not the operation's: refused".into());
    }
    Ok(cid)
}

/// Ask the daemon `cmd` until it no longer waits for a confirmation (N4): each pending
/// operation it names is confirmed on `tty` and sent with `identity.confirm`, and `cmd`
/// is asked again to go on. One refused on the terminal is aborted, as an identity
/// command's is; an abort the daemon refuses (a hostname move's own operation) leaves
/// it pending, and the error says so.
pub async fn ask_confirming<F, Fut>(
    tty: &dyn Tty,
    mut ask: F,
    cmd: &str,
    args: Value,
) -> Result<Value, String>
where
    F: FnMut(String, Value) -> Fut,
    Fut: std::future::Future<Output = Result<Value, String>>,
{
    // A command needs at most one confirmation per nested operation; a few rounds is
    // plenty, and a daemon that keeps asking is an error, not a loop.
    for _ in 0..4 {
        let v = ask(cmd.to_string(), args.clone()).await?;
        let Some(pending) = v.get("needs_confirmation") else {
            return Ok(v);
        };
        match confirm_pending(tty, pending) {
            Ok(cid) => {
                ask("identity.confirm".into(), json!({"cid": cid})).await?;
            }
            Err(e) => {
                return Err(match ask("identity.abort".into(), json!({})).await {
                    Ok(_) => format!("{e}; the operation was dropped"),
                    Err(a) => format!("{e}; the operation stays pending ({a})"),
                })
            }
        }
    }
    Err(format!("{cmd}: the daemon kept asking for confirmations"))
}

/// The tombstone's own confirmation, on top of Touch ID and the directory confirmation
/// (spec § Ending an identity): the daemon's warning (`needs_did`) is shown and the
/// account's full DID must be typed back. Any mismatch refuses here, and nothing is
/// signed. Returns the arguments for the signing `identity.tombstone`: what was typed
/// (the daemon checks it against the account's DID again).
pub fn confirm_tombstone_did(tty: &dyn Tty, ask: &Value) -> Result<Value, String> {
    let did = ask["did"].as_str().ok_or("the tombstone: no `did`")?;
    let warning = ask["warning"]
        .as_str()
        .ok_or("the tombstone: no `warning`")?;
    let directory = ask["directory"].as_str().unwrap_or_default();
    let tty_err = |e: std::io::Error| format!("terminal: {e}");
    tty.show(&format!(
        "TOMBSTONE: the PLC directory {directory} will end {did}.\n{warning}\n"
    ))
    .map_err(tty_err)?;
    let typed = tty
        .read_line(&format!("Type the account's full DID ({did}) to end it: "))
        .map_err(tty_err)?;
    let typed = typed.trim();
    if typed != did {
        return Err(format!("the DID typed is not {did}: nothing was signed"));
    }
    Ok(json!({"did": typed}))
}

/// `pdsswarm tombstone`: ask the daemon what to show, have the DID typed back on `tty`,
/// then have it sign (Touch ID) and send; an operation for a public directory is
/// confirmed on `tty` too, or aborted.
pub async fn tombstone<F, Fut>(tty: &dyn Tty, mut ask: F) -> Result<Value, String>
where
    F: FnMut(String, Value) -> Fut,
    Fut: std::future::Future<Output = Result<Value, String>>,
{
    let v = ask("identity.tombstone".into(), json!({})).await?;
    let need = v
        .get("needs_did")
        .ok_or("the daemon did not say what to confirm: nothing was signed")?;
    let args = confirm_tombstone_did(tty, need)?;
    let v = ask("identity.tombstone".into(), args).await?;
    let Some(pending) = v.get("needs_confirmation") else {
        return Ok(v);
    };
    match confirm_pending(tty, pending) {
        Ok(cid) => ask("identity.confirm".into(), json!({"cid": cid})).await,
        Err(e) => Err(match ask("identity.abort".into(), json!({})).await {
            Ok(_) => format!("{e}; the tombstone was dropped"),
            Err(a) => format!("{e}; the tombstone stays pending ({a})"),
        }),
    }
}

/// `pdsswarm teardown` (spec § Tearing down a deployment): the daemon's summary of what
/// will be destroyed is shown on `tty`, and the hostname must be typed back. A mismatch
/// refuses here, and nothing is destroyed; the daemon checks what was typed again.
pub async fn teardown<F, Fut>(tty: &dyn Tty, mut ask: F) -> Result<Value, String>
where
    F: FnMut(String, Value) -> Fut,
    Fut: std::future::Future<Output = Result<Value, String>>,
{
    let v = ask("teardown".into(), json!({})).await?;
    let s = v
        .get("needs_hostname")
        .ok_or("the daemon did not say what to confirm: nothing was destroyed")?;
    let hostname = s["hostname"]
        .as_str()
        .ok_or("the teardown: no `hostname`")?;
    let tty_err = |e: std::io::Error| format!("terminal: {e}");
    let shown = if s["resume"].as_bool() == Some(true) {
        format!("TEARDOWN of {hostname}, cut off part way: the rest will be destroyed.\n")
    } else {
        let list = |k: &str| {
            s[k].as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default()
        };
        format!(
            "TEARDOWN of {hostname}: this destroys\n  the app(s) {} and their Machines \
             ({})\n  the bucket {} and everything in it, the scoped key(s) {}\n  the DNS \
             records {}\n  and the deployment record.\n{}\n",
            list("apps"),
            list("machines"),
            s["bucket"].as_str().unwrap_or_default(),
            list("keys"),
            list("records"),
            s["warning"].as_str().unwrap_or_default(),
        )
    };
    tty.show(&shown).map_err(tty_err)?;
    let typed = tty
        .read_line(&format!("Type the hostname ({hostname}) to tear it down: "))
        .map_err(tty_err)?;
    let typed = typed.trim();
    if typed != hostname {
        return Err(format!(
            "the hostname typed is not {hostname}: nothing was destroyed"
        ));
    }
    ask("teardown".into(), json!({"typed": typed})).await
}

pub fn done_json(d: &Done) -> Value {
    json!({
        "did": d.did,
        "op": d.cid.to_string(),
        "created_at": d.created_at,
        "warnings": d.warnings,
    })
}

/// What the no-daemon commands work with: the vault, its store and the directory
/// `config.toml` goes in.
pub struct Local {
    pub dir: PathBuf,
    pub vault: Arc<Vault>,
    pub store: Arc<Mutex<Store>>,
    pub tty: Arc<dyn Tty>,
    pub txt: Arc<dyn TxtLookup>,
    pub clock: Arc<dyn Clock>,
    pub device_id: String,
}

impl Local {
    fn ctx(&self, plc: &str, runtime: Option<Arc<RuntimeClient>>) -> Result<Ctx, String> {
        Ok(Ctx {
            store: self.store.clone(),
            vault: self.vault.clone(),
            plc: directory(plc)?,
            runtime,
            tty: Some(self.tty.clone()),
            txt: self.txt.clone(),
            clock: self.clock.clone(),
            lease: None,
            password_hash: None,
        })
    }

    fn client(&self, runtime: &str, hostname: &str, did: &str) -> Arc<RuntimeClient> {
        Arc::new(RuntimeClient::new(
            runtime,
            hostname,
            did,
            &self.device_id,
            self.vault.control_signer().into(),
            self.clock.clone(),
        ))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn pending(&self) -> Result<Option<IdentityKind>, String> {
        Ok(self
            .lock()
            .journal()
            .map_err(|e| e.to_string())?
            .map(|j| j.kind))
    }

    fn info(&self) -> Result<DidInfo, String> {
        let id = self
            .lock()
            .identity_state()
            .map_err(|e| e.to_string())?
            .ok_or("the store has no identity")?;
        Ok(DidInfo {
            did: id.did,
            rotation_keys: id.rotation_keys,
            atproto_key: id.atproto_key,
        })
    }

    fn save_config(&self, plc: &str, runtime: &str, hostname: &str) -> Result<(), String> {
        let info = self.info()?;
        Config {
            did: info.did,
            rotation_keys: info.rotation_keys,
            atproto_key: info.atproto_key,
            runtime: runtime.to_string(),
            hostname: hostname.to_string(),
            device_id: self.device_id.clone(),
            always_on: false,
            plc: Some(plc.to_string()),
            provider: None,
        }
        .save(&self.dir)
        .map_err(|e| e.to_string())
    }

    /// Say on the terminal that no new phrase is shown: the one shown when `did`'s
    /// operation was made still stands (final review BL1).
    fn earlier_phrase_stands(&self, what: &str) -> Result<(), String> {
        self.tty
            .show(&format!(
                "{what}: no new recovery phrase. The phrase shown when it was made still \
                 stands.\n"
            ))
            .map_err(|e| format!("terminal: {e}"))
    }

    /// Finish a cut-off create's genesis, if one is journalled. Any other pending
    /// identity operation (a tombstone, a handle change, a key rotation, a recovery) is
    /// not this command's to send or drop: it is refused untouched (A3-R2).
    async fn resume_create(&self, ctx: &Ctx) -> Result<(), String> {
        self.resume_own(ctx, &[IdentityKind::Create])
            .await
            .map(|_| ())
    }

    /// Resume the pending identity operation when it is one of `own` (the command's own
    /// kinds); any other is refused untouched, before the command shows a phrase, uses
    /// a key or reaches the directory (A3-R2).
    async fn resume_own(&self, ctx: &Ctx, own: &[IdentityKind]) -> Result<Option<Done>, String> {
        match self.pending()? {
            None => return Ok(None),
            Some(kind) if own.contains(&kind) => {}
            Some(kind) => {
                return Err(format!(
                    "an identity operation ({}) is in progress on this device: \
                     nothing was done and no phrase shown; finish it first ({})",
                    kind.described(),
                    identity::finish_hint(kind)
                ))
            }
        }
        identity::resume(ctx).await.map_err(|e| e.to_string())
    }

    /// Make a new DID serving at `https://{hostname}`, its recovery key last. A DID this
    /// device made but never attached (also one a resumed run just finished) is
    /// returned, not made again. `new_recovery` (which shows a new phrase) is called
    /// only on the run that makes the DID (final review BL1).
    pub async fn create_did<R: RecoveryKey>(
        &self,
        plc: &str,
        hostname: &str,
        handle: &str,
        new_recovery: impl FnOnce(&dyn Tty) -> Result<R, String>,
    ) -> Result<String, String> {
        let ctx = self.ctx(plc, None)?;
        self.resume_create(&ctx).await?;
        let (made, attached) = {
            let s = self.lock();
            let made = s.created_genesis().map_err(|e| e.to_string())?;
            let attached = s.replica_head().map_err(|e| e.to_string())?.is_some();
            (made, attached)
        };
        if let (Some(g), false) = (made, attached) {
            self.earlier_phrase_stands(&format!("This device made {} already", g.did))?;
            return Ok(g.did);
        }
        // Any other identity (this device's DID, attached since; one recovered or
        // joined) is refused before a phrase is shown: a phrase shown for a DID that is
        // never made is one the user keeps for nothing (CRIT-2).
        if let Some(id) = self.lock().identity_state().map_err(|e| e.to_string())? {
            return Err(format!(
                "this device already holds {}: no DID was made and no phrase shown",
                id.did
            ));
        }
        let endpoint = reqwest::Url::parse(&format!("https://{hostname}"))
            .map_err(|e| format!("hostname {hostname}: {e}"))?;
        // A bad handle is refused before the phrase, not after it is written down (A3-R7).
        identity::normalise_handle(handle).map_err(|e| e.to_string())?;
        let recovery = new_recovery(&*self.tty)?;
        identity::create(&ctx, &recovery, handle, &endpoint)
            .await
            .map_err(|e| e.to_string())
    }

    /// [`Local::create_did`], then attach this device to the empty runtime at `runtime`
    /// with a new account. A runtime is deployed for one DID: if it does not serve this
    /// one yet, deploy it for the DID and run `create` again, which attaches.
    pub async fn create<R: RecoveryKey>(
        &self,
        plc: &str,
        runtime: &str,
        hostname: &str,
        handle: &str,
        new_recovery: impl FnOnce(&dyn Tty) -> Result<R, String>,
        new_password: impl FnOnce(&dyn Tty) -> Result<String, String>,
    ) -> Result<Value, String> {
        check_runtime_url(runtime)?;
        if let Some(v) = self.finish_attached_create(plc, runtime, hostname).await? {
            return Ok(v);
        }
        let did = self.create_did(plc, hostname, handle, new_recovery).await?;
        let password_hash = new_password(&*self.tty)?;
        let client = self.client(runtime, hostname, &did);
        let seq = attach(
            &self.vault,
            &self.store,
            &client,
            &self.info()?,
            &self.device_id,
            &*self.clock,
            LeaseConfig::default(),
            Some(json!({"password_hash": password_hash})),
        )
        .await
        .map_err(|e| {
            format!("{did} is made, but attaching to {runtime} failed ({e}); run create again once the runtime serves {did}")
        })?;
        self.save_config(plc, runtime, hostname)?;
        Ok(json!({"created": did, "runtime": runtime, "seq": seq}))
    }

    /// A `create` cut off after its attach, before `config.toml` was saved (CRIT-2):
    /// the store follows a runtime and no `config.toml` names this DID. When the
    /// runtime at `runtime` serves this DID at the replica's head, `config.toml` is
    /// saved for it and the create is done; any other runtime is refused. `None` when
    /// there is no such cut-off create.
    async fn finish_attached_create(
        &self,
        plc: &str,
        runtime: &str,
        hostname: &str,
    ) -> Result<Option<Value>, String> {
        let (id, head) = {
            let s = self.lock();
            (
                s.identity_state().map_err(|e| e.to_string())?,
                s.replica_head().map_err(|e| e.to_string())?,
            )
        };
        let (Some(id), Some((head, _))) = (id, head) else {
            return Ok(None);
        };
        if Config::load(&self.dir).is_ok_and(|c| c.did == id.did) {
            return Ok(None);
        }
        // A provisioning cut off after its attach is finished by the command that began
        // it, which saves its providers too; and only the hostname the attach followed
        // is saved, or every control request would name the wrong audience (A3-R7).
        let (journal, followed) = {
            let s = self.lock();
            (
                s.deploy_journal().map_err(|e| e.to_string())?,
                s.followed_hostname().map_err(|e| e.to_string())?,
            )
        };
        match journal {
            Some(j) if j.kind == crate::store::DeployKind::Provision => {
                let h = j.data["hostname"].as_str().unwrap_or_default();
                return Err(format!(
                    "a provisioning for {h} is in progress: run `pdsswarm create --provision \
                     --hostname {h}` again to finish it"
                ));
            }
            Some(j) => return Err(crate::provision::steps::in_progress(&j)),
            None => {}
        }
        if let Some(f) = followed.filter(|f| !f.eq_ignore_ascii_case(hostname)) {
            return Err(format!(
                "this device attached {} at {f}, not {hostname}: run create again with \
                 --hostname {f}",
                id.did
            ));
        }
        let client = self.client(runtime, hostname, &id.did);
        // The runtime to save may not be the one attached (A6-R2): too old, it is not
        // saved for the daemon to follow.
        attach::check_runtime_version(&client)
            .await
            .map_err(|e| e.to_string())?;
        let serves = async {
            let theirs = client.identity().await.map_err(|e| e.to_string())?;
            let (commit, _) = client
                .get_latest_commit()
                .await
                .map_err(|e| e.to_string())?;
            Ok::<_, String>(theirs.did == id.did && commit == head)
        };
        match serves.await {
            Ok(true) => {}
            Ok(false) => {
                return Err(format!(
                    "this device follows {} on another runtime than {runtime}: run create \
                     again with the runtime it attached to",
                    id.did
                ))
            }
            Err(e) => {
                return Err(format!(
                    "this device follows {}, attached by a create cut off before \
                     config.toml; {runtime} could not be checked ({e})",
                    id.did
                ))
            }
        }
        self.earlier_phrase_stands(&format!("{} is made and attached", id.did))?;
        self.save_config(plc, runtime, hostname)?;
        Ok(Some(
            json!({"created": id.did, "runtime": runtime, "resumed": true}),
        ))
    }

    /// [`Local::create_did`], then provision a runtime for it on the providers in
    /// `provider` (credentials from `secrets`) and attach with a new account; the
    /// deployment's runtime is saved to `config.toml`. Run again after an interruption:
    /// the provisioning resumes from its journal.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_provisioned<R: RecoveryKey>(
        &self,
        plc: &str,
        hostname: &str,
        handle: &str,
        new_recovery: impl FnOnce(&dyn Tty) -> Result<R, String>,
        new_password: impl FnOnce(&dyn Tty) -> Result<String, String>,
        provider: crate::provision::ProviderConfig,
        secrets: &dyn crate::vault::SecretStore,
        endpoints: &crate::provision::Endpoints,
    ) -> Result<Value, String> {
        // The providers and the region are checked before the DID is made (B1, bug 1:
        // a deprecated region failed only at the Machine, past the genesis).
        let precheck = {
            let provider = provider.clone();
            async move {
                let p = crate::provision::Providers::from_keychain(secrets, &provider, endpoints)
                    .map_err(|e| e.to_string())?;
                p.compute
                    .check_region(provider.region.as_deref())
                    .await
                    .map_err(|e| e.to_string())
            }
        };
        self.create_provisioned_with(
            plc,
            hostname,
            handle,
            new_recovery,
            new_password,
            provider,
            precheck,
            |cfg| {
                crate::provision::steps::Deployer::from_config(
                    &self.dir,
                    cfg,
                    self.vault.clone(),
                    self.store.clone(),
                    self.clock.clone(),
                    secrets,
                    endpoints,
                )
            },
        )
        .await
    }

    /// [`Local::create_provisioned`] with the deployer made by `deployer` from the
    /// configuration it will save. Resumable at every stage (CRIT-2): an interrupted
    /// identity operation is finished first; a provisioning journalled for `hostname`
    /// is resumed as it stands, before any DID is made or phrase shown, and saves
    /// `config.toml` when it switches. `new_password` (the new account's password hash)
    /// is asked for only while the device is not yet attached, the one run that uses
    /// it. `precheck` (the providers can start a Machine in the region) is awaited
    /// before a new DID is made.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_provisioned_with<R: RecoveryKey>(
        &self,
        plc: &str,
        hostname: &str,
        handle: &str,
        new_recovery: impl FnOnce(&dyn Tty) -> Result<R, String>,
        new_password: impl FnOnce(&dyn Tty) -> Result<String, String>,
        provider: crate::provision::ProviderConfig,
        precheck: impl std::future::Future<Output = Result<(), String>>,
        deployer: impl FnOnce(&Config) -> Result<crate::provision::steps::Deployer, String>,
    ) -> Result<Value, String> {
        use crate::store::DeployKind;
        // The region asked on the command line, before `config.toml`'s settings are
        // merged in: a resumed run takes it as `pdsswarm provision --region` does
        // (B1-R4-1).
        let asked_region = provider.region.clone();
        self.resume_create(&self.ctx(plc, None)?).await?;
        let journal = self.lock().deploy_journal().map_err(|e| e.to_string())?;
        let did = match journal {
            Some(j) if j.kind == DeployKind::Provision => {
                let theirs = j.data["hostname"].as_str().unwrap_or_default();
                if theirs != hostname {
                    return Err(format!(
                        "a provisioning for {theirs} is in progress: run this command with \
                         --hostname {theirs} to resume it"
                    ));
                }
                let did = self.info()?.did;
                self.earlier_phrase_stands(&format!(
                    "Resuming the provisioning of {hostname} for {did}"
                ))?;
                did
            }
            Some(j) => return Err(crate::provision::steps::in_progress(&j)),
            None => {
                precheck.await?;
                self.create_did(plc, hostname, handle, new_recovery).await?
            }
        };
        let attached = self
            .lock()
            .replica_head()
            .map_err(|e| e.to_string())?
            .is_some();
        let new_account = match attached {
            true => None,
            false => Some(json!({"password_hash": new_password(&*self.tty)?})),
        };
        let info = self.info()?;
        let cfg = Config {
            did: info.did,
            rotation_keys: info.rotation_keys,
            atproto_key: info.atproto_key,
            runtime: String::new(),
            hostname: hostname.to_string(),
            device_id: self.device_id.clone(),
            always_on: false,
            plc: Some(plc.to_string()),
            provider: Some(provider),
        };
        // A `config.toml` for this DID already (a vault configured before, whose
        // `pdsswarm provision` this resumes) keeps its settings and its providers: only
        // the runtime and the keys are the deployment's (A3-R7).
        let cfg = match Config::load(&self.dir) {
            Ok(c) if c.did == cfg.did => Config {
                rotation_keys: cfg.rotation_keys,
                atproto_key: cfg.atproto_key,
                provider: c.provider.clone().or(cfg.provider),
                ..c
            },
            _ => cfg,
        };
        let d = deployer(&cfg)?;
        let switch = SaveConfig {
            dir: self.dir.clone(),
            cfg,
        };
        let v = crate::provision::provision::provision_created(
            &d,
            &switch,
            hostname,
            new_account,
            asked_region.as_deref(),
        )
        .await
        .map_err(|e| {
            use crate::provision::{steps, steps::DeployError, CloudError};
            let failed = |e: &DeployError| format!("{did} is made, but provisioning failed ({e})");
            match e {
                // A closed region, journalled or not yet, and whichever command began
                // the journal: this command, with an open `--region` (B1-R5-1, B1-R5-2).
                DeployError::RegionClosed { why, .. }
                | DeployError::Cloud(CloudError::RegionClosed { why, .. }) => {
                    failed(&DeployError::RegionClosed {
                        why,
                        command: steps::create_command(hostname),
                    })
                }
                // These say what to run instead: not the same command again.
                e @ DeployError::StartedElsewhere { .. } => failed(&e),
                e => format!("{}; run the same command again to resume", failed(&e)),
            }
        })?;
        Ok(json!({"created": did, "provisioned": v}))
    }

    /// Take `did` over on this device with the recovery key `old`, and a new recovery
    /// key from `new_recovery` from now on. Final 72 h after the directory accepts it.
    /// A recovery of `did` this device made already (also one a resumed run just
    /// finished) is returned: `new_recovery` is called only on the run that signs the
    /// recovery (final review BL1).
    pub async fn recover<R: RecoveryKey>(
        &self,
        plc: &str,
        did: &str,
        old: &dyn RecoveryKey,
        new_recovery: impl FnOnce(&dyn Tty) -> Result<R, String>,
    ) -> Result<Value, String> {
        let ctx = self.ctx(plc, None)?;
        self.resume_own(&ctx, &[IdentityKind::Recover]).await?;
        let made = self.lock().recovery_record().map_err(|e| e.to_string())?;
        let rec = match made {
            Some(r) if r.did == did => {
                self.earlier_phrase_stands(&format!("This device recovered {did} already"))?;
                r
            }
            _ => {
                let new = new_recovery(&*self.tty)?;
                identity::recover(&ctx, did, old, &new)
                    .await
                    .map_err(|e| e.to_string())?
            }
        };
        Ok(json!({
            "recovered": rec.did,
            "op": rec.op_cid,
            "final_at": rec.final_at,
            "next": "pdsswarm join --plc URL --runtime URL --hostname H",
        }))
    }

    /// After `recover`: lease the runtime serving the DID, take its repo, and reset the
    /// account (sessions, passkeys, the password).
    pub async fn join(
        &self,
        plc: &str,
        runtime: &str,
        hostname: &str,
        password_hash: &str,
    ) -> Result<Value, String> {
        check_runtime_url(runtime)?;
        let rec = self
            .lock()
            .recovery_record()
            .map_err(|e| e.to_string())?
            .ok_or("nothing to join: run `pdsswarm recover` first")?;
        let mut ctx = self.ctx(plc, Some(self.client(runtime, hostname, &rec.did)))?;
        // The password typed in this run, for a resumed join too (final review SF6).
        ctx.password_hash = Some(password_hash.to_string());
        let done = match self.resume_own(&ctx, &[IdentityKind::Join]).await? {
            Some(done) => done,
            _ => attach::join(&ctx, &self.device_id, LeaseConfig::default())
                .await
                .map_err(|e| e.to_string())?,
        };
        self.save_config(plc, runtime, hostname)?;
        let mut v = done_json(&done);
        v["runtime"] = json!(runtime);
        Ok(v)
    }
}

/// The switch with no daemon running: save the deployment's runtime to `config.toml`,
/// for the daemon to follow when it starts.
pub struct SaveConfig {
    pub dir: PathBuf,
    pub cfg: Config,
}

#[async_trait::async_trait]
impl crate::daemon::SwitchRuntime for SaveConfig {
    async fn switch(
        &self,
        deployment: &crate::store::Deployment,
    ) -> Result<(), crate::daemon::DaemonError> {
        let mut cfg = self.cfg.clone();
        cfg.runtime = deployment.base_url.clone();
        cfg.hostname = deployment.hostname.clone();
        cfg.save(&self.dir)
    }
    /// No daemon: no follower to pause or resume.
    async fn pause_following(&self) {}
    fn resume_following(&self) {}
}

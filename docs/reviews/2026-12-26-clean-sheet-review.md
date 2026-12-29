# Clean-Sheet Project Review: `pdsswarm`

**Scope & Mode:** Read-only clean-sheet audit of `main` (`015ce49`, ~77k total LOC across `crates/core`, `crates/runtime`, `crates/device`, `apps/macos`, `scripts/`, `docs/`, and `.superpowers/sdd/`). Zero files modified and no local/remote builds run; a large build host is factored into the verification roadmap below.

---

## 1. Executive Verdict

### Concept & Architectural Soundness — **Strong**
The core thesis of `pdsswarm` is genuinely original and solves a real gap in the ATproto ecosystem:
- **Sovereignty without daily-UX degradation:** Time-limited signing leases let third-party ATproto apps (OAuth + DPoP) work while every user device sleeps, without giving the cloud runtime a PLC rotation key or making the cloud bucket the sole custodian of the repo/blobs.
- **Single shared Rust core:** Sharing `crates/core` between cloud and device avoids the "device as second-class client" trap and directly enables Project 2 (local peer-to-peer sync).
- **Disposable compute + bucket-backed state:** Treating the Fly Machine as ephemeral, keeping the repo key RAM-only (HPKE-sealed on grant), and keeping hostname stability across failovers via DNS repointing cleanly respects ATproto relay constraints (new-host throttling, monotonic firehose seqs).

### Current Workability — **Strong in Mocks, Unproven in Production**
- **1,034 tests pass** across `core`, `runtime`, and `device`, with zero surviving mutants on heavily exercised files.
- **However, zero live cloud checks have ever been executed** ([live-check-4b.md](../runbooks/live-check-4b.md), [2026-12-23-infrastructure/ledger.md](../../.superpowers/sdd/2026-12-23-infrastructure/ledger.md)). All mocks were co-authored with the adapters.
- Even before hitting real networks, this audit uncovered **3 Critical** and **14 High** defects across provisioning crash recovery, lease safety across restarts, OAuth/service-auth privilege boundaries, runtime DoS/OOM, and untested CLI wiring.

### Adoption Potential — **High for Technical Sovereignists; Currently Blocked for Everyone Else**
- **Market fit:** ATproto users who care about true self-sovereignty (escaping bsky.social lock-in *and* single-cloud custodial lock-in) have no turnkey alternative today (`vlpds` makes the bucket custodian; `Cirrus` locks into Cloudflare).
- **Gap to Goal 8 ("Operated from an app, by anyone"):** Near-total today. Standing up a PDS currently requires macOS 13+, Rust + `zig` + `cargo-zigbuild` + Xcode CLT, three separate billed cloud accounts (Fly.io, Tigris, Cloudflare), a custom domain, manual pasting of 4 API secrets (currently broken for org-scoped Fly tokens), 7+ CLI commands, hand-editing a `launchd` plist, and manual `_atproto` TXT setup.
- **Strategic tensions to resolve before consumer adoption:**
  1. **The 3-provider wall:** Non-technical users will not create and fund Fly + Tigris + Cloudflare accounts. Goal 8 requires either OAuth-guided single-vendor/brokered setup or a curated "zero-console" path (e.g., deSEC `dedyn.io` + managed/OAuth compute+bucket).
  2. **The 24-hour lease UX trap:** Without an always-on desktop renewer, a phone-only user whose cloud runtime dies faces up to a 24-hour read-only/provisional window unless they run fast failover (Touch ID + PLC op + loss of unfollowed tail). That trade-off is protocol-sound, but must be communicated and softened in UX (e.g., always-on renewer option or warm standby).
  3. **Legacy account migration blocker:** [plc.rs](../../crates/core/src/plc.rs#L148) rejects legacy `"type": "create"` genesis ops, locking out early Bluesky accounts (2023-era `bsky.social` DIDs) from Goal 6 migration.

---

## 2. Strengths (Preserve These)

1. **Best-in-class SSRF & Web/OAuth UI hardening:**
   - [proxy.rs](../../crates/runtime/src/proxy.rs#L254-L303) wires `PublicOnlyResolver` directly into `reqwest`'s DNS connector (preventing DNS-rebinding TOCTOU), blocks IP literals, disables redirects, and covers all IANA IPv4/IPv6 special ranges.
   - [pages.rs](../../crates/runtime/src/oauth/pages.rs#L1-L130) enforces hash-pinned CSP (`default-src 'none'`, `frame-ancestors 'none'`), full HTML escaping, `no-store`, `Referrer-Policy: no-referrer`, `__Host-` `HttpOnly; Secure; SameSite=Lax` cookies, fragment-only enrolment tokens wiped via `history.replaceState`, and WebAuthn `user_verified()`.
2. **Defense-in-depth crypto & memory hygiene:**
   - Hedged RFC 6979 nonces, strict low-S normalization on both sign and verify, verify-before-emit (`sign_checked`) in [crypto.rs](../../crates/core/src/crypto.rs#L99-L236).
   - SLIP-0010 `nist256p1` derivation in [recovery.rs](../../crates/device/src/recovery.rs#L152-L227) is spec-accurate.
   - Runtime disables core dumps (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`) in [keyslot.rs](../../crates/runtime/src/keyslot.rs#L125-L141), seals the repo key via HPKE bound to `instance_id ‖ epoch`, and uses `rustls` + `aws-lc-rs` (no `native-tls`, ready for `X25519MLKEM768`).
   - Secure Enclave helper ([main.swift](../../apps/macos/se-helper/main.swift#L48-L50)) uses `.userPresence` rather than `.biometryCurrentSet`, preventing Touch ID re-enrolment from bricking DID control.
3. **Disciplined single-writer storage model:**
   - Runtime uses create-only `log/{n:020}` objects with S3 conditional puts (`object_store 0.14.3` defaults to `ETagMatch` / `If-None-Match: *`) for deterministic fencing across racing processes.
   - Tigris adapter enforces `X-Tigris-Access-Key-Scope: no_default_allow` and explicit `Deny s3:DeleteBucket` on runtime-scoped keys ([tigris.rs](../../crates/device/src/provision/tigris.rs#L100-L112)).
4. **Strong engineering process:** The Mill (`CLAUDE.md`), mutation testing on fork-critical code, `overflow-checks = true` in release, `testkit` fault injection, and the layered verification roadmap ([2026-12-25-verification-design.md](../superpowers/specs/2026-12-25-verification-design.md)).

---

## 3. Systemic Weak Spots (Root Causes Behind Recurring Bugs)

1. **Implicit, distributed state machines (the #1 velocity & correctness tax):**
   - `fix/state-machines` required **9 review rounds** ([2026-12-25-state-machines/ledger.md](../../.superpowers/sdd/2026-12-25-state-machines/ledger.md)) because operational state is scattered across **26 untyped JSON keys in a single SQLite `kv` table** ([store.rs](../../crates/device/src/store.rs#L57-L105)), raw `u8` stage counters (`0..9`), string-matched hold reasons, and 1,000–1,765 LOC files (`identity.rs`, `daemon.rs`, `store.rs`, `lease_driver.rs`, `attach.rs`).
   - Mutation testing catches missing branch assertions on *written* code, not missing invariants or cross-layer crash windows—which is why our audit still found Critical bugs #1–#3 and High #4/#5 in heavily mutated code.
2. **Mock-echo blind spot:**
   - Every Fly, Tigris, Cloudflare, and Relay test runs against in-repo mocks co-authored with the adapters. High-risk assumptions (Fly `checks[].status` placement, Fly `image_ref.digest` synchronous return, Tigris IAM XML/pagination/conditional-PUT enforcement, Fly Proxy WebSocket idle timeouts, `SIGTERM` draining) remain completely untested against reality.
3. **Untested CLI / binary seams:**
   - Library tests pass while `bin/pdsswarm.rs` and `commands.rs` have broken wiring (`provider set fly` hardcodes `"personal"`, `handle_txt` is dead code, `create --provision` resume prints a bogus recovery phrase, `attach` bypasses `PlcClient`, `passkey enrol` passes an untrusted URL to `open`).
4. **macOS-only / single-device assumptions baked into infrastructure seams:**
   - Ad-hoc code signing (`codesign --sign -`) changes CDHash on every rebuild and breaks macOS Keychain ACLs under `launchd`; SE keys are stored as raw `dataRepresentation` handles readable by any same-UID process; `device_id` defaults to `"mac"`; Linux `ContinuousClock` falls back to `Instant` (pauses during suspend instead of `CLOCK_BOOTTIME`).

---

## 4. Findings Register (Human & Agent Actionable)

### 4.1 Critical (Data/Resource Loss, Vault Stranding, or Fork Risk)

- **`CRIT-1` — Stage-0 rebuild drill failure overwrites SQLite journal and leaks all cloud resources**
  - **Where:** [drill.rs](../../crates/device/src/provision/drill.rs#L82-L89), [drill.rs](../../crates/device/src/provision/drill.rs#L114-L125)
  - **Mechanics:** `build_and_check` clones `r.j` into `r2`, creates the Fly app, Tigris bucket, IAM key, and Machine via `r2`, and only copies `r.j = r2.j` on success (line 124). On any stage-0 error, `run_held` catches `Err`, sets `r.j.stage = CLEANUP`, and saves the stale pre-stage-0 `r.j` (`app: None`, `bucket: None`) over SQLite. `cleanup()` deletes nothing and clears the journal, silently orphaning billed resources.
  - **Fix:** Pass `&mut r` (never clone the journal) or reload `r.j` from SQLite before entering `CLEANUP`. Add a crash/fault test injecting failures at `create_storage`, `scoped_key`, and `push_and_start`.

- **`CRIT-2` — `create --provision` crash after stage 4 generates a bogus second recovery phrase and strands the vault**
  - **Where:** [commands.rs](../../crates/device/src/commands.rs#L342-L358), [commands.rs](../../crates/device/src/commands.rs#L395-L442), [pdsswarm.rs](../../crates/device/src/bin/pdsswarm.rs#L249)
  - **Mechanics:** If `create --provision` fails at stages 5–9 (after stage 4 writes `replica_head`), re-running prompts for passwords again, skips the resume branch because `attached == true`, generates and displays a **second bogus 24-word recovery phrase**, then fails in `identity::create`. If `config.toml` wasn't written yet (stage 5), neither `daemon` nor `provision` can resume.
  - **Fix:** Check for an existing `DeployKind::Provision` journal *before* prompting for passwords or calling `create_did`, and resume directly from the stored journal (writing `config.toml` if missing).

- **`CRIT-3` — Crash between `release_grants`/`lease_tick` and `r.done(5)` in `move_hostname` destroys a live leased runtime and loses commits**
  - **Where:** [move_hostname.rs](../../crates/device/src/provision/move_hostname.rs#L354-L372), [move_hostname.rs](../../crates/device/src/provision/move_hostname.rs#L677-L691)
  - **Mechanics:** Stage 5 releases grants and ticks the lease *before* `r.done(5)?` persists stage 6. If the process crashes after the new runtime is leased and accepts a write, resume re-enters stage 5, calls `serves_head()`, sees `ours != Some(head)`, classifies the live leased runtime as dead, destroys it (`destroy_app`), retires its bucket, and rebuilds from the stale replica (dropping commits, and risking split-brain if `destroy_app` fails).
  - **Fix:** Atomically advance stage 5 → 6 inside `release_grants_with` before calling `lease_tick()` (or check `holder_epoch` / whether the new runtime already holds a lease before classifying head mismatch as dead).

---

### 4.2 High (Security, Lease Safety, DoS, and Core Correctness)

- **`HIGH-1` — `LeaseDriver::monotonic_wait` wipes `highest_epoch`/`max_expires` after restart (split-brain or spurious 24 h lockout); `ensure_own` skips monotonic wait after restart**
  - **Where:** [lease_driver.rs](../../crates/device/src/lease_driver.rs#L305-L355), [lease_driver.rs](../../crates/device/src/lease_driver.rs#L457-L476), [lease_driver.rs](../../crates/device/src/lease_driver.rs#L601-L615), [lease.rs](../../crates/core/src/lease.rs#L350-L370)
  - **Mechanics:**
    1. After a daemon restart (`st.issued == None`), `monotonic_wait()` overwrites `st.issuer` with a fresh `LeaseState::recovered(...)` using current `self.cfg`. This **wipes `highest_epoch`, `floor`, `max_expires`, and `max_skew`**: if the user lowered `cfg.length_micros` (e.g., 24 h → 15 min) and restarted, `recovered_until` shrinks to 15 min while the old runtime still holds a 24 h lease (**repo fork**). Conversely, if the old lease expired days ago, any restart forces a fresh 24 h lockout on the next new holder.
    2. In `ensure_own()` (`#L601-L615`), `if runtime_holds && issued_current` skips `monotonic_wait()` entirely after a daemon restart (`issued_current == false`), letting a forward wall-clock jump accelerate offline takeover.
    3. `epoch_checked` (`#L457-L476`) enters `recovered` without setting `st.mono_floor`.
  - **Fix:** Add `LeaseState::enter_recovery(&mut self, now: u64)` in `core` that preserves `highest_epoch`, `floor`, `list_version`, `max_expires`, and `max_skew` (never shrinking existing bounds). Set `st.mono_floor` on all recovery entries, and persist boot-session/monotonic metadata so long-expired leases do not trigger 24 h lockouts after restart while active leases remain monotonically bounded in both `renew` and `ensure_own`.

- **`HIGH-2` — `transition:generic` OAuth apps bypass `transition:chat.bsky` DM restriction & escalate to arbitrary `uploadBlob` MIME types via `getServiceAuth`**
  - **Where:** [proxy.rs](../../crates/runtime/src/proxy.rs#L64-L72), [proxy.rs](../../crates/runtime/src/proxy.rs#L423-L455), [scopes.rs](../../crates/runtime/src/oauth/scopes.rs#L942-L947), [repo.rs](../../crates/runtime/src/xrpc/repo.rs#L437-L452)
  - **Mechanics:**
    1. Calling `getServiceAuth?aud=did:web:api.bsky.chat` *without `lxm`* passes `wanted = "*"` to `allows_rpc`, where `transition:generic` allows `lxm == "*"` (and `is_privileged_method` is dead code). The PDS mints a 60 s method-less service-auth JWT accepted by the Bluesky Chat service (and `com.atproto.server.createAccount`).
    2. An OAuth app with `rpc:com.atproto.repo.uploadBlob?aud=*` (and no `blob:` scope) can mint a self-targeted service-auth JWT for `aud = this PDS` and present it as `Bearer` to `uploadBlob`, bypassing `assert_blob(&mime)`.
  - **Fix:** Reject method-less `getServiceAuth` (`lxm.is_none()`) for OAuth credentials (or require `transition:chat.bsky` / deny chat & protected audiences); enforce `is_privileged_method` in `get_service_auth` and `proxy::forward`; require `blob:*/*` when `getServiceAuth` targets `state.service_did()` with `uploadBlob`.

- **`HIGH-3` — Unauthenticated OAuth session revocation by `sid`**
  - **Where:** [server.rs](../../crates/runtime/src/oauth/server.rs#L942-L950), [store.rs](../../crates/runtime/src/oauth/store.rs#L344-L354)
  - **Mechanics:** `refresh_grant` calls `store.load_for_refresh(token)` *before* verifying `client_id`, `client_auth`, or DPoP `jkt`. `load_for_refresh` immediately revokes the session on hash mismatch. Anyone who knows `sid` (plaintext in access JWTs and `/account/sessions/{sid}/revoke`) can revoke any victim's session with a dummy loopback `POST /oauth/token` and `ref-{sid}.000...000`.
  - **Fix:** Verify `client_id`, `client_auth`, and `jkt` *before* triggering replay revocation, and only revoke on replay if `token` matches an actual previously-rotated refresh marker.

- **`HIGH-4` — Unauthenticated OOM and S3 amplification DoS on firehose backfill & `getBlob`**
  - **Where:** [firehose.rs](../../crates/runtime/src/firehose.rs#L212-L254), [bucket.rs](../../crates/runtime/src/bucket.rs#L292-L369), [sync.rs](../../crates/runtime/src/xrpc/sync.rs#L64-L91)
  - **Mechanics:** `subscribeRepos?cursor=0` (unauthenticated, no connection cap) lists all `log/*` keys and reads the **entire log history into one `Vec<LogEntry>` in RAM** before sending frame 1 (pinned indefinitely by a slow reader). `getBlob` buffers up to 100 MiB into RAM (`get_bytes`) per request on a 512 MiB VM; `listBlobs?since=` and `getRepo?since=` walk the entire log sequentially from S3.
  - **Fix:** Stream firehose backfill in bounded batches (e.g., 25–50 entries) with max-subscriber cap + per-frame send timeout; implement log retention/pruning; stream `getBlob` directly via `GetResult::into_stream()`; cap `since` log walks with full-export fallback.

- **`HIGH-5` — Crafted MST pointer chain panics runtime/device via `u8` overflow (`overflow-checks = true`) or stack overflow**
  - **Where:** [mst/mod.rs](../../crates/core/src/mst/mod.rs#L552-L562)
  - **Mechanics:** `root_layer()` recurses without depth limit and computes `root_layer(store, child)? + 1` on `u8`. A valid CAR with 256+ chained pointer-only nodes (`{l: child, e: []}`) panics in release builds (`overflow-checks = true`) during `hydrate`, `verify_and_apply`, or `verify_record_proof`.
  - **Fix:** Enforce ATproto's hard max MST height (`128`, since `SHA-256` has 256 bits / 2-bit chunks) and reject deeper chains with `MstError::InvalidNode`.

- **`HIGH-6` — Compromised runtime → local app/file execution via unvalidated `open` URL**
  - **Where:** [pdsswarm.rs](../../crates/device/src/bin/pdsswarm.rs#L637), [ipc.rs](../../crates/device/src/ipc.rs#L176-L180)
  - **Mechanics:** `pdsswarm passkey enrol` passes the runtime-supplied `url` directly to `Command::new("open").arg(url)` without origin/scheme checks or `--`. A compromised runtime can pass `file://`, custom URI schemes, or `open` flags (`-a ...`).
  - **Fix:** Validate `https` (or loopback `http`) and exact host match against the configured runtime hostname, and invoke `/usr/bin/open -- <url>`.

- **`HIGH-7` — Unix IPC lacks `peer_cred` verification and allows trivial bypass of `/dev/tty` confirmation**
  - **Where:** [ipc.rs](../../crates/device/src/ipc.rs#L60-L120), [daemon.rs](../../crates/device/src/daemon.rs#L470-L496), [daemon.rs](../../crates/device/src/daemon.rs#L1188-L1199)
  - **Mechanics:** `identity.confirm`, `identity.tombstone`, `teardown`, and `cleanup` accept confirmation tokens/DIDs/hostnames over the same Unix socket that exposes them via `status`/`needs_confirmation` (and `teardown`/`cleanup` require no Touch ID). `ipc::bind` also has a bind-then-`chmod 0600` umask race and never checks `stream.peer_cred()`.
  - **Fix:** Check `peer_cred().uid == geteuid()`, bind inside an already-verified `0700` dir with `0o077` umask, and require Touch ID (or explicitly document socket == full non-SE authority) for destructive cloud ops.

- **`HIGH-8` — Enclave helper execution trust, same-UID SE handle exposure, Keychain ACLs, and unbounded blocking**
  - **Where:** [pdsswarm.rs](../../crates/device/src/bin/pdsswarm.rs#L71-L84), [enclave.rs](../../crates/device/src/vault/enclave.rs#L41-L60), [keychain.rs](../../crates/device/src/vault/keychain.rs#L25-L45)
  - **Mechanics:** `PDSSWARM_SE_HELPER` is honored in production builds; helper spawns inherit full env (`DYLD_*`) and have no timeout or stdout cap (blocking `LeaseDriver::inner` / `identity_lock` indefinitely on a stuck prompt); `keychain.rs` omits `ThisDeviceOnly` / `kSecAttrSynchronizable = false`; ad-hoc signing ([build-se-helper.sh](../../scripts/build-se-helper.sh#L19-L21)) breaks Keychain ACLs on every rebuild.
  - **Fix:** Gate `PDSSWARM_SE_HELPER` to `cfg(any(test, feature = "testkit"))`; `.env_clear()` + bounded timeout/output on spawn; set `ThisDeviceOnly` + non-synchronizable Keychain attributes; plan signed app bundle to bind SE keys to Keychain Access Groups.

- **`HIGH-9` — Missing multi-process vault lock (`flock`) & `busy_timeout = 0` allows split-brain store mutation**
  - **Where:** [store.rs](../../crates/device/src/store.rs#L499-L502), [pdsswarm.rs](../../crates/device/src/bin/pdsswarm.rs#L228)
  - **Mechanics:** `create`, `recover`, `join`, and `attach` open SQLite directly while the daemon may be running, with no `flock` and `busy_timeout = 0`, risking `SQLITE_BUSY` or silent overwriting of `LeaseState` cached in the daemon.
  - **Fix:** Acquire exclusive `flock` on `{dir}/vault.lock` in `Store::open` and set `PRAGMA busy_timeout = 5000`.

- **`HIGH-10` — Silent permanent blob loss on power loss (`blobs/` dir not fsynced + missing file treated as `Ok(None)`)**
  - **Where:** [store.rs](../../crates/device/src/store.rs#L831-L842), [store.rs](../../crates/device/src/store.rs#L868), [attach.rs](../../crates/device/src/attach.rs#L451)
  - **Mechanics:** `put_blob` renames `blobs/{cid}` without fsyncing `blobs/`, then commits the SQLite row. On power loss, the row can survive without the file; `replica.rs` thinks the blob exists and never re-fetches it, while `attach`/`hydrate` silently skip `Ok(None)`.
  - **Fix:** Fsync `blobs/` before SQLite `INSERT`, and treat missing on-disk files for present SQLite rows as corruption/re-fetch required.

- **`HIGH-11` — `Daemon::rebuild` and `SwitchRuntime::switch` race with active follower; `#identity` PLC check permanently skipped on transient failure**
  - **Where:** [daemon.rs](../../crates/device/src/daemon.rs#L1034), [daemon.rs](../../crates/device/src/daemon.rs#L1305), [replica.rs](../../crates/device/src/replica.rs#L147-L169), [replica.rs](../../crates/device/src/replica.rs#L360-L366)
  - **Mechanics:** `Follow::Paused` is sent without awaiting the old follower task to exit, letting commits apply mid-CAR-export/hydrate; in `Replica::handle`, `Frame::Identity` advances `cursor` before `check_identity()`, so a transient PLC error permanently skips foreign-key detection.
  - **Fix:** Add an explicit pause-ack (`oneshot`) before rebuild/switch; check PLC before advancing cursor (or persist a `pending_identity_check` flag).

- **`HIGH-12` — `failover` permanently strands if new runtime dies in stages 5–7; `pdsswarm attach` bypasses PLC verification; recovery restore check too weak**
  - **Where:** [failover.rs](../../crates/device/src/provision/failover.rs#L171), [failover.rs](../../crates/device/src/provision/failover.rs#L490-L516), [pdsswarm.rs](../../crates/device/src/bin/pdsswarm.rs#L490-L519), [identity.rs](../../crates/device/src/identity.rs#L1619-L1635)
  - **Mechanics:**
    1. `failover` has no self-healing or abort after stage 4 (including the 24 h waiting stage 7); a dead new Machine permanently blocks all operations.
    2. `pdsswarm attach` resolves the DID via raw `reqwest::get("{url}/data")` (follows redirects, allows plain HTTP, no audit-log/genesis verification) instead of `PlcClient::state`.
    3. `watch_recovery` lifts `override_halt` if `rotation_keys.contains(ours)` (even if an attacker stays `rotationKeys[0]`), accepts `pending_repo_key`, and sets `final_seen = true` immediately.
  - **Fix:** Add dead-runtime healing/abort to `failover` stages 5–7; route `attach` through `PlcClient::state`; require `rotation_keys.first() == Some(ours)` and `atproto == current repo key` to lift an override halt.

- **`HIGH-13` — Broken production provisioning wiring: apex domains dead code, `handle_txt` unwired, `provider set fly` hardcodes `"personal"`, Fly token leak in `Registry::upload`**
  - **Where:** [steps.rs](../../crates/device/src/provision/steps.rs#L423-L444), [provision.rs](../../crates/device/src/provision/provision.rs#L282-L308), [pdsswarm.rs](../../crates/device/src/bin/pdsswarm.rs#L274-L281), [image.rs](../../crates/device/src/provision/image.rs#L230-L233), [image.rs](../../crates/device/src/provision/image.rs#L278-L289)
  - **Mechanics:**
    1. `steps.rs:424` compares Cloudflare **Zone ID** (`"zone0"` / 32-hex) to `hostname`, making the apex A/AAAA branch unreachable dead code.
    2. `provision::handle_txt` is never called outside tests, leaving `_atproto.{handle}` unset whenever `handle != hostname`.
    3. `provider set fly` validates against hardcoded `org_slug = "personal"`, rejecting org-scoped deploy tokens.
    4. `Registry::upload` sends `Basic x:<fly_token>` to cross-origin `Location` URLs and sets no HTTP timeouts (`drill.rs:200` also lacks timeouts).
  - **Fix:** Return `(zone_id, zone_name)` from `zone_for`; wire `handle_txt` into `create_provisioned` and `set_handle`; accept `--fly-org` (or validate token without hardcoding `"personal"`); enforce same-origin check before attaching Basic auth in `Registry::upload` and set explicit connect/request timeouts.

- **`HIGH-14` — Legacy `did:plc` `"type": "create"` genesis ops rejected (blocks Goal 6 for 2023-era Bluesky accounts)**
  - **Where:** [plc.rs](../../crates/core/src/plc.rs#L148), [plc.rs](../../crates/core/src/plc.rs#L556-L565)
  - **Mechanics:** `SignedOp::from_json` returns `PlcError::Unsupported("create")`; `parse_audit_log` only skips *nullified* `create` ops. Any existing Bluesky account created before the `plc_operation` format migration cannot be validated or migrated in.
  - **Fix:** Parse and normalize legacy `create` genesis operations per `did-method-plc` spec (mapping `signingKey`, `recoveryKey`, `handle`, `service` into `PlcState` while preserving original CBOR bytes for genesis CID/DID derivation).

---

### 4.3 Medium (Security Hardening, Performance, Operability & Hygiene)

| ID | Area | Location | Summary & Fix |
|---|---|---|---|
| **MED-1** | Runtime Ops | [main.rs](../../crates/runtime/src/main.rs#L78-L83), [firehose.rs](../../crates/runtime/src/firehose.rs#L255-L275) | Ignores `SIGTERM` (Fly's stop signal), hangs shutdown on active WebSockets, and has **zero structured logging/metrics or `/xrpc/_health`**. Catch `SIGTERM`, propagate shutdown to firehose with Close frames, add `tracing` + `/xrpc/_health`. |
| **MED-2** | Runtime DoS | [control.rs](../../crates/runtime/src/control.rs#L444-L476) | `POST /control/v1/hydrate` locks `hydrate_slot` and buffers up to 256 MiB for up to 300 s *before* authenticating the caller. Require `POST /control/v1/devices` first so `device_auth` runs before body read. |
| **MED-3** | Runtime Concurrency | [server.rs](../../crates/runtime/src/xrpc/server.rs#L175-L194), [lib.rs](../../crates/runtime/src/lib.rs#L236-L277) | Non-atomic S3 RMW on `sessions.json`, `account/state.json`, `devices.json`, and 2-step `reset_secrets` race across multi-process bucket shares. Use create-only revocation markers, ETag CAS (`PutMode::Update`), and immutable `secrets/gen/{n}.json`. |
| **MED-4** | Runtime Auth | [auth.rs](../../crates/runtime/src/auth.rs#L108-L146), [oauth/server.rs](../../crates/runtime/src/oauth/server.rs#L999-L1046), [dpop.rs](../../crates/runtime/src/oauth/dpop.rs#L97-L103) | Device token `lxm` omits HTTP method & path params (`GET` token works for `DELETE`/`POST`); `/oauth/revoke` lacks confidential-client auth & DPoP; DPoP `htu` silently strips query/fragment instead of rejecting per RFC 9449 § 4.2. |
| **MED-5** | Runtime Memory/Perf | [writer.rs](../../crates/runtime/src/writer.rs#L658), [writer.rs](../../crates/runtime/src/writer.rs#L689-L741), [proxy.rs](../../crates/runtime/src/proxy.rs#L311-L355), [oauth/client.rs](../../crates/runtime/src/oauth/client.rs#L631-L640) | `MemoryBlockStore` leaks superseded blocks forever; `core.pending` uncapped; `write_head` + `maybe_snapshot` block callers synchronously; `listRecords`/`describeRepo` scan full MST under read lock; `DidServiceResolver` has uncapped response/cache; `Clients.jtis` allows multi-MB `jti` strings; `FailureLimiter` O(N) under flood. |
| **MED-6** | Runtime Blobs | [xrpc/repo.rs](../../crates/runtime/src/xrpc/repo.rs#L416-L464) | `uploadBlob` fails OAuth MIME scope check on uppercase or `; charset=...` parameters, double-buffers 100 MiB (`body.to_vec()`), has no concurrency cap, and `RepoState.blob_refs` never removes deleted refs. |
| **MED-7** | Device Reliability | [replica.rs](../../crates/device/src/replica.rs#L236-L241), [daemon.rs](../../crates/device/src/daemon.rs#L985-L1007), [daemon.rs](../../crates/device/src/daemon.rs#L437) | Firehose WebSocket has no Ping/idle timeout (hangs silently across macOS sleep/wake, reporting `lag = 0`); offline `put` checks `replica_head` instead of `provisional_head` (sidelining updates); reachable `.expect()` panics in `resume_identity`/`identity.confirm` on concurrent journal clear. |
| **MED-8** | Device Security/Hygiene | [ipc.rs](../../crates/device/src/ipc.rs#L112-L116), [tty.rs](../../crates/device/src/tty.rs#L30-L48), [vault.rs](../../crates/device/src/vault.rs#L250), [store.rs](../../crates/device/src/store.rs#L831) | IPC `lines()` allocates unbounded memory before `MAX_LINE` check; `tty.rs` shells out to `stty` via `$PATH` (no `SIGINT` echo restore, unzeroized `BufReader`); `blobs/` files created `0o644` and dirs `0o755`; `oauth reset`/`cleanup` read `stdin` instead of `/dev/tty`. |
| **MED-9** | Device Scalability | [store.rs](../../crates/device/src/store.rs#L54), [replica.rs](../../crates/device/src/replica.rs#L423), [lease_driver.rs](../../crates/device/src/lease_driver.rs#L429) | `try_fetch_blobs` / `fetch_all_blobs` reload all blob CIDs on every page (`O(P × N)`); flat `blobs/` dir; `blocks` table uses `WITHOUT ROWID` with large inline BLOBs (SQLite anti-pattern); `LeaseDriver::tick` holds `inner` lock across 10 s+ network I/O; sync SQLite/fsync runs on Tokio workers. |
| **MED-10** | Provisioning/Ops | [build-runtime-image.sh](../../scripts/build-runtime-image.sh#L18), [daemon.rs](../../crates/device/src/daemon.rs#L583-L595), [tigris.rs](../../crates/device/src/provision/tigris.rs#L321-L334) | Copies macOS `/etc/ssl/cert.pem` into Linux scratch image (non-reproducible, risks baking local proxy CAs, silently goes stale—use `webpki-roots` instead); weekly drill blocks auto-failover and `identity_lock()` for 15+ min; `Tigris::delete_bucket` deletes objects serially one-by-one and `find_key` lacks pagination; no HTTP 429/5xx retry in cloud adapters. |
| **MED-11** | Provisioning Edge Cases | [teardown.rs](../../crates/device/src/provision/teardown.rs#L202-L265), [move_hostname.rs](../../crates/device/src/provision/move_hostname.rs#L510-L520), [failover.rs](../../crates/device/src/provision/failover.rs#L640-L646), [cloudflare.rs](../../crates/device/src/provision/cloudflare.rs#L102-L154) | Post-teardown daemon keeps hammering destroyed Fly app; `teardown` with `app_ours == false` still tries to delete bucket; `move --abort` doesn't track failed dead-app deletions in `unmanaged`; `healthy_again` abort reuses just-deleted app name; Cloudflare `longest_zone` is case-sensitive and `/user/tokens/verify` rejects Account tokens. |
| **MED-12** | Cross-Platform | [clock.rs](../../crates/device/src/clock.rs#L5-L6), [pdsswarm.rs](../../crates/device/src/bin/pdsswarm.rs#L217) | Linux `ContinuousClock` pauses during suspend (`Instant` instead of `CLOCK_BOOTTIME`); `device_id` hardcoded to `"mac"`; Unix-only imports lack `#[cfg(unix)]`. |
| **MED-13** | ATproto Completeness | [xrpc/mod.rs](../../crates/runtime/src/xrpc/mod.rs), [oauth/server.rs](../../crates/runtime/src/oauth/server.rs#L514) | Missing standard PDS endpoints: `com.atproto.sync.getBlocks`, `com.atproto.repo.listMissingBlobs`, `com.atproto.identity.resolveHandle` (unauthenticated), `com.atproto.server.checkAccountStatus`, `/.well-known/atproto-did`. OAuth PAR requires non-empty `state` (may break clients omitting `state`). Confidential client key rotation breaks existing refresh tokens (`OAuthSession.client_auth` pins exact `kid`/`jkt`). |
| **MED-14** | UX / Conflict Recovery | [rebase.rs](../../crates/core/src/rebase.rs#L163-L199) | Rebase preserves conflict losers in SQLite `overwritten`, but zero CLI/daemon/status commands expose or restore them. |

### 4.4 Low (Selected Quick Wins)
- **`LOW-1`:** [config.rs](../../crates/runtime/src/config.rs#L58), [repo_state.rs](../../crates/runtime/src/repo_state.rs#L131), [plc.rs](../../crates/core/src/plc.rs#L765), [tid.rs](../../crates/core/src/tid.rs#L140) — unchecked arithmetic that can panic under release `overflow-checks = true` on extreme/malformed inputs.
- **`LOW-2`:** [lease.rs](../../crates/core/src/lease.rs#L133-L155) — `Lease::verify` accepts inverted leases (`expires <= not_before`) and arbitrary `skew_micros > max_length`.
- **`LOW-3`:** [bucket.rs](../../crates/runtime/src/bucket.rs#L193-L213) — `Bucket::open` passes through all `AWS_*` env vars unchecked; force `aws_conditional_put = etag` explicitly so an env var cannot disable fencing.
- **`LOW-4`:** [writer.rs](../../crates/runtime/src/writer.rs#L285-L288), [push.rs](../../crates/runtime/src/push.rs#L125-L153) — recheck `rev.micros() < end` after `tids.next_after`; commit `*live = next` in `push.rs` only after all validation passes.
- **`LOW-5`:** [dagcbor.rs](../../crates/core/src/dagcbor.rs#L68-L96), [car.rs](../../crates/core/src/car.rs#L42-L51) — reject reserved `$link`/`$bytes` objects with extra keys or non-string values; reject overlong CAR varints.
- **`LOW-6`:** [control.rs](../../crates/runtime/src/control.rs#L369-L388) — separate unauthenticated and authenticated device rate limits on `refresh-identity` so outsiders cannot starve device refreshes.

---

## 5. Clear Roadmap for Next Steps

The recommended order **retires real-world and correctness risks before layering new features** (second device, PQ, watchtower, GUI app). Do not start Phase D (multi-device + PQ) until Phases A and B are green.

### Phase A — Pre-Live Stabilization & Security Fixes (1–2 weeks)
Fix every defect that can leak resources, fork a repo, bypass OAuth scopes, or break first-contact CLI usage:
1. **Provisioning & CLI crash safety:** `CRIT-1` (`drill.rs` journal), `CRIT-2` (`create --provision` resume), `CRIT-3` (`move_hostname` stage 5 atomicity), `HIGH-12` (`failover` stage 5–7 healing + `attach` via `PlcClient`), `HIGH-13` (apex zone name, wire `handle_txt`, Fly org token flag, `Registry::upload` same-origin + timeouts).
2. **Lease & core safety:** `HIGH-1` (`LeaseState::enter_recovery` + symmetric monotonic waits), `HIGH-5` (MST max depth 128), `HIGH-9` (`flock` + `busy_timeout`), `HIGH-10` (`blobs/` dir fsync + missing-file detection), `HIGH-11` (follower pause-ack + `#identity` PLC retry).
3. **Security boundaries:** `HIGH-2` (`getServiceAuth` scope/chat/blob enforcement), `HIGH-3` (OAuth refresh auth before revocation), `HIGH-6` (`open` URL origin validation), `HIGH-7` (`peer_cred` + umask), `HIGH-8` (gate `PDSSWARM_SE_HELPER`, `.env_clear()`, timeout, Keychain `ThisDeviceOnly`), `MED-4` (device token method+path binding, DPoP `htu` query/fragment rejection, `/oauth/revoke` auth).
4. **Runtime operability baseline:** `HIGH-4` (streaming `getBlob`, batched firehose backfill + subscriber cap), `MED-1` (`SIGTERM` handling, WS Close on shutdown, `tracing` structured logs, `/xrpc/_health`), `MED-2` (authenticate `hydrate` before reading 256 MiB body).
5. **Heavy verification on a large build host:** Run full `tranche-guard.sh` and `cargo mutants --in-diff` on a large build host for all touched fork/access-critical files.

### Phase B — Live Cloud Reality Check (3–5 days, Ian-driven)
Execute [live-check-4b.md](../runbooks/live-check-4b.md) against real Fly.io, Tigris, and Cloudflare (fixing the runbook to call `scripts/build-runtime-image.sh` first, and expanding `live_scoped_key` to test `If-None-Match: *` and `DeleteBucket` denial):
- Confirm or fix: Fly `machine_health` (`checks[].status` vs top-level `config.checks`), synchronous `image_ref.digest`, error code JSON format, cert `dns_requirements` after issuance, Fly Proxy WebSocket persistence with 30 s pings, Tigris IAM XML + pagination, and scratch-image outbound TLS + `fdaa::3` DNS.
- Replace macOS `/etc/ssl/cert.pem` bundling with Rust-embedded `webpki-roots` (`MED-10`) so runtime images are deterministic and platform-independent.
- Add retry/backoff on 429/5xx in cloud adapters and batched `DeleteObjects` in `Tigris::delete_bucket` (`MED-10`).

### Phase C — Structural Refactoring, Formal Verification & Protocol Polish (2–4 weeks; heavy lifting on a large build host)
1. **Replace implicit state machines with typed enums:**
   - Replace `u8` stage integers + untyped JSON bags in `DeployJournal` and `IdentityJournal` with explicit per-operation Rust `enum` state machines and versioned SQLite schema (`PRAGMA user_version`).
   - Extract `lease_driver`'s decision logic into a pure `decide()` function; break bidirectional coupling between `lease_driver`, `identity`, `provision`, and `daemon`.
2. **Execute Verification Phase 0 & Phase 1 on a large build host:**
   - Finish `verify/phase0` (property tests for `LeaseState` + exhaustive crash-point sweeps across all journalled operations).
   - Build Phase 1 Quint model + Apalache safety checks and trace replay against `LeaseState` and `decide()` *before* adding multi-device complexity.
3. **Runtime & Protocol Polish:**
   - Implement missing standard PDS endpoints (`getBlocks`, `listMissingBlobs`, unauthenticated `resolveHandle`, `checkAccountStatus`, `/.well-known/atproto-did`), fix confidential OAuth key rotation (`MED-13`), support legacy PLC `create` genesis ops (`HIGH-14`), and add firehose log retention + `MemoryBlockStore` block GC + background `write_head`/snapshots (`MED-5`).
   - Fix device scalability (`MED-9`: fix `O(P×N)` blob loop, shard `blobs/`, drop `WITHOUT ROWID` on `blocks`, `spawn_blocking` for disk/SQLite I/O) and expose `overwritten` conflicts (`MED-14`).

### Phase D — Multi-Device, Post-Quantum & Watchtower (follows existing spec roadmap)
1. **Hybrid PQ + Second Device:**
   - Evolve `Signer`, `PublicKey`, `Lease`, `Release`, and `DeviceList` (`v3`) for algorithm agility and hybrid ECDSA + ML-DSA-65 signatures; X25519 + ML-KEM-768 for device-to-device repo-key sync; pin hybrid TLS (`X25519MLKEM768`) with a live/loopback rustls test; replace hardcoded `"mac"` `device_id` with random per-device IDs; synchronize per-hostname `seq_marks` across devices.
   - Then run **Verification Phase 2 (Verus)** on the stabilized `lease_kernel` on a large build host.
2. **Watchtower:**
   - Continuous PLC audit-log polling + auto-alerting + 72 h counter-sign workflow + relay `getHostStatus` monitoring, fixing `HIGH-12` (override restore predicate) and HTTP `Date` clock-skew cross-checks.

### Phase E — Consumer Adoption & Goal 8 (Signed App + Zero-Console Onboarding)
1. **Signed macOS Menu-Bar App first:**
   - Developer ID signing fixes ad-hoc Keychain breakage (`MED-10`) and migrates SE keys from raw file handles to app-bound Data Protection Keychain keys (`HIGH-8`).
   - Bundle pre-built, signed `pdsswarm-runtime` OCI images inside the app bundle (eliminating Rust/zig/musl toolchains for end users).
   - Surface alerts (recovery overrides, failed drills, auto-failover, unmanaged resources, overwritten conflicts) via native macOS notifications.
2. **Collapse the 3-provider onboarding wall:**
   - Implement the `deSEC` (`dedyn.io`) DNS adapter for zero-domain onboarding, and add OAuth/guided provider flows (or a single-provider / brokered cloud option) so non-technical users never paste API tokens or touch DNS panels.
3. **Migration In (Goal 6)** & **Mobile (iOS/Android):**
   - Implement migration wizard (unlocked by `HIGH-14` legacy `create` support).
   - Expose `crates/device` via UniFFI / Swift & Kotlin bindings using native Keychain/CryptoKit (`SecKey`) and Android Keystore/StrongBox + `CLOCK_BOOTTIME` (`MED-12`).

---

## 6. Agent-Consumable Backlog Matrix (Ready for "The Mill")

| ID | Phase | Crate(s) | Primary Files | Needs Ian Decision? | Failing-First Test / Verification Gate |
|---|---|---|---|---|---|
| `CRIT-1` | A | `device` | `provision/drill.rs` | No | Inject failure at `create_storage`/`scoped_key`/`push_and_start`; assert cleanup deletes created app/bucket/key. |
| `CRIT-2` | A | `device` | `commands.rs`, `bin/pdsswarm.rs` | No | Crash `create_provisioned` at stage 5/6; assert re-run resumes without regenerating phrase or failing `identity::create`. |
| `CRIT-3` | A | `device` | `provision/move_hostname.rs` | No | Crash after `lease_tick` before `r.done(5)` with 1 new commit on runtime; assert resume does NOT destroy live runtime. |
| `HIGH-1` | A | `core`, `device` | `core/src/lease.rs`, `device/src/lease_driver.rs` | No (enforces existing spec) | Test restart after 24 h grant + config drop to 15 m (must NOT fork); test restart + wall jump in `ensure_own`; mutants on a large build host. |
| `HIGH-2` | A | `runtime` | `proxy.rs`, `oauth/scopes.rs`, `xrpc/repo.rs` | **Confirm** (method-less `getServiceAuth` ban for OAuth) | Test `transition:generic` + `getServiceAuth(aud=chat, lxm=None)` returns 403; test `rpc` without `blob` cannot self-uploadBlob. |
| `HIGH-3` | A | `runtime` | `oauth/server.rs`, `oauth/store.rs` | No | Test loopback client sending `ref-{victim_sid}.000...` does NOT revoke victim's session. |
| `HIGH-4` | A | `runtime` | `firehose.rs`, `bucket.rs`, `xrpc/sync.rs` | No | Test batched backfill, subscriber cap, slow-reader timeout, streaming `getBlob`. |
| `HIGH-5` | A | `core` | `mst/mod.rs` | No | Test 256-deep pointer-only MST CAR returns `Err(InvalidNode)` instead of panicking. |
| `HIGH-6` | A | `device` | `bin/pdsswarm.rs`, `ipc.rs` | No | Unit test rejecting `file://`, `-a`, and foreign hosts in passkey enrolment URL. |
| `HIGH-7` | A | `device` | `ipc.rs`, `daemon.rs` | **Confirm** (Touch ID on `teardown`/`cleanup`?) | Test `peer_cred` check and `0600` creation without umask window. |
| `HIGH-8` | A | `device` | `bin/pdsswarm.rs`, `vault/enclave.rs`, `vault/keychain.rs` | No | Test helper timeout, stdout cap, `.env_clear()`, and `PDSSWARM_SE_HELPER` disabled in non-test builds. |
| `HIGH-9` | A | `device` | `store.rs` | No | Test second `Store::open` on same dir fails fast via `flock`. |
| `HIGH-10` | A | `device` | `store.rs`, `replica.rs`, `attach.rs` | No | Delete blob file while SQLite row exists; assert sweep re-fetches and hydrate errors instead of skipping. |
| `HIGH-11` | A | `device` | `daemon.rs`, `replica.rs` | No | Test rebuild waits for follower exit; test transient PLC error on `#identity` retries check. |
| `HIGH-12` | A | `device` | `provision/failover.rs`, `bin/pdsswarm.rs`, `identity.rs` | **Confirm** (`failover` stage 5–7 heal/abort UX) | Test dead Machine at failover stage 7 heals; test `attach` rejects forged `/data`; test attacker at `rotationKeys[0]` cannot lift override halt. |
| `HIGH-13` | A | `device` | `provision/{steps,provision,image}.rs`, `bin/pdsswarm.rs` | No | Test apex provisioning creates A/AAAA; test `create_provisioned` sets `_atproto` TXT; test cross-origin `Location` strips auth. |
| `HIGH-14` | C | `core` | `plc.rs` | No | Add real legacy `create` genesis fixture (e.g., 2023 `did:plc`); assert `parse_audit_log` + `validate_log` pass. |
| `MED-1` | A | `runtime` | `main.rs`, `firehose.rs` | No | Test `SIGTERM` closes active firehose WS and exits cleanly; test `/xrpc/_health`. |
| `MED-2` | A | `runtime` | `control.rs` | **Confirm** (require `POST /devices` before `hydrate`?) | Test unauthenticated `POST /control/v1/hydrate` rejects before reading body. |
| `MED-10` | B | `device`, `scripts` | `provision/image.rs`, `scripts/build-runtime-image.sh` | **Confirm** (switch to `webpki-roots`) | Execute `live-check-4b.md` end-to-end and record all answers in ledger. |

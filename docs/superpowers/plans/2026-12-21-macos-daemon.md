# macOS Device Daemon Implementation Plan (plan 3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A macOS CLI and daemon that hold the account's keys, keep a full verified replica of the repo, blobs and account state that is never rolled back, renew the runtime's lease unattended, write through the runtime when online and on their own when cut off, and rebuild a working PDS on the same DID from the device alone.

**Architecture:** A new crate, `crates/device`, holds everything that must compile for a device: the vault, the replica store, the runtime client, the replica follower, the lease driver, and the attach/rebuild flows. It depends on `pdsswarm-core` and never on `pdsswarm-runtime` (dev-dependency only, through the runtime's `testkit` feature). Core gains the lease key and takes over the wire encoding and frame decoding the device and runtime share. The runtime gains a bucket-bound lease holder and a control write endpoint. A `pdsswarm` binary runs a launchd user-agent daemon that owns the state, and CLI subcommands that talk to it over a unix socket. Secure Enclave keys come from a small Swift helper (CryptoKit) the Rust side runs as a subprocess.

**Tech Stack:** Rust, tokio, reqwest, tokio-tungstenite, rusqlite (bundled), hpke 0.15.3, security-framework (keychain), Swift 5 / CryptoKit.

**Spec:** `docs/superpowers/specs/2026-12-12-sovereign-pds-design.md`. Read § Keys (incl. "Lease key" and its sub-points), § The lease protocol (incl. the two 2026-12-21 points on device writes and the bucket holder), § Replica and sync (incl. "never rolled back"), § Creating a new account, § OAuth sign-in and permissions, § First platform, § Scope of the device in project 1. The design review is at `.superpowers/sdd/2026-12-21-macos-daemon/design-review.md` (git-ignored; finding ids B1–B4, S1–S8, N1–N10 are cited below).

**Roadmap:** 3 (this plan) → 4 (provisioning and failover, including DID creation with a recovery key) → 5 (migration) → 6 (watchtower).

## Global Constraints

- The device crate builds and its tests pass on any host: macOS-only code (keychain, Secure Enclave, continuous clock) sits behind `#[cfg(target_os = "macos")]` and behind traits with software test doubles.
- No test touches real network state. Runtimes run in-process through `pdsswarm-runtime`'s `testkit` feature; the DID is seeded into `MockPlc` (no PLC operation is built or submitted in this plan); relays are not contacted. A manual test that needs Touch ID is `#[ignore]` and documented.
- Exact pins (`=x.y.z`) for anything that touches keys: `hpke`, `security-framework`, `rusqlite`.
- "Primary" is always derived: the device whose rotation key is `rotationKeys[0]`.
- Fork-critical code (mutants, no unexplained survivor): core `lease.rs`, `devices.rs`; runtime `writer.rs`, `control.rs`, `push.rs`, `auth.rs`, `keyslot.rs`, `holder.rs`; device `lease_driver.rs`, `replica.rs`, `store.rs`. `crates/runtime/src/testkit.rs` is excluded from mutants.
- Signing hardening on every signer, the Secure Enclave included: verify every signature before emitting it; low-S compact (`core::crypto::normalize_der` for CryptoKit's DER).
- The device's copy is never rolled back: only a verified firehose commit that extends the replica head moves it (spec § Replica and sync, decided 2026-12-21).
- Times are unix microseconds unless a name says otherwise.
- Done means: tests pass, `scripts/tranche-guard.sh main HEAD` passes, mutants clean on the files above.

## Decisions this plan carries out (Ian, 2026-12-21)

- The lease key signs leases; the device list names it; a list that changes it voids the current lease everywhere; every party caps a lease at its configured length plus skew.
- The lease holder is the runtime's bucket (holder id created once in the bucket), so a restarted runtime is re-leased at once.
- Online device writes go through the runtime's control channel; the device signs only when cut off, after expiry plus skew.
- The device never rolls back its copy: older or diverging runtime state halts the follower and alerts.
- DID creation moves to plan 4. Plan 3 attaches to an existing DID.
- Enclave keys are CryptoKit handle files; the exposure is documented (spec § Keys).

## Calls made in this plan

Builder choices, recorded so a reviewer can challenge them.

- **Secure Enclave helper:** `pdsswarm-se`, built with `swiftc` from `apps/macos/se-helper/main.swift` by `scripts/build-se-helper.sh`. One JSON request per run on stdin/stdout: `create {presence: bool}` → `{handle, public}` (base64 CryptoKit `dataRepresentation`, base64 SEC1 compressed); `sign {handle, message, reason}` → `{der}`. `reason` is shown in the Touch ID prompt ("pdsswarm: sign device list for {did}").
  - Rotation key: `.privateKeyUsage | .userPresence` (Touch ID or the login password; never `.biometryCurrentSet`, so re-enrolling a fingerprint cannot lose DID control).
  - Lease key: `.privateKeyUsage` only, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, so a locked but logged-in Mac renews.
  - The Rust side calls the helper on a blocking thread (`spawn_blocking`), never on the async runtime (N8).
- **Software keys** (repo key K-256, control key P-256) live in the login keychain, generic-password items, service `pdsswarm`, account `{vault_id}/repo-key` and `{vault_id}/control-key`, where `vault_id` is a random id made at `keys create`. The daemon reads them once at start (N1); an unsigned build that changed since the item was created raises one keychain prompt then.
- **Paths:** state in `~/Library/Application Support/pdsswarm/{vault_id}/` (`state.sqlite`, `blobs/{cid}`, `se/{rotation,lease}.handle`), excluded from Time Machine with `tmutil addexclusion`. Socket at `~/.pdsswarm/{vault_id-prefix-8}.sock`, mode 0600 (N2: `sun_path` is 103 bytes).
- **Storage:** SQLite, WAL, `synchronous=FULL`. Explicit transactions (`Store::transaction(|tx| ..)`, where `tx: impl BlockStore`), so a commit's blocks, the replica head, the cursor and any lease-state change land together.
- **One device.** Secondary devices, lease-only signers and device-to-device key sync are a later plan.
- **Lease length:** 24 h by default; `always_on = true` in `config.toml` uses `LeaseConfig::with_renewer` (15 min). Renewal when less than half remains; tick every 30 s. A laptop that sleeps must not use `always_on`.
- **Device clock:** on macOS a `ContinuousClock` whose monotonic source is `mach_continuous_time` (counts through sleep), so holder deadlines mean what `lease.rs` says (S8).
- **Blobs:** for each new commit, `listBlobs?since={previous rev}`; plus a full sweep every 6 h. The MIME type is stored with each blob (S6).
- **Account state** is pulled every 15 min, after `#account`/`#identity`, and after each CLI action that changes it (`passkey enrol` completion, `passkey remove`, `oauth reset`). A passkey enrolled from a browser outside the CLI is mirrored within 15 min; until then a rebuild would not restore it (S8).
- **No log GC** on the runtime in this plan, so the firehose never sends `OutdatedCursor` in normal use.

## Review Focus

1. **A lease from anything but the current list's lease key, or longer than the cap.** Rotation key, an older list's key, a list from a non-primary, a lease voided by a new list, a 30-day lease: rejected by runtime grant, runtime push and device accept. → Task 1.
2. **A crash between parts of one change.** Fault-injected store: after any fault point in `apply_commit`, `set_provisional` or a lease-state write, reopening gives a consistent head, cursor, blocks and lease state. → Task 4.
3. **Signing too early when cut off.** No device signature before `expires + skew`, a wall clock stepped forward does not shorten the wait, and a daemon restart while holding re-accepts before it signs again. → Task 7.
4. **A runtime that lies or is behind.** Bad signature, wrong prev, non-increasing rev, a `#sync` to an older head, `FutureCursor`: the follower halts and alerts and never moves the head or the cursor. → Task 6.
5. **Rebuild from the device alone with the old runtime gone.** Same DID: repo, blobs (with MIME types), password, preferences and passkeys come back; OAuth sessions do not; the first firehose seq is above the last one the device saw. → Task 8.

---

### Task 1: The lease key, voiding and the cap (core and runtime)

**Files:**
- Modify: `crates/core/src/devices.rs`, `crates/core/src/lease.rs`, `crates/runtime/src/lib.rs` (`LeaseState` construction, `load_devices`, `adopt_did_data`), `crates/runtime/src/control.rs` (devices, hydrate, grant), `crates/runtime/src/push.rs`, `crates/runtime/tests/support/mod.rs` (`Keys`, `TestDevice`)
- Test: `crates/core/tests/lease.rs`, `crates/core/tests/devices.rs`, `crates/runtime/tests/control.rs`, `crates/runtime/tests/push.rs`

**Interfaces:**
- `DeviceListBody` gains `#[serde(rename = "leaseKey")] lease_key: String` (did:key, P-256, not equal to the repo key). The type tag becomes `pdsswarm.device-list.v2`; v1 is rejected (nothing is deployed).
- `Lease::verify(&self, lease_key: &str, max_length: u64, now: u64) -> Result<(), LeaseError>`: type tag, `issuer == lease_key` (`NotLeaseKey`), signature, epoch not in the future, and `expires − not_before <= max_length` (`TooLong`).
- `LeaseState` gains `lease_key: Option<String>`, `list_version: u64` (the highest list version ever accepted; never reset) and `fn set_device_list(&mut self, list: &DeviceList, now: u64) -> Result<(), LeaseError>`: verifies the list against `rotation_keys` and `now`, its DID, `version > list_version`, a P-256 `lease_key` that is not the repo key. If the lease key changes and a current lease exists, the current lease is **voided**: holder side, the deadline is dropped (`may_sign` false) and `current` is cleared; issuer side, `current` counts as ended (no wait for its expiry), and epochs carry on.
- `issue` requires the signer to be the stored lease key (`NotLeaseKey`; `NoDeviceList` when none). `accept` verifies with `lease_key` and `max_length = cfg.length_micros + skew`.
- `set_rotation_keys` clears `lease_key` (not `list_version`) when `rotation_keys[0]` changes.
- Runtime: `set_device_list` runs on `POST /control/v1/devices`, on `POST /control/v1/hydrate` when its body's list is registered, and at boot from `account/devices.json`. Grant or push with no lease key: `409 NoDeviceList`. `push` verifies the device lease every time; the "same as recorded" shortcut (`push.rs:139-143`) is removed.

- [ ] **Step 1: Failing tests**
  - core: `lease_signed_by_rotation_key_rejected`, `lease_from_superseded_list_rejected`, `list_from_non_primary_rejected`, `older_list_version_rejected` (including after the primary changes and changes back), `list_with_repo_key_as_lease_key_rejected`, `primary_change_clears_lease_key`, `new_lease_key_voids_current_lease_holder_side` (`may_sign` false at once), `new_lease_key_voids_current_lease_issuer_side` (a new holder can be leased at once), `lease_longer_than_cap_rejected`.
  - runtime *(Review Focus 1)*: `grant_before_device_list_is_409`, `grant_signed_by_rotation_key_rejected`, `grant_from_superseded_list_rejected`, `push_signed_by_rotation_key_rejected`, `push_with_lease_from_old_list_rejected` (lease recorded before the list changed), `hydrate_installs_lease_key`, `lease_key_survives_runtime_restart`, `new_device_list_stops_runtime_signing`.
- [ ] **Step 2:** `cargo test -p pdsswarm-core --test lease --test devices` and `-p pdsswarm-runtime --test control --test push`: the new tests fail.
- [ ] **Step 3: Implement.** Test support's `Keys` gains a P-256 lease key; `TestDevice` registers a v2 list before granting and signs leases with the lease key. Existing runtime tests keep their intent.
- [ ] **Step 4:** Full `cargo test` green; mutants clean on `core/src/{lease,devices}.rs` and `runtime/src/{control,push}.rs`.
- [ ] **Step 5: Commit** `feat(core): the lease key signs leases; lists void and cap them`.

### Task 2: Shared wire types in core

**Files:**
- Create: `crates/core/src/wire.rs` (moved from `crates/runtime/src/wire.rs`), `crates/core/src/frame.rs` (from `decode_frame` and the frame types in `crates/runtime/src/firehose.rs`)
- Modify: `crates/core/src/repo.rs`, `crates/core/src/rebase.rs` (serde), the runtime's imports
- Test: `crates/core/tests/wire.rs`

**Interfaces:**
- `core::wire` carries what `runtime::wire` does today (DAG-JSON for leases, releases, device lists, commit events); the runtime re-exports it. `core::frame::{decode_frame, Frame, FrameHeader}` with the runtime's current behaviour.
- `WriteOp`, `ProvisionalCommit`, `OverwrittenRecord` and `Side` derive `Serialize, Deserialize` (record values as DAG-CBOR bytes, CIDs as strings).

- [ ] **Step 1:** Tests: `wire_roundtrip_matches_runtime_encoding` (golden JSON from the current runtime for a lease, a release, a v2 list, a commit event), `frame_decode_commit_and_error`, `write_op_serde_roundtrip`.
- [ ] **Step 2–4:** Fail, move, pass; the runtime's whole suite stays green.
- [ ] **Step 5: Commit** `refactor(core): wire encoding and frame decoding move to core`.

### Task 3: The bucket holder and the control write (runtime)

**Files:**
- Create: `crates/runtime/src/holder.rs`, `crates/runtime/tests/holder.rs`
- Modify: `crates/runtime/src/lib.rs`, `crates/runtime/src/control.rs`

**Interfaces:**
- `holder.rs`: `async fn holder_id(bucket: &Bucket) -> Result<String, BucketError>`: read `account/holder-id`; if absent, create it create-only with a random id (`rt-{26 base32 chars}`); on `Exists`, read the winner's. Boot uses it as the lease holder. `instance_id` stays per process and keeps its role in the HPKE info and `identity`.
- `GET /control/v1/identity` adds `holder_id`. A grant's `lease.body.holder` must equal `holder_id` (was `instance_id`). A grant to a process with an empty key slot still needs a sealed key.
- `POST /control/v1/write` (device token, `lxm` = path), body `{writes: [WriteOp as in applyWrites], swapCommit?: cid}` → `{commit: {cid, rev}, results}`: the same writer path as `applyWrites`, signed under the runtime's lease; `RepoReadOnly` when it cannot sign. It is the device's online write path (spec, decided 2026-12-21).

- [ ] **Step 1:** Tests: `holder_id_created_once` (two concurrent boots on one bucket get the same id), `restarted_runtime_is_renewed_at_once` (grant, drop the process, boot a new one on the bucket, grant a renewal with a sealed key at the same `now`: accepted), `new_bucket_is_a_new_holder` (a grant to it before expiry + skew is refused by the device's issuer state), `two_processes_one_bucket_never_fork` (both hold the key and the lease and commit concurrently; the log stays linear and one is fenced), `control_write_commits_and_emits`, `control_write_read_only_without_lease`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants clean on `holder.rs`, `writer.rs`, `control.rs`, `keyslot.rs`.
- [ ] **Step 5: Commit** `feat(runtime): the bucket is the lease holder; control write`.

### Task 4: Vault and replica store (device)

**Files:**
- Create: `crates/device/Cargo.toml`, `crates/device/src/{lib,vault,store,clock}.rs`, `crates/device/src/vault/{keychain,enclave}.rs`, `apps/macos/se-helper/main.swift`, `scripts/build-se-helper.sh`, `crates/device/tests/{vault,store}.rs`
- Modify: workspace `Cargo.toml`

**Interfaces:**
- Vault:
  - `trait SecretStore: Send + Sync { get(&self, account) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError>; put(&self, account, secret); delete(&self, account) }` with `MemorySecretStore` and `KeychainSecretStore` (macOS).
  - `trait HardwareKeys: Send + Sync { create(&self, presence: bool) -> Result<(Vec<u8>, PublicKey), VaultError>; signer(&self, handle: Vec<u8>, public: PublicKey, reason: String) -> Box<dyn Signer> }` with `SoftHardwareKeys` (tests) and `EnclaveKeys { helper: PathBuf }` (macOS). The enclave signer normalizes DER with `normalize_der(P256, ..)` and verifies before returning; a failed verification is an error, never a second prompt (N8).
  - `Vault::create(dir, secrets, hw) -> Vault` (rotation key with presence, lease key without, K-256 repo key, P-256 control key, random `vault_id`); `Vault::open(dir, secrets, hw)`; `public_keys() -> VaultKeys { rotation, lease, repo, control }` (did:keys); `rotation_signer(reason)`, `lease_signer()`, `repo_signer()`, `control_signer()`, `repo_key_bytes() -> Zeroizing<[u8; 32]>` (only for the HPKE grant).
- Clock: `ContinuousClock` (macOS: wall = `SystemTime`, monotonic = `mach_continuous_time` in µs); `FakeClock` from core in tests.
- Store (`rusqlite`, WAL, `synchronous=FULL`):
  - `fn transaction<R>(&mut self, f: impl FnOnce(&mut Tx) -> Result<R, StoreError>) -> Result<R, StoreError>`; `Tx: BlockStore` plus the setters below. Nothing is visible until `f` returns `Ok`.
  - Replica: `replica_head() -> Option<(Cid, Tid)>`, `cursor() -> Option<u64>`; `Tx::set_replica_head(cid, rev)`, `Tx::set_cursor(seq)`.
  - Provisional: `provisional_head()`, `provisional() -> (Vec<ProvisionalCommit>, BTreeMap<Cid, usize>)`; `Tx::set_provisional(head, commits, pushed)`, `Tx::clear_provisional()`.
  - Queue: `queued() -> Vec<(WriteOp, u64)>`; `Tx::queue(op, time)`, `Tx::take_queued()`.
  - Lease: `issuer_state()`, `holder_state() -> Option<LeaseState>`; `Tx::set_issuer_state`, `Tx::set_holder_state` (two states: issuing and holding are separate roles, `lease.rs:28-30`; B2).
  - `overwritten()`, `Tx::add_overwritten`; `account_state()`, `Tx::set_account_state(&Value)`; `halt() -> Option<String>`, `Tx::set_halt(reason)`, `Tx::clear_halt()`.
  - Blobs: `put_blob(cid, mime, bytes)` (hash check, temp file then rename, MIME in SQLite), `blob(cid) -> Option<(String, Vec<u8>)>`, `blob_cids()`.
  - Blocks are never deleted.
  - Test hook `Store::fail_after(n)` under `#[cfg(any(test, feature = "testkit"))]`.

- [ ] **Step 1: Failing tests**
  - vault: `vault_create_then_open_same_keys`, `repo_key_never_written_to_state_dir` (scan every file for the 32 secret bytes), `enclave_signer_normalizes_and_verifies` (a fake helper returning high-S DER), `enclave_signer_rejects_bad_signature` (helper signs another message: error, helper called once), `#[ignore] real_secure_enclave_roundtrip` (macOS, Touch ID; also checks that a second, different binary can sign with a copied lease handle, measuring the documented exposure).
  - store *(Review Focus 2)*: `transaction_is_atomic_under_fault` for every fault point in a commit-shaped transaction (blocks + head + cursor), a `set_provisional` transaction, and a lease-state transaction; `blob_hash_mismatch_rejected`; `blob_write_is_atomic`; `blob_mime_roundtrip`; `two_lease_states_survive_reopen`; `queue_keeps_order`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants clean on `store.rs`.
- [ ] **Step 5: Commit** `feat(device): vault and sqlite replica store`.

### Task 5: Runtime client and testkit

**Files:**
- Create: `crates/device/src/client.rs`, `crates/device/tests/client.rs`, `crates/runtime/src/testkit.rs`
- Modify: `crates/runtime/Cargo.toml` (feature `testkit`; the runtime's own tests enable it through a self dev-dependency), `crates/runtime/src/lib.rs`, `crates/runtime/tests/support/mod.rs` (moved pieces re-exported)

**Interfaces:**
- `testkit` (N6): `MockPlc` (serves `GET /{did}/data`; `set(DidData)`), `TestRuntime { url, hostname, clock, bucket, .. }`, `spawn(did_data, clock, bucket) -> TestRuntime`, `respawn(&TestRuntime) -> TestRuntime` (new process, same bucket), `cut(&TestRuntime)` / `heal` (a proxy in front of the runtime that drops connections), `delete_log_before(&Bucket, seq)`.
- `RuntimeClient { base: Url, hostname: String, did, device_id, control: Arc<dyn Signer>, clock, http }`:
  - Device token: ES256, claims `iss` = device id, `aud` = `https://{hostname}`, `lxm` per endpoint (path, except `PUT /control/v1/blob/{cid}` → `/control/v1/blob` and `DELETE /control/v1/passkeys/{id}` → `/control/v1/passkeys`), `iat` = now, `exp` = now + 30 s, random `jti` (S7). Unauthenticated: `identity`, `grant`, `devices`, `refresh-identity` (the last answers 429 within 10 s; the client retries once after the `Retry-After` or 10 s).
  - Control: `identity() -> Identity { instance_id, holder_id, hpke_pub, did, needs_lease, holder_epoch }`, `grant(&Lease, Option<SealedKey>)`, `release() -> (Release, Head)`, `refresh_identity()`, `put_devices(&DeviceList)`, `account_state()`, `put_account_state(&Value)`, `activate()`, `put_blob(cid, mime, bytes)`, `hydrate(&DeviceList, car, seq_floor)` (car standard base64 in JSON), `push(&Lease, &[CommitEvent]) -> (Head, u64)`, `write(&[WriteOp], swap: Option<Cid>) -> Head`, `passkey_enrol(name) -> Url`, `passkeys() -> Value`, `delete_passkey(id, revoke_sessions)`, `oauth_reset()`.
  - Sync: `get_repo(since: Option<&Tid>) -> Vec<u8>`, `get_latest_commit() -> (Cid, Tid)`, `list_blobs(since, cursor) -> (Vec<Cid>, Option<String>)`, `get_blob(cid) -> (String /*mime*/, Vec<u8>)`, `subscribe(cursor) -> impl Stream<Item = Result<Frame, ClientError>>` (core `frame`).
  - `seal_key(&Identity, epoch, &[u8; 32]) -> SealedKey`: HPKE X25519 / HKDF-SHA256 / ChaCha20Poly1305, info `"pdsswarm.key-grant.v1" ‖ instance_id ‖ epoch as u64 big-endian` (N7).

- [ ] **Step 1:** Tests: `client_grant_with_sealed_key_enables_signing`, `client_tokens_accepted_with_runtime_clock_25s_behind` (S7), `client_mints_fresh_jti_each_call`, `client_blob_and_passkey_lxm`, `client_push_roundtrip`, `client_write_roundtrip`, `client_subscribe_sees_commit`, `client_list_blobs_pages`.
- [ ] **Step 2–4:** Fail, implement, pass.
- [ ] **Step 5: Commit** `feat(device): runtime client; runtime testkit feature`.

### Task 6: The replica follower

**Files:**
- Create: `crates/device/src/replica.rs`, `crates/device/tests/replica.rs`

**Interfaces:**
- `struct Replica { store: Arc<Mutex<Store>>, client, atproto_key: PublicKey, clock }`. Only the follower moves the replica head and the cursor (B3).
- `async fn run(&self, shutdown)`: subscribe from `cursor()`.
  - `#commit`: `verify_and_apply` against the replica head inside one store transaction that also sets head and cursor. If the commit's CID is the next pushed provisional commit, it is adopted the same way and dropped from `provisional` (the device's own commits come back once; B3.3). Then fetch new blobs.
  - `#identity`, `#account`: advance the cursor; pull account state. `#account` with `active: false` is surfaced in health.
  - `#sync`: verify the commit's signature; if it names the replica head, advance the cursor; anything else halts.
  - `#info OutdatedCursor`, error `FutureCursor`, any verification failure (bad signature, `PrevMismatch`, `SinceMismatch`, `PrevDataMismatch`, `RevNotIncreasing`): `set_halt(reason)` and stop; head and cursor unchanged (*Review Focus 4*, spec decided 2026-12-21).
  - Reconnect with backoff (1 s doubling to 60 s) on transport errors only.
- `async fn sweep_blobs(&self)`: full `listBlobs`, fetch every missing CID.
- `async fn adopt_runtime(&self)`: the only way to clear a halt by taking the runtime's state, run only from `pdsswarm resync --accept-runtime`. It fetches `getRepo`, verifies it fully (signature, DID, every node and record present, as the runtime's hydrate does), refuses a rev at or below the replica head, writes the new head with no block deletion, and records the replaced head in `overwritten`.
- `fn health(&self) -> Health { lag_micros, last_event, halted: Option<String> }`.

- [ ] **Step 1: Failing tests** against the testkit:
  - `follows_commits_and_blobs`, `resumes_after_restart_no_gap_no_dup`, `cursor_advances_on_identity_and_account`.
  - *(Review Focus 4)* `forged_signature_halts`, `wrong_prev_halts`, `rev_not_increasing_halts`, `sync_to_older_head_halts`, `future_cursor_halts` (the device's cursor is above the runtime's, after a runtime restored from an older bucket), `outdated_cursor_halts` (testkit `delete_log_before`). Each asserts head and cursor unchanged.
  - `adopt_runtime_refuses_older_head`, `adopt_runtime_keeps_blocks_and_queue`.
  - `unreferenced_blob_found_by_sweep`, `own_pushed_commit_echo_is_applied_once`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants clean on `replica.rs`.
- [ ] **Step 5: Commit** `feat(device): replica follower that never rolls back`.

### Task 7: The lease driver

**Files:**
- Create: `crates/device/src/lease_driver.rs`, `crates/device/tests/lease_driver.rs`

**Interfaces:**
- `struct LeaseDriver { vault, store, client, replica: Arc<Replica>, clock, cfg, device_id }`. The issuer state issues; the holder state holds. Every issued lease and every state change is committed to the store before anything is sent (S5).
- Start: if the store has no issuer state, use `LeaseState::recovered(..)` (S5); if `identity().holder_epoch` is above the stored highest epoch, enter the recovered window from now and surface "stale state" in status.
- `async fn tick(&self) -> Tick`, every 30 s:
  - Runtime reachable, its `did` matches and `holder_id` is the current holder: renew when less than half the lease remains; with a sealed key when `needs_lease`. A 409 `StaleLease` reads `holder_epoch` and retries above it (N10).
  - Runtime unreachable: nothing, unless writes are queued (below).
- `async fn write(&self, ops: Vec<WriteOp>) -> WriteOutcome`: online → `client.write(ops)` (the runtime signs; decided 2026-12-21) and return the head; unreachable → queue unsigned, return `Queued`.
- **Cut-off takeover** (queued ops, runtime unreachable): `issuer.takeover(device_id, now, replica head rev)`; it fails with `NotExpired` until `expires + skew`, and the driver never bypasses that. The wait also has a monotonic floor when the runtime's lease was issued by this process: not before `issue_mono + (expires + skew − not_before)` (Review Focus 3). *(Superseded 2026-12-26 by D2: a lease an earlier process issued binds for one full window from the restart on both clocks; see the spec, "A recovered wait binds on both clocks".)* Then `holder.accept`; sign each queued op with `Repo::apply_writes` only while `holder.may_sign`; store the results as provisional commits.
- **Reconnect** (provisional commits, runtime reachable):
  1. If the device's lease has less than a minute of signing left, self-renew (issuer issue to self, holder accept) first.
  2. Wait until the follower has caught up to `get_latest_commit` (or halted: then stop and report).
  3. `rebase(base = replica head at takeover, remote_head = runtime head, offline, pushed, repo signer)`; store the result, the `pushed` map and overwritten records in one transaction before pushing.
  4. `push(device lease, commits)`. A different head than expected (a late runtime commit) → back to step 2.
  5. `holder.release(device_id, head, repo key)` → `issuer.record_release` → `issuer.issue(runtime holder_id, head)` → `grant` (sealed key if `needs_lease`).
- After a daemon restart while holding, the holder state has no monotonic deadline; the driver self-renews and re-accepts before it signs again.
- `fn status(&self) -> LeaseStatus { holder, expires, waiting_until: Option<u64>, queued, provisional, stale_state: bool }`.

- [ ] **Step 1: Failing tests** with `FakeClock` and the testkit:
  - `renews_at_half_life`, `restarted_runtime_regranted_at_once` (sealed key, no wait), `online_write_goes_through_runtime` (no device lease issued).
  - *(Review Focus 3)* `cut_off_waits_for_expiry_plus_skew` (at `expires + skew − 1 µs` nothing signed), `wall_clock_forward_step_does_not_shorten_wait`, `device_signs_only_while_may_sign`, `restart_while_holding_reaccepts_before_signing`.
  - `reconnect_rebases_over_runtime_tail` (two app records the replica had not seen survive; device ops on top; runtime regranted), `regrant_follows_device_release`, `reconnect_after_device_lease_expired_self_renews`, `push_head_moved_rebases_again`.
  - `crash_between_remote_effect_and_record` (fault after release lands, after push lands, after grant lands; a new driver finishes exactly once, the runtime's chain has each op once), `missing_lease_state_starts_recovered`, `lease_is_durable_before_it_is_sent`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants clean on `lease_driver.rs`.
- [ ] **Step 5: Commit** `feat(device): lease driver`.

### Task 8: Attach and rebuild

**Files:**
- Create: `crates/device/src/attach.rs`, `crates/device/tests/attach.rs`

**Interfaces:**
- `async fn attach(vault, store, client, did_data: DidData) -> Result<(), AttachError>`, onto an empty runtime for an existing DID (in tests the DID is seeded into `MockPlc` with this vault's keys: `rotationKeys[0]` = rotation key, `atproto` = repo key):
  1. Check the vault's rotation key is `rotation_keys[0]` and its repo key is the DID's atproto key.
  2. Build and sign (rotation key) a v2 device list: this device's control key, the vault's lease key.
  3. `hydrate(list, car, seq_floor)`: the replica's CAR and last seq, or a one-commit empty repo with `seq_floor = 0` for a new account.
  4. `put_blob` every stored blob with its MIME type; `put_account_state` (everything mirrored, passkeys and the passkey user id included); `activate()`.
  5. First lease through the lease driver (a new bucket is a new holder: the driver waits out the old holder's lease unless the old runtime released; plan 4's fast failover removes the wait).
- `rebuild` is `attach` from the replica (B1). No separate `put_devices`.

- [ ] **Step 1:** Tests:
  - `attach_new_account_serves`: `describeRepo` works; `createSession` with the password works.
  - `attach_refuses_wrong_vault`.
  - `rebuild_from_device_alone` *(Review Focus 5)*: attach; an app posts and uploads an image; a passkey is enrolled (soft passkey); the replica catches up; the runtime and its bucket are dropped; a new empty runtime is attached from the device; after the old lease's expiry + skew the device grants; the post is served; the blob is served with `image/png`; `createSession` works; the passkey signs in; an old OAuth refresh token fails; the first firehose seq is above the device's last seq.
- [ ] **Step 2–4:** Fail, implement, pass.
- [ ] **Step 5: Commit** `feat(device): attach and rebuild from the device alone`.

### Task 9: Daemon and CLI

**Files:**
- Create: `crates/device/src/bin/pdsswarm.rs`, `crates/device/src/{daemon,ipc}.rs`, `apps/macos/org.pdsswarm.daemon.plist`, `crates/device/tests/daemon.rs`

**Interfaces:**
- `pdsswarm daemon`: reads keychain secrets once; runs the follower, the 6 h blob sweep, the 15 min account-state pull and the 30 s lease tick; listens on the socket for newline-delimited JSON `{cmd, args}` → `{ok, result | error}`.
- CLI (socket requests unless noted):
  - `pdsswarm keys create` (no daemon; prints the four did:keys for a DID made elsewhere), `pdsswarm attach --plc URL --runtime URL --hostname H` (no daemon; resolves the DID from the PLC URL; asks for the password and hashes it with argon2 for a new account).
  - `pdsswarm status`: lease holder, expiry, `waiting_until`, queued and provisional counts, replica lag, halt reason, stale-state flag.
  - `pdsswarm write create|put|delete <collection> [rkey] [json]`.
  - `pdsswarm passkey enrol --name N` (prints the link, opens it with `open`, polls `passkeys()` until the new one appears or 10 min pass, then pulls account state), `passkey list`, `passkey remove <id> [--lost]` (`--lost` → `revokeSessions=true`).
  - `pdsswarm oauth reset` (confirmation on the terminal), `pdsswarm rebuild --runtime URL --hostname H`, `pdsswarm resync --accept-runtime`.
- The plist runs `pdsswarm daemon` as a user agent with `KeepAlive` and `RunAtLoad`.

- [ ] **Step 1:** Tests: `socket_is_owner_only`, `status_reports_lag_lease_and_halt`, `write_command_reaches_firehose`, `passkey_enrol_mirrors_account_state`, `passkey_remove_lost_revokes_sessions`, `unknown_command_errors`.
- [ ] **Step 2–4:** Fail, implement, pass.
- [ ] **Step 5: Commit** `feat(device): pdsswarm daemon and cli`.

### Task 10: End to end and mutants

**Files:**
- Create: `crates/device/tests/e2e.rs`
- Modify: `CLAUDE.md` (status line; device test and mutants commands; the new fork-critical files)

- [ ] **Step 1:** `device_lifecycle` (`FakeClock`, testkit, `MockPlc`): attach → an app posts → the daemon renews twice → the runtime restarts and is regranted at once → the device writes online (runtime-signed) → the runtime is cut off → the device writes twice → nothing signed before expiry + skew → provisional commits → heal → rebase, push, release, regrant → every record is on the firehose once, in rev order → rebuild onto a fresh runtime → everything is served.
- [ ] **Step 2:** Mutants on every fork-critical file in Global Constraints; kill each survivor with a test or give a one-line reason in the ledger. Serially, `--in-place` in a scratch copy with its own target dir; check free disk before each file.
- [ ] **Step 3:** `scripts/tranche-guard.sh main HEAD` passes (the orchestrator re-runs it).
- [ ] **Step 4: Commit** `test(device): end to end lifecycle`.

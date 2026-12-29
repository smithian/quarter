# Identity Operations Implementation Plan (plan 4a)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The device signs and submits every PLC operation pdsswarm needs: create an account with an offline recovery key, change the handle, rotate the repo key (the identity half of fast failover), and recover DID control on a new Mac.

**Architecture:** Core gains `plc.rs` (operations, encoding, signing, did:plc derivation, log validation with the 72 h override rule) and `Repo::resign`. The device gains a gated PLC client, recovery keys (a SLIP-0010 phrase, then a YubiKey), and an `identity` module that runs each operation as a staged, journalled sequence: build, sign with the rotation key, verify, journal, submit, confirm, then bring the vault, the lease states, the replica and the runtime along, clearing the journal only at the end. `testkit::MockPlc` becomes a validating directory the test runtimes resolve from.

**Tech Stack:** Rust; `bip39` (English wordlist, seed); SLIP-0010 for P-256 written in-house over `hmac`/`sha2` (checked against SLIP-0010's published nist256p1 vectors); `yubikey` (PIV, through PC/SC on macOS), pinned after a spike.

**Spec:** `docs/superpowers/specs/2026-12-12-sovereign-pds-design.md`. Read § Keys and every "decided 2026-12-22" point under § Creating a new account; § The lease protocol; § Replica and sync (both 2026-12-21/22 points); § Provisioning, failover and rebuild ("Ungraceful, fast" and the 2026-12-22 point after it); § OAuth sign-in and permissions ("Compromise reset"). The design review is `.superpowers/sdd/2026-12-22-identity-ops/design-review.md` (ids B1–B4, S1–S12 cited below).

**Roadmap:** 4a (this plan) → 4b (Fly Machines + Tigris, Cloudflare DNS, the provisioner, failover orchestration, hostname change, `requestCrawl`, the rebuild drill) → 5 (migration) → 6 (watchtower).

## Global Constraints

- **No agent and no test submits to a real directory.** Tests use `testkit::MockPlc` on loopback. `PlcClient` refuses a non-loopback base unless it was built with a `Confirmed` token, which only `confirm_on_tty` produces: it opens `/dev/tty` (never stdin), shows the operation, and requires the DID typed back (or `create` for a genesis). Daemon commands and resumed operations go through the same check (S7).
- PLC operations: DAG-CBOR, SHA-256, compact ECDSA (P-256 or K-256), **low-S**, base64url without padding. Every operation is verified with `core::plc::verify_op` against the state it extends before it is sent. Enclave and YubiKey signatures are DER: `normalize_der` first.
- `rotationKeys`: 1–5 distinct keys, device keys first, the recovery key last. A genesis always carries a recovery key.
- The phrase and every key derived from it are `Zeroizing`; they are never written to disk, the keychain, the store, logs, stdout or stderr. The phrase is shown and read only on `/dev/tty`.
- The store records which did:key is the recovery key (not its secret) (S8).
- Fork-critical (mutants, no unexplained survivor): core `plc.rs`, `lease.rs`, `repo.rs` (`resign`); runtime `lib.rs` (`adopt_did_data`), `control.rs`; device `identity.rs`, `plc.rs`, `recovery.rs`, `vault.rs`, `lease_driver.rs`, `replica.rs`, `attach.rs`. Excluded in writing: `testkit.rs`, and the card I/O in `recovery/yubikey.rs` (its DER handling sits behind a `Card` trait and is covered).
- Exact pins (`=x.y.z`) for `bip39`, `yubikey`, and anything touching key material. `hmac`/`sha2` versions must match the ones core already uses.
- Done means: tests pass, `scripts/tranche-guard.sh main HEAD` passes, mutants clean on the files above.

## Decisions this plan carries out (Ian, 2026-12-22)

- Recovery key last; a recovery is provisional for 72 h; the recovering device watches the audit log until final.
- A recovery replaces the recovery key and removes every other device key.
- After recover + join: every session ended, every passkey removed, a new password; the joined repo is trusted with a warning.
- The phrase is SLIP-0010 P-256 from the BIP39 seed, no passphrase.
- "Created in the same run" lasts until the first attach.
- The CLI may submit to the real directory, gated in the client on `/dev/tty`.
- After a confirmed repo-key rotation the next lease is immediate; the device re-signs the head under the new key before hydrating or handing back.
- The replica adopts only repo keys its vault holds; anything else halts.

## Calls made in this plan

- **SLIP-0010 path:** `m/2026'/0'` on curve nist256p1. Permanent once accounts exist; the derived did:key for a fixed phrase is pinned by a test.
- **Retired repo keys:** the secret is deleted after promotion; only the did:key is kept (S12).
- **YubiKey:** slot 9c, P-256, PIN policy always, touch policy always. An occupied slot is refused. The management key is read from `/dev/tty`, never argv; the default is tried only with explicit consent. The key signs and verifies a test message before it goes into any operation.
- **Hostname change** (`set-endpoint`) moves to 4b, where a new runtime goes with it. 4a keeps the op builder only.
- **`#identity`:** the runtime keeps the last identity it announced in the bucket (`account/announced-identity.json`) and emits `#identity` from the `refresh-identity` request path whenever the adopted document differs from it. The background poll adopts but never emits (two processes never race on the log); the device always calls `refresh-identity` after an operation (S2).
- **Config:** `config.toml` keeps `did`, runtime, hostname and device id; the DID's keys come from the store's identity state, updated in the same transaction that completes an operation (B2, B4).

## Review Focus

1. **An operation the directory would reject, or wrongly accept.** High-S, wrong `prev` encoding, a signer outside the previous `rotationKeys`, six or duplicate keys, a genesis signed by a key it doesn't list, recovery key not last: refused before submission, and by `MockPlc`. → Tasks 1, 2, 4.
2. **A crash anywhere in a staged operation.** Every stage boundary of create, handle change, rotation and recovery resumes to exactly one confirmed operation, one usable repo key that the directory names, consistent lease states and replica, and never a vault that cannot open. → Tasks 4–7.
3. **The recovery key does not work when needed.** Different whitespace or case, a wrong word, a YubiKey in the wrong slot: the derived did:key is checked against `rotationKeys` before anything is signed. → Tasks 3, 7, 8.
4. **The old runtime or the old device keeps power.** After fast failover the old runtime's commits are refused by the replica and the new runtime; after recovery the lost device's lease key and device list are refused, and its override within 72 h is detected and reported. → Tasks 6, 7.
5. **Secrets leak.** Phrase, derived key or YubiKey PIN in a file, the store, the keychain, stdout or stderr. → Tasks 3, 9.

---

### Task 1: PLC operations in core

**Files:**
- Create: `crates/core/src/plc.rs`, `crates/core/tests/plc.rs`
- Modify: `crates/core/src/repo.rs` (`Repo::resign`)
- Fixture (committed): `crates/core/tests/fixtures/plc/bsky-app-audit.json` (+ `.source.json`): genesis and four updates, K-256; the last op has a second verification method (`atproto_kem`).

**Interfaces:**
- `UnsignedOp { rotation_keys: Vec<String>, verification_methods: BTreeMap<String, String>, also_known_as: Vec<String>, services: BTreeMap<String, PlcService>, prev: Option<String> }`, type `"plc_operation"`. `prev` is the previous op's CID **as a text string** (not a CBOR link); `None` encodes as CBOR null, never omitted (S6).
- `SignedOp { op, sig }`; `cid() -> Cid`; `to_json`/`from_json`. Legacy `create` and `plc_tombstone` parse to `PlcError::Unsupported`.
- `sign_op(op, signer) -> Result<SignedOp, PlcError>` through `sign_checked`. `verify_op(op, prev_rotation_keys) -> Result<usize, PlcError>`: signer index; the **new** op's keys are 1–5, distinct, valid did:keys; the signature is low-S.
- `did_for_genesis(op) -> Result<String, PlcError>`: `did:plc:` + first 24 chars of base32-lower(SHA-256(DAG-CBOR of the signed op)). A genesis must verify against its own `rotationKeys`.
- `AuditEntry { op: SignedOp, cid: Cid, nullified: bool, created_at: u64 }`; `validate_log(did, &[AuditEntry]) -> Result<PlcState, PlcError>` over the non-nullified entries (nullified ones are skipped; judging them is plan 6). `PlcState { did, rotation_keys, verification_methods, also_known_as, services, head: Cid, head_created_at: u64 }`.
- `fn may_override(log: &[AuditEntry], op: &SignedOp, signer_index: usize, now: u64) -> Result<Vec<Cid> /*nullified*/, PlcError>`: the directory's rule: an op whose `prev` is not the head is accepted if its signer outranks the signer of every op it would nullify and the first of those is under 72 h old. Used by `MockPlc` and by the watch in Task 7. (Rule from did-method-plc; the implementer checks it against the did-method-plc source and records the reference.)
- `update_from(state) -> UnsignedOp` (`prev = head`).
- `Repo::resign(&self, store: &mut dyn BlockStore, signer: &dyn Signer, rev: Tid) -> Result<Repo, RepoError>`: a new commit with the same data root, `prev` = the current head, signed with `signer` (B1).

- [ ] **Step 1: Failing tests**
  - `bsky_fixture_genesis_derives_its_did`, `bsky_fixture_cids_match`, `bsky_fixture_log_validates`, `bsky_fixture_final_state`.
  - `roundtrip_k256_and_p256`, `genesis_prev_is_cbor_null`, `prev_is_a_string_not_a_link`, `tampered_op_fails`, `signer_not_in_previous_keys_rejected`, `six_keys_rejected`, `duplicate_keys_rejected`, `genesis_signed_by_foreign_key_rejected`, `wrong_prev_rejected`, `nullified_entries_skipped`, `legacy_create_unsupported`.
  - `verify_op_rejects_high_s` (a hand-made high-S twin of a valid signature).
  - `override_within_72h_by_higher_key_allowed`, `override_after_72h_refused`, `override_by_lower_key_refused`.
  - `resign_keeps_data_and_verifies_with_new_key`.
- [ ] **Step 2–4:** Fail, implement, pass.
- [ ] **Step 5: Commit** `feat(core): plc operations, did derivation, log validation; Repo::resign`.

### Task 2: Validating mock directory, runtimes that resolve from it, `#identity` (runtime)

**Files:**
- Modify: `crates/runtime/src/testkit.rs`, `crates/runtime/src/lib.rs`, `crates/runtime/src/control.rs`, `crates/runtime/src/bucket.rs` (the announced-identity key)
- Test: `crates/runtime/tests/testkit_plc.rs`, `crates/runtime/tests/control.rs`

**Interfaces:**
- `MockPlc`: `POST /{did}` validates with `core::plc` (genesis: did from the op equals the path; update: extends the head, or is a permitted override); 400 `{message}` otherwise. `GET /{did}/log/audit`, `/log/last`, `/data`. `set(DidData)` stays for seeding. `ops(did)`, `fail_next_post()` (records, then drops the connection), `advance(now)` (the mock's clock for `createdAt` and the 72 h rule).
- `testkit::spawn_resolving(plc: &MockPlc, did, clock, bucket) -> TestRuntime`: a runtime whose resolver is `PlcResolver::new(&plc.url)` (S11).
- `AppState::adopt_did_data(new) -> Result<(), ResolveError>` unchanged in behaviour; `POST /control/v1/refresh-identity` then compares `{handle, atproto_key, endpoint}` with `account/announced-identity.json` and, if they differ, emits `#identity` through the writer (as `activate` does) and writes the file. An emit that fails leaves the file unchanged, so the next call retries.

- [ ] **Step 1:** Tests: `mock_accepts_genesis_and_update`, `mock_rejects_wrong_did_path`, `mock_rejects_non_rotation_signer`, `mock_accepts_override_within_72h`, `mock_audit_log_marks_nullified`, `runtime_resolves_from_mock`, `refresh_emits_identity_once_per_change`, `identity_missed_by_poll_is_emitted_by_next_refresh`, `poll_never_emits`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on `lib.rs` (`adopt_did_data`), `control.rs` (changed lines).
- [ ] **Step 5: Commit** `feat(runtime): validating mock directory; announced #identity`.

### Task 3: Phrase recovery key (device)

**Files:**
- Create: `crates/device/src/recovery.rs`, `crates/device/src/tty.rs`, `crates/device/tests/recovery.rs`

**Interfaces:**
- `trait RecoveryKey: Send + Sync { fn did_key(&self) -> String; fn signer(&self) -> Box<dyn Signer>; }`; `SoftRecovery` test double.
- `PhraseKey::generate() -> (PhraseKey, Zeroizing<String>)`; `PhraseKey::from_phrase(&str) -> Result<PhraseKey, RecoveryError>`: trim, collapse whitespace, lowercase, NFKD, 24 words, BIP39 checksum; seed with an empty passphrase; SLIP-0010 nist256p1 at `m/2026'/0'`. No `Debug` that prints secrets.
- `confirm_words(phrase, picks: [usize; 3], answers: [&str; 3]) -> bool`.
- `tty.rs`: `Tty` trait (`show`, `read_line`, `read_secret`) with `DevTty` (`/dev/tty`, echo off for secrets, returns `Zeroizing<String>`) and `ScriptedTty` for tests. Replaces `read_secret` in the CLI.
- `RecoveryError::{BadPhrase, WrongKey { expected, got }, NoCard, Slot, ManagementKey, Card(String)}`.

- [ ] **Step 1:** Tests: `slip10_nist256p1_official_vectors` (SLIP-0010 test vector 1 and 2, nist256p1), `phrase_vector` (a fixed phrase → a fixed did:key), `phrase_normalises`, `bad_checksum_rejected`, `twelve_words_rejected`, `confirm_words_checks_positions`, `debug_redacts`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on `recovery.rs`.
- [ ] **Step 5: Commit** `feat(device): phrase recovery key (SLIP-0010 P-256)`.

### Task 4: Gated PLC client and staged identity operations (device)

**Files:**
- Create: `crates/device/src/plc.rs`, `crates/device/src/identity.rs`, `crates/device/tests/identity.rs`
- Modify: `crates/device/src/store.rs` (journal, identity state, recovery did:key), `crates/device/src/daemon.rs` (DID keys from the store)

**Interfaces:**
- `PlcClient::new(base: Url, gate: Gate) -> Result<PlcClient, PlcClientError>`; `Gate::Loopback` (refused for a non-loopback base, using `daemon::check_runtime_url`'s loopback rule) or `Gate::Confirmed(Confirmed)`; `confirm_on_tty(tty, op: &SignedOp, did_or_create: &str) -> Result<Confirmed, _>` is the only constructor of `Confirmed`. Redirects refused. `audit_log(did)`, `state(did)` (= `validate_log`), `submit(did, &SignedOp)`.
- Store: `IdentityState { did, rotation_keys, atproto_key, handle, recovery_key }` (`identity_state`, `Tx::set_identity_state`); `Journal { kind: IdentityKind, did: Option<String>, op: SignedOp, stage: Stage, data: Value }`, `Stage::{Signed, Submitted, Confirmed { at: u64 }, Applying(u8)}`; `journal()`, `Tx::set_journal`, `Tx::clear_journal`. `IdentityKind::{Create, Handle, RotateRepoKey, Recover}`.
- `identity::check_op(state: Option<&PlcState>, op: &UnsignedOp, recovery_key: &str) -> Result<(), IdentityError>`: keys 1–5, distinct, recovery key present and last, device keys before it. Shared by every builder (B4 note).
- `identity::run(ctx, journal)`: the staged runner. Sign and verify → journal `Signed` → submit (transport error: look for the op's CID in the audit log) → `Submitted` → confirm (head is the op) → `Confirmed { at: createdAt }` → the kind's own steps, each recorded as `Applying(n)` before it starts → identity state updated and journal cleared in the last step's transaction (B4). A 4xx from the directory clears the journal (and Task 5's marker) and reports the message.
- `identity::resume(ctx)` continues from the recorded stage; at `Signed` with the op absent: resubmit only if `prev` is still the head and the op's signer is `rotationKeys[0]` (no override risk); otherwise drop with an error that names the foreign op.
- `set_handle(handle)`: `Handle` with steps: `refresh_identity`. Warns (does not fail) when `_atproto.{handle}` does not resolve to the DID; DNS management is 4b.

- [ ] **Step 1:** Tests: `set_handle_end_to_end` (directory, runtime, `#identity` on the firehose), `journal_written_before_submit`, `lost_response_resolves_from_audit_log`, `resume_at_every_stage`, `directory_rejection_clears_journal`, `non_loopback_without_confirmation_refused`, `redirect_refused`, `check_op_rejects_dropped_recovery_key_and_six_keys`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on `identity.rs`, `plc.rs`.
- [ ] **Step 5: Commit** `feat(device): gated plc client; staged identity operations`.

### Task 5: Creating an account

**Files:**
- Modify: `crates/device/src/identity.rs`, `crates/device/src/attach.rs`, `crates/device/src/store.rs`
- Test: `crates/device/tests/create.rs`

**Interfaces:**
- `identity::create(ctx, recovery: &dyn RecoveryKey, handle, endpoint: &Url) -> Result<String /*did*/, IdentityError>`: genesis `rotationKeys = [vault rotation, recovery]`, `atproto = vault repo key`, `alsoKnownAs = ["at://{handle}"]`, `services.atproto_pds`; `check_op`; signed by the rotation key (reason `"pdsswarm: create {handle}"`); `created_genesis { did, op_cid }`, identity state (incl. `recovery_key`) and journal in one transaction before the POST.
- `attach` uses `LeaseState::genesis` only when the store has no issuer state and `created_genesis.did` is the DID; it clears `created_genesis` in the transaction that first writes the issuer state (S5). Otherwise recovered, as today.

- [ ] **Step 1:** Tests: `create_then_attach_leases_at_once`, `create_marker_survives_restart` (attach in a new process, days later on the fake clock), `marker_cleared_by_first_attach` (a second attach after losing lease state waits), `genesis_has_recovery_key_last`, `genesis_without_recovery_key_refused_by_check_op`, `rejected_genesis_clears_marker_and_journal`, `create_crash_after_submit_resumes`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on `attach.rs`.
- [ ] **Step 5: Commit** `feat(device): create an account with a recovery key`.

### Task 6: Repo key rotation (fast failover, identity side)

**Files:**
- Modify: `crates/core/src/lease.rs`, `crates/device/src/vault.rs`, `crates/device/src/identity.rs`, `crates/device/src/lease_driver.rs`, `crates/device/src/replica.rs`, `crates/device/src/attach.rs` (rebuild after rotation)
- Test: `crates/core/tests/lease.rs`, `crates/device/tests/rotate.rs`

**Interfaces:**
- Core: `LeaseState::rotate_repo_key` also records `rotated_at`; `fn ended_by_rotation(&self) -> bool` (the current lease, if any, was issued before the last rotation). The holder side gets the same call so `record_release` verifies with the new key (B4).
- Vault (interior mutability, `RwLock`): `begin_repo_rotation() -> String` (idempotent: an existing pending key is reused), `promote_repo_key()`, `pending_repo_key()`, `holds_repo_key(did_key) -> bool`. `vault.json` gains `pending_repo`; it is rewritten atomically (temp file, fsync, rename). `Vault::open` accepts both "keychain promoted, file not yet" and "file promoted" and finishes the promotion. The retired secret is deleted; its did:key is kept in `vault.json` (`retired_repo`).
- Lease driver: `hold_grants(reason)` / `release_grants()`, persisted, so no tick re-grants the old key mid-rotation (S1); the monotonic wait and the recovered-state replacement are skipped when `issuer.ended_by_rotation()` and the rotation op was signed by `rotationKeys[0]` or is a recovery (B2, decided 2026-12-22).
- Replica: `switch_key(new)` only after the follower has reached the head returned by the release (or, cut off, at once); `#identity` re-reads the directory and adopts a new atproto key only if `vault.holds_repo_key(key)`, otherwise halts with "repo key changed by another key holder" (S3).
- `identity::rotate_repo_key(ctx)` steps (each `Applying(n)`):
  1. `begin_repo_rotation`; build and sign the op (Touch ID) and journal it **before** touching the runtime.
  2. Runtime reachable: `hold_grants`, `release`, wait for the replica to reach the release head.
  3. Submit, confirm.
  4. `promote_repo_key`; issuer and holder `rotate_repo_key(new, confirmed_at)`.
  5. Self-lease (immediate); `Repo::resign` of the replica head with the new key, plus any provisional ops rebased on it with the new key (S10); written as the replica head with the snapshot-rev marker, in one transaction.
  6. Runtime reachable: `refresh_identity`, `push` the re-signed head and rebased commits under the device lease, release, `release_grants`, grant with the new sealed key. Cut off: `release_grants`; the next rebuild hydrates the re-signed head and is leased at once.
- `rebuild` reads the DID's keys from the store's identity state (B2).

- [ ] **Step 1:** Tests:
  - core: `rotation_ends_current_lease_for_new_holder`, `holder_release_verifies_with_new_key_after_rotation`.
  - `rotate_with_reachable_runtime` (no grant of the old key during the rotation even across ticks; app writes after it are signed with the new key and followed).
  - `fast_failover_leases_new_runtime_at_once` *(Review Focus 4)*: cut; rotate; rebuild onto a `spawn_resolving` runtime; granted at the first tick with no wait; the healed old runtime, after `refresh_identity`, has an empty key slot; a commit signed with the old key halts the replica.
  - `rotation_with_provisional_commits_keeps_them` (S10).
  - `rotation_crash_points_resume` *(Review Focus 2)*: a fault at every stage and inside `promote_repo_key` (keychain done, file not); each resumes to one confirmed op, a vault that opens with the promoted key, the lease under the new key.
  - `cancelled_touch_id_leaves_runtime_serving` (signing fails before any release).
  - `foreign_key_change_halts_replica`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on `lease.rs`, `vault.rs`, `identity.rs`, `lease_driver.rs`, `replica.rs`, `attach.rs`.
- [ ] **Step 5: Commit** `feat(device): repo key rotation; fast failover identity side`.

### Task 7: Recovery on a new device, join, and the 72 h watch

**Files:**
- Modify: `crates/device/src/identity.rs`, `crates/device/src/attach.rs` (`join`), `crates/device/src/daemon.rs` (the watch)
- Test: `crates/device/tests/recover.rs`

**Interfaces:**
- `identity::recover(ctx /*new vault*/, old: &dyn RecoveryKey, new_recovery: &dyn RecoveryKey) -> Result<RecoveryRecord, IdentityError>`: `old.did_key()` must be in the current `rotationKeys` (`WrongKey` before any signing; Review Focus 3). The op: `rotationKeys = [new vault rotation, new_recovery]`, `atproto = new vault repo key`, signed by `old`. `RecoveryRecord { op_cid, prior_atproto_key, final_at = createdAt + 72 h }` stored.
- `attach::join(ctx, client)` (steps journalled as `Recover` continuations): `refresh_identity`; new device list via `put_devices`; `get_repo` verified in full against `prior_atproto_key`; blobs; issuer `recovered` then `rotate_repo_key(new, confirmed_at)`; self-lease, `Repo::resign`, push, then **reset** (decided 2026-12-22): `oauth_reset`, delete every passkey with `revokeSessions`, a new password hash (read on the tty) in the account state; grant with the new sealed key. Prints that the repo came from the runtime with no surviving device to vouch for it.
- The watch: until `final_at`, the daemon reads the audit log every 5 min; an op that nullifies the recovery sets a halt `"recovery overridden by {key}"` and stops granting. `status` shows `recovery final at T` until then.

- [ ] **Step 1:** Tests:
  - `recover_with_phrase_then_join` (device A creates; A is dropped; B recovers with A's phrase and a new phrase, joins, is leased at once; `rotationKeys == [B, new recovery]`; an app write lands on B's replica; sessions ended, passkeys gone, the new password works).
  - `wrong_phrase_signs_nothing`, `recovery_key_not_listed_refused`.
  - `old_device_refused_after_recovery` (A's device list and leases: 409 `NoDeviceList` before B's list, 403 `NotLeaseKey` after).
  - `override_within_72h_detected` (A's key overrides on the mock; B halts and stops granting), `no_alert_after_final`.
  - `join_crash_points_resume`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on the touched files.
- [ ] **Step 5: Commit** `feat(device): recover, join with reset, 72 h watch`.

### Task 8: YubiKey recovery key

**Files:**
- Create: `crates/device/src/recovery/yubikey.rs` (`#[cfg(target_os = "macos")]`), `crates/device/tests/yubikey.rs`

**Interfaces:**
- Step 0 is a spike: pin the `yubikey` crate version that supports the management key types of current firmware (3DES and AES-192); record it under Problems if none does, and stop this task.
- `trait Card { fn generate_p256(&mut self, slot, pin_policy, touch_policy, mgmt: &MgmtKey) -> Result<Vec<u8> /*sec1*/, _>; fn sign(&mut self, slot, digest: &[u8; 32], pin: &str) -> Result<Vec<u8> /*der*/, _>; fn slot_occupied(&mut self, slot) -> bool; }` with the real card and a `SoftCard` double.
- `YubiKeyRecovery::generate(card, tty)`: refuses an occupied 9c; management key from the tty (default only after explicit consent); generates; signs and verifies a test message (S8). `YubiKeyRecovery::open(card, expected_did_key, tty)`; `RecoveryKey` impl normalises DER and verifies.

- [ ] **Step 1:** Tests: `soft_card_generate_sign_verify`, `occupied_slot_refused`, `wrong_card_key_is_wrong_key`, `high_s_der_normalised`, `#[ignore] real_yubikey_roundtrip` (macOS, card inserted, PIN on the tty).
- [ ] **Step 2–4:** Fail, implement, pass.
- [ ] **Step 5: Commit** `feat(device): yubikey recovery key`.

### Task 9: CLI, daemon commands, end to end

**Files:**
- Modify: `crates/device/src/bin/pdsswarm.rs`, `crates/device/src/daemon.rs`, `CLAUDE.md`
- Create: `crates/device/tests/identity_e2e.rs`

**Interfaces:**
- No-daemon: `pdsswarm create --plc URL --runtime URL --hostname H --handle h --recovery phrase|yubikey` (phrase shown once on the tty, three words read back), `pdsswarm recover --did D --plc URL --with phrase|yubikey --new-recovery phrase|yubikey`, `pdsswarm join --runtime URL --hostname H`. Each runs `identity::resume` first. (`attach --plc` keeps its URL-ends-in-DID form; the new commands take a bare directory URL and `--did`.)
- Daemon: `identity show`, `identity set-handle H`, `identity rotate-repo-key`; `identity::resume` at start; the recovery watch.

- [ ] **Step 1:** Tests: `identity_lifecycle` (create → attach → set-handle → `#identity` → rotate (reachable) → write → cut → rotate (fast failover) → rebuild, leased at once → recover on a new vault → join → reset), `daemon_commands_go_through_the_gate` (a non-loopback directory with no tty confirmation is refused from the socket), `secrets_never_written` (a chosen phrase whose adjacent word pairs and derived key bytes are searched for in the state dir, the store and captured stdout/stderr; Review Focus 5).
- [ ] **Step 2:** Mutants on every fork-critical file (orchestrator).
- [ ] **Step 3:** `scripts/tranche-guard.sh main HEAD` passes.
- [ ] **Step 4: Commit** `feat(device): identity commands; end to end`.

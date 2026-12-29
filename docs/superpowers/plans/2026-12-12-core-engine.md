# pdsswarm core engine (`crates/core`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `crates/core`, a runtime-agnostic Rust library containing the ATproto repo engine, hardened signing, the signing-lease state machine, and the rebase of offline commits. The cloud runtime and the device both build on it.

**Architecture:**
- A Cargo workspace with one crate, `pdsswarm-core`.
- Storage, time and signing sit behind traits (`BlockStore`, `Clock`, `Signer`), so the same code runs on a VM, in a macOS daemon, or later on iOS.
- Correctness is pinned to the official `bluesky-social/atproto-interop-tests` fixtures wherever they exist.

**Tech Stack:**
- Rust (stable, edition 2021)
- Crypto: `k256` and `p256` (feature `ecdsa`), `sha2`, `rand_core`
- Encoding: `cid`, `serde_ipld_dagcbor`, `ipld-core`, `serde`, `serde_json`, `base64`, `bs58`
- Errors: `thiserror`

**Spec:** `docs/superpowers/specs/2026-12-12-sovereign-pds-design.md`

**Roadmap.** This is plan 1 of 6. Later plans each get their own document:
2. Cloud runtime: XRPC, OAuth, firehose, bucket storage, lease enforcement, offline-commit push endpoint.
3. macOS device daemon: Secure Enclave signer, replica, lease holder and renewer.
4. Provisioning, failover and the rebuild test.
5. Migrating an existing account in.
6. Watchtower.

## Global Constraints

- **Signatures are 64-byte compact ECDSA, low-S, over the SHA-256 of the message.** Verification rejects high-S and DER-encoded signatures.
- **Every signature is hedged and checked:**
  - It is made with a hedged nonce: RFC 6979 plus 32 fresh random bytes.
  - It is verified against the signer's own public key before it is returned.
  - On a mismatch, sign once more. If that fails too, return `CryptoError::SignatureFault`.
- **Key types:**
  - The repo signing key is K-256.
  - Device rotation keys are P-256 (the core supports both algorithms everywhere).
- **Commit `rev`s are TIDs and must strictly increase** along a repo's history.
- **Firehose seq:** `max(last + 1, unix_micros)` (amendment G4).
- **Lease defaults:**
  - `DEFAULT_LEASE_NO_RENEWER = 24 h`
  - `DEFAULT_LEASE_WITH_RENEWER = 15 min`
  - Both are configurable.
- **No OS dependencies in core.** `crates/core` reads no wall clock, does no I/O and uses no async runtime directly. Time comes from `Clock`, storage from `BlockStore`, keys from `Signer`.
- **Fixtures** are vendored under `crates/core/tests/fixtures/` from `github.com/bluesky-social/atproto-interop-tests` (CC0) at a recorded commit SHA.

## Review Focus

1. **The clock steps backwards** (NTP correction, or the user changes the time). TIDs and seqs must still strictly increase. → tests in Task 3.
2. **A stale or replayed lease** (lower or equal epoch) arrives after a newer one. It must be rejected, and must never extend signing rights. → test in Task 7.
3. **A non-primary device, or a key not in `rotationKeys`, tries to issue or take over a lease.** Rejected. → tests in Task 7.
4. **An offline update to a record the remote tail deleted, or the reverse.** Resolved last-writer-wins by time; the loser is kept in `overwritten`, never silently lost. → tests in Task 8.
5. **A rebase re-run after a partial push** (some offline ops already applied remotely). It must be idempotent and must not create duplicate records. → test in Task 8.

---

## Round 1 amendments (binding: where these differ from the task text below, these win)

The Round 1 design review (reports in `.superpowers/sdd/2026-12-12-core-engine/round1-*.md`) found 8 blockers. Ian decided the two lease-semantics questions on 2026-12-12; they are recorded in the spec (§ Several devices, § Provisioning). The rest are rulings below.

**Global**
- **G1. Crate pins.** `k256 = 0.13`, `p256 = 0.13`, `ecdsa = 0.16`, `signature = 2`, `rand_core = 0.6` with the `getrandom` feature (`CryptoRngCore`, `OsRng`). The 0.14 line renamed these APIs. In `ecdsa` 0.16, `normalize_s` returns `Option<Self>`. For the IPLD crates use the latest mutually compatible versions, and record them in `SOURCE.md`.
- **G2. "No OS dependencies" means** no async runtime and no I/O in core. `SystemClock` and `OsRng` are allowed. Logic takes `&dyn Clock` and `&mut impl CryptoRngCore`, never the OS directly.
- **G3. Verify-before-emit lives in core, once.** `fn sign_checked(signer: &dyn Signer, msg: &[u8]) -> Result<[u8; 64], CryptoError>` verifies the output against `signer.public()`, signs once more on a mismatch, then returns `SignatureFault`. Every core call site (commits, leases, releases) uses it. Hedged nonces apply to software keys (`SigningKey`). Hardware signers pick their own nonce and return `normalize_der` output.
- **G4. Firehose seq is `max(last + 1, unix_micros)`** (spec § Runtime). It replaces `× 256 + writer`, which exceeds the event-stream spec's 2^53 bound. Test: a 2200-01-01 timestamp yields a seq below 2^53.
- **G5. Fixture paths and encodings.**
  - The commit-proof fixture is `firehose/commit-proof-fixtures.json` upstream.
  - Signature fixtures use standard base64 *without padding* for both message and signature, and the message is SHA-256-hashed before verifying.
  - `w3c_didkey_P256.json` carries `privateKeyBytesBase58`, not hex. The did:key test decodes whichever field is present.

**Task 1**
- **T1a.** `trait Signer: Send + Sync`.
- **T1b.** Add `CryptoError::Unavailable` and `CryptoError::UserCancelled`, for hardware signers.
- **T1c.** `Clock` gains `fn monotonic_micros(&self) -> u64`. `FakeClock` uses interior mutability, so `set`/`advance` take `&self`; `step_wall(delta: i64)` moves wall time only, and `advance` moves both.
- **T1d.** Add the test `sign_checked_retries_then_faults`: a fake `Signer` that always returns a bad signature yields `SignatureFault` after exactly 2 sign calls.

**Task 2**
- **T2a.** `BlockStore` gains `put_many(&mut self, blocks: Vec<(Cid, Vec<u8>)>) -> Result<(), StoreError>` (all or nothing, hash-checked) and `delete(&mut self, cid: &Cid) -> Result<(), StoreError>`. Default methods are fine where they are correct.

**Task 3**
- **T3a.** `Tid` implements Serialize/Deserialize as its 13-character string.
- **T3b.** `TidGenerator::new(clock, rng)` draws a random 10-bit `clock_id` (atproto TID spec; a fixed per-device ID fingerprints the device: spec anti-goal on stable identifiers). `TidGenerator::with_clock_id` exists for tests.
- **T3c. Future bound.** `MAX_FUTURE_SKEW = 300 s`. `next` and `next_after` return `Result<Tid, TidError>`, and `TidError::FutureRev` when the result would exceed `now + MAX_FUTURE_SKEW`. `resync(&mut self, floor: &Tid)` resets the generator's floor, discarding a future high-water mark. Test `clock_jump_forward_then_back`: issue at +24 h, step back, then `next_after(&future)` errors; after `resync(&sane)`, `next` succeeds within the bound.

**Task 4 is split into 4a and 4b**
- **4a:** node encoding, `key_height`, `common_prefix`, add/update/delete/get, and the root-CID fixtures.
- **4b:** `diff` and `covering_proof`.
- The proof test asserts `blocksInProof ⊆ proof`, plus the inversion check: load an MST from a store holding *only* the proof blocks, invert the adds and dels, and assert the root equals `rootBeforeCommit` (the atproto TS and indigo tests do this). Seat 3 found the fixture to be exactly the union of covering proofs, so also assert equality; if equality fails while subset and inversion hold, record it under Problems and keep subset.
- Use `rsky-repo` `src/mst/mod.rs` (`get_covering_proof`, `proof_for_left_sib`/`right_sib`) as the reference for covering proofs.

**Task 6**
- **T6a.** `apply_writes` sets `prev = Some(previous commit CID)`. The repository spec permits a non-null `prev`, and rebase walks it.

**Task 6b (new): sync verify-and-apply, `crates/core/src/sync.rs`, `tests/sync.rs`.** The spec puts the sync protocol in core; both the runtime's push endpoint and the device replica consume it.
- `struct RepoOp { action: Action /* Create|Update|Delete */, path: String, cid: Option<Cid>, prev: Option<Cid> }`
- `struct CommitEvent { commit: Cid, rev: Tid, since: Option<Tid>, prev_data: Option<Cid>, blocks: Vec<u8> /* CAR */, ops: Vec<RepoOp> }`, with `CommitDiff::to_event(&self, store) -> Result<CommitEvent, RepoError>`.
- `fn verify_and_apply(store, current: &Repo, ev: &CommitEvent, key: &PublicKey) -> Result<Repo, SyncError>`. Checks, in order:
  1. The CAR blocks hash-check.
  2. The commit signature verifies.
  3. `rev > current rev`.
  4. `prev_data == current.commit.data`.
  5. Inverting `ops` over an MST loaded from the event's blocks alone yields `prev_data`.
  6. Applying them yields `commit.data`.

  Only then are the blocks written (`put_many`).
- `SyncError`: `BadBlock`, `BadSignature`, `RevNotIncreasing`, `PrevDataMismatch`, `InversionFailed`, `MissingBlock`, `Repo(RepoError)`.
- Tests:
  - `applies_valid_event_from_apply_writes`;
  - one rejection test per error variant: a tampered op CID gives `InversionFailed`, a dropped block gives `MissingBlock`;
  - `rejected_event_writes_nothing`.

**Task 7 (leases), rewritten against the decisions.**
- **Domain tag.** `LeaseBody` gains `#[serde(rename = "$type")] ty: String = "pdsswarm.lease.v1"`. A lease signed with a rotation key can then never be confused with a PLC op.
- **Primary is derived.** Primary = `rotation_keys[0]`. `HolderInfo` is deleted.
  - `verify`/`accept` reject a lease whose issuer is not the primary: `NotPrimary` if the issuer is another rotation key, `UnknownIssuer` if it is not in the list.
  - `set_rotation_keys(keys)` applies a PLC change and keeps `highest_epoch`.
- **Constructors.**
  - `LeaseState::genesis(did, rotation_keys, repo_key: PublicKey, cfg)` is for a brand-new account, where no lease can exist.
  - `LeaseState::recovered(did, rotation_keys, repo_key, cfg, now)` is for lost or unknown state: until a lease is seen, a lease to a new holder requires `now >= recovered_at + length + skew`.
  - `LeaseState` is Serialize/Deserialize.
- **Issuing.** `issue(&mut self, holder: &str, now: u64, head_rev: Option<Tid>, signer: &dyn Signer) -> Result<Lease, LeaseError>`. `takeover(&mut self, holder: &str, ...)` is the same call with `holder` = the primary's own ID.
  - The signer must be the primary.
  - Renewing the current holder is always allowed.
  - A new holder requires `now >= current.expires + skew` or a recorded release; otherwise `NotExpired { until }`.
  - `epoch = highest + 1` and `last_rev = head_rev`.
- **Release.** `struct Release { ty: "pdsswarm.lease-release.v1", did, holder, epoch }`, signed with the repo signing key via `sign_checked`. `record_release(&mut self, r: &Release)` verifies it against `repo_key` and the current epoch and holder.
- **Holder side.**
  - `accept(&mut self, lease, clock: &dyn Clock)` also records a monotonic deadline: `mono_now + (expires − skew − wall_now)`.
  - `may_sign(&self, holder_id: &str, clock: &dyn Clock, head_rev: Option<&Tid>) -> bool`. It requires all of:
    - the wall window `not_before <= now < expires − skew`;
    - the monotonic deadline not yet passed, so a wall clock stepped back cannot extend signing;
    - `head_rev >= last_rev`, so a runtime rebuilt from a stale bucket does not sign on an old head.
- **Tests added:**
  - `non_primary_cannot_issue`
  - `accept_rejects_lease_from_non_primary_rotation_key`
  - `issue_to_new_holder_before_expiry_rejected`
  - `release_allows_immediate_reissue`
  - `forged_release_rejected`
  - `renewal_of_current_holder_allowed`
  - `recovered_state_waits_full_length`
  - `may_sign_false_below_last_rev`
  - `wall_clock_step_back_does_not_extend_signing`
  - `set_rotation_keys_promotes_new_primary`

  `non_primary_cannot_take_over` now uses a second rotation key rather than a flag. The expected count becomes 17.

**Task 8 (rebase)**
- **R1. Re-run after a partial push.** When a remote touch's CID equals a value that an earlier op in this offline log produced for that path, the touch takes that op's original time, not the remote rev's.
  - Test `rerun_after_partial_push_same_path_keeps_latest`: offline `X→v1` (t=10) and `X→v2` (t=20); only the first was pushed; the result is `X = v2`, and `overwritten` is empty.
- **R2.** Before emitting, call `tids.resync(remote_head.rev)`, so a fast clock's provisional revs are not inherited (they are discarded with the provisional commits).
- **R3.** A signature failure in the chain walk maps to `BrokenRemoteChain`. `BaseNotAncestor` is the caller's cue to resync (plan 3).
- **R4.** Add `offline_delete_vs_remote_update_later_wins` (the reverse of Review Focus 4).

**Done** for this plan, per `CLAUDE.md`:
- every task's tests pass;
- `scripts/tranche-guard.sh main HEAD` is green;
- `cargo mutants` on `crypto.rs`, `lease.rs`, `rebase.rs` and `sync.rs` leaves no surviving mutant without a written reason in the ledger.

---

## File Structure

```
Cargo.toml                         workspace
crates/core/Cargo.toml
crates/core/src/lib.rs             module wiring + re-exports
crates/core/src/clock.rs           Clock trait, SystemClock, FakeClock
crates/core/src/crypto.rs          SigningKey, PublicKey, Signer, hedged sign, verify, DER normalize
crates/core/src/didkey.rs          did:key encode/decode
crates/core/src/dagcbor.rs         DAG-CBOR encode, CID, ATproto-JSON → Ipld
crates/core/src/blockstore.rs      BlockStore trait, MemoryBlockStore
crates/core/src/tid.rs             Tid, TidGenerator
crates/core/src/seq.rs             SeqGenerator
crates/core/src/mst/mod.rs         Mst (persistent ops, diff, covering proof)
crates/core/src/mst/util.rs        key_height, common_prefix_len
crates/core/src/car.rs             CARv1 read/write
crates/core/src/repo.rs            Commit, WriteOp, Repo, verify_commit
crates/core/src/lease.rs           Lease, LeaseState, takeover
crates/core/src/rebase.rs          ProvisionalCommit, rebase
crates/core/tests/fixtures/*.json  vendored interop fixtures
crates/core/tests/*.rs             one integration test file per module
```

---

### Task 1: Workspace, clock, crypto and did:key

**Files:**
- Create: `Cargo.toml`, `crates/core/Cargo.toml`, `crates/core/src/{lib,clock,crypto,didkey}.rs`, `crates/core/tests/fixtures/{signature-fixtures,w3c_didkey_K256,w3c_didkey_P256}.json`, `crates/core/tests/fixtures/SOURCE.md`, `crates/core/tests/crypto.rs`
- Modify: `CLAUDE.md` (Status section: add the commands)

**Interfaces:**
- Produces:
  - `trait Clock: Send + Sync { fn now_micros(&self) -> u64; }`
  - `SystemClock`; `FakeClock::new(micros) / set(micros) / advance(micros)`
  - `enum KeyAlg { K256, P256 }`
  - `enum SigningKey`:
    - `generate(KeyAlg, &mut impl CryptoRngCore) -> SigningKey`
    - `from_bytes(KeyAlg, &[u8]) -> Result<SigningKey, CryptoError>`
    - `public() -> PublicKey`
  - `enum PublicKey`:
    - `verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), CryptoError>`
    - `to_did_key() -> String`
    - `from_did_key(&str) -> Result<PublicKey, CryptoError>`
    - `alg() -> KeyAlg`
  - `trait Signer { fn public(&self) -> PublicKey; fn sign(&self, msg: &[u8]) -> Result<[u8; 64], CryptoError>; }`, implemented for `SigningKey`
  - `fn normalize_der(alg: KeyAlg, der: &[u8]) -> Result<[u8; 64], CryptoError>`: DER to raw r‖s with low-S. Hardware signers in plan 3 use it.
  - `enum CryptoError { InvalidKey, InvalidSignature, HighS, BadLength, SignatureFault, UnsupportedDidKey }`

- [ ] **Step 1: Install the toolchain if missing.**
  Run `cargo --version`. If it fails:
  `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y`, then `source ~/.cargo/env`.
  Expected: a `cargo 1.x` version line.

- [ ] **Step 2: Create the workspace and vendor the fixtures.**
  - Root `Cargo.toml`: `[workspace] members = ["crates/*"] resolver = "2"`.
  - Download the three crypto fixture files from `bluesky-social/atproto-interop-tests` (`crypto/`) into `crates/core/tests/fixtures/`.
  - Record the repo commit SHA and the CC0 licence in `SOURCE.md`.

- [ ] **Step 3: Write the failing tests** in `crates/core/tests/crypto.rs`:

```rust
#[test] fn signature_fixtures_match_valid_flag() {
    // for each entry: key = PublicKey::from_did_key(publicKeyDid);
    // msg = base64url-nopad-decode(messageBase64); sig = base64-nopad-decode(signatureBase64)
    // assert_eq!(key.verify(&msg, &sig).is_ok(), entry.validSignature, "{}", entry.comment);
}
#[test] fn didkey_fixtures_roundtrip_k256_and_p256() {
    // for each entry: SigningKey::from_bytes(alg, hex(privateKeyBytesHex)).public().to_did_key() == publicDidKey
    // and PublicKey::from_did_key(publicDidKey).to_did_key() == publicDidKey
}
#[test] fn sign_is_low_s_compact_and_verifies() {
    // for both algs: sig = key.sign(b"hello"); assert_eq!(sig.len(), 64); key.public().verify(b"hello", &sig).unwrap();
}
#[test] fn sign_is_hedged_not_deterministic() {
    // two signatures of the same message differ; both verify
}
#[test] fn normalize_der_yields_verifiable_low_s() {
    // sign with p256 crate's raw API to get a DER signature (force high-S variant by negating s);
    // normalize_der(P256, der) verifies with PublicKey::verify
}
```

- [ ] **Step 4: Run them to make sure they fail.**
  Run: `cargo test -p pdsswarm-core --test crypto`
  Expected: compile errors (missing items).

- [ ] **Step 5: Implement `clock.rs`, `crypto.rs` and `didkey.rs`.**
  - **Signing:** hash with SHA-256, then use the curve crate's randomized prehash signer (`signature::hazmat::RandomizedPrehashSigner`) with an OS RNG, normalize S, and verify before returning.
  - **Verifying:** require exactly 64 bytes and reject when `normalize_s` would change the signature (`HighS`).
  - **did:key:** multicodec prefix `0xe7 0x01` (secp256k1-pub) or `0x80 0x24` (p256-pub), followed by the compressed SEC1 point, base58btc with the `z` multibase prefix.

- [ ] **Step 6: Run the tests to make sure they pass.**
  Run: `cargo test -p pdsswarm-core --test crypto`
  Expected: 5 passed.

- [ ] **Step 7: Add the commands to `CLAUDE.md`.**
  Replace the "Pre-code" status with:
  - build: `cargo build`
  - test: `cargo test`
  - one test: `cargo test -p pdsswarm-core --test <file> <name>`
  - lint: `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`

- [ ] **Step 8: Commit.**
  `git add -A && git commit -m "feat(core): hardened signing, did:key, clock"`

---

### Task 2: DAG-CBOR, CIDs and the block store

**Files:**
- Create: `crates/core/src/{dagcbor,blockstore}.rs`, `crates/core/tests/fixtures/data-model-fixtures.json`, `crates/core/tests/dagcbor.rs`

**Interfaces:**
- Produces:
  - `fn to_dag_cbor<T: Serialize>(v: &T) -> Result<Vec<u8>, EncodeError>`
  - `fn cid_for_cbor(bytes: &[u8]) -> Cid`: CIDv1, codec dag-cbor `0x71`, sha2-256.
  - `fn atjson_to_ipld(v: &serde_json::Value) -> Result<Ipld, EncodeError>`: maps `{"$link"}` to a CID and `{"$bytes"}` to bytes; floats are an error.
  - `trait BlockStore`:
    - `fn get(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StoreError>`
    - `fn put(&mut self, bytes: Vec<u8>) -> Result<Cid, StoreError>`: computes the CID with `cid_for_cbor`.
    - `fn put_raw(&mut self, cid: Cid, bytes: Vec<u8>) -> Result<(), StoreError>`: verifies the hash.
    - `fn has(&self, cid: &Cid) -> Result<bool, StoreError>`
  - `MemoryBlockStore` (a `BTreeMap`).

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn data_model_fixtures_cbor_and_cid() {
    // for each: ipld = atjson_to_ipld(json); bytes = to_dag_cbor(&ipld);
    // assert_eq!(base64_nopad(bytes), cbor_base64); assert_eq!(cid_for_cbor(&bytes).to_string(), cid);
}
#[test] fn put_raw_rejects_mismatched_hash() {
    // store.put_raw(cid_of(b"a"), b"b".to_vec()) is Err
}
```

- [ ] **Step 2: Run them to make sure they fail.**
  Run: `cargo test -p pdsswarm-core --test dagcbor`. Expected: compile errors.

- [ ] **Step 3: Implement `dagcbor.rs` and `blockstore.rs`** with `serde_ipld_dagcbor` and `ipld-core`.

- [ ] **Step 4: Run the tests to make sure they pass.**
  Run: `cargo test -p pdsswarm-core --test dagcbor`. Expected: all passed.

- [ ] **Step 5: Commit.**
  `git add -A && git commit -m "feat(core): dag-cbor, cid, block store"`

---

### Task 3: TID and seq generators

**Files:**
- Create: `crates/core/src/{tid,seq}.rs`, `crates/core/tests/tid_seq.rs`

**Interfaces:**
- Consumes: `Clock` (Task 1).
- Produces:
  - `struct Tid`:
    - `Ord` and `Display`
    - `parse(&str) -> Result<Tid, TidError>`
    - `micros(&self) -> u64`
    - `from_parts(micros: u64, clock_id: u16) -> Tid`
  - `TidGenerator::new(Arc<dyn Clock>, clock_id: u16)`:
    - `next(&mut self) -> Tid`
    - `next_after(&mut self, floor: &Tid) -> Tid`: strictly greater than both `floor` and every TID this generator has issued.
  - `SeqGenerator::new(Arc<dyn Clock>, writer: u8)`:
    - `next(&mut self) -> u64`
    - `with_floor(self, last: u64) -> Self`
- TID format:
  - 13 characters, alphabet `234567abcdefghijklmnopqrstuvwxyz`
  - value = `micros << 10 | clock_id`, with the top bit 0
  - `clock_id < 1024`

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn tid_roundtrip_and_sort() { /* from_parts(1_700_000_000_000_000, 7) parses back; string order == numeric order */ }
#[test] fn tid_monotonic_when_clock_steps_back() { // Review Focus 1
    // FakeClock at T; a = next(); clock.set(T - 5_000_000); b = next(); assert!(b > a);
}
#[test] fn tid_next_after_floor_in_future() { /* floor = from_parts(now + 60s, 0); next_after(&floor) > floor */ }
#[test] fn seq_formula_and_monotonic_on_clock_step_back() { // Review Focus 1
    // FakeClock 1000µs, writer 3: next() == 1000*256 + 3; clock.set(10); next() == 1000*256 + 3 + 256
}
#[test] fn seq_with_floor_never_goes_below() { /* with_floor(u64::MAX/2).next() > u64::MAX/2 */ }
```

- [ ] **Step 2: Run them to make sure they fail.**
  Run: `cargo test -p pdsswarm-core --test tid_seq`. Expected: compile errors.

- [ ] **Step 3: Implement `tid.rs` and `seq.rs`.**

- [ ] **Step 4: Run the tests to make sure they pass.**
  Run: `cargo test -p pdsswarm-core --test tid_seq`. Expected: 5 passed.

- [ ] **Step 5: Commit.**
  `git add -A && git commit -m "feat(core): tid and seq generators"`

---

### Task 4: Merkle Search Tree

**Files:**
- Create: `crates/core/src/mst/{mod,util}.rs`, `crates/core/tests/fixtures/{key_heights,common_prefix,commit-proof-fixtures}.json`, `crates/core/tests/mst.rs`

**Interfaces:**
- Consumes: `BlockStore`, `cid_for_cbor`, `to_dag_cbor`.
- Produces:
  - `fn key_height(key: &str) -> u8`: leading zero bits of SHA-256(key), divided by 2.
  - `fn common_prefix_len(a: &str, b: &str) -> usize`: counted in bytes.
  - `struct Mst`: immutable. Every op returns a new `Mst` and writes the new nodes to the store.
    - `Mst::create(store) -> Result<Mst, MstError>`
    - `Mst::load(root: Cid) -> Mst`
    - `add(&self, store, key: &str, value: Cid) -> Result<Mst, MstError>`: `Err(KeyExists)` if the key is present.
    - `update(..)`: `Err(KeyMissing)` if the key is absent.
    - `delete(&self, store, key) -> Result<Mst, MstError>`
    - `get(&self, store, key) -> Result<Option<Cid>, MstError>`
    - `root(&self) -> Cid`
    - `entries(&self, store) -> Result<Vec<(String, Cid)>, MstError>`
    - `diff(&self, store, newer: &Mst) -> Result<Vec<KeyChange>, MstError>`, where `KeyChange { key: String, old: Option<Cid>, new: Option<Cid> }`, sorted by key.
    - `covering_proof(&self, store, key: &str) -> Result<BTreeSet<Cid>, MstError>`: the node CIDs needed to prove that the key is present or absent, including neighbour nodes. Mirror `@atproto/repo`'s covering-proof logic (`mst.getCoveringProof`), which the fixtures were generated from.
- Node encoding follows the ATproto repo spec: node `{l, e: [{p, k, v, t}]}`, keys prefix-compressed, `k` as bytes.

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn key_heights_fixture() { /* key_height(key) == height for each entry */ }
#[test] fn common_prefix_fixture() { /* common_prefix_len(left, right) == len */ }
#[test] fn commit_proof_fixture_roots() {
    // for each of the 6 entries: build Mst from `keys` all mapped to leafValue → root == rootBeforeCommit;
    // apply adds (value leafValue) then dels → root == rootAfterCommit
}
#[test] fn commit_proof_fixture_blocks() {
    // union of after.covering_proof(k) for k in adds ∪ dels == set(blocksInProof)
}
#[test] fn diff_reports_add_update_delete() { /* three changes, sorted, with correct old/new */ }
#[test] fn insertion_order_does_not_change_root() { /* same keys inserted forward vs reversed → equal root() */ }
```

- [ ] **Step 2: Run them to make sure they fail.**
  Run: `cargo test -p pdsswarm-core --test mst`. Expected: compile errors.

- [ ] **Step 3: Implement `mst/util.rs`, then `mst/mod.rs`.**
  Get the fixture roots passing before working on `covering_proof`.

- [ ] **Step 4: Run the tests to make sure they pass.**
  Run: `cargo test -p pdsswarm-core --test mst`. Expected: 6 passed.

- [ ] **Step 5: Commit.**
  `git add -A && git commit -m "feat(core): merkle search tree with diff and covering proofs"`

---

### Task 5: CAR files

**Files:**
- Create: `crates/core/src/car.rs`, `crates/core/tests/car.rs`

**Interfaces:**
- Produces:
  - `fn write_car(roots: &[Cid], blocks: impl IntoIterator<Item = (Cid, Vec<u8>)>) -> Vec<u8>`: CARv1, header `{version: 1, roots}` in DAG-CBOR, varint-length-prefixed sections.
  - `fn read_car(bytes: &[u8]) -> Result<(Vec<Cid>, Vec<(Cid, Vec<u8>)>), CarError>`: verifies every block's hash and rejects a block whose hash doesn't match.

- [ ] **Step 1: Write the failing tests:** `roundtrip_preserves_roots_and_blocks`, `read_rejects_tampered_block` (flip one byte in a block, expect `Err(CarError::HashMismatch)`), `read_rejects_truncated`.

- [ ] **Step 2: Run them to make sure they fail.**
  Run: `cargo test -p pdsswarm-core --test car`. Expected: compile errors.

- [ ] **Step 3: Implement `car.rs`.**

- [ ] **Step 4: Run the tests to make sure they pass.**
  Run: `cargo test -p pdsswarm-core --test car`. Expected: 3 passed.

- [ ] **Step 5: Commit.**
  `git add -A && git commit -m "feat(core): CARv1 read/write"`

---

### Task 6: Repo commits

**Files:**
- Create: `crates/core/src/repo.rs`, `crates/core/tests/repo.rs`

**Interfaces:**
- Consumes: `Signer`, `PublicKey`, `Tid`, `Mst`, `BlockStore`, `atjson_to_ipld`, `write_car`.
- Produces:
  - `struct Commit { did: String, version: u8 /* 3 */, data: Cid, rev: Tid, prev: Option<Cid>, sig: Vec<u8> }`
    - Field names are serialized exactly as shown.
    - The signature covers the DAG-CBOR of the commit without `sig`.
  - `enum WriteOp`:
    - `Create { collection: String, rkey: String, record: Ipld }`
    - `Update { .. }` (same fields)
    - `Delete { collection: String, rkey: String }`
    - `WriteOp::path() -> String` returns `"{collection}/{rkey}"`.
  - `struct Repo { did, head: Cid, commit: Commit, mst: Mst }`:
    - `Repo::create(store, did: &str, signer: &dyn Signer, rev: Tid) -> Result<Repo, RepoError>`
    - `Repo::load(store, head: Cid) -> Result<Repo, RepoError>`
    - `apply_writes(&self, store, ops: &[WriteOp], signer: &dyn Signer, rev: Tid) -> Result<(Repo, CommitDiff), RepoError>`
    - `export_car(&self, store) -> Result<Vec<u8>, RepoError>`: the full repo.
  - `struct CommitDiff { commit: Cid, rev: Tid, prev_data: Cid, ops: Vec<KeyChange>, blocks: BTreeSet<Cid> }`: `blocks` holds the new nodes and records plus the covering proofs.
  - `fn verify_commit(store, commit_cid: &Cid, key: &PublicKey) -> Result<Commit, RepoError>`
  - `RepoError` includes:
    - `RevNotIncreasing { current: Tid, proposed: Tid }`
    - `BadSignature`
    - `Mst(MstError)`
    - `Store(StoreError)`

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn create_then_apply_and_verify() {
    // create; apply Create(app.bsky.feed.post, tid, {"text":"hi"}); verify_commit(head, key.public()) is Ok;
    // repo.mst.get("app.bsky.feed.post/<rkey>") == Some(record cid)
}
#[test] fn rev_must_strictly_increase() { /* apply with rev == current rev → Err(RevNotIncreasing) */ }
#[test] fn verify_rejects_wrong_key() { /* other key → Err(BadSignature) */ }
#[test] fn export_car_roundtrips_into_fresh_store() {
    // read_car(export) into new MemoryBlockStore; Repo::load(root) has the same entries
}
#[test] fn diff_blocks_invert_to_prev_data() {
    // sync 1.1 check: starting from only diff.blocks, applying inverse of diff.ops to the new MST yields prev_data
}
```

- [ ] **Step 2: Run them to make sure they fail.**
  Run: `cargo test -p pdsswarm-core --test repo`. Expected: compile errors.

- [ ] **Step 3: Implement `repo.rs`.**

- [ ] **Step 4: Run the tests to make sure they pass.**
  Run: `cargo test -p pdsswarm-core --test repo`. Expected: 5 passed.

- [ ] **Step 5: Commit.**
  `git add -A && git commit -m "feat(core): signed repo commits, verify, export"`

---

### Task 7: Signing leases

**Files:**
- Create: `crates/core/src/lease.rs`, `crates/core/tests/lease.rs`

**Interfaces:**
- Consumes: `Signer`, `PublicKey::from_did_key`, `Tid`, `Clock`, `to_dag_cbor`.
- Produces:
  - `struct LeaseBody { did: String, holder: String, epoch: u64, not_before: u64, expires: u64, last_rev: Option<Tid>, issuer: String /* did:key */ }`
    - Times are unix microseconds.
  - `struct Lease { body: LeaseBody, sig: Vec<u8> }`
    - `Lease::sign(body, signer: &dyn Signer) -> Result<Lease, LeaseError>`: the signature covers `to_dag_cbor(&body)`.
    - `verify(&self, rotation_keys: &[String]) -> Result<(), LeaseError>`: the issuer must be in `rotation_keys` and the signature must be valid.
  - `struct LeaseConfig { length_micros: u64, skew_margin_micros: u64 }`
    - Constants `DEFAULT_LEASE_NO_RENEWER = 86_400_000_000` and `DEFAULT_LEASE_WITH_RENEWER = 900_000_000`.
    - Default `skew_margin_micros = 30_000_000`. This is the plan's call; the spec leaves it to the builder.
  - `struct HolderInfo { holder_id: String, is_primary: bool }`
  - `struct LeaseState`:
    - `LeaseState::new(did, rotation_keys: Vec<String>, cfg)`
    - `accept(&mut self, lease: Lease) -> Result<(), LeaseError>`: verifies the lease and requires `epoch > highest_epoch`.
    - `may_sign(&self, holder_id: &str, now: u64) -> bool`: true when `not_before <= now < expires - skew`.
    - `takeover(&mut self, me: &HolderInfo, now: u64, signer: &dyn Signer) -> Result<Lease, LeaseError>`
      - Requires `me.is_primary`, `now >= expires + skew` and `signer.public()` in `rotation_keys`.
      - Issues `epoch = highest + 1`, `not_before = now`, `expires = now + length`, `holder = me.holder_id`.
    - `issue(&mut self, holder: &str, now: u64, signer: &dyn Signer) -> Result<Lease, LeaseError>`: the online grant or renewal path. Same epoch rule, with the signer in `rotation_keys`.
  - `LeaseError` includes:
    - `StaleEpoch { got: u64, highest: u64 }`
    - `UnknownIssuer`
    - `BadSignature`
    - `NotPrimary`
    - `NotExpired { until: u64 }`

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn holder_may_sign_only_inside_window_minus_skew() { /* now = expires - skew - 1 → true; now = expires - skew → false; now < not_before → false */ }
#[test] fn other_holder_may_not_sign() { /* may_sign("runtime-b", now) false when lease holder is "runtime-a" */ }
#[test] fn stale_or_replayed_lease_rejected() { // Review Focus 2
    // accept epoch 5; accept epoch 4 → Err(StaleEpoch); accept the same epoch-5 lease again → Err(StaleEpoch); may_sign unchanged
}
#[test] fn lease_from_unknown_issuer_rejected() { /* issuer key not in rotation_keys → Err(UnknownIssuer) */ } // Review Focus 3
#[test] fn non_primary_cannot_take_over() { /* is_primary=false, after expiry → Err(NotPrimary) */ } // Review Focus 3
#[test] fn primary_takeover_waits_for_expiry_plus_skew() {
    // now = expires + skew - 1 → Err(NotExpired); now = expires + skew → Ok, epoch = highest + 1, holder = me
}
#[test] fn defaults_match_spec() { /* DEFAULT_LEASE_NO_RENEWER == 24h µs; DEFAULT_LEASE_WITH_RENEWER == 15min µs */ }
```

- [ ] **Step 2: Run them to make sure they fail.**
  Run: `cargo test -p pdsswarm-core --test lease`. Expected: compile errors.

- [ ] **Step 3: Implement `lease.rs`.**

- [ ] **Step 4: Run the tests to make sure they pass.**
  Run: `cargo test -p pdsswarm-core --test lease`. Expected: 7 passed.

- [ ] **Step 5: Commit.**
  `git add -A && git commit -m "feat(core): signing lease state machine"`

---

### Task 8: Rebasing offline commits

**Files:**
- Create: `crates/core/src/rebase.rs`, `crates/core/tests/rebase.rs`

**Interfaces:**
- Consumes: `Repo`, `WriteOp`, `Mst::diff`, `TidGenerator::next_after`, `verify_commit`, `Signer`.
- Produces:
  - `struct ProvisionalCommit { ops: Vec<(WriteOp, u64 /* op time, µs */)>, rev: Tid }`: a commit signed by the device while it was cut off.
  - `struct OverwrittenRecord { path: String, cid: Option<Cid>, time: u64, side: Side }`, where `enum Side { Local, Remote }`.
  - `struct RebaseResult { repo: Repo, commits: Vec<CommitDiff>, overwritten: Vec<OverwrittenRecord> }`
  - `fn rebase(store, base: Cid, remote_head: Cid, remote_key: &PublicKey, offline: &[ProvisionalCommit], signer: &dyn Signer, tids: &mut TidGenerator) -> Result<RebaseResult, RebaseError>`
- Algorithm (not fixed by the signature):
  1. Verify each remote commit from `remote_head` back to `base` with `remote_key`, following `prev`.
  2. Build `remote_touched: path -> (rev micros, new cid)` from the `Mst::diff` of consecutive commits. The newest touch wins.
  3. Starting at the remote head, replay the offline ops in order. For an op on a path in `remote_touched`:
     - **The remote state already equals the op's result** (same CID, or both deleted): skip it. This makes rebase idempotent.
     - **Otherwise, the later time wins.** If the remote wins, skip the op and record `Side::Local` in `overwritten`. If the local op wins, apply it, converting it to `Create` / `Update` / `Delete` to match the remote state, and record the remote version as `Side::Remote`.
  4. Emit one new commit per non-empty provisional commit, with `rev = tids.next_after(previous rev)`.
- `RebaseError` includes `BrokenRemoteChain`, `BaseNotAncestor`, `Repo(RepoError)`.

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn disjoint_changes_merge_linearly() {
    // remote adds post A; offline adds post B → result has A and B; commits chain prev → remote_head; every commit verifies; revs increase
}
#[test] fn record_cids_unchanged_by_rebase() { /* offline record's CID before == after */ }
#[test] fn offline_update_vs_remote_delete_later_wins() { // Review Focus 4
    // remote deletes X at t=10; offline updates X at t=20 → X present with offline value; overwritten has Side::Remote entry
    // and the mirror case (offline t=5) → X absent; overwritten has Side::Local entry with the offline CID
}
#[test] fn rebase_is_idempotent_after_partial_push() { // Review Focus 5
    // remote tail already contains offline op 1 (same CID); rebase applies only op 2; no duplicate; overwritten empty
}
#[test] fn rejects_forged_remote_chain() { /* remote commit signed by another key → Err(BrokenRemoteChain) */ }
#[test] fn rejects_base_not_ancestor() { /* base not reachable from remote_head → Err(BaseNotAncestor) */ }
```

- [ ] **Step 2: Run them to make sure they fail.**
  Run: `cargo test -p pdsswarm-core --test rebase`. Expected: compile errors.

- [ ] **Step 3: Implement `rebase.rs`.**

- [ ] **Step 4: Run the tests to make sure they pass.**
  Run: `cargo test -p pdsswarm-core --test rebase`. Expected: 6 passed.

- [ ] **Step 5: Run the full suite and lints.**
  Run: `cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check`
  Expected: all pass, no warnings.

- [ ] **Step 6: Commit.**
  `git add -A && git commit -m "feat(core): rebase provisional offline commits"`

---

## Final-review amendments (binding)

Source: `.superpowers/sdd/2026-12-12-core-engine/final-review.md` (review of `main..43b0878`). Probe tests are in the scratchpad; port each one into the crate's tests as the failing-first test for its fix.

- **F-B1. Release stops signing.** Add a holder-side `release(&mut self, holder_id, signer) -> Result<Release, LeaseError>` that signs the release *and* clears the monotonic deadline. `may_sign` is false whenever `released` is set.
- **F-B2/B3. The recovered window can only grow** (spec § Several devices: unknown state waits `length + skew` from first start, with no exception).
  - `set_rotation_keys` that changes the primary puts the state into recovered mode with `recovered_at = now`; it takes `now`.
  - While `now < recovered_at + length + skew`, `issue` to *any* holder returns `NotExpired`, renewals included: a recovered issuer cannot tell a live holder from a replayed lease.
  - A lease seen in the window only extends it: `until = max(recovered_at + length + skew, seen.expires + skew)`.
  - The escape hatch during the window is F-S5.
  - The amendment text "until a lease is seen" is withdrawn.
- **F-B4/N1. Positive identification of "ours" in rebase**, replacing R1's value match.
  - `rebase` takes `pushed: &BTreeMap<Cid, usize>`: the rebased commit CIDs this device pushed earlier, mapped to their provisional-commit index (returned by the earlier `RebaseResult`, which gains `pushed: BTreeMap<Cid, usize>`).
  - Remote commits in `pushed` are ours: their touches carry the original op times, and their provisional commits are skipped on re-run.
  - Every other remote touch is the runtime's, deletes included.
  - Port `probe_remote_delete_mistaken_for_ours` and `probe_full_rerun_reports_spurious_overwrite` as tests; the latter must report no overwritten entries.
- **F-B5.** In `verify_and_apply`, every Create/Update `op.cid` must be in the event's blocks or already in the store; otherwise `MissingBlock(cid)`.
- **F-S1.** The issuer tracks `max_expires` over every lease issued since the last hand-over, and waits on that. It also refuses to issue with `now < current.not_before`.
- **F-S2.** In `verify_and_apply`: if `commit.prev` is `Some`, it must equal `current.head`, else `PrevMismatch`. `ev.since`, if present, must equal the current rev.
- **F-S3.** `verify_and_apply` takes `clock: &dyn Clock` and rejects `rev > now + MAX_FUTURE_SKEW` with `SyncError::FutureRev`.
- **F-S4.** Validate the collection NSID and the record key per the atproto specs (record key: charset `A-Za-z0-9._:~-`, 1–512 chars, not `.` or `..`), in `apply_writes` and in MST `put`, and validate MST key syntax on read. This includes the interop syntax fixtures (`syntax/nsid_*`, `syntax/recordkey_*`) if present upstream.
- **F-S5. Fast failover** (Ian, 2026-12-12). `rotate_repo_key(&mut self, new_key: PublicKey, now)`, called after the PLC update is confirmed:
  - it records the new repo key;
  - it ends the current lease's claim, because the old holder's commits no longer verify;
  - it lets the primary issue to a new holder immediately, overriding the recovered window too: commits made under the old key can no longer be accepted.
  - Test it.
- **F-S6.** Rebase requires the oldest remote commit's rev to be greater than the base rev, else `BrokenRemoteChain`.
- **Notes:** fix N2 (names and comments that overclaim). N3 (liveness), N4 (plan 2 supplies the seq floor), N5 (release key, covered by S5's rotation) and N6 go into the ledger as accepted, with these reasons.

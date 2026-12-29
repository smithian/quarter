# Cloud Runtime Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `crates/runtime`, a single-account ATproto PDS server built on `pdsswarm-core`. It is bucket-backed and lease-gated, and it serves apps, the firehose and the device control channel.

**Architecture:** One tokio/axum binary. Durable state is an object-store bucket laid out as an append-only event log plus snapshots, and a `head` object written with a conditional put. The full repo's blocks are kept in memory, hydrated at boot from the bucket. A single writer task turns writes into commits through core, persists them, then broadcasts them. Commit signing is gated by core's `LeaseState`. The repo key arrives sealed (HPKE) inside a lease grant on a `/control/v1/*` channel the device drives, and lives in memory only.

**Tech stack:**
- `tokio`, `axum` (with `ws`), `tower-http`
- `object_store` (S3, local filesystem, in-memory)
- `reqwest` (PLC resolution, AppView proxy)
- `hpke` (X25519-HKDF-SHA256 / ChaCha20Poly1305)
- `argon2`, `hmac` + `sha2` (session JWTs)
- `serde`, `serde_json`, `serde_ipld_dagcbor`
- `pdsswarm-core`

**Spec:** `docs/superpowers/specs/2026-12-12-sovereign-pds-design.md`. The key decisions dated 2026-12-13 are in § Runtime.

**Roadmap.** This is plan 2 of the series:
- **2b:** the OAuth 2.1 authorization server with DPoP. It is split out because it is a separate subsystem.
- **3:** the macOS device daemon.
- **4:** provisioning, failover and the rebuild test.
- **5:** migration.
- **6:** the watchtower.

Until 2b lands, apps authenticate with password sessions (`createSession`), which Bluesky clients support.

## Global Constraints

- **The runtime never holds a rotation key** and never signs PLC operations.
- **The repo signing key exists only in process memory.** It is never written to the bucket, the disk or logs. `Debug` for any type holding it must redact it.
- **A commit is signed only when** `LeaseState::may_sign(instance_id, clock, Some(&head_rev))` is true at the moment of signing.
- **Service-auth JWTs may be signed with the in-memory key whether or not the lease is valid** (spec § Runtime, decided 2026-12-13).
- **After a restart the runtime holds no key** until a device delivers a lease grant. It never restores a key from anywhere.
- **Firehose seqs** come from `core::seq::SeqGenerator`, floored at the bucket's last seq (`max(last + 1, unix_micros)`). They never go backwards across restarts or rebuilds.
- **A commit is visible** (in XRPC reads or on the firehose) only after its log entry and the `head` update have both succeeded in the bucket.
- **Holder identity is per process.** `instance_id` is 16 random bytes generated at boot (base32), so two runtimes on one hostname can never share a lease. It is not derived from the DID, the hostname or the machine.
- **The control channel lives under `/control/v1/`**, not `/xrpc/`: it is not a public lexicon.
- **Tests never touch real network state.** PLC, the AppView and relays are mocks (CLAUDE.md stop conditions).
- **Done** (CLAUDE.md):
  - the tests pass;
  - `scripts/tranche-guard.sh main HEAD` is green;
  - `cargo mutants` leaves no unexplained survivor in `crates/runtime/src/{writer,control,push}.rs`, the code where a bug could fork the repo.

## Calls made in this plan (the spec leaves them to the builder)

- **Bucket layout:**
  - `head`: JSON `{commit, rev, seq, snapshot}`, written with `PutMode::Update(etag)`, or `Create` for the first write.
  - `log/{seq:020}`: one DAG-CBOR `LogEntry` per firehose event.
  - `snap/{rev}.car`: a full-repo CAR.
  - `blobs/{cid}`
  - `account/state.json`: preferences, settings and the password hash.
  - `secrets/session-hmac`

  The log is append-only, so a device can mirror the bucket by copying objects.
- **Rebuild source:** the runtime is hydrated by the device (`/control/v1/hydrate`), never by `createAccount`, because the device creates the DID itself. A brand-new account is hydrated with a one-commit repo the device built.
- **Device authentication.** A control request is authenticated by one of:
  - its own signed payload (a lease, a release request, a commit chain), or
  - a *device token*: a JWT (ES256K) signed with the repo key, with `aud` = `https://{hostname}`, `lxm` = the control path, `exp` ≤ 60 s and a `jti` that is never reused within its lifetime.

  A device token proves possession of the repo key, which only the user's devices and leased runtimes hold.
- **Key delivery:** HPKE-sealed to the process's ephemeral X25519 key, which is published with `instance_id` at `/control/v1/identity`. TLS alone would expose the key to any TLS-terminating proxy or CDN. The info string is `"pdsswarm.key-grant.v1" ‖ instance_id ‖ lease epoch`.
- **Write rejection without a lease:** HTTP 503, `{"error":"RepoReadOnly","message":"no valid signing lease"}`.
- **Sessions:**
  - access JWTs are HS256, valid 2 h;
  - refresh JWTs are HS256, valid 90 d, with rotation;
  - the HMAC secret lives in the bucket.

  A rebuild from the device alone makes a new secret, so apps sign in again, as the spec accepts.
- **Blob GC:** none in this plan. Blobs are kept (sovereignty-safe).
- **Default AppView:** `did:web:api.bsky.app#bsky_appview`, configurable. Tests use a mock.

## Review Focus

1. **Two runtimes on one hostname** during a failover, both alive. Only the lease holder signs. If the bucket is shared, the stale one's `head` write fails its etag check, and it neither serves nor broadcasts that commit. → Task 2, Task 4.
2. **A restart in the middle of a lease.** The runtime comes back with no key and no lease, writes return `RepoReadOnly`, reads and the firehose work, and the first new seq is above every seq before the restart. → Task 2, Task 11.
3. **A firehose cursor in the future, or older than retention.** Future: an error frame `FutureCursor`, then the socket closes. Too old: an info frame `OutdatedCursor`, then replay from the oldest retained event. → Task 8.
4. **A push of offline commits** that arrives while the runtime's own lease is still valid, carries a stale device lease, or does not chain from the current head. It is rejected and nothing is written or emitted. → Task 9.
5. **Concurrent writes.** Two simultaneous `createRecord`s both commit, with strictly increasing revs and no lost write. A failed bucket write fails the request and leaves in-memory state unchanged. → Task 2, Task 6.

---

## File Structure

```
crates/runtime/Cargo.toml
crates/runtime/src/
  main.rs          binary: config from env, build AppState, serve
  lib.rs           AppState, router assembly
  config.rs        Config { did, hostname, plc_url, appview, bucket, lease_cfg }
  bucket.rs        Bucket: head/log/snapshot/blob/account I/O over object_store
  repo_state.rs    RepoState: in-memory blocks + Repo + seq; boot from bucket
  writer.rs        Writer: the single write path (lease gate → commit → persist → broadcast)
  identity.rs      DidResolver trait, PlcResolver, MockResolver; DidData
  control.rs       /control/v1: identity, hydrate, grant, release, refresh-identity, account-state, blob
  keyslot.rs       KeySlot: in-memory repo key; HPKE open; redacted Debug
  auth.rs          sessions (argon2, HS256), device tokens, service-auth JWT (ES256K)
  xrpc/mod.rs      error type, router
  xrpc/server.rs   describeServer, createSession, refreshSession, getSession, deleteSession, getServiceAuth
  xrpc/repo.rs     createRecord, putRecord, deleteRecord, applyWrites, getRecord, listRecords, describeRepo, uploadBlob
  xrpc/sync.rs     getRepo, getRecord, getBlob, listBlobs, getLatestCommit, getRepoStatus, listRepos
  firehose.rs      event frames, broadcast, subscribeRepos (backfill + live)
  push.rs          /control/v1/push: offline-commit ingest
  proxy.rs         atproto-proxy forwarding, preferences
crates/runtime/tests/
  support/mod.rs   TestDevice (keys, leases, sealing, device tokens), MockPlc, MockAppView, spawn_runtime
  bucket.rs  writer.rs  control.rs  sessions.rs  repo_xrpc.rs  blobs.rs  firehose.rs  push.rs  proxy.rs  e2e.rs
```

---

### Task 1: Crate, config and bucket

**Files:**
- Create: `crates/runtime/{Cargo.toml,src/lib.rs,src/config.rs,src/bucket.rs}`, `crates/runtime/tests/bucket.rs`
- Modify: the root `Cargo.toml` (workspace member)

**Interfaces:**
- Produces:
  - `struct Bucket { store: Arc<dyn ObjectStore> }`
    - `Bucket::memory()`, `Bucket::new(store)`
  - `struct Head { commit: Cid, rev: Tid, seq: u64, snapshot: String }`
    - `read_head(&self) -> Result<Option<(Head, ETag)>, BucketError>`
    - `write_head(&self, head: &Head, prev: Option<&ETag>) -> Result<ETag, BucketError>`. It is conditional: with `None` it must not exist; with `Some(e)` it must match. On a mismatch it returns `BucketError::HeadMoved`.
  - `struct LogEntry { seq: u64, time: String /* RFC 3339 */, kind: LogEntryKind }`, where `enum LogEntryKind { Commit(CommitEvent), Sync { did, blocks, rev }, Identity { did, handle }, Account { did, active, status } }`. It is serialized as DAG-CBOR.
    - `append_log(&self, seq: u64, e: &LogEntry)`: create-only, so a duplicate seq is `BucketError::Exists`.
    - `read_log_from(&self, seq_exclusive: u64) -> Result<Vec<LogEntry>, BucketError>`
    - `oldest_seq(&self)`
  - `put_snapshot(&self, rev: &Tid, car: Vec<u8>) -> String /* key */`, `get_snapshot(&self, key)`
  - `put_blob(&self, cid, bytes)`, `get_blob(&self, cid)`, `list_blobs(&self, cursor, limit)`
  - `get_account_state` / `put_account_state` (JSON)
  - `session_secret(&self) -> [u8; 32]`: created on first read.
  - `Config` (from env: `PDSSWARM_DID`, `_HOSTNAME`, `_PLC_URL`, `_APPVIEW`, `_BUCKET_URL`, `_LEASE_*`)

- [ ] **Step 1: Write the failing tests** in `tests/bucket.rs`:
  - `head_create_then_conditional_update`: the first write with `None` succeeds; a second `None` gives `HeadMoved`; an update with a stale etag gives `HeadMoved`; an update with the current etag succeeds.
  - `log_append_is_create_only_and_ordered`: append seqs 5, 9, 7; `read_log_from(0)` returns 5, 7, 9; re-appending 7 gives `Exists`; `read_log_from(7)` returns `[9]`.
  - `log_entries_roundtrip_dagcbor`: every variant.
  - `session_secret_is_stable`: two reads are equal.
  - `config_from_env_requires_did_and_hostname`
- [ ] **Step 2:** Run `cargo test -p pdsswarm-runtime --test bucket`. Expected: compile errors.
- [ ] **Step 3:** Implement. The key layout is as stated in the plan's calls. Zero-padded seqs make lexical order numeric.
- [ ] **Step 4:** Run the same command. Expected: 5 passed.
- [ ] **Step 5:** `git add -A && git commit -m "feat(runtime): crate, config, bucket layout"`

### Task 2: Repo state and the single writer

**Files:**
- Create: `src/repo_state.rs`, `src/writer.rs`, `tests/writer.rs`
- Modify: `crates/core/src/dagcbor.rs`, adding `cid_for_raw(bytes) -> Cid` (CIDv1, raw `0x55`, sha2-256) and its test in core's `tests/dagcbor.rs`.

**Interfaces:**
- Consumes: `Repo`, `WriteOp`, `CommitDiff::to_event`, `TidGenerator`, `SeqGenerator`, `MemoryBlockStore`, `read_car`, `write_car`, `Bucket`.
- Produces:
  - `struct RepoState { did, store: MemoryBlockStore, repo: Option<Repo>, last_seq: u64 }`
    - `RepoState::boot(bucket, did) -> Result<RepoState, BootError>`: load `head`, load its snapshot CAR, then apply the log entries after it (commits by `put_many` of their CAR blocks), checking that the final commit CID equals `head.commit`.
  - `struct Writer` (behind `tokio::sync::Mutex`):
    - `Writer::new(state, bucket, clock, keyslot, lease: Arc<Mutex<LeaseState>>, instance_id, events: broadcast::Sender<Arc<LogEntry>>, snapshot_every: u64)`
    - `apply(&self, ops: Vec<WriteOp>) -> Result<CommitOutcome, WriteError>`
    - `emit(&self, e: LogEntryKind) -> Result<u64, WriteError>`: for `#identity`, `#account` and `#sync`.
  - `CommitOutcome { commit: Cid, rev: Tid, seq: u64, results: Vec<(String /* uri */, Option<Cid>)> }`
  - `WriteError`: `ReadOnly`, `NotHydrated`, `HeadMoved`, `Repo(RepoError)`, `Tid(TidError)`, `Bucket(..)`
- **`apply` order (fixed):**
  1. Take the lock.
  2. Get the key from `keyslot`; none → `ReadOnly`.
  3. `lease.may_sign(instance_id, clock, Some(&head.rev))`; false → `ReadOnly`.
  4. `rev = tids.next_after(&head.rev)`.
  5. `repo.apply_writes` into a scratch overlay of the store.
  6. Build the event.
  7. `seq = seqgen.next()`.
  8. `append_log`.
  9. `write_head(.., Some(etag))`.
  10. Only now merge the overlay into the store, swap `repo` and the etag, and broadcast.

  Any failure in steps 4–9 leaves memory untouched. `HeadMoved` additionally marks the writer *fenced*: every later `apply` returns `HeadMoved` until a reboot, because another writer owns the bucket.
- The seq generator is built `with_floor(head.seq)` at boot.
- **Snapshots.** After every 1,000th commit, the writer writes `snap/{rev}.car` and points `head.snapshot` at it, inside the same conditional `write_head`, so boot replays at most 1,000 log entries. Log entries are never deleted in this plan: retention GC waits for the device replica to confirm its cursor (plan 3).

- [ ] **Step 1: Write the failing tests** (with a stub keyslot and a lease issued by a test primary key):
  - `boot_replays_log_after_snapshot`: hydrate a snapshot, apply 3 writes, re-`boot` from the same bucket; the head and every record match.
  - `write_without_key_or_lease_is_read_only`: no key gives `ReadOnly`; a key with an expired lease gives `ReadOnly`; nothing is appended.
  - `concurrent_writes_serialize`: 20 `createRecord`s are spawned at once; all succeed, the revs strictly increase, and 20 records are present. *(Review Focus 5)*
  - `head_conflict_fences_writer_and_hides_commit`: a second writer on the same bucket commits first, so the first gets `HeadMoved`; its record is not readable from its state and not broadcast; a later `apply` also gives `HeadMoved`. *(Review Focus 1)*
  - `bucket_failure_leaves_state_unchanged`: an object store that fails `put` on `head` makes the error propagate; the in-memory head is unchanged.
  - `boot_uses_latest_snapshot`: the snapshot interval is set to 2 for the test; after 5 writes, boot loads the snapshot at commit 4 and replays 1 entry.
  - `seq_never_goes_backwards_across_reboot`: write, reboot with the `FakeClock` set an hour *earlier*, write; the second seq is greater than the first. *(Review Focus 2)*
- [ ] **Step 2:** Run `cargo test -p pdsswarm-runtime --test writer`. Expected: compile errors.
- [ ] **Step 3:** Implement. The overlay is a `MemoryBlockStore` checked before the base store; merging it is `put_many`.
- [ ] **Step 4:** Expected: 7 passed, plus core's new `cid_for_raw` test.
- [ ] **Step 5:** `git add -A && git commit -m "feat(runtime): repo state boot and single lease-gated writer"`

### Task 3: DID resolution

**Files:**
- Create: `src/identity.rs`, plus `tests/support/mod.rs` (`MockPlc` only, for now)

**Interfaces:**
- Produces:
  - `struct DidData { did, rotation_keys: Vec<String>, atproto_key: String /* did:key */, handle: Option<String>, pds_endpoint: Option<String> }`
  - `#[async_trait] trait DidResolver: Send + Sync { async fn resolve(&self, did: &str) -> Result<DidData, ResolveError>; }`
  - `PlcResolver { base_url, http }` reads `GET {plc}/{did}/data`. That is PLC's operation-state view, which carries `rotationKeys`, `verificationMethods.atproto`, `alsoKnownAs` and `services.atproto_pds.endpoint`.
  - `MockPlc`: an axum server whose `set(did, DidData)` mutates the served state.
- `handle` is the first `at://` entry of `alsoKnownAs`, minus its prefix.

- [ ] **Step 1: Tests:**
  - `resolves_plc_data_shape`: a recorded `/data` JSON fixture in `tests/fixtures/plc-data.json`. Write it from the PLC directory docs' example shape; do not fetch a real DID.
  - `missing_atproto_key_is_error`
  - `mock_plc_update_is_seen`
- [ ] **Step 2–4:** `cargo test -p pdsswarm-runtime --test identity`. Expected: 3 passed.
- [ ] **Step 5:** `git commit -m "feat(runtime): did resolution"`

### Task 4: Control channel: identity, grant, release, refresh

**Files:**
- Create: `src/keyslot.rs`, `src/control.rs`, `src/auth.rs` (device tokens only, for now), `tests/control.rs`
- Modify: `tests/support/mod.rs`, adding `TestDevice`:
  - it holds a primary P-256 rotation key, a K-256 repo key and a `LeaseState`;
  - `grant(&runtime_identity) -> GrantRequest`, `renew()`, `device_token(lxm)`.

**Interfaces:**
- Produces:
  - `GET /control/v1/identity` → `{instance_id, hpke_pub (base64url), did, needs_lease: bool, holder_epoch: Option<u64>}`
  - `POST /control/v1/grant`, body `{lease: Lease, sealed_key: Option<{enc, ct}>}` (DAG-JSON-style JSON):
    1. `lease.body.holder` must equal `instance_id`.
    2. `LeaseState::accept`.
    3. If `sealed_key` is present: HPKE-open it with info `"pdsswarm.key-grant.v1" ‖ instance_id ‖ epoch`, require the key's did:key to equal `DidData.atproto_key`, and store it in `KeySlot`.

    A renewal omits `sealed_key`. A grant to a runtime with an empty `KeySlot` and no `sealed_key` gives `400 KeyRequired`.
  - `POST /control/v1/release` (device token): calls `LeaseState::release(instance_id, key)` and returns the `Release`. After this, `may_sign` is false.
  - `POST /control/v1/refresh-identity` (device token):
    - re-resolve the DID;
    - on a rotation-keys change, call `set_rotation_keys(keys, now)`;
    - on an atproto-key change, call `rotate_repo_key(new, now)` and **clear `KeySlot`**, so the old key can no longer sign anything (spec § Provisioning, fast failover).
  - `struct KeySlot`: `put(SigningKey)`, `signer() -> Option<Arc<SigningKey>>`, `clear()`. `Debug` prints `KeySlot(<present|empty>)`.
  - `verify_device_token(token, lxm, did_data, now, jti_cache) -> Result<(), AuthError>`
- At boot, `LeaseState::genesis(did, rotation_keys, atproto_key, cfg)` is used holder-side; a holder never issues. The repo key is absent and `needs_lease` is true.

- [ ] **Step 1: Tests:**
  - `grant_with_sealed_key_enables_signing`
  - `grant_for_other_instance_rejected`: a lease naming another `instance_id` gives 403, and the state is unchanged. *(Review Focus 1)*
  - `sealed_key_for_other_instance_fails_to_open`: a ciphertext sealed to runtime A's identity and replayed to runtime B fails.
  - `grant_with_wrong_repo_key_rejected`: the key's did:key is not the DID's atproto key, giving 403 and an empty `KeySlot`.
  - `renewal_without_key_keeps_key`
  - `stale_lease_rejected`
  - `release_stops_signing`
  - `refresh_identity_key_rotation_clears_key`
  - `device_token_rules`: wrong `aud`, wrong `lxm`, expired, reused `jti`, and a token signed by a non-repo key are all rejected.
  - `keyslot_debug_redacts`
- [ ] **Step 2–4:** `cargo test -p pdsswarm-runtime --test control`. Expected: 10 passed.
- [ ] **Step 5:** `git commit -m "feat(runtime): control channel with sealed key grants"`

### Task 5: XRPC framework and password sessions

**Files:**
- Create: `src/xrpc/mod.rs`, `src/xrpc/server.rs`; extend `src/auth.rs`; create `tests/sessions.rs`

**Interfaces:**
- Produces:
  - `XrpcError { status, error: &'static str, message: String }`, serialized as `{"error","message"}`.
  - The `describeServer`, `createSession`, `refreshSession`, `getSession` and `deleteSession` routes.
  - `AuthedUser` extractor (Bearer access JWT, HS256, `scope: "com.atproto.access"`, `sub` = DID, `aud` = `did:web:{hostname}`).
  - `createSession` accepts `identifier` = the handle or the DID, and verifies the argon2 password hash from `account/state.json`.
  - `refreshSession` rotates: the old refresh `jti` is revoked, with revocations kept in `account/state.json`.
  - The password is set through control: `POST /control/v1/account-state` (device token) with `{password_hash?, preferences?, settings?}`; `GET` returns the same. This is the spec's replication channel.

- [ ] **Step 1: Tests:**
  - `create_session_with_handle_and_did`
  - `wrong_password_401`
  - `refresh_rotates_and_old_refresh_fails`
  - `access_token_not_accepted_as_refresh`
  - `delete_session_revokes_refresh`
  - `describe_server_shape`: `did`, `availableUserDomains: []`, `inviteCodeRequired: true`
  - `account_state_roundtrip_via_control`
- [ ] **Step 2–4:** `cargo test -p pdsswarm-runtime --test sessions`. Expected: 7 passed.
- [ ] **Step 5:** `git commit -m "feat(runtime): xrpc framework and password sessions"`

### Task 6: Repo XRPC

**Files:**
- Create: `src/xrpc/repo.rs`, `tests/repo_xrpc.rs`

**Interfaces:**
- Consumes: `Writer::apply`, `RepoState` reads, `syntax` validation from core.
- Produces the routes `createRecord` (with an optional `rkey`, defaulting to a fresh TID), `putRecord`, `deleteRecord`, `applyWrites`, `getRecord`, `listRecords` (`limit`, `cursor`, `reverse`), `describeRepo`.
  - Write responses follow the lexicons: `{uri, cid, commit: {cid, rev}}`.
  - `swapRecord` and `swapCommit` are honoured: on a mismatch the error is `InvalidSwap`.
  - `WriteError::ReadOnly` maps to 503 `RepoReadOnly`, `NotHydrated` to 503 `RepoNotReady`, and `HeadMoved` to 503 `RepoFenced`.
  - Records are DAG-JSON in and out (`$link`, `$bytes`) through core's `atjson_to_ipld` and its inverse. Add `ipld_to_atjson` to core if it is missing.

- [ ] **Step 1: Tests:**
  - `create_get_list_delete_roundtrip`
  - `put_record_creates_then_updates`
  - `apply_writes_is_one_commit`
  - `swap_commit_mismatch_rejected`
  - `writes_return_repo_read_only_without_lease`
  - `concurrent_http_creates_all_land` *(Review Focus 5)*
  - `invalid_collection_or_rkey_400`
- [ ] **Step 2–4:** `cargo test -p pdsswarm-runtime --test repo_xrpc`. Expected: 7 passed.
- [ ] **Step 5:** `git commit -m "feat(runtime): repo xrpc"`

### Task 7: Blobs

**Files:**
- Create: blob handlers in `src/xrpc/repo.rs` (upload) and `src/xrpc/sync.rs` (get, list); `tests/blobs.rs`

**Interfaces:**
- `uploadBlob`:
  - auth required, but it works **without a lease**, since uploads do not sign;
  - the CID is `cid_for_raw`;
  - it returns `{blob: {$type: "blob", ref: {$link}, mimeType, size}}`;
  - it is stored in `blobs/{cid}`.
- `getBlob?did&cid`:
  - `Cache-Control: public, max-age=31536000, immutable`;
  - the stored `Content-Type`;
  - 404 `BlobNotFound`.
- `listBlobs?did&since&limit&cursor` returns every stored blob. `since` filters on the rev at which a blob was first referenced, kept in `account/blob-refs.json`, which the writer updates from record `$link`s of `$type: blob`.
- Control: `PUT /control/v1/blob/{cid}` (device token) uploads a blob during hydration, with a hash check.

- [ ] **Step 1: Tests:**
  - `upload_get_roundtrip_with_immutable_headers`
  - `upload_works_without_lease`
  - `list_blobs_since_rev`
  - `control_blob_put_rejects_hash_mismatch`
- [ ] **Step 2–4:** Expected: 4 passed.
- [ ] **Step 5:** `git commit -m "feat(runtime): blobs"`

### Task 8: Sync reads and the firehose

**Files:**
- Create: `src/xrpc/sync.rs` (the rest), `src/firehose.rs`, `tests/firehose.rs`

**Interfaces:**
- Routes:
  - `getRepo` (full CAR, or `since` → a CAR of the blocks of commits after that rev);
  - `getRecord` (the proof CAR: commit, covering path and record);
  - `getLatestCommit`;
  - `getRepoStatus` (`active`, `status`, `rev`);
  - `listRepos` (one entry).
- `subscribeRepos?cursor`, a WebSocket with binary frames. Each frame is a DAG-CBOR header `{op: 1, t: "#commit" | "#sync" | "#identity" | "#account" | "#info"}` followed by the body. An error frame is `{op: -1}` followed by `{error, message}`.
  - `#commit` body: `{seq, rebase: false, tooBig: false, repo, commit, rev, since, blocks, ops: [{action, path, cid, prev}], blobs: [], prevData, time}`
  - `#sync` body: `{seq, did, blocks, rev, time}`
  - `#identity` body: `{seq, did, time, handle?}`
  - `#account` body: `{seq, did, time, active, status?}`
  - **No cursor:** live events only.
  - **A cursor:** replay `read_log_from(cursor)` then switch to live, with no gap and no duplicate. Subscribe to the broadcast *before* reading the log, then drop live events with `seq <= last replayed`.
  - **A cursor greater than the current seq:** an error frame `FutureCursor`, then close.
  - **A cursor older than `oldest_seq()`:** an `#info {name: "OutdatedCursor"}` frame, then replay from the oldest.
  - **A lagging consumer:** a subscriber that falls behind the broadcast capacity gets an error frame `ConsumerTooSlow` and is closed.
- `Writer::emit` and the control route `POST /control/v1/activate` (device token) emit `#identity`, `#account {active: true}` and `#sync`, in that order (spec § Constraints, host change).

- [ ] **Step 1: Tests:**
  - `live_commit_frame_shape`: decode the header and body; `blocks` verify with core `verify_and_apply` against the previous state.
  - `cursor_replay_then_live_no_gap_no_dup`: 5 commits, subscribe at cursor = seq of the 2nd while 3 more commits race in; seqs 3–8 arrive exactly once, in order.
  - `future_cursor_errors` *(Review Focus 3)*
  - `outdated_cursor_info_then_oldest` *(Review Focus 3)*: delete the oldest log objects in the test bucket.
  - `activate_emits_identity_account_sync_in_order`
  - `get_record_proof_verifies`
  - `get_repo_since_returns_later_commits`
- [ ] **Step 2–4:** `cargo test -p pdsswarm-runtime --test firehose`. Expected: 7 passed.
- [ ] **Step 5:** `git commit -m "feat(runtime): sync reads and firehose"`

### Task 9: Offline-commit push

**Files:**
- Create: `src/push.rs`, `tests/push.rs`

**Interfaces:**
- `POST /control/v1/push`, body `{device_lease: Lease, commits: Vec<CommitEvent /* JSON with base64 CAR */>}`. Under the writer lock:
  1. `device_lease` verifies against the current rotation keys, is for this DID, and `device_lease.body.holder != instance_id`.
  2. **This runtime may not sign now:** `may_sign(instance_id, ..)` is false. Otherwise the result is `409 LeaseStillHeld`, because a valid runtime lease plus a device-signed chain would mean two writers. *(Review Focus 4)*
  3. Record the device lease holder-side through `LeaseState::accept`: it is for another holder, so this runtime still cannot sign. A stale epoch gives `409 StaleLease`.
  4. For each commit in order, `core::sync::verify_and_apply` runs against an overlay of the current state with the DID's atproto key. The first failure rejects the whole push with `400 InvalidChain` and leaves nothing written.
  5. Then, per commit: `seq`, `append_log`, `write_head`, merge, broadcast as `#commit`.
- Response: `{head: {cid, rev}, seq}`. The device then grants a fresh lease through `/control/v1/grant` (spec § The lease protocol, "only then receives a fresh lease").

- [ ] **Step 1: Tests** (the `TestDevice` builds the chain with core `Repo::apply_writes` from the runtime's head):
  - `push_applies_chain_and_emits_commits`
  - `push_while_runtime_lease_valid_rejected` *(Review Focus 4)*
  - `push_with_stale_device_lease_rejected` *(Review Focus 4)*
  - `push_not_chaining_from_head_rejected_nothing_written` *(Review Focus 4)*: check the bucket log length and the broadcast.
  - `push_with_bad_signature_rejected`
  - `runtime_cannot_sign_after_push_until_new_grant`
- [ ] **Step 2–4:** `cargo test -p pdsswarm-runtime --test push`. Expected: 6 passed.
- [ ] **Step 5:** `git commit -m "feat(runtime): offline-commit push endpoint"`

### Task 10: Service auth, proxying and preferences

**Files:**
- Create: `src/proxy.rs`; extend `src/auth.rs`; create `tests/proxy.rs`; add `MockAppView` to support

**Interfaces:**
- `service_auth_jwt(key: &dyn Signer, iss: did, aud: String, lxm: Option<String>, exp: u64) -> String`:
  - the header is `{"alg":"ES256K","typ":"JWT"}`;
  - the signature is core `sign_checked` over `header.payload` (the compact low-S 64 bytes, base64url).

  It uses `KeySlot` and **does not check the lease** (spec, decided 2026-12-13).
- `getServiceAuth?aud&lxm&exp` (session auth): `exp` is at most 60 s ahead when `lxm` is absent and at most 30 min ahead otherwise. With no key the response is `503 KeyUnavailable`.
- **Proxy.** Any `/xrpc/{nsid}` not served locally, for an authed user:
  - The target is the `atproto-proxy: did#service` header if present, else the default AppView.
  - Resolve a `did:web` via `https://{host}/.well-known/did.json`; tests resolve the mock through an injected resolver.
  - Forward the method, query and body with a fresh service-auth JWT (`aud` = the target DID, `lxm` = the NSID), and stream the response back.
- `app.bsky.actor.getPreferences` and `putPreferences` are local and stored in `account/state.json.preferences`. They are not proxied.

- [ ] **Step 1: Tests:**
  - `service_auth_jwt_verifies_with_did_key`: decode it, then verify with core `PublicKey::from_did_key(atproto_key)`.
  - `proxy_forwards_with_service_auth_after_lease_expiry`: the lease has expired but the key is present; the mock AppView receives a valid JWT with `lxm` = the method.
  - `proxy_without_key_503`
  - `atproto_proxy_header_routes_to_named_service`
  - `preferences_are_local`
- [ ] **Step 2–4:** `cargo test -p pdsswarm-runtime --test proxy`. Expected: 5 passed.
- [ ] **Step 5:** `git commit -m "feat(runtime): service auth, proxying, preferences"`

### Task 11: Hydration, the binary and end-to-end

**Files:**
- Create: `src/main.rs`; the `POST /control/v1/hydrate` handler in `control.rs`; `tests/e2e.rs`

**Interfaces:**
- `POST /control/v1/hydrate` (device token), body `{car: base64, seq_floor: u64}`:
  - Allowed only when the bucket has no `head`; otherwise `409 AlreadyHydrated`.
  - It verifies the CAR's root commit with the DID's atproto key (`core::repo::verify_commit`), writes the snapshot, and writes `head` with `seq = seq_floor`. `seq_floor` is the device's last seen seq, which covers N4 from the core review.
- `main`: `Config::from_env`, `Bucket` from `object_store::parse_url_opts`, `PlcResolver`, then serve on `PDSSWARM_LISTEN`. No key, no lease.

- [ ] **Step 1: Tests** in `tests/e2e.rs`, against a runtime spawned in-process on an in-memory bucket, with `MockPlc` and `MockAppView`:
  - `full_lifecycle`:
    1. The device hydrates and activates, then grants with a sealed key.
    2. The app sets a password via control, creates a session and posts.
    3. A firehose subscriber sees `#identity`, `#account`, `#sync` and the `#commit`.
    4. The lease expires: posting gives `RepoReadOnly`, while the timeline proxy still works.
    5. The device pushes an offline commit, re-grants, and the app posts again.
  - `restart_comes_back_read_only` *(Review Focus 2)*: restart on the same bucket. `identity.needs_lease` is true; `getRecord` works; posting gives `RepoReadOnly`; proxying gives `KeyUnavailable`. After a new grant, posting works and the new seq exceeds every earlier seq.
  - `rebuild_from_device_alone`: a fresh, empty bucket is hydrated from the device replica CAR with `seq_floor`. `getRepo` equals the device's repo, and the first new event's seq exceeds `seq_floor`. This is the sovereignty test, in miniature.
- [ ] **Step 2–4:** `cargo test -p pdsswarm-runtime --test e2e`. Expected: 3 passed.
- [ ] **Step 5:** `git commit -m "feat(runtime): hydration, binary, end-to-end"`

---

**Done:**
- `scripts/tranche-guard.sh main HEAD` is green;
- `cargo mutants -p pdsswarm-runtime -f crates/runtime/src/writer.rs -f crates/runtime/src/control.rs -f crates/runtime/src/push.rs` leaves no survivor without a reason in the ledger.

---

## Design-review amendments (binding: where these differ from the task text above, these win)

Source: `.superpowers/sdd/2026-12-13-cloud-runtime/design-review.md`, cited as B*, S*, N*. Ian decided S1 on 2026-12-13 (spec § Keys, "Device control keys"). The rest are rulings.

**New Task 0: core changes** (in `crates/core`, test-first, before Task 1):
- **C1 (B2).** `ReleaseBody` gains `last_rev: Option<Tid>`, the holder's head at release. `LeaseState::release(holder_id, head_rev, signer)` signs it. `record_release` stores it, and `issue` to a new holder after a release requires `head_rev >= release.last_rev`, else `LeaseError::BehindRelease`.
- **C2 (N12).** `accept` and `verify` reject a lease whose `epoch > now + MAX_FUTURE_SKEW` (`LeaseError::FutureEpoch`): a time-derived epoch cannot legitimately be in the future, and a huge epoch would make every later lease stale. `accept` already has a clock; `verify` gains `now`.
- **C3 (S4).** `CommitEvent`, `RepoOp` and `Action` derive serde with lexicon field names (`prevData`; `since` serialized as null, not absent; `prev` omitted for creates per the `repoOp` lexicon).
- **C4.** `cid_for_raw` (moved here from Task 2), and `ipld_to_atjson`, the inverse of `atjson_to_ipld` (N11).
- **C5 (S1). Device list.**
  - `struct DeviceList { ty: "pdsswarm.device-list.v1", did, version: u64 /* time-derived like epochs */, devices: Vec<{id: String, control_key: String /* did:key */}> }`, signed like a lease.
  - `verify(&self, rotation_keys, now)`: the issuer is `rotation_keys[0]` and the version is not in the future.
  - Tests: a non-primary signer is rejected, as is a future version; the round trip works.
- `cargo mutants` scope for this plan adds `crates/core/src/lease.rs`.

**Commit point (B1, S11, S13, N5).**
- The commit point is a **create-only** put of `log/{n:020}`, where `n` is a dense counter (`n = last_n + 1`). `PutMode::Create` arbitrates between writers and works on every backend, including the local filesystem.
- The entry carries `seq`, which comes from `SeqGenerator` floored at the last entry's seq.
- `head` becomes a non-authoritative cache `{n, commit, rev, seq, snapshot}`, written after the log entry with a plain put. Boot reads `head` as a hint, then walks `log/{n+1..}` until a gap, so a stale or missing head is repaired.
- Replay and boot both walk `n` contiguously. `read_log_from` is in terms of the firehose seq, but it scans `n` in order.
- **Every** event (commit, `#identity`, `#account`, `#sync`) is a log entry with its own `n`, so the reboot seq floor covers them all.
- Losing the create race (`Exists`) means another writer holds `n`: reload the tail from the bucket. If the entry at `n` is a different commit, the writer is fenced (`HeadMoved`) until a reboot. If it is our own commit (a put that landed despite a timeout), adopt it and continue (N5).
- Delete Task 1's `write_head` conditional semantics and the `HeadMoved`-on-head tests.
- Add tests:
  - `failed_log_put_leaves_nothing_readable`: an injected failure; replay and boot see nothing.
  - `fenced_writer_entry_never_reaches_other_subscribers`: two runtimes on one bucket.
  - `timed_out_put_that_landed_is_adopted`
  - `emit_advances_seq_floor_across_reboot`
- **Snapshots** are written as `snap/{n}.car` with a plain put, and the next log entry records `snapshot: Some(key)`. Boot finds the newest snapshot by scanning the log backwards from the tail, at most `snapshot_every` entries.

**Writer (S3, S5, S12).**
- `Writer::apply(writes: Vec<Write>, swap_commit: Option<Cid>)`, where `Write` is `{op: WriteOp | Upsert, swap_record: Option<Option<Cid>>}`. Swaps and create-or-update for `putRecord` are resolved under the lock, and a mismatch gives `WriteError::InvalidSwap`.
  - Test `concurrent_swaps_exactly_one_wins`.
- **`KeySlot` moves to Task 2** (type, redacted `Debug`, `keyslot_debug_redacts`). Task 4 keeps only the HPKE open.
- **Bucket I/O inside `apply` is bounded** by `min(remaining lease − skew, 10 s)`; on a timeout the request fails. The residual risk is a put that lands late after its timeout, which the N5 adoption rule and the device's rebase absorb. Record it in the ledger.

**Device authentication (S1, decided by Ian; S6).**
- `POST /control/v1/devices`, body a signed `DeviceList`, is self-authenticating. The list must verify against the current `rotation_keys` and be newer than the stored version. It is stored in `account/devices.json` and re-verified on load, so tampering in the bucket is detected.
- **A device token** is an ES256 JWT signed by a listed `control_key`, with `iss` = the device `id`, `aud` = `https://{hostname}`, `lxm` = the control path, `exp` ≤ 60 s, plus `iat` and `jti` (with a replay cache). The repo key is **never** accepted as device auth.
- `hydrate` on an empty bucket has no device list yet. Its body therefore carries the `DeviceList` too, and the token must verify against that list.
- **`refresh-identity` is unauthenticated and rate-limited** to once every 10 s (S6): it only re-reads authoritative PLC state. The runtime also polls PLC every 5 min.
- Adopting a PLC change happens at once (N12): primary promotion and fast failover depend on it. C2's epoch bound removes the stale-forever attack, and the watchtower covers the 72 h window.

**Release (B2).** `/control/v1/release` takes the **writer lock**, calls `release(instance_id, Some(head.rev), key)`, and returns `{release, head: {commit, rev, seq}}`.
- Test `release_waits_for_inflight_apply_and_reports_its_rev`: an apply is blocked inside the bucket put.

**Grant (N6, N7, N8).**
- The sealed key is opened and checked on a *clone* of the lease state; the result is committed only if every check passes.
- The HPKE plaintext and key bytes are zeroized (`zeroize`).
- At startup the process disables core dumps (`setrlimit(RLIMIT_CORE, 0)`, and `prctl(PR_SET_DUMPABLE, 0)` on Linux).
- The HPKE threat model is stated in `keyslot.rs`: it protects against *passive* interception, including TLS-terminating CDNs that log. Pinning `instance_id` and `hpke_pub` out of band against an active proxy is plan 4's job (the provisioner reads them from the VM console via the provider API).

**Push (S2, S14).**
- Push requires a device token.
- Every pushed commit's `rev.micros()` must lie in `[device_lease.not_before, device_lease.expires − skew)`, and the lease must be unexpired now.
- **Idempotent.** A device lease equal to the one already recorded is accepted as recorded, and commits already in the log, by CID, are skipped.
- **Atomic as seen by the device.** On failure at commit k the response is `{error, head: {commit, rev, seq}}` with the head actually reached.
- Test `push_failing_at_commit_2_then_retry_completes`.

**Service auth and proxy (S7, S8, S9, N9).**
- Service-auth JWTs carry `iat` and a random `jti`.
- `aud` is the bare service DID, matching the reference PDS's proxy, which current AppViews verify. Recorded as a deliberate choice: `#fragment` support waits until the reference switches.
- The `getServiceAuth` cap is 1 h when `lxm` is set (the reference's limit), and 60 s otherwise.
- `uploadBlob` also accepts a service-auth JWT signed by the account's atproto key, with `aud = did:web:{hostname}`, `lxm = com.atproto.repo.uploadBlob` and a `jti` replay cache. This is the Bluesky video upload path.
- **Port the reference's protected-methods denylist** and privileged set (`pipethrough.ts`, `getServiceAuth.ts`), with the source commit recorded. It applies to both the proxy and `getServiceAuth`.
- Proxy targets resolve through `DidResolver` for `did:plc`, and through `did:web` for the rest.

**Blobs (S10, S15).**
- `getBlob` adds `x-content-type-options: nosniff` and `content-security-policy: default-src 'none'; sandbox`.
- **Blob refs come from the log**, not a side file: each commit `LogEntry` carries `blobs: Vec<Cid>`, the blob CIDs first referenced by that commit. It is computed by the writer, by push and by hydrate (from the CAR's records). `listBlobs?since` derives from the log.

**Wire details (N2, N3, N4, N10).**
- The cursor is exclusive (`seq > cursor`), matching the reference. `cursor=0` replays from the oldest with no `OutdatedCursor`.
- Hydrate sets the first seq floor to `max(seq_floor, now_micros)`.
- Response shapes follow each lexicon: `deleteRecord` → `{commit?}`, `applyWrites` → `{commit?, results?}`.

**Tests and files (N1, N11, N12).**
- `TestDevice` gains a control key, `device_list()`, `takeover()` and `release_self()`.
- The file structure gains `tests/identity.rs`, `tests/fixtures/plc-data.json` and `/control/v1/activate` and `/control/v1/devices` in `control.rs`.
- The `cargo mutants` set is `writer.rs`, `control.rs`, `push.rs`, `auth.rs`, `keyslot.rs` and core `lease.rs`.

## Final-review amendments

From the final whole-branch review (`.superpowers/sdd/2026-12-13-cloud-runtime/final-review.md`) and the decisions that followed.

- **F1.** `release` first settles the writer: it resolves pending puts, and closes a slot still in doubt with a bucket-internal `Closed` log entry (never on the firehose). The released head is then the bucket's. No adoption or broadcast happens without a lease.
- **F2.** Adopting a pending entry clears the other stale entries for that `n`.
- **F3.** Push rejects any commit whose `prev` is not the current head (boot's rule).
- **F4.** Hydrate checks `log/1` first. Snapshots are create-only, at `snap/{n:020}-{root}.car`.
- **F5.** `uploadBlob`, `PUT /control/v1/blob` and push authenticate before reading the body. Hydrate answers 409 before reading once hydrated, and reads one body at a time (429 otherwise).
- **F6.** `createSession` bounds concurrent argon2 verifies at 4. Failed logins are rate-limited to 10 per address and 100 in total per 5 min (429).
- **F7.** Grant reads the DID's atproto key under the lease lock.
- **H1.** Proxy and did:web requests reach public addresses only: no IP literals or local names, and a resolver that refuses non-public answers.
- **H2.** `PDSSWARM_BUCKET_URL` is required; `memory://` only when given explicitly.
- **N-e.** `log_tail_from` ends only at NotFound. Other errors are retried, then fail boot.
- **N-g.** Push takes bodies up to 256 MiB (`MAX_PUSH_BODY` = `MAX_HYDRATE_BODY`). Its response shape is `{head:{commit,rev,seq}}`, on success and on error.
- **Lease skew (decided 2026-12-18).** `LeaseBody.skew_micros` is signed and set by the issuer. Runtime and devices use `max(lease skew, config skew)` for the signing window, the I/O bound and the takeover wait.
- **listBlobs (decided 2026-12-18).** Without `since`, it lists every stored blob, referenced or not, and devices replicate them all. There is no garbage collection in this plan.
- **Hydrate body deadline (F5 ruling, option b).** The hydrate body must arrive within `PDSSWARM_HYDRATE_BODY_SECS` (default 60 s); past that, 408 frees the slot. The body-list path stays.

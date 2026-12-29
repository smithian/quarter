# Second Clean-Sheet Audit (`main` at `d2e62bf`)

## 1. Executive verdict

**Substantial improvement over the first audit (`015ce49`), with two new high-impact cross-workflow bugs to fix before self-hosting.**

Phase A (A1–A6), B1, B2, and the first live check closed every original Critical (`CRIT-1..3`), the `LeaseState::recovered` fork (`HIGH-1`), the unauthenticated MST stack overflow (`HIGH-5`), the OAuth/service-auth scope leaks (`HIGH-2a/b`, `HIGH-3`), blob durability (`HIGH-10`), vault locking (`HIGH-9`), runtime version gating (A6), and the eight live-check defects (B1). The pure `LeaseWait` state machine, device-reserved firehose slots, `PDSSWARM_MIN_DEVICE_LIST_VERSION`, `adopt_config`/`issue_config`, `start_region`, and the B2 `tombstoned` idle/warning rules are clean and well-aligned with the spec.

What remains is cross-module drift across the device orchestrators and two incomplete first-audit fixes:
- **One Critical** (`AUD2-1`): escalating a `waiting` failover (`pdsswarm failover --failover` at stage 7) when the reused bucket is ahead of the device's replica permanently wedges the vault with no CLI escape hatch.
- **Three Highs** (`AUD2-2..4`): `provision` after a live teardown wakes the idle daemon and races with concurrent `write`/`lease_tick` across `attach_inner`'s network I/O (rolling back `highest_epoch` and permanently stranding provisional commits); `move-hostname` stage 6 skipped `steps::finish_dead` and wedges permanently on Tigris `delete_key` 401/403 after the PLC move has already landed; and unauthenticated `listBlobs?since=` / `getRepo?since=` still amplify one HTTP request into O(N) sequential S3 `GET`s (plus unbounded RAM accumulation in `getRepo?since=`).

Fixing `AUD2-1` and `AUD2-2` is required before self-hosting; `AUD2-3` and `AUD2-4` should land before exposing a real account on the public internet.

---

## 2. Findings

### AUD2-1 — Critical — Escalating a `waiting` failover (`--failover` at stage 7) while the reused bucket is ahead of the replica permanently wedges the vault

- **Location:**
  - [failover.rs](crates/device/src/provision/failover.rs#L116-L119), [failover.rs](crates/device/src/provision/failover.rs#L204), [failover.rs](crates/device/src/provision/failover.rs#L695-L715), [failover.rs](crates/device/src/provision/failover.rs#L781-L819), [failover.rs](crates/device/src/provision/failover.rs#L957-L999)
  - [attach.rs](crates/device/src/attach.rs#L547-L566)
  - [identity.rs](crates/device/src/identity.rs#L689-L708)
  - [lease_driver.rs](crates/device/src/lease_driver.rs#L1456-L1522), [lease_driver.rs](crates/device/src/lease_driver.rs#L1557-L1565)
- **Mechanics and preconditions:**
  1. **Precondition:** A `waiting` failover (`reuse = true`) starts `app1` on `old_bucket`, and `old_bucket` holds at least one commit `C2` (`C2.prev = C1`) that the device's replica has not yet applied (`replica_head = C1`)—the exact situation `waiting` exists to preserve (e.g., the device was offline before the outage, the follower is still catching up/in backoff, or `replica_halt` is set).
  2. At stage 4, `attach::adopt` ([attach.rs:547-566](crates/device/src/attach.rs#L547-L566)) only verifies `rev >= replica.1` (`C2.rev >= C1.rev`) and switches `current_deployment` to `app1`; it neither waits for the follower to apply `C2` nor checks `replica_halt`.
  3. Stages 5–6 complete and stage 6 releases `HOLD_REASON`. Stage 7 sees `app1.identity().needs_lease == true` (the old lease has not expired) and parks with `j.waiting = true`.
  4. The user escalates with `pdsswarm failover --failover` before the follower has caught up to `C2` (always true if halted or escalated immediately). [failover.rs:116-119](crates/device/src/provision/failover.rs#L116-L119) records `j.data["escalate"] = true`.
  5. Stage 7 calls `rotate` ([failover.rs:703](crates/device/src/provision/failover.rs#L703), [failover.rs:998](crates/device/src/provision/failover.rs#L998)) → `identity::rotate_repo_key_held(&ctx, /*failover=*/true)`.
  6. Inside `prepare_rotation` ([identity.rs:689-708](crates/device/src/identity.rs#L689-L708)), `caller_holds` is `false` (stage 6 released the hold) and `app1` holds no lease, so `release_for_rotation()` returns `RotationRelease::CutOff` (`NotHolder`). Because `failover == true`, `prepare_rotation` **does not** wait for `replica_head` to reach `C2`; it publishes the PLC rotation to `new_key`.
  7. `resign_for_rotation` ([lease_driver.rs:1456-1522](crates/device/src/lease_driver.rs#L1456-L1522)) re-signs the stale `replica_head` (`C1`) into `C1'` (`C1'.prev = Some(C1)`, signed by `new_key`), stores `resigned = Some(C1')`, and calls `replica.switch_key(new_key)`.
  8. Stage 7 calls `let _ = daemon.lease_tick().await;` ([failover.rs:707](crates/device/src/provision/failover.rs#L707)). `push_resigned` ([lease_driver.rs:1557-1565](crates/device/src/lease_driver.rs#L1557-L1565)) reads `remote = C2`, sees `C1'.prev == Some(C1) != Some(C2)`, and returns `Tick::PushRefused("... rebuild the runtime from this device")`. Stage 7 discards the `Tick`, sees `needs_lease == true`, sets `j.waiting = true`, and returns `done: false`.
  9. **Permanent wedge—no CLI command can recover:**
     - `pdsswarm failover` retries stage 7 → `PushRefused` forever.
     - `pdsswarm failover --from-device` is silently ignored by `plan_replan` ([failover.rs:204](crates/device/src/provision/failover.rs#L204): `j.stage > 4 || switched` → `Replan::Stay`).
     - `pdsswarm resync --accept-runtime` fails verifying `C2` (signed by `old_key`) against `replica`'s `new_key`.
     - `pdsswarm provision`, `move-hostname`, `teardown`, `drill`, and `tombstone` ([identity.rs:1388](crates/device/src/identity.rs#L1388)) all refuse while `DeployKind::Failover` is journalled.
     - `pdsswarm rebuild` against `app1` fails `409 already hydrated` (and leaves `DeployJournal` stuck).
  - **Related secondary bug on the same path:** even if `replica_head == C2` when `rotate` runs, if `app1` dies after `rotate` (so `replica_head` advances to `C2'`, `C2'.rev > C2.rev`) before `push_resigned` writes `C2'` to `old_bucket`, `set_aside_dead` ([failover.rs:781-819](crates/device/src/provision/failover.rs#L781-L819)) resets `stage = 0` while keeping `path = "waiting"` (`reuse = true`) on `old_bucket` (still at `C2`), so pass 2 immediately fails `attach::adopt` with `AttachError::Behind`.
- **Failing-first test:**
  - **Name:** `waiting_failover_escalate_catches_up_reused_bucket_before_rotating` (in `crates/device/tests/provision.rs` or `failover.rs`)
  - **Setup & assertions:**
    1. Provision a runtime `app0` on `bucket0` with a 24 h lease; pause the device's follower (or inject a `replica_halt`) and write commit `C2` directly through `app0` so `bucket0` holds `C2` while `store.replica_head()` stays at `C1`.
    2. Kill `app0` (without releasing its lease) and run `failover::run` (default `waiting` path): assert `done == false`, `waiting == true`, `journal.stage == 7`, `current_deployment.app == app1`, and `store.replica_head() == C1` while `app1` serves `C2`.
    3. Escalate with `failover::run(..., FailoverOpts { fast: true, .. })` while the follower has not yet applied `C2` (first with follower running so catch-up is possible, and second with `replica_halt` set so catch-up is blocked).
    4. **Assertions:**
       - When catch-up is possible: `failover::run` either waits for `replica_head == C2` before rotating so `C2` is preserved and `done == true` with `app1` leased (never `PushRefused`), **and** `C2`'s record is present on `app1` after escalation.
       - When `replica_halt` prevents catch-up: `failover::run` refuses **before** rotating the PLC repo key (PLC `atproto` key remains `old_key`, `store.resigned()` is `None`), or if a rotated reused-bucket runtime hits `PushRefused`, `failover --from-device` is accepted and completes on a fresh bucket rather than wedging at stage 7.
- **Needs Ian:** no.

---

### AUD2-2 — High — `provision` after a live teardown wakes the idle daemon and races with `write`/`lease_tick` across `attach_inner`, rolling back `highest_epoch` and stranding provisional commits

- **Location:**
  - [daemon.rs](crates/device/src/daemon.rs#L1066-L1075), [daemon.rs](crates/device/src/daemon.rs#L1244-L1261)
  - [provision.rs](crates/device/src/provision/provision.rs#L265-L350)
  - [attach.rs](crates/device/src/attach.rs#L425-L486)
  - [lease_driver.rs](crates/device/src/lease_driver.rs#L1106-L1127)
- **Mechanics and preconditions:**
  1. **Precondition:** A live (non-tombstoned) DID has completed `pdsswarm teardown`. The store holds `current_deployment = None`, `torn_down = Some(...)`, `issuer_state = { highest_epoch: E0, current: Some(old_runtime), released: true }`, and `holder_state = { highest_epoch: E0 }`. The daemon is running (idle).
  2. The user starts `pdsswarm provision --hostname H`. Unlike `failover` and `move_hostname`, `provision` **never** calls `hold_grants` and **never** calls `pause_following`.
  3. As soon as `provision` writes `DeployJournal { kind: Provision, stage: 0 }`, `Daemon::idle()` ([daemon.rs:1066-1075](crates/device/src/daemon.rs#L1066-L1075)) flips from `true` to `false` because it requires `deploy_journal().is_none()` (unlike `runtime_gone()` right below at [daemon.rs:1081-1085](crates/device/src/daemon.rs#L1081-L1085), which B2-R2-1 fixed to ignore `deploy_journal`). This wakes the daemon's periodic 30 s `lease_tick` against the destroyed old app (the same flip also happens during `teardown` stages 2–5). Separately, `Daemon::write` ([daemon.rs:1244-1261](crates/device/src/daemon.rs#L1244-L1261)) takes `parts.read().await` (not `identity_lock`) and does not check `idle()` or `deploy_journal`.
  4. At `provision` stage 4, `attach_inner` ([attach.rs:425-486](crates/device/src/attach.rs#L425-L486)) reads `issuer_state(E0, holder=old_runtime, released=true)` and `holder_state(E0)` at step 3, releases the store mutex, and performs all network I/O at step 4 (`hydrate`, blob uploads, `put_account_state`, `activate`).
  5. While step 4 is in flight, either a user runs `pdsswarm write` or the woken `lease_tick` drains a queued write. Because `old_runtime` is unreachable (`offline()`) and teardown recorded `released == true`, `ensure_own()` immediately grants `device_id` epoch `E1 = E0 + 1`, persists `issuer_state(E1, holder=device_id, released=false)` + `holder_state(E1)`, signs provisional commit `P1`, and writes `P1` into SQLite `provisional`.
  6. Step 4 finishes (`activate()` succeeds on the new runtime, which only has `replica_head`, not `P1`). Step 5 ([attach.rs:471-472](crates/device/src/attach.rs#L471-L472)) unconditionally overwrites `tx.set_issuer_state(&issuer)` and `tx.set_holder_state(&holder)` with the stale step-3 snapshots:
     - **`highest_epoch` regresses (`E1 → E0`)**: the new runtime is subsequently granted the already-issued epoch `E1`, violating epoch monotonicity and diverging from `LeaseDriver`'s in-memory `carried` `Issued` record.
     - **Silent permanent commit loss**: `provisional` still holds `P1`, while `issuer_state.current` was clobbered back to `Some(old_runtime)`. On the next `lease_tick`, `hand_back` ([lease_driver.rs:1106-1127](crates/device/src/lease_driver.rs#L1106-L1127)) sees `current != Some(device_id)` and `if landed || current.is_some()` evaluates `true`—so it skips pushing `P1`, leases the new runtime immediately, and leaves `P1` stranded in `provisional` forever (never pushed, never cleared, and permanently blocking future graceful/waiting failovers via `device_ahead()`).
- **Failing-first test:**
  - **Name:** `provision_after_teardown_does_not_clobber_epoch_or_strand_concurrent_write` (in `crates/device/tests/provision.rs` or `attach.rs`)
  - **Setup & assertions:**
    1. Provision a runtime, run a lease tick (so `highest_epoch == E0`), and run `teardown` on the live DID. Assert `daemon.idle() == true`.
    2. Start `provision::run` with a mock hook that pauses during stage-4 `hydrate` (or `put_blob`) and invokes `daemon.dispatch("write", create_op)` (or a `lease_tick` with a queued write) concurrently before letting `hydrate` return.
    3. Complete `provision::run` and run `daemon.lease_tick().await`.
    4. **Assertions:**
       - `store.issuer_state().unwrap().highest_epoch()` is strictly greater than any epoch issued to `device_id` during the provision (never regressed to `E0`, and the new runtime's epoch is distinct from any provisional lease epoch).
       - Either the concurrent write was refused/held until `provision` finished (preferred: `provision` holds grants and `idle()` stays `true` while torn down), **or** `store.provisional_head()` is `None` after `lease_tick` and the written record is present on the new runtime's repo (`getRecord` returns 200).
- **Needs Ian:** no.

---

### AUD2-3 — High — `move-hostname` stage 6 skips `steps::finish_dead` and fails hard on Tigris `delete_key` 401/403, wedging the vault after PLC has moved

- **Location:**
  - [move_hostname.rs](crates/device/src/provision/move_hostname.rs#L452-L478), [move_hostname.rs](crates/device/src/provision/move_hostname.rs#L514), [move_hostname.rs](crates/device/src/provision/move_hostname.rs#L590-L600)
  - Contrast [steps.rs](crates/device/src/provision/steps.rs#L1045-L1095) (`finish_dead`) and [failover.rs](crates/device/src/provision/failover.rs#L1209-L1231) (`cleanup_old`)
- **Mechanics and preconditions:**
  1. Cross-workflow drift: A4/A6/B1 refactored `failover` and `provision` to use `steps::finish_dead` and tolerate `401 | 403 | 404` on Tigris `delete_key` (recording an unmanaged key and marking per-entry `key_done`/`destroyed`/`bucket_done`), but `move_hostname` stage 6 kept open-coded cleanup.
  2. **Precondition:** A `move-hostname` completes stage 5 (PLC now names the new hostname, the new runtime is live and leased, and `--abort` is permanently refused at [move_hostname.rs:514](crates/device/src/provision/move_hostname.rs#L514)). Before stage 6 completes (or on a retry after a transient failure), the Tigris credential cannot delete either the old runtime's scoped key or a set-aside dead runtime's scoped key (HTTP 401/403, e.g., rotated token or narrowed policy).
  3. At [move_hostname.rs:455-468](crates/device/src/provision/move_hostname.rs#L455-L468):
     - `d.p.storage.delete_key(old_key_id, old_policy_arn).await?;` propagates 401/403 via `?` instead of warning/recording unmanaged as `failover::cleanup_old` does.
     - For every entry in `dead`, [move_hostname.rs:463-468](crates/device/src/provision/move_hostname.rs#L463-L468) ignores `a["key_done"]`, calls `delete_key(...).await?;` with `?`, and never marks `destroyed = true` after `steps::destroy_app` (so a retry after a later failure meets 404 on an app it already destroyed and records a false unmanaged entry).
  4. The `MoveHostname` journal stays at stage 6 forever, permanently blocking `failover`, `provision`, `teardown`, `drill`, and `tombstone` until the user can restore delete permission for the old key.
  5. Additionally, in `move_hostname::abort` ([move_hostname.rs:593-600](crates/device/src/provision/move_hostname.rs#L593-L600)), failed `destroy_app` calls on `dead` apps record `unmanaged.push((..., None))` without checking `app_exists`/`account()`, dropping the B1 Bug 7 `seen_in` org provenance that `abort`'s own primary app ([move_hostname.rs:572-589](crates/device/src/provision/move_hostname.rs#L572-L589)) and `steps::destroy_app` record.
- **Failing-first test:**
  - **Name:** `move_hostname_stage6_finishes_when_old_or_dead_key_returns_403` (in `crates/device/tests/provision.rs` or `move_hostname.rs`)
  - **Setup & assertions:**
    1. Provision a runtime on `old.example`, start `move_hostname` to `new.example` with a dead set-aside runtime recorded in `dead` (e.g., first new runtime fails probe before send, second succeeds through stage 5).
    2. Fault-inject HTTP `403 Forbidden` on `MockTigris` `delete_key` for `old_key_id` (and in a second subcase, for `dead[0].key_id`) before running stage 6.
    3. Resume `move_hostname::run`.
    4. **Assertions:**
       - `move_hostname::run` returns `Ok` (does not wedge at stage 6).
       - `store.deploy_journal()` is `None` (cleared).
       - The returned JSON `warnings` mentions the undeleted key; for a `dead` key, `store.unmanaged()` records it (via `steps::finish_dead`).
       - `old_app` is destroyed, `old_bucket` is retired, and `current_deployment.previous` is `None`.
- **Needs Ian:** no.

---

### AUD2-4 — High — Unauthenticated `listBlobs?since=` and `getRepo?since=` still amplify one HTTP request into O(N) sequential S3 `GET`s and unbounded RAM (incomplete fix of `HIGH-4`)

- **Location:**
  - [sync.rs](crates/runtime/src/xrpc/sync.rs#L146-L172) (`blobs_since`)
  - [sync.rs](crates/runtime/src/xrpc/sync.rs#L225-L253) (`blocks_since`)
- **Mechanics and preconditions:**
  1. Dispositions mark first-audit `HIGH-4` as fixed in A1, which capped firehose backfill (`log_first`/`log_tail_from`), streamed `getBlob` after checking `blob_refs`, and bounded WebSocket subscribers.
  2. Two unauthenticated HTTP endpoints in `xrpc/sync.rs` still perform uncapped O(N) sequential S3 `GET`s across the entire commit log:
     - `GET /xrpc/com.atproto.sync.listBlobs?did=<did>&since=2222222222222` calls `blobs_since` ([sync.rs:146-172](crates/runtime/src/xrpc/sync.rs#L146-L172)), which loops `for n in (first..=last).rev() { state.bucket.get_log(n).await? }` with no cap on log entries scanned.
     - `GET /xrpc/com.atproto.sync.getRepo?did=<did>&since=2222222222222` calls `blocks_since` ([sync.rs:225-253](crates/runtime/src/xrpc/sync.rs#L225-L253)), which runs the same uncapped reverse `get_log(n)` S3 loop **and** accumulates every block from every historical commit CAR into a single in-memory `BTreeMap<Cid, Vec<u8>>` before serializing the response.
  3. **Precondition:** A public PDS with `N` commits in its log (e.g., thousands of commits over months of normal use). Any unauthenticated caller can repeatedly request `getRepo?since=2222222222222` or `listBlobs?since=2222222222222` to amplify each request into `N` S3 `GET`s (cost + Tigris throttling) and allocate the entire historical block diff in RAM on a 512 MB Fly Machine (OOM).
- **Failing-first test:**
  - **Name:** `sync_since_endpoints_bound_s3_log_reads` (in `crates/runtime/tests/` or `crates/runtime/src/xrpc/sync.rs`)
  - **Setup & assertions:**
    1. Seed a runtime with a counting `ObjectStore` wrapper and commit `K` commits (where `K > MAX_SINCE_LOG_SCAN`, e.g., 500 commits, or beyond the chosen bound).
    2. Reset the `ObjectStore` GET counter and issue unauthenticated `GET /xrpc/com.atproto.sync.getRepo?did={did}&since=2222222222222` and `GET /xrpc/com.atproto.sync.listBlobs?did={did}&since=2222222222222`.
    3. **Assertions:**
       - Both endpoints complete without scanning all `K` log objects: S3 `GET` count is bounded by a small constant (e.g., `<= MAX_SINCE_LOG_SCAN`, or falls back to the in-memory `RepoState` full export / `blob_refs` snapshot instead of walking the full log).
       - `getRepo?since=...` still returns a valid CAR rooted at the current head (full repo fallback is valid per ATProto `com.atproto.sync.getRepo` spec when `since` is too old).
- **Needs Ian:** no.

---

### AUD2-5 — Medium — `Daemon::rebuild` ignores active `DeployJournal` and `follow_held`, corrupting an in-flight failover or move

- **Location:** [daemon.rs](crates/device/src/daemon.rs#L1322-L1375)
- **Mechanics and preconditions:**
  - `Daemon::resync` ([daemon.rs:1039-1046](crates/device/src/daemon.rs#L1039-L1046)) checks `self.follow_held`, and every provisioning command refuses while `deploy_journal().is_some()`.
  - `Daemon::rebuild` checks `self.tombstoned()` but never checks `deploy_journal()` or `follow_held` and never acquires `identity_lock`.
  - **Precondition:** A `Failover` (e.g., parked at `waiting` stage 7 or `needs`), `MoveHostname`, or `Provision` journal is present and the user invokes `pdsswarm rebuild --runtime URL --hostname H`.
  - `rebuild` clears `torn_down`, writes a new `config.toml`, switches `parts` to the manually rebuilt runtime, and leaves the active `DeployJournal` in SQLite. The daemon's periodic resume task then resumes that stale journal against the old journalled app, clobbering or failing over the newly rebuilt deployment.
- **Needs Ian:** no.

---

### AUD2-6 — Medium — `teardown` deletes the runtime's Tigris key in stage 2 before stage 3 checks whether Fly allows destroying the app

- **Location:** [teardown.rs](crates/device/src/provision/teardown.rs#L256-L328), [teardown.rs](crates/device/src/provision/teardown.rs#L354)
- **Mechanics and preconditions:**
  - Stage 3 ([teardown.rs:297-312](crates/device/src/provision/teardown.rs#L297-L312)) specifically handles a Fly token that sees `app` (`app_exists == true`) but receives 403 on `destroy_app`: it sets `app_kept = true` and skips deleting `bucket` in stage 4 (comment A3-R6: "the current app keeps its bucket … may still be serving from it").
  - However, stage 2 ([teardown.rs:256-270](crates/device/src/provision/teardown.rs#L256-L270)) already executed `d.p.storage.delete_key(key_id, policy_arn).await?;` **before** stage 3. As a result:
    1. A "kept" app loses its Tigris key while its bucket is intentionally kept (and the summary at [teardown.rs:354](crates/device/src/provision/teardown.rs#L354) reports `key_id` deleted).
    2. A 401/403 from Tigris on `delete_key` in stage 2 propagates via `?` and wedges teardown at stage 2 instead of recording an unmanaged key like `steps::finish_dead` and `failover::cleanup_old`.
  - Swapping stages 2 and 3 (deleting keys only when `app_gone` / `previous_gone`, and treating 401/403 on `delete_key` as unmanaged) aligns `teardown` with `failover` and `steps::finish_dead`.
- **Needs Ian:** no.

---

### AUD2-7 — Medium — `Net::authoritative` sends UDP DNS queries with fixed ID `0` and accepts responses from any peer without header/question validation

- **Location:** [net.rs](crates/device/src/provision/net.rs#L150-L184)
- **Mechanics and preconditions:**
  - Added in B1 to query Cloudflare's authoritative nameservers directly for `settled()`.
  - `let mut q = Message::query();` ([net.rs:151](crates/device/src/provision/net.rs#L151)) leaves the 16-bit DNS transaction ID hardcoded at `0` (violating RFC 5452 §9.2).
  - `sock.recv(&mut buf)` ([net.rs:161](crates/device/src/provision/net.rs#L161)) reads from an unconnected UDP socket without checking the sender IP/port (`recv_from` or `sock.connect(addr)`).
  - `Message::from_vec` ([net.rs:163](crates/device/src/provision/net.rs#L163)) never checks `resp.id() == q.id()`, `resp.message_type() == MessageType::Response`, `resp.response_code() == ResponseCode::NoError`, or that `resp.queries()` matches `(name, kind)`.
  - **Precondition:** Untrusted/shared LAN or stray UDP traffic hitting the ephemeral port. Impact is bounded because `verify_hostname` still performs an authenticated HTTPS `instance_id` check afterward, so spoofing cannot hijack a runtime—only prematurely terminate or stall `settled()`.
- **Needs Ian:** no.

---

### AUD2-8 — Medium — `Fly::check_token` only probes REST `/v1/apps` and never tests GraphQL `org_slug()` (incomplete fix of live-check Bug 2)

- **Location:** [fly.rs](crates/device/src/provision/fly.rs#L146-L184), [fly.rs](crates/device/src/provision/fly.rs#L647-L651)
- **Mechanics and preconditions:**
  - `docs/reviews/2026-12-28-live-check-4b.md` Bug 2 identified that Fly's GraphQL endpoint is needed to canonicalize org aliases (`personal` → canonical slug) for `account()` and `app_exists()`.
  - `Fly::check_token` ([fly.rs:647-651](crates/device/src/provision/fly.rs#L647-L651)) only calls `GET /v1/apps?org_slug={self.org}` and never calls `self.org_slug().await`.
  - **Precondition:** User configures `pdsswarm provider set fly` with a token or org slug that REST accepts but GraphQL rejects or cannot resolve. `provider set fly` succeeds, and the failure only surfaces mid-failover or mid-teardown when `app_exists` / `account` queries `https://api.fly.io/graphql`.
- **Needs Ian:** no.

---

### AUD2-9 — Low — `BY_CREATE` journals still print `pdsswarm provision --hostname H` in three recovery hints

- **Location:** [provision.rs](crates/device/src/provision/provision.rs#L143), [provision.rs](crates/device/src/provision/provision.rs#L303), [steps.rs](crates/device/src/provision/steps.rs#L1109-L1114)
- **Mechanics:** B1 added `BY_CREATE` and `steps::region_command` ([steps.rs:265-268](crates/device/src/provision/steps.rs#L265-L268)) so `--region` refusals during `create --provision` tell the user to re-run `pdsswarm create --provision --hostname H ...` (since `config.toml` does not exist before stage 5 and `pdsswarm provision` cannot run). Three sibling messages still hardcode `pdsswarm provision --hostname {h}` without checking `BY_CREATE`: `provision.rs:303` (`already_hydrated` at stage 4, directly reachable during `create --provision`), `provision.rs:143` (`resume_unattended`), and `steps.rs:1109-1114` (`in_progress`).
- **Needs Ian:** no.

---

### AUD2-10 — Low — `issue_config` clamps `cap` up to `2 * skew` even when `runtime_max < 2 * skew`, minting leases the runtime rejects

- **Location:** [lease_driver.rs](crates/device/src/lease_driver.rs#L235-L248), [daemon.rs](crates/device/src/daemon.rs#L1174-L1185)
- **Mechanics:** In B2's `issue_config`, `cap = runtime_max.unwrap_or(stored.length_micros).max(desired.skew_margin_micros.saturating_mul(2))`. If a custom runtime sets `PDSSWARM_LEASE_LENGTH_SECS` small enough that `max_lease_micros < 2 * skew` (e.g., `length = 15 s, skew = 30 s` → `max_lease_micros = 45 s < 60 s`), `issue_config` issues 60 s leases that the runtime rejects with `TooLong`, while `status` warns `"leases are 45 s"`. (Not reachable under the two built-in presets of 15 min / 24 h.)
- **Needs Ian:** no.

---

### AUD2-11 — Low — `atjson_to_ipld` still silently turns malformed `$link`/`$bytes` objects into ordinary IPLD maps (incomplete fix of `LOW-5`)

- **Location:** [dagcbor.rs](crates/core/src/dagcbor.rs#L77-L90)
- **Mechanics:** Dispositions list `LOW-5` as handled in A2. `car.rs` fixed overlong varints, but `atjson_to_ipld` in [dagcbor.rs:77-90](crates/core/src/dagcbor.rs#L77-L90) still checks `if o.len() == 1` with `Value::String` and silently falls through to `Ipld::Map` for objects like `{"$link": 123}` or `{"$link": "bafy...", "extra": 1}` instead of rejecting invalid `$link`/`$bytes` encodings.
- **Needs Ian:** no.

---

## 3. Still open from the first audit

Tracked as open/deferred in [2026-12-26-clean-sheet-dispositions.md](docs/reviews/2026-12-26-clean-sheet-dispositions.md) and [2026-12-12-sovereign-pds-design.md](docs/superpowers/specs/2026-12-12-sovereign-pds-design.md):

- **MED-3 (S3 object-store CAS & multi-writer fencing):** Decided 2026-12-28 (Decision 3: create-only markers + ETag `If-Match` CAS across `leases/`, `account/state.json`, OAuth sessions, announced identity); scheduled after Verification Phase 1.
- **MED-9 (LeaseDriver lock across network I/O + device I/O perf):** Lock split with operations lock decided 2026-12-28 (Decision 4), scheduled with Verification Phase 1; unbatched blob uploads/fetches and SQLite perf remain deferred.
- **MED-5 & MED-6 (Runtime memory bounds & write-path perf):** Still open in code: `FailureLimiter` (`xrpc/server.rs:76-99`) still grows past 10,000 live IPs per window with O(N) scans; `Clients::verify_assertion` (`oauth/client.rs:648-657`) has no `jti` length cap; `DidServiceResolver` (`proxy.rs:311-395`) has no response-size or cache-size cap; `MemoryBlockStore` never GCs superseded blocks and `RepoState.blob_refs` never removes deleted refs; `Writer::publish` still runs `write_head` and `maybe_snapshot` synchronously under the writer lock.
- **MED-10 (Provider client hardening):** Custom `webpki-roots` / batch S3 delete / pagination / transient HTTP retries remain Phase B/C items.
- **MED-12 (Non-macOS clock & multi-device `device_id`):** Hardcoded `"mac"` `device_id` and Linux `CLOCK_BOOTTIME` belong to the second-device / Linux plan.
- **MED-13 (Missing standard PDS endpoints & confidential client key rotation):** Remaining Bluesky/ATProto PDS endpoints and JWKS refresh on key rotation remain Phase B/C items.
- **MED-14 (Surfacing `overwritten` offline-rebase conflicts):** Still not exposed in `status` or a dedicated CLI command (Phase B/C).
- **HIGH-7 (Touch ID on teardown/cleanup):** Explicitly deferred to the signed macOS app (Decision D4).
- **HIGH-14 (Legacy PLC `create` genesis ops):** Deferred to the migration-in plan.
- **Typed `DeployJournal` state machine:** Phase C (`DeployJournal` still uses `stage: u8` + untyped `serde_json::Value` `data`).
- **Open items for Ian:**
  - Running `live_authoritative_answers_a_new_name` against real DNS (B1 Bug 4 live check).
  - Open question in the spec on whether a dead new app returning `404` on Fly needs its Tigris key deleted before going back to stage 0.

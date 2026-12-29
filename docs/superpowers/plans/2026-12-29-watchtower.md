# Watchtower Implementation Plan (plan 6, rev 3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Continuously monitor `plc.directory/{did}/log/audit` and relay host/account status, alert immediately on any foreign operation (including unjournalled ops under this device's own key, foreign tombstones, foreign recoveries, log divergence, invalid/unreachable directories, and directory clock skew), hold lease grants on any foreign op without halting the follower, execute a staged journalled counter-sign within the 72 h PLC override window (always removing the offending key), allow explicit control-key-signed `watch accept` of a legitimate foreign op, and include a zero-trust `WatchtowerNotifier` push companion.

**Architecture:** `crates/core` gains pure, deterministic `watchtower.rs` (baseline diffing against this device's journalled CIDs, the recovery key, and — once `C5` adds per-device rotation keys to `DeviceList` — other listed devices' rotation keys; finding classification; `states`-derived counter-op construction). `crates/runtime/src/testkit.rs` gives `MockPlc` a `FakeClock`-driven HTTP `Date` header and lying-directory modes. `PlcClient` exposes the HTTP `Date` header alongside the audit log for skew alerts and display warnings (never letting an untrusted server `Date` close the override window). `crates/device` gains `watchtower.rs` (persistent `WatchBaseline` without duplicating `IdentityState`, unified recovery + identity polling loop, `getHostStatus` + `getRepoStatus` relay checks, and `WATCHTOWER_HOLD` wired into every lease/rotation/failover gate while never touched by `lift_stale`), staged `IdentityKind::CounterSign` (pre-empting deployments cleanly) and control-key-signed `watch accept` workflows in `identity.rs`, and `watchtower/notifier.rs` (zero-trust push companion with honest data-minimality docs and user-chosen host: self-host, co-op, or the user's own runtime).

**Tech Stack:** Rust; existing `pdsswarm-core` (`plc`, `crypto`, `devices`), `pdsswarm-device` (`plc`, `identity`, `recovery`, `store`, `daemon`, `lease_driver`, `provision/relay`, `provision/auto`, `tty`, `http`), `pdsswarm-runtime` (`testkit`), `proptest`, `tokio`. No new production crate dependencies.

**Spec:** `docs/superpowers/specs/2026-12-12-sovereign-pds-design.md` (§ Watchtower, § Identity and protocol invariants, § Creating a new account, § Ending an identity, § Cryptography, § Decisions of 2026-12-29 at `eef3ced`, `4d3844d`, and `5c24aae`, § Goal 8).

**Revision note (2026-12-29, rev 3):** Incorporates all 12 rev-2 findings (`WT-R2-1`..`WT-R2-12`) from `.superpowers/sdd/g3-watchtower/claude-review.md` and Ian's three rev-2 spec decisions (`4d3844d`). Full table in `.superpowers/sdd/g3-watchtower/disposition.md`.

**Roadmap & Lane Split (`WT-16`, `WT-R2-4`, `docs/agent-board.md`):**
- Second device (`C5`) remains ahead of production multi-device watchtower rollout; today's `DeviceList` has no per-device `rotation_key` (`WT-R2-3`).
- **Gemini lane:**
  - **Task 5 (`G3-T5`, approved to start now):** zero-trust `WatchtowerNotifier` trait, wire protocol, HTTP adapter, and in-module loopback mock (`crates/device/src/watchtower/notifier.rs`, `crates/device/src/lib.rs`).
  - **Task 1b (after `C1` merges):** `MockPlc` `FakeClock` `Date` header and lying-directory modes in `crates/runtime/src/testkit.rs`.
  - Optional test-only contribution for Task 1: independent proptest model and fixtures (as a patch Claude applies).
- **Claude lane (after `C1` merges):**
  - **Task 1 (`WT-R2-4`):** pure core evaluator & counter-op builder (`crates/core/src/watchtower.rs`, `crates/core/src/plc.rs` `states` helper — fork-critical PLC code).
  - **Task 2:** `PlcClient::audit_log_with_time` (`crates/device/src/plc.rs`).
  - **Task 3:** persistent watchtower loop, `WATCHTOWER_HOLD` wired into every reader (`store.rs`, `daemon.rs`, `lease_driver.rs`, `identity.rs`, `provision/auto.rs`), and relay checks (`getHostStatus` + `getRepoStatus`).
  - **Task 4:** `fresh_state_checked` ratification guard, staged `IdentityKind::CounterSign` (with deployment pre-emption and `resubmit_blocked` arm), control-key-signed `watch accept`, and CLI (`identity.rs`, `daemon.rs`, `bin/pdsswarm.rs`).
  - **Task 6:** end-to-end integration tests, crash sweeps, and `#[ignore]` Snowglobe test.

---

## Global Constraints

- **No agent and no test submits to a real directory.** Automated tests use `testkit::MockPlc` on loopback (or an `#[ignore]` Snowglobe test). Non-loopback PLC submissions remain gated on `PlcClient`'s `Confirmed` token from `confirm_on_tty` (or later the app's Touch ID approval flow) bound to the exact op CID.
- **No automatic counter-signing.** The watchtower polls, alerts, and sets `WATCHTOWER_HOLD`; submitting a counter-op or accepting a foreign op always requires explicit user approval (+ typed DID confirmation for non-loopback directories on PLC ops).
- **Fork-critical / identity-critical (mutants required, zero unexplained survivors):**
  - Core: `crates/core/src/watchtower.rs`, `crates/core/src/plc.rs`
  - Device: `crates/device/src/watchtower.rs`, `crates/device/src/identity.rs`, `crates/device/src/plc.rs`, `crates/device/src/store.rs`, `crates/device/src/lease_driver.rs`, `crates/device/src/provision/auto.rs`
- **Lock order (`WT-16`):** Any daemon IPC handler invoking identity ops (`watch override`, `watch accept`) takes `handle_dns` then `exclusive`, matching `daemon.rs:226-233`. `check_once` never awaits while holding the `Store` mutex.
- **Goal 8 (app-drivable):** Every finding, countdown, state diff, relay status, and counter-sign/accept preview returns structured serializable JSON over daemon IPC.
- **Algorithm agility:** Notifier signed requests and `watch accept` payloads name their signature algorithm and reject unknown ones, ready for hybrid ECDSA+ML-DSA-65 from `C5`.
- **Done means:** All plan tests pass (including non-tautological proptests and crash sweeps), `scripts/tranche-guard.sh <base> <head>` passes, `cargo mutants` is clean on the files above, and cross-model review is clean.

## Decisions This Plan Carries Out (Ian, 2026-12-29, `eef3ced` & `4d3844d`)

1. **"Own" PLC op (`WT-11`, `WT-R2-2`, `WT-R2-3`).**
   - An op signed by **this device's** rotation key counts as own **only** if this device journalled it (`own_op_cids` or active `pending_op_cid`). An unjournalled op under this device's key (a mis-approved Touch ID prompt, or a broken curve) is **foreign**: rank-0, cannot override, surfaced with containment guidance.
   - An op signed by **another listed device** counts as own for the hold, **but is always shown** as `WatchFinding::DeviceSignedOp { device, cid }` in `status` and the app.
   - **Today vs. `C5` (`WT-R2-3`, `R3-B`):** `crates/core/src/devices.rs:23-42` currently holds `Device { id, control_key }` and body `{ issuer, lease_key }` — no per-device `rotation_key`. Until `C5` adds `rotation_key` to `Device`, `"own"` means **only this device's journalled ops** (including a recovery this device journalled); any other op under the recovery key is classified as `ForeignRecovery`, so a leaked phrase is never silent.
   - **Trusted device list source (`WT-R2-3`):** The watchtower trusts **only** the `DeviceList` in the local store, as this device signed or accepted it before the disputed suffix. It **never** trusts a device list re-fetched or verified against the directory head being judged.
2. **The offending key is always removed (`Q1`).** A counter-op that nullifies a lower-ranked key's op removes that key from `rotationKeys`, with **no** `--remove-offender` flag / `remove_offender: bool`. If the offender was the recovery key, a new recovery key (phrase shown once, 3-word confirmation) goes into the same op, as `recover` does. Removing an offending lower-ranked device key also requires revoking its control/lease keys in the device list (coordinated with `C5`).
3. **Hold scope (`Q2`).** Lease grants are held (`WATCHTOWER_HOLD`) on **any** foreign op. The follower is **not** halted (no `WATCHTOWER_HALT` key): the replica is what keeps the user independent of the provider.
4. **Lifting the hold, and accepting an op (`WT-7`, `WT-R2-1`, `WT-R2-9`).**
   - `WATCHTOWER_HOLD` stores `{ foreign_op_cid: String, removed_this_device: bool, reason: String }`.
   - It lifts **only** when: (a) the foreign op is **nullified** (by a counter-sign or anyone), (b) `watch accept` **adopts** it, or (c) `removed_this_device == true` **and** the directory names this device again. Naming the device alone does **not** lift it, because most attacks keep the device's key.
   - `NullifiedOwnOp` of a recovery op stays with `watch_recovery` (2026-12-22 rule).
   - **`watch accept <cid>` (`WT-R2-9`, `R3-A`):** runs a vault user-presence (Touch ID) check (`vault.rs` `HardwareKeys` `presence`, ~line 88) **before** the device's **control key** signs the domain-tagged `pdsswarm.watch-accept.v1` payload (because the control key itself has no presence gate). Rotation keys sign only PLC ops and device lists.
5. **Foreign final tombstone (`WT-12`, `WT-R2-6`).** Any final tombstone not signed by this device records `TombstoneRecord { foreign: bool, signer: usize, ... }` (`foreign: true` only when the signer was not on the trusted device list), so Decision 9 (stop following) and the `cleanup`/`teardown`-only rule apply while keeping the local replica. Status names the signer index.
6. **Counter-sign during a deployment (`WT-13`, `WT-R2-10`).** A counter-sign pre-empts a journalled failover or provision (counter-sign is more urgent). It does **not** run over an identity journal at `Submitted` or later; a `Signed` identity journal whose op no longer extends the head is abandoned first, as `resume` already does.
7. **Zero-trust push relay stays in this plan (`Q3`, `WT-15`).** `WatchtowerNotifier` stays in Task 5. Hosting is the **user's choice**: self-hosted, a co-op, or the user's own runtime emitting the wakeup hint. Data-minimality is stated honestly: it holds `{did, push_target, last_head_cid}` plus the public `DeviceList` (or public control keys) needed to verify signed requests — zero private keys and zero repo data; it *does* learn the DID↔push-token link (metadata).

## Calls Made in This Plan

- **Single source of expected state (`WT-9`).** `IdentityState` (`store.rs`) stays the sole record of expected `{rotation_keys, atproto_key, handle, recovery_key}`. `WatchBaseline` holds only `{ known_head: Cid, own_op_cids: BTreeSet<Cid>, last_checked_at: Option<u64>, last_ok_at: Option<u64> }` — no duplicated `known_state`.
- **Separate `WATCHTOWER_HOLD` key (no `WATCHTOWER_HALT`).** `WATCHTOWER_HOLD` sits under its own SQLite key in `store.rs`, read alongside `override_hold` and `grants_held` by every gate (`WT-6`). **`lift_stale` (`lift_stale_hold` in `lease_driver.rs`) never touches `WATCHTOWER_HOLD`** (`WT-R2-12`).
- **Unwatched staleness threshold (`WT-5`).** Default `UNWATCHED_ALERT_SECS = 12 * 3600` (12 h, leaving ~60 h of the 72 h window). Configurable in `[watchtower]`. Flagged as `WatchFinding::Unwatched { since, last_ok }`.
- **HTTP `Date` skew policy (`WT-14`).** Default `CLOCK_SKEW_ALERT_SECS = 300` (5 min). `Date` is used **only** for the `DirectoryClockSkew` alert and a displayed countdown warning — never to close `can_override`. `can_override` uses `max(local_now, latest_created_at_in_log)`, and signing is refused within `FINAL_MARGIN` (10 min, `identity.rs:166`) of the deadline.
- **Polling intervals.** `watchtower` default `5 min` (replaces `recovery_watch`, running `watch_recovery` first inside the same loop). `relay_watch` default `30 min` (checks both `getHostStatus` and `getRepoStatus`, read-only).

## Review Focus

1. **Silent ratification (`WT-1`, `WT-8`, `WT-R2-7`).** A rogue op must never be absorbed by `set_handle`, `rotate`, `begin_endpoint_held`, `tombstone_ask`, or first-run seeding; every builder calls `fresh_state_checked` and builds from the evaluated log.
2. **Self-inflicted false alarms (`WT-2`, `WT-R2-8`).** A poll while the device's own op is between `Submitted` and `finish` must never trip `WATCHTOWER_HOLD`; first-run seeding exempts this device's own recent recovery and past journals.
3. **Own-key compromise & hold lift (`WT-R2-1`, `WT-R2-2`, `WT-R2-3`).** An unjournalled op under this device's key alerts as foreign; a handle-only rogue op that keeps this device's key stays held across polls; the watchtower never trusts a device list verified against the disputed head.
4. **Counter-sign resumability, pre-emption & attacker race (`WT-3`, `WT-R2-10`, `WT-R2-11`, `Q1`).** Resuming a `CounterSign` at `Signed` on loopback works; extra rogue ops appended after signing do not force a re-sign; pre-empting a deployment pauses it cleanly at the next step boundary; offending key is always removed; dropped counter-ops void any displayed recovery phrase.
5. **Lying, empty, unreachable, or clock-skewed directories (`WT-4`, `WT-5`, `WT-14`).** Every failure mode produces a structured finding; untrusted `Date` headers cannot suppress overrides; `MockPlc` emits `FakeClock` `Date` headers.
6. **Wired gates (`WT-6`, `WT-R2-6`, `WT-R2-9`, `WT-R2-12`, `WT-12`, `R3-A`).** `WATCHTOWER_HOLD` blocks `LeaseDriver`, `auto_failover_check`, and `rotate` while leaving the follower running, and is never cleared by `lift_stale`; `watch accept` requires a vault user-presence check before signing with the control key; final tombstones from another device also record `TombstoneRecord`.
7. **Zero-trust notifier (`WT-15`).** Fake wakeups trigger only direct PLC checks; dead relays set `notifier_stale`; metadata linkability (DID↔push-token and public `DeviceList`) is stated explicitly.

---

### Task 1 [Claude lane, `WT-R2-4`]: Pure watchtower evaluator & counter-op builder (`crates/core`)

*(Fork-critical PLC/counter-op code: Claude lane. Gemini may supply the independent proptest model and fixtures as a patch.)*

**Files:**
- Create: `crates/core/src/watchtower.rs`, `crates/core/tests/watchtower.rs`, `crates/core/tests/watchtower_props.rs`
- Modify: `crates/core/src/plc.rs` (expose `pub fn states(did: &str, log: &[AuditEntry]) -> Result<Vec<(AuditEntry, PlcState)>, PlcError>` wrapping private `replay`, `WT-10`), `crates/core/src/lib.rs` (export `pub mod watchtower;`)

**Interfaces:**
- `pub const CLOCK_SKEW_ALERT_MICROS: u64 = 300 * 1_000_000;`
- `pub const UNWATCHED_ALERT_MICROS: u64 = 12 * 3600 * 1_000_000;`
- `pub struct WatchBaseline { pub known_head: Cid, pub own_op_cids: BTreeSet<Cid>, pub last_checked_at: Option<u64>, pub last_ok_at: Option<u64> }` (`WT-9`).
- `pub struct FieldDiff { pub rotation_keys: Option<(Vec<String>, Vec<String>)>, pub atproto_key: Option<(String, String)>, pub handle: Option<(Option<String>, Option<String>)>, pub endpoint: Option<(Option<String>, Option<String>)>, pub other_services_changed: bool }`
- `pub struct UnexpectedOpInfo { pub op_cid: Cid, pub prev_cid: String, pub created_at: u64, pub signer_index: Option<usize>, pub signer_key: Option<String>, pub diff: FieldDiff, pub removed_this_device: bool, pub can_override: bool, pub override_deadline: Option<u64>, pub cannot_override_reason: Option<String>, pub is_tombstone: bool }`
- `pub enum WatchFinding { Ok, DeviceSignedOp { device: Option<String>, cid: Cid }, UnexpectedOp(UnexpectedOpInfo), ForeignRecovery(UnexpectedOpInfo), ForeignTombstone(UnexpectedOpInfo), NullifiedOwnOp { own_cid: Cid, nullified_by: Option<Cid>, signer_key: Option<String> }, LogDivergence { expected_head: Cid, reason: String }, DirectoryInvalid { reason: String }, Unwatched { since: u64, last_ok: Option<u64> }, DirectoryClockSkew { local_micros: u64, server_micros: u64, skew_secs: u64 } }`
  - `WT-R2-2`: an op signed by `this_device_key` is own **only** if its CID is in `own_op_cids` or equals `pending_op_cid`; otherwise it is `UnexpectedOp` (`can_override = false`, containment guidance). An op signed by a key in `other_device_rotation_keys` does **not** hold grants, and always emits `DeviceSignedOp`.
  - `WT-20`: recovery-shaped foreign ops emit `ForeignRecovery` with clear wording (*"a recovery was made on another device; override only if that wasn't you"*).
  - `WT-5`: invalid/unverifiable logs or empty logs for a known DID become `DirectoryInvalid`.
- `pub fn is_own_op(entry: &AuditEntry, prior_rotation_keys: &[String], this_device_key: &str, other_device_rotation_keys: &[String], own_op_cids: &BTreeSet<Cid>, pending_op_cid: Option<&Cid>) -> OwnClass` (`ThisDevice | OtherDevice | Foreign`) (`WT-R2-2`, `WT-R2-3`, `WT-R2-5`).
- `pub fn evaluate_log(did: &str, baseline: &WatchBaseline, log: &[AuditEntry], this_device_key: &str, other_device_rotation_keys: &[String], pending_op_cid: Option<&Cid>, stored_recovery_key: Option<&str>, now_micros: u64, server_now_micros: Option<u64>) -> Vec<WatchFinding>` (`WT-R2-5`)
  - Validates via `plc::states` / `plc::log_status`; on `Err` or empty log returns `DirectoryInvalid`.
  - Verifies `baseline.known_head` is present in the log (else `LogDivergence`).
  - Uses `effective_now = max(now_micros, max_created_at_in_log)` for `can_override` (`WT-14`). `server_now_micros` is used **only** for `DirectoryClockSkew` and warning text.
  - Takes rank and `override_deadline = first.created_at + OVERRIDE_WINDOW` from the **first** disputed op in the suffix.
  - Sets `can_override` true iff **`this_device_key`** strictly outranks the first disputed op's signer in `prev`'s rotation keys AND `effective_now <= override_deadline` (signing margin `FINAL_MARGIN` enforced in Task 4).
  - Records `removed_this_device` (`WT-R2-1`) when `this_device_key` is absent from the resulting state's `rotation_keys` (or `atproto` key no longer held, matching the 2026-12-22 rule).
  - Detects any `own_op_cids` entry marked `nullified: true` as `NullifiedOwnOp`.
- `pub fn build_counter_op(did: &str, log: &[AuditEntry], info: &UnexpectedOpInfo, replacement_recovery_key: Option<&str>) -> Result<(UnsignedOp, Vec<Cid> /* nullified_cids */), PlcError>` (`WT-10`, `Q1`)
  - Derives `prev` from the first disputed op's `prev` and `restore_state` from `plc::states(did, log)` at `prev`.
  - **Always removes** `info.signer_key` from `rotationKeys` (no boolean flag). Refuses if empty; requires `replacement_recovery_key` (placed last) if removing the recovery key.
  - Returns `(UnsignedOp, nullified_cids)` (no `now_micros` parameter).

- [ ] **Step 1:** Failing unit tests (`crates/core/tests/watchtower.rs`):
  - `matching_head_returns_ok`, `pending_journal_op_treated_as_own` (`WT-2`)
  - `unjournalled_op_under_this_device_key_is_foreign_and_cannot_override` (`WT-R2-2`)
  - `other_listed_device_op_emits_device_signed_op_not_unexpected` (`WT-R2-2`, `WT-R2-5`)
  - `can_override_uses_this_device_key_even_when_not_first_in_list` (`WT-R2-5`)
  - `removed_this_device_flag_false_for_handle_only_rogue_op` (`WT-R2-1`)
  - `unexpected_lower_key_op_is_overrideable_with_exact_deadline`, `chained_rogue_ops_deadline_and_rank_come_from_first_disputed_op`
  - `rank_zero_compromise_cannot_be_overridden`, `past_72h_cannot_be_overridden`
  - `foreign_recovery_classified_distinctly` (`WT-20`), `foreign_tombstone_by_lower_key_within_72h_is_overrideable`, `foreign_tombstone_final_cannot_be_overridden`
  - `missing_known_head_reports_log_divergence`, `empty_or_tampered_log_reports_directory_invalid` (`WT-5`)
  - `nullified_own_op_is_reported`, `server_date_skew_emits_alert_without_closing_can_override` (`WT-14`)
  - `build_counter_op_always_removes_offender_and_requires_new_recovery_when_needed` (`Q1`, `WT-10`)
- [ ] **Step 2:** Non-tautological property tests (`crates/core/tests/watchtower_props.rs`, `WT-19`): independent rank + 72 h window model, plus checking that signed ops from `build_counter_op` pass/fail `plc::may_override` in exact agreement with `can_override`.
- [ ] **Step 3–4:** Fail, implement, pass; `cargo mutants -p pdsswarm-core -f crates/core/src/watchtower.rs`.
- [ ] **Step 5: Commit** `feat(core): watchtower log evaluator and counter-op builder`.

---

### Task 1b [Gemini lane after `C1`, seam]: `MockPlc` clock `Date` header & lying-directory modes (`crates/runtime/src/testkit.rs`)

**Files:**
- Modify (claim seam after `C1` merges): `crates/runtime/src/testkit.rs`

**Interfaces (`WT-4`):**
- Override hyper's default wall-clock `Date` response header in `MockPlc` with `format_http_date(mock_clock.now_micros())`.
- Switches: `DateHeaderMode::{FromClock, Omit, Bad, Skewed(i64)}` and `PlcFaultMode::{None, Return404, RolledBackLog(usize), TamperedSig, Timeout}`.

- [ ] **Step 1–4:** Tests verifying `MockPlc` `Date` matches `FakeClock`, skew/omit/bad modes, and lying modes; pass; commit `feat(runtime/testkit): FakeClock Date header and fault modes for MockPlc`.

---

### Task 2 [Claude lane, after `C1`]: HTTP `Date` header cross-check in `PlcClient` (`crates/device`)

**Files:**
- Modify: `crates/device/src/plc.rs`
- Test: `crates/device/tests/plc_client.rs`

**Interfaces:**
- `pub async fn audit_log_with_time(&self, did: &str) -> Result<(Vec<AuditEntry>, Option<u64>), PlcClientError>` (RFC 7231 / IMF-fixdate parser, zero new crates; `audit_log` delegates; `404` -> `(Vec::new(), server_time)`).

- [ ] **Step 1–5:** Failing tests (`audit_log_with_time_parses_imf_fixdate_header`, `audit_log_with_time_tolerates_missing_or_bad_date_header`, `audit_log_with_time_refuses_redirect`, `audit_log_with_time_uses_mock_fake_clock_date`), implement, pass, mutants on `plc.rs`, commit.

---

### Task 3 [Claude lane, after `C1`]: Persistent watch state, wired `WATCHTOWER_HOLD`, and relay health (`crates/device`)

**Files:**
- Create: `crates/device/src/watchtower.rs` (keeping `watchtower/notifier.rs` from Task 5 intact under `watchtower/mod.rs`)
- Modify (all fork-critical for `WATCHTOWER_HOLD` gates, `WT-6`):
  - `crates/device/src/store.rs` (`WATCH_BASELINE`, `WATCH_REPORT`, `WATCHTOWER_HOLD` storing `{foreign_op_cid, removed_this_device, reason}`, `TombstoneRecord.foreign`, accessors + `Tx` methods — **no** `WATCHTOWER_HALT`)
  - `crates/device/src/lease_driver.rs` (`grants_held()` and `hold()` `HeldElsewhere` read `WATCHTOWER_HOLD`; **`lift_stale` (`lift_stale_hold`) never touches `WATCHTOWER_HOLD`**, `WT-R2-12`)
  - `crates/device/src/identity.rs` (`rotate` ownership check reads `WATCHTOWER_HOLD`; `restored_after` fix rewrites `IdentityState` from validated head per `WT-9`; `ensure_not_ended` handles `foreign: bool` tombstones)
  - `crates/device/src/provision/auto.rs` (`auto_failover_check` declines on `WATCHTOWER_HOLD`)
  - `crates/device/src/provision/relay.rs` (add `repo_status(&self, did: &str)`)
  - `crates/device/src/daemon.rs` (unified `watchtower` loop + `relay_watch` loop; `status` reports `watchtower: off (no directory configured)` when `config.plc` is `None` per `WT-18`; IPC `watch.check`/`watch.status`; wakeup trigger wiring from Task 5)
  - `crates/device/src/lib.rs`
- Test: `crates/device/tests/watchtower_daemon.rs`

**Behaviour:**
- `watchtower::check_once(store, vault, plc, now)`:
  1. Reads `WatchBaseline`, `IdentityState`, active identity journal (`pending_op_cid`, `WT-2`), and the **local store's** signed `DeviceList` (`WT-R2-3`: never one verified against the head being judged) in **one** store lock acquisition; drops lock before network I/O. Today `other_device_rotation_keys` is empty until `C5` adds `rotation_key` to `Device`.
  2. Runs `identity::watch_recovery` first. When `restored_after` is observed (`WT-9`), rewrites `IdentityState` from `identity_from_op` of the validated head (updating `recovery_key` only when the head's last key matches) and clears `restored_after` in one transaction.
  3. On first-run seeding (`WT-8`, `WT-R2-8`): seeds `WatchBaseline` **only** if directory state equals `IdentityState` on `rotation_keys` (in order), `atproto_key`, and `handle`, **and** `plc::nullifiable_until` finds no active non-rank-0 op within 72 h **excluding** `recovery_record.op_cid` and past journal CIDs (which are seeded into `own_op_cids`). Otherwise emits `UnexpectedOp` immediately.
  4. Calls `plc.audit_log_with_time`. Transport error or `404` on a DID with a baseline updates `last_error` and checks `UNWATCHED_ALERT_MICROS` -> `Unwatched` (or `DirectoryInvalid` on `404`/tampered/empty, `WT-5`).
  5. Calls `core::watchtower::evaluate_log` passing `this_device_key` separately (`WT-R2-5`).
  6. If `check_once` sees `OtherDevice`-signed ops past `known_head` (`WT-R2-6`), advances `WatchBaseline.known_head`, rewrites `IdentityState` from the validated head in one transaction, and surfaces `DeviceSignedOp`.
  7. For `NullifiedOwnOp` of a recovery op, leaves halt/hold to `watch_recovery` (`WT-7`).
  8. For any other foreign op (`UnexpectedOp` including unjournalled own-key op, `ForeignRecovery`, non-final `ForeignTombstone`), sets `WATCHTOWER_HOLD { foreign_op_cid, removed_this_device, reason }` — **never** halts the follower (`Q2`).
  9. For **any** final tombstone not signed by this device (`WT-12`, `WT-R2-6`), records `TombstoneRecord { foreign, signer, ... }` (`foreign: true` only when signer was not on the trusted device list) so Decision 9 and `cleanup`/`teardown`-only apply while keeping the local replica.
  10. Lift check (`WT-R2-1`): if `WATCHTOWER_HOLD` is set, lift **only** when the recorded `foreign_op_cid` is nullified in the validated log, or when `removed_this_device == true` **and** the directory names this device again (naming the device alone does **not** lift it).

- [ ] **Step 1:** Failing tests:
  - `first_run_seed_matches_identity_state_and_rejects_past_rogue_op` (`WT-8`)
  - `first_run_seed_exempts_own_recent_recovery` (`WT-R2-8`)
  - `poll_during_own_submitted_op_does_not_set_watchtower_hold` (`WT-2`)
  - `handle_only_rogue_op_keeps_grants_held_across_two_polls` (`WT-R2-1`)
  - `foreign_op_sets_watchtower_hold_blocks_tick_and_auto_failover_without_halting_follower` (`WT-6`, `Q2`)
  - `lift_stale_never_clears_watchtower_hold` (`WT-R2-12`)
  - `other_device_op_advances_baseline_and_identity_state_and_surfaces_status` (`WT-R2-6`)
  - `other_device_final_tombstone_records_ended_non_foreign` (`WT-R2-6`)
  - `recovery_override_halt_stays_independent_of_watchtower_hold`
  - `rotate_repo_key_works_again_after_restored_after` (`WT-9`)
  - `empty_tampered_and_unreachable_directory_emit_structured_findings` (`WT-5`)
  - `foreign_final_tombstone_records_ended_and_keeps_replica` (`WT-12`)
  - `watchtower_reports_off_when_no_directory_configured` (`WT-18`)
  - `relay_flags_non_active_host_and_repo_status_without_holding_leases` (`WT-17`)
- [ ] **Step 2–5:** Fail, implement, pass; mutants on `watchtower.rs`, `store.rs`, `lease_driver.rs`, `identity.rs`, `provision/auto.rs`; commit.

---

### Task 4 [Claude lane, after `C1`]: Ratification guard, staged counter-sign, `watch accept`, and CLI (`crates/device`)

**Files:**
- Modify: `crates/device/src/identity.rs`, `crates/device/src/daemon.rs` (IPC takes `handle_dns` then `exclusive`, `WT-16`), `crates/device/src/bin/pdsswarm.rs` (`pdsswarm watch check`, `pdsswarm watch status`, `pdsswarm watch override`, `pdsswarm watch accept <cid>`)
- Test: `crates/device/tests/watchtower_override.rs`

**Interfaces & Rules:**
- **Ratification guard (`WT-1`, `WT-R2-7`):** Add one async helper `fresh_state_checked(ctx) -> Result<(Vec<AuditEntry>, PlcState), IdentityError>` that fetches the log and runs `evaluate_log`, refusing unless `Ok`. Call it in **every** builder that calls `update_from`: `set_handle`, `rotate`, `begin_endpoint_held`, and `tombstone_ask` — building the op from the exact evaluated log so nothing can land between check and build. `finish` advances `WatchBaseline.known_head` **only** when the new op's `prev` is `known_head` or every intervening op passes `is_own_op` (`WT-R2-6`).
- **`IdentityKind::CounterSign` (`WT-3`, `WT-13`, `WT-R2-10`, `WT-R2-11`, `Q1`):**
  - **Pre-emption mechanics (`WT-R2-10`):** counter-sign raises a pre-empt flag; a running deployment stops at its next step boundary and releases the identity lock while keeping its deployment journal and `operation_hold`; `CounterSign` bypasses `deployment_allows` in `journal_signed`; the deployment resumes after the counter-sign confirms. Refuses over an identity journal at `Submitted`+; abandons a stale `Signed` identity journal whose op no longer extends head.
  - Passes the `PlcState` at `first_disputed_prev` (derived by `build_counter_op`) into `begin`.
  - Refuses to sign within `FINAL_MARGIN` (10 min) of the deadline (`WT-14`).
  - Always removes the offending lower-ranked key (no `--remove-offender` flag). If the offender was the recovery key, generates a new recovery phrase in the same op (shown once, 3-word confirmation on `/dev/tty`).
  - **`resubmit_blocked` arm (`WT-3`, `WT-R2-11`):** resends when `plc::may_override(log, op, effective_now)` still succeeds, the **first** disputed op is unchanged, and every extra nullified op is foreign (so an attacker appending another op cannot force a re-sign). If dropped and a new recovery phrase was shown, explicitly warns the user that the shown phrase is **void** (as `recover` does).
  - On confirmation, updates `IdentityState`, advances `WatchBaseline` (adding counter-op CID to `own_op_cids`), and clears `WATCHTOWER_HOLD` in the same transaction clearing the journal. Best-effort `refresh-identity`.
- **`pdsswarm watch accept <cid>` (`WT-7`, `WT-R2-9`, `R3-A`):** Requires a vault user-presence (Touch ID) check (`vault.rs` `HardwareKeys` `presence`, ~line 88) before `control_signer()` signs a domain-tagged `pdsswarm.watch-accept.v1` payload (the control key itself has no presence gate; never use the rotation key), adopting a legitimate foreign op when this device is in `rotationKeys[0]` of the resulting state; updates `IdentityState`, re-baselines at `<cid>`, and clears `WATCHTOWER_HOLD`.
- **`CounterSignPreview` / `AcceptPreview`:** serializable structs (diff, `nullified_cids`, `removes_key`, `needs_new_recovery_key`, `deadline_micros`, `remaining_secs`, `server_date_warning`) for Goal 8 app sheets.

- [ ] **Step 1:** Failing tests:
  - `set_handle_and_endpoint_refused_while_foreign_op_open` (`WT-1`, `WT-R2-7`)
  - `counter_sign_always_removes_offending_key_and_replaces_recovery_phrase` (`Q1`)
  - `counter_sign_resumes_at_signed_on_loopback_and_every_stage_boundary` (`WT-3`)
  - `counter_sign_resends_when_extra_foreign_op_appended_and_voids_phrase_if_dropped` (`WT-R2-11`)
  - `counter_sign_preempts_parked_failover_and_resumes_after` (`WT-R2-10`)
  - `counter_sign_refuses_submitted_identity_journal` (`WT-13`)
  - `counter_sign_refuses_within_final_margin` (`WT-14`)
  - `counter_sign_reverses_non_final_foreign_tombstone`
  - `counter_sign_non_loopback_requires_tty_confirmation`
  - `watch_accept_signed_by_control_key_adopts_legitimate_foreign_op_and_lifts_hold` (`WT-7`, `WT-R2-9`)
  - `watch_accept_refuses_when_presence_check_cancelled` (`R3-A`)
- [ ] **Step 2–5:** Fail, implement, pass; mutants on `identity.rs`; commit.

---

### Task 5 [Gemini lane — approved to start (`G3-T5`)]: Zero-trust `WatchtowerNotifier` trait, wire protocol & loopback mock (`crates/device`)

**Files:**
- Create: `crates/device/src/watchtower/mod.rs`, `crates/device/src/watchtower/notifier.rs` (unit tests + in-process loopback `axum` mock inside `#[cfg(test)] mod tests`, avoiding `C1`'s `crates/device/tests/*` claim)
- Modify (claim seam): `crates/device/src/lib.rs` (export `pub mod watchtower;`)

**Hosting & Data Minimality (`Q3`, `WT-15`):**
- Hosting is the **user's choice**: self-hosted, a co-op, or the user's own runtime emitting the wakeup hint.
- Stored state: `{did, push_target, last_head_cid}` **plus** the public `DeviceList` (or public control keys) needed to verify signed subscribe/unsubscribe/heartbeat requests. Never holds private keys, rotation keys, lease keys, repo keys, OAuth tokens, or repo data. **Metadata note:** a third-party notifier necessarily links the public DID to a device push target.
- `WakeupHint { did, head_cid, observed_at }` is strictly advisory: triggers a direct PLC check via callback; never sets a hold or trusts `head_cid`.

**Interfaces:**
- `NotifierAction::{Subscribe, Unsubscribe, Heartbeat}`
- `NotifierPayload { ty, version, action, did, push_target, last_head_cid, heartbeat_interval_secs, device_id, iat, jti }`
- `SignedNotifierRequest { alg, payload, sig }` (signed by a listed device `control_key`, domain-tagged `"pdsswarm.watchtower-notifier.v1"`, unknown `alg` refused, PQ-ready for `C5`)
- `trait WatchtowerNotifier: Send + Sync { subscribe, unsubscribe, heartbeat -> Result<NotifierHealth, NotifierError> }`
- `HttpWatchtowerNotifier` (uses `check_runtime_url`, `crate::http::client`, no redirects, capped response body)
- `is_notifier_stale(health, now_secs, heartbeat_interval_secs)` (`3 * heartbeat_interval_secs`)

- [ ] **Step 1–4:** Tests (`notifier_subscription_roundtrip_and_no_private_key_or_repo_data`, `notifier_rejects_unknown_alg_unlisted_key_bad_did_tamper_and_replay`, `fake_wakeup_triggers_direct_plc_check_and_ignores_wrong_did`, `stale_notifier_heartbeat_boundary_checks`, `http_notifier_refuses_plain_http_non_loopback_and_redirects`, `http_notifier_rejects_oversized_response`), implement, pass; commit.

---

### Task 6 [Claude lane, after `C1` & `G2`]: Integration, crash sweeps & Snowglobe interop (`crates/device/tests`)

**Files:**
- Create: `crates/device/tests/watchtower.rs`

- [ ] **Step 1:** `e2e_rogue_handle_and_key_detected_and_counter_signed`, `e2e_recovery_override_and_watchtower_coexist`, `e2e_sweep_counter_sign_crashes`, `#[ignore] snowglobe_plc_audit_log_watch_and_skew` (parameterized by `SNOWGLOBE_PLC_URL`).
- [ ] **Step 2:** `scripts/tranche-guard.sh main HEAD` passes and `cargo mutants` is clean on all fork-critical files listed under Global Constraints.
- [ ] **Step 3: Commit** `test(device): end-to-end watchtower integration, crash sweep, and Snowglobe test`.

# Verification Phase 0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Check pdsswarm's safety properties mechanically: property tests for the pure PLC, lease and seq rules, and exhaustive crash-point sweeps for every journalled operation, checked against one shared set of invariants.

**Architecture:**
- The core properties are proptest relations between functions that already exist, checked against small independent oracles written from the spec's rules (rank, 72 h, takeover).
- The device sweeps use the store's existing fault injection (`Store::fail_after(k)`, which fires at the k-th fault point) and the mock adapters' `crash_after`. They run every operation to each cut point, resume, and assert the invariants in `tests/support/invariants.rs`.
- No production code changes, except where a test exposes a bug. Each such bug becomes its own failing-first fix commit, recorded in the ledger.

**Tech Stack:**
- Rust;
- `proptest = "1"`, as a dev-dependency of `pdsswarm-core` and `pdsswarm-device` only;
- the existing testkit (`MockPlc`, `TestRuntime`, `Stack`, `World`).

**Spec:**
- `docs/superpowers/specs/2026-12-25-verification-design.md`;
- `docs/superpowers/specs/2026-12-12-sovereign-pds-design.md` (lease, PLC, tombstone, teardown and seq rules).

**Starts after** `fix/state-machines` merges. Tasks 2, 3 and 5 rely on its rules:
- a lease-key change waits out the old lease;
- seqs beyond the clock are refused;
- holds are owned by journal kind.

## Global Constraints

- **Values from the spec, verbatim:**
  - `OVERRIDE_WINDOW = 72 h` (`plc.rs:37`);
  - `MAX_ROTATION_KEYS = 5`;
  - `DEFAULT_SKEW_MARGIN = 30 s`;
  - `DEFAULT_LEASE_WITH_RENEWER = 15 min`;
  - `DEFAULT_LEASE_NO_RENEWER = 24 h`;
  - `MAX_FUTURE_SKEW = 300 s` (`tid.rs:16`);
  - seqs stay below 2^53.
- **Proptest budget:** 256 cases by default. Set it with `PROPTEST_CASES` in the guard. Each property test should finish in under 10 s at 256 cases in debug.
- **No network.** No `cargo mutants` and no hand-applied mutants on Ian's Mac; mutants run on a large build host. Any scratch build uses its own `CARGO_TARGET_DIR`.
- **Keep proptest's failure-persistence files.** Commit the `proptest-regressions/` files that proptest writes when a case fails.
- **Done means:**
  - fmt, clippy `-D warnings` and touched tests run in the foreground;
  - the orchestrator runs `scripts/tranche-guard.sh main HEAD`;
  - each commit ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A recovery override at exactly 72 h**, with `created_at` equal to `head.created_at + OVERRIDE_WINDOW`: it is allowed, and 1 µs later it is refused. The boundary is inclusive, matching did-method-plc's `RECOVERY_WINDOW`, because the real directory decides. The test is in Task 1, `override_window_boundary_is_inclusive`.
2. **Clock skew in both directions at once**: the holder is 30 s fast and the issuer 30 s slow, or the reverse. There must never be two valid signers. Task 2, the skew strategy.
3. **A crash during the resume itself**: a second fault on the resumed run. Task 5, `sweep` with `double: true`.
4. **A PLC directory that accepts the op but whose reply is lost**: the next run must find the op in the log and must not sign a second one. Task 6, the `lost_reply` variant.
5. **A tombstoned DID during a sweep**: no grant, no op and no rebuild after it. Task 6, the tombstone sweep's final invariant.

---

### Task 1: PLC log generator and the override properties

**Files:**
- Modify: `crates/core/Cargo.toml` (`[dev-dependencies] proptest = "1"`)
- Create: `crates/core/tests/support/plc_gen.rs`
- Create: `crates/core/tests/plc_props.rs` (with `mod support;` and `support/mod.rs`)

**Interfaces:**
- Produces, in `plc_gen`:
  - `fn key_pool() -> Vec<SigningKey>`: 6 fixed keys, mixing P-256 and K-256 and built from fixed seeds the way `crates/core/tests/lease.rs` builds its `keys()`.
  - `fn arb_log() -> impl Strategy<Value = GenLog>`.
  - `struct GenLog { did: String, log: Vec<AuditEntry>, keys: Vec<SigningKey> }`.
  - `fn sign_op(prev: Option<&Cid>, rotation: &[String], signer: &SigningKey, ...) -> SignedOp`.
- **The generator**, which must not call the code under test:
  - Build a genesis, then 0–5 operations that extend the head. Each is signed by a key from the previous rotation set, and the rotation sets are drawn from the pool, with at most 5 keys.
  - Gaps between `created_at` values are drawn from {1 s, 71 h 59 m, 72 h, 72 h + 1 µs, 30 d}.
  - Optionally add one fork: an operation whose prev is an earlier entry, signed by a key that ranks strictly higher than the signer of the first nullified entry, within `OVERRIDE_WINDOW` of that entry. Mark every later entry `nullified: true`, as the oracle for the spec's rule.

- [ ] **Step 1:** In `plc_props.rs`, write the properties as `proptest!` tests:
  - `extending_the_head_nullifies_nothing`: for any `GenLog` and any key `k` in the head's `rotation_keys`, an op with prev = head signed by `k` gives `may_override(&log, &op, now) == Ok(vec![])`.
  - `no_override_once_no_window_is_open`: if `nullifiable_until(did, &log)` is `Ok(None)` or `Ok(Some(t))` with `t < now`, and `head.rotation_keys[0]` is pool key 0, then for every op whose prev is not the head, signed by any pool key, `may_override(&log, &op, now)` is `Err(_)`.
  - `override_nullifies_exactly_the_suffix`: for a fork op from a higher-ranked key inside the window, `may_override` returns exactly the CIDs after its prev, in log order.
  - `override_window_boundary_is_inclusive`: a fork at `created_at = entry.created_at + OVERRIDE_WINDOW` is `Ok`, and at `+ 1` µs it is `Err(LateOverride)` (did-method-plc's rule; corrected 2026-12-25).
  - `replay_head_is_last_unnullified`: replaying the log yields the head CID of the last entry with `nullified == false`. Use the public replay entry point (`PlcState` from the log; find it next to `replay` at `plc.rs:636`).
- [ ] **Step 2:** Run `cargo test -p pdsswarm-core --test plc_props`. Any failure is either a generator bug, so fix the generator, or a real bug. A real bug stops the task: record it in the ledger and fix it failing-first in its own commit.
- [ ] **Step 3:** Commit: `test(core): property tests for PLC override and nullification`.

### Task 2: Lease properties, with multi-party simulation under skew

**Files:**
- Create: `crates/core/tests/lease_props.rs`

**Interfaces:**
- Consumes the public `LeaseState` API: `genesis`, `set_device_list`, `issue`, `takeover`, `accept`, `release`, `record_release`, `rotate_repo_key`, `may_sign`, `highest_epoch`, `current`, `released`, `ended_by_rotation`. Also `FakeClock`, and the device-list helpers copied from `tests/lease.rs` (`keys`, `list`).
- Defines `enum Act`:
  - `Issue{to: H}` and `Takeover{to: H}`;
  - `Deliver{to: H}` (the holder `accept`s the last lease issued to it);
  - `Release{from: H}` (the holder releases, and the issuer `record_release`s if `delivered`);
  - `RotateRepo`;
  - `ChangeLeaseKey{deliver_to: Vec<H>}`;
  - `Advance{micros: u64}` and `StepWall{party: P, delta: i64}`;
  - `Restart{party: P}` (the party's monotonic clock resets, and its state reloads from serde as the store would).
- `H ∈ {A, B}` are holders; `P` is the issuer, A or B. Each party has its own `FakeClock`. Wall offsets stay within ±`DEFAULT_SKEW_MARGIN`.

- [ ] **Step 1:** Write the properties:
  - `one_valid_signer`: after every `Act` in any sequence of up to 40, at most one of A and B has `may_sign(holder, own_clock, head)` true while also holding the issuer's current repo key. Only a holder that has applied the latest `RotateRepo` (fed through `rotate_repo_key`) counts as valid.
  - `epochs_strictly_increase`: each successful `issue` or `takeover` returns a lease whose epoch is greater than every epoch issued before it.
  - `takeover_waits`: an `issue` to a holder other than the current one succeeds only if at least one of these holds: the issuer's time is at least the old lease's expiry plus `skew_for`; a release was recorded; the issue came after `RotateRepo`.
  - `lease_key_change_waits`: Ian's 2026-12-25 rule. After `ChangeLeaseKey{deliver_to: []}`, an issue to the other holder is refused until the old lease's expiry plus skew, or a recorded release.
  - `serde_roundtrip_preserves_decisions`: after any sequence, a party reloaded from serde gives the same `may_sign` and `issue` result as before at the same instant. A restart only resets the monotonic clock.
- [ ] **Step 2:** Run `cargo test -p pdsswarm-core --test lease_props`. Handle real bugs as in Task 1.
- [ ] **Step 3:** Commit: `test(core): lease properties: one valid signer under skew, restart and key change`.

### Task 3: Seq properties

**Files:**
- Modify: `crates/core/tests/tid_seq.rs`

- [ ] **Step 1:** Add proptest tests:
  - `seq_strictly_increases`: for any floor in `0..=now + MAX_FUTURE_SKEW` and any sequence of wall steps (backwards included), successive `next()` values strictly increase and stay below `1 << 53`.
  - `seq_floor_beyond_clock_refused`: a floor above `now + MAX_FUTURE_SKEW`, or at or above `1 << 53`, is refused by whatever API `fix/state-machines` gave this (read `seq.rs` and the runtime's hydrate check).
- [ ] **Step 2:** Run `cargo test -p pdsswarm-core --test tid_seq`, then commit: `test(core): seq properties`.

### Task 4: The resend property

**Files:**
- Modify: `crates/device/src/identity.rs` (a `#[cfg(test)] mod props` at the end of the file; `resubmit_blocked` at `:981` is private)
- Modify: `crates/device/Cargo.toml` (`[dev-dependencies] proptest = "1"`)

- [ ] **Step 1:** `resend_never_overrides`: for any log from a local copy of Task 1's generator (`#[path]`-include `crates/core/tests/support/plc_gen.rs`), and any op, if `resubmit_blocked(did, &op, &log, attempted)` is `Ok(None)`, then `may_override(&log, &op, now)` is `Ok(v)` with `v.is_empty()`, or `Err(_)`.
- [ ] **Step 2:** Run `cargo test -p pdsswarm-device --lib props`, then commit: `test(device): a resend never overrides`.

### Task 5: Sweep harness and shared invariants

**Files:**
- Create: `crates/device/tests/support/invariants.rs`
- Create: `crates/device/tests/support/sweep.rs`
- Modify: `crates/device/tests/support/mod.rs`

**Interfaces:**
- Produces, in `invariants`:
  - `fn at_rest(store: &Store, plc: &MockPlc, did: &str, view: &RestView)`. `RestView { fly_apps: Vec<String>, buckets: Vec<String>, tombstoned: bool }` is built by each caller from its `Stack` or `World`. It panics with the invariant's name on any of these:
    - **I1:** grants held with no journal of the hold's kind. Ownership is as `fix/state-machines` defines it.
    - **I2:** an identity or deploy journal left after a run that returned `Ok`.
    - **I3:** a non-genesis op in `plc.ops(did)` whose CID the device never confirmed. Use a recording test tty through `World::ctx_with(.., Some(tty))`. If the PLC client skips confirmation for a loopback directory, add a test-only `PlcClient::require_confirmation(self) -> Self` and use it here.
    - **I4:** two ops with the same prev in the log, both signed by this device, unless the second is a deliberate override.
    - **I5:** the deployment record names an app absent from `fly_apps`, or a bucket absent from `buckets`, while not torn down.
    - **I6:** after a tombstone, any lease issued, op signed, or deployment record written.
  - `fn grants_next_tick(daemon) -> bool`: the device grants within one tick, unless tombstoned or under an override.
- Produces, in `sweep`:
  - `async fn sweep<S, Fut>(name: &str, double: bool, setup: impl Fn() -> Fut, run: impl Fn(&S) -> BoxFuture<Result<(), String>>, resume: impl Fn(&S) -> BoxFuture<Result<(), String>>, check: impl Fn(&S))`, where `Fut: Future<Output = S>` and `S` exposes its store through a `fn store(&S) -> &Arc<Mutex<Store>>` closure parameter.
  - The loop is the one in `teardown.rs:505` generalised: for `k` in 0.., set up, arm `fail_after(k)`, run, clear, then resume if a journal exists, otherwise re-run. Then `check`. Stop when the fault never fired, and assert `k > 3`.
  - With `double: true`, also arm `fail_after(j)` for every `j` on the resumed run, and resume again.
  - Every panic message names `name`, `k` and `j`.

- [ ] **Step 1:** Port `teardown.rs::cut_off_at_every_store_write_finishes` to `sweep`. It must stay green with the same number of fault points.
- [ ] **Step 2:** Port `rotate.rs:1428` and `:1452` to `sweep`. They must stay green.
- [ ] **Step 3:** Run `cargo test -p pdsswarm-device --test teardown --test rotate`, then commit: `test(device): a shared crash sweep and invariants`.

### Task 6: Sweep every journalled operation

**Files:**
- Modify: the test files named in the list below. Each gets a `sweep_<op>` test (with `double: true`), and each calls `invariants::at_rest` in `check`.

**Operations, with the store-write sweep first and then the extra fault each one adds:**
- `create.rs`: `create`, plus a lost directory reply (`MockPlc::fail_next_post` after the op is stored; the `lost_reply` variant).
- `identity.rs`: `set_handle`, plus `lost_reply`.
- `tombstone.rs`: `tombstone`, plus `lost_reply`. After this sweep `check` asserts I6.
- `rotate.rs`: `rotate_repo_key`, plus a runtime that goes silent during release.
- `move_hostname.rs`: `move`, plus the old runtime going silent after the hold at stages 2, 3 and 4. Resume uses the move abort from `fix/state-machines`.
- `failover.rs`: the graceful, waiting, fast and from-device paths, each as a store-write sweep. The adapter crash points from `failover_crash_points_resume` stay.
- `provision.rs`: `provision`, as a store-write sweep beside the existing adapter points.
- `drill.rs`: `drill::run`.
- `recover.rs`: `recover`, then join.
- `teardown.rs`: already swept in Task 5. Add the `lost_reply` variant for a teardown whose DID was tombstoned first.

- [ ] **Step 1:** Add the sweeps one file at a time, running each file's tests in the foreground.
- [ ] **Step 2:** A failing sweep is a finding. Record it in the ledger under Problems, with name, `k`, `j` and the panic. Fix it failing-first in its own commit, `fix(device): ...`. The sweep is the failing test, so no separate repro is needed. If the fix needs a design decision, stop and ask.
- [ ] **Step 3:** Commit each file as `test(device): crash sweep for <op>`.
- [ ] **Step 4:** Report the fault-point count of each sweep and the wall time of the full device suite. If the device suite grows by more than 3 minutes, mark the slowest double sweeps `#[ignore]` with a reason, and add them to the a large build host job in Task 7.

### Task 7: Wire it in

**Files:**
- Modify: `scripts/tranche-guard.sh` (export `PROPTEST_CASES=256` unless it is already set)
- Modify: `CLAUDE.md` (one line under Commands: property tests and sweeps, plus how to run the ignored deep sweeps on a large build host with `PROPTEST_CASES=4096 cargo test -- --ignored sweep_`)

- [ ] **Step 1:** Run `scripts/tranche-guard.sh main HEAD` locally as a smoke test. The orchestrator re-runs it as the gate.
- [ ] **Step 2:** Commit: `chore: property tests and sweeps in the guard`.

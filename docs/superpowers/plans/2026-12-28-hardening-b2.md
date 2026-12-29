# Hardening (B2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement Ian's decisions of 2026-12-28 numbered 1, 2, 5, 7, 8, 9 and 10, plus a startup warning when the saved runtime is older than `MIN_RUNTIME_VERSION`.

**Architecture:** Most changes are small and local. Two of them touch the lease protocol:
- **Decision 2** tightens what a runtime may sign: a commit's `rev` must fall inside the lease.
- **Decision 7** lets the device's issuing config grow as well as shrink, capped by the maximum the runtime now advertises.

Both keep the A4 invariant: within a process the monotonic floors only grow, and only a hand-over starts a new claim.

**Tech Stack:** Rust; `crates/core` (lease), `crates/runtime` (axum), `crates/device` (driver, daemon, provisioning); proptest.

**Spec:** `docs/superpowers/specs/2026-12-12-sovereign-pds-design.md`, "Decisions of 2026-12-28". Background: `docs/reviews/2026-12-26-clean-sheet-dispositions.md` ("Progress (2026-12-27, later)") and `.superpowers/sdd/2026-12-26-a4/agy-review.md` (A4-R7).

## Global Constraints

- **Out of scope:** decisions 3 (MED-3) and 4 (MED-9). Do not edit the areas tranche B1 is fixing: `provision/fly.rs`, `provision/tigris.rs`, `http.rs`, `steps::verify_hostname`, `drill.rs`, and the unmanaged-entry handling in `teardown.rs`.
- **The A4 invariant** (`lease_driver.rs` `LeaseWait` doc; `tests/lease_wait_props.rs`): within a process, a floor only grows, and only a hand-over starts a new claim.
- **Checks** run in the foreground under `timeout`:
  - `cargo fmt --check`;
  - `cargo clippy --all-targets -- -D warnings`;
  - the test binaries a task touches.
- **Mutants:** never run `cargo mutants` here; the orchestrator runs them on a large build host.
- **Commits:** one per task, ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **New wire and environment names:**
  - `max_lease_micros`, in the `/control/v1/identity` JSON;
  - `PDSSWARM_MIN_DEVICE_LIST_VERSION`, in the runtime's environment.
- **Runtime version:** goes from `0.3.0` to `0.4.0` (Task 4), because the identity wire changes and the runtime gains new behaviour.

## Review Focus

These are the cases most likely to bite. Each has a test in its owning task.

1. **A device firehose token that fails** gets a 401 and never falls back to the public pool. Failure cases: a replay (same `jti`), the wrong `lxm`, or a scheme other than Bearer. (Task 2)
2. **A runtime that advertises a tiny or huge maximum lease** lowers no bound, and the device never issues a lease shorter than `2 × skew`. A runtime that does not send the field (older than 0.4.0) gets today's behaviour. (Tasks 4, 5)
3. **A failover from a 15 min runtime onto a 24 h one:**
   - the next grant is 24 h;
   - the claim's floor still covers the 15 min lease;
   - a restart afterwards still waits a full window. (Task 5)
4. **The minimum device-list version:**
   - a list at exactly the minimum is accepted, and one just below it gets a 409;
   - the default of 0 changes nothing;
   - an unparseable value fails the boot (`ConfigError::Invalid`). (Task 3)
5. **A tombstone confirmed while the follower runs** stops the follower, even though a deployment record remains. (Task 7)

---

### Task 1: A commit's rev stays inside the lease (decision 2, LOW-4(a))

**Files:**
- Modify: `crates/runtime/src/writer.rs` (`signing_window`, `apply`)
- Test: `crates/runtime/tests/writer.rs`

**Interfaces:**
- Produces:
  ```rust
  /// Read under one acquisition of the lease lock.
  struct SigningWindow {
      /// How long bucket I/O may take; as returned today.
      io: Duration,
      /// The lease end, `cur.expires - lease.skew_for(cur)`, in µs.
      end: u64,
  }

  fn signing_window(&self, head_rev: &Tid) -> Option<SigningWindow>
  ```

- [ ] **Step 1: Write the failing test** `a_commit_whose_rev_reaches_the_lease_end_is_read_only`.
  - Set up as in `log_put_is_bounded_by_the_lease`: `hydrated(…)`, `rt.grant(&c)`, `cfg = *rt.lease.lock().unwrap().config()`. Then `c.advance(cfg.length_micros - cfg.skew_margin_micros - 1)`, so `now == end - 1`.
  - The first `apply(post("a"))` is `Ok`, and its rev's `micros() == end - 1`.
  - The second `apply(post("b"))`, on the same clock, needs rev `end`. It is `Err(WriteError::ReadOnly)`.
  - The head after the refusal equals the head after the first commit, and `rt.writer.read().n` is unchanged.
- [ ] **Step 2:** `timeout 600 cargo test -p pdsswarm-runtime --test writer a_commit_whose_rev` fails, because the second commit is written.
- [ ] **Step 3: Change `signing_window` and `apply`.**
  - `signing_window` returns `SigningWindow`. It computes `end` and `io` from the same `lease` guard, after the `may_sign` check.
  - In `apply`'s loop, right after `let rev = core.tids.next_after(&head_rev)?;`:
    ```rust
    if rev.micros() >= w.end { return Err(WriteError::ReadOnly); }
    ```
  - `persist` gets `w.io`.
  - The pre-check above the loop uses `.ok_or(ReadOnly)?` as now.
- [ ] **Step 4:** the `writer` and `push` tests pass. Run fmt and clippy.
- [ ] **Step 5: Commit** `fix(runtime): a commit's rev stays inside the lease (LOW-4a)`.

**Why the one lock matters:** a renewal can land between the read and the commit. Because the end and the bound come from the same read, that renewal can only make the check stricter than it needs to be. The window can never come out longer than the lease the check saw.

---

### Task 2: Reserved device firehose slots (decision 1, A1-R1)

**Files:**
- Modify:
  - `crates/runtime/src/config.rs` (constant);
  - `crates/runtime/src/lib.rs` (the `AppState` field);
  - `crates/runtime/src/firehose.rs` (`subscribe_repos`);
  - `crates/device/src/client.rs` (`subscribe_heard` sends a token).
- Test:
  - `crates/runtime/tests/firehose.rs`;
  - `crates/device/tests/client.rs`.

**Interfaces:**
- Produces:
  - `pub const DEVICE_FIREHOSE_SLOTS: usize = 4;` in `config.rs`;
  - `pub firehose_devices: Arc<tokio::sync::Semaphore>` on `AppState`.
- **Rule in `subscribe_repos`:**
  - **With an `Authorization` header** (any scheme), the request goes through `control::device_auth(&state, &method, &uri, &headers)` with lxm `"GET /xrpc/com.atproto.sync.subscribeRepos"`. If that fails, the answer is its 401 (`AuthMissing`, `InvalidToken` or `TokenReplayed`). If it passes, the request takes a `firehose_devices` permit. If none is free, the answer is a 503 `TooManySubscribers`. A device subscriber takes no `IpSlot` and no permit from the public pool.
  - **With no `Authorization` header,** the path is unchanged: the per-IP cap, then the public pool.
- **Client:** `subscribe_heard` adds `Authorization: Bearer {self.token(&Method::GET, "/xrpc/com.atproto.sync.subscribeRepos")}` to every connect. There is no client-side fallback (see open point C). A 401 on the upgrade becomes:
  ```rust
  ClientError::Api { status: 401, error: "AuthRequired", .. }
  ```
  The replica logs it and backs off, as it does for any connect failure.

- [ ] **Step 1: Write the failing tests** in `firehose.rs`. A helper `ws_auth(w, ip, auth: Option<&str>) -> Result<Ws, StatusCode>`, built like `ws_from`, sets both headers.
  - `a_device_subscribes_with_the_public_pool_full`:
    - take every public permit (`try_acquire_many_owned(MAX_FIREHOSE_SUBSCRIBERS)`) and fill one IP to `MAX_FIREHOSE_SUBSCRIBERS_PER_IP`;
    - `ws_auth(same ip, Some(&format!("Bearer {}", w.device.device_token("GET /xrpc/com.atproto.sync.subscribeRepos"))))` is `Ok`;
    - `firehose_devices.available_permits() == DEVICE_FIREHOSE_SLOTS - 1`.
  - `device_firehose_slots_are_four`:
    - four device sockets connect, and the fifth gets `SERVICE_UNAVAILABLE`;
    - an anonymous socket still connects;
    - dropping one device socket frees its slot (use `until`).
  - `a_failing_device_token_is_401_not_the_public_pool`: each case answers `UNAUTHORIZED`, and the public pool's `available_permits()` is unchanged:
    - a garbage bearer;
    - a token for `"GET /control/v1/identity"`;
    - a replayed token;
    - `"Basic x"`.
- [ ] **Step 2:** `timeout 600 cargo test -p pdsswarm-runtime --test firehose device` fails.
- [ ] **Step 3: Implement it.**
  - Add the extractors `method: Method` and `uri: Uri` to `subscribe_repos`.
  - The permit and the upgraded socket's lifetime work as in the public path. Drop `(permit,)` after `serve`.
- [ ] **Step 4: Write the device test** `the_follower_subscribes_as_a_device` in `crates/device/tests/client.rs`, against an attached testkit runtime:
  - take every public permit through `rt.state.firehose_subscribers`;
  - `client.subscribe(Some(0))` still yields the first frame.

  Then run the runtime `firehose` tests and the device `client`, `replica` and `daemon` tests.
- [ ] **Step 5: Commit** `feat: reserve four firehose slots for device-authenticated subscribers (A1-R1)`.

---

### Task 3: Minimum device-list version (decision 5, A5-R4)

**Files:**
- Modify:
  - `crates/core/src/lease.rs`;
  - `crates/runtime/src/config.rs`;
  - `crates/runtime/src/lib.rs` (`AppState::boot`);
  - `crates/device/src/provision/steps.rs` (`push_and_start` only);
  - `crates/device/src/provision/mod.rs` (the name constant);
  - `crates/device/tests/support/cloud/fly.rs` (`RUNTIME_VARS`).
- Test:
  - `crates/core/tests/lease.rs`;
  - `crates/runtime/tests/control.rs`;
  - `crates/device/tests/provision.rs`.

**Interfaces:**
- Core:
  ```rust
  /// `list_version = max(list_version, version)`: a list at or below it is refused
  /// (`StaleDeviceList`).
  pub fn raise_list_floor(&mut self, version: u64)
  ```
- Runtime:
  - `Config.min_device_list_version: u64`, read from `PDSSWARM_MIN_DEVICE_LIST_VERSION`. It is a plain integer, not seconds. It defaults to 0, and a value that does not parse is `ConfigError::Invalid("PDSSWARM_MIN_DEVICE_LIST_VERSION")`.
  - `AppState::boot` calls `raise_list_floor(cfg.min_device_list_version.saturating_sub(1))` on the genesis lease state before `load_devices`. A stored list below the minimum is then filtered out, exactly as a list that does not verify is today.
  - `POST /control/v1/devices` needs no change. `adopt_lease_key(check)` already maps `StaleDeviceList` to a 409.
- Device:
  - `pub const MIN_DEVICE_LIST_VERSION_VAR: &str = "PDSSWARM_MIN_DEVICE_LIST_VERSION";` in `provision/mod.rs`.
  - `push_and_start` inserts the variable into `spec.env` with the store's `device_list()?.map(|l| l.body.version)`, and leaves it out when the store has no list.
  - `runtime_env`'s signature is unchanged, so `tests/live.rs` and `tests/fly.rs` are untouched.

- [ ] **Step 1: Write the failing tests.**
  - core `a_raised_list_floor_refuses_lists_at_or_below_it`:
    - `raise_list_floor(4)`, then a v4 list gets `Err(StaleDeviceList { got: 4, highest: 4 })` and a v5 list is `Ok`;
    - `raise_list_floor(2)` afterwards leaves `list_version() == 5`.
  - runtime `a_device_list_below_the_minimum_is_refused`:
    - boot with `("PDSSWARM_MIN_DEVICE_LIST_VERSION", "5")`;
    - POST a v4 list: 409 `StaleDeviceList`;
    - POST a v5 list: 200.
  - runtime `boot_ignores_a_stored_list_below_the_minimum`:
    - the bucket's `account/devices.json` holds v3, and the boot has min 5;
    - `state.device_list().is_none()` and `lease.list_version() == 4`;
    - with min 3, the stored v3 list is loaded.
  - runtime `config_reads_the_minimum_device_list_version`: unset gives 0, `"7"` gives 7, `"x"` gives `Invalid`.
  - device `a_deployed_runtime_is_floored_at_the_stored_device_list_version`:
    - after `Stack::provisioned()`, `fly.state.boots.last()["PDSSWARM_MIN_DEVICE_LIST_VERSION"] == store.device_list().version.to_string()`;
    - the booted runtime's `lease.list_version() == version - 1` or higher.
- [ ] **Step 2:** the tests fail.
- [ ] **Step 3:** implement as in Interfaces.
- [ ] **Step 4:** run the core `lease` tests, the runtime `control` tests, and the device `provision`, `failover` and `fly` tests.
- [ ] **Step 5: Commit** `feat: a fresh runtime refuses a device list older than the device's (A5-R4)`.

---

### Task 4: `adopt_config` in core, and the runtime reports its maximum lease (decision 7, part 1)

**Files:**
- Modify:
  - `crates/core/src/lease.rs`: `shorten_config` is replaced by `adopt_config`;
  - `crates/runtime/src/control.rs` (`identity`);
  - `crates/device/src/client.rs` (`Identity`);
  - `crates/runtime/Cargo.toml` (version `0.4.0`);
  - `crates/device/src/provision/image.rs` (MIN, see open point A).
- Test:
  - `crates/core/tests/lease.rs`;
  - `crates/runtime/tests/control.rs`;
  - `crates/device/tests/client.rs`.

**Interfaces:**
- Core (replaces `shorten_config`, both definition and callers):
  ```rust
  /// Issue on `cfg` from now on, whether longer or shorter. Returns true if it changed.
  /// Every bound only grows until the next hand-over: `longest` is set to the
  /// `bound_config()` from before the change, so `bound_config()` (the field-wise max
  /// of `longest` and `cfg`) never decreases. The recorded `max_expires`, `max_skew`
  /// and recovered window are untouched.
  pub fn adopt_config(&mut self, cfg: LeaseConfig) -> bool
  ```
  The body is `shorten_config`'s, without the length guard: `if cfg == self.cfg { return false }`.
- Runtime `identity` adds `"max_lease_micros": lease.max_length()`. That is the runtime's length plus skew, the exact bound `Lease::verify` applies.
- Client: `Identity.max_lease_micros: Option<u64>`, read with `v["max_lease_micros"].as_u64()`. It is `None` from a runtime older than 0.4.0.

- [ ] **Step 1: Write the failing tests.**
  - core: rewrite `shorten_config_adopts_only_a_different_config_no_longer` as `adopt_config_never_lowers_the_bound_config`:
    - adopting `cfg(LEN + 1, SKEW / 2)` returns true, with `config() == cfg(LEN + 1, SKEW / 2)` and `bound_config() == cfg(LEN + 1, SKEW)`;
    - adopting `cfg(HOUR, SKEW)` returns true, and `bound_config()` is still `cfg(LEN + 1, SKEW)`;
    - adopting the same config again returns false;
    - after an `issue` to another holder (a hand-over), `bound_config() == config()`.
  - Keep the existing test at `tests/lease.rs:1860` with `shorten_config` renamed.
  - runtime `identity_reports_the_maximum_lease`: a runtime booted with `PDSSWARM_LEASE_LENGTH_SECS=900` reports `max_lease_micros == 930_000_000`.
  - device client: `identity().max_lease_micros` is `Some(…)` from a testkit runtime.
- [ ] **Step 2:** the tests fail (compile errors count).
- [ ] **Step 3: Implement it.**
  - `LeaseWait::load` temporarily calls `issuer.adopt_config(issue_config(cfg, issuer.config(), None))`, from Task 5. Task 4 may inline the `None` case: `length = min(cfg.length, stored.length)`.
  - Bump the runtime version to `0.4.0`.
- [ ] **Step 4:** run the core `lease` tests, the runtime `control` tests, and the device `client`, `lease_driver` and `lease_wait_props` tests (the last must stay green with today's acts).
- [ ] **Step 5: Commit** `feat: the runtime reports its maximum lease; LeaseState adopts a longer config (A4-R7)`.

---

### Task 5: The device issues `min(desired, runtime max)` (decision 7, part 2)

**Files:**
- Modify: `crates/device/src/lease_driver.rs`
- Test:
  - `crates/device/tests/lease_driver.rs`;
  - `crates/device/tests/lease_wait_props.rs`.

**Interfaces:**
- Produces, in `lease_driver.rs` (pure, so the property test can call it):
  ```rust
  /// The config to issue on: `desired`'s skew, and a length of
  /// `desired.length.min(cap)`, where
  /// - `cap = runtime_max.max(2 * desired.skew)` (saturating) when the runtime
  ///   reports a maximum;
  /// - `cap = stored.length` when it does not (a runtime older than 0.4.0, or none
  ///   seen yet): never lengthened, as before.
  pub fn issue_config(desired: &LeaseConfig, stored: &LeaseConfig, runtime_max: Option<u64>) -> LeaseConfig
  ```
  - `Inner.runtime_max: Option<u64>` is the last identity's value. It is not persisted.
  - `LeaseStatus` gains:
    - `configured_length: u64`, which is `self.cfg.length_micros`;
    - `runtime_max_lease: Option<u64>`.
- **Where the config is adopted:**
  - **Load.** `LeaseWait::load` replaces `shorten_config(*cfg)` with `issuer.adopt_config(issue_config(cfg, issuer.config(), None))`. The holder state adopts `*cfg` (`holder.adopt_config(cfg)` in `LeaseDriver::build`). The holder is the device itself, and its acceptance cap must admit every self-lease, which is at most `desired`.
  - **Tick.** In `tick`, after the `id.did` check and before `hand_back_pending`:
    ```rust
    st.runtime_max = id.max_lease_micros;
    let want = issue_config(&self.cfg, st.issuer.config(), id.max_lease_micros);
    if st.issuer.adopt_config(want) { self.persist(&st)?; }
    ```
  - **Offline and self-leases** issue on whatever was adopted last. There is a single issuing config (see open point B).
- **Renewal threshold:** `renew` uses half of the current lease's own span, `(cur.expires - cur.not_before) / 2`, in place of `issuer.config().length_micros / 2`.

**How the floors behave (the A4 invariant):**
- **`LeaseWait` is untouched by an adopt.** A claim's floor comes from each issued lease's own body (`issued`: `mono + expires + skew - not_before`, maxed into the claim). A renewal on a longer config can only raise it, and a hand-over replaces it, as today.
- **`bound_config()` only grows until a hand-over** (`adopt_config` keeps `longest`). So everything derived from it only grows too:
  - `binds_until` (its skew term);
  - `start_recovery` and `enter_recovery`;
  - `longest_window`;
  - `mono_cap`;
  - `restart_claim`.
- **At a hand-over,** `issue` resets `longest` to `None`, as today. That is safe because a hand-over is issued only past every earlier lease's floor, or after a recorded release or rotation.
- **`max_expires`** grows within a claim (`record`) and is replaced at a hand-over. An adopt never touches it.
- **A failover from a 15 min runtime onto a 24 h one:**
  - the new runtime is a new holder, so its first lease is a hand-over;
  - the hand-over is issued only once the 15 min claim's floor (mono, and wall for a lease found stored) has passed, or after the old runtime's release (graceful) or a rotation (fast);
  - that first grant is already `min(24 h, 24 h + 30 s) = 24 h`.
- **`restart_claim` and `enter_window`** still take `cfg` (desired) and the stored `bound_config()`, so a restart waits the longer of the two. That is as conservative as today.

**What a compromised runtime can do by lying about its maximum** (it already holds the repo key while leased):
- **Tiny** (0 or 1 µs). The cap is floored at `2 × skew` (60 s). The device issues 60 s leases, and a runtime whose real cap is lower refuses them with 403 `InvalidLease`, which it could already do by refusing any grant. If it accepts them, the device renews on every 30 s tick. That is bounded, and it is the device's own issuing that changes.
  - Bounds do not shrink before a hand-over. After the next hand-over, `bound_config()` is 60 s. That affects only issues from this state, and every lease issued is still bounded by its own body in `max_expires`, the claim floor and `binds_until`.
  - The device's recovered windows use `max(desired, bound_config)` through `enter_recovery(now, cfg.length)`, so they keep their full length.
  - Self-leases while cut off are 60 s. The 30 s signing window is less than `SELF_RENEW_MARGIN`, so each offline sign issues a fresh self-lease. This works, but costs one more signature per sign (open point B).
- **Huge** (`u64::MAX`). `min(desired, …)` gives `desired`, so nothing changes.
- **Absent.** The stored length is kept, which is today's behaviour.

- [ ] **Step 1: Write the failing tests.**
  - `issue_config_caps_at_the_runtime_and_floors_at_two_skews`, a unit test in `tests/lease_driver.rs`, with D24 = 24 h, D15 = 15 min and S = 30 s:

    | `runtime_max` | `stored` | `issue_config(D24, stored, runtime_max).length` |
    |---|---|---|
    | `Some(930 s)` | any | 930 s |
    | `Some(u64::MAX)` | any | D24 |
    | `Some(1)` | any | 60 s |
    | `None` | D15 | D15 |
    | `None` | D24 | D24 |

    In every case, `.skew_margin_micros == S`.
  - Extend `restart_with_a_longer_lease_keeps_issuing_what_the_runtime_accepts`: once it reaches `Tick::Held`, add `rebuilt_on(&mut r, default, default)`, a graceful-style failover onto a runtime booted on 24 h. Wait out the old claim, then:
    - `tick` is `Renewed`;
    - `status().expires == Some(now + LENGTH)`;
    - `status().runtime_max_lease == Some(LENGTH + SKEW)`.
  - `a_self_lease_on_a_lengthened_config_is_accepted`:
    - a driver first built on `with_renewer()` (the holder state is stored at 15 min) is restarted on default, against a 24 h runtime;
    - one tick adopts 24 h;
    - `r.a.rt.cut()`, then a queued write, then `tick` gives `Tick::Signed { commits: 1 }`. Today this fails with `TooLong` from `holder.accept`.
  - `renewal_goes_by_the_lease_issued`: a 15 min lease held while the config is 24 h gives `Held` until 7.5 min remain, then `Renewed`.
  - In `lease_wait_props.rs`:
    - **The act.** `Act::Issue` gains `max: usize`, indexing `MAXES = [None, Some(1), Some(SHORT + SKEW), Some(LONG + SKEW), Some(u64::MAX)]`. Before issuing to a runtime, `Sim::issue` runs `self.issuer.adopt_config(issue_config(&self.cfg, self.issuer.config(), MAXES[max]))` and persists it.
    - **The new check.** An adopt changes no `LeaseWait` decision. `decisions()` before and after the adopt must be equal, and `wait.bound(…)` before must be ≤ after, with `None` below every `Some`.
    - The existing oracle checks (never over a live lease, bound, switch unchanged) run as before.
- [ ] **Step 2:** the new tests fail.
- [ ] **Step 3:** implement as in Interfaces. Update the doc comments on `LeaseWait::load` and `renew` (A4-R7 is now decided).
- [ ] **Step 4:** run the device `lease_driver`, `lease_wait_props`, `failover`, `daemon` and `recover` tests. `PROPTEST_CASES=256` is the guard's setting.
- [ ] **Step 5: Commit** `feat(device): issue the shorter of the configured lease and the runtime's maximum (A4-R7)`.

---

### Task 6: Status warnings: a capped lease, and a saved runtime that is too old

**Files:**
- Modify:
  - `crates/device/src/daemon.rs` (status, `start`);
  - `crates/device/src/bin/pdsswarm.rs` (the `status` arm prints warnings to stderr, as the `failover` arm does).
- Test: `crates/device/tests/daemon.rs`.

**Interfaces:**
- `status` JSON gains `"warnings": [String]`. It is always present, and empty when nothing is wrong.
  - **Lease capped,** when `runtime_max_lease < configured_length`:
    > "the runtime accepts leases of at most {X}, shorter than the configured {Y}: leases are {X} until a failover deploys a runtime on the configured length (`pdsswarm failover`)"

    The durations are formatted as whole minutes or hours.
  - **Runtime too old:**
    > "the saved runtime at {hostname} reports version {have}, older than {MIN_RUNTIME_VERSION}: it keeps running, but a failover (`pdsswarm failover`) onto a current image is advised"
- `Daemon::runtime_version_warning: Mutex<Option<String>>`.
- `pub async fn check_saved_runtime(&self)`:
  - reads `parts.client.version()`;
  - if the result is `Ok(v)` and the version is not `version_at_least(v, MIN_RUNTIME_VERSION)` (a missing version counts as old, as in `check_runtime_version`), it sets the warning and logs it with `eprintln!("pdsswarm: warning: …")`;
  - it skips the check when the runtime is unreachable or the daemon is `idle()`.
- `start()` spawns it once. `Following::switch` clears the warning: every switch has already passed `check_runtime_version`.

- [ ] **Step 1: Write the failing tests.**
  - `a_saved_runtime_older_than_the_minimum_warns_and_runs`:
    - the attached testkit runtime calls `report_version(Some("0.2.0"))`, then `d.check_saved_runtime().await`;
    - `status["warnings"]` has one entry, containing `"0.2.0"` and `MIN_RUNTIME_VERSION`;
    - `d.lease_tick()` still grants (`Renewed` or `Held`), so the daemon does not refuse the runtime.
  - `a_current_runtime_gives_no_warnings`: `status["warnings"] == json!([])`.
  - `a_capped_lease_is_a_status_warning`: daemon config `always_on = false`, runtime booted on `with_renewer()`. After a tick, the warnings contain `"pdsswarm failover"`.
- [ ] **Step 2:** the tests fail.
- [ ] **Step 3:** implement as in Interfaces.
- [ ] **Step 4:** run the device `daemon` and `failover` tests.
- [ ] **Step 5: Commit** `feat(device): status warns of a capped lease and of a saved runtime older than the minimum`.

---

### Task 7: A tombstoned DID is idle (decision 9)

**Files:**
- Modify: `crates/device/src/daemon.rs` (`idle`, and the `identity.tombstone` handler)
- Test: `crates/device/tests/tombstone.rs`

**Interfaces:**
- `idle()`:
  ```rust
  tombstoned || (no_deployment && torn_down && no_journal)
  ```
  A tombstone this device made means idle regardless of the deployment record or a journal. Teardown after a tombstone skips the replica check (spec, "Tearing down"), so it needs no follower.
- After `identity::tombstone` succeeds, the handler runs `self.pause_following().await; self.resume_following();`, as teardown does. The running follower stops, and `idle()` keeps it stopped.

- [ ] **Step 1: Write the failing tests.**
  - `a_tombstoned_did_is_idle_with_its_deployment_still_recorded`:
    - a provisioned stack with a running daemon and follower;
    - tombstone through the daemon;
    - `store.current_deployment()` is `Some`, `d.idle()` is true, and `!d.following().await` (polled with `until`);
    - a `lease_tick` makes no client call: the runtime's `identity` call count is unchanged, or use the existing tick-skipped check.
  - `a_hand_attached_tombstoned_did_is_idle`: pins today's behaviour (no deployment record).
- [ ] **Step 2:** the first test fails.
- [ ] **Step 3:** implement.
- [ ] **Step 4:** run the device `tombstone`, `teardown` and `daemon` tests.
- [ ] **Step 5: Commit** `fix(device): a tombstoned DID is idle even with its deployment recorded`.

---

### Task 8: A live-DID teardown says `_atproto` is kept (decision 10, A3-R5)

**Files:**
- Modify: `crates/device/src/provision/teardown.rs` (`summary`'s output, and the final `json!` of `run`). Do not touch the unmanaged-entry code (B1).
- Test: `crates/device/tests/teardown.rs`

**Interfaces:**
- Both the summary and the result gain `"kept": [String]`:
  - `["_atproto.{handle}"]` when the DID is live and the identity state has a handle;
  - `[]` when the DID is tombstoned or has no handle.
- The live-DID summary `warning` ends with:
  > " `_atproto.{handle}` stays, so the handle keeps naming {did}."

- [ ] **Step 1: Write the failing test** `a_live_teardown_says_the_handle_record_is_kept`:
  - on `Stack::provisioned()`, `summary(&d)["kept"] == json!([format!("_atproto.{HANDLE_IN_ZONE}")])`, and the warning contains `"_atproto."`;
  - the result of `teardown(…)` has the same `"kept"`;
  - on `tombstoned_stack()`, both `"kept"` values are `json!([])`.
- [ ] **Step 2:** the test fails.
- [ ] **Step 3:** implement.
- [ ] **Step 4:** run the device `teardown` tests.
- [ ] **Step 5: Commit** `feat(device): a live-DID teardown says its handle record is kept`.

---

### Task 9: I7's scope (decision 8; test support only)

**Files:**
- Modify:
  - `crates/device/tests/support/cloud/fly.rs` (`LeasedDestroy`, `FlyState`);
  - `crates/device/tests/support/deploy.rs` (`Stack` sets the probe);
  - `crates/device/tests/support/invariants.rs` (`leased_set_asides`).
- Test: `crates/device/tests/failover.rs`

**Interfaces:**
- `FlyState.journal_probe: Option<Arc<dyn Fn() -> Option<serde_json::Value> + Send + Sync>>`.
  - `Stack` sets it to `serde_json::to_value(store.deploy_journal())`.
  - `leased_destroy` records the result as `LeasedDestroy.journal: Option<Value>`.
- `leased_set_asides` drops the blanket exemption of the first app. A destroy is exempt only when all of these hold:
  - `!d.whole_app`;
  - `journal.kind == "failover"`;
  - `journal.stage == 2`, the stage at which `failover::pass` destroys the old app's Machines (see open point D);
  - `journal.data.path` is `"graceful"` or `"waiting"`;
  - `journal.data.old_app_ours == true`;
  - `journal.data.old_app == d.app`.

  The tombstone exemption stays.

- [ ] **Step 1: Write the failing test** `i7_exempts_only_a_reusing_failovers_destroy`, on a leased `Stack::provisioned()`. Each case writes the journal with `store.transaction(|tx| tx.set_deploy_journal(…))`, calls `s.fly`'s compute adapter `destroy_machines(first_app)`, and checks `leased_set_asides(&s)`. Re-provision between cases, or use a fresh stack per case.

  | Journal at the destroy | Expected |
  |---|---|
  | none | caught |
  | failover, `waiting`, stage 2, `old_app` = first, ours | exempt |
  | the same at stage 4 | caught |
  | failover, `fast`, stage 2 | caught |
  | a drill journal | caught |
- [ ] **Step 2:** the "none" case fails today.
- [ ] **Step 3:** implement.
- [ ] **Step 4:** run the device `failover`, `move_hostname`, `auto_failover` and `teardown` tests. Every sweep's `at_rest` must still pass. A sweep that now trips I7 is a finding: report it, and do not widen the exemption.
- [ ] **Step 5: Commit** `test(device): I7 exempts only a reusing failover's destroy of the old app`.

---

## Open points for review

These are places where the decisions as written leave a real choice. The plan above takes the path named in each.

- **A. `MIN_RUNTIME_VERSION`.** The runtime goes to 0.4.0. Should the minimum go to 0.4.0 too?
  - A 0.3.x runtime silently ignores `PDSSWARM_MIN_DEVICE_LIST_VERSION` (S7: unknown variables are ignored), so decision 5 protects only 0.4.0 runtimes.
  - Raising the minimum makes adoption refuse 0.3.x images, so the stored image needs `pdsswarm image build`. A saved 0.3.x runtime then gets only the startup warning.
  - The plan raises it. Say if it should stay at 0.3.0.
- **B. One issuing config for every holder.** Self-leases (offline, takeover) use the same `min(desired, runtime max)` as leases to the runtime, which is the decision as literally written. The alternative issues self-leases on `desired`. That needs a per-holder length in `LeaseState::issue`, and makes a lying runtime unable to shorten offline self-leases. The cost is a second length in the state and more cases for the property test. The plan keeps one config.
- **C. A device token refused on the firehose.** The client does not retry without the token, so a 401 is a visible follower error with backoff. A device the runtime's list does not name fails its control calls too, so a fallback would only hide that.
- **D. "Stage 3" in decision 8.** The journal's stages count from 0 (`failover.rs:395`: 0 is the new app; 1–4 are the path's steps). The old Machines are destroyed inside `j.stage == 2`, the third stage. The plan reads "stage 3" as that stage. No destroy of the old app happens while `j.stage == 3`.

---

## Revisions after the design review (2026-12-28)

Review: `.superpowers/sdd/2026-12-28-b2/agy-plan-review.md`. Dispositions: `.superpowers/sdd/2026-12-28-b2/disposition.md`.

Where a revision below conflicts with a task above, the revision wins. Choices A–D stand.

- **A (Task 4): the minimum goes to 0.4.0.**
  - `ImageError::TooOld`'s message becomes: "runtime {have} is older than this device needs ({min}): run `pdsswarm image build` and `pdsswarm image install`".
  - `Daemon` keeps `providers_error: Mutex<Option<String>>`, set when `Deployer::from_config` fails at open. `infra` answers with it ("providers are configured but unusable: {e}") rather than "no providers are configured".
  - `status["warnings"]` includes the same text.
  - Add "0.3.0" to `tests/image.rs` `old_runtime_version_refused` and to `tests/attach.rs` `OLD_VERSIONS`.
  - Test `an_old_installed_image_names_the_rebuild`: `StoredImage::open` on a 0.3.0 pack is `TooOld`, and its message contains `pdsswarm image build`.
- **P1 (Task 3): `attach::adopt` registers the store's list.**
  - `attach::adopt` sends the store's `device_list()` with `client.put_devices`, ignoring `StaleDeviceList` as `RuntimeClient::hydrate` does, before it commits the deployment.
  - Failing-first test `a_reused_bucket_failover_registers_the_newer_device_list` in `tests/failover.rs`:
    - on `Stack::provisioned()`, sign and save list `v + 1` in the store only;
    - kill the old app, then run a default (waiting) failover;
    - expect `done`, the new runtime leased, its `device_list()` at `v + 1`, and its boot env carrying `PDSSWARM_MIN_DEVICE_LIST_VERSION = v + 1`.
  - This test replaces `a_deployed_runtime_is_floored_at_the_stored_device_list_version` (P7). A new account has no list at provision stage 3, so the provision path omits the variable, as intended.
- **P2 (Task 5): floor both branches at `2 × skew`.**
  ```rust
  let cap = runtime_max.unwrap_or(stored.length_micros).max(desired.skew_margin_micros.saturating_mul(2));
  ```
  `issue_config`'s table gains a row: `desired = {D24, 60 s}`, `stored = {20 s, 10 s}`, `None` gives 120 s. In `lease_wait_props.rs`, `Sim::issue` asserts `expires - not_before >= 2 * skew_micros` for every lease issued after an adopt.
- **P3 (Task 7): stop the follower once the tombstone is confirmed, wherever that happens.**
  - Add `async fn stop_following_if_tombstoned(&self)`, which runs `pause_following(); resume_following()` when `self.tombstoned()` is `Some`.
  - Call it at the end of `identity_command` (after `_dns` and `parts` are dropped) and at the end of `resume_identity` (after `parts` and `_dns` are dropped). Never call it inside `run_identity_command`.
  - Tests:
    - `a_confirmed_tombstone_stops_the_follower` (public directory, completed via `identity.confirm`);
    - `a_resumed_tombstone_stops_the_follower` (`identity.resume` on a submitted journal).
- **P4 (Task 1): don't let a refused commit advance the TID generator.**
  - `SigningWindow` also carries `not_before`, from the same lock acquisition.
  - The refusal applies when `rev.micros() < w.not_before || rev.micros() >= w.end`, and on refusal `core.tids.resync(&head_rev)` runs first.
  - Failing-first test `refused_commits_do_not_advance_the_rev`:
    - after the refusal, 100 more refused applies;
    - a renewal on the same clock;
    - the next commit's rev is `end`, not `end + 100`.
- **P5 (Task 6): clear the stale warning on every swap of `parts`.**
  - `switch` and `Daemon::rebuild` both clear `runtime_version_warning`.
  - `check_saved_runtime` stores its result only if `Arc::ptr_eq` holds between the `parts` it read and the current one.
  - Test `a_rebuild_onto_a_current_runtime_clears_the_version_warning`.
- **P6 (Task 9): exempt only the waiting path.** The exemption needs `path == "waiting"`; `"graceful"` is not exempt. Add a graceful row (caught) to `i7_exempts_only_a_reusing_failovers_destroy`.
- **P7: corrected tests.** Each now fails before its change.
  - **Task 2.** `the_follower_subscribes_as_a_device` writes a record before subscribing, then checks the frame.
  - **Task 5, lease length.** `restart_with_a_longer_lease_keeps_issuing_what_the_runtime_accepts` expects `expires == now + 930 s` (the runtime's maximum, `max_length()`).
  - **Task 5, self-lease.** `a_self_lease_on_a_lengthened_config_is_accepted` advances the clock past the runtime lease's `expires + SKEW` after the cut, before the offline tick.
  - **Task 5, renewal.** `renewal_goes_by_the_lease_issued` (as implemented; the scenario first written here would not fail first): a 24 h lease is held, and the driver is restarted on a 15 min config. The first tick is `Held`; at 12 h less a second it is still `Held`, and two seconds later `Renewed`, with `expires == now + 15 min`. Before the change, `half` came from the 15 min config, so the 24 h lease renewed at the first tick.
  - **Task 7.** Drop the "a lease tick makes no client call" assertion; `idle()` and `following()` carry the test.
- **P8 (Task 6): keep `max_length()`, and keep seconds in durations.**
  - Keep `max_lease_micros = max_length()`.
  - Durations are formatted by `fmt_duration(micros) -> String`: hours, minutes and seconds, each omitted when zero (`"15 min 30 s"`, `"15 min"`, `"24 h"`).
  - Unit-tested in `daemon.rs` `#[cfg(test)]`.
- **P9 (Task 8): list `kept` only for a record that is really there.** `kept` and the warning suffix are gated on `handle_txt_ours(&d.p, &zone.name, &handle, &id.did)?.is_some()`. Test `a_handle_outside_the_zone_is_not_listed_kept`.
- **P10 (Task 2): keep the runtime's own error.**
  - On a refused upgrade with status 401, `subscribe_heard` parses the response body's `error` and `message` into `ClientError::Api { status: 401, .. }`, with `"AuthRequired"` when the body has none.
  - One attempt, no fallback.
  - Test `a_refused_device_token_is_a_401_from_one_attempt`: the device's list is not registered on the runtime; expect `InvalidToken` and one request.

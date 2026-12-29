# Dispositions: clean-sheet review of 2026-12-26

Reply to `2026-12-26-clean-sheet-review.md`, in the format of `2026-12-26-agent-collaboration-protocol.md`.

**How the checks were done.** Four read-only checks ran against main at 015ce49. Most verdicts come from reading the code. Five rest on throwaway tests written in scratch copies and then deleted: HIGH-1 fork, HIGH-2a, HIGH-2b, HIGH-3 and HIGH-5. "Branch" means `verify/phase0` (head ca161e1, not yet merged).

**What the verdicts mean.**
- **Confirmed:** the mechanics hold.
- **Partly:** some sub-claims hold and others don't.
- **Refuted:** the claim is wrong, or it describes a recorded decision.
- **Fixed-on-branch:** already fixed on `verify/phase0`.

The *Sev* column is our severity after checking, which often differs from the review's.

## Critical and High

| ID | Disposition | Sev | Evidence | Tranche |
|---|---|---|---|---|
| CRIT-1 | Confirmed on main, **fixed on branch** | High | `provision/drill.rs:118-125`. When a step errors, the `?` returns before `r.j = r2.j`, and the cleanup stage then overwrites `r2`'s names. Fixed by ac7e911 (unconditional copy-back, then `built?`). | (branch) |
| CRIT-2 | Confirmed | High | `commands.rs:379-392`: after the stage-4 attach, `attached` is true, so the code shows a new phrase and then fails at `identity.rs:1455`. `config.toml` is only written at stage 5 (`commands.rs:558`), so a cut at 4–5 can't be resumed at all. | A3 |
| CRIT-3 | Confirmed (mechanism); narrow window | High | `move_hostname.rs:369-371`: `release_grants` is committed before `done(5)`. A resume probes the now-leased runtime and on a mismatch calls `set_aside_dead_app`, whose comment at `:750` wrongly assumes there is no lease. | A4 (Ian D1) |
| HIGH-1 (1) | **Confirmed by test** (fork) | High | `lease_driver.rs:328-352`: the earlier-process branch replaces state with `LeaseState::recovered` (`core/lease.rs:345-357`), which zeroes `max_expires` and `highest_epoch`. Test: with `always_on` set after a restart, a new holder was leased 15.5 min in while the old 24 h lease still had 81,899 s to run. | A4 |
| HIGH-1 (1b, 2) | Partly: documented design | — | Pinned by `tests/lease_driver.rs:671` and `:741`. Plan `2026-12-21-macos-daemon.md:200` scopes the monotonic floor to this process. | A4 (Ian D2) |
| HIGH-1 (3) | Confirmed | Medium | `lease_driver.rs:450-470`, `:217-226` and `attach.rs:415-421`: recovered windows bind only on the wall clock. | A4 (Ian D2) |
| HIGH-2a | Confirmed by test; matches plan N9 and, as recalled, the reference PDS | Medium | `proxy.rs:494-495`, `oauth/scopes.rs:1050-1054`: `transition:generic` plus no `lxm` mints a token for `did:web:api.bsky.chat`. `is_privileged_method` (`proxy.rs:80`) is dead code. | A5 (Ian D3) |
| HIGH-2b | Confirmed by test | Low–Medium | `xrpc/repo.rs:427-460`: the service-auth branch never calls `assert_blob`. Granted `blob:image/*`, a self-audience token still uploaded `text/html` (200). | A5 (Ian D3) |
| HIGH-3 | Confirmed by test; "unauthenticated" overstated, since it needs the `sid` | Medium | `oauth/store.rs:389-399`: the session is revoked before the client and `jkt` comparisons in `server.rs:996-1017`. A different client sending `ref-{sid}.000…` revoked the victim's session. | A1 |
| HIGH-4 | Confirmed | High (availability) | `firehose.rs:213-262` reads the whole log into a Vec (`bucket.rs:365-391`). `getBlob` buffers up to 100 MiB (`sync.rs:65-95`) on a 512 MB guest (`fly.rs:166`). There is no subscriber cap (`lib.rs:438-442`). | A1 |
| HIGH-5 | **Confirmed by test, worse than stated** | High | `core/mst/mod.rs:539-549` recurses with no cap. A 256-node chain panics on the `u8` add. A 10,000-node chain (850 KB) overflows the stack and aborts the process. It is reachable without signing in, through a PAR `include:` scope → `lexicon.rs:359` → `verify_record_proof`. | A1 |
| HIGH-6 | Confirmed | Medium | `bin/pdsswarm.rs:631-634` runs `open` on whatever URL the runtime returns, with no scheme or host check and no `--`. | A3 |
| HIGH-7 | Partly | Low | Mechanically true (`daemon.rs:483-488`, `identity.rs:805-822`). Spec line 96 already accepts that any same-UID process can drive the daemon, and the tty gate is an interlock against tests and agents (spec 220). The umask race and missing `peer_cred` aren't exploitable: the directory is 0700 before `bind` (`ipc.rs:62-74`). | doc only (Ian D4) |
| HIGH-8 | Partly; Keychain and ACL claims refuted | Low | (a) The env override in release (`bin/pdsswarm.rs:71-84`) gives no gain, and gating it on `cfg(test)` would break `scripts/build-se-helper.sh`. (c) No timeout (`vault/enclave.rs:53`). (d) Legacy login-keychain items are never synced to iCloud. (e) The helper owns no Keychain items. | A2 (timeout only) |
| HIGH-9 | Partly; `busy_timeout = 0` refuted (rusqlite sets 5000 ms) | Medium | No vault lock (`store.rs:482-511`). Worse than stated: `Daemon::open` runs before `ipc::bind`'s "already listening" check (`bin/pdsswarm.rs:588-602`), so a second daemon with another `--socket` runs a second LeaseDriver. | A2 |
| HIGH-10 | Confirmed | High | `store.rs:830-843` never fsyncs `blobs/` after the rename. `:869` treats a missing file as `Ok(None)`. The sweep skips CIDs that have rows (`replica.rs:423`), and rebuild skips the missing blob (`attach.rs:451-453`). That breaks the sovereignty test. | A2 |
| HIGH-11 | Partly | Medium | Race confirmed: `daemon.rs:1034` and `:1305` don't await the old follower. Identity detection is delayed and mislabelled, not lost: a foreign-key commit still halts at `replica.rs:595-600`. | A2 |
| HIGH-12.1 | Confirmed; the branch heals stage 4 only | High | `failover.rs:505-538` has no heal or abort at stages 5–7. `replan` is a no-op after stage 4 (`:169-171`). | A4 (Ian D1) |
| HIGH-12.2 | Confirmed; severity overstated | Medium | `bin/pdsswarm.rs:490-519` uses a raw `reqwest::get`. Bounded by `attach.rs:336-346`, which requires the vault's own keys. | A3 |
| HIGH-12.3 | **Refuted**: a recorded decision | — | Spec line 215: "lifts … when the directory again names this device's rotation key … (another device re-adding it)". Residual inconsistency: `attach` requires `first()`. Recorded for the second-device plan. | — |
| HIGH-13.1 | Confirmed | Low | `steps.rs:423-424` compares a zone **id** to the hostname, so the apex branch is dead. Cloudflare flattens the apex CNAME. | A3 |
| HIGH-13.2 | **Confirmed, worse than stated** | High (usability) | `provision::handle_txt` has no production caller, and the runtime serves no `/.well-known/atproto-did`. A provisioned handle never verifies, even when handle == hostname. Plan 2026-12-23-infrastructure.md:148 requires the TXT. | A3 |
| HIGH-13.3 | Confirmed | Low–Medium | `bin/pdsswarm.rs:274-281` hardcodes `"personal"`. | A3 |
| HIGH-13.4 | Confirmed | Medium | `image.rs:285-289`: `base.join(absolute Location)`, then the Basic auth (the Fly token) is sent to the foreign host. The registry has no timeouts. | A3 |
| HIGH-14 | Confirmed mechanically; low until migration exists | Low | `core/plc.rs:556-569`. Only migration-in reads foreign logs. | migration plan |

## Medium and Low (those checked)

| ID | Disposition | Sev | Evidence | Tranche |
|---|---|---|---|---|
| MED-1 | Partly | Low | No SIGTERM drain (`main.rs:78-84`), but not "ignored". WebSockets don't hang shutdown: axum's `on_upgrade` spawns them detached. | A1 |
| MED-2 | Confirmed, with corrections | Low–Medium | `control.rs:373-414`: slot and body come before `device_auth`. The deadline is 60 s, not 300 s, and it only applies before hydration. | A5 (Ian D3) |
| MED-4 | Partly (2 of 3) | Low | Device-token `lxm` has no method or path params: as specified (`2026-12-21-macos-daemon.md:154`). `/oauth/revoke` has no client auth (`server.rs:1085`). DPoP `htu` refuted: RFC 9449 §4.3 says to ignore the query. | A5 (Ian D3) |
| MED-7 | Confirmed, worse than stated | Medium | No ping or idle timeout (`client.rs:585`, `replica.rs:229`). An offline `put` checks `replica_head` (`daemon.rs:991`). The `.expect` at `daemon.rs:437` can race at start-up and kill the lease ticker for good (`:605-608`, `:687`). | A2 |
| MED-8 | Confirmed mechanically | Low | `ipc.rs:111` uses an unbounded `lines()`. `tty.rs:32` finds `stty` through `$PATH` and has no echo guard. `cleanup` and `oauth reset` read stdin. | A2 |
| MED-11 | Partly (5 of 6; #6 not checked offline) | Low | Daemon loops keep running after teardown (`teardown.rs:198-275`, `daemon.rs:605-640`); the bucket is deleted even when `app_ours == false`; the `--abort` unmanaged list; `longest_zone` is case-sensitive. | A3 |
| MED-12 | Confirmed mechanically | Info | Non-macOS refuses (`bin/pdsswarm.rs:86`). `device_id` hardcoded to `"mac"` belongs to the second-device plan. | second device |
| LOW-1 | Partly | Low | `runtime/config.rs:60` and `repo_state.rs:131` take operator or own-bucket input. `plc.rs:765` and `tid.rs:140` can't overflow. | A1 |
| LOW-2 | Confirmed | Low | `core/lease.rs:146-155`. | A1 |
| LOW-3 | **Refuted** | — | In `object_store` 0.14.3, `Disabled` makes Create and Update fail with `NotImplemented`, so fencing fails loudly. | — |
| LOW-6 | Confirmed | Low | `control.rs:273-285`: one global 10 s slot. The device's single retry (`client.rs:346-363`) can lose to an outsider. | A5 (Ian D3) |

Not yet checked: MED-3, 5, 6, 9, 10, 13 and 14, and LOW-4 and 5. Each is checked at the start of the tranche that touches its file: MED-3, 5 and 6 and LOW-4 and 5 in A1, MED-9 in A2. MED-10, 13 and 14 belong to Phases B and C.

## Phase A tranches

Each tranche is one branch in its own worktree and goes through the full Mill: failing test first, guard, mutants on a large build host, one review, then merge.

- **A1 runtime and core hardening.** HIGH-5, HIGH-4, HIGH-3, MED-1, LOW-1, LOW-2, plus the unchecked runtime MED and LOW items. No device overlap, so it can start now.
- **A2 device durability.** HIGH-10, HIGH-9, HIGH-11, MED-7, MED-8, HIGH-8(c). Runs alongside A1.
- **A3 provisioning and CLI.** CRIT-2, HIGH-13.1–4, HIGH-12.2, HIGH-6, MED-11. Based on main after `verify/phase0` merges, which rewrote the provisioning steps.
- **A4 lease and post-send heal.** HIGH-1 and CRIT-3/HIGH-12.1, after Ian's D1 and D2. Fork-critical files.
- **A5 OAuth and control tightening.** HIGH-2a/b, MED-2, MED-4, LOW-6, after Ian's D3.

## Ian's decisions (2026-12-26, recorded in the spec)

- **D1, a leased runtime that fails after the send** (CRIT-3, HIGH-12.1). Heal once the lease has expired. Until the grants are released, the runtime heals as stage 4 does. After that, the re-run waits for lease expiry plus skew, catches up the replica if it can, then sets the runtime aside and rebuilds. → A4
- **D2, recovered windows** (HIGH-1 parts 2 and 3). Both clocks: every recovered window binds on the wall clock and on the monotonic clock. A restart keeps the stored lease bounds. → A4
- **D3, tightening.** HIGH-2a/b (stricter than the reference), MED-2 (auth before hydrate), and MED-4 plus LOW-6 (device tokens name the method and path; `/oauth/revoke` authenticates confidential clients; device-authenticated refresh). All yes. → A5
- **D4, Touch ID on teardown and cleanup** (HIGH-7). Not now: revisit with the signed app. Socket access carries the CLI's confirmation authority (spec, "Tearing down").
- **The collaboration protocol is adopted** with amendments (CLAUDE.md § Cross-model review).
- **A1 and A2 started** 2026-12-26.

## Progress (2026-12-26, evening)

- **A1** merged as c2d88e3. Ledger: `.superpowers/sdd/2026-12-26-a1/ledger.md`.
- **A2** merged as c3e1f0b, with runtime 0.2.0. Ledger: `.superpowers/sdd/2026-12-26-a2/ledger.md`.
- **A5** merged as e7ac5e4, with runtime 0.3.0. Ledger: `.superpowers/sdd/2026-12-26-a5/ledger.md`.
- **Open for Ian:**
  - the reserved device firehose slot (A1-R1);
  - LOW-4(a);
  - MED-3;
  - MED-9 (the lease driver's lock across I/O);
  - A5-R4 (replay of a revoked device list on a fresh runtime);
  - confirming the RFC 7009 §2.2 revoke behaviour.
- **Next:** A3 and A4.

## Progress (2026-12-27)

- **A3** merged as f4ec5bf. Antigravity ran four rounds (A3-R1..R13, all fixed, the last a lock-order deadlock between a waiting failover and a pending rotation, partly already on main). Guard 1186/0/20 at 7dfacc6; device mutants 0 missed. Review files: `.superpowers/sdd/2026-12-26-a3/`.
- **A4** merged as 6db7828. Antigravity ran five rounds (A4-R1..R15). The fix that ended them is an invariant: within a process the device's monotonic floors only grow and only a hand-over starts a new claim, held in the pure `LeaseWait` and checked by `crates/device/tests/lease_wait_props.rs` over random lease histories. Guard 1237/0/20 at 76e410e; core `lease.rs` 0 missed; `lease_driver` 79 caught and failover/move 39 caught, 0 missed. Review files: `.superpowers/sdd/2026-12-26-a4/`.
- **The "environmental" device-test failures were ephemeral-port exhaustion** in test code (graceful proxy closes, a mock client per poll), fixed in A4. The full device suite passes in one parallel run on a Mac again.
- **Mutant timeouts are not detections by default.** A full-suite run at 8 jobs timed out on 52 of A4's mutants. Re-run with 3 jobs against the targeted test binaries, 29 of them survived and were then killed. Re-run timeouts that way before counting them.
- **Phase A is complete.**
- **Open for Ian (added):**
  - lengthening a lease when `always_on` goes off (A4-R7: a, b or c);
  - I7's scope for the first runtime's Machines;
  - following a tombstoned DID attached by hand;
  - whether a live-DID teardown keeps `_atproto.{handle}` (A3-R5);
  - the dead-new-app 404 (spec, recorded as open).
- **Next:**
  - a follow-up tranche (version check at attach, refusal wording, teardown summary, stale unmanaged entries);
  - an Antigravity clean-sheet audit;
  - verification Phases 1 and 2.

## Progress (2026-12-27, later)

- **A6** merged as db4dedc: the runtime version gate at every adoption (attach, adopt, hydrate_only, join, failover, create), with the version read from a marker in the runtime binary and compared as SemVer (`semver` crate); refusals that name the owning command in words; the teardown summary and unmanaged-entry cleanup. Antigravity ran three rounds (A6-R1..R5, R2-1..R2-4, R3-1), all fixed. Guard 1259/0/20 at f675412; device mutants: survivors killed except the CLI's `image build` dispatch arm (no test runs the binary). The parallel device failures seen on the Mac during A6 were machine load (load average 7 to 11 idle, TIME_WAIT peak about 2,800 of 16k ports); the same suite passed in parallel on a large build host. Review files: `.superpowers/sdd/2026-12-27-a6/`.
- **Live check, first results** (agent-run with Ian's go for Fly and Tigris; credentials in `~/.config/pdsswarm-live.env`):
  - Fly: an org deploy token creates and deletes apps; deletion completes at once. A deleted app and a never-made name both answer `404 app not found` (spec, dead-new-app open question).
  - Tigris: the scoped key cannot ListBuckets or DeleteBucket; a second create-only put is refused (N10); `If-Match` on the current ETag succeeds and on a stale ETag fails `412 PreconditionFailed`, surfaced as `object_store::Error::Precondition`. MED-3's compare-and-swap can rely on it.
  - Waiting on a domain at Cloudflare for the certificate and TXT checks and step 4.
- **Decisions advised, awaiting Ian:** a second review (pasted 2026-12-27) refined the ten open decisions: 4 reserved device firehose slots with a 401 for a bad bearer; MED-3 by create-only markers plus ETag compare-and-swap (no lease-epoch rule; include OAuth sessions and the announced identity, not `HEAD`); the MED-9 lock split with an operations lock; a minimum device-list version in the runtime's environment; A4-R7 option (a) with a status warning and `shorten_config` adopting `min(desired, runtime max)`; I7 checked against the deploy journal; keep stopping on a tombstoned DID and fix `daemon.rs` `idle()`, which keeps following a tombstoned DID that still has a deployment.
- **Next:** the live check's DNS steps; the hardening tranche (#1, #2, #5, #7, #8, the `idle()` fix, a startup warning for a too-old saved runtime) once Ian confirms; then the audit, Verification Phase 1 with the MED-9 split, then MED-3.

## Decisions (2026-12-28)

Ian approved the ten decisions as revised (spec, "Decisions of 2026-12-28"), plus a warn-only startup check for a saved runtime that is too old. Live check results and its eight bugs: `docs/reviews/2026-12-28-live-check-4b.md`; fix tranche B1 is in progress. Next: the hardening tranche B2 (decisions 1, 2, 5, 7, 8, 9, 10 and the startup warning), then the clean-sheet audit, then Verification Phase 1 with decision 4, then MED-3 (decision 3).


## B1 and B2 merged (2026-12-29)

- **B2** (hardening from the decisions) merged as e530b45. Antigravity reviewed the plan and the branch, then ran two re-checks (P1–P10, R1–R3, R2-1, R2-2), all fixed. Guard PASS at a073466 on a large build host. Device mutants: 78 tested, every real survivor killed; three `fmt_duration` survivors are artifacts of a run filtered without `--lib`. The runtime is now 0.4.0 and `MIN_RUNTIME_VERSION` is 0.4.0, so a stored runtime image must be rebuilt (`pdsswarm image build`). Review files: `.superpowers/sdd/2026-12-28-b2/`.
- **B1** (fixes for the live check's eight bugs) merged as aa91f10, rebased on B2. Antigravity reviewed the branch and ran four re-checks (R1–R7, B1-R1-1..R6-1, B1-R3-1..3, B1-R4-1..2), all fixed; Claude re-checked round 5. A run's settled region now has its own journal key (`start_region`), and provision, create --provision, failover and move-hostname all take `--region` on resume. Guard PASS at a1c9484 on a large build host. Device mutants: 306 tested, every survivor killed by a test, none equivalent apart from one (`auto.rs:364` `afresh`→true). Review files: `.superpowers/sdd/2026-12-28-b1/`.
- **Still for Ian:** run `live_authoritative_answers_a_new_name` (bug 4's fix against real DNS).
- **Next:** the clean-sheet audit, then Verification Phase 1 with decision 4 (the MED-9 lock split), then MED-3 (decision 3).

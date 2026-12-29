# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Status

`crates/core` (the repo engine, plan 1), `crates/runtime` (the cloud runtime, plan 2, plus OAuth with passkey sign-in and granular permissions, plan 2b) and `crates/device` (the macOS device: vault, replica, lease driver, attach and rebuild, and the `pdsswarm` daemon and CLI, plan 3) are built, and so are identity operations (plan 4a: DID creation with a phrase recovery key, handle changes, repo-key rotation for fast failover, recovery on a new device with join and the 72 h watch, all through a PLC client that submits to a non-loopback directory only with a confirmation typed on `/dev/tty`). The YubiKey recovery key (plan 4a, Task 8) is not built: no `yubikey` crate with current management keys builds beside `webauthn-rs 0.6.3`. Provisioning and failover are built too (plan 4b, `crates/device/src/provision/`: Fly Machines, Tigris and Cloudflare DNS adapters with admin credentials only in the keychain, a packed runtime image, journalled provision, graceful/waiting/fast/from-device failover, guarded automatic failover, hostname change and the scheduled rebuild drill); its live check (`docs/runbooks/live-check-4b.md`, `crates/device/tests/live.rs`, `#[ignore]`) is run by Ian only. Next: the roadmap (decided 2026-12-23; app added 2026-12-24; watchtower moved up 2026-12-25 after the NSA/CISA post-quantum advisories): a second device with signing-key sync over hybrid ML-KEM and the hybrid ECDSA+ML-DSA device list (so "the devices" is plural before anything else), then the watchtower, then the app (Goal 8: a non-technical user runs everything from an app; signed macOS app first, then mobile), then migration in. See the spec's "Cryptography: post-quantum now, and agility". Design every plan so each user step is something an app can show and drive. Commands, from the repo root:

- build: `cargo build`
- test: `cargo test`
- one test: `cargo test -p pdsswarm-core --test <file> <name>` (or `-p pdsswarm-runtime`, `-p pdsswarm-device`; the device tests run runtimes in-process through the runtime's `testkit` feature)
- Secure Enclave helper (macOS): `scripts/build-se-helper.sh`; the real-enclave test is `#[ignore]` (`cargo test -p pdsswarm-device --test vault -- --ignored`, needs Touch ID)
- lint: `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`
- property tests and crash sweeps: part of `cargo test` (proptest in `crates/core/tests/*_props.rs`, `sweep_*` tests in `crates/device/tests` on `support/sweep.rs` and `support/invariants.rs`; the guard sets `PROPTEST_CASES=256`). The deep sweeps (the double sweeps over a `Stack`, and recover's) are `#[ignore]`: run them on a large build host with `PROPTEST_CASES=4096 cargo test -p pdsswarm-device --no-fail-fast -- --ignored sweep_ --test-threads=1` (one at a time, and every binary reported even when one fails; on a Mac they run out of ephemeral ports)
- guard: `scripts/tranche-guard.sh <base> <head>`
- mutants: `cargo mutants -p pdsswarm-core -f crates/core/src/<file>.rs` (runtime: `-p pdsswarm-runtime -f crates/runtime/src/<file>.rs`; device: `-p pdsswarm-device -f crates/device/src/<file>.rs`. Fork-critical files: core `lease`, `devices`, `plc`, `repo`, `pq`; runtime `writer`, `control`, `push`, `auth`, `keyslot`, `holder`, `lib`; device `lease_driver`, `replica`, `store`, `identity`, `plc`, `recovery`, `vault`, `attach`, `provision/steps`, `provision/provision`, `provision/failover`, `provision/auto`, `provision/move_hostname`, `provision/drill`. Access-deciding files are `oauth/*` and `xrpc/credentials`. `crates/runtime/src/testkit.rs` is excluded. The runtime has ~1,500 mutants: run them serially (`--in-place` in a scratch copy with its own target dir) and watch the disk)

`docs/prior-art.md` records existing projects (vlpds, Cirrus, plc-touch, P2PDS, ezpds, Will's distributed-PDS series), the network constraints they hit, and which assumptions from the original brief held up. Read it before proposing architecture; most of the components already exist elsewhere.

## How work moves: the Mill

Adapted from openreach, then trimmed against "Unhobbling agent harnesses" (claude.dev, 2026-12-08). Structure stays only where it enforces a boundary or a completion criterion. Everything else is judgment. `CONTRIBUTING.md` is the short map.

**Admission.** Work is ready for an agent when three things hold:
1. There is a written spec or a reproducible failure.
2. A test can fail before and pass after.
3. No design or protocol decision is hiding in it: key custody, lease semantics, what the sovereignty test allows.

The third matters most. An agent that settles a design question silently makes it look intentional forever. Route such questions to Ian, and record the answer in the spec. Underspecified work goes back through `superpowers:brainstorming`.

**Done means** the work passes its own completion criteria, not that a reviewer liked it:
- the plan's tests pass;
- `scripts/tranche-guard.sh <base> <head>` passes (fmt, clippy `-D warnings`, the full test suite; net LOC is reported as a slicing hint, not a gate);
- for code where a bug could fork a repo or lose DID control (`crypto`, `lease`, `rebase`, and later anything that signs PLC operations), `cargo mutants` on the touched files leaves no surviving mutant without a written reason. This replaces a "perturbation" review seat with a deterministic check.

The orchestrator runs the guard itself. A delegated guard can report a green it never saw. A guard result belongs to the commit it ran on, so re-run it after a rebase.

**Review.** One adversarial whole-branch review, on the most capable model, after the work is done. Not a reviewer per step: per-step review costs more without catching more (the post's numbers, and openreach's own history). Every finding must carry its evidence: a command and its output, a fixture, a spec section, or a `file:line`. A finding without evidence is discarded. Design review before code is worth it for multi-step plans; one reviewer reading the plan against the spec and fixtures has had the best yield.

**Cross-model review** *(adopted 2026-12-26; `docs/reviews/2026-12-26-agent-collaboration-protocol.md`)*. Antigravity (`agy`) is the reviewer. Claude Code is the only integrator: it runs the guard and mutants and does every merge. Since 2026-12-29 Antigravity (Gemini) also implements tasks in its own lane (self-contained tasks, fork-critical or not, since 2026-12-29), committing only on its own branch for a task it has claimed on the agent board (`docs/agent-board.md`; live board at `.superpowers/board/` in the main checkout). Claude Code watches `.superpowers/board/to-claude/`, keeps `tasks.md` and `claims.md` current for its own work, and never edits a path Gemini has claimed.
- **The whole-branch seat.** Antigravity's review of `git diff main...<branch>` *is* the one adversarial review, run after the guard and the mutants. A same-model review is the fallback only when `agy` is unavailable, and fix re-checks may use either.
- **Plan review.** Protocol and state-machine plans get a design review before code.
- **Clean-sheet audit.** A whole-repo audit every two or three merged tranches.
- **Where findings go.** `.superpowers/sdd/<tranche>/agy-review.md`, or `docs/reviews/` for audits. Each finding carries:
  - an ID, severity and `file:line`;
  - its mechanics, *with the exploit's preconditions*;
  - a failing-first test (or an unapplied `agy-tests.patch`) for every Critical and High;
  - whether it needs Ian.
- **Before reviewing,** the reviewer reads the open branches, their ledgers and the spec's recorded decisions, so it doesn't report what is already fixed or decided.
- **Verify before acting.** Claude Code checks each finding against the code, then answers with a Disposition table (`ID | Disposition | Commit/Evidence`).
- **Re-checks** read only the Disposition table and the fix commits.
- **Severity is ours.** The Disposition severity, set after checking, decides the order of work.
- **How to run it.** Write the diff and any context files under `.superpowers/sdd/<tranche>/` (for example `branch.diff`, or `fixes.diff` for a re-check). Then run `timeout 2400 agy -p "$(cat <prompt>)" --mode plan --sandbox > .superpowers/sdd/<tranche>/agy-review.md`, in the branch's worktree, in the background.
  - The prompt must say the reviewer has no shell and uses only its file tools, because print mode refuses shell commands.
  - Don't use `--dangerously-skip-permissions`.

**Delegation** is a tool, not a rule. Use a subagent when fresh context or parallelism pays for it: a long implementation, or independent research. Don't use fixed roles or mandatory hand-offs. Any agent that commits works in its own worktree (`isolation: "worktree"`), because two committers on one checkout cross-contaminate branches. Tell subagents to run checks in the foreground, because a backgrounded wait dies when their turn ends.

**Stop and ask Ian before** anything that touches real network state: submitting PLC operations to `plc.directory`, calling `requestCrawl` on real relays, registering domains, or creating cloud resources. These are irreversible or public. Tests use mock directories and relays.

**Unattended runs** record problems with the task or environment (a missing fixture, a broken tool, a plan defect) under "Problems" in the plan's ledger, along with how each was resolved.

**Style.** Lead with the most correct path rather than a menu with a middle-ground recommendation (Ian's preference). Match the surrounding code's idiom.

## What pdsswarm is

pdsswarm is a framework for a **sovereign, passkey-style ATproto PDS**. The user's devices hold the identity root and enough state to rebuild everything. The cloud runtime is disposable and cheap.

The value pdsswarm adds is **orchestration**, not a new PDS. It consists of:
- the provisioner (cloud, registrar and DNS APIs),
- failover,
- device-side replication,
- an identity watchtower,

all built around existing runtimes and signers.

## The sovereignty test

This is the requirement that separates pdsswarm from just hosting a PDS well. Any design must pass it:

> The devices alone, plus credentials for a fresh cloud account, are enough to restore a working PDS on the same DID. No provider ever holds the only copy of the repo, the blobs, or DID control.

A bucket-backed runtime like vlpds passes the availability goals but fails this test as-is: the bucket becomes the sole data custodian. Closing that gap is pdsswarm's job. Options are in `docs/prior-art.md` under "The sovereignty problem": a continuous device replica, a routinely exercised rebuild path, and a second bucket on another provider.

## Architecture (planned)

| Plane | Where | Role |
|---|---|---|
| Device Vault | Phone / laptop | Rotation keys in hardware (Secure Enclave, StrongBox, YubiKey), one rotation-key slot per device. Holds a full replica of the repo and blobs, kept current from the runtime's log or firehose |
| Provisioner | Device app / CLI | Deploys and tears down runtimes; manages buckets, DNS and the registrar (Marque is the candidate); runs the rebuild path |
| Runtime | Cloud, behind an adapter | A hot, serving copy that is never the only copy. Candidates: **vlpds** (bucket-backed, any VM, multi-node HA, not scale-to-zero) and **Cirrus** (Workers/DO/R2, scale-to-zero, Cloudflare only) |
| Watchtower | Device and/or an independent host | Polls `plc.directory/{did}/log/audit` and can counter-sign within the 72 h window |

Failover with a bucket-backed runtime means starting a node elsewhere from the bucket and repointing DNS. The DID's service endpoint and the relay's view of the host stay unchanged. A PLC endpoint change plus `requestCrawl` is the heavier path, used only when the hostname itself must change.

## Identity and protocol invariants

- `rotationKeys` (at most 5, priority-ordered) control the DID.
  - The user's device keys come first. Any key a runtime holds goes last.
  - The runtime's ops can be undone by a higher key only within **72 h**, so the watchtower is required, not optional.
- `verificationMethods.atproto` signs commits and is separate from DID control.
  - **Delegated mode** (default): the runtime holds the signing key. Rotate it through PLC if the host is compromised.
  - **Strict mode** (device signs): needs a non-standard write path.
- PLC ops: DAG-CBOR, SHA-256, compact ECDSA (P-256 or K-256), **low-S**, base64url without padding.
  - Hardware enclaves return DER signatures that are not normalized; convert to raw r‖s and normalize S first.
  - WebAuthn passkeys cannot sign PLC payloads. Use them to unlock key material only.
- Sign defensively: hedged nonces, and verify every signature before emitting it (as vlpds does).
- Firehose seqs must never go backwards on a hostname. Use clock-derived seqs, `max(last + 1, unix_micros)`, which stay below the event-stream spec's 2^53 bound.
- After a host change, the new PDS must emit `#identity`, `#account` and `#commit`/`#sync`. Relays ignore events from hosts other than the one in the DID document.
- New relay hosts are throttled (about 100 accounts, 50 events/s), and records committed while throttled are never backfilled. Avoid needless hostname churn.
- Single-user handles use `_atproto` TXT records; no wildcard DNS is needed. `createAccount` with an external handle fails with a 403, so create the account with a temporary handle, then call `updateHandle`.

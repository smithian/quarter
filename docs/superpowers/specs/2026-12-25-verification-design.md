# Verification: what to prove, what to test, what to model

Date: 2026-12-25. Status: draft for Ian's approval. Source: the Verus/Lean assessment of main at 5ad26f8 (`.superpowers/sdd/2026-12-25-state-machines/ledger.md`).

## Why

The bugs that matter in pdsswarm either fork a repo, lose DID control, push firehose seqs backwards, or strand the device. Mutants check that tests notice code changes; they don't check that the tests express the right properties. Recent review rounds kept finding the same kind of bug: crash windows between two writes, and state spread across several places. This work turns the properties that keep the user sovereign into checked artefacts.

## Goals

1. **The properties are written down and checked mechanically**, each with the strength it needs:
   - one valid signer: at most one holder whose repo key is the DID's current atproto key may sign at any true time;
   - epochs strictly increase, and the floor never decreases;
   - a takeover waits out expiry plus skew, a release, or a rotation;
   - nothing overrides the head once no recovery window is open, and an op that extends the head nullifies nothing;
   - a resend never overrides anyone;
   - seqs strictly increase and stay below 2^53;
   - a hold never outlives its journal;
   - every crash, at every write, resumes to a converged state.
2. Checks run in `cargo test`, or in a job on a large build host, so they can't drift from the code.
3. The protocol model becomes the design-review artefact for every later lease or failover change.

## Non-goals

- Verifying RustCrypto, the PQ crates, or the async driver, writer or provisioners by proof.
- Lean or Aeneas refinement of any of the code. The reported cost is about 14:1, and Aeneas handles no async.

## Anti-goals

- A model or proof that nobody runs. A model that isn't replayed against the code is decoration.
- Restructuring the code for a prover before the code stops moving. The lease formats change with the hybrid ML-DSA work.

## Approaches considered

1. **Lean/Aeneas refinement**: rejected. See non-goals.
2. **Verus first, on the lease code as written**: rejected for now. `lease.rs` uses `String`, `dyn`, serde and clocks, and the hybrid formats will rewrite it. Verus is phase 2.
3. **Chosen: tests first, then a model, then a proof**, layered by cost:
   - **Phase 0 (about 1–2 weeks):** property tests for the pure PLC and lease rules, plus exhaustive crash-point sweeps for every journalled operation, run against a shared set of invariants.
   - **Phase 1 (about 4–5 weeks):** a Quint model of the protocol (devices, runtimes, buckets, the PLC directory, skewed clocks, crashes, lost messages), with safety checked by Apalache and liveness ("not stranded") by simulation. Traces from the model are replayed against `LeaseState` and against a pure `decide()` extracted from `lease_driver`.
   - **Phase 2 (2–4 weeks, after the hybrid lease formats land):** Verus on an extracted `lease_kernel` with `u64` IDs and abstract signatures, proving the per-step obligations behind Quint's inductive invariant.

## Decided

- Ian, 2026-12-25: a lease-key change waits out the old lease; seqs beyond the clock are refused.
- Orchestrator's call: Quint rather than TLA+ or P, for its typed syntax and model-based testing.
- Orchestrator's call: Verus runs on a large build host with its own pinned toolchain and target dir, like mutants.

## Clock assumptions

These go into the main spec when phase 1 writes them down: wall-clock skew between any two parties is at most `DEFAULT_SKEW_MARGIN` (30 s); monotonic clocks never step but reset on restart; and seqs stay monotonic across a hostname change only if failover takes longer than the skew.

## Left to the builder

Generator shapes, test names, and how invariants are factored into helpers, within the plan's interfaces.

## Plans

- Phase 0: `docs/superpowers/plans/2026-12-25-verification-phase0.md`.
- Phases 1 and 2 are planned after `fix/state-machines` merges. They depend on its changes to `lease_driver`, the holds and the halts.

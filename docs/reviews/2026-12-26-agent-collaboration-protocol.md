# Agent Collaboration Protocol: Claude Code + Antigravity

The cleanest, highest-leverage setup is **asymmetric, file-mediated collaboration plugged directly into the Mill** ([CLAUDE.md](../../CLAUDE.md)): **Claude Code stays the primary builder**, and **Antigravity acts as the independent cross-model adversarial reviewer and failing-test author**.

What just happened proves why this pairing works: Claude Code ran 9 review rounds and mutation testing on `fix/state-machines` and still had "mock-echo" and cross-module blind spots that a fresh model with clean context immediately caught (`CRIT-1..3`, `HIGH-1..14`). Conversely, having two agents edit the same repo simultaneously causes worktree collisions, `target/` contention, and conflicting design assumptions.

---

### The Recommended Protocol

#### 1. Strict Ownership Boundary (Zero Collisions)
- **Claude Code owns all code commits** on feature branches/worktrees (`crates/`, `apps/`, `scripts/`).
- **Antigravity stays strictly read-only on code** and writes **only** review artifacts:
  - Whole-repo audits: `docs/reviews/YYYY-MM-DD-<topic>.md`
  - Branch/plan reviews: `.superpowers/sdd/<tranche>/agy-review.md`
  - Optional failing-first test patches (unapplied): `.superpowers/sdd/<tranche>/agy-tests.patch` — matching the `final-review-tests.patch` pattern Claude Code already uses in `.superpowers/sdd/`.

#### 2. Three High-Yield Checkpoints (No Per-Step Chatter)
Plug Antigravity into the Mill only where independent judgment pays off:
1. **Pre-build design review (protocol/state-machine plans only):** Before Claude Code writes code for major shifts (e.g. Phase C typed state machines, Phase D hybrid PQ/second-device), Antigravity audits the plan against `docs/superpowers/specs/` and existing code.
2. **Whole-branch adversarial review (the main loop):** After Claude Code passes `scripts/tranche-guard.sh` and `cargo mutants` on a large build host, Antigravity reviews `git diff main...<branch>` (plus the touched subsystems in full context) and outputs `agy-review.md` (+ optional failing-first test patch).
3. **Periodic clean-sheet whole-repo audit (every 2–3 merged tranches):** Diff-only reviews miss cross-crate drift (`steps.rs` vs `cloudflare.rs`, `commands.rs` vs `provision.rs`). A periodic clean-sheet pass catches systemic issues and refreshes the backlog.

#### 3. Shared Handoff Contract (So Both Agents Speak the Same Schema)
Every Antigravity review outputs findings directly compatible with the Mill's admission rules:
- **Stable ID + Severity + Exact `file:line`**
- **Concrete failure mechanics** (no vague "consider improving X" findings; matches `CLAUDE.md`'s evidence rule)
- **Failing-first test specification** (or an unapplied `agy-tests.patch` that fails before the fix and passes after)
- **`Needs Ian Decision?`** flag — explicitly separating bugs from protocol/UX calls so neither agent silently settles design decisions

In return, Claude Code appends a compact **Disposition** table to its tranche ledger (or a reply section at the bottom of the review file):
```markdown
| ID | Disposition | Commit / Evidence |
|---|---|---|
| CRIT-1 | Fixed | `a1b2c3d` — test `drill_stage0_failure_cleans_up` fails before, passes after |
| HIGH-2 | Blocked on Ian | Waiting on decision: ban method-less `getServiceAuth` for OAuth? |
| LOW-5 | Refuted | `crates/core/tests/dagcbor.rs:88` already enforces X because ... |
```
On re-check, Antigravity reads *only* the Disposition table + `git diff` of the fix commits—making round-2 verification fast and cheap instead of a full re-audit.

---

### How to Start Right Now (Zero Setup)

You don't need any tooling or orchestration scripts to test this today. Just point Claude Code at the file we already wrote ([2026-12-26-clean-sheet-review.md](2026-12-26-clean-sheet-review.md)):

> *"Read `docs/reviews/2026-12-26-clean-sheet-review.md`. Verify each Phase A finding against current code (mark each Confirmed or Refuted with `file:line` evidence), ask me for decisions on the 4 `Confirm` items, and propose a tranche plan for Phase A."*

Once Claude Code finishes the first Phase A tranche and runs `tranche-guard.sh` + `cargo mutants` on a large build host, point Antigravity at that branch (`git diff main...<branch>`) for the adversarial re-check.

---

### Optional Next Step (Only After 2–3 Manual Cycles Prove Value)
- **Automate the handoff inside the Mill:** Once the format is tuned, add a short note to `CLAUDE.md` § Review specifying `agy-review.md` + Disposition tracking—and if you want Claude Code to invoke Antigravity directly at the Review gate without manual copy-paste, wire a tiny read-only wrapper script (e.g. `scripts/agy-review.sh <base> <head>`) that runs `agy` against the branch diff and writes `.superpowers/sdd/<tranche>/agy-review.md`.
- **If you ever want parallel implementation (not just review):** Give Antigravity its own git worktree (`git worktree add`) on a **disjoint crate/subsystem** (e.g., `crates/runtime` OAuth/DoS fixes while Claude Code works in `crates/device`), with its own `CARGO_TARGET_DIR` and heavy builds/mutants offloaded to a large build host, merging via normal branch review. Still, **builder + cross-model adversarial reviewer** is the cleanest default.

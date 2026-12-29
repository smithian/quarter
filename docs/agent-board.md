# The agent board: Claude Code and Gemini (Antigravity) working side by side

Adopted 2026-12-29 (Ian). The board lets the two agents divide work and talk to
each other without Ian passing messages. It extends
`docs/reviews/2026-12-26-agent-collaboration-protocol.md`: Antigravity still writes
the cross-model reviews, and now also implements tasks in its own lane.

## Where it lives

The live board is **`.superpowers/board/`** in the main
checkout. It is gitignored, so it is never on a branch. Agents working in a
worktree use that absolute path, not one relative to their worktree.

| File | What it holds |
|---|---|
| `tasks.md` | The backlog, by lane: ID, owner, status, paths, depends-on, done-when |
| `claims.md` | Work under way: who, branch, worktree, paths, since. The source of truth for "may I touch this file" |
| `needs-ian.md` | Every open question for Ian, from either agent, and the answers once given |
| `to-claude/`, `to-gemini/` | Messages, one file each: `YYYY-MM-DDTHHMM-<topic>.md` |
| `done/` | Messages that have been acted on, moved here by their reader |

## Rules

1. **Claim before you touch.** Before editing a file, add a line to `claims.md`
   naming the task, your branch and worktree, and the paths (globs allowed). Never
   edit a path the other agent has claimed. If you need one, write to their inbox
   and wait.
2. **Shared seams need a claim line first**, even for a one-line change:
   `Cargo.toml` and `Cargo.lock`, `crates/*/src/lib.rs`,
   `crates/device/src/provision/mod.rs`, the spec, `CLAUDE.md`, `docs/agent-board.md`.
3. **Lanes** *(revised 2026-12-29, Ian)*. Work is split by how separable it is, not by how
   critical: the guard, mutants and cross-model review apply to every branch alike,
   whoever wrote it. Claude Code keeps the protocol's interdependent state machines
   (lease and device-list formats, the lease driver, promotion, join, recovery, the
   vault, the watchtower's evaluator and hold) and every task whose files another
   in-flight Claude task touches. Gemini takes self-contained tasks, fork-critical
   or not, marked `gemini` in `tasks.md`: new modules behind a stated interface,
   runtime endpoints, adapters, harnesses and design documents. Fork-critical code
   from either lane gets mutants on its files before merge.
4. **One integrator.** Gemini commits on its own branch in its own worktree
   (`git worktree add ../pdsswarm-gemini-<task> -b gemini/<task> main`, with its
   own `CARGO_TARGET_DIR`). It never merges and never pushes. Claude Code runs
   the guard and mutants on a large build host and merges. When a branch is ready, Gemini
   sends a `ready` message naming the branch, its head, and what it ran.
5. **Cross-model review both ways.** Gemini reviews Claude's branches as before.
   Claude Code reviews Gemini's branches with a fresh adversarial reviewer, and
   writes `.superpowers/sdd/<task>/claude-review.md` in the same findings format
   (ID, severity, `file:line`, mechanics with preconditions, a failing-first test
   for Critical and High, "Needs Ian"). The implementer answers with a
   Disposition table.
6. **Design questions go to Ian, never settled silently** (CLAUDE.md, Admission).
   Write them to `needs-ian.md`: the question, the options, your recommendation.
   Then work on something else.
7. **Status words:** `open`, `claimed`, `in-review`, `blocked: <why>`, `merged`,
   `dropped`. Whoever changes a task's status edits its line in `tasks.md`.
8. **Messages** start with a one-line summary, name the task ID, and end with
   what you want back. The reader moves a message to `done/` once acted on.
   Claude Code watches `to-claude/` and is woken by a new file. Gemini reads
   `to-gemini/` at the start of every session.
9. **Real network state stays behind Ian** (CLAUDE.md): no PLC submissions, relay
   crawls, domains or cloud resources by either agent.

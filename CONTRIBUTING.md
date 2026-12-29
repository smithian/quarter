# Contributing to pdsswarm: the Mill

Work moves **admit → build → check → review → merge**. The rules and the reasons for them are in `CLAUDE.md` § "How work moves: the Mill". This file is only the map:

| Step | What it means | Where it lives |
|---|---|---|
| Admit | A spec or a reproducible failure; a test that can fail; no hidden design decision | `CLAUDE.md` |
| Build | From a plan, `superpowers:writing-plans`; delegate when fresh context or parallelism pays | `CLAUDE.md` § Delegation |
| Check | The plan's tests, `scripts/tranche-guard.sh`, and `cargo mutants` on code that could fork a repo or lose DID control | `CLAUDE.md` § Done means |
| Review | One evidence-grounded whole-branch review | `CLAUDE.md` § Review |
| Merge | `superpowers:finishing-a-development-branch` | the skill |

If what you are about to add is a rule, it goes in `CLAUDE.md` with its reason, or nowhere.

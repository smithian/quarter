#!/usr/bin/env bash
# The Mill's guard (CLAUDE.md § "Done means"). The orchestrator runs it itself.
#
#   scripts/tranche-guard.sh <base> <head> [--loc-only]
#
# 1. Net LOC over base..head, excluding tests, fixtures, docs, markdown, lockfiles. Reported
#    against 600 as a slicing hint; never fails the guard.
# 2. cargo fmt --check
# 3. cargo clippy --workspace --all-targets -- -D warnings
# 4. cargo test --workspace (property tests at PROPTEST_CASES=256 unless set)
# Exits non-zero on the first failing stage. --loc-only stops after stage 1.
set -euo pipefail

CAP=600
base="${1:?usage: tranche-guard.sh <base> <head> [--loc-only]}"
head="${2:?usage: tranche-guard.sh <base> <head> [--loc-only]}"
loc_only="${3:-}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

counts() {
  case "$1" in
    docs/*|*.md|Cargo.lock|.claude/*|.superpowers/*) return 1 ;;
    crates/*/tests/*|*/fixtures/*|*_test.rs|*/tests.rs) return 1 ;;
  esac
  return 0
}

net=0; counted=0; excluded=0
while IFS=$'\t' read -r add del path; do
  [ -z "${path:-}" ] && continue
  if counts "$path"; then
    [ "$add" = "-" ] && add=0; [ "$del" = "-" ] && del=0
    net=$((net + add - del)); counted=$((counted + 1))
  else
    excluded=$((excluded + 1))
  fi
done < <(git diff --numstat "$base" "$head")

echo "== loc: net $net over $counted counted files ($excluded excluded), cap $CAP"
if [ "$net" -gt "$CAP" ]; then
  echo "-- loc: NOTE over $CAP; consider slicing review at a plan-task boundary (hint, not a gate)"
else
  echo "-- loc: ok"
fi
[ "$loc_only" = "--loc-only" ] && exit 0

export PROPTEST_CASES="${PROPTEST_CASES:-256}"

if [ ! -f Cargo.toml ]; then echo "-- cargo: SKIP (no workspace yet)"; exit 0; fi
for stage in "cargo fmt --all --check" \
             "cargo clippy --workspace --all-targets -- -D warnings" \
             "cargo test --workspace"; do
  echo "== $stage"
  if $stage; then echo "-- $stage: PASS"; else echo "-- $stage: FAIL"; exit 1; fi
done
echo "== guard: PASS at $(git rev-parse --short "$head")"

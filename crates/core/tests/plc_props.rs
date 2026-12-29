//! Property tests for the directory's override rule and log replay, against the
//! generator's own record of ranks, times and nullification (`support/plc_gen.rs`).

mod support;

use pdsswarm_core::plc::{
    may_override, nullifiable_until, validate_log, PlcError, PlcOp, OVERRIDE_WINDOW,
};
use pdsswarm_core::Cid;
use proptest::prelude::*;
use proptest::sample::Index;
use support::plc_gen::{arb_log, arb_raw_op, sign_op, GenLog, RawOp, GAPS, WINDOW};

/// A fresh fork candidate on `g`'s chain: fork from chain position `j`, nullifying the
/// chain after it. The candidates are the positions whose successor was signed below
/// rank 0, and the successor's window must still be open after the head.
struct Fork {
    /// Log index of the entry forked from.
    prev: usize,
    /// Log indexes of the chain entries after it, which the fork nullifies.
    suffix: Vec<usize>,
    /// The rank of the first of them, in `prev`'s rotation set.
    disputed: usize,
}

fn fork_points(g: &GenLog) -> Vec<Fork> {
    let chain = g.chain();
    let head_at = g.log[g.head()].created_at;
    (0..chain.len().saturating_sub(1))
        .filter_map(|j| {
            let first = chain[j + 1];
            assert_eq!(g.meta[first].prev, Some(chain[j]), "generator chain");
            let rank = g.meta[first].rank;
            (rank > 0 && g.log[first].created_at + WINDOW > head_at + 1).then(|| Fork {
                prev: chain[j],
                suffix: chain[j + 1..].to_vec(),
                disputed: rank,
            })
        })
        .collect()
}

fn op_from(g: &GenLog, prev: usize, raw: &RawOp, signer: usize) -> PlcOp {
    let rotation = g.did_keys(&raw.order[..raw.len]);
    PlcOp::from(sign_op(
        Some(&g.log[prev].cid),
        &rotation,
        &g.keys[signer],
        200,
    ))
}

fn cids(g: &GenLog, idx: &[usize]) -> Vec<Cid> {
    idx.iter().map(|&i| g.log[i].cid).collect()
}

#[test]
fn the_generator_window_is_the_spec_window() {
    assert_eq!(WINDOW, OVERRIDE_WINDOW);
}

proptest! {
    #[test]
    fn extending_the_head_nullifies_nothing(
        g in arb_log(),
        k in any::<Index>(),
        raw in arb_raw_op(),
    ) {
        let head = g.head();
        let rotation = &g.meta[head].rotation;
        let signer = rotation[k.index(rotation.len())];
        let op = op_from(&g, head, &raw, signer);
        let now = g.log[head].created_at + GAPS[raw.gap];
        prop_assert_eq!(may_override(&g.log, &op, now), Ok(vec![]));
    }

    #[test]
    fn nullifiable_until_matches_the_spec(g in arb_log()) {
        prop_assert_eq!(nullifiable_until(&g.did, &g.log), Ok(g.nullifiable_until()));
    }

    /// The plan's form adds a precondition that the head's first rotation key is pool
    /// key 0; it holds without it, so it is dropped.
    #[test]
    fn no_override_once_no_window_is_open(
        g in arb_log(),
        prev in any::<Index>(),
        signer in 0usize..6,
        raw in arb_raw_op(),
        after in 0..GAPS.len(),
    ) {
        let head = g.head();
        let others: Vec<usize> = (0..g.log.len()).filter(|&i| i != head).collect();
        if others.is_empty() {
            return Ok(());
        }
        let prev = others[prev.index(others.len())];
        let closed = g.nullifiable_until().unwrap_or(0).max(g.log[head].created_at);
        let now = closed + GAPS[after];
        let op = op_from(&g, prev, &raw, signer);
        let got = may_override(&g.log, &op, now);
        prop_assert!(got.is_err(), "override allowed: {:?}", got);
    }

    #[test]
    fn override_nullifies_exactly_the_suffix(
        g in arb_log(),
        at in any::<Index>(),
        signer in any::<Index>(),
        time in any::<Index>(),
        raw in arb_raw_op(),
    ) {
        // The generator's own fork, judged against the log as it stood before it.
        if let (Some(f), Some(before)) = (g.fork, g.before_fork()) {
            let nullified: Vec<usize> =
                (0..g.log.len()).filter(|&i| g.log[i].nullified).collect();
            prop_assert_eq!(
                may_override(&before, &g.log[f].op, g.log[f].created_at),
                Ok(cids(&g, &nullified))
            );
        }
        // A fresh fork on the log as it stands.
        let points = fork_points(&g);
        if points.is_empty() {
            return Ok(());
        }
        let p = &points[at.index(points.len())];
        let signer = g.meta[p.prev].rotation[signer.index(p.disputed)];
        let lo = g.log[g.head()].created_at + 1;
        let hi = g.log[p.suffix[0]].created_at + WINDOW;
        let now = lo + time.index((hi - lo) as usize) as u64;
        let op = op_from(&g, p.prev, &raw, signer);
        prop_assert_eq!(may_override(&g.log, &op, now), Ok(cids(&g, &p.suffix)));
    }

    /// Review Focus 1: the window is inclusive, as did-method-plc's `RECOVERY_WINDOW`
    /// (the real directory decides): an override exactly 72 h after the first entry it
    /// would nullify is allowed, and 1 µs later it is refused.
    #[test]
    fn override_window_boundary_is_inclusive(
        g in arb_log(),
        at in any::<Index>(),
        signer in any::<Index>(),
        raw in arb_raw_op(),
    ) {
        let points = fork_points(&g);
        if points.is_empty() {
            return Ok(());
        }
        let p = &points[at.index(points.len())];
        let signer = g.meta[p.prev].rotation[signer.index(p.disputed)];
        let edge = g.log[p.suffix[0]].created_at + WINDOW;
        let op = op_from(&g, p.prev, &raw, signer);
        prop_assert_eq!(may_override(&g.log, &op, edge), Ok(cids(&g, &p.suffix)));
        prop_assert_eq!(may_override(&g.log, &op, edge + 1), Err(PlcError::LateOverride));
    }

    #[test]
    fn replay_head_is_last_unnullified(g in arb_log()) {
        let head = g.head();
        let state = validate_log(&g.did, &g.log).unwrap();
        prop_assert_eq!(state.head, g.log[head].cid);
        prop_assert_eq!(state.head_created_at, g.log[head].created_at);
        prop_assert_eq!(&state.rotation_keys, &g.did_keys(&g.meta[head].rotation));
    }
}

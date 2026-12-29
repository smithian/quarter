//! A generator of valid did:plc audit logs, with the facts an oracle needs recorded
//! beside each entry.
//!
//! It is written from the spec's rules, not from `plc.rs`: it never calls
//! `may_override`, `nullifiable_until`, `log_status` or anything that replays a log, so
//! the properties can compare those functions against it. It signs with the pool keys
//! directly (low-S, hedged; the code under test verifies every signature it replays)
//! and derives the DID with `did_for_genesis`.
//!
//! The rules it encodes (did:plc, and the spec's "Identity and protocol invariants"):
//! - each operation is signed by a key of the rotation set of the operation it extends;
//!   the signer's *rank* is its index in that set, 0 the highest;
//! - a fork from an earlier entry nullifies every entry after that entry, and is
//!   allowed only when signed by a key ranked strictly above the signer of the first
//!   entry it nullifies, and at most 72 h after that entry (the window is closed: an
//!   override exactly at the limit is allowed, as `OVERRIDE_WINDOW` says). The
//!   generator places its overrides strictly inside it; gaps of exactly `WINDOW` and
//!   `WINDOW + 1` between entries put the limit itself in the logs the properties
//!   replay.
//!
//! Shared with `pdsswarm-device` by `#[path]`, so it names only `pdsswarm_core` and
//! `proptest`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use pdsswarm_core::crypto::{KeyAlg, Signer, SigningKey};
use pdsswarm_core::plc::{did_for_genesis, AuditEntry, PlcOp, PlcService, SignedOp, UnsignedOp};
use pdsswarm_core::Cid;
use proptest::prelude::*;
use proptest::sample::Index;

pub const SEC: u64 = 1_000_000;
pub const HOUR: u64 = 3_600 * SEC;
/// The spec's override window, 72 h, written here rather than imported.
pub const WINDOW: u64 = 72 * HOUR;
/// The spec's cap on `rotationKeys`.
pub const MAX_KEYS: usize = 5;
/// The genesis time, unix micros.
pub const T0: u64 = 1_700_000_000_000_000;
/// Gaps between consecutive `created_at` values: either side of the window.
pub const GAPS: [u64; 5] = [
    SEC,
    71 * HOUR + 59 * 60 * SEC,
    WINDOW,
    WINDOW + 1,
    30 * 24 * HOUR,
];

/// Six fixed keys, P-256 and K-256 alternating, with their did:keys (built once: debug
/// builds make key derivation slow).
fn pool() -> &'static (Vec<SigningKey>, Vec<String>) {
    static POOL: OnceLock<(Vec<SigningKey>, Vec<String>)> = OnceLock::new();
    POOL.get_or_init(|| {
        let keys: Vec<SigningKey> = (1u8..=6)
            .map(|b| {
                let alg = if b % 2 == 1 {
                    KeyAlg::P256
                } else {
                    KeyAlg::K256
                };
                SigningKey::from_bytes(alg, &[b; 32]).unwrap()
            })
            .collect();
        let dks = keys.iter().map(|k| k.public().to_did_key()).collect();
        (keys, dks)
    })
}

/// Six fixed keys, P-256 and K-256 alternating.
pub fn key_pool() -> Vec<SigningKey> {
    pool().0.clone()
}

/// The did:keys of pool keys, by index.
pub fn pool_did_keys(idx: &[usize]) -> Vec<String> {
    idx.iter().map(|&i| pool().1[i].clone()).collect()
}

/// A signed `plc_operation` after `prev` listing `rotation`, signed by `signer`. `tag`
/// varies the handle, so otherwise equal operations differ.
pub fn sign_op(
    prev: Option<&Cid>,
    rotation: &[String],
    signer: &SigningKey,
    tag: usize,
) -> SignedOp {
    let op = UnsignedOp {
        rotation_keys: rotation.to_vec(),
        verification_methods: BTreeMap::from([(
            "atproto".to_string(),
            rotation.last().cloned().unwrap_or_default(),
        )]),
        also_known_as: vec![format!("at://h{tag}.example.com")],
        services: BTreeMap::from([(
            "atproto_pds".to_string(),
            PlcService {
                kind: "AtprotoPersonalDataServer".into(),
                endpoint: "https://pds.example.com".into(),
            },
        )]),
        prev: prev.map(Cid::to_string),
    };
    let sig = signer.sign(&op.unsigned_bytes().unwrap()).unwrap().to_vec();
    SignedOp { op, sig }
}

pub fn entry(op: impl Into<PlcOp>, created_at: u64) -> AuditEntry {
    let op = op.into();
    AuditEntry {
        cid: op.cid().unwrap(),
        op,
        nullified: false,
        created_at,
    }
}

/// What the generator knows of one entry.
#[derive(Clone, Debug)]
pub struct Meta {
    /// The entry's rotation set, as pool indices in priority order.
    pub rotation: Vec<usize>,
    /// The signer, as a pool index.
    pub signer: usize,
    /// The signer's rank in the rotation set of the entry it extends (for the genesis,
    /// in its own set).
    pub rank: usize,
    /// The log index of the entry it extends; `None` for the genesis.
    pub prev: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct GenLog {
    pub did: String,
    pub log: Vec<AuditEntry>,
    /// The key pool; `Meta` indexes into it.
    pub keys: Vec<SigningKey>,
    /// One per entry of `log`.
    pub meta: Vec<Meta>,
    /// The log index of the fork entry, if there is one (always the last entry).
    pub fork: Option<usize>,
}

impl GenLog {
    pub fn did_keys(&self, idx: &[usize]) -> Vec<String> {
        pool_did_keys(idx)
    }

    /// The entries in force, in log order.
    pub fn chain(&self) -> Vec<usize> {
        (0..self.log.len())
            .filter(|&i| !self.log[i].nullified)
            .collect()
    }

    /// The last entry in force.
    pub fn head(&self) -> usize {
        *self.chain().last().unwrap()
    }

    /// The latest `created_at + WINDOW` of an entry in force whose signer was not rank
    /// 0 of the entry it extends.
    pub fn nullifiable_until(&self) -> Option<u64> {
        self.chain()
            .into_iter()
            .skip(1)
            .filter(|&i| self.meta[i].rank > 0)
            .map(|i| self.log[i].created_at + WINDOW)
            .max()
    }

    /// The log with its fork entry removed and nothing nullified: the log as it stood
    /// when the fork was submitted.
    pub fn before_fork(&self) -> Option<Vec<AuditEntry>> {
        let f = self.fork?;
        Some(
            self.log[..f]
                .iter()
                .cloned()
                .map(|mut e| {
                    e.nullified = false;
                    e
                })
                .collect(),
        )
    }
}

/// The raw choices for one operation.
#[derive(Clone, Debug)]
pub struct RawOp {
    pub order: Vec<usize>,
    pub len: usize,
    pub signer: Index,
    pub gap: usize,
}

impl RawOp {
    fn rotation(&self) -> Vec<usize> {
        self.order[..self.len].to_vec()
    }
}

pub fn arb_raw_op() -> impl Strategy<Value = RawOp> {
    (
        Just((0..6).collect::<Vec<usize>>()).prop_shuffle(),
        1..=MAX_KEYS,
        any::<Index>(),
        0..GAPS.len(),
    )
        .prop_map(|(order, len, signer, gap)| RawOp {
            order,
            len,
            signer,
            gap,
        })
}

/// The raw choices for a fork: which entry it forks from, its signer among the keys
/// that outrank the first nullified entry's signer, and its time inside the window.
#[derive(Clone, Debug)]
pub struct RawFork {
    pub at: Index,
    pub signer: Index,
    pub time: Index,
    pub op: RawOp,
}

pub fn arb_log() -> impl Strategy<Value = GenLog> {
    let fork = (any::<Index>(), any::<Index>(), any::<Index>(), arb_raw_op()).prop_map(
        |(at, signer, time, op)| RawFork {
            at,
            signer,
            time,
            op,
        },
    );
    (
        arb_raw_op(),
        proptest::collection::vec(arb_raw_op(), 0..=5),
        proptest::option::of(fork),
    )
        .prop_map(|(g, ops, fork)| build(&g, &ops, fork.as_ref()))
}

fn build(genesis: &RawOp, ops: &[RawOp], fork: Option<&RawFork>) -> GenLog {
    let keys = key_pool();
    let dks = pool_did_keys;

    let rotation = genesis.rotation();
    let rank = genesis.signer.index(rotation.len());
    let signer = rotation[rank];
    let g = sign_op(None, &dks(&rotation), &keys[signer], 0);
    let did = did_for_genesis(&g).unwrap();
    let mut log = vec![entry(g, T0)];
    let mut meta = vec![Meta {
        rotation,
        signer,
        rank,
        prev: None,
    }];

    let mut t = T0;
    for (i, raw) in ops.iter().enumerate() {
        let prev = log.len() - 1;
        let before = &meta[prev].rotation;
        let rank = raw.signer.index(before.len());
        let signer = before[rank];
        let rotation = raw.rotation();
        t += GAPS[raw.gap];
        let op = sign_op(Some(&log[prev].cid), &dks(&rotation), &keys[signer], i + 1);
        log.push(entry(op, t));
        meta.push(Meta {
            rotation,
            signer,
            rank,
            prev: Some(prev),
        });
    }

    let mut fork_at = None;
    if let Some(f) = fork {
        let n = log.len();
        let lo = log[n - 1].created_at + 1;
        // Fork points: an entry whose successor was signed below rank 0, with room in
        // the successor's window after the last entry.
        let points: Vec<usize> = (0..n.saturating_sub(1))
            .filter(|&p| meta[p + 1].rank > 0 && log[p + 1].created_at + WINDOW > lo)
            .collect();
        if !points.is_empty() {
            let p = points[f.at.index(points.len())];
            let first = p + 1;
            let rank = f.signer.index(meta[first].rank);
            let signer = meta[p].rotation[rank];
            // Strictly inside the window: [lo, first.created_at + WINDOW).
            let hi = log[first].created_at + WINDOW;
            let at = lo + f.time.index((hi - lo) as usize) as u64;
            let rotation = f.op.rotation();
            let op = sign_op(Some(&log[p].cid), &dks(&rotation), &keys[signer], 100);
            for e in &mut log[first..] {
                e.nullified = true;
            }
            log.push(entry(op, at));
            meta.push(Meta {
                rotation,
                signer,
                rank,
                prev: Some(p),
            });
            fork_at = Some(n);
        }
    }

    GenLog {
        did,
        log,
        keys,
        meta,
        fork: fork_at,
    }
}

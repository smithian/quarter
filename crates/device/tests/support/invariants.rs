//! The invariants every journalled operation must leave at rest, after a run that
//! returned `Ok` (crash sweeps call [`at_rest`] in their `check`). Each panic names its
//! invariant.
//!
//! - **I1** no operation hold without a journal of the kind that owns it;
//! - **I2** no identity or deploy journal left;
//! - **I3** every op this device added to the log was confirmed on its terminal;
//! - **I4** no two ops with one prev both signed by this device, unless an override;
//! - **I5** the deployment record names only apps and buckets that exist, unless torn
//!   down;
//! - **I6** after a tombstone: no lease issued, op signed or deployment recorded;
//! - **I7** no set-aside (no Machine destroyed, no app deleted) of a runtime that may
//!   hold an unexpired lease: one of its own, unreleased, before its expiry plus skew,
//!   unless a repo-key rotation the directory logged since the lease began ended it
//!   (decided 2026-12-26, D1).
//!
//! Hold ownership is written here from the spec (and `fix/state-machines`), not taken
//! from `lease_driver::hold_owned`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use pdsswarm_core::plc::PlcOp;
use pdsswarm_core::Cid;
use pdsswarm_device::identity::ROTATION_HOLD;
use pdsswarm_device::lease_driver::{LeaseDriver, Tick};
use pdsswarm_device::provision::{failover, move_hostname, teardown};
use pdsswarm_device::store::{DeployKind, IdentityKind, Store};
use pdsswarm_device::tty::Tty;
use pdsswarm_runtime::testkit::MockPlc;
use zeroize::Zeroizing;

use super::deploy::Stack;
use super::identity::World;

/// What the caller knows of the world outside the store.
#[derive(Clone, Debug, Default)]
pub struct RestView {
    /// The apps and buckets the mock providers hold.
    pub fly_apps: Vec<String>,
    pub buckets: Vec<String>,
    /// The DID was tombstoned by this run or before it.
    pub tombstoned: bool,
    /// This device's rotation key, as a did:key (I4).
    pub device_key: Option<String>,
    /// The CIDs confirmed on the device's terminal ([`RecordingTty`]), when the run
    /// used one (I3). Ops at log index `from_op` and later must all be among them.
    pub confirmed: Option<Vec<Cid>>,
    pub from_op: usize,
    /// The run may override an op (I4 then allows two children of one prev).
    pub overrides: bool,
    /// The destroys the mock Fly judged may have ended a live lease (I7).
    pub leased_destroys: Vec<super::cloud::LeasedDestroy>,
}

impl RestView {
    /// The mock providers' apps and buckets, and the device's rotation key.
    pub fn of_stack(s: &Stack) -> RestView {
        RestView {
            fly_apps: s.fly.apps(),
            buckets: s.tigris.buckets(),
            leased_destroys: leased_set_asides(s),
            ..RestView::of_world(&s.w)
        }
    }

    /// The device's rotation key.
    pub fn of_world(w: &World) -> RestView {
        RestView {
            device_key: Some(w.vault.public_keys().rotation),
            ..RestView::default()
        }
    }

    /// I3 from log index `from_op`, against what `tty` confirmed.
    pub fn confirmed_by(mut self, tty: &RecordingTty, from_op: usize) -> RestView {
        self.confirmed = Some(tty.confirmed());
        self.from_op = from_op;
        self
    }

    pub fn tombstoned(mut self) -> RestView {
        self.tombstoned = true;
        self
    }

    pub fn overrides(mut self) -> RestView {
        self.overrides = true;
        self
    }
}

pub fn at_rest(store: &Mutex<Store>, plc: &MockPlc, did: &str, view: &RestView) {
    let mut st = store.lock().unwrap();
    let (hold, journal, deploy) = st
        .transaction(|tx| Ok((tx.operation_hold()?, tx.journal()?, tx.deploy_journal()?)))
        .unwrap();

    // I1
    if let Some(reason) = &hold {
        let ikind = journal.as_ref().map(|j| j.kind);
        let dkind = deploy.as_ref().map(|j| j.kind);
        let owned = if reason == ROTATION_HOLD {
            ikind == Some(IdentityKind::RotateRepoKey)
        } else if reason == failover::HOLD_REASON {
            matches!(dkind, Some(DeployKind::Failover | DeployKind::MoveHostname))
        } else if reason == move_hostname::HOLD_REASON {
            dkind == Some(DeployKind::MoveHostname)
        } else if reason == teardown::HOLD_REASON {
            dkind == Some(DeployKind::Teardown)
        } else {
            false
        };
        assert!(
            owned,
            "I1: hold {reason:?} with identity journal {ikind:?}, deploy journal {dkind:?}"
        );
    }

    // I2
    assert!(journal.is_none(), "I2: identity journal left: {journal:?}");
    assert!(deploy.is_none(), "I2: deploy journal left: {deploy:?}");

    let log = if did.is_empty() {
        Vec::new()
    } else {
        plc.ops(did)
    };

    // I3
    if let Some(confirmed) = &view.confirmed {
        for (i, e) in log.iter().enumerate().skip(view.from_op.max(1)) {
            assert!(
                confirmed.contains(&e.cid),
                "I3: op {i} ({}) reached the directory unconfirmed",
                e.cid
            );
        }
    }

    // I4
    if let (Some(key), false) = (&view.device_key, view.overrides) {
        let mut children: BTreeMap<String, Vec<Cid>> = BTreeMap::new();
        for e in &log {
            if let Some(prev) = e.op.prev() {
                if e.op.verify(std::slice::from_ref(key)).is_ok() {
                    children.entry(prev.to_string()).or_default().push(e.cid);
                }
            }
        }
        for (prev, kids) in children {
            assert!(
                kids.len() < 2,
                "I4: this device signed {} ops after {prev}: {kids:?}",
                kids.len()
            );
        }
    }

    // I5
    let deployment = st.current_deployment().unwrap();
    if let (Some(d), None) = (&deployment, st.torn_down().unwrap()) {
        assert!(
            view.fly_apps.contains(&d.app),
            "I5: deployment names app {} not in {:?}",
            d.app,
            view.fly_apps
        );
        assert!(
            view.buckets.contains(&d.bucket),
            "I5: deployment names bucket {} not in {:?}",
            d.bucket,
            view.buckets
        );
    }

    // I6
    let tomb = st.tombstoned().unwrap();
    if view.tombstoned {
        assert!(
            tomb.is_some(),
            "I6: the DID was tombstoned, the store has no record"
        );
    }
    if let Some(t) = tomb {
        let after: Vec<_> = log.iter().filter(|e| e.created_at > t.created_at).collect();
        assert!(after.is_empty(), "I6: ops after the tombstone: {after:?}");
        if let Some(cur) = st
            .issuer_state()
            .unwrap()
            .and_then(|s| s.current().cloned())
        {
            assert!(
                cur.not_before <= t.created_at,
                "I6: a lease issued after the tombstone: {cur:?}"
            );
        }
        if let Some(d) = &deployment {
            assert!(
                d.created_at <= t.created_at,
                "I6: a deployment recorded after the tombstone: {d:?}"
            );
        }
    }

    // I7
    for d in &view.leased_destroys {
        // Ended by a rotation: the directory's atproto key at the destroy is no longer
        // the one the runtime signs with, so its commits no longer verify.
        let rotated = rotated_past(&log, d);
        assert!(
            rotated,
            "I7: {} (Machine {}) destroyed at {} while it may hold a lease binding until {}",
            d.app, d.machine, d.at, d.binds_until
        );
    }
}

/// The mock Fly's destroys that may have ended a live lease (I7), but two the
/// operations' own rules allow, which other tests pin: Machines of a waiting
/// failover's old app, destroyed at its stage 2 (its lease waited out by the device's
/// clocks, before it starts on their bucket), as the device's deployment journal at
/// the destroy shows (decision 8), and anything once the DID is tombstoned (no lease
/// binds an ended identity). Every other runtime, a whole app included, may go only
/// once its lease is released, expired or rotated past.
pub fn leased_set_asides(s: &Stack) -> Vec<super::cloud::LeasedDestroy> {
    // A waiting failover reusing its old app's bucket destroys that app's Machines at
    // stage 2, the old lease waited out by the device's clocks (decision 8, B2-P6,
    // B2-R3). Nothing else is exempt: a graceful failover released the old runtime
    // first.
    let reusing = |d: &super::cloud::LeasedDestroy| {
        use pdsswarm_device::store::DeployKind;
        let Some(j) = &d.journal else {
            return false;
        };
        !d.whole_app
            && j.kind == DeployKind::Failover
            && j.stage == 2
            && j.data["path"] == "waiting"
            && j.data["old_app_ours"] == true
            && j.data["old_app"].as_str() == Some(d.app.as_str())
    };
    let log = s.w.plc.ops(&s.w.did);
    // Judged by the directory's log at the destroy, as `rotated_past` is (B2-R3); a
    // destroy recorded without it is not past a tombstone (B2-R2-2).
    let tombstoned_by = |d: &super::cloud::LeasedDestroy| {
        logged_at(&log, d)
            .and_then(|l| l.iter().rfind(|e| !e.nullified))
            .is_some_and(|e| e.op.is_tombstone())
    };
    let st = s.fly.state.lock().unwrap();
    st.leased_destroys
        .iter()
        .filter(|d| !reusing(d))
        .filter(|d| !tombstoned_by(d))
        .cloned()
        .collect()
}

/// The directory's log as it stood at the destroy `d`, from the operations the probe
/// counted then. `None` when no probe ran: I7 then allows nothing by the log, since
/// the fake clocks cannot order a destroy and an operation (B2-R2-2).
fn logged_at<'a>(
    log: &'a [pdsswarm_core::plc::AuditEntry],
    d: &super::cloud::LeasedDestroy,
) -> Option<&'a [pdsswarm_core::plc::AuditEntry]> {
    d.plc_ops.map(|n| &log[..n.min(log.len())])
}

/// Whether the directory's atproto key at the destroy `d` is no longer the one its
/// runtime signs with, judged by the operations logged when it happened; false when
/// the probe recorded none.
pub fn rotated_past(
    log: &[pdsswarm_core::plc::AuditEntry],
    d: &super::cloud::LeasedDestroy,
) -> bool {
    logged_at(log, d)
        .and_then(atproto_key)
        .is_some_and(|k| k != d.repo_key)
}

/// The atproto signing key (a `did:key`) the last operation in `log` not nullified
/// names.
fn atproto_key(log: &[pdsswarm_core::plc::AuditEntry]) -> Option<String> {
    log.iter()
        .rfind(|e| !e.nullified)
        .and_then(|e| e.op.operation())
        .and_then(|o| o.op.verification_methods.get("atproto").cloned())
}

/// Whether the device grants (or still holds a grant) within one tick: it should,
/// unless the DID is tombstoned or an override holds it.
pub async fn grants_next_tick(driver: &LeaseDriver) -> bool {
    matches!(
        driver.tick().await,
        Ok(Tick::Renewed { .. } | Tick::Held | Tick::HandedBack { .. })
    )
}

/// A terminal that types back whatever the PLC confirmation asks for, and records the
/// CID of every operation it confirmed. Other prompts get `answers` in order.
#[derive(Default)]
pub struct RecordingTty {
    shown: Mutex<Option<Cid>>,
    confirmed: Mutex<Vec<Cid>>,
    answers: Mutex<std::collections::VecDeque<String>>,
}

impl RecordingTty {
    pub fn with_answers<I: IntoIterator<Item = S>, S: Into<String>>(answers: I) -> RecordingTty {
        RecordingTty {
            answers: Mutex::new(answers.into_iter().map(Into::into).collect()),
            ..RecordingTty::default()
        }
    }

    pub fn confirmed(&self) -> Vec<Cid> {
        self.confirmed.lock().unwrap().clone()
    }
}

impl Tty for RecordingTty {
    fn show(&self, text: &str) -> std::io::Result<()> {
        // `confirm_on_tty` shows a header line, then the operation's JSON.
        let op = text
            .find('{')
            .and_then(|i| serde_json::from_str(text[i..].trim_end()).ok())
            .and_then(|v| PlcOp::from_json(&v).ok())
            .and_then(|op| op.cid().ok());
        if op.is_some() {
            *self.shown.lock().unwrap() = op;
        }
        Ok(())
    }

    fn read_line(&self, prompt: &str) -> std::io::Result<String> {
        if let Some(typed) = prompt
            .strip_prefix("Type ")
            .and_then(|p| p.strip_suffix(" to submit it: "))
        {
            if let Some(cid) = self.shown.lock().unwrap().take() {
                self.confirmed.lock().unwrap().push(cid);
            }
            return Ok(typed.to_string());
        }
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no answer"))
    }

    fn read_secret(&self, prompt: &str) -> std::io::Result<Zeroizing<String>> {
        self.read_line(prompt).map(Zeroizing::new)
    }
}

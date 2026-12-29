use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::crypto::{KeyAlg, Signer, SigningKey};
use pdsswarm_core::devices::{Device, DeviceList, DeviceListBody, DEVICE_LIST_TYPE};
use pdsswarm_core::lease::{
    Lease, LeaseBody, LeaseConfig, LeaseError, LeaseState, Release, ReleaseBody,
    DEFAULT_LEASE_NO_RENEWER, DEFAULT_LEASE_WITH_RENEWER, DEFAULT_SKEW_MARGIN, LEASE_TYPE,
    RELEASE_TYPE,
};
use pdsswarm_core::tid::{Tid, MAX_FUTURE_SKEW};

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const T: u64 = 1_700_000_000_000_000;
const LEN: u64 = DEFAULT_LEASE_NO_RENEWER;
const SKEW: u64 = DEFAULT_SKEW_MARGIN;
const HOUR: u64 = 3_600_000_000;

struct Keys {
    a: SigningKey, // primary device
    b: SigningKey, // second device
    c: SigningKey, // not in rotation_keys
    repo: SigningKey,
    la: SigningKey, // a's lease key
    lb: SigningKey, // b's lease key, once b is primary
}

fn keys() -> Keys {
    Keys {
        a: SigningKey::from_bytes(KeyAlg::P256, &[1u8; 32]).unwrap(),
        b: SigningKey::from_bytes(KeyAlg::P256, &[2u8; 32]).unwrap(),
        c: SigningKey::from_bytes(KeyAlg::P256, &[3u8; 32]).unwrap(),
        repo: SigningKey::from_bytes(KeyAlg::K256, &[4u8; 32]).unwrap(),
        la: SigningKey::from_bytes(KeyAlg::P256, &[7u8; 32]).unwrap(),
        lb: SigningKey::from_bytes(KeyAlg::P256, &[8u8; 32]).unwrap(),
    }
}

/// The cap a default-config party applies.
const CAP: u64 = LEN + SKEW;

fn did_key(k: &SigningKey) -> String {
    k.public().to_did_key()
}

fn rotation(k: &Keys) -> Vec<String> {
    vec![did_key(&k.a), did_key(&k.b)]
}

/// A device list from `issuer` naming `lease_key`.
fn list(issuer: &SigningKey, lease_key: &SigningKey, version: u64) -> DeviceList {
    DeviceList::sign(
        DeviceListBody {
            ty: DEVICE_LIST_TYPE.into(),
            did: DID.into(),
            version,
            devices: vec![Device {
                id: "mac".into(),
                control_key: SigningKey::from_bytes(KeyAlg::P256, &[10u8; 32])
                    .unwrap()
                    .public()
                    .to_did_key(),
            }],
            lease_key: did_key(lease_key),
            issuer: did_key(issuer),
        },
        issuer,
    )
    .unwrap()
}

/// `s` with a's device list (version 1) in force.
fn with_list(mut s: LeaseState, k: &Keys) -> LeaseState {
    s.set_device_list(&list(&k.a, &k.la, 1), T).unwrap();
    s
}

/// b promoted: rotation keys reordered at `at`, then b's list (version 2).
fn promote_b(s: &mut LeaseState, k: &Keys, at: u64) {
    s.set_rotation_keys(vec![did_key(&k.b), did_key(&k.a)], at);
    s.set_device_list(&list(&k.b, &k.lb, 2), T).unwrap();
}

/// `s` with its config replaced, as a party whose settings changed.
fn reconfigure(s: &LeaseState, cfg: LeaseConfig) -> LeaseState {
    let mut v = serde_json::to_value(s).unwrap();
    v["cfg"] = serde_json::to_value(cfg).unwrap();
    serde_json::from_value(v).unwrap()
}

fn state(k: &Keys) -> LeaseState {
    with_list(
        LeaseState::genesis(DID, rotation(k), k.repo.public(), LeaseConfig::default()),
        k,
    )
}

fn body(k: &Keys, issuer: &SigningKey, holder: &str, epoch: u64, now: u64) -> LeaseBody {
    let _ = k;
    LeaseBody {
        ty: LEASE_TYPE.into(),
        did: DID.into(),
        holder: holder.into(),
        epoch,
        not_before: now,
        expires: now + LEN,
        last_rev: None,
        skew_micros: SKEW,
        issuer: did_key(issuer),
    }
}

fn release(k: &Keys, signer: &dyn Signer, holder: &str, epoch: u64) -> Release {
    let _ = k;
    Release::sign(
        ReleaseBody {
            ty: RELEASE_TYPE.into(),
            did: DID.into(),
            holder: holder.into(),
            epoch,
            last_rev: None,
        },
        signer,
    )
    .unwrap()
}

#[test]
fn holder_may_sign_only_inside_window_minus_skew() {
    let k = keys();
    let mut issuer = state(&k);
    let lease = issuer.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    holder.accept(lease.clone(), &clock).unwrap();
    assert!(holder.may_sign("runtime-a", &clock, None));
    clock.advance(LEN - SKEW - 1);
    assert!(holder.may_sign("runtime-a", &clock, None));
    clock.advance(1);
    assert!(!holder.may_sign("runtime-a", &clock, None));
    // Before not_before.
    let early = FakeClock::new(T - 10);
    let mut h2 = state(&k);
    h2.accept(lease, &early).unwrap();
    assert!(!h2.may_sign("runtime-a", &early, None));
    early.advance(10);
    assert!(h2.may_sign("runtime-a", &early, None));
}

#[test]
fn other_holder_may_not_sign() {
    let k = keys();
    let mut issuer = state(&k);
    let lease = issuer.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    assert!(!holder.may_sign("runtime-a", &clock, None));
    holder.accept(lease, &clock).unwrap();
    assert!(!holder.may_sign("runtime-b", &clock, None));
    assert!(holder.may_sign("runtime-a", &clock, None));
}

#[test]
fn stale_or_replayed_lease_rejected() {
    let k = keys();
    let mut issuer = state(&k);
    let leases: Vec<Lease> = (0..5)
        .map(|i| issuer.issue("runtime-a", T + i, None, &k.la).unwrap())
        .collect();
    assert_eq!(leases[4].body.epoch, T + 4);
    let clock = FakeClock::new(T + 4);
    let mut holder = state(&k);
    holder.accept(leases[4].clone(), &clock).unwrap();
    assert_eq!(holder.highest_epoch(), T + 4);
    assert_eq!(
        holder.accept(leases[3].clone(), &clock),
        Err(LeaseError::StaleEpoch {
            got: T + 3,
            highest: T + 4
        })
    );
    assert_eq!(
        holder.accept(leases[4].clone(), &clock),
        Err(LeaseError::StaleEpoch {
            got: T + 4,
            highest: T + 4
        })
    );
    assert_eq!(holder.current(), Some(&leases[4].body));
    // A stale lease to another holder does not move the signing rights.
    let other = Lease::sign(body(&k, &k.la, "runtime-b", T + 2, T + 2), &k.la).unwrap();
    assert_eq!(
        holder.accept(other, &clock),
        Err(LeaseError::StaleEpoch {
            got: T + 2,
            highest: T + 4
        })
    );
    clock.advance(LEN - SKEW - 10);
    assert!(holder.may_sign("runtime-a", &clock, None));
    assert!(!holder.may_sign("runtime-b", &clock, None));
}

#[test]
fn lease_from_unknown_issuer_rejected() {
    let k = keys();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    let forged = Lease::sign(body(&k, &k.c, "runtime-a", 1, T), &k.c).unwrap();
    assert_eq!(
        holder.accept(forged.clone(), &clock),
        Err(LeaseError::NotLeaseKey)
    );
    assert_eq!(
        forged.verify(&did_key(&k.la), CAP, T),
        Err(LeaseError::NotLeaseKey)
    );
    assert!(!holder.may_sign("runtime-a", &clock, None));
    let mut issuer = state(&k);
    assert_eq!(
        issuer.issue("runtime-a", T, None, &k.c).err(),
        Some(LeaseError::NotLeaseKey)
    );
}

#[test]
fn non_primary_cannot_take_over() {
    let k = keys();
    let mut s = state(&k);
    let lease = s.issue("runtime-a", T, None, &k.la).unwrap();
    let after = lease.body.expires + SKEW;
    assert_eq!(
        s.takeover("device-b", after, None, &k.b).err(),
        Some(LeaseError::NotLeaseKey)
    );
    assert_eq!(s.highest_epoch(), T);
}

#[test]
fn primary_takeover_waits_for_expiry_plus_skew() {
    let k = keys();
    let mut s = state(&k);
    let lease = s.issue("runtime-a", T, None, &k.la).unwrap();
    let until = lease.body.expires + SKEW;
    assert_eq!(
        s.takeover("device-a", until - 1, None, &k.la).err(),
        Some(LeaseError::NotExpired { until })
    );
    let rev = Tid::from_parts(T + 5, 3);
    let mine = s.takeover("device-a", until, Some(rev), &k.la).unwrap();
    assert_eq!(mine.body.epoch, until);
    assert_eq!(mine.body.holder, "device-a");
    assert_eq!(mine.body.not_before, until);
    assert_eq!(mine.body.expires, until + LEN);
    assert_eq!(mine.body.last_rev, Some(rev));
    assert_eq!(mine.body.issuer, did_key(&k.la));
    assert_eq!(mine.body.did, DID);
    assert_eq!(mine.body.ty, LEASE_TYPE);
    mine.verify(&did_key(&k.la), CAP, until).unwrap();
    assert_eq!(s.current(), Some(&mine.body));
}

#[test]
fn defaults_match_spec() {
    assert_eq!(DEFAULT_LEASE_NO_RENEWER, 24 * 3600 * 1_000_000);
    assert_eq!(DEFAULT_LEASE_WITH_RENEWER, 15 * 60 * 1_000_000);
    assert_eq!(DEFAULT_SKEW_MARGIN, 30_000_000);
    let d = LeaseConfig::default();
    assert_eq!(d.length_micros, DEFAULT_LEASE_NO_RENEWER);
    assert_eq!(d.skew_margin_micros, DEFAULT_SKEW_MARGIN);
    let r = LeaseConfig::with_renewer();
    assert_eq!(r.length_micros, DEFAULT_LEASE_WITH_RENEWER);
    assert_eq!(r.skew_margin_micros, DEFAULT_SKEW_MARGIN);
}

#[test]
fn non_primary_cannot_issue() {
    let k = keys();
    let mut s = state(&k);
    assert_eq!(
        s.issue("runtime-a", T, None, &k.b).err(),
        Some(LeaseError::NotLeaseKey)
    );
    assert_eq!(s.highest_epoch(), 0);
    assert_eq!(s.current(), None);
}

#[test]
fn accept_rejects_lease_from_non_primary_rotation_key() {
    let k = keys();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    let lease = Lease::sign(body(&k, &k.b, "runtime-a", 1, T), &k.b).unwrap();
    assert_eq!(holder.accept(lease, &clock), Err(LeaseError::NotLeaseKey));
    assert_eq!(holder.highest_epoch(), 0);
}

#[test]
fn issue_to_new_holder_before_expiry_rejected() {
    let k = keys();
    let mut s = state(&k);
    let lease = s.issue("runtime-a", T, None, &k.la).unwrap();
    let until = lease.body.expires + SKEW;
    for now in [T + 1, lease.body.expires, until - 1] {
        assert_eq!(
            s.issue("runtime-b", now, None, &k.la).err(),
            Some(LeaseError::NotExpired { until })
        );
    }
    assert_eq!(s.highest_epoch(), T);
    assert_eq!(
        s.issue("runtime-b", until, None, &k.la).unwrap().body.epoch,
        until
    );
}

#[test]
fn release_allows_immediate_reissue() {
    let k = keys();
    let mut s = state(&k);
    s.issue("runtime-a", T, None, &k.la).unwrap();
    s.record_release(&release(&k, &k.repo, "runtime-a", T))
        .unwrap();
    let b = s.issue("runtime-b", T + 1, None, &k.la).unwrap();
    assert_eq!(b.body.epoch, T + 1);
    // The release covered the first epoch only: runtime-c must now wait for runtime-b.
    assert_eq!(
        s.issue("runtime-c", T + 2, None, &k.la).err(),
        Some(LeaseError::NotExpired {
            until: b.body.expires + SKEW
        })
    );
}

#[test]
fn forged_release_rejected() {
    let k = keys();
    let mut s = state(&k);
    let lease = s.issue("runtime-a", T, None, &k.la).unwrap();
    // Signed by a rotation key, not the repo key.
    assert_eq!(
        s.record_release(&release(&k, &k.a, "runtime-a", T)),
        Err(LeaseError::BadSignature)
    );
    // A tampered body.
    let mut r = release(&k, &k.repo, "runtime-a", T);
    r.body.epoch = T + 1;
    assert_eq!(s.record_release(&r), Err(LeaseError::BadSignature));
    // Wrong epoch, wrong holder, wrong DID, wrong type.
    assert_eq!(
        s.record_release(&release(&k, &k.repo, "runtime-a", T - 1)),
        Err(LeaseError::ReleaseMismatch)
    );
    assert_eq!(
        s.record_release(&release(&k, &k.repo, "runtime-b", T)),
        Err(LeaseError::ReleaseMismatch)
    );
    let other_did = Release::sign(
        ReleaseBody {
            ty: RELEASE_TYPE.into(),
            did: "did:plc:other".into(),
            holder: "runtime-a".into(),
            epoch: 1,
            last_rev: None,
        },
        &k.repo,
    )
    .unwrap();
    assert_eq!(s.record_release(&other_did), Err(LeaseError::WrongDid));
    let wrong_type = Release::sign(
        ReleaseBody {
            ty: LEASE_TYPE.into(),
            did: DID.into(),
            holder: "runtime-a".into(),
            epoch: 1,
            last_rev: None,
        },
        &k.repo,
    )
    .unwrap();
    assert_eq!(s.record_release(&wrong_type), Err(LeaseError::WrongType));
    // None of them freed the lease.
    assert_eq!(
        s.issue("runtime-b", T + 1, None, &k.la).err(),
        Some(LeaseError::NotExpired {
            until: lease.body.expires + SKEW
        })
    );
    // No lease at all: nothing to release.
    let mut fresh = state(&k);
    assert_eq!(
        fresh.record_release(&release(&k, &k.repo, "runtime-a", T)),
        Err(LeaseError::ReleaseMismatch)
    );
}

#[test]
fn renewal_of_current_holder_allowed() {
    let k = keys();
    let mut s = state(&k);
    s.issue("runtime-a", T, None, &k.la).unwrap();
    let renewed = s.issue("runtime-a", T + 1, None, &k.la).unwrap();
    assert_eq!(renewed.body.epoch, T + 1);
    assert_eq!(renewed.body.expires, T + 1 + LEN);
    // And the holder accepts the renewal.
    let clock = FakeClock::new(T + 1);
    let mut holder = state(&k);
    holder.accept(renewed, &clock).unwrap();
    assert!(holder.may_sign("runtime-a", &clock, None));
}

#[test]
fn recovered_state_waits_full_length() {
    let k = keys();
    let mut s = with_list(
        LeaseState::recovered(
            DID,
            rotation(&k),
            k.repo.public(),
            LeaseConfig::default(),
            T,
        ),
        &k,
    );
    let until = T + LEN + SKEW;
    assert_eq!(
        s.issue("device-a", until - 1, None, &k.la).err(),
        Some(LeaseError::NotExpired { until })
    );
    assert_eq!(
        s.issue("runtime-a", T, None, &k.la).err(),
        Some(LeaseError::NotExpired { until })
    );
    assert_eq!(
        s.issue("device-a", until, None, &k.la).unwrap().body.epoch,
        until
    );
}

/// D2: a restarted party enters the recovered window on its stored state and keeps
/// every bound: a lease issued with a longer length still binds another holder past
/// the (shorter) window, and the current holder too, while the window lasts.
#[test]
fn entering_recovery_keeps_the_stored_bounds() {
    let k = keys();
    let mut s = state(&k);
    assert_eq!(s.binds_until(), None);
    assert_eq!(s.recovered_until(), None);
    let l = s.issue("runtime-a", T, None, &k.la).unwrap();
    let bound = T + LEN + SKEW;
    assert_eq!(s.binds_until(), Some(bound));
    // Restarted with a renewer's config, a minute later.
    let mut s = reconfigure(&s, LeaseConfig::with_renewer());
    let now = T + 60_000_000;
    s.enter_recovery(now, 0);
    let window = now + DEFAULT_LEASE_WITH_RENEWER + SKEW;
    assert_eq!(s.recovered_until(), Some(window));
    // A caller's longer length lengthens it; a shorter one never shortens it.
    let mut longer = s.clone();
    longer.enter_recovery(now, HOUR);
    assert_eq!(longer.recovered_until(), Some(now + HOUR + SKEW));
    assert_eq!(s.current(), Some(&l.body));
    assert_eq!(s.highest_epoch(), l.body.epoch);
    assert_eq!(s.binds_until(), Some(bound));
    assert_eq!(
        s.issue("runtime-a", window - 1, None, &k.la).err(),
        Some(LeaseError::NotExpired { until: window })
    );
    assert_eq!(
        s.issue("runtime-b", window, None, &k.la).err(),
        Some(LeaseError::NotExpired { until: bound })
    );
    // A second entry never shrinks the window, and is counted where the window does
    // not show it (A4-R15).
    let entries = s.recoveries();
    s.enter_recovery(now - HOUR, DEFAULT_LEASE_WITH_RENEWER);
    assert_eq!(s.recovered_until(), Some(window));
    assert_eq!(s.recoveries(), entries + 1);
    assert!(s.issue("runtime-b", bound, None, &k.la).is_ok());
    assert_eq!(s.recovered_until(), None);
    // Released, the lease binds nothing.
    let mut r = state(&k);
    let l = r.issue("runtime-a", T, None, &k.la).unwrap();
    r.record_release(&release(&k, &k.repo, "runtime-a", l.body.epoch))
        .unwrap();
    assert_eq!(r.binds_until(), None);
}

#[test]
fn may_sign_false_below_last_rev() {
    let k = keys();
    let mut s = state(&k);
    let last = Tid::from_parts(T, 5);
    let lease = s.issue("runtime-a", T, Some(last), &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    holder.accept(lease, &clock).unwrap();
    let below = Tid::from_parts(T - 1, 5);
    let above = Tid::from_parts(T + 1, 0);
    assert!(!holder.may_sign("runtime-a", &clock, Some(&below)));
    assert!(!holder.may_sign("runtime-a", &clock, None));
    assert!(holder.may_sign("runtime-a", &clock, Some(&last)));
    assert!(holder.may_sign("runtime-a", &clock, Some(&above)));
}

#[test]
fn wall_clock_step_back_does_not_extend_signing() {
    let k = keys();
    let mut s = state(&k);
    let lease = s.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    holder.accept(lease, &clock).unwrap();
    clock.advance(LEN - SKEW - 1);
    assert!(holder.may_sign("runtime-a", &clock, None));
    clock.advance(1);
    clock.step_wall(-3_600_000_000);
    // The wall window says yes; the monotonic deadline says no.
    assert!(!holder.may_sign("runtime-a", &clock, None));
    // A wall clock that ran fast at accept time does not extend it either.
    let fast = FakeClock::new(T + 3_600_000_000);
    let mut s2 = state(&k);
    let lease = s2.issue("runtime-a", T, None, &k.la).unwrap();
    let mut h2 = state(&k);
    h2.accept(lease, &fast).unwrap();
    fast.step_wall(-3_600_000_000);
    fast.advance(LEN - SKEW - 3_600_000_000);
    assert!(!h2.may_sign("runtime-a", &fast, None));
}

#[test]
fn set_rotation_keys_promotes_new_primary() {
    let k = keys();
    let mut s = state(&k);
    s.issue("runtime-a", T, None, &k.la).unwrap();
    s.set_rotation_keys(vec![did_key(&k.b), did_key(&k.a)], T + 1);
    // The new primary waits out a full lease from its promotion (F-B2).
    let at = T + 1 + LEN + SKEW;
    // The old primary's lease key is forgotten with its primacy.
    assert_eq!(s.lease_key(), None);
    assert_eq!(
        s.issue("runtime-a", at, None, &k.la).err(),
        Some(LeaseError::NoDeviceList)
    );
    s.set_device_list(&list(&k.b, &k.lb, 2), T + 1).unwrap();
    assert_eq!(
        s.issue("runtime-a", at, None, &k.la).err(),
        Some(LeaseError::NotLeaseKey)
    );
    let l = s.issue("runtime-a", at, None, &k.lb).unwrap();
    assert_eq!(l.body.epoch, at);
    assert_eq!(l.body.issuer, did_key(&k.lb));
    let clock = FakeClock::new(at);
    let mut holder = state(&k);
    promote_b(&mut holder, &k, T + 1);
    holder.accept(l, &clock).unwrap();
    let old = Lease::sign(body(&k, &k.la, "runtime-a", at + 1, at), &k.la).unwrap();
    assert_eq!(holder.accept(old, &clock), Err(LeaseError::NotLeaseKey));
}

#[test]
fn lease_signature_and_domain_are_checked() {
    let k = keys();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    let mut tampered = Lease::sign(body(&k, &k.la, "runtime-a", 1, T), &k.la).unwrap();
    tampered.body.expires += 1;
    assert_eq!(
        holder.accept(tampered, &clock),
        Err(LeaseError::BadSignature)
    );
    let mut b = body(&k, &k.la, "runtime-a", 1, T);
    b.ty = RELEASE_TYPE.into();
    let wrong = Lease::sign(b, &k.la).unwrap();
    assert_eq!(holder.accept(wrong, &clock), Err(LeaseError::WrongType));
    let mut b = body(&k, &k.la, "runtime-a", 1, T);
    b.did = "did:plc:other".into();
    let other = Lease::sign(b, &k.la).unwrap();
    assert_eq!(holder.accept(other, &clock), Err(LeaseError::WrongDid));
    assert_eq!(
        Lease::sign(body(&k, &k.la, "runtime-a", 1, T), &k.b).err(),
        Some(LeaseError::IssuerMismatch)
    );
    assert_eq!(holder.highest_epoch(), 0);
    let ok = Lease::sign(body(&k, &k.la, "runtime-a", 1, T), &k.la).unwrap();
    holder.accept(ok, &clock).unwrap();
}

#[test]
fn state_roundtrips_through_serde_and_fails_closed() {
    let k = keys();
    let mut s = state(&k);
    let lease = s.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    holder.accept(lease.clone(), &clock).unwrap();
    let json = serde_json::to_string(&holder).unwrap();
    let back: LeaseState = serde_json::from_str(&json).unwrap();
    assert_eq!(back.current(), Some(&lease.body));
    assert_eq!(back.highest_epoch(), T);
    // The monotonic deadline does not survive a restart: signing waits for a new lease.
    assert!(!back.may_sign("runtime-a", &clock, None));
    let issuer: LeaseState = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
    let mut issuer = issuer;
    assert_eq!(
        issuer.issue("runtime-b", T + 1, None, &k.la).err(),
        Some(LeaseError::NotExpired {
            until: T + LEN + SKEW
        })
    );
    let _ = clock.now_micros();
}

#[test]
fn accepting_a_lease_for_a_new_holder_moves_signing_rights() {
    let k = keys();
    let mut issuer = state(&k);
    let a = issuer.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut view = state(&k);
    view.accept(a, &clock).unwrap();
    assert!(view.may_sign("runtime-a", &clock, None));
    issuer
        .record_release(&release(&k, &k.repo, "runtime-a", T))
        .unwrap();
    let b = issuer.issue("runtime-b", T + 1, None, &k.la).unwrap();
    clock.advance(1);
    view.accept(b, &clock).unwrap();
    assert!(!view.may_sign("runtime-a", &clock, None));
    assert!(view.may_sign("runtime-b", &clock, None));
}

#[test]
fn issuing_to_another_holder_clears_a_held_deadline() {
    // A primary that held the lease itself (after a takeover) and then grants it to the
    // runtime must stop signing at once.
    let k = keys();
    let clock = FakeClock::new(T);
    let mut s = state(&k);
    let mine = state(&k).issue("device-a", T, None, &k.la).unwrap();
    s.accept(mine, &clock).unwrap();
    assert!(s.may_sign("device-a", &clock, None));
    clock.advance(1);
    s.issue("device-a", T + 1, None, &k.la).unwrap();
    assert!(s.may_sign("device-a", &clock, None));
    s.record_release(&release(&k, &k.repo, "device-a", T + 1))
        .unwrap();
    s.issue("runtime-a", T + 2, None, &k.la).unwrap();
    assert!(!s.may_sign("device-a", &clock, None));
}

#[test]
fn wall_clock_step_forward_ends_signing() {
    // The monotonic deadline is still ahead; the wall window alone ends signing.
    let k = keys();
    let mut s = state(&k);
    let lease = s.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    holder.accept(lease, &clock).unwrap();
    clock.step_wall((LEN - SKEW - 1) as i64);
    assert!(holder.may_sign("runtime-a", &clock, None));
    clock.step_wall(1);
    assert!(!holder.may_sign("runtime-a", &clock, None));
}

#[test]
fn config_is_kept() {
    let k = keys();
    let cfg = LeaseConfig {
        length_micros: 1_000,
        skew_margin_micros: 7,
    };
    let s = LeaseState::genesis(DID, rotation(&k), k.repo.public(), cfg);
    assert_eq!(s.config(), &cfg);
    let s = LeaseState::recovered(
        DID,
        rotation(&k),
        k.repo.public(),
        LeaseConfig::with_renewer(),
        T,
    );
    assert_eq!(s.config(), &LeaseConfig::with_renewer());
}

#[test]
fn recovered_primary_outranks_persisted_holder_epoch() {
    let k = keys();
    // A holder accepted a lease and persisted its state.
    let old = state(&k).issue("runtime-a", T, None, &k.la).unwrap();
    let mut holder = state(&k);
    holder.accept(old, &FakeClock::new(T)).unwrap();
    let mut holder: LeaseState =
        serde_json::from_str(&serde_json::to_string(&holder).unwrap()).unwrap();
    assert_eq!(holder.highest_epoch(), T);
    // The primary lost its lease records; it recovers with highest = 0 at once,
    // waits out length + skew, and issues without ever seeing the old lease.
    let mut primary = with_list(
        LeaseState::recovered(
            DID,
            rotation(&k),
            k.repo.public(),
            LeaseConfig::default(),
            T,
        ),
        &k,
    );
    assert_eq!(primary.highest_epoch(), 0);
    let now = T + LEN + SKEW;
    let lease = primary.issue("runtime-a", now, None, &k.la).unwrap();
    assert_eq!(lease.body.epoch, now);
    let clock = FakeClock::new(now);
    holder.accept(lease, &clock).unwrap();
    assert_eq!(holder.highest_epoch(), now);
    assert!(holder.may_sign("runtime-a", &clock, None));
}

#[test]
fn epochs_strictly_increase_within_a_microsecond_and_across_clock_steps_back() {
    let k = keys();
    let mut s = state(&k);
    let a = s.issue("runtime-a", T, None, &k.la).unwrap();
    let b = s.issue("runtime-a", T, None, &k.la).unwrap();
    let c = s.issue("runtime-a", T, None, &k.la).unwrap();
    assert_eq!(
        [a.body.epoch, b.body.epoch, c.body.epoch],
        [T, T + 1, T + 2]
    );
    // The wall clock is behind the epoch counter (but not behind the current lease's
    // start): the epoch still rises.
    let d = s.issue("runtime-a", T + 1, None, &k.la).unwrap();
    assert_eq!(d.body.epoch, T + 3);
    // A step back behind the current lease's start is refused outright (F-S1), and
    // changes nothing.
    assert_eq!(
        s.issue("runtime-a", T - 3_600_000_000, None, &k.la).err(),
        Some(LeaseError::ClockBehind { not_before: T + 1 })
    );
    assert_eq!(s.highest_epoch(), T + 3);
    // Once the clock passes the counter again, time leads.
    let e = s.issue("runtime-a", T + 10, None, &k.la).unwrap();
    assert_eq!(e.body.epoch, T + 10);
    // A holder accepts each in turn; each outranks the last.
    let clock = FakeClock::new(T + 1);
    let mut holder = state(&k);
    for l in [a, b, c, d, e] {
        holder.accept(l, &clock).unwrap();
    }
    assert_eq!(holder.highest_epoch(), T + 10);
}

// ---- Final-review amendments ----

/// F-B1 (probe): a holder that recorded its own release can no longer sign.
#[test]
fn holder_that_recorded_a_release_stops_signing() {
    let k = keys();
    let mut issuer = state(&k);
    let lease = issuer.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    holder.accept(lease, &clock).unwrap();
    let rel = release(&k, &k.repo, "runtime-a", T);
    holder.record_release(&rel).unwrap();
    issuer.record_release(&rel).unwrap();
    let l2 = issuer.issue("runtime-b", T + 1, None, &k.la).unwrap();
    assert_eq!(l2.body.holder, "runtime-b");
    assert!(!holder.may_sign("runtime-a", &clock, None));
}

/// F-B1: `release` signs the release and stops signing in one step.
#[test]
fn release_signs_and_stops_signing() {
    let k = keys();
    let mut issuer = state(&k);
    let lease = issuer.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    holder.accept(lease, &clock).unwrap();
    // Only the current holder can release, and only with the repo key.
    assert_eq!(
        holder.release("runtime-b", None, &k.repo).err(),
        Some(LeaseError::ReleaseMismatch)
    );
    assert_eq!(
        holder.release("runtime-a", None, &k.la).err(),
        Some(LeaseError::BadSignature)
    );
    assert!(holder.may_sign("runtime-a", &clock, None));
    let rel = holder.release("runtime-a", None, &k.repo).unwrap();
    assert_eq!(rel.body, release(&k, &k.repo, "runtime-a", T).body);
    assert!(!holder.may_sign("runtime-a", &clock, None));
    // The issuer takes the same release and hands over at once.
    issuer.record_release(&rel).unwrap();
    let l2 = issuer.issue("runtime-b", T + 1, None, &k.la).unwrap();
    // A fresh lease to the same party restores signing.
    clock.advance(1);
    let mut again = state(&k);
    again.accept(l2, &clock).unwrap();
    assert!(again.may_sign("runtime-b", &clock, None));
    // Nothing to release.
    assert_eq!(
        state(&k).release("runtime-a", None, &k.repo).err(),
        Some(LeaseError::ReleaseMismatch)
    );
}

/// F-B2 (probe): a device promoted to primary waits `length + skew` from promotion.
#[test]
fn promoted_primary_waits_full_length() {
    let k = keys();
    let mut old_primary = state(&k);
    let l = old_primary.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut runtime = state(&k);
    runtime.accept(l, &clock).unwrap();
    // Device b, whose state never saw that lease, is promoted by a PLC reorder.
    let mut dev_b = state(&k);
    promote_b(&mut dev_b, &k, T);
    let until = T + LEN + SKEW;
    assert_eq!(
        dev_b.takeover("device-b", T + HOUR, None, &k.lb).err(),
        Some(LeaseError::NotExpired { until })
    );
    assert_eq!(
        dev_b.takeover("device-b", until - 1, None, &k.lb).err(),
        Some(LeaseError::NotExpired { until })
    );
    clock.advance(HOUR);
    assert!(runtime.may_sign("runtime-a", &clock, None));
    let mine = dev_b.takeover("device-b", until, None, &k.lb).unwrap();
    assert_eq!(mine.body.issuer, did_key(&k.lb));
    // A key change that keeps the primary does not start a wait.
    let mut s = state(&k);
    s.set_rotation_keys(vec![did_key(&k.a), did_key(&k.c)], T);
    assert!(s.issue("runtime-a", T, None, &k.la).is_ok());
    // Nor does it shorten one already running.
    let mut s = with_list(
        LeaseState::recovered(
            DID,
            rotation(&k),
            k.repo.public(),
            LeaseConfig::default(),
            T,
        ),
        &k,
    );
    promote_b(&mut s, &k, T - HOUR);
    assert_eq!(
        s.issue("runtime-a", until - 1, None, &k.lb).err(),
        Some(LeaseError::NotExpired { until })
    );
}

/// F-B3 (probe): a recovered primary shown an old lease keeps waiting; a seen lease can
/// only extend the window, and renewals of the seen holder wait too.
#[test]
fn recovered_wait_only_grows_when_a_lease_is_seen() {
    let k = keys();
    let mut before = state(&k);
    let old = before.issue("runtime-x", T, None, &k.la).unwrap();
    let t_new = T + LEN + SKEW;
    let new = before.issue("runtime-y", t_new, None, &k.la).unwrap();
    let clock_y = FakeClock::new(t_new);
    let mut y = state(&k);
    y.accept(new.clone(), &clock_y).unwrap();
    let rec_at = t_new + HOUR;
    let window = rec_at + LEN + SKEW;
    let mut primary = with_list(
        LeaseState::recovered(
            DID,
            rotation(&k),
            k.repo.public(),
            LeaseConfig::default(),
            rec_at,
        ),
        &k,
    );
    // The old lease is accepted (its epoch is above 0) but does not end the wait.
    primary
        .accept(old.clone(), &FakeClock::new(rec_at))
        .unwrap();
    assert_eq!(
        primary.takeover("device-a", rec_at, None, &k.la).err(),
        Some(LeaseError::NotExpired { until: window })
    );
    clock_y.advance(HOUR);
    assert!(y.may_sign("runtime-y", &clock_y, None));
    // Renewing the seen holder waits as well: it may be a replay.
    assert_eq!(
        primary.issue("runtime-x", rec_at + 1, None, &k.la).err(),
        Some(LeaseError::NotExpired { until: window })
    );
    // A seen lease that outlives the window extends it.
    let mut p2 = with_list(
        LeaseState::recovered(
            DID,
            rotation(&k),
            k.repo.public(),
            LeaseConfig::default(),
            t_new - HOUR,
        ),
        &k,
    );
    p2.accept(new.clone(), &FakeClock::new(t_new)).unwrap();
    let extended = new.body.expires + SKEW;
    assert!(extended > t_new - HOUR + LEN + SKEW);
    assert_eq!(
        p2.issue("runtime-y", extended - 1, None, &k.la).err(),
        Some(LeaseError::NotExpired { until: extended })
    );
    assert!(p2.issue("device-a", extended, None, &k.la).is_ok());
    // And one inside the window leaves it as it was.
    let mut p3 = with_list(
        LeaseState::recovered(
            DID,
            rotation(&k),
            k.repo.public(),
            LeaseConfig::default(),
            rec_at,
        ),
        &k,
    );
    p3.accept(old, &FakeClock::new(rec_at)).unwrap();
    assert!(p3.issue("device-a", window, None, &k.la).is_ok());
}

/// F-S1 (probe): a renewal issued while the issuer's clock is behind is refused, so the
/// hand-over wait never drops below a lease the holder may still have.
#[test]
fn issuer_clock_step_back_cannot_shorten_the_handover_wait() {
    let k = keys();
    let mut issuer = state(&k);
    let l1 = issuer.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut runtime = state(&k);
    runtime.accept(l1, &clock).unwrap();
    assert_eq!(
        issuer.issue("runtime-a", T - 2 * HOUR, None, &k.la).err(),
        Some(LeaseError::ClockBehind { not_before: T })
    );
    let takeover_at = T - 2 * HOUR + LEN + SKEW;
    assert_eq!(
        issuer.takeover("device-a", takeover_at, None, &k.la).err(),
        Some(LeaseError::NotExpired {
            until: T + LEN + SKEW
        })
    );
    clock.advance(takeover_at - T);
    assert!(runtime.may_sign("runtime-a", &clock, None));
}

/// F-S1: the hand-over waits on the longest expiry issued since the last hand-over,
/// even when a later renewal (under a shorter configured length) expires sooner.
#[test]
fn handover_waits_on_the_longest_expiry_since_the_last_handover() {
    let k = keys();
    // A lease from the primary under the 24 h length...
    let long = state(&k).issue("runtime-a", T, None, &k.la).unwrap();
    // ...seen by the primary's state, since configured with a renewer (15 min). A
    // party refuses a lease longer than its own cap, so it saw the lease before the
    // config changed.
    let mut s = state(&k);
    s.accept(long, &FakeClock::new(T)).unwrap();
    let mut s = reconfigure(&s, LeaseConfig::with_renewer());
    let short = s.issue("runtime-a", T + 1, None, &k.la).unwrap();
    assert_eq!(short.body.expires, T + 1 + DEFAULT_LEASE_WITH_RENEWER);
    let until = T + LEN + SKEW;
    assert_eq!(
        s.issue("runtime-b", short.body.expires + SKEW, None, &k.la)
            .err(),
        Some(LeaseError::NotExpired { until })
    );
    let b = s.issue("runtime-b", until, None, &k.la).unwrap();
    // After the hand-over only runtime-b's lease counts.
    assert_eq!(
        s.issue("runtime-c", b.body.expires + SKEW - 1, None, &k.la)
            .err(),
        Some(LeaseError::NotExpired {
            until: b.body.expires + SKEW
        })
    );
    assert!(s
        .issue("runtime-c", b.body.expires + SKEW, None, &k.la)
        .is_ok());
}

/// F-S5: fast failover. After the repo key is rotated, the old holder's commits no
/// longer verify, so the primary may lease a new holder at once, recovered or not.
#[test]
fn rotating_the_repo_key_allows_an_immediate_handover() {
    let k = keys();
    let new_repo = SigningKey::from_bytes(KeyAlg::K256, &[5u8; 32]).unwrap();
    let mut issuer = state(&k);
    let lease = issuer.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut old_holder = state(&k);
    old_holder.accept(lease, &clock).unwrap();
    assert_eq!(
        issuer.issue("runtime-b", T + 1, None, &k.la).err(),
        Some(LeaseError::NotExpired {
            until: T + LEN + SKEW
        })
    );
    issuer.rotate_repo_key(new_repo.public(), T + 1);
    let b = issuer.issue("runtime-b", T + 1, None, &k.la).unwrap();
    assert_eq!(b.body.holder, "runtime-b");
    // Releases now verify with the new key only.
    assert_eq!(
        issuer.record_release(&release(&k, &k.repo, "runtime-b", b.body.epoch)),
        Err(LeaseError::BadSignature)
    );
    issuer
        .record_release(&release(&k, &new_repo, "runtime-b", b.body.epoch))
        .unwrap();
    // The old holder, told of the rotation, stops signing.
    assert!(old_holder.may_sign("runtime-a", &clock, None));
    old_holder.rotate_repo_key(new_repo.public(), T + 1);
    assert!(!old_holder.may_sign("runtime-a", &clock, None));
    // The issuer cannot issue at a time before the rotation it recorded.
    let mut s = state(&k);
    s.rotate_repo_key(new_repo.public(), T + 5);
    assert_eq!(
        s.issue("runtime-a", T + 4, None, &k.la).err(),
        Some(LeaseError::ClockBehind { not_before: T + 5 })
    );
    assert!(s.issue("runtime-a", T + 5, None, &k.la).is_ok());
    // It overrides a recovered window too.
    let mut r = with_list(
        LeaseState::recovered(
            DID,
            rotation(&k),
            k.repo.public(),
            LeaseConfig::default(),
            T,
        ),
        &k,
    );
    r.rotate_repo_key(new_repo.public(), T + 1);
    assert!(r.issue("runtime-b", T + 1, None, &k.la).is_ok());
}

/// F-S1: a hand-over learned by accepting a lease to a new holder resets the wait to
/// that lease, even when the previous holder's (released) lease would have run longer.
#[test]
fn accepted_handover_resets_the_longest_expiry() {
    let k = keys();
    // The primary, on a short (renewer) config, leases A, takes A's release, leases B.
    // (A's 24 h lease was seen before the config changed: the cap refuses it after.)
    let mut primary = state(&k);
    let a = state(&k).issue("runtime-a", T, None, &k.la).unwrap(); // 24 h, issued earlier
    primary.accept(a.clone(), &FakeClock::new(T)).unwrap();
    let mut primary = reconfigure(&primary, LeaseConfig::with_renewer());
    primary
        .record_release(&release(&k, &k.repo, "runtime-a", T))
        .unwrap();
    let b = primary.issue("runtime-b", T + 1, None, &k.la).unwrap();
    assert!(b.body.expires < a.body.expires);
    // Another copy of the primary's state saw A's lease, then B's, but not the release.
    let mut view = state(&k);
    view.accept(a, &FakeClock::new(T)).unwrap();
    let mut view = reconfigure(&view, LeaseConfig::with_renewer());

    view.accept(b.clone(), &FakeClock::new(T + 1)).unwrap();
    let until = b.body.expires + SKEW;
    assert_eq!(
        view.issue("runtime-c", until - 1, None, &k.la).err(),
        Some(LeaseError::NotExpired { until })
    );
    assert!(view.issue("runtime-c", until, None, &k.la).is_ok());
}

// ---- Plan 2 amendments ----

fn release_at(k: &Keys, holder: &str, epoch: u64, last_rev: Option<Tid>) -> Release {
    Release::sign(
        ReleaseBody {
            ty: RELEASE_TYPE.into(),
            did: DID.into(),
            holder: holder.into(),
            epoch,
            last_rev,
        },
        &k.repo,
    )
    .unwrap()
}

/// C1: a release binds the holder's final head, and the issuer hands over only to a
/// party whose head has reached it.
#[test]
fn release_binds_last_rev_and_handover_waits_for_it() {
    let k = keys();
    let mut issuer = state(&k);
    let lease = issuer.issue("runtime-a", T, None, &k.la).unwrap();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    holder.accept(lease, &clock).unwrap();
    let head = Tid::from_parts(T + 50, 7);
    let rel = holder.release("runtime-a", Some(head), &k.repo).unwrap();
    assert_eq!(rel.body.last_rev, Some(head));
    assert_eq!(rel.body, release_at(&k, "runtime-a", T, Some(head)).body);
    issuer.record_release(&rel).unwrap();
    // A head behind the release, or none at all, is refused, and nothing is recorded.
    let behind = Tid::from_parts(T + 49, 7);
    assert_eq!(
        issuer.issue("runtime-b", T + 1, Some(behind), &k.la).err(),
        Some(LeaseError::BehindRelease { last_rev: head })
    );
    assert_eq!(
        issuer.issue("runtime-b", T + 1, None, &k.la).err(),
        Some(LeaseError::BehindRelease { last_rev: head })
    );
    assert_eq!(
        issuer
            .takeover("device-a", T + 1, Some(behind), &k.la)
            .err(),
        Some(LeaseError::BehindRelease { last_rev: head })
    );
    assert_eq!(issuer.highest_epoch(), T);
    // At the release's head, the hand-over happens at once.
    let b = issuer.issue("runtime-b", T + 1, Some(head), &k.la).unwrap();
    assert_eq!(b.body.last_rev, Some(head));
    // The bound belonged to that release: after the hand-over it no longer applies.
    let rel_b = release_at(&k, "runtime-b", b.body.epoch, None);
    issuer.record_release(&rel_b).unwrap();
    issuer.issue("runtime-c", T + 2, None, &k.la).unwrap();
}

/// C1: a head past the release's is fine; renewing the releasing holder is bound too.
#[test]
fn release_last_rev_bound_is_inclusive_and_covers_renewal() {
    let k = keys();
    let mut issuer = state(&k);
    issuer.issue("runtime-a", T, None, &k.la).unwrap();
    let head = Tid::from_parts(T + 50, 7);
    issuer
        .record_release(&release_at(&k, "runtime-a", T, Some(head)))
        .unwrap();
    assert_eq!(
        issuer.issue("runtime-a", T + 1, None, &k.la).err(),
        Some(LeaseError::BehindRelease { last_rev: head })
    );
    let ahead = Tid::from_parts(T + 51, 0);
    issuer
        .issue("runtime-a", T + 1, Some(ahead), &k.la)
        .unwrap();
}

/// C1: rotating the repo key ends the old holder's claim, its release bound included:
/// commits signed with the old key no longer verify.
#[test]
fn rotating_the_repo_key_lifts_the_release_bound() {
    let k = keys();
    let mut issuer = state(&k);
    issuer.issue("runtime-a", T, None, &k.la).unwrap();
    let head = Tid::from_parts(T + 50, 7);
    issuer
        .record_release(&release_at(&k, "runtime-a", T, Some(head)))
        .unwrap();
    let new_repo = SigningKey::from_bytes(KeyAlg::K256, &[9u8; 32]).unwrap();
    issuer.rotate_repo_key(new_repo.public(), T + 1);
    issuer.issue("runtime-b", T + 1, None, &k.la).unwrap();
}

/// C1: the bound survives a round trip of the issuer's state.
#[test]
fn release_bound_survives_serde() {
    let k = keys();
    let mut issuer = state(&k);
    issuer.issue("runtime-a", T, None, &k.la).unwrap();
    let head = Tid::from_parts(T + 50, 7);
    issuer
        .record_release(&release_at(&k, "runtime-a", T, Some(head)))
        .unwrap();
    let mut back: LeaseState =
        serde_json::from_str(&serde_json::to_string(&issuer).unwrap()).unwrap();
    assert_eq!(
        back.issue("runtime-b", T + 1, None, &k.la).err(),
        Some(LeaseError::BehindRelease { last_rev: head })
    );
}

/// C2: a time-derived epoch cannot be in the future; a far-future one would make every
/// later lease stale.
#[test]
fn future_epoch_rejected() {
    let k = keys();
    let clock = FakeClock::new(T);
    let limit = T + MAX_FUTURE_SKEW;
    let at = |epoch| Lease::sign(body(&k, &k.la, "runtime-a", epoch, T), &k.la).unwrap();
    let mut holder = state(&k);
    assert_eq!(
        holder.accept(at(limit + 1), &clock),
        Err(LeaseError::FutureEpoch {
            epoch: limit + 1,
            limit
        })
    );
    assert_eq!(
        at(u64::MAX).verify(&did_key(&k.la), CAP, T),
        Err(LeaseError::FutureEpoch {
            epoch: u64::MAX,
            limit
        })
    );
    assert_eq!(holder.highest_epoch(), 0);
    at(limit).verify(&did_key(&k.la), CAP, T).unwrap();
    holder.accept(at(limit), &clock).unwrap();
    assert_eq!(holder.highest_epoch(), limit);
}

fn state_with_skew(k: &Keys, skew: u64) -> LeaseState {
    let cfg = LeaseConfig {
        skew_margin_micros: skew,
        ..LeaseConfig::default()
    };
    with_list(
        LeaseState::genesis(DID, rotation(k), k.repo.public(), cfg),
        k,
    )
}

/// The lease carries the issuer's skew margin, signed (decided 2026-12-18).
#[test]
fn lease_carries_the_issuers_skew() {
    let k = keys();
    let lease = state_with_skew(&k, 2 * SKEW)
        .issue("runtime-a", T, None, &k.la)
        .unwrap();
    assert_eq!(lease.body.skew_micros, 2 * SKEW);
    lease.verify(&did_key(&k.la), CAP, T).unwrap();
    let mut tampered = lease.clone();
    tampered.body.skew_micros = 0;
    assert_eq!(
        tampered.verify(&did_key(&k.la), CAP, T),
        Err(LeaseError::BadSignature)
    );
    let mut holder = state(&k);
    assert_eq!(
        holder.accept(tampered, &FakeClock::new(T)),
        Err(LeaseError::BadSignature)
    );
}

/// A lease skew above the holder's config: the holder stops at `expires − lease skew`.
#[test]
fn larger_lease_skew_stops_signing_earlier() {
    let k = keys();
    let big = 3 * SKEW;
    let lease = state_with_skew(&k, big)
        .issue("runtime-a", T, None, &k.la)
        .unwrap();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    holder.accept(lease, &clock).unwrap();
    assert_eq!(holder.signing_skew(), Some(big));
    clock.advance(LEN - big - 1);
    assert!(holder.may_sign("runtime-a", &clock, None));
    clock.advance(1);
    assert!(!holder.may_sign("runtime-a", &clock, None));
    // The monotonic deadline too.
    clock.step_wall(-(HOUR as i64));
    assert!(!holder.may_sign("runtime-a", &clock, None));
}

/// A config skew above the lease's still wins, on the wall clock and the monotonic one.
#[test]
fn larger_config_skew_still_wins() {
    let k = keys();
    let small = SKEW / 3;
    let lease = state_with_skew(&k, small)
        .issue("runtime-a", T, None, &k.la)
        .unwrap();
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    holder.accept(lease.clone(), &clock).unwrap();
    assert_eq!(holder.signing_skew(), Some(SKEW));
    clock.advance(LEN - SKEW - 1);
    assert!(holder.may_sign("runtime-a", &clock, None));
    clock.advance(1);
    assert!(!holder.may_sign("runtime-a", &clock, None));
    // The monotonic deadline uses the same margin: a wall clock stepped back does not
    // extend it.
    let clock = FakeClock::new(T);
    let mut holder = state(&k);
    holder.accept(lease, &clock).unwrap();
    clock.advance(LEN - SKEW);
    clock.step_wall(-(HOUR as i64));
    assert!(!holder.may_sign("runtime-a", &clock, None));
}

/// The issuer's hand-over wait is `expires + skew`, with the larger of the recorded
/// lease's skew and its own config.
#[test]
fn takeover_waits_out_the_lease_skew() {
    let k = keys();
    let big = 4 * SKEW;
    let lease = state_with_skew(&k, big)
        .issue("runtime-a", T, None, &k.la)
        .unwrap();
    // The device that records it has the default (smaller) config skew.
    let mut device = state(&k);
    device.accept(lease.clone(), &FakeClock::new(T)).unwrap();
    let until = lease.body.expires + big;
    assert_eq!(
        device.takeover("device-a", until - 1, None, &k.la).err(),
        Some(LeaseError::NotExpired { until })
    );
    device.takeover("device-a", until, None, &k.la).unwrap();
    // A config above the lease's skew still wins.
    let lease = state_with_skew(&k, SKEW / 3)
        .issue("runtime-a", T, None, &k.la)
        .unwrap();
    let mut device = state(&k);
    device.accept(lease.clone(), &FakeClock::new(T)).unwrap();
    let until = lease.body.expires + SKEW;
    assert_eq!(
        device.takeover("device-a", until - 1, None, &k.la).err(),
        Some(LeaseError::NotExpired { until })
    );
}

// ---- Plan 3: the lease key (decided 2026-12-21) ----

/// The rotation key signs device lists and PLC operations, never leases.
#[test]
fn lease_signed_by_rotation_key_rejected() {
    let k = keys();
    let clock = FakeClock::new(T);
    let by_rotation = Lease::sign(body(&k, &k.a, "runtime-a", T, T), &k.a).unwrap();
    let mut holder = state(&k);
    assert_eq!(
        holder.accept(by_rotation.clone(), &clock),
        Err(LeaseError::NotLeaseKey)
    );
    assert_eq!(
        by_rotation.verify(&did_key(&k.la), CAP, T),
        Err(LeaseError::NotLeaseKey)
    );
    assert_eq!(holder.highest_epoch(), 0);
    let mut issuer = state(&k);
    assert_eq!(
        issuer.issue("runtime-a", T, None, &k.a).err(),
        Some(LeaseError::NotLeaseKey)
    );
    assert_eq!(issuer.current(), None);
    // A lease key with no list in force issues nothing.
    let mut bare = LeaseState::genesis(DID, rotation(&k), k.repo.public(), LeaseConfig::default());
    assert_eq!(
        bare.issue("runtime-a", T, None, &k.la).err(),
        Some(LeaseError::NoDeviceList)
    );
    let ok = state(&k).issue("runtime-a", T, None, &k.la).unwrap();
    assert_eq!(bare.accept(ok, &clock), Err(LeaseError::NoDeviceList));
}

/// A lease signed by a lease key that a newer list replaced is refused.
#[test]
fn lease_from_superseded_list_rejected() {
    let k = keys();
    let clock = FakeClock::new(T);
    let old = state(&k).issue("runtime-a", T, None, &k.la).unwrap();
    let new_key = SigningKey::from_bytes(KeyAlg::P256, &[9u8; 32]).unwrap();
    let mut holder = state(&k);
    holder.set_device_list(&list(&k.a, &new_key, 2), T).unwrap();
    assert_eq!(holder.lease_key(), Some(did_key(&new_key).as_str()));
    assert_eq!(holder.accept(old, &clock), Err(LeaseError::NotLeaseKey));
    let mut issuer = state(&k);
    issuer.set_device_list(&list(&k.a, &new_key, 2), T).unwrap();
    assert_eq!(
        issuer.issue("runtime-a", T, None, &k.la).err(),
        Some(LeaseError::NotLeaseKey)
    );
    let fresh = issuer.issue("runtime-a", T, None, &new_key).unwrap();
    holder.accept(fresh, &clock).unwrap();
    assert!(holder.may_sign("runtime-a", &clock, None));
}

/// Only the primary's rotation key signs a list a party adopts.
#[test]
fn list_from_non_primary_rejected() {
    let k = keys();
    let mut s = state(&k);
    assert_eq!(
        s.set_device_list(&list(&k.b, &k.lb, 2), T),
        Err(LeaseError::NotPrimary)
    );
    assert_eq!(
        s.set_device_list(&list(&k.c, &k.lb, 2), T),
        Err(LeaseError::UnknownIssuer)
    );
    assert_eq!(
        s.set_device_list(&list(&k.la, &k.lb, 2), T),
        Err(LeaseError::UnknownIssuer)
    );
    assert_eq!(s.lease_key(), Some(did_key(&k.la).as_str()));
    assert_eq!(s.list_version(), 1);
    // A list for another DID, or tampered with, is refused too.
    let mut other = list(&k.a, &k.lb, 2);
    other.body.did = "did:plc:other".into();
    let other = DeviceList::sign(other.body, &k.a).unwrap();
    assert_eq!(s.set_device_list(&other, T), Err(LeaseError::WrongDid));
    let mut tampered = list(&k.a, &k.lb, 2);
    tampered.body.lease_key = did_key(&k.c);
    assert_eq!(
        s.set_device_list(&tampered, T),
        Err(LeaseError::BadSignature)
    );
    // And one whose version is beyond the future bound.
    let ahead = list(&k.a, &k.lb, T + MAX_FUTURE_SKEW + 1);
    assert!(matches!(
        s.set_device_list(&ahead, T),
        Err(LeaseError::FutureEpoch { .. })
    ));
    assert_eq!(s.lease_key(), Some(did_key(&k.la).as_str()));
}

/// Decision 5 (2026-12-28): a runtime started with a minimum list version refuses a
/// list at or below the floor below it, and a lower floor later never lowers it.
#[test]
fn a_raised_list_floor_refuses_lists_at_or_below_it() {
    let k = keys();
    let mut s = state(&k);
    s.raise_list_floor(4);
    assert_eq!(s.list_version(), 4);
    assert_eq!(
        s.set_device_list(&list(&k.a, &k.la, 4), T),
        Err(LeaseError::StaleDeviceList { got: 4, highest: 4 })
    );
    s.set_device_list(&list(&k.a, &k.la, 5), T).unwrap();
    s.raise_list_floor(2);
    assert_eq!(s.list_version(), 5);
}

/// Versions only go up, across primary changes too.
#[test]
fn older_list_version_rejected() {
    let k = keys();
    let mut s = state(&k);
    s.set_device_list(&list(&k.a, &k.la, 5), T).unwrap();
    for v in [1, 4, 5] {
        assert_eq!(
            s.set_device_list(&list(&k.a, &k.lb, v), T),
            Err(LeaseError::StaleDeviceList { got: v, highest: 5 })
        );
    }
    // The primary changes to b and back to a: a's old list (version 3, naming a lease
    // key a has since replaced) stays refused.
    s.set_rotation_keys(vec![did_key(&k.b), did_key(&k.a)], T);
    s.set_device_list(&list(&k.b, &k.lb, 6), T).unwrap();
    s.set_rotation_keys(rotation(&k), T);
    assert_eq!(s.lease_key(), None);
    assert_eq!(
        s.set_device_list(&list(&k.a, &k.c, 3), T),
        Err(LeaseError::StaleDeviceList { got: 3, highest: 6 })
    );
    s.set_device_list(&list(&k.a, &k.la, 7), T).unwrap();
    assert_eq!(s.list_version(), 7);
    // The version survives serde.
    let back: LeaseState = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
    assert_eq!(back.list_version(), 7);
    assert_eq!(back.lease_key(), Some(did_key(&k.la).as_str()));
}

/// Runtimes hold the repo key, so it can never be the lease key; nor can a K-256 key.
#[test]
fn list_with_repo_key_as_lease_key_rejected() {
    let k = keys();
    let mut s = state(&k);
    assert_eq!(
        s.set_device_list(&list(&k.a, &k.repo, 2), T),
        Err(LeaseError::BadLeaseKey)
    );
    let k256 = SigningKey::from_bytes(KeyAlg::K256, &[9u8; 32]).unwrap();
    assert_eq!(
        s.set_device_list(&list(&k.a, &k256, 2), T),
        Err(LeaseError::BadLeaseKey)
    );
    // A P-256 repo key is refused as the lease key too.
    let p256_repo = SigningKey::from_bytes(KeyAlg::P256, &[9u8; 32]).unwrap();
    let mut p = with_list(
        LeaseState::genesis(
            DID,
            rotation(&k),
            p256_repo.public(),
            LeaseConfig::default(),
        ),
        &k,
    );
    assert_eq!(
        p.set_device_list(&list(&k.a, &p256_repo, 2), T),
        Err(LeaseError::BadLeaseKey)
    );
    let mut garbage = list(&k.a, &k.la, 2).body;
    garbage.lease_key = "did:key:zNotAKey".into();
    let garbage = DeviceList::sign(garbage, &k.a).unwrap();
    assert_eq!(s.set_device_list(&garbage, T), Err(LeaseError::BadLeaseKey));
    assert_eq!(s.lease_key(), Some(did_key(&k.la).as_str()));
    assert_eq!(s.list_version(), 1);
}

/// A PLC change of primary forgets the lease key; other changes keep it.
#[test]
fn primary_change_clears_lease_key() {
    let k = keys();
    let mut s = state(&k);
    s.set_rotation_keys(vec![did_key(&k.a), did_key(&k.c)], T);
    assert_eq!(s.lease_key(), Some(did_key(&k.la).as_str()));
    s.set_rotation_keys(vec![did_key(&k.b), did_key(&k.a)], T);
    assert_eq!(s.lease_key(), None);
    assert_eq!(s.list_version(), 1);
    let clock = FakeClock::new(T);
    let l = state(&k).issue("runtime-a", T, None, &k.la).unwrap();
    assert_eq!(s.accept(l, &clock), Err(LeaseError::NoDeviceList));
}

/// A new lease key ends the lease in force at its holder at once: it stops signing.
/// The lease stays recorded (the issuer's bound), and cannot be taken again.
#[test]
fn new_lease_key_ends_current_lease_holder_side() {
    let k = keys();
    let clock = FakeClock::new(T);
    let lease = state(&k).issue("runtime-a", T, None, &k.la).unwrap();
    let mut holder = state(&k);
    holder.accept(lease.clone(), &clock).unwrap();
    assert!(holder.may_sign("runtime-a", &clock, None));
    // A newer list with the same lease key changes nothing.
    holder.set_device_list(&list(&k.a, &k.la, 2), T).unwrap();
    assert!(holder.may_sign("runtime-a", &clock, None));
    assert_eq!(holder.current(), Some(&lease.body));
    let new_key = SigningKey::from_bytes(KeyAlg::P256, &[9u8; 32]).unwrap();
    holder.set_device_list(&list(&k.a, &new_key, 3), T).unwrap();
    assert!(!holder.may_sign("runtime-a", &clock, None));
    assert_eq!(holder.current(), Some(&lease.body), "kept as the bound");
    assert!(!holder.released());
    // Epochs carry on: the ended lease cannot be replayed.
    assert_eq!(holder.highest_epoch(), T);
    assert!(matches!(
        holder.accept(lease, &clock),
        Err(LeaseError::NotLeaseKey)
    ));
    // A lease under the new key, to the same holder, signs again.
    let mut issuer = state(&k);
    issuer.issue("runtime-a", T, None, &k.la).unwrap();
    issuer.set_device_list(&list(&k.a, &new_key, 3), T).unwrap();
    let renewed = issuer.issue("runtime-a", T + 1, None, &new_key).unwrap();
    clock.advance(1);
    holder.accept(renewed, &clock).unwrap();
    assert!(holder.may_sign("runtime-a", &clock, None));
}

/// At the issuer, a lease-key change waits the old lease out (decided 2026-12-25): a
/// partitioned holder never sees the new list and may sign until its expiry less skew,
/// so a new holder is refused before expiry plus skew and leased from then on. The
/// recovered window is not lifted by a new list either.
#[test]
fn new_lease_key_waits_out_current_lease_issuer_side() {
    let k = keys();
    let new_key = SigningKey::from_bytes(KeyAlg::P256, &[9u8; 32]).unwrap();
    let mut issuer = state(&k);
    let a = issuer.issue("runtime-a", T, None, &k.la).unwrap();
    // The partitioned holder: it never receives the new list.
    let clock = FakeClock::new(T);
    let mut partitioned = state(&k);
    partitioned.accept(a.clone(), &clock).unwrap();
    issuer.set_device_list(&list(&k.a, &new_key, 2), T).unwrap();
    assert_eq!(issuer.current(), Some(&a.body), "the bound stays");
    let until = a.body.expires + SKEW;
    for at in [T + 1, a.body.expires, until - 1] {
        assert_eq!(
            issuer.clone().issue("runtime-b", at, None, &new_key).err(),
            Some(LeaseError::NotExpired { until }),
            "at {at}"
        );
    }
    // The old holder still signs where it is cut off, up to its own deadline.
    clock.advance(a.body.expires - SKEW - T - 1);
    assert!(partitioned.may_sign("runtime-a", &clock, None));
    // The old key issues nothing under the new list.
    assert_eq!(
        issuer.clone().issue("runtime-b", until, None, &k.la).err(),
        Some(LeaseError::NotLeaseKey)
    );
    let b = issuer.issue("runtime-b", until, None, &new_key).unwrap();
    assert!(b.body.epoch > a.body.epoch);
    assert_eq!(b.body.holder, "runtime-b");
    // The recovered window is not lifted by a new list.
    let mut r = with_list(
        LeaseState::recovered(
            DID,
            rotation(&k),
            k.repo.public(),
            LeaseConfig::default(),
            T,
        ),
        &k,
    );
    r.set_device_list(&list(&k.a, &new_key, 2), T).unwrap();
    assert!(matches!(
        r.issue("runtime-b", T + 1, None, &new_key),
        Err(LeaseError::NotExpired { .. })
    ));
}

/// After a lease-key change, the old holder's release ends the wait as for any
/// takeover: the release is signed with the repo key, which the key change leaves
/// alone.
#[test]
fn new_lease_key_wait_ends_with_a_release() {
    let k = keys();
    let new_key = SigningKey::from_bytes(KeyAlg::P256, &[9u8; 32]).unwrap();
    let mut issuer = state(&k);
    let a = issuer.issue("runtime-a", T, None, &k.la).unwrap();
    issuer.set_device_list(&list(&k.a, &new_key, 2), T).unwrap();
    issuer
        .record_release(&release(&k, &k.repo, "runtime-a", a.body.epoch))
        .unwrap();
    assert!(issuer.released());
    let b = issuer.issue("runtime-b", T + 1, None, &new_key).unwrap();
    assert!(b.body.epoch > a.body.epoch);
}

/// After a lease-key change, a repo-key rotation ends the wait: the old holder's
/// commits no longer verify, so nothing is waited for.
#[test]
fn new_lease_key_wait_ends_with_a_repo_key_rotation() {
    let k = keys();
    let new_key = SigningKey::from_bytes(KeyAlg::P256, &[9u8; 32]).unwrap();
    let new_repo = SigningKey::from_bytes(KeyAlg::K256, &[8u8; 32]).unwrap();
    let mut issuer = state(&k);
    let a = issuer.issue("runtime-a", T, None, &k.la).unwrap();
    issuer.set_device_list(&list(&k.a, &new_key, 2), T).unwrap();
    assert!(issuer
        .clone()
        .issue("runtime-b", T + 1, None, &new_key)
        .is_err());
    issuer.rotate_repo_key(new_repo.public(), T + 1);
    assert!(issuer.ended_by_rotation());
    let b = issuer.issue("runtime-b", T + 1, None, &new_key).unwrap();
    assert!(b.body.epoch > a.body.epoch);
}

/// LOW-2: a lease that ends at or before it starts, or whose skew is longer than the
/// longest lease accepted, is refused.
#[test]
fn inverted_lease_or_oversized_skew_rejected() {
    let k = keys();
    let clock = FakeClock::new(T);
    let signed = |not_before: u64, expires: u64, skew: u64| {
        let mut b = body(&k, &k.la, "runtime-a", T, T);
        b.not_before = not_before;
        b.expires = expires;
        b.skew_micros = skew;
        Lease::sign(b, &k.la).unwrap()
    };
    let key = did_key(&k.la);
    for (nb, ex) in [(T, T), (T + 1_000_000, T)] {
        assert_eq!(
            signed(nb, ex, SKEW).verify(&key, CAP, T),
            Err(LeaseError::Inverted {
                not_before: nb,
                expires: ex
            })
        );
    }
    assert_eq!(
        signed(T, T + HOUR, CAP + 1).verify(&key, CAP, T),
        Err(LeaseError::SkewTooLarge {
            skew: CAP + 1,
            max: CAP
        })
    );
    // A skew of u64::MAX would otherwise hold every later hand-over off for good.
    let mut holder = state(&k);
    assert!(matches!(
        holder.accept(signed(T, T + HOUR, u64::MAX), &clock),
        Err(LeaseError::SkewTooLarge { .. })
    ));
    assert_eq!(holder.highest_epoch(), 0);
    signed(T, T + 1, CAP).verify(&key, CAP, T).unwrap();
}

/// A1-R2: the start is bounded like the epoch, so a leaked lease key cannot post-date a
/// lease that pins `floor` (and every later issue) far in the future.
#[test]
fn post_dated_lease_rejected() {
    let k = keys();
    let clock = FakeClock::new(T);
    let signed = |not_before: u64, expires: u64| {
        let mut b = body(&k, &k.la, "runtime-a", T, T);
        b.not_before = not_before;
        b.expires = expires;
        Lease::sign(b, &k.la).unwrap()
    };
    let key = did_key(&k.la);
    let limit = T + MAX_FUTURE_SKEW;
    for (nb, ex) in [
        (u64::MAX - 1_000_000, u64::MAX),
        (limit + 1, limit + 1 + HOUR),
    ] {
        assert_eq!(
            signed(nb, ex).verify(&key, CAP, T),
            Err(LeaseError::FutureStart {
                not_before: nb,
                limit
            })
        );
        let mut holder = state(&k);
        assert!(matches!(
            holder.accept(signed(nb, ex), &clock),
            Err(LeaseError::FutureStart { .. })
        ));
        assert_eq!(holder.highest_epoch(), 0);
    }
    // At the bound, as a clock ahead by the allowed skew would issue it, it verifies.
    signed(limit, limit + HOUR).verify(&key, CAP, T).unwrap();
}

/// Every party refuses a lease longer than its configured length plus skew.
#[test]
fn lease_longer_than_cap_rejected() {
    let k = keys();
    let clock = FakeClock::new(T);
    let at_cap = |len: u64| {
        let mut b = body(&k, &k.la, "runtime-a", T, T);
        b.expires = T + len;
        Lease::sign(b, &k.la).unwrap()
    };
    let mut holder = state(&k);
    assert_eq!(
        holder.accept(at_cap(CAP + 1), &clock),
        Err(LeaseError::TooLong {
            length: CAP + 1,
            max: CAP
        })
    );
    let month = 30 * 24 * HOUR;
    assert_eq!(
        at_cap(month).verify(&did_key(&k.la), CAP, T),
        Err(LeaseError::TooLong {
            length: month,
            max: CAP
        })
    );
    assert_eq!(holder.highest_epoch(), 0);
    holder.accept(at_cap(CAP), &clock).unwrap();
    // A renewer-configured party caps at 15 min + skew.
    let mut short = reconfigure(&state(&k), LeaseConfig::with_renewer());
    assert_eq!(short.max_length(), DEFAULT_LEASE_WITH_RENEWER + SKEW);
    let day = state(&k).issue("runtime-a", T, None, &k.la).unwrap();
    assert!(matches!(
        short.accept(day, &clock),
        Err(LeaseError::TooLong { .. })
    ));
}

/// Plan 4a Task 6: a rotation ends the lease in force for the purpose of a new holder;
/// a lease issued after the rotation is not ended by it.
#[test]
fn rotation_ends_current_lease_for_new_holder() {
    let k = keys();
    let new_repo = SigningKey::from_bytes(KeyAlg::K256, &[5u8; 32]).unwrap();
    let mut issuer = state(&k);
    assert!(!issuer.ended_by_rotation());
    issuer.issue("runtime-a", T, None, &k.la).unwrap();
    assert!(!issuer.ended_by_rotation());
    issuer.rotate_repo_key(new_repo.public(), T + 10);
    assert!(issuer.ended_by_rotation());
    // Survives a restart (the state is persisted as JSON).
    let back: LeaseState = serde_json::from_value(serde_json::to_value(&issuer).unwrap()).unwrap();
    assert!(back.ended_by_rotation());
    let b = issuer.issue("runtime-b", T + 10, None, &k.la).unwrap();
    assert_eq!(b.body.holder, "runtime-b");
    assert!(!issuer.ended_by_rotation());
    // A rotation with no lease at all: nothing is held.
    let mut fresh = state(&k);
    fresh.rotate_repo_key(new_repo.public(), T);
    assert!(fresh.ended_by_rotation());
    // A rotation in the same microsecond as the lease still ends it; a lease issued
    // in that microsecond after it does not.
    let mut same = state(&k);
    same.issue("runtime-a", T, None, &k.la).unwrap();
    same.rotate_repo_key(new_repo.public(), T);
    assert!(same.ended_by_rotation());
    same.issue("runtime-b", T, None, &k.la).unwrap();
    assert!(!same.ended_by_rotation());
}

/// Plan 4a Task 6 (B4): the holder side rotates too, so the release it signs with the
/// new key is accepted by the issuer.
#[test]
fn holder_release_verifies_with_new_key_after_rotation() {
    let k = keys();
    let new_repo = SigningKey::from_bytes(KeyAlg::K256, &[5u8; 32]).unwrap();
    let clock = FakeClock::new(T);
    let mut issuer = state(&k);
    let mut holder = state(&k);
    holder
        .accept(issuer.issue("mac", T, None, &k.la).unwrap(), &clock)
        .unwrap();
    issuer.rotate_repo_key(new_repo.public(), T + 1);
    holder.rotate_repo_key(new_repo.public(), T + 1);
    clock.set(T + 1);
    holder
        .accept(issuer.issue("mac", T + 1, None, &k.la).unwrap(), &clock)
        .unwrap();
    // Signed with the old key: the holder's own state refuses it.
    assert_eq!(
        holder.clone().release("mac", None, &k.repo).err(),
        Some(LeaseError::BadSignature)
    );
    let rel = holder.release("mac", None, &new_repo).unwrap();
    issuer.record_release(&rel).unwrap();
    assert!(issuer.issue("runtime-b", T + 2, None, &k.la).is_ok());
}

#[test]
fn release_marks_released() {
    let k = keys();
    let mut s = state(&k);
    assert!(!s.released(), "no lease, nothing released");
    s.issue("runtime-a", T, None, &k.la).unwrap();
    assert!(!s.released());
    // A release that does not verify changes nothing.
    assert!(s
        .record_release(&release(&k, &k.a, "runtime-a", T))
        .is_err());
    assert!(!s.released());
    s.record_release(&release(&k, &k.repo, "runtime-a", T))
        .unwrap();
    assert!(s.released());
    // It survives a round trip through the store's encoding.
    let back: LeaseState = serde_json::from_value(serde_json::to_value(&s).unwrap()).unwrap();
    assert!(back.released());
    // The next lease is not released.
    s.issue("runtime-b", T + 1, None, &k.la).unwrap();
    assert!(!s.released());
}

/// Survey item 8: the next epoch is a checked increment. A state whose highest epoch is
/// at the top (a corrupt or forged store) refuses to issue rather than wrap to an epoch
/// below every lease seen.
#[test]
fn epoch_increment_is_checked() {
    let k = keys();
    let mut v = serde_json::to_value(state(&k)).unwrap();
    v["highest_epoch"] = serde_json::json!(u64::MAX);
    let mut s: LeaseState = serde_json::from_value(v).unwrap();
    assert!(matches!(
        s.issue("runtime-a", T, None, &k.la),
        Err(LeaseError::FutureEpoch {
            epoch: u64::MAX,
            ..
        })
    ));
    assert_eq!(s.highest_epoch(), u64::MAX);
    assert_eq!(s.current(), None);
    // One below the top still issues, at the top.
    let mut v = serde_json::to_value(state(&k)).unwrap();
    v["highest_epoch"] = serde_json::json!(u64::MAX - 1);
    let mut s: LeaseState = serde_json::from_value(v).unwrap();
    assert_eq!(
        s.issue("runtime-a", T, None, &k.la).unwrap().body.epoch,
        u64::MAX
    );
}

/// A4-R10: shortening the config changes what is issued, never a bound. A same-holder
/// renewal on the shorter length keeps the 24 h claim's length for every bound (a
/// recovered window entered then runs 24 h), until a hand-over, when nothing issued
/// before binds any more.
#[test]
fn a_shortened_config_keeps_the_longer_one_for_bounds() {
    let k = keys();
    let mut s = state(&k);
    s.issue("runtime-a", T, None, &k.la).unwrap();
    let short = LeaseConfig::with_renewer();
    assert!(s.adopt_config(short));
    assert_eq!(s.config(), &short);
    assert_eq!(s.bound_config(), LeaseConfig::default());
    let renewed = s.issue("runtime-a", T + 10, None, &k.la).unwrap();
    assert_eq!(renewed.body.expires, T + 10 + DEFAULT_LEASE_WITH_RENEWER);
    assert_eq!(s.binds_until(), Some(T + LEN + SKEW));
    assert_eq!(s.bound_config(), LeaseConfig::default());
    // Persisted and read back, as a restart does.
    let mut s: LeaseState = serde_json::from_value(serde_json::to_value(&s).unwrap()).unwrap();
    assert_eq!(s.bound_config(), LeaseConfig::default());
    let now = T + 20;
    s.enter_recovery(now, DEFAULT_LEASE_WITH_RENEWER);
    assert_eq!(s.recovered_until(), Some(now + LEN + SKEW));
    // A hand-over once every bound has passed: only the short config binds now.
    let at = now + LEN + SKEW;
    let l = s.issue("runtime-b", at, None, &k.la).unwrap();
    assert_eq!(l.body.expires, at + DEFAULT_LEASE_WITH_RENEWER);
    assert_eq!(s.bound_config(), short);
}

/// `max_skew` is the largest skew of the claim's leases, kept through a load and reset
/// by a hand-over; `repo_key` is the repo key the state was made with, kept likewise.
#[test]
fn max_skew_and_repo_key_are_what_was_recorded() {
    let k = keys();
    let mut s = state(&k);
    assert_eq!(s.max_skew(), 0);
    assert_eq!(s.repo_key(), k.repo.public().to_did_key());
    let wide = LeaseConfig {
        skew_margin_micros: 2 * SKEW,
        ..LeaseConfig::default()
    };
    let mut s2 = reconfigure(&s, wide);
    let l = s2.issue("runtime-a", T, None, &k.la).unwrap();
    assert_eq!(l.body.skew_micros, 2 * SKEW);
    assert_eq!(s2.max_skew(), 2 * SKEW);
    // A renewal on a narrower skew keeps the largest.
    let mut s3 = reconfigure(&s2, LeaseConfig::default());
    s3.issue("runtime-a", T + HOUR, None, &k.la).unwrap();
    assert_eq!(s3.max_skew(), 2 * SKEW);
    let back: LeaseState = serde_json::from_str(&serde_json::to_string(&s3).unwrap()).unwrap();
    assert_eq!(back.max_skew(), 2 * SKEW);
    assert_eq!(back.repo_key(), k.repo.public().to_did_key());
    // A hand-over starts over from the new lease's own skew.
    s.issue("runtime-a", T, None, &k.la).unwrap();
    assert_eq!(s.max_skew(), SKEW);
}

/// Decision 7 (2026-12-28): `adopt_config` takes any different config, longer or
/// shorter, and the bounds never go down until a hand-over: `bound_config` keeps the
/// longest of each field seen since (A4-R7, A4-R10).
#[test]
fn adopt_config_never_lowers_the_bound_config() {
    let k = keys();
    let mut s = state(&k);
    s.issue("runtime-a", T, None, &k.la).unwrap();
    let cfg = |length_micros, skew_margin_micros| LeaseConfig {
        length_micros,
        skew_margin_micros,
    };
    // Longer, with a shorter skew: adopted; the bound keeps the longer skew.
    assert!(s.adopt_config(cfg(LEN + 1, SKEW / 2)));
    assert_eq!(*s.config(), cfg(LEN + 1, SKEW / 2));
    assert_eq!(s.bound_config(), cfg(LEN + 1, SKEW));
    // Shorter: adopted; the bound keeps the longer length.
    assert!(s.adopt_config(cfg(HOUR, SKEW)));
    assert_eq!(*s.config(), cfg(HOUR, SKEW));
    assert_eq!(s.bound_config(), cfg(LEN + 1, SKEW));
    // The same again: nothing changes.
    assert!(!s.adopt_config(cfg(HOUR, SKEW)));
    assert_eq!(s.bound_config(), cfg(LEN + 1, SKEW));
    // A hand-over: only the config in force binds.
    s.issue("runtime-b", T + 2 * (LEN + 1 + SKEW), None, &k.la)
        .unwrap();
    assert_eq!(s.bound_config(), *s.config());
}

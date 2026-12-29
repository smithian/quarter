use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::devices::{Device, DeviceList, DeviceListBody, DEVICE_LIST_TYPE};
use pdsswarm_core::lease::LeaseError;
use pdsswarm_core::tid::MAX_FUTURE_SKEW;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const T: u64 = 1_700_000_000_000_000;

fn key(b: u8) -> SigningKey {
    SigningKey::from_bytes(KeyAlg::P256, &[b; 32]).unwrap()
}

fn rotation() -> Vec<String> {
    vec![key(1).public().to_did_key(), key(2).public().to_did_key()]
}

fn body(issuer: &SigningKey, version: u64) -> DeviceListBody {
    DeviceListBody {
        ty: DEVICE_LIST_TYPE.into(),
        did: DID.into(),
        version,
        devices: vec![
            Device {
                id: "mac".into(),
                control_key: key(10).public().to_did_key(),
            },
            Device {
                id: "phone".into(),
                control_key: key(11).public().to_did_key(),
            },
        ],
        lease_key: key(20).public().to_did_key(),
        issuer: issuer.public().to_did_key(),
    }
}

#[test]
fn device_list_roundtrips_and_verifies() {
    let list = DeviceList::sign(body(&key(1), T), &key(1)).unwrap();
    list.verify(&rotation(), T).unwrap();
    let back: DeviceList = serde_json::from_str(&serde_json::to_string(&list).unwrap()).unwrap();
    assert_eq!(back, list);
    back.verify(&rotation(), T).unwrap();
    assert_eq!(
        list.control_key("phone"),
        Some(key(11).public().to_did_key().as_str())
    );
    assert_eq!(list.control_key("tablet"), None);
}

#[test]
fn device_list_from_non_primary_rejected() {
    let second = DeviceList::sign(body(&key(2), T), &key(2)).unwrap();
    assert_eq!(second.verify(&rotation(), T), Err(LeaseError::NotPrimary));
    let stranger = DeviceList::sign(body(&key(3), T), &key(3)).unwrap();
    assert_eq!(
        stranger.verify(&rotation(), T),
        Err(LeaseError::UnknownIssuer)
    );
    assert_eq!(
        DeviceList::sign(body(&key(1), T), &key(2)).err(),
        Some(LeaseError::IssuerMismatch)
    );
}

#[test]
fn device_list_future_version_rejected() {
    let limit = T + MAX_FUTURE_SKEW;
    DeviceList::sign(body(&key(1), limit), &key(1))
        .unwrap()
        .verify(&rotation(), T)
        .unwrap();
    let ahead = DeviceList::sign(body(&key(1), limit + 1), &key(1)).unwrap();
    assert_eq!(
        ahead.verify(&rotation(), T),
        Err(LeaseError::FutureEpoch {
            epoch: limit + 1,
            limit
        })
    );
}

#[test]
fn device_list_tamper_and_type_rejected() {
    let mut list = DeviceList::sign(body(&key(1), T), &key(1)).unwrap();
    list.body.devices[0].control_key = key(12).public().to_did_key();
    assert_eq!(list.verify(&rotation(), T), Err(LeaseError::BadSignature));
    let mut b = body(&key(1), T);
    b.ty = "pdsswarm.lease.v1".into();
    let wrong = DeviceList::sign(b, &key(1)).unwrap();
    assert_eq!(wrong.verify(&rotation(), T), Err(LeaseError::WrongType));
}

/// v2 names the lease key, as `leaseKey` in the signed body; a v1 list is refused.
#[test]
fn device_list_v2_names_lease_key_and_v1_rejected() {
    let list = DeviceList::sign(body(&key(1), T), &key(1)).unwrap();
    assert_eq!(DEVICE_LIST_TYPE, "pdsswarm.device-list.v2");
    let v = serde_json::to_value(&list).unwrap();
    assert_eq!(v["body"]["leaseKey"], key(20).public().to_did_key());
    assert!(v["body"].get("lease_key").is_none());
    let mut b = body(&key(1), T);
    b.ty = "pdsswarm.device-list.v1".into();
    let v1 = DeviceList::sign(b, &key(1)).unwrap();
    assert_eq!(v1.verify(&rotation(), T), Err(LeaseError::WrongType));
}

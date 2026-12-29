//! The device list (spec § Keys, "Device control keys"): the primary names each
//! device's control key, signed with its rotation key. A runtime accepts control
//! requests only when they are signed by a listed control key; the repo signing key,
//! which leased runtimes also hold, never authenticates a device.
//!
//! The list also names the primary's lease key (spec § Keys, "Lease key", decided
//! 2026-12-21): a hardware key with no user-presence requirement that signs leases and
//! nothing else. Runtimes and devices accept a lease only when the current list's lease
//! key signed it.

use serde::{Deserialize, Serialize};

use crate::crypto::{sign_checked, Signer};
use crate::dagcbor::to_dag_cbor;
use crate::lease::{check_not_future, verify_primary_signed, LeaseError};

/// Domain tag, so a device list can never be mistaken for a lease or a PLC operation.
/// v2 names the lease key; v1 is rejected (nothing that wrote it is deployed).
pub const DEVICE_LIST_TYPE: &str = "pdsswarm.device-list.v2";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub id: String,
    /// The device's control key, as a did:key.
    pub control_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceListBody {
    #[serde(rename = "$type")]
    pub ty: String,
    pub did: String,
    /// Time-derived like a lease epoch: a newer list has a higher version.
    pub version: u64,
    pub devices: Vec<Device>,
    /// The primary's lease key, as a did:key (P-256, never the repo key).
    #[serde(rename = "leaseKey")]
    pub lease_key: String,
    /// The issuing rotation key, as a did:key.
    pub issuer: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceList {
    pub body: DeviceListBody,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

impl DeviceList {
    /// Sign `body` with `signer`, which must be the key named in `body.issuer`.
    pub fn sign(body: DeviceListBody, signer: &dyn Signer) -> Result<DeviceList, LeaseError> {
        if signer.public().to_did_key() != body.issuer {
            return Err(LeaseError::IssuerMismatch);
        }
        let sig = sign_checked(signer, &to_dag_cbor(&body)?)?.to_vec();
        Ok(DeviceList { body, sig })
    }

    /// The type tag is right, the issuer is the primary (`rotation_keys[0]`), the
    /// signature verifies, and the version is not past `now` + `MAX_FUTURE_SKEW`. The
    /// caller checks the DID and that the version is newer than the one it holds.
    pub fn verify(&self, rotation_keys: &[String], now: u64) -> Result<(), LeaseError> {
        verify_primary_signed(
            &self.body,
            &self.body.ty,
            DEVICE_LIST_TYPE,
            &self.body.issuer,
            &self.sig,
            rotation_keys,
        )?;
        check_not_future(self.body.version, now)
    }

    /// The control key (did:key) of device `id`, if listed.
    pub fn control_key(&self, id: &str) -> Option<&str> {
        self.body
            .devices
            .iter()
            .find(|d| d.id == id)
            .map(|d| d.control_key.as_str())
    }
}

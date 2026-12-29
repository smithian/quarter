//! The lease holder is the bucket, not the process (spec § The lease protocol, decided
//! 2026-12-21): its id is made once, create-only, at `account/holder-id`, and every
//! process on the bucket holds leases under it. A restarted runtime is therefore the
//! same holder, and the device may renew to it at once; a new bucket is a new holder,
//! which waits out the old lease's expiry plus skew like any other.
//!
//! Two processes on one bucket may both hold the key and the lease; the create-only
//! log is what keeps them from forking (one is fenced). `instance_id` stays per
//! process: the key grant is sealed to it.

use rand_core::{OsRng, RngCore};

use crate::bucket::{Bucket, BucketError};

pub const HOLDER_ID: &str = "account/holder-id";

/// The bucket's holder id, `rt-` and 26 base32 characters, created if absent. Of two
/// concurrent creators, the loser reads the winner's.
pub async fn holder_id(bucket: &Bucket) -> Result<String, BucketError> {
    if let Some(id) = read(bucket).await? {
        return Ok(id);
    }
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    let id = format!(
        "rt-{}",
        data_encoding::BASE32_NOPAD.encode(&b).to_ascii_lowercase()
    );
    match bucket
        .create_bytes(HOLDER_ID, id.clone().into_bytes())
        .await
    {
        Ok(()) => Ok(id),
        Err(BucketError::Exists) => read(bucket).await?.ok_or_else(|| BucketError::Decode {
            key: HOLDER_ID.into(),
            msg: "exists but cannot be read".into(),
        }),
        Err(e) => Err(e),
    }
}

async fn read(bucket: &Bucket) -> Result<Option<String>, BucketError> {
    let Some(bytes) = bucket.get_bytes(HOLDER_ID).await? else {
        return Ok(None);
    };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| BucketError::Decode {
            key: HOLDER_ID.into(),
            msg: e.to_string(),
        })
}

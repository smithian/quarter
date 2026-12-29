//! did:key encoding for K-256 and P-256 public keys: a multicodec prefix, the compressed
//! SEC1 point, base58btc with the `z` multibase prefix.

use crate::crypto::{CryptoError, KeyAlg, PublicKey};

const PREFIX: &str = "did:key:z";
const SECP256K1_PUB: [u8; 2] = [0xe7, 0x01];
const P256_PUB: [u8; 2] = [0x80, 0x24];

pub fn encode(key: &PublicKey) -> String {
    let codec = match key.alg() {
        KeyAlg::K256 => SECP256K1_PUB,
        KeyAlg::P256 => P256_PUB,
    };
    let mut bytes = codec.to_vec();
    bytes.extend_from_slice(&key.to_compressed());
    format!("{PREFIX}{}", bs58::encode(bytes).into_string())
}

pub fn decode(did: &str) -> Result<PublicKey, CryptoError> {
    let b58 = did
        .strip_prefix(PREFIX)
        .ok_or(CryptoError::UnsupportedDidKey)?;
    let bytes = bs58::decode(b58)
        .into_vec()
        .map_err(|_| CryptoError::UnsupportedDidKey)?;
    if bytes.len() != 35 {
        return Err(CryptoError::UnsupportedDidKey);
    }
    let (codec, point) = bytes.split_at(2);
    let alg = if codec == SECP256K1_PUB {
        KeyAlg::K256
    } else if codec == P256_PUB {
        KeyAlg::P256
    } else {
        return Err(CryptoError::UnsupportedDidKey);
    };
    PublicKey::from_sec1(alg, point)
}

//! The OAuth authorization server and the permissions it grants (plan 2b).

pub mod account;
pub mod client;
pub mod dpop;
pub mod lexicon;
pub mod pages;
pub mod passkey;
pub mod scopes;
pub mod server;
pub mod store;
pub mod tokens;

use std::time::Duration;

/// The largest response body any OAuth fetch reads (client metadata, JWKS, DID
/// documents, lexicon records).
pub const MAX_FETCH_BYTES: usize = 1 << 20;
/// Every OAuth fetch's total timeout.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// The client for OAuth fetches: no redirects, the address policy of `targets`, and
/// [`FETCH_TIMEOUT`].
pub fn fetch_client(targets: crate::proxy::ProxyTargets) -> reqwest::Client {
    crate::proxy::outbound_client(targets)
        .timeout(FETCH_TIMEOUT)
        .build()
        .expect("reqwest client")
}

/// A response body, refused past `max` bytes.
pub async fn read_capped(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(format!("response larger than {max} bytes"));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if out.len() + chunk.len() > max {
            return Err(format!("response larger than {max} bytes"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// HKDF-SHA256 (RFC 5869, no salt) of `secret` for `info`: one 32-byte subkey of
/// `secrets/oauth-hmac` per use (N8: `"access-token"`, `"dpop-nonce"`, `"csrf"`).
pub fn subkey(secret: &[u8; 32], info: &str) -> zeroize::Zeroizing<[u8; 32]> {
    use hmac::{Hmac, Mac};
    type H = Hmac<sha2::Sha256>;
    let mut extract = H::new_from_slice(&[0u8; 32]).expect("any key length");
    extract.update(secret);
    let prk = extract.finalize().into_bytes();
    let mut expand = H::new_from_slice(&prk).expect("any key length");
    expand.update(info.as_bytes());
    expand.update(&[1]);
    zeroize::Zeroizing::new(expand.finalize().into_bytes().into())
}

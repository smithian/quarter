//! MST key helpers.

use sha2::{Digest, Sha256};

/// A key's layer: leading zero bits of SHA-256(key), counted in 2-bit chunks (fanout 4).
pub fn key_height(key: &str) -> u8 {
    let hash = Sha256::digest(key.as_bytes());
    let mut zeros = 0u32;
    for b in hash.iter() {
        zeros += b.leading_zeros();
        if *b != 0 {
            break;
        }
    }
    (zeros / 2) as u8
}

/// Length of the common prefix of `a` and `b`, in bytes.
pub fn common_prefix_len(a: &str, b: &str) -> usize {
    a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count()
}

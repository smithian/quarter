# Vendored fixtures

Source: https://github.com/bluesky-social/atproto-interop-tests
Commit: `056e5741bb330757205d6b16db5266fffcae937b`
Licence: CC0 1.0 (upstream `LICENSE-CC0`). Files are copied byte-for-byte.

| File here | Upstream path |
|---|---|
| `signature-fixtures.json` | `crypto/signature-fixtures.json` |
| `w3c_didkey_K256.json` | `crypto/w3c_didkey_K256.json` |
| `w3c_didkey_P256.json` | `crypto/w3c_didkey_P256.json` |
| `data-model-fixtures.json` | `data-model/data-model-fixtures.json` |
| `key_heights.json` | `mst/key_heights.json` |
| `common_prefix.json` | `mst/common_prefix.json` |
| `commit-proof-fixtures.json` | `firehose/commit-proof-fixtures.json` (not `mst/`; G5) |
| `nsid_syntax_valid.txt` | `syntax/nsid_syntax_valid.txt` (final-review F-S4) |
| `nsid_syntax_invalid.txt` | `syntax/nsid_syntax_invalid.txt` (F-S4) |
| `recordkey_syntax_valid.txt` | `syntax/recordkey_syntax_valid.txt` (F-S4) |
| `recordkey_syntax_invalid.txt` | `syntax/recordkey_syntax_invalid.txt` (F-S4) |

Fetched with:

    gh api "repos/bluesky-social/atproto-interop-tests/contents/<path>?ref=<commit>" \
      -H 'Accept: application/vnd.github.raw'

Notes:
- `signature-fixtures.json` uses standard base64 without padding for both the message
  and the signature; the message is SHA-256-hashed before verifying (plan amendment G5).
- `w3c_didkey_P256.json` carries `privateKeyBytesBase58`, not hex (G5).
- `data-model-fixtures.json` `$bytes` values are standard base64 without padding.
- The `syntax/*.txt` files hold one case per line; blank lines and lines starting with
  `#` are skipped (so `#extra` in `recordkey_syntax_invalid.txt` is a comment, as
  upstream treats it). Lines are not trimmed: `one.two.three ` must stay invalid.

# Crate versions (plan amendment G1)

RustCrypto is pinned to the 0.13 line: `k256 0.13.4`, `p256 0.13.2`, `ecdsa 0.16.9`,
`signature 2.2.0`, `rand_core 0.6.4` (`getrandom`), `sha2 0.10.9`.
IPLD crates, latest mutually compatible: `ipld-core 0.4.3` (re-exports `cid 0.11.4`),
`serde_ipld_dagcbor 0.7.1`. `Cargo.lock` is authoritative.

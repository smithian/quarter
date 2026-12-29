# Quarter

Quarter (working name `pdsswarm`) is a framework for a sovereign, passkey-style
[AT Protocol](https://atproto.com) PDS. Your devices hold the identity root and enough
state to rebuild everything. The cloud runtime is disposable and cheap.

> The devices alone, plus credentials for a fresh cloud account, are enough to restore
> a working PDS on the same DID. No provider ever holds the only copy of the repo, the
> blobs, or DID control.

Status: early and under active development. Not ready for real accounts.

- `crates/core`: the repo engine, leases, device lists, PLC operations, hybrid post-quantum primitives
- `crates/runtime`: the cloud runtime (XRPC, OAuth with passkey sign-in, firehose, bucket storage)
- `crates/device`: the macOS device (Secure Enclave vault, replica, lease driver, provisioning and failover, the `pdsswarm` daemon and CLI)

The design is in `docs/superpowers/specs/2026-12-12-sovereign-pds-design.md`, and prior
art in `docs/prior-art.md`. Build with `cargo build`; test with `cargo test`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in this work, as defined in the
Apache-2.0 license, shall be dual licensed as above, without any additional terms or
conditions.

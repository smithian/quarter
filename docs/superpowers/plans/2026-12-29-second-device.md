# Second-Device & Hybrid Post-Quantum Plan (`C5` / `G7`, Rev 4)

> **Status:** **Rev 4** — incorporates Claude's rev-3 re-check (`.superpowers/sdd/g7-second-device/claude-review.md`, findings `SD-R3-1`..`SD-R3-4`) and all settled Ian decisions recorded on `main` (`66b18e0`, § *Decisions of 2026-12-29, the second device*; `3637fc7`, § *Decisions of 2026-12-29, later*). Zero open items remain. Ready for final check. **Not implemented; Claude builds `C5`** (key custody, hybrid signatures, and multi-device lease rules are fork-critical and identity-critical).

**Goal:** Enable a user to pair a second (and up to 4 rotation-key, plus unlimited `Follower`) device with their self-owned `pdsswarm` identity, sync the repo signing key (and opt-in provider credentials) over RFC 9180 HPKE with X-Wing (`X25519 + ML-KEM-768`), upgrade `DeviceList` (`v3`) with per-device `rotation_key` (Watchtower `WT-R2-3`) and **chained** hybrid `ES256+ML-DSA-65` signatures, upgrade `Lease`/`Release`/control tokens to hybrid `ES256+ML-DSA-65`, preserve strict single-issuer zero-fork lease semantics across primary promotion and device removal, and expose every step as structured JSON over daemon IPC for an app (Goal 8).

**Architecture:**
- `crates/core` gains pure, portable hybrid PQ primitives (`pq.rs`: `ES256+ML-DSA-65` domain-separated dual signatures with FIPS 204 context, and RFC 9180 HPKE using `hpke 0.15.3`'s `XWing` KEM in Base and PSK modes — no bespoke envelope), chained `DeviceList` v3 (`devices.rs`: per-device `rotation_key`, `rotation_key_pq`, `control_key_pq`, `kem_key`, `added_at`, and `other_rotation_keys`), hybrid `LeaseV2` / `ReleaseV2` (with runtime `holder_pq`), and promotion-safe `LeaseState` (`set_rotation_keys` stops holder signing immediately; single `accept_handover` gate for planned handovers).
- `crates/runtime` bumps to `0.5.0`, requires `DeviceList` v3 outright (including ignoring legacy v2 lists in reused buckets), enforces chained PQ verification anchored by `PDSSWARM_PRIMARY_PQ_HASH` at provisioning, enforces role-based control-endpoint authority (`SD-15`), publishes an ephemeral per-process ML-DSA-65 `holder_pq` for hybrid releases (`SD-5`), switches `/control/v1/grant` to RFC 9180 HPKE `XWing` (`SD-Q3`), and adds two zero-knowledge relays (`pair.rs`): a capability-gated pairing mailbox (`/control/v1/pair/{session_id}`) and a recipient-gated sync box (`/control/v1/sync-box/{device_id}`).
- `crates/device` pins `X25519MLKEM768` on its outbound `rustls::ClientConfig` (reqwest + tungstenite), replaces all three hardcoded `"mac"` `device_id` sites with `vault.vault_id` (`SD-16`), adds `SecureEnclave.MLDSA65` custody on macOS 26+ with no silent fallback (`SD-14`, `SD-Q1`), derives `DeviceRole` strictly from watchtower-accepted PLC state (`SD-12`), keeps `attach`/rebuild/`hydrate_only` primary-only while adding a separate `follower_join` (`SD-4`), and adds `crates/device/src/sync/*` for QR-secret/PAKE pairing, signed-then-sealed envelopes, a durable primary fan-out outbox (`SD-7`), one-op unplanned / handover planned promotion (`SD-2`), journalled removal (`SD-9`), and Watchtower `WT-R2-3` + `SD-8` dangerous-op hold wiring.

**Tech Stack:** Rust; existing `pdsswarm-core`, `pdsswarm-runtime`, `pdsswarm-device`, `tokio`, `proptest`; existing pinned `hpke 0.15.3` (enable `mlkem` + `x25519` features for `hpke::kem::XWing`, ChaCha20Poly1305, HKDF-SHA256); `rustls 0.23.49` + `aws-lc-rs` (device-side `X25519MLKEM768` pinned); RustCrypto `ml-dsa` and `spake2` in `crates/core` (**verify release status and KATs for both before adopting**).

**Spec References:**
- `docs/superpowers/specs/2026-12-12-sovereign-pds-design.md`:
  - § *Keys* (rotation keys, device control keys, lease key, up to 4 rotation-key devices + 1 offline recovery key)
  - § *Cryptography: post-quantum now, and agility* (decided 2026-12-25: hybrid ML-KEM-768+X25519, hybrid ECDSA+ML-DSA-65, algorithm agility, pinned `X25519MLKEM768` TLS)
  - § *The lease protocol* (strict single issuer, `rotationKeys[0]` primary, holder release, rotation ends earlier leases)
  - § *Creating a new account* (decided 2026-12-22: `/dev/tty` confirmation gate for non-loopback PLC ops; recovery evicts other device keys)
  - § *Provisioning* (waiting failover keeps old bucket; fast failover rotates `atproto` key and builds a new app)
  - § *Goal 8* (app-drivable structured IPC)
  - § *Decisions of 2026-12-28* (`PDSSWARM_MIN_DEVICE_LIST_VERSION`, `MED-3`, `MED-9`)
  - § *Decisions of 2026-12-29* (Watchtower `WT-R2-3`: per-device `rotation_key` on `DeviceList` and local-store-only trust)
  - § *Decisions of 2026-12-29, the second device* (`66b18e0`: `SD-1`, `SD-2`, `SD-5`, `SD-8`, `SD-15`, `SD-Q1`..`SD-Q7`)
  - § *Decisions of 2026-12-29, later* (`3637fc7`: `SD-R2-1`, `SD-R2-3`, `SD-R2-5`, `CONF-4`, project name **Quarter** / `quarters.at`)
- Prior art: `docs/prior-art.md` (`plc-touch`, `Obsign + Custos`, `PLC Keeper`).
- Related open items: `MED-12` (random `device_id`), `HIGH-12.3` (`attach.rs` primary-only / list preservation).

**Prerequisites (must merge and release claims before `C5` tasks start — `SD-R2-8`):**
- **`C1`** (`fix/audit2`, currently claiming `attach`, `daemon`, `identity`, `lease_driver`) merged and claim released before Tasks 3, 5b, 5d, and 5f start.
- **`G3-T5`** (currently claiming `crates/device/src/watchtower/*`) merged and claim released before Task 5f claims `crates/device/src/watchtower/*`.
- **`C3`** (Verification Phase 1 + `MED-9` operations/state lock split) merged.
- **Watchtower Tasks 1–4 (`G3`)** implemented, merged, and any claims released before Task 5f starts (note: only the watchtower plan is on `main` at `00c6ee1` today; `DeviceListV3::other_rotation_keys` and `SD-8` plug into `evaluate_log` once Tasks 1–4 exist).
- **Spec A4-R1 update landed on `main` before Task 2 starts:** Claude updates spec § *The lease protocol* A4-R1 to carve out the single `LeaseState::accept_handover` gate before Task 2 begins (the guard and mutants judge code against the spec).

**Lane Ownership:**
- **Plan (Rev 4):** Gemini (`G7`). Disposition table: `.superpowers/sdd/g7-second-device/disposition.md`.
- **Implementation:** Claude (`C5`).

---

## Settled Decisions (2026-12-29, spec `66b18e0` & `3637fc7`)

All design questions from Rev 1 and Rev 2 are resolved and recorded in the spec:

| ID | Settled Rule | Owning Task |
|---|---|---|
| `SD-1` / `SD-R2-1` | **Chained ML-DSA key, fail-closed.** Every new `DeviceListV3`'s ML-DSA-65 signature verifies under the `rotation_key_pq` named in the **previously accepted** list for `issuer`, and `issuer_pq` must match the issuing device's `rotation_key_pq` inside the list. Bootstrap anchors: pairing transcript on joining devices; `PDSSWARM_PRIMARY_PQ_HASH` passed at provisioning on fresh runtimes (and required to adopt a stored v3 list on a reused bucket; no env anchor → refuse all registrations). Runtime never does `TofuV2Upgrade`; existing deployments upgrade via rebuild or failover. **Phrase recovery always builds a fresh runtime with a new anchor (`3637fc7`).** | Tasks 2, 4a, 5a, 5b, 5e |
| `SD-2` / `SD-R2-3` | **Zero-fork promotion & reclaim.** Unplanned promotion (primary lost) is **one PLC op**: surviving device to `rotationKeys[0]`, lost key removed, `verificationMethods.atproto` rotated to a fresh repo key `K2` — lease only **after** the directory confirms the op (`PlcConfirmed`). Overriding a listed device's unplanned promotion within 72 h ("reclaim") rotates to a **fresh `K3`** (never restoring `K1`), provisions a **fresh runtime** under `A`'s new anchor (`SD-R3-2`), fetches `R2`'s tail via `getRepo` (verified under `K2`), and re-signs the head under `K3` before hydrating (`3637fc7`). Planned promotion (A reachable) is a journalled `HandedOver` (with `expires ± margin`, `SD-R3-1`) + `HandoverOffer` + `LeaseState::accept_handover` (spec A4-R1 refined before Task 2). `set_rotation_keys` stops holder signing (`mono_deadline = None`) immediately when `rotationKeys[0]` changes. (60 s PLC freshness bound `F` dropped per `SD-R2-4`.) | Tasks 2, 5d |
| `SD-5` | **Runtime ephemeral `holder_pq`.** Runtime generates an ML-DSA-65 holder key per process, published in `/control/v1/identity`, pinned in `LeaseV2.holder_pq`, and used alongside the repo key to sign `ReleaseV2`. | Tasks 2, 4a |
| `SD-8` | **Another device's dangerous op triggers hold.** Routine op by another listed device shows in status without hold (`WT-R2-3`). An op by another listed device that changes `rotationKeys[0]` (self-promotion) or removes/demotes **this** device **triggers the watchtower hold**, raises a push alert via `WatchtowerNotifier`, and offers the 72 h override (explaining that `B` promoted because `A` was unreachable). | Task 5f |
| `SD-15` / `SD-R2-5` | **Control endpoints by role.** Only the primary can call `release` (via `LeaseDriver` only), `devices`, `hydrate`, `activate`, `POST account-state`, passkey/secrets admin, and pair-session creation. **"Read-only" in `SD-15` covers control endpoints only (`3637fc7`):** listed devices (including followers) may call `POST /control/v1/write` and `PUT /control/v1/blob/{cid}` (capped as today) for their writes, `GET account-state`, device firehose, and own sync-box access; followers never hold a lease or sign commits. | Task 4a |
| `SD-Q1` | **`SecureEnclave.MLDSA65` when available, no silent fallback.** On macOS 26+ (Apple Silicon), `rotation_pq` (Touch ID presence = true) and `lease_pq` (presence = false) live in Secure Enclave (`#available(macOS 26, *)`). `control_pq` and X-Wing `kem` stay in software `SecretStore`. Fallback allowed only on macOS < 26 / non-macOS, recorded per key in `vault.json` and shown in `status`. One `LAContext` signs both halves. | Task 3 |
| `SD-Q2` | **Runtime mailbox as transport; QR secret carries security.** QR carries `{did, runtime_url, session_id, a_kem_pub, k, exp}` where `k` is a 256-bit secret that never touches the runtime. Mailbox writes by unlisted `B` use a capability derived from `k`. No-camera path uses a PAKE (CPace or SPAKE2) over a typed code. No security rests on a 6-digit HKDF SAS. | Tasks 4b, 5a |
| `SD-Q3` | **RFC 9180 HPKE `XWing` for both sync and `/control/v1/grant`.** Uses `hpke 0.15.3`'s `XWing` KEM (`mlkem` + `x25519` features) — no bespoke KEM→HKDF→AEAD envelope. `ml-dsa` in `crates/core` (check release & FIPS 204 KATs first). | Tasks 1, 4a, 5a |
| `SD-Q4` | **Strict single issuer.** Secondaries (`SecondaryRotation`, `Follower`) never issue or hold runtime leases; online writes proxy through `/control/v1/write`, offline writes queue or require explicit Promote. (`LeaseOnly` renamed to `Follower`.) | Tasks 3, 5d, 5f |
| `SD-Q5` | **Removal is `--compromised` by default.** `--retired` (no repo-key rotation) is allowed only when the departing device participates (zeroizes vault + signs retirement statement with hybrid control key) or the user explicitly confirms the device is in hand and wiped. | Task 5e |
| `SD-Q6` | **Require `DeviceListV3` outright in runtime `0.5.0`, plus device-side ratchet.** Runtime `0.5.0` ignores any v2 `account/devices.json` on a reused bucket (waiting failover) and requires v3 registration. Device store never accepts v2 once it holds v3. | Tasks 2, 4a |
| `SD-Q7` | **Opt-in provider credential sync (`(b)`).** Pairing offers to seal provider API credentials (Fly, Tigris/R2, Cloudflare/deSEC) device-to-device inside the signed+sealed `SyncBundle` so a surviving device can run waiting failover and teardown. Runtime sees only hybrid ciphertext. | Tasks 5a, 5b |

---

## Global Constraints

- **No real network mutations in tests:** Automated tests use `testkit::MockPlc` and loopback runtimes; non-loopback PLC ops require `PlcClient`'s `Confirmed` token bound to the exact op CID.
- **Single-issuer invariant preserved:** `DeviceRole` is always derived from the **watchtower-accepted PLC state** (last own or accepted op; never a disputed head with a foreign suffix), never from a stored boolean flag. Only the derived `Primary` issues leases, renewals, or takeovers.
- **5-slot PLC limit:** `did:plc` allows at most 5 `rotationKeys`. Count device slots as `rotationKeys` **minus the offline recovery key** (which stays last). Up to 4 devices hold rotation-key slots; a 5th+ device pairs as `Follower` (`rotation_key: None`).
- **Algorithm agility & strict hybrid composition:** Every `pdsswarm`-owned wire format names its algorithm explicitly and rejects unknown values. In every v2/v3 hybrid type, `pq_sig` is required (no `Option`), the verifier decides "hybrid required" from its pinned list (never from the object's `alg`), and `sig` / `pq_sig` are separate fields (`SD-10`).
- **Hybrid TLS pinned on the device side:** Automated tests pin `X25519MLKEM768` as the preferred key share on the **device's** `rustls::ClientConfig` (used by reqwest and tungstenite) plus a loopback handshake check (`SD-11`).
- **Fork-critical / crypto-critical (`cargo mutants`, zero unexplained survivors):**
  - Core: `crates/core/src/{crypto,pq,devices,lease}.rs`
  - Runtime: `crates/runtime/src/{auth,control,keyslot,pair}.rs`
  - Device: `crates/device/src/{vault,identity,lease_driver,attach}.rs`, `crates/device/src/sync/*`
- **Goal 8 (app-drivable, with honest tty status):** Every pairing, promotion, inspection, and removal step returns structured serializable JSON over daemon IPC. Until the app plan replaces the `/dev/tty` confirmation gate for non-loopback PLC ops, IPC returns `awaiting_terminal_confirmation` with the op CID (`SD-17`).
- **Done means:** All Task 1–6 tests pass (including adversarial probes and full journal crash sweeps), `scripts/tranche-guard.sh <base> <head>` passes, `cargo mutants` is clean on the files above, and cross-model review is clean.

---

## Review Focus

1. **Chained PQ anchoring (`SD-1`):** A `DeviceListV3` whose ML-DSA-65 key differs from the pinned key in the previously accepted list MUST be refused even if both ECDSA and ML-DSA signatures self-verify.
2. **Zero-fork promotion (`SD-2`, `SD-R2-2`, `SD-R2-3`, `SD-R2-4`, `SD-R3-1`, `SD-R3-2`):** Unplanned promotion rotates `atproto` and removes the lost key in one PLC op and leases only after the directory confirms it (`PlcConfirmed`); a stale old primary renewing after promotion cannot produce two signers; `set_rotation_keys` immediately stops holder signing (`mono_deadline = None`). Planned handover uses `HandedOver` on `A`, submits on `B` only before `expires − margin` (cancels on `A` only after `expires + margin`), uses the single `LeaseState::accept_handover` gate (spec A4-R1 refined before Task 2), and **never** falls back to the recovered window if `accept_handover` refuses. Reclaim provisions a fresh runtime under `A`'s new anchor (never registers on `R2`). No 60 s PLC freshness bound `F` on renewals.
3. **Pairing MitM & mailbox auth (`SD-3`, `SD-R2-7`):** Security rests on the 256-bit QR secret `k` (never sent to the runtime) or a `spake2` PAKE via write-once `/pair/{session_id}/pake/{a,b}` slots for no-camera pairing — never on a 6-digit HKDF SAS. Unlisted joiners authenticate mailbox posts via a capability derived from `k`.
4. **Primary-only `attach` & list preservation (`SD-4`):** `attach`, rebuild, and `hydrate_only` remain primary-only; secondaries use `follower_join`. Rebuilding after pairing keeps all listed devices and raises no Touch ID prompt.
5. **Hybrid releases (`SD-5`) & required `pq_sig` (`SD-10`):** Runtime mints an ephemeral per-process ML-DSA-65 `holder_pq` pinned in `LeaseV2`; `ReleaseV2` requires both repo-key and `holder_pq` signatures with domain separation and FIPS 204 context `type`. ~4.5–5 KB `Authorization` headers work over HTTP and WebSocket firehose upgrades.
6. **Signed-then-sealed sync & failover-proof outbox (`SD-6`, `SD-7`):** Every sync payload is signed by the sender's hybrid control key with monotonic counter, then sealed via RFC 9180 HPKE `XWing`. Primary keeps a durable `sync_outbox` in SQLite until signed ack, surviving fast failover and new buckets.
7. **Watchtower `WT-R2-3` + `SD-8` dangerous-op hold:** Watchtower trusts only the local `DeviceListV3`; routine ops by other listed devices surface as `DeviceSignedOp`, while self-promotion or removal/demotion of this device triggers a hold, push alert, and 72 h override.
8. **Role-gated control endpoints (`SD-15`), `vault_id` (`SD-16`), and honest tty IPC (`SD-17`).**

---

### Task 1 (`crates/core` + `crates/device` TLS): Hybrid PQ primitives, RFC 9180 HPKE X-Wing, & pinned device hybrid TLS

**Files:**
- Create: `crates/core/src/pq.rs`, `crates/core/tests/pq.rs`
- Modify: `crates/core/src/{crypto,didkey,lib}.rs`, `crates/core/Cargo.toml` (enable `hpke 0.15.3` `mlkem` + `x25519` features; add RustCrypto `ml-dsa` and `spake2` after verifying release status & KATs)
- Modify: `crates/device/Cargo.toml`, `crates/device/src/client.rs` (explicitly configure `rustls::ClientConfig` preferring `X25519MLKEM768` for reqwest and tungstenite)
- Create: `crates/device/tests/hybrid_tls.rs`

**Interfaces:**
- `pub const SIG_ALG_ES256_MLDSA65: &str = "ES256+ML-DSA-65";`
- `pub const KEM_ALG_XWING: &str = "X25519+ML-KEM-768";`
- `pub const HYBRID_DOMAIN_PREFIX: &[u8] = b"pdsswarm.hybrid.v1";`
- `pub struct HybridPublicKey { pub ecdsa: PublicKey, pub pq: MlDsa65PublicKey }`
- `pub struct HybridSignature { pub alg: String, pub sig: [u8; 64], pub pq_sig: Vec<u8> }` (`sig` = low-S P-256, `pq_sig` = 3,309-byte ML-DSA-65; **no `Option`**).
- Signing message construction (`SD-10`):
  - Shared transcript: `"pdsswarm.hybrid.v1" ‖ 0x00 ‖ alg ‖ 0x00 ‖ obj_type ‖ 0x00 ‖ dag_cbor_body`.
  - ML-DSA-65 half additionally passes FIPS 204 context string `obj_type` (matching CryptoKit's `signature(for:context:)`).
- `pub trait HybridSigner: Send + Sync { fn public(&self) -> HybridPublicKey; fn sign(&self, obj_type: &str, body_cbor: &[u8]) -> Result<HybridSignature, CryptoError>; }`
- `pub fn hybrid_sign_checked(signer: &dyn HybridSigner, obj_type: &str, body_cbor: &[u8]) -> Result<HybridSignature, CryptoError>` (verifies *both* low-S P-256 and ML-DSA-65 with context before returning; passes `UserCancelled` straight through without retrying).
- `pub fn hybrid_verify(pk: &HybridPublicKey, obj_type: &str, body_cbor: &[u8], sig: &HybridSignature) -> Result<(), CryptoError>` (verifier always enforces hybrid from caller's `HybridPublicKey`, never from object `alg`; rejects unknown `alg`, high-S ECDSA, invalid ML-DSA-65, wrong context, or wrong lengths).
- RFC 9180 HPKE with `hpke::kem::XWing` (`hpke 0.15.3`, `mlkem` + `x25519`, `HkdfSha256`, `ChaCha20Poly1305`) — **no bespoke KEM→HKDF→AEAD composition** (`SD-6`, `SD-Q3`):
  - `hpke_seal_base(recipient: &XWingPublicKey, info: &[u8], aad: &[u8], pt: &[u8]) -> Result<HpkeCiphertext, CryptoError>`
  - `hpke_open_base(sk: &XWingKeypair, info: &[u8], aad: &[u8], env: &HpkeCiphertext) -> Result<Zeroizing<Vec<u8>>, CryptoError>`
  - `hpke_seal_psk(recipient: &XWingPublicKey, psk: &[u8; 32], psk_id: &[u8], info: &[u8], aad: &[u8], pt: &[u8]) -> Result<HpkeCiphertext, CryptoError>`
  - `hpke_open_psk(sk: &XWingKeypair, psk: &[u8; 32], psk_id: &[u8], info: &[u8], aad: &[u8], env: &HpkeCiphertext) -> Result<Zeroizing<Vec<u8>>, CryptoError>`
- Keep PLC-facing `did:key` strictly classical P-256/K-256; encode ML-DSA-65 (1,952 B) and X-Wing public keys in typed base64url strings (`mldsa65:<b64>`, `xwing:<b64>`).

**Named failing-first & adversarial tests:**
- `hybrid_sign_verify_roundtrip_and_context_binding` (tampered ECDSA only, tampered ML-DSA only, wrong `obj_type` context, cross-type ECDSA replay, high-S ECDSA, unknown `alg`, wrong `pq_sig` length)
- `hpke_xwing_base_and_psk_roundtrip_and_tamper_rejected` (wrong AAD, wrong `info`, wrong PSK, flipped ciphertext byte, flipped `enc` byte)
- `device_client_config_negotiates_x25519mlkem768` (asserts first offered key share is `X25519MLKEM768` and completes loopback handshake with `rustls` server)

**Steps:**
- [ ] Verify `ml-dsa` and `spake2` crate release status and KATs (FIPS 204 for `ml-dsa`; RFC/crate KATs for `spake2`) or document any blocker if KATs fail.
- [ ] Write the failing tests above first, then implement `pq.rs` and device `ClientConfig` pinning.
- [ ] Run `cargo mutants -p pdsswarm-core -f crates/core/src/pq.rs` (zero unexplained survivors).
- [ ] Commit `feat(core,device): hybrid ES256+ML-DSA-65, RFC 9180 HPKE X-Wing, and pinned device TLS`.

---

### Task 2 (`crates/core`): Chained `DeviceList` v3, hybrid `Lease` v2 & `Release` v2 (`holder_pq`), and promotion safety in `LeaseState`

**Files:**
- Modify: `crates/core/src/devices.rs`, `crates/core/src/lease.rs`
- Create: `crates/core/tests/devices_v3.rs`, `crates/core/tests/lease_v2.rs`

**Interfaces:**
- `pub const DEVICE_LIST_V3_TYPE: &str = "pdsswarm.device-list.v3";`
- `pub struct DeviceV3`:
  - `pub id: String` (equals `vault.vault_id`; **no `name` field** in the signed list — `SD-16`)
  - `pub control_key: String` (P-256 `did:key`)
  - `pub control_key_pq: String` (`mldsa65:<b64>`)
  - `pub rotation_key: Option<String>` (**Watchtower `WT-R2-3`**; P-256 `did:key` in PLC `rotationKeys`, or `None` for `Follower` devices)
  - `pub rotation_key_pq: Option<String>` (`mldsa65:<b64>` paired with `rotation_key`)
  - `pub kem_key: String` (`xwing:<b64>` for RFC 9180 HPKE sync & rotation fan-out)
  - `pub added_at: u64` (unix µs)
- `pub struct DeviceListV3Body`: `$type`, `did`, `version: u64`, `devices: Vec<DeviceV3>`, `lease_key: String`, `lease_key_pq: String`, `issuer: String`, `issuer_pq: String`, `sig_alg: String` (`"ES256+ML-DSA-65"`).
- `pub struct DeviceListV3 { pub body: DeviceListV3Body, pub sig: Vec<u8>, pub pq_sig: Vec<u8> }` (`pq_sig` required, no `Option`).
- **Chained PQ anchoring (`SD-1`, `SD-R2-1`):**
  - `pub enum PqAnchor<'a> { Previous(&'a DeviceListV3), PinnedPrimaryHash([u8; 32]), PairingTranscript(&'a str) }` (no `TofuV2Upgrade` on the runtime: existing deployments upgrade to `0.5.0` via rebuild or failover setting `PDSSWARM_PRIMARY_PQ_HASH`; v2→v3 local upgrade happens strictly device-side on the primary).
  - Phrase recovery (`SD-R2-1`, spec `3637fc7`): **always** builds a fresh runtime provisioned with the new device's `PDSSWARM_PRIMARY_PQ_HASH` anchor — no `PqAnchor::Recovery` TOFU path exists.
  - `DeviceListV3::verify(&self, rotation_keys: &[String], anchor: PqAnchor<'_>, now: u64) -> Result<(), DeviceListError>`:
    1. Classical checks: unique `id`, unique `control_key`, unique non-`None` `rotation_key`, `issuer == rotation_keys[0]`, `sig` verifies under `issuer`.
    2. Self-consistency check (in **every** anchor case): `self.body.issuer_pq` MUST equal the issuing device's `rotation_key_pq` inside `self.body.devices`.
    3. PQ chain check:
       - `Previous(prev)`: find the device in `prev` whose `rotation_key == Some(&self.body.issuer)`. Its `rotation_key_pq` MUST equal `Some(&self.body.issuer_pq)` (a device's PQ key changes only via a list signed by its previous PQ key or by the primary's pinned PQ key). Verify `pq_sig` under that pinned key with FIPS 204 context `DEVICE_LIST_V3_TYPE`.
       - `PinnedPrimaryHash(h)`: `SHA256(self.body.issuer_pq) == h` (fresh runtime provisioned with `PDSSWARM_PRIMARY_PQ_HASH`, and reused-bucket stored v3 adoption check), then verify `pq_sig`.
       - `PairingTranscript(pq)`: `self.body.issuer_pq == pq` (anchored by the QR pairing secret `k` / PAKE transcript), then verify `pq_sig`.
    4. Device-side ratchet (`SD-Q6`): `LeaseState` never accepts a v2 list once it holds a v3 list.
- `DeviceListV3::other_rotation_keys(&self, self_id: &str) -> Vec<String>` (feeds Watchtower `WT-R2-3`).
- `DeviceListV3::is_primary(&self, device_id: &str) -> bool` (checks `devices.iter().find(|d| d.id == device_id)` has `rotation_key.as_deref() == Some(body.issuer.as_str())`).
- `LeaseV2` (`pdsswarm.lease.v2`): adds required `lease_key_pq` check, required `holder_pq: String` (`SD-5`), `sig_alg`, required `sig`, required `pq_sig` (`SD-10`).
- `ReleaseV2` (`pdsswarm.lease-release.v2`): adds `sig_alg`, required `sig` (repo key, K-256/P-256), and required `pq_sig` (signed by the leased `holder_pq`, or the device's control PQ key for a self-lease, `SD-5`).
- `HandoverOffer` (`pdsswarm.handover-offer.v1`, `SD-R2-2`): `{ did, from_device, to_device, final_epoch, release_cid, expires, sig_alg, sig, pq_sig }`, hybrid-signed by `A`'s lease key (`lease_key` + `lease_key_pq`).
- **Promotion & handover safety in `LeaseState` (`SD-2`, `SD-R2-2`, `SD-R2-4`):**
  - `LeaseState::set_rotation_keys`: when `rotation_keys.first()` changes, clear `mono_deadline = None` (stopping holder signing immediately, matching lease-key change behavior at `lease.rs:540-544`).
  - `LeaseState::accept_handover(&mut self, offer: &HandoverOffer, release: &ReleaseV2, observed_highest_epoch: u64, now: u64) -> Result<(), LeaseError>`: single core gate that ends `B`'s recovered window ONLY when `offer` and `release` both hybrid-verify, `offer.expires > now`, `release.body.epoch == offer.final_epoch`, and `offer.final_epoch == observed_highest_epoch` (the highest epoch `B` observes at the runtime). **Prerequisite:** spec § *The lease protocol* A4-R1 ("a recorded release does not end a window entered after it") must be refined by Claude to carve out this single `accept_handover` gate **before Task 2 starts**. If `accept_handover` refuses for any reason, callers MUST execute a key-rotating op rather than falling back to the recovered window (`SD-R3-1`).
  - *Note (`SD-R2-4`):* The rev-2 60 s PLC freshness bound `F` on renewals is dropped — no window-only promotion path remains, and tying renewals to `plc.directory` would undermine Goal 3 availability during directory outages.

**Named failing-first & adversarial tests:**
- `v3_list_with_unpinned_mldsa_key_refused_even_when_both_sigs_verify` (`SD-1`)
- `v3_list_issuer_pq_must_match_issuing_device_rotation_key_pq` (`SD-R2-1`)
- `v3_list_pinned_primary_hash_mismatch_rejected` (`SD-1`)
- `v3_list_promotion_accepts_previous_secondary_rotation_key_pq` (`SD-1`)
- `v2_downgrade_after_v3_refused` (`SD-Q6`)
- `v3_list_duplicate_id_control_or_rotation_key_refused` & `other_rotation_keys_excludes_self_and_followers`
- `lease_v2_rejects_classical_only_or_pq_only_or_wrong_alg` (`SD-10`)
- `release_v2_requires_both_repo_and_holder_pq_sigs` (`SD-5`)
- `set_rotation_keys_primary_change_stops_holder_signing` (`SD-2`)
- `accept_handover_refuses_mismatched_or_stale_final_epoch` (`SD-R2-2`, plus `lease_wait_props.rs` coverage)

**Steps:**
- [ ] Write the failing tests above first, then implement `devices.rs` and `lease.rs`.
- [ ] Run `cargo mutants -p pdsswarm-core -f crates/core/src/devices.rs -f crates/core/src/lease.rs`.
- [ ] Commit `feat(core): chained DeviceList v3, hybrid Lease/Release v2 with holder_pq, and promotion safety`.

---

### Task 3 (`crates/device`): Multi-key hybrid PQ Vault, `SecureEnclave.MLDSA65` custody, `vault_id` migration, and watchtower-safe `DeviceRole`

**Files:**
- Modify: `crates/device/src/vault.rs`, `crates/device/src/vault/enclave.rs`, `crates/device/src/store.rs`, `crates/device/src/daemon.rs`, `crates/device/src/bin/pdsswarm.rs`
- Modify: Swift helper `pdsswarm-se` (`scripts/build-se-helper.sh` keeps `-target arm64-apple-macos13.0` with `if #available(macOS 26, *)`)
- Create: `crates/device/tests/vault_pq.rs`

**Interfaces:**
- **`vault_id` replaces hardcoded `"mac"` (`SD-16`, `MED-12`):** replace all three hardcoded `"mac"` sites (`daemon.rs:81`, `bin/pdsswarm.rs:228`, `bin/pdsswarm.rs:509`) with `vault.vault_id`. Legacy `"mac"` vaults migrate their `device_id` to `vault.vault_id` during the one-time v2→v3 list re-sign (which already takes one Touch ID). Keep user-visible `device_name` strictly local (or inside sealed sync), never in `DeviceListV3`.
- **Per-key custody with NO silent fallback (`SD-14`, `SD-Q1`):**
  - `pub enum KeyCustody { SecureEnclave, SoftwareKeychain }` recorded per key in `vault.json` and surfaced in `status` / daemon IPC.
  - On macOS 26+ (Apple Silicon): `rotation_pq` (`SecureEnclave.MLDSA65.PrivateKey`, user presence = true) and `lease_pq` (presence = false) live in the Secure Enclave (`if #available(macOS 26, *)`). `control_pq` and X-Wing `kem` stay in `SecretStore` (software keychain, matching the spec's software control keys).
  - Software fallback for `rotation_pq` / `lease_pq` is allowed **only** on macOS < 26 or non-macOS; on macOS 26+ with Secure Enclave, failure to create/access an enclave ML-DSA key returns an explicit error instead of silently downgrading.
  - **One Touch ID per hybrid rotation signature:** add a combined `sign_rotation_hybrid` op to `pdsswarm-se` that signs both the P-256 and ML-DSA-65 halves under one `LAContext` (passing FIPS 204 context via `signature(for:context:)`).
- `Vault::import_repo_key(&self, key: SigningKey, retired: Vec<String>) -> Result<(), VaultError>`
- `Vault::adopt_rotated_repo_key(&self, new_key: SigningKey, expected_did_key: &str) -> Result<(), VaultError>` (atomic secret-store write → `vault.json` rewrite → retire old key, crash-safe like `promote_repo_key`).
- `pub enum DeviceRole { Primary, SecondaryRotation { index: usize }, Follower, Removed }` derived purely from `(watchtower_accepted_plc_rotation_keys, trusted_device_list, vault.vault_id)` (`SD-12`). Never derive role from an unverified/disputed PLC head with a foreign suffix; `Removed` is reported, never acted on destructively while a 72 h override is possible.

**Named failing-first & adversarial tests:**
- `v2_to_v3_migration_keeps_device_listed_migrates_id_and_needs_one_touch_id` (`SD-13`, `SD-16`)
- `cryptokit_mldsa65_verifies_in_rust_with_and_without_context` (`SD-14`, `#[cfg(target_os = "macos")]` gated on macOS 26+)
- `se_fallback_refused_silently_on_macos26_and_custody_recorded` (`SD-14`)
- `role_ignores_disputed_foreign_plc_suffix` (`SD-12`)
- `role_derivation_slots_0_1to3_follower_and_removed`
- `import_repo_key_and_adopt_rotated_repo_key_crash_recovery`

**Steps:**
- [ ] Write failing tests above first, then implement `vault.rs`, `vault/enclave.rs`, `pdsswarm-se`, and the 3 `vault_id` replacements.
- [ ] Run `cargo mutants -p pdsswarm-device -f crates/device/src/vault.rs`.
- [ ] Commit `feat(device): hybrid PQ vault, SecureEnclave.MLDSA65 custody, vault_id migration, and watchtower-safe DeviceRole`.

---

### Task 4a (`crates/runtime`): Runtime `0.5.0`, chained v3 outright, hybrid auth, role-based authority, `holder_pq`, and X-Wing HPKE grants

**Files:**
- Modify: `crates/runtime/src/{auth,control,keyslot,lib}.rs`, `crates/runtime/Cargo.toml` (bump to `0.5.0`)
- Modify: `crates/device/src/provision/image.rs` (`MIN_RUNTIME_VERSION = "0.5.0"`) and provisioning env (`PDSSWARM_PRIMARY_PQ_HASH`)
- Create: `crates/runtime/tests/hybrid_auth_and_roles.rs`

**Interfaces:**
- **Require `DeviceListV3` outright (`SD-Q6`, `SD-R2-1`):** runtime `0.5.0` ignores any legacy v2 `account/devices.json` on boot (including a reused bucket on waiting failover) and requires a fresh v3 registration via `POST /control/v1/devices`.
- **Chained PQ anchor — fail closed everywhere (`SD-1`, `SD-R2-1`):**
  - Runtime reads `PDSSWARM_PRIMARY_PQ_HASH` (SHA-256 hex of primary's `rotation_key_pq`, passed beside `PDSSWARM_MIN_DEVICE_LIST_VERSION` at provisioning over hybrid TLS).
  - **Missing env anchor → fail closed:** if `PDSSWARM_PRIMARY_PQ_HASH` is absent, the runtime refuses **every** v3 registration (and adopts no stored list).
  - **Booting with a stored v3 list (reused bucket):** adopts a stored v3 `account/devices.json` ONLY if `SHA256(stored.body.issuer_pq) == PDSSWARM_PRIMARY_PQ_HASH`; otherwise ignores it and waits for a valid v3 registration.
  - First accepted v3 list validates against `PqAnchor::PinnedPrimaryHash`; every subsequent list validates against `PqAnchor::Previous(current)`. No `TofuV2Upgrade` path exists on the runtime.
- **Hybrid control tokens (`SD-10`):** `alg: "ES256+ML-DSA-65"`, separate `sig` (64 B base64url) and `pq_sig` (3,309 B base64url) fields (~4.5–5 KB `Authorization` header). Verify HTTP and WebSocket (`subscribeRepos`) header limits accept 8 KB+ `Authorization` headers (and note Fly's edge limit check in `live-check-4b`).
- **Role-based control-endpoint authority (`SD-15`):**

| Endpoint | Allowed Caller |
|---|---|
| `POST /control/v1/release` | **Primary only** (called via `LeaseDriver` only) |
| `POST /control/v1/devices` | **Primary only** (self-authenticating v3 list chained to pinned PQ key) |
| `POST /control/v1/hydrate` | **Primary only** |
| `POST /control/v1/activate` | **Primary only** |
| `POST /control/v1/account-state` | **Primary only** |
| `PUT /control/v1/blob/{cid}` | Any listed device (including `Follower`, capped as today; `SD-R2-5`, `3637fc7`) |
| Passkey enrolment/deletion & secrets reset | **Primary only** |
| `POST /control/v1/pair/{session_id}` (create) | **Primary only** |
| `POST /control/v1/write` | Any listed device (including `Follower`; `SD-R2-5`, `3637fc7`) |
| `GET /control/v1/account-state` | Any listed device |
| `GET /xrpc/com.atproto.sync.subscribeRepos` (device slot) | Any listed device |
| `POST /control/v1/sync-box/{device_id}` | Any listed device (sender authenticated) |
| `GET` / `DELETE /control/v1/sync-box/{device_id}[/{msg_id}]` | Recipient `device_id` only |

- **Ephemeral `holder_pq` & X-Wing HPKE grant (`SD-5`, `SD-Q3`):**
  - Runtime generates an ephemeral per-process `XWingKeypair` and ML-DSA-65 `holder_pq` keypair, publishing both (`hpke_pub`, `holder_pq`) in `/control/v1/identity`.
  - `POST /control/v1/grant` switches `keyslot.rs` from classical X25519 HPKE to RFC 9180 HPKE `XWing`, and pins `lease.body.holder_pq` alongside the key.
  - `POST /control/v1/release` returns `ReleaseV2`, signed by both the repo key and `holder_pq`.

**Named failing-first & adversarial tests:**
- `runtime_0_5_ignores_v2_list_in_reused_bucket` (`SD-Q6`)
- `runtime_without_pq_anchor_env_refuses_all_v3_registrations` (`SD-R2-1`)
- `runtime_ignores_stored_v3_list_whose_issuer_pq_misses_env_anchor` (`SD-R2-1`)
- `v3_list_wrong_pinned_pq_hash_rejected` & `v3_list_unpinned_pq_rotation_rejected` (`SD-1`)
- `hybrid_control_token_rejects_classical_only_pq_only_or_unknown_alg` (`SD-10`)
- `hybrid_auth_header_5kb_accepted_on_http_and_firehose_ws` (`SD-10`)
- `follower_cannot_call_release_devices_hydrate_or_activate` (`SD-15`)
- `xwing_hpke_grant_sealing_and_hybrid_release` (`SD-5`, `SD-Q3`)

**Steps:**
- [ ] Write failing tests above first, then implement `auth.rs`, `control.rs`, `keyslot.rs`, `lib.rs`, and `MIN_RUNTIME_VERSION`.
- [ ] Run `cargo mutants -p pdsswarm-runtime -f crates/runtime/src/auth.rs -f crates/runtime/src/control.rs -f crates/runtime/src/keyslot.rs`.
- [ ] Commit `feat(runtime): runtime 0.5.0 chained v3 auth, role gating, holder_pq, and X-Wing HPKE grants`.

---

### Task 4b (`crates/runtime`): Capability-gated pairing mailbox & recipient-gated sync box (`pair.rs`)

**Files:**
- Create: `crates/runtime/src/pair.rs`, `crates/runtime/tests/device_sync_endpoints.rs`
- Modify: `crates/runtime/src/{lib,control}.rs` (mount routes)

**Interfaces:**
- **Capability-gated pairing mailbox (`SD-3`, `SD-Q2`):**
  - `POST /control/v1/pair/{session_id}` (Primary auth): creates a session storing `pair_token_hash = SHA256(pair_token)` (where `pair_token = HKDF-SHA256(k, "pdsswarm.pair.mailbox-cap" ‖ session_id)` — `k` itself never touches the runtime!). TTL 5 min, max 8 active sessions.
  - `POST /control/v1/pair/{session_id}/join` (capability header `X-Pair-Cap: <pair_token>`, no device auth required so unlisted `B` can post): stores opaque `JoinRequest` ciphertext (`<= 64 KiB`, write-once).
  - `GET /control/v1/pair/{session_id}/join` (Primary auth): reads `JoinRequest`.
  - `POST /control/v1/pair/{session_id}/bundle` (Primary auth): stores opaque `SyncBundle` ciphertext (`<= 64 KiB`, write-once).
  - `GET /control/v1/pair/{session_id}/bundle` (capability header `X-Pair-Cap: <pair_token>`): single-read consumption, then deletes session.
- **No-camera PAKE mailbox slots (`SD-R2-7`):**
  - `POST /control/v1/pair/{session_id}/pake/a` (Primary auth, write-once, `<= 4 KiB`) and `GET /control/v1/pair/{session_id}/pake/a` (unauthenticated, guarded by 128-bit `session_id`).
  - `POST /control/v1/pair/{session_id}/pake/b` (unauthenticated, **strictly write-once — one attempt per session**, so neither an attacker nor a malicious runtime can brute-force the typed code online, `<= 4 KiB`) and `GET /control/v1/pair/{session_id}/pake/b` (Primary auth).
- **Recipient-gated sync box (`SD-6`, `SD-7`):**
  - `POST /control/v1/sync-box/{device_id}` (any listed device auth): stores opaque HPKE ciphertext (`<= 64 KiB`, max 16 queued per recipient).
  - `GET /control/v1/sync-box/{device_id}` & `DELETE /control/v1/sync-box/{device_id}/{msg_id}` (authenticated strictly as `device_id`).
- Runtime never holds any device's private key, KEM private key, pairing secret `k`, or plaintext `SyncBundle`.

**Named failing-first & adversarial tests:**
- `unlisted_joiner_posts_with_pair_capability_and_wrong_cap_rejected` (`SD-3`)
- `mailbox_holds_join_and_bundle_single_read_and_enforces_ttl_and_caps` (`SD-3`)
- `pake_b_slot_is_strictly_write_once_blocking_online_guessing` (`SD-R2-7`)
- `sync_box_rejects_other_device_reads_and_deletes` (`SD-6`)
- `sync_box_enforces_64kib_and_16_msg_caps`

**Steps:**
- [ ] Write failing tests above first, then implement `pair.rs` and wire routes.
- [ ] Run `cargo mutants -p pdsswarm-runtime -f crates/runtime/src/pair.rs`.
- [ ] Commit `feat(runtime): capability-gated pairing mailbox and recipient-gated sync box`.

---

### Task 5a (`crates/device`): Signed-then-sealed envelopes & pairing workflow (`sync/envelope.rs`, `sync/pair.rs`)

**Files:**
- Create: `crates/device/src/sync/{mod,envelope,pair}.rs`, `crates/device/tests/pair.rs`
- Modify: `crates/device/src/{store,lib}.rs` (add `pair_journal` and `sync_counters` tables)

**Interfaces:**
- **Signed-then-sealed envelope (`SD-6`, `SD-Q3`):**
  - Inner `SyncEnvelopeBody`: `{ $type, did, sender_id, recipient_id, recipient_kem_key, counter: u64, list_version: u64, body }`.
  - Signed by sender's hybrid control key (`ES256+ML-DSA-65`, FIPS 204 context `$type`).
  - Sealed via RFC 9180 HPKE `XWing`: **PSK mode** (`psk = k`, `psk_id = session_id`) during pairing (`JoinRequest`, `SyncBundle`); **Base mode** post-pairing (fan-out, ack, `seq_marks`, retirement).
  - Recipient verifies sender is in its trusted local `DeviceListV3` (or pairing transcript for `B`'s first bundle), checks `recipient_id` & `recipient_kem_key` match its vault, and persists `last_counter` per sender in `sync_counters` (`SD-R2-6`, `SD-R3-3`):
    - **Cumulative acks:** `SyncAck { did, sender_id, through_counter: u64, sig, pq_sig }`.
    - Strictly greater `counter > last_counter` → apply envelope, advance `last_counter = counter`, send `SyncAck { through_counter: last_counter }`.
    - Any authenticated envelope with `counter <= last_counter` → apply **no** side effects and re-send `SyncAck { through_counter: last_counter }` (never returns a replay error that strands earlier unacked rows).
- **Pairing flow (`SD-3`, `SD-Q2`, `SD-Q7(b)`, `SD-R2-7`):**
  - Primary `A` generates 128-bit `session_id`, ephemeral `XWingKeypair`, and 256-bit pairing secret `k`. Registers `pair_token_hash` on mailbox and outputs QR `{did, runtime_url, session_id, a_kem_pub, k, exp}` (`k` never touches runtime).
  - **No-camera path (`SD-R2-7`):** devices exchange RustCrypto `spake2` messages through the write-once `/control/v1/pair/{session_id}/pake/{a,b}` slots using a short typed code (at least 8 digits), derive the 32-byte `k` via HKDF-SHA256, derive `pair_token` for `X-Pair-Cap`, and run the exact same HPKE PSK `/join` + `/bundle` exchange. (Optional UX confirmation code binds DID, role, full key sets, and session; **zero security rests on it**.)
  - `B` generates its vault keys (rotation P-256 + PQ, lease P-256 + PQ, control P-256 + PQ, X-Wing `kem_key`, `vault_id`), signs & seals `JoinRequest` (including optional hardware attestation summary) with HPKE PSK mode under `k`, and POSTs using `X-Pair-Cap: pair_token`.
  - `A` opens `JoinRequest`, displays `B`'s local name, requested role (`Rotation` if `rotationKeys.len() - 1 < 4` else `Follower`), and attestation. On approval + one Touch ID:
    1. If `Rotation`: submits PLC op inserting `B`'s P-256 `rotation_key` **below `A` and above the offline recovery key** (which stays last). For non-loopback PLC, IPC returns `{status: "awaiting_terminal_confirmation", op_cid}` until Goal 8 replaces `/dev/tty` (`SD-17`).
    2. Signs and pushes `DeviceListV3` (including `B`'s keys, no `name` field).
    3. Builds `SyncBundle` (repo signing key + retired keys + `DeviceListV3` + deployment pointer + optional signed `seq_marks` + **opt-in provider credentials** if user enabled `SD-Q7(b)`), signs & seals with HPKE PSK mode to `B`'s `kem_key`, and posts to `/control/v1/pair/{session_id}/bundle`.
- **Durable `pair_journal` stages (`SD-9`):**
  1. `Invited { session_id, exp }`
  2. `JoinVerified { session_id, b_device }`
  3. `PlcSubmitted { op_cid }` (skipped for `Follower`)
  4. `ListPushed { version }`
  5. `BundleDelivered { session_id }`
  6. `Completed` (journal cleared)

**Named failing-first & adversarial tests:**
- `pair_two_devices_over_mailbox_with_opt_in_provider_creds` (`SD-Q7`)
- `compromised_runtime_forging_sync_bundle_or_swapping_kem_key_rejected` (`SD-3`, `SD-6`)
- `replayed_sync_envelope_rejected_by_counter` (`SD-6`)
- `pair_fifth_device_becomes_follower_keeping_recovery_key_last`
- `pair_ipc_reports_awaiting_terminal_confirmation_for_non_loopback_plc` (`SD-17`)
- `no_camera_pake_rejects_wrong_code_and_blocks_key_substitution` (`SD-3`)

**Steps:**
- [ ] Write failing tests above first, then implement `sync/envelope.rs`, `sync/pair.rs`, and journal tables.
- [ ] Run `cargo mutants -p pdsswarm-device -f crates/device/src/sync/envelope.rs -f crates/device/src/sync/pair.rs`.
- [ ] Commit `feat(device): signed-then-sealed HPKE envelopes and QR-secret/PAKE pairing`.

---

### Task 5b (`crates/device`): Follower join & multi-device `attach` (`SD-4`)

**Files:**
- Modify: `crates/device/src/attach.rs`
- Create: `crates/device/src/sync/join.rs`, `crates/device/tests/follower_join.rs`

**Interfaces:**
- Keep `attach`, rebuild, and `hydrate_only` strictly **primary-only** (`attach.rs:363`, `:650` unchanged — `SD-4`).
- Add separate `follower_join`: takes opened & sender-verified `SyncBundle`, verifies `DeviceListV3` against **watchtower-accepted PLC state** + `PqAnchor::PairingTranscript` (`SD-1`, `SD-12`), calls `vault.import_repo_key`, stores opt-in provider creds if present (`SD-Q7`), records deployment pointer, and starts following/replicating/watchtower — **never** signs lists, hydrates, or leases.
- Update `list_is_current` in `attach.rs`: remove `devices.len() == 1`; accept the stored `DeviceListV3` when it names this device with this vault's keys, its issuer and lease key are this vault's, and it verifies under the pinned PQ chain. Whenever `attach` must re-sign, **reuse all existing devices from the stored list** instead of writing `vec![this_device]`.

**Named failing-first & adversarial tests:**
- `rebuild_after_pairing_keeps_second_device_and_needs_no_touch_id` (`SD-4`)
- `follower_cannot_run_primary_attach_or_hydrate` (`SD-4`)
- `follower_join_rejects_bundle_against_disputed_plc_head` (`SD-12`)

**Steps:**
- [ ] Write failing tests above first, then implement `sync/join.rs` and `attach.rs` changes.
- [ ] Run `cargo mutants -p pdsswarm-device -f crates/device/src/attach.rs -f crates/device/src/sync/join.rs`.
- [ ] Commit `feat(device): separate follower join and multi-device list preservation in attach`.

---

### Task 5c (`crates/device`): Durable primary outbox & failover-proof repo-key fan-out (`sync/outbox.rs`, `SD-7`)

**Files:**
- Create: `crates/device/src/sync/outbox.rs`, `crates/device/tests/fanout_outbox.rs`
- Modify: `crates/device/src/{store,daemon}.rs`, `crates/device/src/provision/failover.rs`

**Interfaces:**
- Persist `sync_outbox` rows `(msg_id, recipient_id, counter, target_atproto_key, envelope_bytes, created_at, acked_at)` in the primary's SQLite store.
- Whenever the primary rotates the repo key (including fast failover), it queues a signed-then-sealed envelope for every other listed device in `sync_outbox` and posts to `/control/v1/sync-box/{recipient_id}`.
- After **every** hydrate, provision, rebuild, and fast failover, the primary re-posts all unacked `sync_outbox` envelopes until the recipient sends a hybrid-signed cumulative `SyncAck { through_counter }`; receiving it marks **every** row for that recipient with `counter <= through_counter` as acked (`SD-R3-3`).
- `status` and daemon IPC show `"device <id> lacks repo key <did:key:...>"` for every unacked row.
- A secondary halted on an unknown PLC `atproto` key automatically lifts its halt once a verified fan-out envelope matching that exact PLC key arrives and `vault.adopt_rotated_repo_key` succeeds.
- Optional signed `seq_marks` hint (`SD-16`): accepted as `max(local, incoming)` only from a sender in trusted local `DeviceListV3` and bounded by the existing beyond-clock check.

**Named failing-first & adversarial tests:**
- `fast_failover_while_secondary_offline_then_secondary_adopts_key_from_new_runtime` (`SD-7`)
- `two_lost_acks_then_repost_acks_both_rows` (`SD-R3-3`)
- `status_reports_pending_repo_key_delivery` (`SD-7`)
- `forged_seq_mark_or_beyond_clock_hint_rejected` (`SD-6`, `SD-16`)

**Steps:**
- [ ] Write failing tests above first, then implement `sync/outbox.rs` and failover/follower wiring.
- [ ] Run `cargo mutants -p pdsswarm-device -f crates/device/src/sync/outbox.rs`.
- [ ] Commit `feat(device): durable primary outbox and failover-proof repo-key fan-out`.

---

### Task 5d (`crates/device`): Primary promotion — unplanned one-op & planned handover (`sync/promote.rs`, `SD-2`)

**Files:**
- Create: `crates/device/src/sync/promote.rs`, `crates/device/tests/promote.rs`
- Modify: `crates/device/src/{store,lease_driver}.rs`

**Interfaces:**
- Allowed only for `DeviceRole::SecondaryRotation`; refused for `Follower`. Checks watchtower hold is clear.
- **Unplanned promotion (primary lost — `SD-2`, `SD-R2-3`):**
  1. One PLC op (one Touch ID + `/dev/tty` gate for non-loopback) moving `B` to `rotationKeys[0]`, **removing lost `A`**, and **rotating `verificationMethods.atproto`** to a fresh repo key `K2`.
  2. Wait until the directory **confirms** the op (`PlcConfirmed` stage — never lease before confirmation).
  3. Immediately sign & push `DeviceListV3` (anchored to `A`'s previous list containing `B`'s `rotation_key_pq`) to `R1` if reachable — **never** wait until after a lease window.
  4. Queue the new repo key in `sync_outbox` for all surviving devices (`SD-7`).
  5. Lease immediately (every earlier lease is dead under the confirmed rotated `atproto` key).
- **Reclaim (72 h override against a listed device's unplanned promotion — `SD-R2-3` `3637fc7`, `SD-R3-2`):**
  - `A` cannot register its list on `R2` because `R2`'s `Previous(current)` list removed `A`. Instead, reclaim follows the same fresh-runtime model as recovery (`SD-R2-1`):
    1. Submit PLC op putting `A` first, keeping `B`, and rotating `atproto` to a **fresh `K3`** (never restoring `K1`).
    2. Wait for `PlcConfirmed`.
    3. Read `R2`'s tail with `getRepo` (verified under `K2`) and re-sign its head under `K3` before hydrating (spec § Provisioning).
    4. Provision a **fresh runtime** under `A`'s new `PDSSWARM_PRIMARY_PQ_HASH` anchor.
    5. Push `DeviceListV3`, queue `K3` in `sync_outbox` for `B` and survivors, and begin leasing.
  - Reclaim requires provider credentials (`SD-Q7`); without them, `status` names the command to re-enter them.
- **Planned promotion (`A` reachable — `SD-2`, `SD-R2-2`, `SD-R3-1`):**
  1. `A` journals `HandedOver { final_epoch, b_device, expires }` **before** sending `HandoverOffer`, and from then issues **nothing** (renewals included) until either (a) `B`'s PLC reorder op is confirmed (demoting `A`), or (b) **`expires + margin`** passes **and** reading the PLC log afresh shows `B`'s op is absent (then `A` journals `HandoverCancelled`).
  2. `A` releases the runtime lease (`ReleaseV2` with `release.body.epoch == final_epoch`) and sends the hybrid-signed `HandoverOffer` (journalling the impending reorder so `A`'s watchtower records it as expected and does not alarm).
  3. `B` submits the planned PLC reorder op (keeping `A` at `[1]`, no repo-key rotation) **only while `now < offer.expires − margin`** (with `margin >=` directory confirmation timeout). If `B` resumes after a crash past `offer.expires − margin`, `B` discards the signed op unsent.
  4. Once `PlcConfirmed`, `B` pushes `DeviceListV3` immediately and calls `LeaseState::accept_handover(offer, release, observed_highest_epoch, now)` (spec A4-R1 refined before Task 2). **If `accept_handover` refuses for any reason, `B` never relies on the recovered window:** its next step is a key-rotating op (the unplanned discipline), leasing only after that rotation op is confirmed (`PlcConfirmed`).
- **Durable journals (`SD-9`, `SD-R2-2`, `SD-R2-3`, `SD-R3-1`, `SD-R3-2`):**
  - `promote_journal` on `B`:
    1. `Planned { handover_id, expires }` or `Unplanned { new_repo_key_did }`
    2. `PlcSubmitted { op_cid }` (on resume past `expires − margin` for `Planned`, discard unsent)
    3. `PlcConfirmed { op_cid }`
    4. `RepoKeyAdopted` (unplanned only, or if `accept_handover` refused and triggered rotation)
    5. `ListPushed { version }`
    6. `OutboxQueued` (unplanned only)
    7. `Completed`
  - `promote_journal` on `A` (planned handover): `HandedOver { final_epoch, b_device, expires }` → `Demoted` (or `HandoverCancelled` only after `expires + margin` with op absent in fresh log read).
  - `reclaim_journal` on `A` (`SD-R3-2`):
    1. `Started { k3_pending }`
    2. `PlcSubmitted { op_cid }`
    3. `PlcConfirmed { op_cid }`
    4. `TailAdopted` (`getRepo` verified under `K2`, head re-signed under `K3`)
    5. `Provisioned` (fresh runtime with `A`'s new `PDSSWARM_PRIMARY_PQ_HASH`)
    6. `ListPushed { version }`
    7. `OutboxQueued` (`K3` queued to `B` and survivors)
    8. `Completed`

**Named failing-first & adversarial tests:**
- `stale_old_primary_renewal_after_promotion_cannot_produce_two_signers` (`SD-2`)
- `handed_over_old_primary_refuses_all_issuance_including_renewals` (`SD-R2-2`)
- `late_planned_op_after_handover_expiry_never_leaves_two_signers` (`SD-R3-1`)
- `planned_handover_promotes_without_repo_rotation_and_no_watchtower_alarm` (`SD-2`, `SD-8`)
- `unplanned_promotion_rotates_atproto_removes_lost_primary_and_pushes_list_immediately` (`SD-2`, `SD-R2-3`)
- `override_of_unplanned_promotion_rotates_to_fresh_key_and_keeps_r2_tail` (`SD-R2-3`, `3637fc7`)
- `reclaim_provisions_fresh_anchor_and_r2_refuses_a_list` (`SD-R3-2`)
- `follower_cannot_promote`

**Steps:**
- [ ] Write failing tests above first, then implement `sync/promote.rs`.
- [ ] Run `cargo mutants -p pdsswarm-device -f crates/device/src/sync/promote.rs`.
- [ ] Commit `feat(device): one-op unplanned and handover planned primary promotion`.

---

### Task 5e (`crates/device`): Device removal (`sync/remove.rs`, `SD-9`, `SD-Q5`) & fresh-runtime recovery (`SD-12`, `SD-R3-4`)

**Files:**
- Create: `crates/device/src/sync/remove.rs`, `crates/device/tests/remove_and_recover.rs`
- Modify: `crates/device/src/{store,recovery,identity,attach}.rs` (`identity::recover` and `attach::join`), provision entry point (`crates/device/src/provision/*`)

**Interfaces:**
- Requires `Primary` role + Touch ID + `/dev/tty` confirmation for non-loopback PLC. Never removes the last device key or the offline recovery key.
- **`--compromised` is the default (`SD-Q5`).** `--retired` (skips repo-key rotation) is allowed **only** when either:
  1. the departing device participates (zeroizes its vault and submits a hybrid-control-signed `RetirementStatement`), **or**
  2. the user explicitly confirms the departing device is in hand and wiped.
- **Strict journalled removal order (`remove_journal`, `SD-9`):**
  1. `Started { target_id, mode, new_repo_key_did }`
  2. `ListPushed { version }` — sign & push `DeviceListV3` **without** the target **before** touching PLC (cuts runtime tokens immediately and makes the target's key foreign to watchtower).
  3. `PlcSubmitted { op_cid }` — remove target's slot from `rotationKeys`, and for `--compromised`, rotate `verificationMethods.atproto` in the same op.
  4. `OutboxQueued` — for `--compromised`, adopt new repo key and queue it in `sync_outbox` for surviving devices (`SD-7`).
  5. `Completed`
- **No live env bump (`SD-9`):** do NOT update `PDSSWARM_MIN_DEVICE_LIST_VERSION` on running Machines; the bucket already orders lists by version CAS, and the next provision passes the store's version.
- **Recovery interplay & fresh-runtime recovery (`SD-12`, `SD-R2-1` `3637fc7`, `SD-R3-4`):**
  - Replace `attach::join`'s old "join running runtime and reset account" path (which the old runtime's anchor now refuses): `identity::recover` + `attach::join` **provision a fresh runtime** with the recovered device's new `PDSSWARM_PRIMARY_PQ_HASH` anchor and adopt the old runtime's repo via `getRepo` under the existing "accepted under past keys" rule (spec § Creating a new account).
  - Because a recovered device is new and holds no synced credentials, the recovery flow asks for cloud and DNS provider credentials (or re-pairing) as an app-drivable step.
  - Document in CLI help, IPC hints, and runbooks: prefer `device promote` over phrase `recover` whenever a rotation device survives; after phrase recovery, surviving devices see `ForeignRecovery` and must re-pair.

**Named failing-first & adversarial tests:**
- `remove_compromised_cuts_list_before_plc_and_fans_out_new_repo_key` (`SD-9`)
- `remove_retired_requires_signed_retirement_or_in_hand_confirm` (`SD-Q5`)
- `remove_refuses_last_device_or_recovery_key`
- `phrase_recovery_provisions_fresh_runtime_with_new_anchor_and_old_runtime_refuses_list` (`SD-R3-4`)
- `recovery_evicts_secondary_and_re_pair_restores_it` (`SD-12`)

**Steps:**
- [ ] Write failing tests above first, then implement `sync/remove.rs` and recovery messaging.
- [ ] Run `cargo mutants -p pdsswarm-device -f crates/device/src/sync/remove.rs`.
- [ ] Commit `feat(device): journalled device removal and recovery interplay`.

---

### Task 5f (`crates/device`): Watchtower `WT-R2-3` + `SD-8` dangerous-op hold & daemon/IPC wiring

**Files:**
- Modify: `crates/device/src/{daemon,lease_driver}.rs`, `crates/device/src/bin/pdsswarm.rs`, watchtower `check_once` / `evaluate_log` (from `G3`)
- Create: `crates/device/tests/watchtower_multidevice.rs`

**Interfaces:**
- Pass `trusted_device_list.other_rotation_keys(&vault.vault_id)` into watchtower `evaluate_log` (`WT-R2-3`), trusting **only** the local store's `DeviceListV3`.
- **`SD-8` (spec `66b18e0`):**
  - Routine op by another listed device (e.g., adding a new device without changing `[0]` or removing this device) → `WatchFinding::DeviceSignedOp` (shown in status, **no hold**).
  - Dangerous op by another listed device that **changes `rotationKeys[0]`** (unplanned self-promotion) OR **removes or demotes this device** (without a journalled planned handover) → **triggers the watchtower hold**, raises a push alert via `WatchtowerNotifier`, and offers the 72 h override (explaining that `B` promoted because `A` was unreachable, rotating to a fresh `K3` and adopting `R2`'s tail per `SD-R2-3` / `3637fc7`).
- Secondary online writes go through `/control/v1/write` authenticated by the secondary's hybrid control key; `LeaseDriver` strictly checks `DeviceRole::Primary` before issuing any lease, renewal, or takeover (`SD-Q4`).
- Expose structured JSON daemon IPC for every subcommand (`device invite`, `device join`, `device approve`, `device list`, `device promote`, `device remove`, `device status`, including per-key custody and pending outbox state, plus `awaiting_terminal_confirmation` when tty gate applies).

**Named failing-first & adversarial tests:**
- `watchtower_routine_other_device_op_shows_in_status_without_hold` (`WT-R2-3`)
- `watchtower_other_device_self_promotion_or_removal_triggers_hold_and_push_alert` (`SD-8`)
- `secondary_online_write_succeeds_and_never_issues_lease` (`SD-Q4`)

**Steps:**
- [ ] Write failing tests above first, then wire watchtower, `LeaseDriver`, daemon, and CLI/IPC.
- [ ] Run `cargo mutants -p pdsswarm-device -f crates/device/src/lease_driver.rs`.
- [ ] Commit `feat(device): watchtower WT-R2-3, SD-8 dangerous-op hold, and multi-device IPC`.

---

### Task 6: Cross-workflow e2e integration, full journal crash sweeps, live hybrid-TLS check, guard & mutants

**Files:**
- Create: `crates/device/tests/second_device_e2e.rs`
- Modify: `docs/runbooks/live-check-4b.md` (or current live-check runbook — add Ian-only hybrid-TLS group check)

**Tests & Verification:**
- Full multi-device lifecycle e2e test: pair (`A` + `B`) → rebuild `A` (keeps `B`, no Touch ID) → online writes from `B` → fast failover while `B` offline → `B` comes online and adopts new repo key from new runtime's outbox → planned handover (`A` ↔ `B`) → unplanned promotion → compromised removal.
- **Full crash sweeps (`support/sweep.rs` style)** killing and restarting at every journal stage boundary of `pair_journal` (stages 1–6), `promote_journal` on `B` (stages 1–7, including `PlcConfirmed`, **plus killing `B` at `PlcSubmitted` and resuming after `offer.expires`** per `SD-R3-1`), `promote_journal` on `A` (immediately after journaling `HandedOver`), `reclaim_journal` (stages 1–8, `SD-R3-2`), and `remove_journal` (stages 1–5) (`SD-9`, `SD-R2-2`, `SD-R2-3`).
- **Ian-only live check (`SD-11`):** add step to `live-check-4b` recording the TLS key-exchange group actually negotiated against Fly edge (and verifying 5 KB `Authorization` headers pass Fly's edge), plc.directory, and provider APIs. Note any peer that does not offer `X25519MLKEM768`.
- Run `scripts/tranche-guard.sh <base> HEAD` and `cargo mutants` (zero unexplained survivors) across all fork-critical / crypto-critical files listed in Global Constraints.
- Commit `test(device): two-device e2e lifecycle, journal crash sweeps, and live hybrid-TLS check`.

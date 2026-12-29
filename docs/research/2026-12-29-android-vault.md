# Android Vault Feasibility Note (`G8`)

**Date:** 2026-12-29 · **Status:** Research only (no client code; the macOS signed app remains first per Goal 8).

## 1. Executive Verdict

An Android `pdsswarm` vault is **feasible and maps cleanly** onto the existing `crates/device` architecture with zero protocol changes to `did:plc`, the lease protocol, or `WatchtowerNotifier`:

| `pdsswarm` abstraction | Android mapping | Fit & main caveat |
|---|---|---|
| `HardwareKeys` (`vault.rs`) — rotation key (`presence = true`) | Android Keystore / StrongBox P-256 + `BiometricPrompt.CryptoObject` | Strong fit. Requires foreground `FragmentActivity` for biometric prompt — matches our design where only user-initiated PLC/device-list ops touch the rotation key. |
| `HardwareKeys` (`vault.rs`) — lease key (`presence = false`) | Android Keystore / StrongBox P-256 (`setUserAuthenticationRequired(false)`) | Strong fit; usable in background if Android ever acts as primary (though Doze makes mobile a poor always-on renewer). |
| `SecretStore` (`vault.rs`) — repo key, control key, PQ software keys | App-private storage encrypted with a StrongBox/TEE AES-256-GCM master key (Tink / direct Keystore) | Strong fit. Must disable Android Auto Backup (`allowBackup="false"`) so keys never reach Google Drive (spec Anti-Goal). |
| `normalize_der` (`core/src/crypto.rs`) | Reused verbatim on JCA `SHA256withECDSA` output | Exact match with macOS `EnclaveSigner`. |
| `WatchtowerNotifier` (`watchtower/notifier.rs`) | FCM (high-priority on confirmed change only) + `WorkManager`, or **UnifiedPush** for de-Googled devices | Essential on Android because Doze/Standby prevents reliable 5-min local polling. |
| Rust ↔ Kotlin bridge | **UniFFI** compiling `pdsswarm-device` for `aarch64-linux-android` | Standard Rust mobile pattern; `rusqlite` bundled and `reqwest`/`rustls` cross-compile cleanly. |

**Three primary constraints to design for:**
1. **StrongBox fragmentation:** Not every Android phone ships a dedicated StrongBox secure element; always fall back to TEE-backed Keystore cleanly and surface the tier in pairing/status UI.
2. **Foreground prompt requirement:** `BiometricPrompt` requires an active UI context; unattended background paths must never touch the rotation key (already guaranteed by our lease-key split).
3. **Aggressive background limits:** Doze Mode, App Standby Buckets, and OEM battery killers force watchtower alerting through `WatchtowerNotifier` (FCM or UnifiedPush) rather than continuous local polling.

---

## 2. Android Keystore & StrongBox for P-256 Keys with User Presence

### Key generation
- API: `KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")` with `KeyGenParameterSpec.Builder`:
  - `PURPOSE_SIGN`, `ECGenParameterSpec("secp256r1")` (P-256), `KeyProperties.DIGEST_SHA256`.
  - **StrongBox:** `setIsStrongBoxBacked(true)` (API 28+, dedicated SE such as Titan M2). Catch `StrongBoxUnavailableException` and retry with `setIsStrongBoxBacked(false)` (TEE-backed KeyMint/Keymaster).
  - **User presence (API 30+):** `setUserAuthenticationRequired(true)` and `setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)` — timeout `0` enforces per-use authentication on every signature (matching macOS Secure Enclave `presence = true`).
  - **Enrollment safety:** `setInvalidatedByBiometricEnrollment(true)` matches high-security wallet defaults, though the UX must warn users that enrolling a new fingerprint invalidates the device's rotation key (requiring re-pairing or recovery). Consider making this explicit in setup notes.
  - **No key export:** Key material never leaves StrongBox/TEE.

### Cryptographic binding via `BiometricPrompt.CryptoObject`
- Pass `Signature.getInstance("SHA256withECDSA")` initialized with the Keystore `PrivateKey` inside `BiometricPrompt.CryptoObject(sig)` to `BiometricPrompt.authenticate(promptInfo, cryptoObject)`.
- Because the hardware token unlocks the exact `Signature` operation, a compromised app UI cannot spoof an auth-success callback to sign an arbitrary PLC operation.
- Unlike macOS's temporary file-handle `pdsswarm-se` helper, Android Keystore keys are natively scoped to the app's Linux UID/signing identity from day one.

### `SecretStore` (software keys: repo key, control key, PQ software keys)
- **Do not use `androidx.security:security-crypto` (`EncryptedSharedPreferences`):** Jetpack deprecated it in favor of direct Android Keystore AES-256-GCM or **Google Tink** (`AndroidKeysetManager`).
- Encrypt each software secret with an Android Keystore AES-256-GCM wrapping key (StrongBox when available, TEE fallback) and store ciphertext in `context.noBackupFilesDir`.
- **Disable cloud backup (critical spec Anti-Goal):** set `android:allowBackup="false"` and configure `android:dataExtractionRules` (`res/xml/data_extraction_rules.xml`) to exclude all vault, SQLite, and Keystore-wrapped files from Google Drive cloud backup and device-to-device cable transfer. (Keys in a readable cloud backup would violate the spec's sovereignty rule.)

---

## 3. DER-to-Low-S Normalization & Signing Hardening

- JCA `Signature.getInstance("SHA256withECDSA")` returns an **ASN.1 DER** signature whose `S` component is **not** guaranteed to be low-S.
- `pdsswarm_core::crypto::normalize_der(KeyAlg::P256, &der)` already parses DER, normalizes `S` to the lower half of the curve order, and emits compact 64-byte `r || s` — identical to `EnclaveSigner` on macOS (`crates/device/src/vault/enclave.rs:205-209`).
- **Verify once, never auto-retry:** Mirror `EnclaveSigner` by verifying the normalized signature against the public key immediately inside `sign()`; if verification fails, return `CryptoError::InvalidSignature` rather than retrying and popping a second biometric prompt.
- **Avoid `SHA256withECDSAinP1363Format`:** Support varies across older OEM Keymaster HALs and StrongBox firmware; standard DER + `normalize_der` is universally supported.

---

## 4. Key Attestation

- Setting `.setAttestationChallenge(challengeBytes)` on `KeyGenParameterSpec.Builder` generates an X.509 certificate chain containing the Android Key Attestation extension (OID `1.3.6.1.4.1.11129.2.1.17`) rooted in Google's Hardware Attestation Root CA (and Remote Key Provisioning / RKP on Android 12+/14+).
- **Offline verification during pairing (`G7` / `C5`):** Pass the pairing `session_id` (or HKDF transcript hash) as the attestation challenge. The primary Mac can verify the chain **offline** against pinned Google root certificates (zero network calls to Google) to inspect:
  - `attestationSecurityLevel` (`StrongBox` vs. `TrustedEnvironment` vs. `Software`),
  - `userAuthType` and `authTimeout` (`0` = per-use),
  - `verifiedBootState` (`Verified`, `SelfSigned`, `Unverified`).
- **Sovereignty caveat (important):** Many privacy-focused Android users run **GrapheneOS** or **LineageOS** (`SelfSigned` custom AVB key, or unlocked bootloader). Attestation should be **advisory and displayed clearly in the pairing approval sheet** (e.g., `"Hardware: StrongBox, Boot: Verified"` or `"Hardware: TEE, Boot: Self-signed (custom OS)"`), **not** a hard refusal blocking sovereign custom-OS phones.

---

## 5. Post-Quantum Availability (ML-KEM-768 & ML-DSA-65, as of late 2026)

| Layer | Android status (2026) | Recommended `pdsswarm` approach |
|---|---|---|
| **TLS 1.3 (`X25519MLKEM768`)** | BoringSSL + Conscrypt (updated via Project Mainline) support hybrid `X25519MLKEM768`. | `pdsswarm-device` uses `rustls` + `aws-lc-rs`, which negotiates `X25519MLKEM768` directly regardless of Android OS version or OEM Conscrypt lag. |
| **ML-DSA-65 signatures (FIPS 204)** | **Android 17 (2026)** introduced native hardware-backed ML-DSA in Android Keystore on supported Tensor/Titan silicon. **Android 11–16** have no Keystore ML-DSA. | Use portable pure-Rust `ml-dsa` in `crates/core` wrapped under StrongBox/TEE AES-256-GCM on Android 11–16 (and older OEM devices). Optionally delegate to Android 17+ Keystore behind the same signer trait when available. |
| **ML-KEM-768 / X-Wing (FIPS 203)** | BoringSSL supports ML-KEM-768/1024; broad OEM Keystore ML-KEM hardware support is still rolling out. | Use portable pure-Rust `ml-kem` / `x-wing` in `crates/core` wrapped under StrongBox/TEE AES-256-GCM. |

---

## 6. Background Execution Limits, Watchtower & `WatchtowerNotifier`

Android's **Doze Mode**, **App Standby Buckets** (`Active`, `Working Set`, `Frequent`, `Rare`, `Restricted` — dropping regular background jobs down to once per day and cutting network access), and OEM task killers (Samsung, Xiaomi, OnePlus) make reliable 5-minute background PLC polling impossible on a stock phone.

This makes the zero-trust **`WatchtowerNotifier`** (`G3-T5`, `crates/device/src/watchtower/notifier.rs`) essential on Android:

1. **FCM path (Play-Services phones):**
   - Because Google penalizes and deprioritizes high-priority FCM messages that do **not** show a user-visible notification, the notifier sends **high-priority FCM only when the PLC head actually changes** (rare, high-value event) and normal-priority messages otherwise.
   - `FirebaseMessagingService.onMessageReceived()` hands off immediately to a `WorkManager` **expedited job** (`setExpedited()`), which calls `handle_wakeup_hint` → direct PLC audit-log fetch and verification. If foreign, it posts a high-priority system alert immediately.
   - A periodic `WorkManager` job runs the `is_notifier_stale` dead-man check (using the notifier's heartbeat timestamp) and performs opportunistic local PLC checks whenever the device is awake/charging.
2. **UnifiedPush path (de-Googled / GrapheneOS / F-Droid phones):**
   - Users can register a **UnifiedPush** distributor (e.g., self-hosted `ntfy` or `NextPush`). The distributor's opaque endpoint URL fits directly into `WatchtowerNotifier`'s `push_target` field with **zero protocol changes**, keeping Android independent of Google FCM for users who choose the highest Independence tier.
3. **Play Store compliance:** Avoid prompting for `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` on Play Store builds (closely policed and frequently rejected outside VoIP/alarm apps).

---

## 7. Joining as a Second Device (`G7` / `C5` Pairing Flow)

1. **Build & bindings:** Cross-compile `pdsswarm-device` to `aarch64-linux-android` via `cargo-ndk` + **UniFFI** bindings, exposing structured JSON commands matching the daemon IPC surface.
2. **Scan QR:** Android app scans the Mac primary's pairing invite QR (`did`, `runtime_url`, `session_id`, `a_kem_pub`).
3. **Generate keys:**
   - StrongBox (or TEE fallback) P-256 rotation key with `setUserAuthenticationParameters(0, ...)` and `setAttestationChallenge(session_id)`.
   - StrongBox/TEE P-256 lease key (no auth).
   - Software `control_key`, `rotation_pq`, `lease_pq`, `control_pq`, and X-Wing `kem_key` wrapped under Keystore AES-256-GCM.
4. **Authenticate:** Send `JoinRequest` (+ optional X.509 attestation chain) sealed to `a_kem_pub` over the runtime mailbox (or LAN). Both screens display and confirm the 6-digit/4-word SAS.
5. **Receive `SyncBundle`:** Primary approves with Touch ID, adds Android's P-256 key to PLC `rotationKeys` (above the offline recovery key), signs `DeviceList` v3 (including Android's `rotation_key`, fulfilling Watchtower `WT-R2-3`), and sends the X-Wing-sealed `SyncBundle`.
6. **Verify & subscribe:** Android opens the bundle, verifies `DeviceList` v3 against PLC directly, imports the repo key, syncs the replica (with an optional mobile blob size cap / Wi-Fi-only toggle), and subscribes to `WatchtowerNotifier` (FCM or UnifiedPush).
7. **Day-to-day role:** Runs as a **secondary rotation-key device** (`rotationKeys[1..3]`): monitors watchtower via push wakeups, proxies online writes through `/control/v1/write`, and keeps an emergency **Promote to Primary** button if the Mac is lost.

---

## 8. Sources

- **Android Developers — Hardware-backed Keystore & StrongBox:** https://developer.android.com/privacy-and-security/keystore
- **Android Developers — Verify hardware-backed key pairs with Key Attestation:** https://developer.android.com/privacy-and-security/security-key-attestation
- **Android Developers — BiometricPrompt & `CryptoObject` (`setUserAuthenticationParameters`):** https://developer.android.com/identity/sign-in/biometric-auth
- **Android Developers — Doze and App Standby / App Standby Buckets:** https://developer.android.com/training/monitoring-device-state/doze-standby and https://developer.android.com/topic/performance/appstandby
- **Android Developers — WorkManager Expedited Jobs:** https://developer.android.com/develop/background-work/background-tasks/persistent/getting-started/define-work#expedited
- **Firebase Docs — FCM Message Priority & Deprioritization:** https://firebase.google.com/docs/cloud-messaging/android/message-priority
- **Google Security Blog — Post-Quantum Cryptography in Android 17 (hardware-backed ML-DSA, AVB, APK v3.2) & BoringSSL/Conscrypt `X25519MLKEM768`:** https://security.googleblog.com/
- **UnifiedPush Specification (de-Googled push distributors):** https://unifiedpush.org/
- **`pdsswarm` codebase:** `crates/device/src/vault.rs`, `crates/device/src/vault/enclave.rs`, `crates/core/src/crypto.rs`, `crates/device/src/watchtower/notifier.rs`, `docs/superpowers/specs/2026-12-12-sovereign-pds-design.md`, `docs/superpowers/plans/2026-12-29-second-device.md`.

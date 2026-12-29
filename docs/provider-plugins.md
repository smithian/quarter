# Provider plugins and sovereignty tiers

Date: 2026-12-28 · Status: draft / proposal (not yet decided)

Cross-references:
- [2026-12-12-sovereign-pds-design.md](superpowers/specs/2026-12-12-sovereign-pds-design.md) (goals, sovereignty test, anti-goals, Decisions of 2026-12-28)
- [prior-art.md](prior-art.md) (competitive landscape and 2026-12-28 comparison)
- [mod.rs](../crates/device/src/provision/mod.rs) (current `Compute`, `Storage`, `Dns`, `Relays`, `Net` traits)

---

## 1. Three plugin boundaries

Whether an external ATproto service or cloud host can plug into `pdsswarm` depends on **which boundary** it sits behind. Checking the services from the competitive review against `pdsswarm`'s sovereignty test and trait boundaries yields three distinct categories.

### 1.1 Foreign PDSs and alternative runtimes

Services in this category: **Protobase**, **Eurosky**, **Northsky**, **Blacksky**, **bsky.social**, **Cirrus**, **vlpds**, **Tranquil PDS**, and **Custos**.

**Why they cannot drop into `pdsswarm`'s sovereign runtime slot:**
- **No lease protocol or `/control/v1/*` channel:** They do not accept device-signed leases, do not drop to read-only on lease expiry, and do not expose `/control/v1/push` (offline commit rebase) or `/control/v1/account-state` (passkeys and preferences).
- **Persistent signing key + server rotation key:** Each stores the repo signing key at rest on the host (and most require a lower-priority rotation key). Because the host can sign commits at any time, **offline device signing is unsafe** (it would fork the MST) and Project 2 local-first writes cannot work against them.
- **No same-key failover or drills:** Moving off a foreign PDS requires rotating `verificationMethods.atproto` via PLC (and usually changing the endpoint, which triggers new-host relay throttling and invalidates WebAuthn passkeys).

**Two viable ways to engage them:**

1. **Managed `pdsswarm-runtime` bundle (`RuntimeBundle` / partner host).**
   - A single-vendor or cooperative host running `pdsswarm-runtime` containers (for example, a partner like Protobase offering a `pdsswarm-runtime` tier, or a coop runner) **still passes the sovereignty test**.
   - Because `pdsswarm-runtime` holds **zero rotation keys** and holds the **repo signing key only in RAM under a device lease**, even a hostile or vanished single-vendor host cannot steal the DID, cannot sign past lease expiry, and cannot hold the only copy of the data. The device keeps the full replica and the runtime OCI image.
   - For Goal 8 (non-technical onboarding), a single `RuntimeBundle` plugin backed by one OAuth sign-in replaces juggling separate Fly, Tigris, and Cloudflare tokens without weakening sovereignty.

2. **Guardian mode (`ForeignPds` adapter).**
   - Uses only standard ATproto APIs so users can stay on **Protobase**, **Eurosky**, **bsky.social**, **Cirrus**, etc. while getting:
     - the device's Secure Enclave key placed at `rotationKeys[0]`,
     - the **watchtower** (`plc.directory/{did}/log/audit` + 72 h override),
     - a **continuous device replica** via public `subscribeRepos` + `getRepo` + `listBlobs`/`getBlob`,
     - a **one-click escape hatch** that rotates the repo key via PLC and hydrates a real `pdsswarm-runtime` if the host dies or turns hostile.
   - Explicitly trades away leases, RAM-only signing keys, offline device commits, and passkey/account-state sync. Subsumes **PLC Keeper + PDS MOOver + P2PDS** in one app and creates a low-friction upgrade path into Goal 6 (migration in).

### 1.2 Infrastructure providers behind `Compute`, `Storage`, and `Dns`

These run **`pdsswarm-runtime`** itself and preserve every invariant in the spec:

- **`Storage`** ([mod.rs](../crates/device/src/provision/mod.rs#L283-L305)) — ready for plugins now.
  - Requires S3-compatible conditional compare-and-swap (`If-Match` / `If-None-Match`, per 2026-12-28 Decision 3) and minting/revoking per-bucket scoped keys.
  - Candidates: **Tigris** (built), **Cloudflare R2** ($0 free tier for a personal PDS), **AWS S3**, **Backblaze B2**, **Scaleway / Hetzner Object Storage**, and coop-run **MinIO / Garage**.
- **`Dns`** ([mod.rs](../crates/device/src/provision/mod.rs#L363-L379)) — ready for plugins now.
  - Requires low-TTL `CNAME` / `A` / `AAAA` / `TXT` upsert and delete without forced proxying.
  - Candidates: **Cloudflare** (built), **deSEC** (leading candidate in the spec; also offers free `dedyn.io` zones for zero-domain onboarding), **Porkbun**, and **Route 53**.
- **`Compute`** ([mod.rs](../crates/device/src/provision/mod.rs#L219-L263)) — works for generic container/VM hosts after a trait cleanup.
  - One-click PDS templates (DigitalOcean 1-Click PDS, ElfHosted, Elestio PDS, Cloudron) are the wrong layer because they deploy the reference Bluesky PDS.
  - Generic container/VM APIs (**DigitalOcean**, **Hetzner**, **Scaleway**, **Railway**, **Render**, **Cloud Run**, coop container hosts) can run the device-pushed `pdsswarm-runtime` OCI image, but `Compute` currently leaks Fly-specific concepts (`Machine`, `min_secrets_version`, `assign_ips`, `CertStatus::ownership` for `_fly-ownership`, Fly's own registry). Before adding a second compute plugin, narrow `Compute` to higher-level lifecycle steps (`deploy`, `destroy`, `health`, `dns_targets`) and push Fly's IP/cert/registry mechanics inside [fly.rs](../crates/device/src/provision/fly.rs).
  - **Cloudflare Workers (Cirrus-style):** Would require compiling `crates/core` plus a Workers/Durable Objects/R2 runtime to WASM (currently a non-goal in the spec, and ties that deployment to Durable Object WebSocket hibernation).

### 1.3 Zero-trust companion plugins (Watchtower & Cold Backup)

Two adjacent tools from the review suggest plugin boundaries that do not weaken sovereignty:

- **`WatchtowerNotifier`:** A dumb push-alert relay holding **only the user's public DID and an APNs/FCM push token** (zero keys, zero repo access) that wakes the device when `plc.directory` changes. Directly addresses iOS background polling limits (as validated by PLC Keeper Alerts). Can be self-hosted, coop-run, or third-party.
- **`BackupTarget`:** An optional secondary encrypted S3/R2 bucket or P2PDS-style consent-based peer backup (Project 2) holding only public repos or ML-KEM-encrypted blobs, zero keys.

---

## 2. The Sovereignty Dial (tiered UX with service abstraction)

In the app (Goal 8), users should not have to reason about Fly, Tigris, Cloudflare, or S3 IAM unless they want to. A **4-step discrete dial / segmented slider** chooses a sovereignty posture automatically, with an optional **"Advanced: choose providers"** override that exposes individual slots.

### 2.1 Four discrete tiers

| Tier | Name | Engine mode | Typical stack | What you gain / trade off |
|---|---|---|---|---|
| **1** | **Guarded** | `Guardian` | Existing PDS (`bsky.social`, Eurosky, Protobase, Cirrus) + device `rotationKeys[0]` + watchtower + continuous replica | Zero cloud setup; credible exit + one-click escape hatch. Does **not** pass full sovereignty (host holds signing key at rest; no offline commits or passkey sync). |
| **2** | **Sovereign Simple** | `Sovereign` | Single-account stack: Fly + Tigris + deSEC `dedyn.io`, a single-vendor/coop `RuntimeBundle`, or (later) an all-Cloudflare runtime | Passes the sovereignty test (zero rotation key, RAM-only lease, offline commits, device replica) with minimal setup. Trades off single-vendor blast radius and/or shared-domain (`dedyn.io`) dependency. |
| **3** | **Sovereign Owned** | `Sovereign` | User-owned domain + decoupled compute, storage, and DNS (today's Fly + Tigris + Cloudflare, or Hetzner + R2/B2 + deSEC) | Survives any single provider loss without a PLC hostname change (short of losing the registrar). Requires bringing a domain and configuring separated services (abstracted via presets/OAuth where supported). |
| **4** | **Sovereign Hardened** | `Sovereign` | Own domain + standby domain at a second registrar, multi-provider DNS (e.g. deSEC + secondary), strict regional pinning (e.g. EU-only), preference for zero-trust/zero-knowledge FLOSS or coop-operated hosts (e.g. deSEC, non-Big-Tech EU or coop container/Garage/S3 hosts, self-hosted or coop watchtower relay), optional warm standby + encrypted secondary backup | Minimizes jurisdictional, corporate, and Big-Tech correlation exposure on top of Tier 3 guarantees. Higher cost, narrower provider pool, and more operational moving parts. |

### 2.2 Keeping the abstraction simple: two engine modes + `PlacementPolicy`

The engine itself stays strictly **binary** — **no per-tier state machines**:
1. **`Guardian`** (Tier 1): standard ATproto APIs only (watchtower + replica + PLC key rotation + escape hatch).
2. **`Sovereign`** (Tiers 2–4): `pdsswarm-runtime` + leases + replica + provisioning + failover + drills.

Each provider plugin advertises declarative metadata:

```rust
pub struct ProviderMeta {
    pub id: &'static str,
    pub capabilities: Capabilities,       // compute, storage, dns, runtime_bundle, watchtower_relay, backup
    pub jurisdictions: &'static [&'static str], // e.g. ["EU"], ["US"], ["CH"], ["self"]
    pub governance: Governance,           // Commercial | CoopNonprofit | SelfHosted
    pub floss_stack: bool,
    pub zero_knowledge_storage: bool,
    pub requires_own_domain: bool,
}
```

The dial simply fills a `PlacementPolicy`:

```rust
pub struct PlacementPolicy {
    pub tier: SovereigntyTier,            // Guarded | Simple | Owned | Hardened
    pub allowed_jurisdictions: Vec<String>,
    pub prefer_coop_floss: bool,
    pub require_own_domain: bool,
    pub multi_provider_dns: bool,
    pub overrides: SlotOverrides,         // optional explicit picks from "Advanced"
}
```

A small resolver matches `PlacementPolicy` against registered `ProviderMeta` entries to pick a valid combination automatically. Users who never open "Advanced" see only the tier name, region/jurisdiction selector, and domain choice (and plain-language trade-offs).

---

## 3. Engineering verdict: good idea or too complicated?

**Verdict: Good idea as a UX and metadata layer on top of two engine modes; too complicated if built as many custom codepaths or as a `pdsswarm`-operated cloud reseller.**

Four concrete risks and guardrails keep it tractable:

1. **Do not build a continuous dial or per-tier state machines.**
   Keep four discrete tiers backed by only two engine modes (`Guardian` and `Sovereign`). Every real provider adapter carries substantial maintenance, crash-sweep, and live-check cost (as plan 4b demonstrated), so variation across tiers must stay declarative (`PlacementPolicy` + provider metadata), never bespoke orchestration logic.

2. **Avoid the "reseller broker" trap.**
   Hiding services behind client-side presets + provider OAuth keeps billing and legal liability directly between the user and each provider. Hiding them behind a `pdsswarm`-run middleman broker that resells Fly/Tigris/Hetzner turns `pdsswarm` into a payments, KYC, and abuse-desk operator — and creates a correlation chokepoint that directly undermines Project 3. If single-bill "bring nothing" hosting is desired, expose the `RuntimeBundle` trait so independent coops or commercial partners (e.g. a Protobase-style host running `pdsswarm-runtime`) can plug in without `pdsswarm` becoming a custodian or sole broker.

3. **Be honest about "zero-knowledge" limits in ATproto.**
   Public ATproto repositories are inherently public — relays and AppViews index them in the clear. On a PDS runtime or bucket, "zero-knowledge" can only honestly apply to:
   - **keys** (already zero-custody / RAM-only in `pdsswarm`),
   - **account state, private Spaces, and backups** (encryptable under device hybrid ML-KEM keys — see **[Veil](prior-art.md#encrypted-overlays-and-private-data)** (`aubrika/veil`) as concrete prior art for client-encrypted records/blobs on unmodified or untrusted PDS hosts, working even in Tier 1 Guardian mode, though public ciphertext size/timing metadata remains visible),
   - **metadata minimization** (regional control, no Big-Tech tracking, coop/nonprofit governance).
   UI copy for Tier 4 must never imply that a public PDS hides public posts from its host.

4. **Sequence it without derailing the roadmap.**
   Keep the current roadmap order intact: second-device sync → watchtower → signed macOS app.
   - **App v1:** Ship **Tier 1 (`Guardian`)** (cheap once watchtower, replica, and PLC rotation exist) + **Tier 3** (existing Fly/Tigris/Cloudflare) + **deSEC** (`dedyn.io`, which unlocks a real Tier 2 path without needing a second compute provider yet).
   - **Post-App v1:** Generalize `Compute` (strip Fly-specific types out of `crates/device/src/provision/mod.rs`), add one EU/FLOSS-friendly provider stack (e.g. Hetzner/Scaleway or a coop `RuntimeBundle` + Garage/S3), and add `PlacementPolicy` metadata to unlock **Tier 4**.
   - **Later / optional:** All-Cloudflare WASM runtime (only if demand justifies maintaining a second runtime target), multi-provider DNS, and standby registrar support.

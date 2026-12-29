# Landscape, positioning, and naming brief

Date: 2026-12-29 · Status: working notes (not yet decided)

Cross-references:
- [prior-art.md](prior-art.md) (updated 2026-12-28 with competing runtimes, managed hosts, tools, and `aubrika/veil`)
- [provider-plugins.md](provider-plugins.md) (draft proposal: three plugin boundaries, 4-tier dial, engineering verdict)
- [2026-12-12-sovereign-pds-design.md](superpowers/specs/2026-12-12-sovereign-pds-design.md) (goals, sovereignty test, anti-goals, Decisions of 2026-12-28)
- [mod.rs](../crates/device/src/provision/mod.rs) (current `Compute`, `Storage`, `Dns`, `Relays`, `Net` traits)

---

## 1. Competing ATproto implementations & services

Updated in [prior-art.md](prior-art.md) (uncommitted):

- **Alternative PDS runtimes:** Reference PDS (TS), **vlpds** (Rust, S3/R2 + SlateDB + per-node WAL + Spaces alpha), **Cirrus** (Cloudflare Workers/DO/R2 + `@getcirrus/spaces`), **Tranquil PDS** (Rust single binary, passkeys, granular OAuth UI, `did:web`, Spaces, multi-channel alerts), **Custos + Obsign** (`obsign.org`, evolved from `ezpds` — Rust PDS + iOS Secure Enclave wallet, user keys above `rotationKeys[2]`, still holds a server rotation key and persistent signing key), **Cocoon** (Go), **Pegasus** (OCaml), **millipds/mypds** (Python), and **rsky** (Rust Blacksky stack).
- **Managed PDS hosts & one-click templates:** **Protobase** (`protobase.at`, private beta managed custom-domain PDSs with S3 backups, caching proxy, and observability), **Eurosky** (EU non-profit), **Northsky** (cooperative), **Blacksky**, **Selfhosted.social**, plus DigitalOcean/Elestio/Cloudron/ElfHosted templates and **`pdsops`** (`tangled.org/lairland.is-a.dev/pdsops`, npm operator wrapper around reference PDS/`pdsadmin`). None pass `pdsswarm`'s sovereignty test alone.
- **Sovereign identity, backup & encrypted-overlay tools:**
  - **PLC Keeper** (`plckeeper.app`): iOS rotation-key manager, 72 h rollback, and paid 24/7 push-based **PLC Keeper Alerts** (highlights that iOS background limits favor an optional zero-trust push notifier alongside local polling).
  - **PDS MOOver** (`pdsmoover.com`): free open-source migration, missing-blob recovery, rotation keys, and automated S3 backups.
  - **P2PDS** (`burrito.space`): local SQLite replica + consent-based peer backup (Project 2 prior art).
  - **`aubrika/veil`** ([github.com/aubrika/veil](https://github.com/aubrika/veil)): Rust v1.0 client-side layered-encryption overlay running on any unmodified PDS, with decoupled key-derived identity, signed index, per-slot reader revocation, and AAD/namespace binding — complementary to Project 1 and direct prior art for zero-knowledge private data and Projects 2/3 (would need hybrid ML-KEM-768/ML-DSA-65 for `pdsswarm`).
- **Key competitive takeaway:** `pdsswarm`'s moat remains unique (zero rotation key on host, RAM-only leased signing key, shared device/cloud core with offline commits + rebase, automated failover/drills, post-quantum hybrid control/sync plane). The real benchmark to beat for Goal 8 is either managed hosts (Protobase/Eurosky) or the **composable stack** (managed/Cirrus PDS + PDS MOOver + PLC Keeper). Track **ATProto Spaces** (now in public beta) and push-backed mobile watchtower alerts.

---

## 2. Provider plugins & Independence / Sovereignty Tiers

Written up as a draft proposal in [provider-plugins.md](provider-plugins.md) (uncommitted):

- **Three plugin boundaries:**
  1. *Foreign PDSs & alternative runtimes* (Protobase, Eurosky, Cirrus, vlpds, Tranquil, Custos): incompatible with `pdsswarm`'s sovereign runtime slot. Engage them either as a **partner `RuntimeBundle`** running `pdsswarm-runtime` (still passes the sovereignty test) or in **Guardian mode** (`ForeignPds` adapter: `rotationKeys[0]` + watchtower + continuous replica + one-click escape hatch).
  2. *Infrastructure plugins* ([mod.rs](../crates/device/src/provision/mod.rs)): `Storage` (needs S3 `If-Match` CAS + scoped keys: Tigris, R2, S3, B2, Garage) and `Dns` (Cloudflare, deSEC + `dedyn.io`, Porkbun) are ready now; `Compute` needs Fly-specific types moved into [fly.rs](../crates/device/src/provision/fly.rs) before adding generic VM/container hosts (Hetzner, Scaleway, DO, coop hosts).
  3. *Zero-trust companions:* `WatchtowerNotifier` (public DID + push token only) and `BackupTarget` (encrypted S3 or peer backup).
- **4-tier dial + verdict:** **Good idea as a UX and declarative metadata layer (`ProviderMeta` + `PlacementPolicy`) over only 2 engine modes (`Guardian` vs. `Sovereign`); too complicated if built as per-tier codepaths or a `pdsswarm`-run cloud reseller** (billing/KYC/abuse liability and Project 3 correlation chokepoint). Keep "zero-knowledge" claims honest on public ATproto repos (keys, encrypted Spaces/account state/backups, and metadata minimization — cross-referencing `aubrika/veil`), and sequence after second-device → watchtower → macOS app.

---

## 3. Naming & domains

- **Terminology:** Replace "sovereign" with **"self-owned"** (concept/spec) and **"Independence"** for the 4-step dial (`Guarded` → `Independent` → `Own Domain` → `Hardened`). Use **"personal"** only as a friendly modifier (*personal vault / server*), not for the dial. Replace "PDS" in UI sentences with a plain lowercase noun like **vault** or **home**.
- **Brand name:** Live collision checks eliminated **Cloister** (Cloister Ink, Cloister AI, `cloister.io`), **Harbor** (CNCF Harbor), **Hearth**, **Freehold**, **Alcove**, **Keep**, **Close**, **Intramuros**, and ATproto-taken names (**Homestead**, **Anchor**, **Roost**, **Croft**). **Ward** is a solid #2 (triple meaning, light collisions, slightly austere). **Quarter** won on warmth, cleanest namespace (only `Quartr` in finance), and capturing both *seclusion* (living quarters / safe quarter) and *connectedness* (city quarter, like a *medina*).
- **Domains (verified unregistered read-only via DNS + WHOIS/RDAP on 2026-12-28):**
  - Top `.at` pick: **`quarters.at`** (flat pricing, ATproto-native, clean handle).
  - Best pure singulars: **`quarter.place`** and **`quarter.space`** (check registrar for premium pricing).
  - Best flat-price singulars: **`thequarter.app`** (also `thequarter.dev`), **`myquarter.at`**, **`getquarter.at`**, **`ownquarter.com`**, **`quarter.st`**.
  - Skip: **`quartr.at`** (exact spelling of `quartr.com` fintech), **`qwarter.at`** (looks like a typosquat on Touch ID/OAuth prompts), and **`quarter.rs` / `thequarte.rs`** (`quarte.rs` typo collision, `.rs` dev/Serbia look, spoken word-split friction).

---

## 4. Local ATproto test tooling & Solid comparison

- **Local test harnesses:**
  - **Snowglobe** (`snowglobe.at`, `OpenMeet-Team/snowglobe`) — top pick to complement `pdsswarm`'s fast Rust mocks: single `snowglobe.yml` bundling real PLC, real Relay + Jetstream, reference PDS, Slingshot, PDSls, real HTTPS/OAuth, and Spaces alpha (ideal for testing watchtower, real Relay sync/failover, Goal 6 migration-in, and OAuth/passkeys).
  - **Atmosphere in a Box (`aiab`)** (`tangled.org/kandake.africa/atmosphereinabox`) — Go + Docker Compose with CoreDNS + Caddy local CA for local DNS/handle/TLS drills.
  - **Vivarium** (`tangled.org/pardy.at/vivarium`) — single Bun process + `bun:sqlite` (no Docker), lightest for quick smoke tests, but uses a custom test-only PDS.
- **Solid (W3C LWS):** Not a real consumer competitor — pivoted to European government/healthcare/enterprise compliance (Inrupt ESS, Trinpod, W3C LWS through Dec 2028) and fails `pdsswarm`'s sovereignty test (server-custodied, no signed MST, fragmented WebID/WAC migration). **NextGraph** (Rust, local-first, encrypted CRDTs) is the one philosophically aligned Solid-adjacent project. The cautionary lesson from Solid: don't repeat its jargon/onboarding trap.

---

## 5. What opens up if the Atmosphere takes off with tons of apps and views

Once there are 50+ Atmosphere apps (social feeds, photos, long-form writing, code forges, bookmarks, events, music, chat, notes, and private **Spaces**), `pdsswarm` stops being "a clever way to self-host Bluesky." Because your devices already hold the **identity root, the live complete replica of every app's data + blobs, and the OAuth/passkey gatekeeper**, it becomes something closer to **Apple ID + iCloud + 1Password — except open, cross-platform, and owned by you**.

The highest-leverage possibilities:

1. **Universal Sign-In & Live Permission Firewall**
   - Every new Atmosphere app plugs into your Vault with Touch ID/Face ID instead of creating another account and data silo.
   - Because `pdsswarm` enforces granular Lexicon scopes (`include:` permission sets) and streams your own repo in real time, your app becomes a **live control center across all apps**: see exactly what each app can touch, inspect what it actually wrote, grant time-boxed or read-only trials to untrusted new apps, and grant **scoped access to AI agents** (e.g., write only to a drafts collection or one Space).

2. **Private & Small-Group Apps via ATProto Spaces (the open iCloud / Workspace unlock)**
   - Public social posts are a small fraction of a person's digital life. With **Spaces** (permissioned/private data), the Atmosphere expands to family photo albums, private notes, shared calendars, health/finance logs, and team workspaces.
   - Putting private family data on a hosted PDS recreates Google Drive/iCloud custody. On `pdsswarm` (device-held keys + hybrid ML-KEM encryption + disposable runtime), Spaces turn the Atmosphere into a **multi-app, zero-custody personal cloud** where you can swap UIs freely without trusting a cloud vendor with private data.

3. **Unified Personal Search, Memory & Local AI Across Every App**
   - Every Atmosphere app writes structured Lexicon records into your single repo — and `pdsswarm` already replicates every commit and blob locally to your laptop and phone.
   - With zero scraping or export buttons, your device automatically has a **complete, offline, structured personal archive** across every app you use (posts, bookmarks, reading notes, photos, events, code). Local full-text search and local AI assistants can reason over your entire digital life without uploading a private index to any cloud.

4. **Cross-App Undo, Anti-Enshittification & Anomaly Protection**
   - If a photo app or note app shuts down, paywalls your data, or turns hostile, you open a competing AppView and your history is already there.
   - Because your device keeps the full MST history and never rolls back, `pdsswarm` can act as a **personal intrusion detector**: flag bulk deletes or weird writes from a rogue OAuth app, freeze all app sessions with one tap (rotating the OAuth secrets generation / repo key), and roll back accidental or malicious corruption from your local copy.

5. **True Offline-First & Local-First Apps (connecting straight to Project 2)**
   - Because `crates/core` runs on the device and the lease protocol lets the device sign legitimately when cut off, Atmosphere apps work on a plane, in the woods, or during an outage and merge cleanly on reconnect.
   - Add local transports + ephemeral local AppViews (Project 2), and any Atmosphere app (notes, photos, events, Spaces) automatically gains **AirDrop-style local sharing and LAN/mesh resilience** without each app reinventing sync.

6. **Clean Multi-Persona Compartmentalization (bridging into Project 3)**
   - When the Atmosphere covers work, public writing, hobbies, family, and civic life, people need separate identities. One app managing multiple isolated Vaults (public, pseudonymous, family, and later hidden/emergency mode) gives clean separation without separate accounts or servers to babysit.

7. **Multi-Decade Personal Archive & Digital Inheritance**
   - Apps and clouds last 3–10 years; photos, writing, and relationships last a lifetime. Because your devices, recovery key (phrase/YubiKey), and bundled runtime image are independent of any single app *or* host, your Vault becomes a durable 30-year personal archive that can even be passed down cleanly.

---

The big strategic realization here: **the more apps and Spaces the Atmosphere gains, the more painful "every app trusts some third-party PDS host" becomes, and the more valuable a device-rooted Vault becomes** — not as a niche privacy hobby, but as the obvious control plane for a user's entire open-web life.

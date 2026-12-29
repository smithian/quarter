# Prior art and validated assumptions

Research done 2026-12-12 to check the original design brief: a passkey-style PDS whose root of trust lives on the user's devices and that runs on disposable, cheap cloud runtimes. The goal was to find existing projects and the problems they ran into. Project statuses change quickly, so re-check anything you rely on.

*Updated 2026-12-28 to add newer runtimes, managed PDS services (including Protobase), and sovereign key/backup/watchtower tools; expanded 2026-12-29 with Cumulus, Shiftwind, managed hosts, pdsops, and local test harnesses.*

## Summary

- **The pieces exist; nobody has joined them up.** Serverless PDSs, a scalable multi-node PDS, hardware-backed PLC signers and device-signed repos are all being built. What's missing is a provisioner, a failover process and an identity watchtower that tie them together around a device-held root.
- **Two candidate cloud runtimes:**
  - **Cirrus:** scale-to-zero, Cloudflare only.
  - **vlpds:** a storage bucket is its only durable state, any node can serve anything, and it runs on any VM.
- **vlpds solves availability but fails the sovereignty test.** It makes the cloud bucket the source of truth. See [The sovereignty problem](#the-sovereignty-problem).
- **2026-12-28 update:** Since Dec 12, `pdsswarm` adopted its own shared Rust core (`crates/core`, `crates/runtime`, `crates/device`). The practical competing alternative for non-technical users is now a composable stack (a managed or serverless PDS + PDS MOOver backups + PLC Keeper alerts), while managed services like Protobase, Eurosky, and Northsky are filling out the hosted PDS tier. See [Competitive comparison (2026-12-28)](#competitive-comparison-2026-12-28).

## Projects

### Cloud runtimes

**vlpds** — [docs](https://vlpds.jazco.dev/docs/overview) · [repo](https://github.com/jazware/vlpds) (Rust, MIT, v1.5.1 as of 2026-11-26)
- The object store (S3/R2/GCS) holds all durable state (SlateDB plus a per-node in-bucket write-ahead log to amortize Class-A writes). Nodes keep only caches. "A new host just needs the bucket's credentials and its secrets."
- One binary from a personal server ("tiny" profile, 1 shard, $0 object store on R2's free tier) up to a cluster. A second node pointed at the same bucket gives high availability with no migration.
- **Spaces:** includes experimental support for the atproto Spaces alpha.
- **Firehose:** every node merges every node's log into the same total order, and cursors work on any node. `seq = unix_micros × 256 + writer_id`, so a redeploy on the same hostname never goes backwards. Log retention is 72 h for cursor backfill.
- **Relays:** one elected node sends `requestCrawl` and records it in the bucket. Every node serves `subscribeRepos` and `listRepos`.
- **Keys:**
  - Per-account secp256k1 signing keys are stored in the bucket, wrapped under a KEK that lives in Cloud KMS, Vault Transit or a local file.
  - New DIDs get `rotationKeys = [user key?, operator recovery key?, server key]`. vlpds only checks that the server key is present, so user keys may outrank it.
- **Signing hardening:** hedged RFC 6979 nonces, and every signature is verified before it leaves the node. Copy this.
- **Costs:** compute is an always-on process, not scale-to-zero. Only the object store is free.

**Cirrus** — [repo](https://github.com/ascorbic/cirrus) · [ATmosphereConf 2026 talk](https://2026.atmosphereconf.org/event/XxP4RzL)
- Single-user PDS on Cloudflare Workers, Durable Objects and R2. Self-described "experimental beta".
- Has `pds migrate`, its own OAuth provider, ATProto Spaces support (`@getcirrus/spaces`), and (since [PR #253](https://github.com/ascorbic/cirrus/pull/253)) its own PLC rotation key, with recovery keys offered to the user.
- Gotchas:
  - Cloudflare secrets can't be read back once set, so back up keys before deploying.
  - A fresh deploy once broke on unexported Durable Object classes ([#248](https://github.com/ascorbic/cirrus/pull/248)).
  - OAuth broke on unsupported scopes ([#203](https://github.com/ascorbic/cirrus/pull/203)).
  - One upgrade needed an R2 lifecycle rule that wasn't documented ([#263](https://github.com/ascorbic/cirrus/pull/263)).

**Other Workers PDSs:**
- [pds.js](https://tangled.org/chadtmiller.com/pds.js): experimental.
- [pds-workers](https://github.com/tuna2134/pds-workers): its README says the bsky.network relay syncs it.
- `@alteran/astro`: an Astro integration, v0.3.9.
- [Notes on hosting a PDS on Cloudflare](https://leaflet.pub/24abb069-60c6-4929-9589-2ed6cef9d35d): says the firehose is the hardest part and only works through Durable Object WebSocket hibernation, which ties it to Cloudflare. Also, a Worker can't serve a wildcard DNS record. A single-user PDS doesn't need one; use an `_atproto` TXT record.

**Tranquil PDS** — [repo](https://tangled.org/tranquil.farm/tranquil-pds) (Rust, single binary)
- Drop-in superset of the reference PDS with WebAuthn passkeys/2FA/TOTP, granular OAuth scopes with a consent UI, account delegation, `did:web` support (subdomain or BYO domain), ATProto Spaces support, multi-channel security notifications (Email, Discord, Telegram, Signal), and an OAuth-based web dashboard.
- Still a server-custodied trust model: keys and durable data live on the host, with no device peer, lease protocol, or automated cloud failover.

**Custos + Obsign** — [site](https://obsign.org) (Rust single-binary PDS `Custos`, evolved from `ezpds` by `malpercio.dev`)
- `Custos` (SQLite + Litestream) pairs with the `Obsign` iOS/mobile Secure Enclave identity wallet.
- Places user device and recovery keys above the server's `rotationKeys[2]` ("act for, not against"), implements full OAuth (PAR/DPoP), uses claim-code gated sign-up, and supports scoped child identities for AI agents.
- Closest conceptual neighbor on mobile-first sovereign keys, but the server still holds `rotationKeys[2]` and a persistent repo signing key, with no continuous device replica, lease-gated signing, or automated cloud failover.

**Other alternative runtimes:**
- **Cocoon** — [repo](https://github.com/haileyok/cocoon) (Go): SQLite block and blob store, built-in HTTPS and wildcard handle setup.
- **Pegasus** — [repo](https://tangled.org/futur.blue/pegasus) (OCaml): modular PDS built on custom IPLD/MST libraries.
- **millipds** / **mypds** (Python): `mypds` forks David Buchanan's minimal `millipds` into a personal home node with a web UI, blog, photo gallery, and file manager.
- **rsky** — [repo](https://github.com/blacksky-algorithms/rsky) (Rust): broader Blacksky infrastructure stack including relay, `rsky-wintermute` firehose indexer, and video pipeline.
- **Shiftwind** — [repo](https://tangled.org/beardeddutchman.services/shiftwind) (Go): multi-tenant SaaS ATproto PDS serving multiple PDS instances from a single process and replica set; powers `peedee.es`.
- **pdsops** — [repo](https://tangled.org/lairland.is-a.dev/pdsops) (TypeScript / npm): operator CLI wrapping the reference PDS and `pdsadmin` with backup, maintenance, and migration helpers inspired by PDS Keeper.

### Managed PDS services and one-click hosting

**Protobase** — [site](https://protobase.at) (private beta / waitlist)
- Managed ATproto PDS hosting aimed at brands, apps (e.g., Offprint), communities, and individuals wanting custom-domain PDSs without server ops.
- Automated provisioning (TLS, custom domains, isolated per-tenant instances), S3-compatible storage with automated backups, a built-in caching and rate-limiting proxy layer, and a single-pane dashboard with health checks, request/error metrics, live logs, and account/blob/DB quota tracking.
- Emphasizes ATproto identity portability (users retain DIDs and keys for migration), but as a managed service it operates the runtime and durable storage rather than passing `pdsswarm`'s sovereignty test (no device replica, no zero-custody RAM-only signing lease).

**Periwinkle** — [site](https://periwinkle.social) (Berlin-based startup)
- "Managed WordPress for ATproto": free and paid tiers with custom-domain handles and no VPS/Docker/wildcard DNS setup; manages updates, backups, and monitoring.

**peedee.es** — [site](https://peedee.es) (commercial managed host)
- Paid managed PDS hosting (starting ~€5.50/mo, custom dashboard, managed updates, redundant backups, per-GB storage scaling), powered by **Shiftwind**.

**Community and regional managed PDS hosts:**
- **Eurosky** ([eurosky.social](https://eurosky.social) · [eurosky.tech](https://eurosky.tech)): non-profit European PDS hosting and migration portal for EU data residency.
- **Northsky** ([northsky.social](https://northsky.social)): cooperative-backed PDS host with community moderation and a migration frontend.
- **Blacksky** ([blacksky.community](https://blacksky.community) · `myatproto.social`): community-governed PDS and independent Rust stack.
- **Selfhosted.social**: open-signup community-run public PDS.
- All trade Bluesky PBC trust for another operator's trust; none pass the sovereignty test alone.

**One-click VPS / PaaS templates:**
- DigitalOcean 1-Click Bluesky PDS Droplet, ElfHosted, Elestio, Cloudron, RepoCloud, and Hostinger Docker templates simplify spinning up the reference PDS (typically with Docker Watchtower auto-updates), but keep keys and durable state on a single provider or VPS.

### Multi-node experiments

**Will's "Journey to a distributed PDS"** ([1](https://willdot.leaflet.pub/3miiirzf7jc2j), [2](https://willdot.leaflet.pub/3miu5jbrsrc2p), [3](https://willdot.leaflet.pub/3mmaayhddq22b), [4](https://willdot.leaflet.pub/3mogc3tvd4s25), Apr–Jun 2026; fork at `tangled.org/willdot.net/distributed-pds`)
- Setup: Cocoon nodes behind a round-robin load balancer, sharing a Turso database.
- **Firehose:** the relay subscribes to only one node, so commits made on the others never reach AppViews. Per-node subdomains didn't help, for reasons he never found.
  - Workaround: Fig's **firehose inverter** ([draft](https://leaflet.pub/d2b6a15e-303c-44db-84d0-9eb8f39e6490)). The PDS POSTs commits to a small service that holds the relay-facing WebSocket, so a serverless PDS never needs a WebSocket.
- **OAuth:** the DPoP nonce came from a per-node counter, so a session broke as soon as it hit another node. Fixed in June 2026 with a stateless TOTP-style nonce derived from a shared secret.
- **Latency:** posting took "quite a few seconds" with the database remote.

### Keys and identity tooling

- **[plc-touch](https://tangled.org/saewitz.com/plc-touch)** (Rust, macOS):
  - P-256 rotation keys in the Secure Enclave, with Touch ID required on every signature.
  - Converts DER signatures to raw r‖s and applies low-S normalization.
  - Also offers software keys synced through iCloud Keychain. Secure Enclave keys can't leave the chip, which is why the design needs one rotation-key slot per device.
- **YubiKey PLC signer:** a drop-in replacement for `goat plc sign` ([Adversarial PDS migration](https://www.da.vidbuchanan.co.uk/blog/adversarial-pds-migration.html)).
- **Hardware wallet** PLC signer, in progress: [edouard.paris](https://edouard.paris/articles/hardware-wallet-for-signing-plc-operations/).
- **Official guide:** [Account recovery](https://atproto.com/guides/account-recovery). `goat account plc add-rotation-key --first` puts your key at top priority.
- **PLC Keeper** — [site](https://plckeeper.app) (by Nick Gerakines, iOS/iPadOS):
  - Downloads and verifies full `did:plc` history, holds prioritized rotation keys (device, paper, YubiKey), and executes 72 h rollbacks.
  - Offers **PLC Keeper Alerts** (`alerts.plckeeper.app`), a paid 24/7 server-side monitor sending critical push alerts within minutes of PLC changes.
  - Directly relevant to `pdsswarm`'s watchtower design: highlights that iOS background limits make an optional zero-trust push notifier (holding only the public DID, no keys) worth considering alongside local device polling.
- **PDS MOOver** — [site](https://pdsmoover.com) (open source on Tangled, Docker-hostable):
  - Free toolkit for PDS-to-PDS migration, missing-blob recovery, rotation-key setup, and automated S3 repo + blob backups with emergency restore.

### Device-local repos

- **[P2PDS](https://tangled.org/burrito.space/p2pds)** (burrito.space):
  - Peer-to-peer backup over libp2p with torrent-like mutual peer coordination via ATproto consent records (direct prior art for Project 2). Keeps the full repo and blobs locally.
  - Signs new commits with a local key published through PLC; a recovery key must be registered first.
  - Plans an "operating as my own PDS" mode.
- **[ezpds](https://github.com/malpercio-dev/ezpds)** (Rust): reports a finished "Mobile-Only PDS" milestone, in which an identity created on an iPhone logs in to the Bluesky app. Evolved into **Custos + Obsign** ([obsign.org](https://obsign.org)); see [Cloud runtimes](#cloud-runtimes).

### Encrypted overlays and private data

- **[Veil](https://github.com/aubrika/veil)** (`aubrika/veil`, Rust, v1.0 reference implementation, early/unaudited):
  - Composable client-side layered encryption for records and blobs that runs on any ordinary, unmodified ATproto PDS — the host sees only ciphertext.
  - Self-contained identity derived from the hash of its own signing key, with its own keyring and signed index of contents (standalone or coexisting inside an existing account).
  - Per-slot / per-circle reader access and revocation (revoking a reader empties their slots without exposing other readers' slots); collection names, layouts, positions, and domain-based namespaces are signed into the head index and bound as associated data to prevent host tampering or cross-namespace replay.
  - Contrasts with server-enforced **ATProto Spaces**: Veil requires zero server changes and zero server trust, though public ciphertext leaves timing, size, and update-frequency metadata visible and revocation cannot erase data a reader already downloaded.
  - Direct prior art for `pdsswarm`'s zero-knowledge private data and Projects 2 and 3 (decoupled key domain + namespace binding); for `pdsswarm`, it would need hybrid **ML-KEM-768 / ML-DSA-65** rather than classical-only curves.

### Group hosts and local test harnesses

**Cumulus** — [repo](https://github.com/Saeris/cumulus) (TypeScript, Cloudflare Workers + Durable Objects + R2)
- Early **Atmosphere Groups** (`org.atgrp`) group host aiming for wire compatibility with `bluesky-social/group-host`. Each group is its own `did:plc` account with Spaces (policy-gated record sets), OAuth, and moderation; keys live in host/Cloudflare secrets. Direct architecture reference for Project 2 shared group Spaces.

**Local ATproto test harnesses:**
- **Snowglobe** — [site](https://snowglobe.at) · [repo](https://github.com/OpenMeet-Team/snowglobe): single `snowglobe.yml` (Docker) spinning up a real reference PDS, PLC directory, Relay + Jetstream, Slingshot, PDSls, real HTTPS/OAuth, and Spaces alpha. Top pick for testing `pdsswarm` watchtower, real Relay sync/failover, Goal 6 migration-in, and OAuth/passkeys without touching production.
- **Atmosphere in a Box (`aiab`)** — [repo](https://tangled.org/kandake.africa/atmosphereinabox) (Go + Docker Compose): CoreDNS (private DNS), Caddy (local CA + HTTPS), local PLC, and multi-PDS setup (`pds1..3`) with relaxed local OAuth SSRF; well-suited for local DNS/handle/passkey-TLS drills.
- **Vivarium** — [repo](https://tangled.org/pardy.at/vivarium) (Bun + `bun:sqlite`, no Docker): lightweight single-process sandbox with a custom spec-built test PDS (passwordless), local PLC, relay, and Jetstream for fast smoke tests.
- **Terrarium** (`@saeris/terrarium`, no Docker): in-process PLC, real Cirrus and `@atproto/pds` engines, and Miniflare Worker group hosts used to test Cumulus end to end.

### Domains and handles

- No one-click registrar → DNS → PDS product exists.
- [Marque](https://opencollective.com/marque) is an ATproto-focused registrar with an [MCP server](https://mcpservers.org/servers/docs-marque-at-mcp-guide-connect) that agents can drive. It's the candidate for the registrar adapter.
- `createAccount` with a non-default handle fails with a 403 ([discussion #2602](https://github.com/bluesky-social/atproto/discussions/2602)). Create the account with a temporary handle, then call `updateHandle`.

## Network facts that constrain the design

- **Relay limits on new hosts:** about 100 accounts and 50 events/s by default ([pds#381](https://github.com/bluesky-social/pds/issues/381), [#387](https://github.com/bluesky-social/pds/issues/387)).
  - Records committed while a host is throttled are **never backfilled**.
  - Raising a limit means filing a GitHub issue by hand.
  - One account fits within the limits, but every brand-new hostname starts as an unknown host.
- **Reinstalling a PDS on the same hostname breaks relay sync** if its seq numbers reset. Use clock-derived seqs (vlpds) or keep the seq state.
- **Migration events:** relays ignore `#account` and `#commit` events from any host other than the one currently in the DID document. The new host must emit `#identity`, `#account` and `#commit`/`#sync` ([account lifecycle](https://atproto.com/guides/account-lifecycle), [migration](https://atproto.com/guides/account-migration)).
- **PLC:**
  - 1–5 rotation keys, priority-ordered.
  - A higher-priority key can override lower-priority operations within **72 h**.
  - Keys are P-256 or K-256 only; signatures must be low-S compact.
  - WebAuthn passkeys can't sign PLC payloads. Use them to unlock key material, not as rotation keys.
- **High availability:** no one has published a tested multi-region failover. The community view is that ATproto offers recoverability more than availability ([PDS mirror thread](https://discourse.atmosphere.community/t/setup-a-pds-mirror/781)).

## Brief claims revised

| Brief said | Revised |
|---|---|
| Seed the new runtime with `last_seq + 1000` | Only matters when reusing a hostname. Clock-derived seqs remove the need. |
| One PDS core, many clouds, via adapters | The firehose ties Workers PDSs to Cloudflare. Use a firehose inverter or a long-running runtime (vlpds) to escape that. |
| Wildcard DNS record needed | Not for a single user; use a `_atproto` TXT record. |
| Passkey as the root key | Hardware keys (Secure Enclave, YubiKey) as rotation keys, with passkeys unlocking backups. |
| Failover means a new endpoint plus a PLC update | With bucket-backed runtimes, failover can mean "start a node from the bucket and repoint DNS", with no PLC update and no new relay host. |

## The sovereignty problem

The brief's core promise: **no cloud provider ever holds permanent custody of your identity or data, and the devices alone are enough to rebuild everything.** Checked against vlpds:

| Asset | vlpds as-is | Sovereign? |
|---|---|---|
| DID control | User's key outranks operator and server keys | **Yes.** Identity survives the loss of the host. |
| Repo + blobs | The bucket is the only durable copy | **No.** A provider ban, deleted account or lost credentials means the data is gone. |
| Repo signing key | Wrapped in the bucket; the KEK must be reachable by the node at runtime (KMS or host file) | **No, but recoverable.** The host can sign as you. Recovery means rotating the key through PLC. |
| Server rotation key | On every node; vlpds requires it to stay in `rotationKeys` | **Partly.** Lowest priority, so rogue ops can be undone, but only within 72 h, which requires a watchtower. |

So vlpds gives availability and cheap scaling, and keeps identity sovereign, but **data custody moves to the cloud**. Ways to close the gap (not yet designed):

1. **Device as a continuous replica.** The device follows the runtime's log (subscribe to its firehose, or copy the bucket's immutable `log/` segments and `blob/` objects) and holds a full copy. A device that falls behind by more than the 72-hour retention window has to fall back to a full `getRepo` resync.
2. **Rebuild test.** "Device alone + empty bucket on a new provider → working PDS on the same DID" must be an automated, routinely exercised path, not just a recovery document.
3. **Second bucket on another provider**, so a single provider ban isn't fatal. vlpds supports one bucket today, so this would be an addition.
4. **The KEK held by the user.** The node needs the KEK while it runs, so this only limits *where* it lives (a KMS you control instead of the host provider's). It doesn't keep it off the cloud.

## Competitive comparison (2026-12-28)

| System / Stack | No rotation key on host | No signing key at rest in cloud | Continuous device replica | Offline device commits (no fork) | Automated failover / drill | Watchtower (72 h override) | Non-technical UX today |
|---|---|---|---|---|---|---|---|
| **`pdsswarm` (built + planned)** | **Yes** | **Yes** (RAM-only lease) | **Yes** | **Yes** (lease + rebase) | **Yes** (Fly / Tigris / CF) | Planned (next) | Planned (app) |
| **Obsign + Custos** | No (`rotationKeys[2]`) | No | No (Litestream) | No | No | No | **Yes** (iOS wallet) |
| **vlpds** | No (lowest rank) | No (KMS-wrapped) | No (bucket only) | No | Multi-node HA on 1 bucket | No | Operator CLI / UI |
| **Cirrus** | No (offers recovery key) | No (CF Secrets) | No (DO + R2) | No | Serverless (CF only) | No | CLI (`npm create`) |
| **Tranquil PDS** | No | No | No | No | No | Account alerts (not PLC) | Web dashboard |
| **Protobase** (and Eurosky / Northsky) | No | No | No (managed backups) | No | Provider-managed | No | **Yes** (managed UI / beta) |
| **Composable stack** (Managed / Cirrus PDS + PDS MOOver + PLC Keeper) | No (host retains lower key) | No | Periodic S3 backup (not device) | No | Manual restore | **Yes** (push alerts + iOS rollback) | **Yes** (web + iOS) |

### Takeaways for the roadmap

1. **Unique moat.** Zero-custody runtime (no rotation key on the host, RAM-only leased signing key), a shared Rust core enabling offline device commits without forking, automated cross-provider rebuild drills, and hybrid post-quantum cryptography on the control and sync plane remain unique to `pdsswarm`.
2. **Onboarding bar (Goal 8).** The real benchmark for non-technical users is either managed PDSs like Protobase/Eurosky or the composable stack (managed/Cirrus PDS + PDS MOOver + PLC Keeper), none of which require juggling Fly, Tigris, and Cloudflare API tokens. This reinforces prioritizing a "bring nothing" onboarding path in the app plan.
3. **Ecosystem shifts to track:**
   - **Push-backed mobile watchtower notifications** (as in PLC Keeper Alerts) to work around iOS background limits, ideally via an optional zero-trust notifier that holds only the public DID and no keys.
   - **ATProto Spaces** (permissioned/private data, now in public beta and shipping in Cirrus, vlpds, and Tranquil PDS), which will affect `crates/runtime` OAuth scopes and device account-state/repo replication ahead of Project 2 — alongside zero-server-trust client-encrypted overlays like **[Veil](#encrypted-overlays-and-private-data)** (`aubrika/veil`).

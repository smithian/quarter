# Sovereign PDS — design (pdsswarm project 1)

Date: 2026-12-12 · Status: reviewed, awaiting approval

## Intent

Make an ATproto identity and its data **absolutely sovereign and resilient**: the user's devices are the root of trust and keep everything needed to rebuild. Cloud runtimes are disposable conveniences that keep the account reachable while the user's devices are asleep or offline.

This is the first of three projects:
1. **Sovereign PDS** (this document)
2. **Locality layer:** multi-transport discovery and sync between nearby devices (people near you, an AirDrop replacement, sharing within a LAN or a single ISP during an outage). Known contacts come first.
3. **Hidden and emergency mode:** open emergency broadcast, plus communication that stays deniable and unlinkable under a state adversary who controls the network.

Projects 2 and 3 are out of scope here, but they constrain this design (see Anti-goals and Constraints).

Background research is in `docs/prior-art.md`.

## Goals

1. **Passes the sovereignty test.** The user's devices alone, plus credentials for a fresh cloud account, are enough to restore a working PDS on the same DID. No provider ever holds the only copy of the repo, the blobs, or DID control.
2. **Exactly one writer, always.** The published commit chain never forks, including when devices and the cloud are cut off from each other. Commits made offline are provisional until merged (see the lease protocol).
3. **Ordinary use keeps working.** Third-party ATproto apps (Bluesky clients and others, via OAuth) can read and write while every device is asleep.
4. **Disposable runtime.** The device can provision, hydrate, fail over and tear down a cloud runtime cheaply, with no manual server administration.
5. **Identity watch.** The device detects unexpected PLC operations and can override them within the 72-hour window.
6. **Existing accounts can move in.** An account on another PDS, e.g. bsky.social, can be migrated, with the user's device keys put at the top of `rotationKeys`.
7. **The device is a full peer.** The same core that runs in the cloud runs on the device, so the device can serve as a PDS. Project 2 depends on this.
8. **Operated from an app, by anyone** *(decided 2026-12-24)*. A person who has never used a terminal, a cloud console or a DNS panel can set up, run, fail over and recover their PDS from an app on their own devices. The CLI stays, for developers and as the app's engine, but no task requires it. Every later plan is designed so each step the user takes is something an app can show and drive: a status, a choice, a Touch ID or Face ID approval.

## Non-goals

- Hosting more than one account per deployment; scaling for many users.
- Proximity, local transports or offline discovery (project 2).
- Anonymity or deniability (project 3).
- Running a relay or an AppView.
- A Cloudflare Workers / WASM build of the runtime. It may come later.
- Multi-node high availability for the runtime. Availability comes from fast rebuilds, not clustering.

## Anti-goals (failure even if everything works)

- A cloud provider holds the only copy of the data, or a key that controls the DID in a form it can use. *(Clarified 2026-12-28, Ian: the rule is aimed at the hosting side.)* A recovery key may be kept in an end-to-end encrypted password manager (iCloud Keychain / Apple Passwords, 1Password), whose provider cannot read it. It may not be kept with the PDS host, or in storage whose provider can read it (Google Drive, Dropbox, email, iCloud Drive without Advanced Data Protection). Whoever takes over that password-manager account holds the recovery key, which ranks below every device key, so the devices can undo its use within 72 h: this makes the watchtower more important, as a found printed phrase does.
- Two parties able to sign commits at the same time.
- A device implementation that is a second-class subset of the cloud one.
- A step that only a technical user can complete (a command, an API token pasted from a console, a DNS record typed by hand) on the path from "I want a sovereign PDS" to a working one.
- Choices in the core that would block project 3. Specifically: the core must not tie a stable network identifier to the DID, and keys for public ATproto use must stay in a separate key domain from any future hidden-mode keys.

## Constraints (protocol facts)

- **`did:plc`:** up to 5 `rotationKeys`, priority-ordered. A higher-priority key can override a lower-priority operation within 72 h. Keys are P-256 or K-256. Signatures must be low-S compact ECDSA. PLC updates need network access to `plc.directory`.
- **One repo signing key.** The DID document lists a single `verificationMethods.atproto` key. Changing it requires a PLC update, which an offline device cannot publish. **So every party that may sign commits must hold the same signing key.**
- **Commit order.** Commit `rev`s are time-based IDs (TIDs) and must strictly increase along the repo's history.
- **Relays:**
  - They only accept `#commit` and `#account` events from the host currently named in the DID document.
  - After a host change, the new host must emit `#identity`, `#account` and `#sync`/`#commit`.
  - New hosts start throttled, and records committed while throttled are never backfilled.
  - Firehose seq numbers must never go backwards on a hostname.
- **Hardware keys.** Secure Enclave / StrongBox keys cannot be exported, so they cannot be the shared signing key. WebAuthn passkeys cannot sign PLC payloads.
- **OAuth.** The PDS must act as an OAuth 2.1 authorization server with DPoP.
- **iOS background limits.** Background work on iOS is tightly constrained, so the device cannot be counted on to be reachable.

## Approaches considered

### Who signs commits
- **A. The device is the PDS; the cloud is a mirror with no keys.** Most sovereign. Writes from apps queue until the device wakes, which can take minutes on iOS. Rejected: everyday use gets noticeably worse.
- **B. The cloud PDS asks the device to sign each commit.** Same wake-up problem plus a round trip on every write. Rejected.
- **C. Time-limited signing leases. Chosen.** The device grants the runtime a signed lease to sign until time T and renews it while online. When cut off, the device waits until T has passed and then signs itself. Apps work normally, a partitioned user regains full control within one lease length, and there is never more than one writer.

### Runtime base
- **Fork Cirrus** (TypeScript, Workers). Scale-to-zero, but tied to Cloudflare and unusable on the device.
- **Fork vlpds** (Rust, bucket-backed). Good design, but built for a very large scale and needs an always-on VM. Too heavy to fork for one user.
- **Own Rust core shared by device and cloud. Chosen.** It borrows ideas from vlpds (clock-derived seqs, signing hardening, bucket layout) and uses existing Rust ATproto libraries. The device is a full peer, and the lease handoff happens between two instances of the same code.

## Design

### Components

```
crates/core      repo engine: MST, CAR, commits, signing, seq, lease state machine, sync protocol
crates/runtime   cloud server: XRPC, OAuth AS, firehose, blob store, lease enforcement
crates/device    device-side library: vault, replica, lease holder, provisioner, watchtower
(apps)           device UI shells calling crates/device
```

The core is runtime-agnostic. Storage, clock and key access sit behind traits, so the same engine runs on a VM, in a phone app, or on a desktop.

### Keys

| Key | Type | Held by | Purpose |
|---|---|---|---|
| Device rotation keys | P-256, hardware (Secure Enclave / StrongBox / YubiKey) | one per device | top of `rotationKeys`; sign PLC operations and leases |
| Offline recovery key | P-256 or K-256 | paper / offline | last-resort entry in `rotationKeys` |
| Repo signing key | K-256 (software) | all devices + the current lease-holding runtime | `verificationMethods.atproto`; signs commits |

- **Device control keys** *(decided 2026-12-13)*. Each device has its own software control key (P-256, in the platform keychain), which is never given to a runtime. The primary signs a *device list* naming those keys with its hardware rotation key: one Touch ID, needed only when a device is added or removed. A runtime accepts control requests (replication reads, releases, hydration) only when they are signed by a listed control key. The repo signing key, which leased runtimes also hold, never authenticates a device.
- **Lease key** *(decided 2026-12-21)*. The primary device holds a second hardware key (P-256, Secure Enclave) with no user-presence requirement, used only to sign leases (grants, renewals, takeovers). The device list, signed by the primary's rotation key, names it. Runtimes and devices accept a lease only when it is signed by the lease key the current device list names for the primary (`rotationKeys[0]`). The rotation key keeps Touch ID on every use and signs only PLC operations and device lists. So an always-on primary renews unattended, while DID control stays behind Touch ID. A leaked lease key can issue leases but cannot touch DID control; the response is a new device list.
  - **A device list that changes the lease key ends the current lease, and the primary waits it out before granting again** *(decided 2026-12-21; the wait added 2026-12-25)*: a holder that receives the new list stops signing at once. A holder cut off from the device never receives it, so the primary grants a new lease under the new key only after the old lease's expiry plus skew, or after a release from the old holder, exactly as for any takeover. Voiding at once would let a partitioned holder and the new one both sign with the same repo key, which forks the repo. A stolen lease key is answered by a repo-key rotation, which ends every old holder's signing through PLC without waiting. **Every party refuses a lease longer than its configured length plus skew**, so a leaked key cannot issue one that never ends.
  - **On macOS the enclave keys are stored as CryptoKit key handles in files** *(decided 2026-12-21)*, which needs no Apple developer identity. Accepted exposure: any process running as the user can use the lease key, and can raise a Touch ID prompt for the rotation key. It cannot touch DID control without the user's Touch ID. Keys bound to a signed app replace this once a signed app exists.
- **The runtime holds no rotation key.** This differs from vlpds and Cirrus. Every PLC operation (handle changes, endpoint moves, key rotation) is signed by a device. A runtime breach therefore cannot touch DID control. The watchtower still covers stolen device keys and directory anomalies.
- The signing key syncs between the user's devices end-to-end encrypted. It is unlocked with a passkey (PRF) or the platform keychain.
- **Compromise response.** A device generates a new signing key and publishes a PLC update. All signers, including the runtime under a new lease, switch to the new key.
- **Signing hardening on every signer:** hedged RFC 6979 nonces, verification of every signature before it is emitted, and low-S compact encoding.

### Cryptography: post-quantum now, and agility

*(Decided 2026-12-25.)* In early December 2026 the NSA and CISA issued advisories urging owners and vendors to move to post-quantum cryptography as fast as possible, before advances in AI and quantum computing let deployed systems be exploited. Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle backed the guidance in a joint statement. Anthropic and OpenAI separately disclosed that their researchers had found classical weaknesses in some deployed cryptography. The details are restricted, NIST's post-quantum standards are stated to be unaffected, and press reports point to elliptic curves (P-256 named by some). pdsswarm treats the migration as urgent, and treats P-256 and K-256 as at risk until the affected curves are named.

- **Hybrid ML-KEM for every confidentiality layer pdsswarm owns.** Key establishment is X25519 combined with ML-KEM-768, so the result is safe if either holds. First user: the signing-key sync between devices. This is a requirement of the second-device plan. Any later encrypted backup or export follows the same rule. Reason: encrypted data recorded today can be decrypted later.
- **Hybrid signatures on pdsswarm's own formats**: the device list, leases, releases and control requests. Each carries an ECDSA signature (the existing hardware-backed key) and an ML-DSA-65 signature, and verifiers require both once a device list declares hybrid. Only pdsswarm verifies these, so this needs no one's permission. A forged lease or device list is how a broken curve would take over a runtime without touching PLC. The Secure Enclave holds only P-256 keys, so the ML-DSA keys are software keys in the platform keychain until hardware can hold them (check Apple's current CryptoKit first). The second-device plan changes the device list anyway, so it introduces the hybrid format.
- **Algorithm agility.** Every format pdsswarm defines names its algorithms, and verifiers refuse unknown ones. The existing rotation paths (repo key, device list, lease key) are kept ready to move to new key types as soon as PLC and ATproto accept them.
- **Hybrid TLS is pinned by a test.** Every pdsswarm connection (device to runtime, runtime to bucket and directory, the provider APIs) negotiates X25519MLKEM768 where the peer offers it. rustls with aws-lc-rs should do this by default. A test asserts it, so a dependency change cannot silently drop it.
- **The exposure pdsswarm cannot fix alone.** PLC and ATproto accept only P-256 and K-256 for rotation and signing keys, and rotation keys are public in the DID document. If a curve falls, any account's DID can be taken by whoever derives its top key, and the 72 h override cannot help against `rotationKeys[0]`. pdsswarm follows the protocol's post-quantum work, adopts new key types the day they are accepted, and moves the watchtower ahead in the roadmap so an unauthorised operation is at least seen at once.
- **No curve switch on an unnamed weakness.** Nothing shows K-256 is safer than P-256, and the Secure Enclave holds only P-256. Revisit when the affected curves are named.

### The lease protocol

- **A lease** is a statement signed with a device rotation key:
  `{did, holder_id, epoch, not_before, expires, last_rev, skew_micros}`
  `epoch` strictly increases across all leases ever issued for the DID. It is time-derived, `max(highest_seen + 1, now_micros)` *(decided 2026-12-12)*, so a primary that has lost its lease records still outranks every earlier lease once it has waited out `length + skew`: no fetch of the old lease and no reset message are needed.
- **The holder** may sign only while `now < expires − skew_margin`. It refuses any commit whose rev is not greater than the latest rev it has seen.
- **Renewal.** While online, the device issues the next lease before the current one expires. A runtime that cannot renew stops signing commits at expiry and becomes read-only: it serves reads, proxied app reads and the firehose, and rejects writes with a clear error.
- **Device takeover when cut off.** If the device cannot reach the runtime, it does not sign until `expires + skew_margin` has passed. It then signs locally under a self-issued lease with a higher epoch.
- **Device writes while online go through the runtime** *(decided 2026-12-21)*. The device sends them over the authenticated control channel and the runtime signs them under its lease, so there is one writer and no read-only window. The device signs only when cut off, as above.
- **The lease holder is the runtime's bucket, not its process** *(decided 2026-12-21)*. A holder id is created once in the bucket; every process on that bucket uses it, so a restarted process is re-leased at once (a renewal), and the bucket's create-only commit log keeps processes sharing it from forking. A runtime on a new bucket is a new holder and waits as above.
- **Return to the cloud.** On reconnect, the device pushes its offline commits to the runtime through a new authenticated endpoint. The runtime verifies the chain (signature, rev order, prev data), applies the commits, emits them on the firehose, and only then receives a fresh lease.
- **Offline commits are provisional** *(call made in review)*. When the device takes over, its replica may be missing the runtime's last few commits (replication lag). Commits the device signs while cut off are kept as operations plus provisional commits. On reconnect the device:
  1. fetches the runtime's tail,
  2. replays its offline operations on top of it,
  3. re-signs them with new revs (record CIDs are unchanged),
  4. pushes the result.

  Conflicts are rare because record keys are TIDs. A real conflict, such as both sides editing the same record, is resolved last-writer-wins by timestamp, and the overwritten version is kept locally. The rejected alternatives were losing the runtime's tail, which breaks the sovereignty guarantee, and synchronous replication to the device, which breaks Goal 3.
- **Several devices** *(call made in review)*.
  - At most one party holds the lease.
  - The **primary** device is the one holding the highest-priority device rotation key, `rotationKeys[0]`. Core derives this from the key list; it is never a flag a caller asserts.
  - **Only the primary issues leases** *(decided 2026-12-12)*: grants, renewals and takeovers. One issuer means one epoch counter. A lease signed by any other key is rejected. Other devices sign only under a lease issued by the primary.
  - **A lease goes to a new holder only after the current lease expires (plus skew) or its holder signs a release** *(decided 2026-12-12)*. Renewing the same holder is always allowed. A holder that has lost its lease state assumes an unknown lease may exist and waits `length + skew` from first start before taking over.
  - **An attach with no stored lease state starts recovered** *(decided 2026-12-21)*. With no lease state on the device, `attach` (and a rebuild) assumes an unknown lease may exist and issues nothing before `length + skew` has passed. The only exception is a DID the device itself created in the same run, which comes with account creation (plan 4).
  - **A recovered wait binds on both clocks, and a restart never forgets a lease's bounds** *(decided 2026-12-26, from the clean-sheet review's HIGH-1)*. Every recovered window binds on the wall clock and on the monotonic clock from the moment it starts, so a wall clock stepped forward never shortens it. A cut-off device that reboots queues writes for one full window before it signs offline. A daemon that restarts keeps the stored lease state's `max_expires`, `max_skew` and `highest_epoch`. It waits for the longer of the configured length and the furthest stored expiry, so lowering the lease length (turning on a renewer) never shortens the wait for a lease already issued. A shorter configured length is issued from the restart on (a runtime booted on it refuses longer leases); a longer one is not issued while the stored config is shorter, since a runtime booted on it would refuse it (A4-R7; how to lengthen is open for Ian). Shortening changes only what is issued: the longer config is kept for every bound (the recovered window, the skew, the restart wait and its monotonic cap) until the next hand-over, when nothing issued on it can bind any more (A4-R10). *The rule as built (A4):* monotonic time restarts with the process, so what persists is the wall bound, and each process binds it on its own monotonic clock from its start. For a lease the stored state names but this process did not issue, no other holder (a rebuilt runtime, or the device taking over) is leased before wall time `W = max(start + length + skew, max_expires + max_skew)` nor before monotonic time `start_mono + min(W − start, cap)`, whichever comes later in real time; the holder it names is renewed at once. Here `length` and `skew` are the longest of the configured, the stored config's and the stored lease's own (A4-R3), and `cap` is that window plus the furthest an issuer's clock may run ahead (`MAX_FUTURE_SKEW`), so a wall clock behind at the start (before NTP) never stretches the monotonic wait past what any lease could run, and never shortens a real bound (A4-R9). *The invariant (A4-R13):* within a process, the device's monotonic floors only grow. A claim's floor (the current holder's leases since the last hand-over) is the latest, over every lease of the claim the process issued or found stored, of when it could stop binding: issued here, its issue's monotonic time plus its own length and skew; found stored, the restart wait above. A renewal (a shortened one included), a shortened config, a switch or a rebuild never lowers it. Only a hand-over starts a new claim, and every lease is issued through one gate, so a hand-over is past the old floor or follows a recorded release or rotation that ended the claim. "Start" is the process's: a driver replaced in the same process (a rebuild, a switch) inherits the floors' values as they are, never recomputed from the wall clock (A4-R14), so a recovered window keeps what is left of it there, neither entered again nor shortened (A4-R2, A4-R11). A stored lease or window the carried floors do not account for binds a full window from the switch, as after a restart, never below what was carried: a window's floor is tagged with the stored window's wall bound and entry count (the state counts every entry, since one made under a wall clock stepped back leaves the bound as it was), and an issue, never before the floor, ends it (A4-R15). `crates/device/tests/lease_wait_props.rs` checks this against ground truth kept on the monotonic clock, including the set-aside bound, which is never `None` while a runtime's lease could be valid. A stored recovered window not yet ended by an issue is extended to one full window from the start (never shortened) whatever the wall clock says, and binds every holder on both clocks the same way, and a recorded release does not end a window entered after it (A4-R1), as does one a stale state enters (the runtime shows an epoch above the store's), which keeps its bounds too. A clock stepped back after the restart lengthens the wall wait; one stepped forward is held by the monotonic one. *This replaces the macOS daemon plan's process-scoped floor (2026-12-21), under which a lease issued before a restart bound by the wall clock alone.*
  - **A runtime that may hold a lease is never set aside before that lease has expired** *(decided 2026-12-26, from the review's CRIT-3 and HIGH-12)*. While the device still holds a new runtime's grants, a re-run heals it as it heals a runtime cut off after hydrate. Once the grants are released, the runtime may hold a lease and writes the replica lacks. A re-run that finds it dead waits until any lease it could hold has expired plus skew, catches the replica up if the runtime still answers, and only then sets it aside and rebuilds. *As built (A4):* "dead" means the runtime does not answer its control endpoint after the probe's retries (a head behind the device is no test once it may be leased). The wait is the lease driver's own takeover bound (`lease_bound`: the stored expiry plus skew, the monotonic floor, any recovered window). While it runs, the journal records `heal_after` (µs) and `heal_why`, the run reports them, and `status` shows them under `deployment_operation`; nothing is destroyed. A failover waiting so is `waiting`, so the daemon resumes it, but an unattended run past the wait only names its command (a fresh runtime is made only by command), as a move's does. A set-aside after the release retires the dead runtime's bucket for `pdsswarm cleanup` (it may hold writes) and never deletes it at the end (A4-R4). The bucket is retired by the set-aside's own write, so a cut before it never leaves a bucket the deployment ends up on retired, an abort after it never leaves the bucket untracked, and `cleanup` never deletes the current deployment's bucket (A4-R12); one before it destroys it, as before. The hold taken to set it aside is taken only if no lease binds, checked under the lock a tick leases under (A4-R5); it is journalled (`granted`) first, and if the runtime answers again before the set-aside, the next run lifts that hold and finishes onto it (A4-R6). On a reused bucket the dead runtime's Machines must be confirmed destroyed first. The failover heals from stage 5 to 7 (switch, crawl and release, lease), the move at stage 5 (the send, then the release).
  - The lease carries its skew margin (`skew_micros`), signed by the primary; runtime and devices both use it (decided 2026-12-18). Each party applies the larger of the lease's value and its own configured margin.
  - Changing the primary means reordering `rotationKeys` with a PLC update, which is an online action.
  - Up to 4 devices hold rotation keys (5 slots, one reserved for the offline recovery key). Further devices are lease-only signers.
  - If the primary is lost, another rotation-key device promotes itself with a PLC update.
- **Lease length and renewer** *(decided: both, configurable)*.
  - The time the runtime may sign with no device online is the same as the time a cut-off device must wait before signing. That is one setting, not two.
  - **Default: 24 h**, so a phone-only user keeps apps working through a normal day. While cut off, the user can still compose; posts queue on the device until expiry.
  - **With an always-on renewer**, the default drops automatically to a short lease (15 min) that the renewer keeps rolling. The renewer *is* the primary: an always-on home server or desktop whose key is placed first in `rotationKeys`. If it is lost, a phone promotes itself with a PLC reorder.
  - Both values are user-configurable.

### Replica and sync

- **The device's copy is never rolled back** *(decided 2026-12-21)*. If the runtime serves a repo that is older than, or not descended from, the device's copy, the device stops following, keeps every block, and alerts the user; the remedy is a rebuild of the runtime from the device. It never resolves this automatically.

- **The replica adopts only repo keys its own vault holds** *(decided 2026-12-22)*. A change of `verificationMethods.atproto` to any other key halts following and alerts: another key holder changed the DID.
- **The device follows the runtime's firehose** for its own DID and keeps a cursor. It stores every commit, all MST blocks and all blobs.
- **Gap fallback.** If the cursor falls behind the runtime's retention window (72 h), the device resyncs with `getRepo` plus the blob list.
- **Commits made by the device** while it holds the lease are pushed to the runtime as described above. The runtime never holds data the device has not yet replicated for longer than the replication lag. The device surfaces that lag as a health indicator.
- **Account state outside the repo** *(call made in review)*:
  - **Replicated to the device** over a private authenticated channel: Bluesky preferences, account settings (email, status) and the password hash.
  - **Not replicated:** OAuth grants, refresh tokens and app passwords. A rebuild from the device alone requires apps to sign in again. A rebuild from a surviving bucket keeps them.
- **Blobs** are replicated in full by default. A size cap per device and a "cold storage" device role are left to the builder. `listBlobs` lists every stored blob, referenced or not; devices replicate all of them (decided 2026-12-18).

### Runtime

- A single Rust binary in a VM or container.
- Hot state lives in an S3-compatible bucket with a local disk cache, using the vlpds approach: the bucket is the runtime's durable state, and the device is the durable state that has to survive.
- Firehose seqs are `max(last + 1, unix_micros)`, so a rebuilt runtime on the same hostname never goes backwards, and seqs stay below 2^53 (the event-stream spec's bound) until about 2255. **A seq from beyond the clock is refused** *(decided 2026-12-25)*: the device refuses a frame seq, and the runtime a `seq_floor`, above now + the allowed future skew (the bound TIDs use) or at or above 2^53, so a compromised runtime cannot poison the cursor and the next rebuild. The increment is checked, and release builds keep overflow checks on. Only the lease holder emits, so no writer bits are needed. vlpds's `unix_micros × 256 + writer` exceeds 2^53. **A stored cursor beyond the clock** *(decided 2026-12-26)*, left by a compromised runtime, is never clamped, because relays may have seen those seqs: a rebuild on the same hostname waits until the clock passes the cursor and says when that is; past a day, or at or above 2^53, it refuses and names `pdsswarm move-hostname`, since a new hostname starts a fresh seq space.
- The OAuth authorization server uses a DPoP nonce derived statelessly from a secret, so a restart or a rebuild from the *same bucket* keeps sessions valid.
- Blobs are served with immutable cache headers keyed by CID, so a CDN can absorb spikes in demand.
- The repo signing key is supplied with a lease and kept in memory only, never in the bucket or anywhere else at rest.
  - **Commits** are signed only while the lease is valid.
  - **Service-auth tokens** for proxying app requests (timelines, feeds, notifications) may still be signed with the in-memory key after the lease expires *(decided 2026-12-13)*. They never touch the repo, so they cannot fork it, and apps keep reading while every device sleeps.
  - **After a restart** the runtime has no key until a device next delivers a lease *(decided 2026-12-13)*. It comes back read-only, its own repo reads and the firehose still work, and it reports that it needs a lease. With an always-on renewer the gap is seconds.
- **The control channel checks the device before it reads** *(decided 2026-12-26, from the review's MED-2, MED-4 and LOW-6)*.
  - Hydrate checks the device token before it takes the hydrate slot or reads the body. On a fresh bucket the device registers its device list first, through the self-authenticating `POST /control/v1/devices`.
  - Device tokens name the HTTP method and the full path, not only a path family: `lxm` is `"METHOD /path"`, e.g. `"DELETE /control/v1/passkeys/{id}"`, without the query.
  - A device-authenticated `refresh-identity` is not subject to the shared unauthenticated rate limit.

### OAuth sign-in and permissions

- **Sign-in is a passkey** *(decided 2026-12-20)*. The authorize page asks for a WebAuthn assertion whose RP ID is the PDS hostname. There is no password on the OAuth page. `createSession` with the account password stays for apps that have not moved to OAuth.
- **Permissions are granular** *(decided 2026-12-20)*. The full atproto permission grammar is parsed and enforced, including `include:` permission sets resolved through Lexicon resolution, plus the `transition:*` scopes.
- *(Calls made in plan 2b.)*
  - **Enrolment.** A passkey is enrolled only through a one-time link that a device requests over the control channel. The link is valid for 10 minutes and works once. Removing a passkey is also a device action.
  - **Recovery** from a lost passkey is a device enrolling a new one.
  - **Passkey public credentials are account state.** They are replicated to the device through `/control/v1/account-state`, and the device restores them after hydrate, so a rebuild from the device alone keeps them. Until they are restored, the rebuilt runtime has no passkeys and fails closed. OAuth sessions are still not replicated.
  - **A device removing a lost passkey chooses whether to revoke the app sessions it approved** *(decided 2026-12-20)*. The device UI turns revocation on when the passkey is marked lost. The passkey's browser sign-ins always end.
  - **Compromise reset** *(decided 2026-12-20)*. A device can replace the OAuth and session signing secrets, which ends every app and password session. The reset is a step in recovering from a compromise when the old bucket is reused.
    - **A reset reaches every process on the bucket** *(decided 2026-12-20)* through a secrets generation counter: within 15 minutes on a periodic check, or at once when a token fails verification there.
  - **Rate limits read the client address from a configured trusted proxy header** *(decided 2026-12-20)* (`PDSSWARM_CLIENT_IP_HEADER`, e.g. `X-Forwarded-For` or `Fly-Client-IP`; off by default, when the socket peer is used).
  - **A hostname change invalidates every passkey**, because the RP ID changes, and the device re-enrols. The heavier failover path already expects this.
  - **No silent sign-in.** Every authorization shows the consent page. A passkey sign-in stays valid for one hour in a browser cookie.
  - **Service auth is tighter than the reference PDS** *(decided 2026-12-26, from the review's HIGH-2)*. For the chat audience, a `getServiceAuth` with no `lxm` needs `transition:chat.bsky` (or a matching `rpc` grant), not just `transition:generic`. A token for this PDS's own `uploadBlob` needs `blob:*/*`, because the blob's type is unknown when the token is minted.
  - **`/oauth/revoke` authenticates confidential clients** *(decided 2026-12-26)*, as RFC 7009 expects. Client authentication is decided by the request alone: only a request with a `client_assertion` costs a metadata fetch, the client is `client_id` or else the assertion's `iss`/`sub` (RFC 7521 §4.2 makes `client_id` optional with an assertion; RFC 7523 §2.2 sets `iss` and `sub` to the client id), and a bad assertion is 400 `invalid_client` whatever the token. Then the token is looked up. A public client's token is revoked as before. A confidential client's token is revoked only for a request authenticated as that client; anyone else gets the same 200 as for a dead token (RFC 7009 §2.2), so the endpoint is no liveness oracle *(decided 2026-12-26, A5-R2/R3)*. Every revoke is limited to 30 a minute per address; only revokes with an assertion (the only ones that fetch) also share PAR's global ceiling of 300 a minute, so empty revokes cannot lock out revocation *(decided 2026-12-26, A5-R7)*. Rate limits count an IPv6 address by its /64.
  - **Service-auth chat checks fail closed** *(A5-R1, A5-R8, A5-R9)*: a chat NSID is recognised in any case, and the chat host in any case, with any port or a trailing dot. A did:web audience must be a plain host, `[A-Za-z0-9.-]+` with an optional port of digits written `%3A` (the rule `did_web_url` resolves by; punycode `xn--` hosts are plain). Anything else (another escape, a non-ASCII or control byte, a delimiter, a path) is refused with 400 `InvalidRequest` by `getServiceAuth` and the proxy before any scope check, and `allows_rpc` refuses it to every scope as well.

### Provisioning, failover and rebuild

- **Pipeline:** provider adapter (VM + bucket) → DNS → hydrate from the device replica → grant lease → `requestCrawl`.
- **Failover keeps the hostname:** build a new runtime from the device replica (or the old bucket, if it is still reachable) and repoint DNS. The relay sees no new host. The new runtime gets a lease only under the wait-or-release rule above:
  - **Graceful:** the old runtime signs a release, and the new one is leased at once.
  - **Ungraceful, waiting:** the new runtime is leased once the old lease expires.
  - **Ungraceful, fast** *(decided 2026-12-12)*: the primary signs a PLC update that rotates `verificationMethods.atproto` to a new repo key. Commits from the old runtime then fail verification at relays, and the new runtime is leased with the new key immediately. This costs one PLC operation and needs the primary online. Writes the old runtime had not yet replicated are lost.
- **After a confirmed repo-key rotation the next lease is immediate** *(decided 2026-12-22)*, to any holder: commits under the old key verify nowhere, so every earlier lease is dead. This applies to a rotation signed by `rotationKeys[0]`, and to a recovery operation with the 72 h caveat above. Before hydrating a runtime, the device signs one new head commit (same data, new rev) under the new key, since hydrate and relays check the head against the current key.
- **The lossy rotation path is explicit** *(decided 2026-12-22)*. A routine `rotate-repo-key` whose runtime does not answer stops with an error and changes nothing; only `--failover` (which plan 4b's failover orchestration passes) takes the cut-off path that self-leases, re-signs the replica head and drops the runtime's unfollowed writes.
- **Hostname change** (rare): the device signs a PLC update of the service endpoint, and the new runtime emits `#identity`, `#account` and `#sync`.
  - **The DID never names a host nothing serves** *(decided 2026-12-26)*: before the endpoint operation is sent, the move checks that the new runtime answers. If it doesn't, re-running the move rebuilds onto a fresh runtime and only then sends. The move keeps sole ownership of its journal; before the operation is sent it can also be aborted.
- **A re-run heals a runtime the device never recorded** *(decided 2026-12-26)*: a failover or a provision cut after its new runtime hydrated, but before the device recorded the rebuild, is healed by re-running it, as a move is. The re-run sets the hydrated app and bucket aside, destroys them, and rebuilds onto fresh ones. The device trusts only what it recorded itself, never a repo a cut-off run left in a bucket.
- **Open question: what a 404 proves about a dead new app** *(behaviour kept by Ian 2026-12-27; still open)*. When a failover sets aside a new runtime it made in this run and that runtime is dead, a 404 from listing the app's Machines is taken as confirming they are gone, and the app is set aside. For the old app the same 404 is refused, because it may only mean the token cannot see the app (the Fly adapter's `destroy_machines` comment). The asymmetry rests on the app being one this run created. Pinned by `a_dead_runtime_on_a_reused_bucket_whose_app_is_gone_is_set_aside`; revisit if a provider's 404 can mean "not visible" for an app the device made. **Live answer (2026-12-27, `live_app_lifecycle`):** Fly's Machines API returns the same `404 {"error":"app not found"}` for an app it deleted and for a name that never existed, so the 404 proves only that this token cannot see an app by that name. Proposed hardening (not yet decided): before accepting the 404 for the new app, revoke the new app's scoped Tigris key as a hard step, which fences it at the bucket whatever the 404 meant.
- **The rebuild path is exercised routinely,** for example on a schedule against a throwaway hostname, so "the device alone can restore everything" is tested rather than assumed.
- **Handles:** an `_atproto` TXT record, managed through a registrar/DNS adapter.
- **First adapters** *(decided 2026-12-22)*: **Fly.io Machines** for the VM and **Tigris** (S3-compatible) for the bucket; **Cloudflare DNS** for records, on a domain the user brings with its nameservers at Cloudflare. Registering domains is out of scope for now: Marque offers only an interactive MCP server, which an unattended failover cannot drive.
- **The device keeps the runtime image** *(decided 2026-12-23)*. A static Linux build of the runtime, packed as a one-layer OCI image, is kept in the device's state directory; provisioning pushes it to the user's own provider registry (on Fly, `registry.fly.io`) over the registry API. No Docker, `flyctl` or third-party registry is needed at failover time, so the device plus a fresh cloud account is enough.
- **Failover starts on a command, and may start itself only on the waiting paths** *(decided 2026-12-23)*. `pdsswarm failover` runs it. The daemon may fail over by itself once the runtime has been unreachable past a configured threshold, but only on paths that need no PLC operation (a graceful release, or waiting out the lease). Fast failover needs Touch ID and the typed confirmation, so it is always a command.
- **Each failover or rebuild is a new app; DNS moves to it** *(decided 2026-12-23)*. On Fly: a new app (any region) with a new bucket, or the old bucket when it is reachable and the user chooses it; the Cloudflare record is repointed and the certificate issued for the new app; the old app is destroyed once the new one is leased. The same steps work across accounts and providers.
- **A graceful release leases the new runtime at once** (this section's "Graceful" point, made explicit 2026-12-23): a release the old holder signed ends the monotonic wait, after a daemon restart too, and no grant goes back to the released holder.
- **The waiting path keeps the old bucket** *(decided 2026-12-23)*. A waiting failover reuses the old bucket, which holds every write the silent runtime accepted, once the provider confirms every old Machine destroyed, and the device checks that the bucket's repo extends its replica. Building from the device alone, which drops the silent runtime's unfollowed writes, is an explicit `--from-device` choice (like `--failover`) and never automatic.
- **Automatic failover is on, with strict guards** *(decided 2026-12-23)*: after 30 minutes of the device's awake time (sleep does not count) in which both the runtime's provider address and the public hostname fail from the device; only the old-bucket waiting path; at most once a day. The provider must also say so *(decided 2026-12-24)*: the Machine carries a provider health check on the runtime's `describeServer`, and automatic failover fires only if the provider API reports the Machine not started or its check failing. A network that blocks the runtime but reaches the provider API therefore causes no failover, and neither does a provider API the device cannot reach.
- **The drill is full, minus the password** *(decided 2026-12-23)*: weekly, every blob uploaded, a throwaway hostname with real DNS and a public TLS certificate (it appears in certificate-transparency logs), account state restored without the password hash so no one can sign in to the public drill runtime with the password.

### Creating a new account

*(Decided 2026-12-21.)* DID creation belongs with the other PLC operations (provisioning, plan 4). The genesis operation must include an offline recovery key last in `rotationKeys`, so losing the device's hardware key never loses the DID.

- **The recovery key's form is chosen per account** *(decided 2026-12-22)*: either a 24-word phrase (BIP39, 256 bits of entropy, a P-256 key derived from it, shown once, confirmed by typing back three words, never stored), or a P-256 key generated on a YubiKey (PIV) kept offline. Both can sign a PLC operation for recovery.
- **The recovery key stays last, and a recovery is provisional for 72 h** *(decided 2026-12-22)*. Any device key outranks it, so the lost device's key can override a recovery within the PLC window. `recover` shows when the operation becomes final, and the recovering device watches the audit log until then and alerts on any override. A leaked phrase never outranks a device.
- **Only the directory lifts an override halt** *(decided 2026-12-22)*. When a recovery is overridden, the recovering device stops following and granting, and no command clears that. The halt lifts by itself only when the directory again names this device's rotation key and its repo key (another recovery, or another device re-adding it); until then `status` shows the alert and why.
- **A recovery replaces the recovery key** *(decided 2026-12-22)*. The recovery operation sets `rotationKeys` to the new device's key and a *new* recovery key (a new phrase, or a YubiKey), and removes every other device key; the phrase typed into the new device dies with it.
- **After recovery the account is reset** *(decided 2026-12-22)*. Joining a running runtime after a recovery ends every OAuth and password session, removes every passkey and sets a new password; the user re-enrols a passkey. The joined repo comes from the runtime, and the user is told no surviving device vouched for it.
- **The phrase is SLIP-0010** *(decided 2026-12-22)*: BIP39 seed, no passphrase, P-256 (NIST256p1) at a fixed pdsswarm path, so other tools can rebuild the key.
- **"Created in the same run" lasts until the first attach** *(decided 2026-12-22)*. `create` stores a marker; the first attach that finds it with no lease state leases at once and clears it.
- **The CLI may submit to the real directory** *(decided 2026-12-22)*, gated in the PLC client itself: a non-loopback directory needs a confirmation typed on the terminal (`/dev/tty`), which covers daemon commands and resumed operations too. Agents and tests never use it.
- **Daemon identity commands confirm in the user's terminal** *(decided 2026-12-22)*. The CLI shows the operation and reads the confirmation on its own `/dev/tty`, then passes it to the daemon over the owner-only socket. The confirmation is bound to that one operation's CID and is saved with the journalled operation, so a daemon with no terminal (launchd) can finish an operation the user confirmed, after a crash too. An operation the user never confirmed is never sent to a non-loopback directory.
- **Joining after recovery may accept a repo signed by any past atproto key** *(decided 2026-12-22)*. The keys are the DID's `verificationMethods.atproto` values from the non-nullified audit log before the recovery. A head signed by the last of them is accepted as before; one signed by an earlier key (a lost device's unfinished failover) is accepted only after a warning that names the key and when it was replaced, notes that a compromised runtime may have signed with it, and gets the user's confirmation.
- **The YubiKey recovery key is deferred** *(decided 2026-12-22)*. The `yubikey` crate versions that support current firmware's management keys conflict with the workspace's `rsa` (through `webauthn-rs`); until that is resolved the recovery key is the phrase.

### Ending an identity (tombstone)

*(Decided 2026-12-25.)* `pdsswarm tombstone` ends a DID for good: a test identity after a live check, or a user leaving pdsswarm for nowhere.

- **Identity only.** It signs and submits a PLC `plc_tombstone` operation (`{type, prev, sig}`, signed like every operation) and does nothing in the cloud. Tearing down the deployment is `pdsswarm teardown` (below); an irreversible step never waits on cloud calls that can fail halfway.
- **Signed by the device's rotation key**, with Touch ID, through the same journalled path as the other identity operations, and the same typed confirmation bound to the operation's CID for a non-loopback directory.
- **The user also types the account's full DID.** A slip or a pasted command cannot end the wrong identity. The DID is used because it never changes; a handle can.
- **Only a final tombstone is signed** *(decided 2026-12-25, replacing "final when `rotationKeys[0]` signs it")*. The device signs one only when its rotation key is `rotationKeys[0]` and no operation in the DID's log is still nullifiable (none signed by a lower-ranked key less than 72 h ago, as after a phrase recovery). Otherwise it refuses and says when a tombstone becomes possible; a second device asks the primary. So the confirmation's "this is final" is always true, and a device never ends itself for a DID that comes back.
- **The runtime is asked to release** *(decided 2026-12-25)*. Once the directory confirms the tombstone, the device asks the leased runtime for a signed release, so it goes read-only at once. Best effort: an unreachable runtime changes nothing, and its lease runs out.
- **Afterwards the device treats the DID as ended.** Once the directory confirms the tombstone, the device grants no lease, signs no commit and starts no identity operation for that DID, and `status` says the identity is tombstoned. Nothing on the device clears that.
- **Calls made in review** *(2026-12-25)*: after a confirmed tombstone the device refuses provision, failover, hostname move, drill and rebuild, and allows only `cleanup` and `teardown`. A tombstone does not start while a failover is journalled. A vault that ended a DID stays ended; a new identity uses a new vault. A tombstone the device did not sign is the watchtower's concern (plan 6), not this command's: a final one leaves the DID dead everywhere, and the runtime's commits stop verifying.

### Tearing down a deployment

*(Decided 2026-12-25.)* `pdsswarm teardown` destroys the current deployment: the app and its Machines, the bucket and its scoped key, and the DNS records pdsswarm made for it. It is separate from `tombstone`, and is what anyone leaving, or ending a live check, runs instead of three provider consoles (Goal 8). *(Calls made with the decision, open to Ian's correction:)*
- **Typed confirmation** of the hostname on the terminal, after a summary of what will be destroyed.
- **The replica must hold the runtime's head first.** Before the bucket goes, the device catches up and checks that its replica holds every commit and blob the runtime has; if it cannot, teardown refuses (the sovereignty test: the bucket must never take the only copy with it). A tombstoned DID skips this check.
- **The deployment record goes with it**, so automatic failover and the drill have nothing to act on afterwards. On a live DID, the confirmation warns that the identity then points at a hostname with no server, until a new `provision`. Teardown keeps the lease state (epochs and the recorded release), so the monotonic rule still holds, and forgets only the runtime it followed; a `provision` after a checked teardown builds from the replica with nothing lost and is leased at once under the recorded release.
- **The replica check covers account state too**, pulled fresh, not only commits and blobs; and a teardown that refuses leaves any hold it did not place in force.
- **Journalled and resumable,** like provisioning; each step is idempotent, so a run cut off part way finishes on the next.
- **No Touch ID for teardown or cleanup yet** *(decided 2026-12-26, from the review's HIGH-7)*. Access to the owner-only socket carries the CLI's confirmation authority. The typed confirmation guards against tests and agents, not against code running as the user, which the Keys section already accepts. This is revisited when the signed app puts provider credentials behind app-bound keys, the point at which Touch ID would protect anything.

### Migrating an existing account in

Decided: in scope.
1. Create the account on the new runtime under a reserved signing key.
2. Export the repo, blobs and preferences from the old PDS; import them into the runtime and the device replica.
3. Get the PLC operation signed:
   - by the old PDS (email token flow), or
   - by a rotation key the user already holds (for an uncooperative or dead old PDS).

   The operation sets the new service endpoint and the new signing key, and orders `rotationKeys` as device keys first, then the offline recovery key. The old PDS's key is removed.
4. Activate the account on the new runtime (it emits `#identity`, `#account` and `#sync`), deactivate it on the old PDS, and `requestCrawl`.

### Watchtower

- The device polls `plc.directory/{did}/log/audit` and alerts on any operation it did not sign. It can override within 72 h using a higher-priority device rotation key.
- It also monitors relay status for the host (`getHostStatus` / `getRepoStatus`) to catch throttling.

## Decisions of 2026-12-28 (Ian, from the clean-sheet review's open questions)

Taken as advised by the second review (`docs/reviews/2026-12-26-clean-sheet-dispositions.md`, "Progress (2026-12-27, later)").

1. **Device firehose slots (A1-R1):** the runtime reserves 4 firehose slots for device-authenticated subscribers, outside both the 64-slot public pool and the per-IP cap. No `Authorization` header uses the public pool; a bearer token that fails device auth (`lxm = "GET /xrpc/com.atproto.sync.subscribeRepos"`) gets 401 rather than falling back.
2. **A commit's rev stays inside the lease (LOW-4(a)):** `signing_window` returns the lease end (`expires - skew`) with the bound, from one lock acquisition, and a commit whose `rev` reaches that end is refused read-only.
3. **Shared bucket files (MED-3):** no lease-epoch rule. Revocations and secrets become create-only markers (`account/revoked/{jti}`, `secrets/gen/{n:020}.json`); `account/devices.json` is a compare-and-swap ordered by the list's version (the higher version wins); `account/state.json`, OAuth sessions and the announced identity are ETag compare-and-swap with bounded retry and re-apply. `HEAD` stays a blind put: it is a hint, and the log is authoritative. Tigris honours `If-Match` (live check, 2026-12-27).
4. **The lease driver's lock (MED-9):** an operations lock serializes tick, write and hand-back; the state lock covers only decide, sign and commit (and the `grants_held` check, keeping A4-R5's check-and-hold atomic); no network call or wait holds it. Done together with Verification Phase 1's `decide()` extraction.
5. **A fresh runtime and an old device list (A5-R4):** provisioning passes `PDSSWARM_MIN_DEVICE_LIST_VERSION` (optional, default 0) whenever the store has a device list; the runtime refuses a list below it (409) and seeds its lease state's floor from it at boot.
6. **`/oauth/revoke` (RFC 7009 §2.2):** confirmed as built.
7. **Lengthening the lease when `always_on` goes off (A4-R7):** option (a). The runtime reports its maximum lease in `/control/v1/identity`; the device issues `min(desired, runtime max)`, never below `2 × skew`, so `shorten_config` no longer latches the shorter length after a failover onto a longer-lease runtime. `pdsswarm status` warns when the runtime caps the lease below the configured length, naming the failover that would apply it.
8. **I7's scope:** the invariant check exempts a Machine delete on the old app only while the deploy journal is a bucket-reusing failover at stage 3.
9. **A tombstoned DID:** the device stops following it, hand-attached or deployed. `Daemon::idle` is fixed: a tombstoned DID is idle even while a deployment record remains (seen in the live check during teardown).
10. **`_atproto` on a live-DID teardown (A3-R5):** kept, and the teardown's output says so.

Also decided: when the daemon starts on a saved runtime older than `MIN_RUNTIME_VERSION`, it warns (status and log) and does not refuse.

## First platform

Decided: **a macOS CLI plus daemon.**
- It uses Secure Enclave rotation keys, with Touch ID per PLC operation and per device-list change; leases are signed by the unattended lease key (decided 2026-12-21). plc-touch is the prior art.
- The daemon can act as the always-on renewer when the Mac is the primary and awake.
- iOS and Android come later, through mobile bindings to `crates/device`.
- **The app comes after the second device and the watchtower** *(decided 2026-12-24; Goal 8; the watchtower moved ahead of it 2026-12-25)*: a signed macOS app first (menu bar: setup, status, approvals, failover, recovery), which also moves the enclave keys from file handles to keys bound to the signed app; then iOS and Android. Open questions for its plan, not yet decided:
  - **Accounts and credentials.** Today the user brings Fly.io, Tigris and Cloudflare accounts and pastes API tokens. The app must either drive sign-up and token creation (OAuth where the provider offers it), or offer a path where the user brings nothing.
  - **Domains.** Today the user brings a domain with its nameservers at Cloudflare. A non-technical user needs the app to register one through a registrar API, or a default hostname under a shared domain (with the relay-throttling and sovereignty trade-offs that brings). deSEC `dedyn.io` names are the leading candidate for the shared-domain path (see "Later candidates: resilience").
  - **Recommendations from the external Goal 8 review** *(recorded 2026-12-29 as recommendations for the app plan, not decisions; Ian)*:
    - **Separate the name from the host.** The user owns the name (a free `dedyn.io` name, or their own domain) and points it at whichever host runs the runtime. A "host broker" (anyone offering a runtime slot and a bucket on a small open protocol) may come later, as a provider of compute and storage only. A broker subdomain would make leaving the broker a hostname change (PLC endpoint change, `requestCrawl`, relay throttling), which is soft lock-in.
    - **Day 0 is bring-your-own-cloud**, with the name separated from the host as above. Browser sign-in to Fly is not an API Fly offers third parties, and returns an account-wide token, so scoped deploy tokens stay. Whether Tigris created through Fly can still issue per-app scoped keys is unverified.
    - **The default name is a free `dedyn.io` name** the user owns (deSEC sign-up needs one email confirmation), upgradable to a custom domain. The 7-minute certificate wait is overlapped with the rest of onboarding.
    - **A recovery kit replaces the three-word quiz:** printed, with a QR code and the words, or saved in an end-to-end encrypted password manager (as the anti-goals allow since 2026-12-28), never in storage its provider can read.
    - **Passwords are off by default**, opt-in for apps that have not moved to OAuth (`createSession` stays for them).
    - Ship the runtime image inside the signed app; one setup wizard; three health states; no failover of a healthy runtime without a confirmation; "Delete account" wraps tombstone, cleanup and teardown, which stay separate commands underneath.

## Scope of the device in project 1

*(Call made in review.)* The device runs the repo engine, signing, leases, the replica, provisioning and the watchtower. It does not yet serve XRPC, OAuth or the firehose to other apps or peers; that is project 2.

That code still lives in crates that compile for the device. They must not depend on server-only infrastructure, so project 2 can turn it on without a rewrite.

## Later candidates: resilience

*(Recorded 2026-12-25 at Ian's request; candidates for later plans, not decisions. Each keeps one writer under the device's lease.)*

- **deSEC as a second DNS adapter**, beside Cloudflare, behind the existing `Dns` trait. It is also the leading answer to the app's "bring nothing" domain question: free `dedyn.io` names, each its own zone, created by API. Condition: failover repoints DNS, so the record TTL must be short. deSEC's forum reports a 60 s minimum on `dedyn.io` names and 3,600 s on the user's own domains unless support lowers it; confirm in that adapter's live check. On a `dedyn.io` name the PDS sits at a subdomain (`pds.{name}.dedyn.io`) so the CNAME setup still applies; the bare name would need Fly's A/AAAA addresses. Trade-off: a `dedyn.io` name depends on deSEC, which a user-owned domain does not.
- **Multi-provider DNS.** The domain's nameserver set names two DNS hosts (e.g. Cloudflare and deSEC), and pdsswarm writes every record to both, so either host's outage leaves the hostname resolving. DNSSEC with two signers needs care.
- **A standby domain at a different registrar**, for losing the domain itself (expiry, seizure, a registrar failing). The device signs the PLC endpoint move (and a handle change, if the handle is on the lost domain) to the standby hostname and calls `requestCrawl`. This is the existing hostname-change path, prepared in advance. It is public and starts under relays' new-host throttling, so it is for real loss only. One DID document can hold several `services` entries, but ATproto reads only `#atproto_pds`, one URL, and relays follow one host, so simultaneous endpoints give no redundancy.
- **Read replicas** in more than one region behind the same anycast address (Fly's assigned addresses are anycast), following the writer's bucket. Repo reads, blobs and proxied app reads stay up through a writer outage; writes and the firehose stay with the single leased writer, whose seqs must never go backwards on the hostname.
- **A warm standby writer**: a second Machine, in another region or provider, already hydrated from the bucket. Failover becomes a lease grant plus a DNS move instead of a rebuild. The device still decides who holds the lease.
- **Considered and rejected: Raft-style clustering of cloud nodes** (as in the non-goal "multi-node high availability"). A cloud quorum electing its own leader moves the authority over who writes from the user's devices to the cloud, which the sovereignty test forbids. A sleeping, travelling device cannot be a voter. Device writes while cut off would no longer be safe, because a quorum might still be writing. Three or more always-on nodes, ideally at different providers, multiply the cost and the places the signing key can leak from. All this to shorten failover from minutes to seconds for one person's account. Read replicas and a warm standby give most of the availability without it.

## Notes for project 2: local AppViews and spaces

*(Recorded 2026-12-23; an idea, not a decision.)* When partitioned from the internet, locally connected devices could run a small, ephemeral AppView over the repos they hold: their own and their known contacts'. Spaces (shared data among a defined group of members) fit this especially well. Check the spaces specification's state before designing against it.

- **What project 1 already gives it.** Each device holds a full, verifiable copy of its own repo and runs the same core as the runtime (Goal 7). Partitioned, the lease protocol makes the device the legitimate writer once the lease runs out, so its commits are real and go upstream through its own runtime when the network heals; nothing needs reconciling. Contacts' commits verify offline against keys from cached DID documents.
- **What it needs.** Devices serving XRPC to each other, local transports (Bonjour, Multipeer, Wi-Fi Aware), replication of contacts' repos, a DID document cache, and a small indexer scoped to the local group.
- **Limits.** Stock clients reach a PDS at `https://{hostname}`, which a nearby device cannot serve offline with a trusted certificate, so local mode needs a pdsswarm client or a local proxy app. Discovery must not broadcast the DID (the project 3 anti-goal): contacts find each other through per-contact secrets ("known contacts first").

## Left to the builder

- The concrete Rust ATproto libraries to build on; the storage engine for the core.
- Lease defaults: length, `skew_margin`, renewal timing.
- The first provider adapter (any S3-compatible bucket plus one VM host) and the first registrar adapter.
- The device-to-device encrypted key-sync mechanism.
- Blob replication policy beyond "full by default".
- The wire formats of the lease document and the offline-commit push endpoint.

## Decisions of 2026-12-29 (Ian, for the watchtower plan and the agent board)

- **The agent board.** Gemini (Antigravity) implements claimed tasks on its own branches; Claude Code stays the only integrator (`docs/agent-board.md`).
- **`listBlobs?since` is exact (AUD2-R6).** Each blob's first rev is stored in a file beside each snapshot. The change is additive (older runtimes ignore the file), and the runtime keeps it in memory beside `blob_refs`.
- **"Own" PLC op.** For the watchtower, an op is the user's own when it is signed by a key of any device in the signed device list, not only this device's key. This holds from the first watchtower build, before the second device lands.
- **The offending key is always removed.** A counter-op that nullifies a lower-ranked key's op removes that key from `rotationKeys`, with no flag to keep it. If it was the recovery key, a new recovery key goes into the same op, as `recover` does.
- **What triggers the hold.** Lease grants are held on any op that is not the user's own. The follower is not halted: the replica is what keeps the user independent of the provider. Revisit once multi-device use is common.
- **Lifting the hold, and accepting an op.** The hold lifts when the directory names this device again (as decided on 2026-12-22 for the override halt). A Touch-ID `watch accept` adopts a legitimate op the devices did not sign, such as the user's own use of the recovery phrase.
- **A foreign tombstone that goes final.** The identity is recorded as ended (`foreign: true`) and the device stops serving.
- **A counter-sign during a deployment.** It pre-empts a journalled failover or provision: the counter-sign is the more urgent of the two.
- **`validate: true` on repo writes (CONF-6).** The runtime holds no lexicons, so it refuses `validate: true` with 400 `InvalidRecord` for every collection, rather than accept a write it could not check. Bundling the `app.bsky` lexicons, so known collections validate as on the reference PDS, comes with the app.
- **The push relay stays in the watchtower plan.** It is a zero-trust `WatchtowerNotifier`: the user's public DID and a push target, no keys and no repo access.
- **When the watchtower hold lifts (refines the hold-lifting decision above).** The hold lifts when the foreign op is nullified or accepted. If that op removed this device from `rotationKeys`, the hold lifts when the directory names it again. Naming the device alone does not lift it, because most attacks keep the device's key.
- **This device's own key.** An op signed by this device's key counts as the user's own only if this device journalled it. An unjournalled op under its key (a Touch ID prompt approved by mistake, or a broken curve) is foreign. An op signed by another listed device counts as own for the hold, but is always shown in status. Until the device list carries each device's rotation key (with the second device), "own" means only this device's journalled ops, including a recovery this device journalled. Any other op under the recovery key is a foreign recovery, so a leaked phrase is never silent.
- **`watch accept` is signed by the device's control key**, not a rotation key, after a Touch ID check (the control key itself has no presence gate). Rotation keys sign only PLC ops.

## Decisions of 2026-12-29, the second device (Ian, from the G7 plan review)

The questions and the review are in `.superpowers/sdd/g7-second-device/claude-review.md`.
- **The ML-DSA key is chained (SD-1).** Each new device list's ML-DSA signature must verify under the ML-DSA key named in the previously accepted list. The first key is anchored by the pairing transcript on devices, and by a hash passed at provisioning on a fresh runtime. A list can never name its own PQ key into trust.
- **Promotion (SD-2).** An unplanned promotion, when the primary is lost, is one PLC op. It puts the surviving device first, removes the lost key and rotates the atproto key, as in the fast-failover path. A planned promotion is a handover. The runtime stops holder signing as soon as it sees the primary change.
- **The runtime's PQ holder key (SD-5).** The runtime makes an ML-DSA key per process, named in the lease, so releases carry a hybrid signature.
- **Another device's dangerous op (SD-8).** If another listed device promotes itself or removes this device, that op triggers the watchtower hold and offers the 72 h override. Status alone is not enough.
- **Control endpoints by role (SD-15).** Only the primary can release, lease or change the device list. Followers have read-only access to the control endpoints; they still write records and blobs through the runtime (SD-R2-5).
- **Provider credentials (SD-Q7).** Pairing offers to sync provider credentials, opt-in, sealed device to device (the runtime sees only hybrid ciphertext). Without them, a surviving device can't run the waiting failover.
- **SD-Q1..Q6** are as the review tightened them:
  - Secure Enclave ML-DSA-65 when available, with no silent fallback;
  - pairing through the user's own runtime, with the QR's secret carrying the security;
  - X-Wing through RFC 9180 HPKE;
  - a secondary is strictly single-issuer;
  - removal is `--compromised` by default;
  - device list v3 is required outright, with a device-side ratchet, including for a v2 list left in a reused bucket.

## Decisions of 2026-12-29, later (Ian)

- **Loopback redirects are allowed for native clients (CONF-4).** A discoverable native client may register `http://127.0.0.1:<port>` or `http://[::1]:<port>` redirects, with any port at authorization time (RFC 8252 §7.3), as the reference PDS does. `localhost` is not accepted. Every sign-in is still approved with a passkey on the consent page.
- **The name is Quarter**, and `quarters.at` is registered (EuroDNS). The crates keep the `pdsswarm` name until a rename tranche.
- **The second device, rev 2 (G7 re-check):**
  - **Recovery anchors afresh (SD-R2-1).** A device recovered from the phrase is in no earlier device list, so it can't extend the ML-DSA chain. Recovery always builds a fresh runtime with a new anchor, as the rebuild path does. A booting runtime adopts a stored v3 list only if it matches its anchor, and refuses registration with no anchor.
  - **The 72 h override against a listed device's promotion keeps history (SD-R2-3).** The counter-op rotates to a fresh atproto key and adopts the current runtime's tail; it never restores the old repo key, whose history relays have moved past. A promoted device leases only after the directory confirms its op.
  - **Followers write through the runtime (SD-R2-5).** A follower creates records and uploads blobs through the runtime, as any app does; it never holds a lease or signs commits. "Read-only" in SD-15 means control endpoints only.


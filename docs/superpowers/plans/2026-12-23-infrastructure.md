# Infrastructure Implementation Plan (plan 4b)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Mac provisions, fails over, moves and routinely rebuilds its cloud runtime on Fly Machines + Tigris behind Cloudflare DNS, from its own replica and its own copy of the runtime image, with no Docker, `flyctl` or third-party registry.

**Architecture:** A `provision` module in `crates/device`: one adapter per service behind narrow traits (`Compute`, `Storage`, `Dns`, `Relays`, plus a `Net` seam for reaching a hostname), an image packer and registry pusher, and journalled orchestrations (`provision`, `failover`, `move_hostname`, `drill`) built from shared idempotent steps. The lease driver learns that a signed release ends the wait; `attach` gains `adopt` (a reused bucket) and `hydrate_only` (the drill), and stops signing a device list when the stored one is current. The daemon switches runtimes through one `SwitchRuntime` interface. Tests run every orchestration against loopback mocks of Fly, Tigris, Cloudflare and a relay that start real in-process runtimes from the exact env the device sends. One final task, run only with Ian, checks the live services.

**Tech Stack:** Rust; `reqwest` (already used); `aws-sigv4` (Tigris S3 and IAM signing), `flate2` + `tar` (deterministic image layer), `sha2`; `cargo-zigbuild` + zig for the static `x86_64-unknown-linux-musl` runtime build (Task 1, installed on this Mac by the implementer: Ian approved 2026-12-23).

**Spec:** `docs/superpowers/specs/2026-12-12-sovereign-pds-design.md`: § Provisioning, failover and rebuild (every point, including those decided 2026-12-23), § The lease protocol, § Runtime, § Replica and sync, § OAuth sign-in and permissions (a hostname change invalidates passkeys), § Constraints (relays). API facts and what is UNCONFIRMED: `.superpowers/sdd/2026-12-23-infrastructure/research.md`. The design review this revision answers: `.superpowers/sdd/2026-12-23-infrastructure/design-review.md` (B1–B7, S1–S16, N1–N12 cited below).

**Roadmap:** 4a (done) → **4b (this plan)** → second device and signing-key sync → 5 (migration) → 6 (watchtower).

## Global Constraints

- **No agent and no test touches a real cloud service, DNS zone or relay.** Every adapter takes its base URL; tests point them at loopback mocks. Real defaults (`https://api.machines.dev`, `https://registry.fly.io`, `https://t3.storage.dev`, `https://iam.storage.dev`, `https://api.cloudflare.com/client/v4`, `https://bsky.network`, `https://relay1.us-east.bsky.network`) appear only in `provision::Endpoints::real()`, used by the CLI and the daemon. Adapters refuse plain `http` except to loopback (`daemon::is_loopback`). Task 11 is run only by Ian, or with his explicit go-ahead for each resource. Installing zig, cargo-zigbuild and the musl target locally (Task 1) is allowed.
- **Exactly one writer.** No runtime is granted a lease while another may still sign:
  - grants are held (plan 4a's `hold_grants`, journalled) from before any release until the daemon has switched to the new runtime (B2);
  - a runtime starts on a reused bucket only after the provider confirms every Machine of the old app **destroyed** (not stopped: `autostart` would restart it, S2);
  - a drill runtime is never granted a lease and is never activated.
- **No unattended Touch ID.** `rebuild`, `adopt` and `hydrate_only` send the stored device list and sign nothing with the rotation key (B5). Auto-failover and the drill never reach a rotation-key signature.
- **The device's admin credentials never leave the device.** The Fly token, the Tigris admin key and the Cloudflare token live in the keychain (`SecretStore` accounts `provider/fly`, `provider/tigris-id`, `provider/tigris-secret`, `provider/cloudflare`). A runtime gets only a Tigris key created with `X-Tigris-Access-Key-Scope: no_default_allow` and one policy on its bucket (S1), as Fly secrets, never in Machine `env`. A runtime's key is deleted when its app is destroyed (S12).
- **DNS records are never proxied** (`"proxied": false`); hostname and challenge records use `ttl: 60`; an existing record is updated in place (`PUT …/dns_records/{id}`), never deleted then created (S11).
- **The hostname moves only to a runtime that answers.** The `_acme-challenge` CNAME and the `_fly-ownership` TXT are set and the certificate is ready before the hostname's record changes (S5). A hostname's records are deleted before the app they point at is destroyed (S11).
- **Nothing created is left untracked.** Each resource's *name* is journalled before the call that creates it; resume finds server-assigned ids (keys, policies, records, Machines) by listing by that name (S3, S4). `status` lists anything retired or unmanaged.
- **Images** use Docker v2 schema 2 media types (`application/vnd.docker.distribution.manifest.v2+json`, `application/vnd.docker.container.image.v1+json`, `application/vnd.docker.image.rootfs.diff.tar.gzip`), `amd64`/`linux`, pushed immediately before the Machine is created and pinned with `image_pins`; the Machine's `image_ref.digest` must equal the pushed manifest digest or the step fails and the Machine is destroyed. An image whose `runtime_version` is older than the device's `MIN_RUNTIME_VERSION` is refused (N5).
- **Fly app names** are random (`pds-` + 10 lowercase base32 chars), never derived from the DID or handle (project 3 anti-goal). Each app's single Machine is named `runtime`.
- **The runtime's env** (exactly; checked by the mocks): `PDSSWARM_DID`, `PDSSWARM_HOSTNAME`, `PDSSWARM_BUCKET_URL=s3://{bucket}`, `PDSSWARM_PLC_URL`, `PDSSWARM_CLIENT_IP_HEADER=Fly-Client-IP`, `PDSSWARM_LEASE_LENGTH_SECS` and `PDSSWARM_LEASE_SKEW_SECS` from the device's lease config, `PDSSWARM_HYDRATE_BODY_SECS=300`, `AWS_ENDPOINT_URL_S3`, `AWS_REGION=auto`; secrets `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`. (`object_store` 0.14.3 ignores misspelt keys silently, so a test asserts these names, S7.)
- Fork-critical (mutants, no unexplained survivor): `provision/failover.rs`, `provision/move_hostname.rs`, `provision/drill.rs`, `provision/steps.rs`, `provision/image.rs`, `lease_driver.rs`, core `lease.rs`; in-diff: `attach.rs`, `daemon.rs`, `store.rs`, `identity.rs`. Adapters (`fly.rs`, `tigris.rs`, `cloudflare.rs`, `relay.rs`, `net.rs`) in-diff, with survivors allowed only where no mock can tell the difference (TLS itself, real DNS), each with a reason. `tests/support/cloud.rs` and `crates/runtime/src/testkit.rs` are excluded.
- Exact pins (`=x.y.z`) for `aws-sigv4`, `tar`, `flate2`.
- Done means: tests pass, `scripts/tranche-guard.sh main HEAD` passes, mutants clean on the files above.

## Decisions this plan carries out (Ian, 2026-12-22/23)

- Fly.io Machines + Tigris; Cloudflare DNS on a domain the user brings; no domain registration.
- The device keeps the runtime image and pushes it to the user's own Fly registry.
- Every failover or rebuild is a new app; DNS moves to it; the old app is destroyed once the new one is leased.
- A graceful release leases the new runtime at once, after a daemon restart too, and no grant goes back to the released holder.
- The waiting path reuses the old bucket once Fly confirms every old Machine destroyed; building from the device alone is the explicit `--from-device` and never automatic.
- `pdsswarm failover` starts a failover. Automatic failover is on, with strict guards: 30 minutes of awake time in which both the Fly address and the public hostname fail, old-bucket waiting path only, at most once a day. Fast failover is `--failover`, always a command.
- The drill is weekly and full (every blob, real DNS and certificate), and restores account state without the password hash.
- A routine rotation needs an answering runtime; only `--failover` takes the lossy path (plan 4a).

## Calls made in this plan

- **The runtime gets a bucket-scoped Tigris key** through the documented IAM API (`CreateAccessKey` with `no_default_allow`, `CreatePolicy` on `arn:aws:s3:::{bucket}` and `arn:aws:s3:::{bucket}/*`, `AttachUserPolicy`). The device keeps the key id and policy ARN, not the secret. SigV4 service names: `s3` and `iam`.
- **Control traffic goes to the Fly address** (`https://{app}.fly.dev`), so DNS caches never send control requests to the wrong instance; the deployment record holds `base_url` *and* `hostname`, and the daemon builds its client from both (S8). Outage detection probes both the Fly address and the hostname (S9).
- **Bucket per path:** graceful and waiting reuse the old bucket (same holder id, so the next lease is immediate once the old Machines are destroyed); fast (`--failover`) and `--from-device` use a fresh bucket hydrated from the device, because the old runtime is presumed compromised or its bucket is unreachable; a hostname move and the drill use a fresh bucket.
- **Old buckets are retired, not deleted;** `pdsswarm cleanup` deletes them after a typed confirmation. Old apps and their scoped keys are destroyed.
- **`requestCrawl` after every failover too:** harmless for a known host, and revives one a relay marked offline. Relays are configurable; default `bsky.network` and `relay1.us-east.bsky.network`. The report includes each relay's `getHostStatus` afterwards (N7).
- **Machine shape:** `shared-cpu-1x`, 512 MB (hydrate holds the body in memory, N4), `restart: always`, services with `autostop: "off"` and `autostart: false`, no volume, internal port 2583; ports 443 (`tls`,`http`) and 80 (`http`, `force_https`); IPs `shared_v4` and `v6`. Region: `config.region`, else Fly's `nearest`; a capacity error tries the next region in the same geo.
- **The CA bundle** comes from the build machine's `/etc/ssl/cert.pem`; its SHA-256 is in the image metadata.
- **Hostname record:** a CNAME to Fly's `dns_requirements.cname` for a subdomain; A/AAAA to the app's IPs for a zone apex.
- **After a move,** the new runtime's account state drops the passkeys (their RP ID is dead) so it fails closed until re-enrolment (N8).

## Review Focus

1. **Two writers.** The old runtime re-leased after its release; a new runtime on a reused bucket while an old Machine lives; a drill holding a lease; a resumed step making a second Machine. → Tasks 5, 6, 9 (`graceful_release_is_not_regranted`, `reuse_waits_for_destroyed`, `drill_never_leases`, `start_runtime_resume_makes_one_machine`).
2. **A crash anywhere in an orchestration.** Resume ends with one app serving the hostname, the daemon pointed at it with the matching cursor, DNS on it, the old app destroyed only after the new lease, and nothing created untracked. → Tasks 5, 6, 8, 9 (`*_crash_points_resume`, including the point between `attach`'s transaction and the switch).
3. **A TLS, DNS or ownership gap.** The hostname points at an app with no certificate; a dangling CNAME to a destroyed app; a hostname move whose events precede the directory's change. → Tasks 5, 8 (`hostname_moves_only_after_cert_ready`, `old_records_deleted_before_app`, `move_events_follow_the_op`).
4. **Credentials reach the cloud.** The Fly token, the Tigris admin key or the Cloudflare token in a Machine's config, env or secrets; a runtime key that can list or create buckets. → Tasks 3, 5 (`runtime_gets_only_scoped_key`, `scoped_key_is_no_default_allow`).
5. **Failover makes things worse.** Auto-failover after a sleep gap, on a healthy runtime, from a halted replica, or racing an identity operation; Touch ID from launchd. → Tasks 5, 7 (`auto_failover_ignores_sleep_gap`, `auto_failover_aborts_when_runtime_answers`, `rebuild_reuses_device_list_without_rotation_key`).

---

### Task 1: The runtime image: cross-build, pack, store, push

**Files:**
- Create: `crates/device/src/provision/mod.rs`, `crates/device/src/provision/image.rs`, `crates/device/tests/image.rs`, `crates/device/tests/support/cloud.rs` (mock registry; later tasks add to it), `scripts/build-runtime-image.sh`

**Interfaces:**
- `ImageMeta { manifest_digest, config_digest, layer_digest, diff_id, size, runtime_version: String, ca_sha256: String }` (serde).
- `pack(binary: &Path, ca_bundle: &Path, version: &str, out: &Path) -> Result<ImageMeta, ImageError>`: one gzip layer with `pdsswarm-runtime` (0755) and `etc/ssl/certs/ca-certificates.crt` (0644), mtime 0, uid/gid 0, sorted; config `{"architecture":"amd64","os":"linux","config":{"Entrypoint":["/pdsswarm-runtime"],"Env":["SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"],"ExposedPorts":{"2583/tcp":{}}},"rootfs":{"type":"layers","diff_ids":[…]}}`; writes `layer.tar.gz`, `config.json`, `manifest.json`, `image.json`.
- `StoredImage::open(dir)` re-hashes every file against `image.json` (`ImageError::Corrupt` on mismatch); `install(from, state_dir)` verifies then copies to `{state}/runtime-image/`; `MIN_RUNTIME_VERSION` and the version check.
- `Registry::new(base, user, password: Zeroizing<String>)`; `push(repo, tag, &StoredImage) -> Result<String>`: `HEAD` each blob, else `POST /v2/{repo}/blobs/uploads/` → `PUT` to the returned `Location` (resolved against the base; `digest` appended with the URL API, keeping any query it carries) → `PUT /v2/{repo}/manifests/{tag}`; `Docker-Content-Digest` must equal `manifest_digest`. Fly: user `x`, password = the token without a `FlyV1 ` prefix.
- `scripts/build-runtime-image.sh`: `cargo zigbuild --release --target x86_64-unknown-linux-musl -p pdsswarm-runtime`, then `pdsswarm image build` (Task 10).

- [ ] **Step 0:** Install zig (Homebrew), `cargo install --locked cargo-zigbuild`, `rustup target add x86_64-unknown-linux-musl`; run the cross-build. If it fails, record the error under Problems and stop: the fix (a TLS provider or dependency change) is a design question (S16).
- [ ] **Step 1:** Tests: `pack_is_deterministic`, `layer_has_binary_and_ca_with_modes`, `diff_id_is_uncompressed_digest`, `corrupt_store_refused`, `old_runtime_version_refused`, `push_uploads_missing_blobs_only`, `push_follows_location_with_query`, `push_rejects_digest_mismatch`, `push_auth_strips_flyv1_prefix`, `packs_the_real_cross_build` (`#[ignore]` unless the musl binary exists).
- [ ] **Step 2–4:** Fail, implement, pass; mutants on `image.rs`.
- [ ] **Step 5: Commit** `feat(device): runtime image cross-build, packing and registry push`.

### Task 2: Fly adapter and a testkit that boots from env

**Files:**
- Create: `crates/device/src/provision/fly.rs`, `crates/device/tests/fly.rs`; extend `tests/support/cloud.rs` with `MockFly`
- Modify: `crates/runtime/src/testkit.rs` (`spawn_env`)

**Interfaces:**
- `trait Compute: Send + Sync` (in `mod.rs`): `create_app(name)` (sends `idempotency_key`; a `name_taken` error (400/422) is resolved by `GET /v1/apps/{name}` in our org), `destroy_app(name)` (destroys Machines with `force=true`, deletes the app, polls until 404), `set_secrets(app, BTreeMap<String, Zeroizing<String>>) -> u64`, `machines(app) -> Vec<Machine>`, `create_machine(app, MachineSpec) -> Machine` (name `runtime`; callers list first), `destroy_machines(app)` (returns when every Machine is `destroyed`), `wait(app, id, state, timeout)`, `ips(app)`, `assign_ips(app)` (list first: one `shared_v4`, one `v6`), `add_cert(app, hostname)` (list first), `cert(app, hostname) -> CertStatus`, `app_url(app)`, `registry()`, `regions() -> (Vec<Region>, nearest)`, `check_token()` (`GET /v1/apps?org_slug=`).
- `MachineSpec { image, image_digest, env: BTreeMap<String, String>, region, min_secrets_version }`, body per "Calls made" (`autostart: false`, `image_pins`).
- `CertStatus { ready: bool, cname_target, acme_challenge: Option<(String, String)>, ownership: Option<(String, String)>, a, aaaa, errors }`; `ready` = `configured` and (`status == "Ready"` or any `certificates[].status == "active"`) (S15).
- `testkit::spawn_env(vars: BTreeMap<String, String>, plc: &MockPlc, clock, bucket) -> TestRuntime`: runs `Config::from_vars` on exactly the given vars (S7).
- `MockFly`: records every call; serves the registry; a created Machine becomes a real runtime via `spawn_env` (env + secrets; the bucket is `MockTigris`'s, by name; a missing or misspelt variable fails the boot); certificates become ready once `MockCloudflare` holds the challenge CNAME and ownership TXT; `fail_next(path)`, `capacity_error(region)`, `crash_after(path)` (the call succeeds, the response is dropped).

- [ ] **Step 1:** Tests: `create_machine_body_matches_spec`, `secrets_not_in_env`, `runtime_env_names_exact`, `destroy_machines_waits_for_destroyed`, `image_digest_mismatch_fails_and_destroys`, `name_taken_for_own_app_is_done`, `capacity_error_tries_next_region`, `cert_ready_accepts_both_status_forms`, `assign_ips_is_idempotent`, `check_token_needs_auth`.
- [ ] **Step 2–4:** Fail, implement, pass.
- [ ] **Step 5: Commit** `feat(device): fly machines adapter; testkit boots from env`.

### Task 3: Tigris, Cloudflare, relay adapters and the `Net` seam

**Files:**
- Create: `crates/device/src/provision/tigris.rs`, `cloudflare.rs`, `relay.rs`, `net.rs`, `crates/device/tests/adapters.rs`; extend `tests/support/cloud.rs` with `MockTigris`, `MockCloudflare`, `MockRelay`, `MockInternet`

**Interfaces:**
- `trait Storage`: `create_bucket(name)`, `delete_bucket(name)` (empties first), `bucket_exists(name)`, `scoped_key(name: &str /*key and policy name*/, bucket) -> ScopedKey { id, policy_arn, secret: Zeroizing<String> }` (header `X-Tigris-Access-Key-Scope: no_default_allow`; the response must echo it), `find_key(name) -> Option<(id, policy_arn)>`, `delete_key(id, policy_arn)` (detach, delete policy, delete key), `check_credentials()` (`ListBuckets`). `Tigris::new(s3, iam, id, secret)`, SigV4 region `auto`, services `s3` and `iam`.
- `trait Dns`: `zone_for(hostname)` (longest suffix among the account's zones), `records(zone, name)`, `upsert(zone, RecordSpec { kind: Cname|A|Aaaa|Txt, name, content, ttl })` (update in place by id when one exists; `proxied: false`; TXT quoted), `delete(zone, name, kind)`, `check_token()` (`GET /user/tokens/verify`).
- `trait Relays`: `request_crawl(hostname) -> Vec<(relay, Result<(), String>)>`, `host_status(hostname) -> Vec<(relay, Result<String, String>)>`.
- `trait Net`: `url_for(hostname) -> Result<Url, NetError>`: real = `https://{hostname}`; `MockInternet` = the loopback URL of the runtime the hostname's records lead to, or an error while DNS or the certificate is not ready (S6). TLS itself is proven only by Task 11 (mutant reason given in advance).
- `MockRelay`: `requestCrawl` calls `describeServer` through `MockInternet` first (`HostNotFound` if it fails), subscribes to the host's firehose, and drops events for a DID whose `MockPlc` document names another host (B7).

- [ ] **Step 1:** Tests: `sigv4_matches_aws_vector`, `scoped_key_is_no_default_allow`, `scoped_key_policy_names_only_the_bucket`, `find_key_by_name_after_lost_response`, `delete_bucket_empties_first`, `records_never_proxied`, `upsert_updates_in_place`, `txt_content_quoted`, `zone_for_picks_longest_suffix`, `request_crawl_needs_a_serving_host`, `relay_drops_events_from_unnamed_host`.
- [ ] **Step 2–4:** Fail, implement, pass.
- [ ] **Step 5: Commit** `feat(device): tigris, cloudflare and relay adapters; net seam`.

### Task 4: Providers, deployment state, nested journals, the runtime switch

**Files:**
- Modify: `crates/device/src/store.rs`, `crates/device/src/daemon.rs`, `crates/device/src/identity.rs`, `crates/device/src/provision/mod.rs`
- Test: `crates/device/tests/deployment.rs`

**Interfaces:**
- `config.toml` `[provider]`: `fly_org`, `region` (optional), `zone`, `relays` (optional), `auto_failover_after_secs` (default 1800, 0 = off), `drill_every_days` (default 7, 0 = off).
- `Providers { compute, storage, dns, relays, net }`; `Providers::from_keychain(secrets, cfg, endpoints)`; `Endpoints::real()`.
- Store: `Deployment { app, bucket, key_id, policy_arn, base_url, hostname, region, image_digest, previous: Option<PreviousApp { app, key_id, policy_arn }>, created_at }`; `current_deployment()`, `retired()`, `unmanaged()`; `DeployJournal { kind: DeployKind::{Provision, Failover, MoveHostname, Drill}, stage: u8, data: Value, waiting: bool }`.
- **Nesting (B6):** a deployment journal may own one nested identity journal. The deployment run holds the store lock and calls `identity::run_held` / a `rotate_repo_key_held` variant; resume order is identity first, then deployment; the deployment step "nested op confirmed" is checked by reading the directory. `NeedsConfirmation` propagates to the CLI unchanged. Any other identity operation is refused while a deployment journal is active, except while it is `waiting` (S13).
- **`SwitchRuntime` (B4):** a trait the daemon implements: `switch(&self, deployment: &Deployment) -> Result<(), DaemonError>` does what `daemon.rs:884-938` does today (pause the follower, `make_parts` for the new base URL and hostname, carry `issued` over, restart the follower). The daemon builds its client from `current_deployment().{base_url, hostname}` when present, else `config.toml` (S8).
- `attach`, `rebuild` and `adopt` take `with: impl FnOnce(&mut Tx)` so the deployment record is written in the same transaction as the cursor and lease states (B4).

- [ ] **Step 1:** Tests: `providers_need_every_credential`, `deployment_roundtrip_retire_unmanaged`, `daemon_client_from_deployment_base_and_hostname`, `deploy_journal_nests_one_identity_op`, `unrelated_identity_op_refused_while_deploying`, `waiting_journal_allows_escalation`, `switch_runtime_carries_issued`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on the changed lines.
- [ ] **Step 5: Commit** `feat(device): providers, deployment state, nested journals, runtime switch`.

### Task 5: Lease changes, attach variants, shared steps and first provisioning

**Files:**
- Modify: `crates/core/src/lease.rs` (`released()`), `crates/device/src/lease_driver.rs`, `crates/device/src/attach.rs`
- Create: `crates/device/src/provision/steps.rs`, `crates/device/src/provision/provision.rs`, `crates/device/tests/provision.rs`; tests in `crates/core/tests/lease.rs`, `crates/device/tests/lease_driver.rs`

**Interfaces:**
- Core `LeaseState::released(&self) -> bool`: the current lease was ended by a release `record_release` verified.
- Lease driver (B1): `monotonic_wait` is skipped when the issuer state shows the current lease released (as for `ended_by_rotation`), and the recovered-state replacement after a restart keeps a recorded release; the released holder is never re-granted while `grants_held` (B2).
- `attach`, `rebuild` (B5): send the stored device list when one exists and its keys are current; sign a new one only when none is stored or it no longer matches the vault. `attach` skips `set_device_list` for an unchanged list.
- `attach::adopt(store, client, with) -> Result<(), AttachError>` (B3): no hydrate, no blobs, no activate, no signature; checks the runtime reports the expected holder and a head at or ahead of the replica (else `AttachError::Behind`), then writes `with`.
- `attach::hydrate_only(vault, store, client, did, strip: AccountStrip) -> Result<(), AttachError>` (N1): hydrate with the stored list, blobs, account state with `AccountStrip { password_hash: bool, passkeys: bool }` removed; no activate, no grant, no store write.
- `steps.rs`, each idempotent and journalled by name first: `new_app`, `create_storage`, `scoped_key`, `push_and_start(…) -> Url` (list Machines first; push; secrets; create `runtime`; wait `started`; wait for `describeServer` at the Fly address), `issue_cert` (add cert; upsert `_acme-challenge` CNAME and `_fly-ownership` TXT; poll until ready, 10 min), `point_hostname` (only after `issue_cert`), `verify_hostname(net, hostname, expected_base)` (through `Net`, `describeServer` answers and the instance id equals the one at the Fly address; polls past the old TTL), `crawl` (then `host_status`), `delete_hostname_records`, `destroy_app` (auth or not-found on an app we cannot reach → recorded unmanaged, step done).
- `provision::provision(ctx, p, hostname)`: refuses when a lease state exists without a deployment record (a hand-attached plan 3 runtime: use `failover`, S14). Steps: new_app → create_storage → scoped_key → push_and_start → `attach` (created-genesis marker leases at once; deployment written in its transaction) → switch → issue_cert → point_hostname → verify_hostname → crawl. `set_handle` also upserts `_atproto.{handle}` TXT when the handle is in the zone.

- [ ] **Step 1:** Tests:
  - core: `release_marks_released`; driver: `release_lifts_monotonic_wait`, `release_survives_daemon_restart`, `graceful_release_is_not_regranted`.
  - `rebuild_reuses_device_list_without_rotation_key` (the vault's rotation signer panics), `adopt_refuses_a_behind_runtime`, `hydrate_only_grants_nothing_and_writes_nothing`.
  - `provision_new_account_end_to_end` (create_did → provision → leased at once → an app write reaches the relay through `MockInternet`), `hostname_moves_only_after_cert_ready`, `runtime_gets_only_scoped_key`, `start_runtime_resume_makes_one_machine`, `provision_crash_points_resume` (including between `attach`'s transaction and the switch), `provision_refused_for_hand_attached_runtime`, `handle_txt_set_in_zone`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on `lease.rs`, `lease_driver.rs`, `steps.rs`, `provision.rs`, `attach.rs` (in-diff).
- [ ] **Step 5: Commit** `feat(device): release ends the wait; adopt and hydrate-only; provisioning`.

### Task 6: Failover

**Files:**
- Create: `crates/device/src/provision/failover.rs`, `crates/device/tests/failover.rs`

**Interfaces:**
- `FailoverOpts { fast: bool /* --failover */, from_device: bool, region, auto: bool }`.
- `failover::run(ctx, p, opts)`, journalled, slow steps first (S10):
  1. Probe the old runtime. Answers → **graceful** (refused with `auto`: a healthy runtime aborts an automatic failover, S9). Silent → `fast` → **fast**; `from_device` → **from-device**; else **waiting**.
  2. `new_app`, `push_and_start` deferred until the bucket is safe, `assign_ips`, `issue_cert` (no traffic needed).
  3. Per path:
     - **graceful:** `hold_grants`; release; follow to the release head; `destroy_machines(old)`; `scoped_key` on the old bucket for the new app; `push_and_start` on it; `adopt`; switch; the next tick leases at once (B1).
     - **waiting:** `hold_grants`; `destroy_machines(old)` must confirm `destroyed`, else stop with an error naming `--from-device` and `--failover`; new scoped key on the old bucket; `push_and_start`; `adopt` (same holder: leased at once); switch.
     - **fast:** `push_and_start` on a fresh bucket first; then plan 4a's rotation with `failover: true` (nested identity journal; Touch ID and confirmation; refused with `auto`); `rebuild`; switch; leased at once.
     - **from-device:** fresh bucket; `push_and_start`; `rebuild`; switch; the driver's waiting rule applies; the journal turns `waiting` and the daemon finishes it (S13); the report says unfollowed writes may be lost.
  4. `point_hostname`, `verify_hostname`, `crawl`; lift the hold.
  5. Once leased: delete the old app's scoped key and policy (S12); `destroy_app(old)`; retire the old bucket unless reused.
- `failover --failover` on a `waiting` journal escalates it to fast.
- `pdsswarm cleanup` deletes retired buckets after a typed confirmation.

- [ ] **Step 1:** Tests:
  - `graceful_failover_keeps_hostname_and_sessions` (reused bucket; leased at once; an OAuth session still works; old app gone).
  - `waiting_failover_reuses_bucket_and_leases_at_once` (old runtime silent; old Machines destroyed; nothing the old runtime accepted is lost).
  - `reuse_waits_for_destroyed` (Fly cannot confirm → nothing starts; error names `--from-device`) *(Review Focus 1)*.
  - `fast_failover_rotates_and_leases_at_once`, `from_device_failover_waits_and_reports_loss`, `waiting_from_device_escalates_to_fast`.
  - `failover_to_fresh_account` (a second `MockFly`/`MockTigris`; the old ones refuse; completes with the old app recorded unmanaged) (S14).
  - `failover_crash_points_resume` *(Review Focus 2)*, `old_app_destroyed_only_after_lease`, `old_scoped_key_deleted_with_app`, `cleanup_deletes_retired_after_confirmation`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on `failover.rs`.
- [ ] **Step 5: Commit** `feat(device): failover orchestration`.

### Task 7: Automatic failover in the daemon

**Files:**
- Modify: `crates/device/src/daemon.rs`
- Test: `crates/device/tests/daemon.rs`

**Interfaces:**
- An outage probe every 60 s checks the Fly address and `https://{hostname}` (through `Net`). It counts **awake** time with `std::time::Instant` (on macOS it does not advance in sleep), resetting on any success. It starts `failover::run(.., FailoverOpts { auto: true, .. })` when: providers configured; `auto_failover_after_secs > 0` and that much awake time has passed with every probe of both addresses failing; no auto failover in the last 24 h (stored); no identity or deployment journal active; the replica not halted; no override hold. The failover itself aborts if the runtime answers at step 1. Each blocked reason appears once in the log and in `status` (`auto_failover`).

- [ ] **Step 1:** Tests *(Review Focus 5)*: one per blocking condition; `auto_failover_fires_on_waiting_path`; `auto_failover_ignores_sleep_gap` (an injected awake-clock jump without probes does not count); `auto_failover_needs_hostname_down_too`; `auto_failover_aborts_when_runtime_answers`; `auto_failover_never_fast_or_from_device`; `auto_failover_once_per_day`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on the changed lines.
- [ ] **Step 5: Commit** `feat(device): automatic failover with strict guards`.

### Task 8: Hostname change

**Files:**
- Create: `crates/device/src/provision/move_hostname.rs`, `crates/device/tests/move_hostname.rs`
- Modify: `crates/device/src/identity.rs` (an `Endpoint` identity kind using plan 4a's op builder)

**Interfaces:**
- `move_hostname::run(ctx, p, new_hostname)`, journalled, graceful only (a silent runtime: run a failover first):
  1. `new_app`, `create_storage`, `scoped_key`, `assign_ips`, `issue_cert` and `point_hostname` for `new_hostname` (nothing else uses it yet).
  2. Build, sign and journal the endpoint op (nested identity journal; confirmed on the tty; not yet submitted).
  3. `hold_grants`; release; follow to the release head; `push_and_start`; `rebuild` with `AccountStrip { passkeys: true, .. }` (N8); switch (deployment with the new hostname); leased at once.
  4. Submit and confirm the endpoint op; `refresh_identity`; `activate` again (B7); `crawl(new_hostname)`; lift the hold.
  5. `delete_hostname_records(old)` then `destroy_app(old)` (S11); tell the user every passkey must be re-enrolled.

- [ ] **Step 1:** Tests: `move_hostname_end_to_end` (the directory names the new endpoint; `#identity`, `#account`, `#sync` have seqs after the op's confirmation; the relay keeps them; the daemon after a restart talks to the new hostname), `move_events_follow_the_op`, `old_records_deleted_before_app`, `move_refused_when_old_runtime_silent`, `move_crash_points_resume`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on `move_hostname.rs`.
- [ ] **Step 5: Commit** `feat(device): hostname change`.

### Task 9: The rebuild drill

**Files:**
- Create: `crates/device/src/provision/drill.rs`, `crates/device/tests/drill.rs`
- Modify: `crates/device/src/daemon.rs` (schedule)

**Interfaces:**
- `drill::run(ctx, p) -> Result<DrillReport>`, journalled: hostname `drill-{random}.{zone}` → `new_app`, `create_storage`, `scoped_key`, `push_and_start` (that hostname) → `hydrate_only(.., AccountStrip { password_hash: true, passkeys: false })` → `issue_cert`, `point_hostname`, `verify_hostname` → checks: `getLatestCommit` equals the replica head; `listBlobs` equals the replica's blob set; account state equals the device's (minus the password hash); one blob over the hostname matches its CID → delete records, app, key and bucket, always (success or failure; a resumed drill finishes the deletion).
- `DrillReport { ok, checks: Vec<(String, bool)>, duration_secs }` stored; `status` shows the last drill and alerts on a failure or when overdue. The daemon runs one every `drill_every_days` when providers are configured and no journal is active. The drill never touches the production runtime's lease.

- [ ] **Step 1:** Tests: `drill_passes_on_a_healthy_replica`, `drill_never_leases` *(Review Focus 1)*, `drill_runtime_has_no_password`, `drill_detects_missing_blob`, `drill_cleans_up_after_failure`, `drill_crash_resumes_to_cleanup`, `drill_needs_no_touch_id`, `drill_schedule`.
- [ ] **Step 2–4:** Fail, implement, pass; mutants on `drill.rs`.
- [ ] **Step 5: Commit** `feat(device): rebuild drill`.

### Task 10: CLI, end to end

**Files:**
- Modify: `crates/device/src/bin/pdsswarm.rs`, `crates/device/src/commands.rs`, `crates/device/src/daemon.rs`, `CLAUDE.md`
- Create: `crates/device/tests/infra_e2e.rs`

**Interfaces:**
- `pdsswarm provider set fly|tigris|cloudflare` (tokens read on the tty into the keychain; verified with an authenticated read: `check_token`/`check_credentials`), `pdsswarm image build --binary P [--ca /etc/ssl/cert.pem]`, `image install DIR`, `image show`.
- No-daemon: `pdsswarm create … --provision` (refused while the daemon's socket answers, N11).
- Daemon: `provision`, `failover [--failover] [--from-device] [--region R]`, `move-hostname H`, `drill`, `cleanup`, `deployment` (current, previous, retired, unmanaged, last drill, auto-failover state); deployment journals resume at start, after identity journals.

- [ ] **Step 1:** Test `infra_lifecycle`: create with provision → write → drill passes → graceful failover → write → cut → waiting failover (nothing lost) → cut → fast failover → move hostname → drill → cleanup; at the end one app exists at the mock, DNS names it, retired buckets are gone, no scoped key outlives its app, and the replica equals the runtime.
- [ ] **Step 2:** Mutants on every fork-critical file (orchestrator).
- [ ] **Step 3:** `scripts/tranche-guard.sh main HEAD` passes.
- [ ] **Step 4: Commit** `feat(device): infrastructure commands; end to end`.

### Task 11: Live check (Ian only)

Not run by an agent. A runbook (`docs/runbooks/live-check-4b.md`) and `#[ignore]` tests (`crates/device/tests/live.rs`) that Ian runs with his own credentials on throwaway apps, buckets and `live-{random}.{zone}` records, deleting everything at the end. It settles the research's UNCONFIRMED points and the review's open ones, recording answers in the ledger:

- The packed image boots on Fly: scratch image, CA bundle, `/etc/resolv.conf` for the runtime's resolver (N9), outbound TLS to Tigris and plc.directory.
- A pushed Docker v2 manifest runs pinned through `image_pins`; `image_ref.digest` matches; whether a push needs the app first; whether unreferenced images are collected.
- Which Fly token scope can create apps; app deletion's asynchronous completion.
- The real certificate status strings; issuance through the `_acme-challenge` CNAME, unproxied; **the hostname added to a second app, in a second org, while the first holds it** (S5).
- Tigris: the scoped key works for the runtime, only for its bucket, and cannot `ListBuckets`; `DeleteBucket` on a non-empty bucket; a second create-only put (`If-None-Match: *`) of the same key fails with the scoped key (N10).
- Cloudflare accepts quoted TXT and in-place updates.
- The firehose WebSocket stays open through Fly's proxy.

`requestCrawl` against real relays is **not** part of the live check unless Ian asks for it.

- [ ] **Step 1:** Write the runbook and the ignored tests; the orchestrator asks Ian before anything is run.
- [ ] **Step 2: Commit** `docs: plan 4b live check runbook`.

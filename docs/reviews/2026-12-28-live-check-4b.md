# Plan 4b live check: results (2026-12-27/28)

The runbook (`docs/runbooks/live-check-4b.md`) was run against the real Fly, Tigris,
Cloudflare and plc.directory. Ian approved the run, typed the confirmations and the
secrets, and used Touch ID. Claude Code ran the API checks. The zone was
`pdsswarm.space`, registered for this. A throwaway DID,
`did:plc:guvql6jryxsphx63jevxkfhb`, was created, failed over twice, tombstoned and torn
down. At the end, nothing named `pds-` or `live-` was left on Fly or Tigris (apps,
buckets, keys, policies), the zone had no records, and plc.directory answered 404 for
the DID.

## What held

| Step | Result |
|---|---|
| 1. Credentials | Fly org deploy token, Tigris admin key, Cloudflare account token (Zone.DNS edit): every check passes. |
| 2. Apps | An org deploy token creates and deletes apps; deletion completes at once (`app_exists` false immediately). |
| 3. Tigris | The scoped key cannot ListBuckets or DeleteBucket (403). A second create-only put is refused (N10). `If-Match` on the current ETag succeeds; on a stale ETag it fails `412 PreconditionFailed`, surfaced as `object_store::Error::Precondition`, so MED-3's compare-and-swap can rely on it. DeleteBucket on a non-empty bucket fails (`409 BucketNotEmpty`) rather than emptying it. |
| 4. Image and boot | The static image (7.7 MB, runtime 0.3.0 read from its marker) is pushed and booted. The scratch image's CA bundle and resolver work: no TLS or DNS errors reaching Tigris or plc.directory. The Machine's `image_ref.digest` matches the pushed manifest. Fly reports `checks[].status` (`passing`) on the Machines list, so automatic failover's provider check works (N6). After issuance the certificate is `Ready` and still returns `dns_requirements.acme_challenge.target` and `ownership.app_value` (R2N3). Genesis to plc.directory; both Bluesky relays took `requestCrawl` and report the host `active`. |
| 4. Firehose | `subscribeRepos` through Fly's proxy stayed open 11 minutes (ended by the client's own timer), and a write's commit arrived on it. |
| 5. Certificate | Issued through the unproxied `_acme-challenge` CNAME in about 7 minutes; Fly reports `No AAAA records were found` until it is issued. |
| 5. Graceful failover | Twice (the second by mistake: the CLI was rerun after the daemon had already finished the first). Each moved `live-1` to a new app and bucket, leased at once, relays `active`. Each needed a daemon restart to pass stage 5 (bug 3 below). |
| 6. Cloudflare TXT | A quoted TXT is created, updated in place and deleted. |
| 7. Tombstone, cleanup, teardown | The tombstone is final (rank 0, no warnings). Teardown removed the app and its Machine, the bucket and its scoped key, and the four records, `_atproto` included (A3-R5). `cleanup` and `teardown` each needed a rerun (bug 5 below). |

## Answers to the spec's open questions

- **What a 404 proves about a dead new app:** nothing beyond visibility. Fly answers
  the same `404 {"error":"app not found"}` for an app it deleted and for a name that
  never existed (`live_app_lifecycle`). Recorded in the spec.
- **MED-3 on Tigris:** `If-Match` and `If-None-Match: *` both work as S3 specifies.

## Bugs found (for the fix tranche)

1. **A deprecated nearest region stops provisioning.** Fly's `nearest` was `ewr`, which
   is deprecated (so are `ord` and `yyz`). `Fly::region_order` always tries `first`
   (the nearest) even when `regions()` filtered it out, and falls back to other regions
   only on `insufficient_capacity`. Fly answered
   `400 Region ewr is deprecated and cannot have new resources provisioned`.
   Worked around with `--region iad`.
2. **The configured org alias defeats the ownership check.** `fly orgs list` shows the
   personal org as `personal`, which creating apps accepts. `Fly::app_exists` compares
   it with the app's `organization.slug` (`<personal-org-slug>`), so every old app read as
   another account's. Failover left both old apps and their Tigris keys to the user
   (deleted by hand), and teardown would have done the same. Worked around by setting
   the slug in the vault's `config.toml`. Fix: resolve the org to its slug when the
   provider is set.
3. **The shared connection pool pins the hostname to the old runtime.** On Fly each app
   has its own shared IPv4, and each IP routes to its own app. The process-wide
   `reqwest` pool (`crates/device/src/http.rs`, dab1a32, added for test port
   exhaustion) keeps a keep-alive connection to `live-1` on the old app's IP. The
   daemon reuses it often enough that it never goes idle, and a pooled connection never
   resolves DNS again. So `verify_hostname` never saw the new runtime's instance and
   timed out at stage 5, while DNS already named the new app. A daemon restart cleared
   it. Fix: verify the hostname on a connection that resolves afresh.
4. **The drill timed out on its own hostname** ("the hostname reaching the new
   runtime", 377 s). Not yet traced. Its hostname was new, so bug 3's pinned
   connection may not explain it. Candidate: the Mac's resolver caching NXDOMAIN for a
   name looked up before its record existed. Cloudflare's SOA minimum is 1800 s, and
   `create` stalled the same way after the password until the name resolved.
   **Confirmed (2026-12-28, `live_new_name_resolution`):** an A record created through
   the Cloudflare API and looked up at once through the Mac's resolver failed the first
   lookup (`nodename nor servname provided`) and still had not resolved after 600 s,
   although the record existed throughout. B1 fixes it: `verify_hostname` waits until the
   zone's own nameservers answer before the system resolver is asked.
   **Fix confirmed live (2026-12-29, Ian):** `live_authoritative_answers_a_new_name`
   passed against real Cloudflare DNS in 6.6 s.
5. **Tigris answers `BucketNotEmpty` just after the last object is deleted.** Every
   `delete_bucket` (the drill's cleanup, `cleanup` for each retired bucket, teardown)
   failed once and succeeded on the next run. Tigris then reported 0 objects and 0
   versions. Fix: retry a `BucketNotEmpty` briefly, listing and deleting again.
6. **The daemon follows a tombstoned DID that still has a deployment** (decision #9's
   `idle()` bug): during teardown it kept logging `firehose connect failed`.
7. **Unmanaged entries for apps removed out of band stay listed.** Teardown clears an
   entry only for an app it destroys; the two apps deleted by hand are still listed
   after teardown.
8. **The runbook omitted `pdsswarm keys create`** before `create --provision`, and
   its `provider set tigris` instructions needed the secret pasted at the second
   prompt.

Not a bug: Fly's proxy logged one request to `/` from Frankfurt blocked as
`rsc_exploit_attempt`, an internet scanner.

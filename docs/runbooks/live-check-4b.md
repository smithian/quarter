# Plan 4b live check

Ian runs this, by hand, with his own credentials. An agent never runs it, and none of
it runs in `cargo test` or the tranche guard (the tests are `#[ignore]`). It settles
the research's UNCONFIRMED points and the design review's open ones. Record each answer
under "Live check" in the plan's ledger
(`.superpowers/sdd/2026-12-23-infrastructure/ledger.md`).

Everything it makes is throwaway: apps, buckets and keys named `live-{random}`, and
records under `live-{random}.{zone}`. Each step deletes what it made, pass or fail. At
the end, step 7 checks that nothing is left.

`requestCrawl` against real relays is **not** part of this check unless Ian asks for
it. No step submits a PLC operation to `plc.directory`.

## 0. Before you start

- Use a Fly org, a Tigris account and a Cloudflare zone that hold nothing you care
  about. Spending is a few cents: one shared-cpu-1x Machine for minutes, a small
  bucket, a few records.
- Export the credentials into this shell only. Never write them to a file in the repo:

  ```sh
  export PDSSWARM_LIVE_FLY_TOKEN=...      # an org-scoped deploy token
  export PDSSWARM_LIVE_FLY_ORG=...
  export PDSSWARM_LIVE_TIGRIS_ID=...      # an admin access key
  export PDSSWARM_LIVE_TIGRIS_SECRET=...
  export PDSSWARM_LIVE_CF_TOKEN=...       # Zone.DNS edit on the zone
  export PDSSWARM_LIVE_ZONE=example.net
  ```

## 1. Credentials

```sh
cargo test -p pdsswarm-device --test live live_credentials -- --ignored --nocapture
```

Record which Fly token kind passes `check_token`.

## 2. Apps: scope and deletion

```sh
cargo test -p pdsswarm-device --test live live_app_lifecycle -- --ignored --nocapture
```

Record:

- which token scope can create apps (try an org deploy token first, then a personal
  token);
- whether app deletion completes asynchronously, and how long `app_exists` stays true
  (the test prints it);
- what `destroy_machines` answers for the deleted app, and for an app name that was
  never made (both printed). Failover's `set_aside_dead` takes a 404 there as the app
  being gone: this settles the spec's open question on what that 404 proves.

## 3. Tigris: the scoped key

```sh
cargo test -p pdsswarm-device --test live live_scoped_key -- --ignored --nocapture
```

The test asserts, and prints, each of these:

- the scoped key cannot `ListBuckets`;
- the scoped key cannot `DeleteBucket` its own bucket (the policy denies it);
- a second create-only put (`If-None-Match: *`) of the same key fails (N10);
- a put with `If-Match` on the current ETag succeeds, and one on a stale ETag fails
  with a precondition error. MED-3's compare-and-swap depends on this; the puts go
  through the runtime's own `Bucket::open` with the environment a runtime is given.

Record also whether `DeleteBucket` on a non-empty bucket fails, or empties it. To
check, put an object in a bucket with the AWS CLI before deleting it.

## 4. The image boots on Fly

Build and install the image, then provision a throwaway deployment with the CLI on a
throwaway vault:

```sh
scripts/build-runtime-image.sh /tmp/live-image   # cargo zigbuild for x86_64 musl; needs zig and cargo-zigbuild
pdsswarm image install /tmp/live-image
pdsswarm image show
```

Before `create --provision`, decide whether it may submit the genesis operation:

- to `plc.directory`. This is real, public network state: decide explicitly. The
  CLI asks for a typed confirmation.
- or to a PLC mock. The runtime on Fly resolves the DID through `PDSSWARM_PLC_URL`,
  so the mock must be reachable from Fly, not only from this Mac. The testkit's
  `MockPlc` binds loopback and has no standalone binary, so this path needs one built
  and hosted first.

Then use a `live-{random}.{zone}` hostname. `--fly-org personal` works: the alias is
resolved to the org's slug (results, bug 2, fixed in B1). Fly's nearest region is
used unless `--region` names another; a deprecated nearest region falls back to an
open one in its geo (bug 1, fixed in B1). A run whose settled region closes before its
Machine starts says so: continue with the same command plus `--region <open region>`
(`pdsswarm create --provision ... --region R`, `pdsswarm provision --hostname H
--region R`, `pdsswarm failover --region R`, `pdsswarm move-hostname H --region R`).
Editing `[provider].region` does not change a run already begun.

```sh
pdsswarm keys create   # the vault first: Touch ID
pdsswarm provider set fly --fly-org $PDSSWARM_LIVE_FLY_ORG && pdsswarm provider set tigris && pdsswarm provider set cloudflare
pdsswarm create --provision --plc URL --hostname live-XXXX.$PDSSWARM_LIVE_ZONE \
  --handle live-XXXX.$PDSSWARM_LIVE_ZONE --recovery phrase --zone $PDSSWARM_LIVE_ZONE --fly-org $PDSSWARM_LIVE_FLY_ORG
pdsswarm daemon &
pdsswarm deployment
```

Record:

- whether the scratch image starts, and whether the CA bundle and `/etc/resolv.conf`
  work for the runtime's resolver (N9);
- whether outbound TLS reaches Tigris and the PLC directory (`fly logs -a <app>`);
- whether a push needs the app to exist first;
- whether `image_ref.digest` on the Machine matches the pushed manifest digest, and
  whether it stays pinned through `image_pins`;
- whether the firehose WebSocket stays open through Fly's proxy for 10 minutes:
  `websocat wss://live-XXXX.../xrpc/com.atproto.sync.subscribeRepos`, plus a write;
- whether unreferenced images are collected (look again a day later);
- whether Fly reports service checks under `checks[].status` on the Machines list
  (`GET /v1/apps/<app>/machines`), with `passing` while the runtime answers and
  another status once `describeServer` fails (stop the runtime process with
  `fly ssh console`). Automatic failover depends on it: without it every answer is
  Unknown and automatic failover never fires (N6);
- whether Fly still returns `dns_requirements.acme_challenge.target` and
  `dns_requirements.ownership.app_value` for a certificate that is already issued
  (`GET /v1/apps/<app>/certificates/<hostname>` once it is ready). An aborted
  automatic failover sets the challenge records back from them; without them it warns
  and leaves the records naming the removed app (R2N3).

## 5. Certificates and the hostname on a second app (S5)

```sh
cargo test -p pdsswarm-device --test live live_certificate -- --ignored --nocapture
```

Record:

- the real certificate status strings;
- whether issuance works through the unproxied `_acme-challenge` CNAME.

Then, with step 4's deployment still up, add the same hostname to a second app in a
second org (`fly certs add` by hand). Record whether Fly allows it while the first
app holds it. Afterwards, remove the second app.

Then run:

```sh
pdsswarm drill
pdsswarm failover            # graceful
pdsswarm deployment
```

## 6. Cloudflare TXT

```sh
cargo test -p pdsswarm-device --test live live_txt_records -- --ignored --nocapture
```

Record whether quoted TXT content is accepted and updated in place.

## 7. Tear down and check nothing is left

End step 4's DID, then tear its deployment down, with the CLI rather than the consoles:

```sh
pdsswarm tombstone           # type the DID; Touch ID; for plc.directory, the typed confirmation too
pdsswarm cleanup             # type: delete (the buckets earlier failovers retired)
pdsswarm teardown            # type the hostname live-XXXX.$PDSSWARM_LIVE_ZONE
pdsswarm deployment          # no current deployment, no operation
```

`tombstone` refuses while a recovery's 72 h are open (plus a 10-minute margin), or if
this vault's key is not `rotationKeys[0]`; it says when it becomes possible. Skip it if
step 4 used `plc.directory` and you would rather not end that DID publicly (then
`teardown` checks the replica holds the runtime's head, blobs and account state first,
and warns the DID will point at a hostname with no server until `pdsswarm provision`
builds a new one). Record whether `teardown` removed the app with its Machines, the
bucket with its scoped key, and the `live-XXXX` hostname, `_acme-challenge` and
`_fly-ownership` records.

After a tombstone, teardown deletes the handle's `_atproto.live-XXXX` TXT record when
the handle is in the zone and every TXT record there names exactly this DID (A3-R5):
record whether it did. Without a tombstone it stays on purpose: it belongs to the
identity, not the deployment.

Then check that nothing named `live-` remains:

```sh
fly apps list
aws s3 ls --endpoint-url https://t3.storage.dev
```

Finally, look at the zone's records in the Cloudflare dashboard.

Write the answers in the ledger, and stop the daemon. Delete the throwaway vault
directory under `~/Library/Application Support/pdsswarm/` and its keychain items.

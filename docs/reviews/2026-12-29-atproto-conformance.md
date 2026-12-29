# AT Protocol Conformance Audit (`main` at `00c6ee1`)

Read-only conformance review of `pdsswarm-runtime` and `pdsswarm-core` against the current AT Protocol specifications and lexicons (Sync v1.1, Repository v3, CARv1, Event Stream, Identity, XRPC, ATProto OAuth 2.1 profile, and Spaces Public Beta of 2026-12-01).

Deduplicated against [2026-12-26-clean-sheet-review.md](2026-12-26-clean-sheet-review.md), [2026-12-26-clean-sheet-dispositions.md](2026-12-26-clean-sheet-dispositions.md), and [2026-12-29-clean-sheet-review.md](2026-12-29-clean-sheet-review.md). Already-tracked items are listed in Section 4 rather than repeated here.

---

## 1. Executive Summary

The core cryptographic and data-model layer is strong: repo v3 commits, canonical fanout-4 MST with bounded iterative `root_layer` (`MAX_LAYER = 128`), inductive `verify_and_apply`, CARv1 minimal varints and hash checks, TID/seq rules (`< 2^53`, 300 s skew), Sync v1.1 event framing, and the core OAuth profile (PAR, PKCE S256 with replay protection, ES256 DPoP with stateless nonces, `atproto` base scope, granular scopes with `_lexicon` TXT + verified `sync.getRecord` proofs, RFC 9207 `iss`, and `PublicOnlyResolver`) all conform well.

This audit found **16 new conformance gaps** (**2 High, 8 Medium, 6 Low**):
- **2 High:** `getRepo?since=<current_rev>` returns a root-only CAR missing its root commit block (`CONF-1`), and `/oauth/par` + `/oauth/token` reject RFC 7523 §2.2 `private_key_jwt` clients that omit `client_id` (`CONF-2`).
- **8 Medium:** omitted `redirect_uri` handling at `/oauth/token` (`CONF-3`), native discoverable client loopback redirects (`CONF-4`), `listRepos` pagination + unhydrated `getRepoStatus` (`CONF-5`), `validate: true` silently ignored on repo writes (`CONF-6`, **Needs Ian**), `swapCommit` skipped on absent `deleteRecord` / empty `applyWrites` (`CONF-7`), `sync.*` returning HTTP `404` instead of XRPC `400` (`CONF-8`), DPoP `exp` claim ignored (`CONF-9`), and `describeRepo` `handleIsCorrect` / invalid `alsoKnownAs` handles (`CONF-10`).
- **6 Low:** `/oauth/revoke` with expired access tokens (`CONF-11`), OAuth metadata & CORS `Expose-Headers` omissions (`CONF-12`), legacy `did:web` key types & hardcoded `@context` in `did_doc` (`CONF-13`), missing read-endpoint syntax checks + silent `limit` clamping (`CONF-14`), Axum plain-text `400`/`422` rejections instead of XRPC JSON (`CONF-15`), and missing 2 MiB `#commit` `blocks` cap on `applyWrites` (`CONF-16`).

### Summary Table

| ID | Sev | Area | Location | Needs Ian |
|---|---|---|---|---|
| `CONF-1` | High | Sync | `crates/runtime/src/xrpc/sync.rs:195-243` | No |
| `CONF-2` | High | OAuth | `crates/runtime/src/oauth/server.rs:316-358, 477, 863` | No |
| `CONF-3` | Medium | OAuth | `crates/runtime/src/oauth/server.rs:499-510, 931-933` | No |
| `CONF-4` | Medium | OAuth | `crates/runtime/src/oauth/client.rs:254-284` | No |
| `CONF-5` | Medium | Sync | `crates/runtime/src/xrpc/sync.rs:302-326` | No |
| `CONF-6` | Medium | Repo | `crates/runtime/src/xrpc/repo.rs:166-243, 327-440` | **Yes** |
| `CONF-7` | Medium | Repo | `crates/runtime/src/xrpc/repo.rs:268-276, 344-349` | No |
| `CONF-8` | Medium | Sync / XRPC | `crates/runtime/src/xrpc/sync.rs:46-55, 68, 175-181` | No |
| `CONF-9` | Medium | OAuth / DPoP | `crates/runtime/src/oauth/dpop.rs:145-204` | No |
| `CONF-10` | Medium | Identity | `crates/runtime/src/xrpc/repo.rs:657-674`, `identity.rs:59-65, 118-123` | No |
| `CONF-11` | Low | OAuth | `crates/runtime/src/oauth/server.rs:1157-1161`, `tokens.rs:98-125` | No |
| `CONF-12` | Low | OAuth / CORS | `crates/runtime/src/oauth/server.rs:403-439, 1261-1266` | No |
| `CONF-13` | Low | Identity | `crates/runtime/src/identity.rs:103-114`, `xrpc/repo.rs:629-655` | No |
| `CONF-14` | Low | Repo / Sync | `crates/runtime/src/xrpc/repo.rs:553-595`, `sync.rs:116, 256-281` | No |
| `CONF-15` | Low | XRPC | `xrpc/repo.rs`, `xrpc/sync.rs`, `proxy.rs:500`, `firehose.rs:244` | No |
| `CONF-16` | Low | Repo / Sync | `crates/runtime/src/xrpc/repo.rs:36`, `writer.rs:596-645`, `firehose.rs:44` | No |

---

## 2. Findings

### `CONF-1` — High — `com.atproto.sync.getRepo?since=<current_rev>` returns a root-only CAR with zero blocks

- **Location:** `crates/runtime/src/xrpc/sync.rs:195-212` (`get_repo`), `crates/runtime/src/xrpc/sync.rs:218-243` (`blocks_since`).
- **Spec citation:** AT Protocol Sync v1.1 / Repository Exports (`com.atproto.sync.getRepo`, `https://atproto.com/specs/sync`): the returned CAR's header root must resolve to the signed commit block in the archive even when no records changed since `since`.
- **Mechanics and preconditions:** When a client requests `getRepo?did=<did>&since=<current_rev>`, `blocks_since` inspects the latest `LogEntryKind::Commit`, sees `event.rev <= *since`, and returns `Ok(Some(vec![]))`. `get_repo` then returns `write_car(&[head], vec![])` — a CAR whose header advertises root `head`, but whose block list is empty. Spec-compliant CAR readers and relays reject the response as missing its root commit block.
- **Failing-first test:** `get_repo_since_current_rev_includes_head_commit_block` — commit once to obtain `rev`, `GET /xrpc/com.atproto.sync.getRepo?did={did}&since={rev}`, parse with `read_car`, and assert `roots == [head]` and `blocks` contains `head` passing `verify_commit`.
- **Needs Ian:** no.

### `CONF-2` — High — `/oauth/par` and `/oauth/token` reject RFC 7523 §2.2 `private_key_jwt` requests that omit `client_id`

- **Location:** `crates/runtime/src/oauth/server.rs:316-358` (`authenticate_client`), called by `par_inner` (`:474`) and `token_inner` (`:865`). Contrast `revoke` (`:1138-1149`), which already extracts `assertion_client_id`.
- **Spec citation:** RFC 7523 §2.2 ("Using JWTs for Client Authentication"); AT Protocol OAuth Specification § Confidential Client Authentication (`https://atproto.com/specs/oauth`).
- **Mechanics and preconditions:** `authenticate_client` unconditionally requires `form.get("client_id")` before inspecting `client_assertion`. Confidential clients authenticating with `private_key_jwt` are explicitly permitted by RFC 7523 §2.2 to identify themselves solely through `iss`/`sub` in the assertion (a path `/oauth/revoke` already handles via `assertion_client_id`). Standard confidential OAuth libraries that omit the redundant `client_id` form parameter fail with `400 invalid_request`.
- **Failing-first test:** `oauth_par_and_token_accept_private_key_jwt_without_client_id_param` — have a confidential client send a valid `client_assertion` + `client_assertion_type` without `client_id` to `/oauth/par` and `/oauth/token`; assert `201` / `200`, and verify that supplying a mismatched `client_id` alongside the assertion still fails with `400`.
- **Needs Ian:** no.

### `CONF-3` — Medium — `/oauth/token` rejects `authorization_code` exchange when `redirect_uri` was omitted at both PAR and token

- **Location:** `crates/runtime/src/oauth/server.rs:499-510` (`par_inner`), `crates/runtime/src/oauth/server.rs:931-933` (`code_grant`).
- **Spec citation:** RFC 6749 §4.1.3 ("Access Token Request"); OAuth 2.1 §4.1.3; AT Protocol OAuth Specification § Token Endpoint.
- **Mechanics and preconditions:** At PAR (`:504-508`), omitting `redirect_uri` for a client with exactly one registered URI falls back to `md.default_redirect_uri()` and stores it in `PendingRequest.redirect_uri` without recording whether the caller explicitly sent it. `code_grant` (`:931`) unconditionally checks `form.get("redirect_uri") != Some(&r.redirect_uri)`, rejecting valid token exchanges that also omit `redirect_uri`.
- **Failing-first test:** `oauth_code_grant_allows_omitted_redirect_uri_when_omitted_at_par` — single-redirect client omits `redirect_uri` at both PAR and `/oauth/token` and gets `200`; when `redirect_uri` *was* explicitly sent at PAR and omitted at `/oauth/token`, assert `400 invalid_grant`.
- **Needs Ian:** no.

### `CONF-4` — Medium — Discoverable native OAuth clients (`application_type: "native"`) cannot register loopback IP redirect URIs

- **Location:** `crates/runtime/src/oauth/client.rs:254-284` (`check_registered_redirect`).
- **Spec citation:** RFC 8252 §7.3 & §8.4 ("Loopback Interface Redirection"); AT Protocol OAuth Specification § Clients (`https://atproto.com/specs/oauth#clients`).
- **Mechanics and preconditions:** `check_registered_redirect` rejects all `http://` redirect URIs for discoverable `https://` clients (`:279-281`). Under RFC 8252 and the ATProto OAuth spec, `application_type: "native"` clients with a hosted HTTPS `client_id` metadata document may register `http://127.0.0.1/...` and `http://[::1]/...` loopback redirects (and `redirect_matches` at `:427` already implements RFC 8252 port-ignoring). Rejecting them breaks desktop/CLI apps that host metadata on HTTPS and catch callbacks on loopback. *(Note: the separate restriction at `:270-275` locking native `https://` redirects to `client_id`'s origin is an intentional plan decision.)*
- **Failing-first test:** `native_discoverable_client_may_register_loopback_ip_redirect` — verify `validate_metadata` accepts `application_type: "native"` with `http://127.0.0.1/cb` and `http://[::1]/cb`, while still rejecting `http://127.0.0.1/cb` for `web`, `http://localhost/cb`, and non-loopback `http://`.
- **Needs Ian:** no.

### `CONF-5` — Medium — `com.atproto.sync.listRepos` ignores `cursor`/`limit` and `getRepoStatus` reports `active: true` before hydration

- **Location:** `crates/runtime/src/xrpc/sync.rs:302-326` (`get_repo_status`, `list_repos`).
- **Spec citation:** AT Protocol Lexicons `com.atproto.sync.listRepos` (`limit` 1..=1000, `cursor`) and `com.atproto.sync.getRepoStatus` (`active`, `status`, `rev`); Sync v1.1 (`https://atproto.com/specs/sync`).
- **Mechanics and preconditions:** `list_repos` ignores all query parameters: `?cursor=<did>` returns the same repo again instead of `{"repos": []}` (causing pagination loops in relays/crawlers), and out-of-range `limit` (`0` or `>1000`) returns `200`. Separately, when `s.repo.is_none()` (unhydrated), `list_repos` omits the repo while `get_repo_status` returns `{"did": ..., "active": true}` without a `rev`.
- **Failing-first test:** `list_repos_respects_cursor_and_limit_and_get_repo_status_reflects_unhydrated` — assert `listRepos?cursor={did}` returns `{"repos": []}`, `limit=0` / `limit=1001` return `400 InvalidRequest`, and unhydrated `getRepoStatus` reports `active: false` (or `RepoNotFound`) consistent with `listRepos`.
- **Needs Ian:** no.

### `CONF-6` — Medium — `com.atproto.repo.{createRecord, putRecord, applyWrites}` silently ignore `validate: true`

- **Location:** `crates/runtime/src/xrpc/repo.rs:166-243` (`create_record`, `put_record`), `crates/runtime/src/xrpc/repo.rs:327-440` (`apply_writes`).
- **Spec citation:** AT Protocol Lexicons `com.atproto.repo.createRecord`, `com.atproto.repo.putRecord`, `com.atproto.repo.applyWrites` (tri-state `validate`: `true` requires validation and fails if unable to validate; `false` skips; omitted validates best-effort and may return `"validationStatus": "unknown"`).
- **Mechanics and preconditions:** None of the three request structs accept `validate: Option<bool>`, and all three hardcode `"validationStatus": "unknown"`. A caller explicitly passing `"validate": true` to demand strict Lexicon schema validation silently succeeds without validation.
- **Failing-first test:** `repo_writes_reject_explicit_validate_true_when_unvalidated` — POST `createRecord`, `putRecord`, and `applyWrites` with `"validate": true` and assert `400 InvalidRecord` / `InvalidRequest`; `"validate": false` and omitted `validate` return `200` with `"validationStatus": "unknown"`.
- **Needs Ian:** **yes** — confirm whether to reject explicit `validate: true` with `400` (recommended for a schema-less PDS; real apps omit `validate` or send `false` unless requiring strict validation) versus adding a Lexicon schema validator later.

### `CONF-7` — Medium — `deleteRecord` skips `swapCommit` on absent records, and `applyWrites` skips `swapCommit` on empty `writes`

- **Location:** `crates/runtime/src/xrpc/repo.rs:268-276` (`delete_record`), `crates/runtime/src/xrpc/repo.rs:344-349` (`apply_writes`).
- **Spec citation:** AT Protocol Lexicons `com.atproto.repo.deleteRecord` (`swapCommit`) and `com.atproto.repo.applyWrites` (`swapCommit`).
- **Mechanics and preconditions:** When `swap_record` is `None` and the record does not exist, `delete_record` returns `200 {}` immediately without comparing `req.swap_commit` against `repo.head`. Likewise, `apply_writes` returns `200 {}` for an empty `writes` array without checking `req.swap_commit`. Clients using `swapCommit` for optimistic concurrency miss concurrent commits.
- **Failing-first test:** `delete_record_on_absent_key_still_enforces_swap_commit` — call `deleteRecord` on an absent rkey with a stale `swapCommit` CID and assert `400 InvalidSwap`; with a matching `swapCommit`, assert `200 {}` without committing.
- **Needs Ian:** no.

### `CONF-8` — Medium — `com.atproto.sync.*` returns HTTP `404` for `RepoNotFound` / `BlobNotFound` instead of XRPC `400 Bad Request`

- **Location:** `crates/runtime/src/xrpc/sync.rs:46-55` (`check_did`), `:68` (`get_blob`), `:175-181` (`not_ready`). Contrast `crates/runtime/src/xrpc/repo.rs:74-88` and `:525`, which return `400`.
- **Spec citation:** AT Protocol XRPC Specification § Error Responses (`https://atproto.com/specs/xrpc#error-responses`: application-defined Lexicon errors use HTTP `400 Bad Request`); lexicons `com.atproto.sync.{getBlob, getRepo, getRepoStatus, getLatestCommit, listBlobs}`.
- **Mechanics and preconditions:** `sync.rs` uses `StatusCode::NOT_FOUND` (404) for `RepoNotFound` and `BlobNotFound`. Standard XRPC clients (such as `@atproto/xrpc`) decode typed Lexicon error names from `400` JSON responses and treat `404` as missing/unimplemented routes.
- **Failing-first test:** `sync_lexicon_errors_use_http_400` — query `getRepo`, `getLatestCommit`, `getRepoStatus`, `listBlobs`, and `getBlob` for an unknown DID or missing CID; assert HTTP `400` with `error: "RepoNotFound"` / `"BlobNotFound"`.
- **Needs Ian:** no *(update any existing runtime/device tests asserting `404` when changing)*.

### `CONF-9` — Medium — `DpopVerifier::check` ignores the optional `exp` claim on DPoP proofs

- **Location:** `crates/runtime/src/oauth/dpop.rs:145-204` (`DpopVerifier::check`).
- **Spec citation:** AT Protocol OAuth Specification § DPoP (`https://atproto.com/specs/oauth#dpop`); RFC 9449 §4.3.
- **Mechanics and preconditions:** `DpopVerifier::check` verifies `iat` within `±180 s` (`:184-187`) but never inspects `claims["exp"]`. A DPoP proof carrying `iat = now - 30, exp = now - 10` (already expired) or `exp < iat` or a non-numeric `exp` is accepted.
- **Failing-first test:** `dpop_rejects_expired_exp_claim_within_iat_window` — verify that proofs with `iat = NOW - 30` and `exp = NOW - 10`, or `exp < iat`, or string `exp` are rejected.
- **Needs Ian:** no.

### `CONF-10` — Medium — `describeRepo` sets `handleIsCorrect: handle.is_some()` without bidirectional verification, and `DidData` accepts invalid `alsoKnownAs` handles

- **Location:** `crates/runtime/src/xrpc/repo.rs:657-674` (`describe_repo`), `crates/runtime/src/identity.rs:59-65` (`from_plc_data`), `crates/runtime/src/identity.rs:118-123` (`from_did_document`).
- **Spec citation:** AT Protocol Identity Specification § Bidirectional Verification & § Handle Identifier Syntax (`https://atproto.com/specs/handle`, `https://atproto.com/specs/did`); lexicon `com.atproto.repo.describeRepo`.
- **Mechanics and preconditions:** `describe_repo` unconditionally sets `"handleIsCorrect": handle.is_some()` (`:672`) without verifying that `_atproto.<handle>` TXT or `/.well-known/atproto-did` resolves back to `state.cfg.did` (such verification should be cached/periodic to avoid outbound DNS per request). Meanwhile, `DidData` strips `at://` from `alsoKnownAs` without validating handle syntax, letting malformed strings flow into `#identity`, `describeRepo`, and `getSession`.
- **Failing-first test:** `did_data_ignores_invalid_aka_handle_and_describe_repo_verifies_handle` — `DidData::from_plc_data` skips `"at://not a handle/x"` and picks the first valid handle; `describeRepo` returns `handleIsCorrect: false` when handle resolution does not return `state.cfg.did`.
- **Needs Ian:** no.

### `CONF-11` — Low — `POST /oauth/revoke` fails to revoke a live session when given an expired access token

- **Location:** `crates/runtime/src/oauth/server.rs:1157-1161` (`revoke`), `crates/runtime/src/oauth/tokens.rs:98-125` (`AccessKey::verify`).
- **Spec citation:** RFC 7009 §2.1–2.2 ("OAuth 2.0 Token Revocation"); AT Protocol OAuth Specification § Token Revocation.
- **Mechanics and preconditions:** `revoke` calls `access.verify(token, now)`, which returns `Err(TokenError::Expired)` after the 15-minute access token expires; `revoke` maps `Err(_)` to `None` and answers `200 {}` while leaving the live refresh session active. A MAC-valid expired access token should still identify and revoke its session.
- **Failing-first test:** `oauth_revoke_with_expired_access_token_revokes_live_session` — advance clock past `ACCESS_SECS`, POST the expired access token to `/oauth/revoke`, and assert a subsequent `refresh_token` fails with `400 invalid_grant`.
- **Needs Ian:** no.

### `CONF-12` — Low — OAuth server/resource metadata and CORS `Access-Control-Expose-Headers` omissions

- **Location:** `crates/runtime/src/oauth/server.rs:403-439` (`authorization_server_metadata`, `protected_resource_metadata`), `crates/runtime/src/oauth/server.rs:1261-1266` (`cors`).
- **Spec citation:** AT Protocol OAuth Specification § Authorization Server Metadata & § Protected Resource Metadata (`https://atproto.com/specs/oauth`); RFC 9728 §2; RFC 8414 §2.
- **Mechanics and preconditions:**
  1. `authorization_server_metadata` advertises `"require_request_uri_registration": true` (`:424`, an OIDC Dynamic Registration flag for pre-registered `request_uri`s rather than PAR; omitted/false in the reference PDS) and omits `"protected_resources": [iss]`.
  2. `protected_resource_metadata` returns `"scopes_supported": []` (`:435`) instead of omitting it or listing `"atproto"`.
  3. `cors` sets `Access-Control-Expose-Headers: DPoP-Nonce, WWW-Authenticate` (`:1265`), omitting `atproto-repo-rev`, `atproto-content-labelers`, and `retry-after` that `proxy.rs:604-612` forwards.
- **Failing-first test:** `oauth_metadata_and_cors_expose_atproto_fields` — assert `protected_resources` contains `issuer`, `require_request_uri_registration` is absent or `false`, `oauth-protected-resource` `scopes_supported` is absent or includes `"atproto"`, and CORS exposes `atproto-repo-rev` and `retry-after`.
- **Needs Ian:** no.

### `CONF-13` — Low — `DidData::from_did_document` rejects legacy 2019 verification keys, and `did_doc` hardcodes secp256k1 `@context`

- **Location:** `crates/runtime/src/identity.rs:103-114` (`from_did_document`), `crates/runtime/src/xrpc/repo.rs:629-655` (`did_doc`).
- **Spec citation:** AT Protocol DID Specification § Public Key Encoding (`https://atproto.com/specs/did#public-keys`).
- **Mechanics and preconditions:** `from_did_document` requires `type == "Multikey"`, rejecting legacy `did:web` documents (e.g., Lexicon authorities or services) still publishing `EcdsaSecp256k1VerificationKey2019` or `EcdsaSecp256r1VerificationKey2019` (whose `publicKeyMultibase` omits the multicodec prefix). Meanwhile, `did_doc` hardcodes `secp256k1-2019/v1` in `@context` even for P-256 keys, omits non-PDS `services`, and `getSession` omits optional `didDoc` despite `did_doc`'s doc comment.
- **Failing-first test:** `from_did_document_accepts_legacy_secp256k1_and_p256_verification_methods` — parse legacy `did:web` DID documents and assert canonical `did:key` conversion.
- **Needs Ian:** no.

### `CONF-14` — Low — Read endpoints skip NSID/rkey/CID syntax checks and silently clamp out-of-range `limit`

- **Location:** `crates/runtime/src/xrpc/repo.rs:553-595` (`get_record`, `list_records`), `crates/runtime/src/xrpc/sync.rs:116` (`list_blobs`), `crates/runtime/src/xrpc/sync.rs:256-281` (`sync::get_record`).
- **Spec citation:** AT Protocol Lexicons `com.atproto.repo.{getRecord, listRecords}` and `com.atproto.sync.{getRecord, listBlobs}`.
- **Mechanics and preconditions:** `repo::get_record` and `sync::get_record` do not validate `collection` (NSID) or `rkey` (Record Key). `repo::get_record` treats invalid `cid` query strings as `RecordNotFound` rather than `InvalidRequest`. `list_records` and `list_blobs` silently `.clamp()` `limit=0` or `limit>max` instead of rejecting with `400 InvalidRequest`.
- **Failing-first test:** `repo_and_sync_reads_validate_nsid_rkey_cid_and_limit_bounds` — invalid NSID, invalid `cid`, and out-of-range `limit` all return `400 InvalidRequest`.
- **Needs Ian:** no.

### `CONF-15` — Low — Axum's default `Query`/`Json` extractors return `text/plain` 400/422 instead of XRPC JSON errors

- **Location:** `crates/runtime/src/xrpc/repo.rs` (`create_record`, `put_record`, `delete_record`, `apply_writes`, `get_record`, `list_records`, `describe_repo`), `crates/runtime/src/xrpc/sync.rs` (`get_blob`, `list_blobs`, `get_repo`, `get_record`, `get_latest_commit`, `get_repo_status`), `crates/runtime/src/proxy.rs:500` (`get_service_auth`), `crates/runtime/src/firehose.rs:244` (`subscribe_repos`).
- **Spec citation:** AT Protocol XRPC Specification § Error Responses (`https://atproto.com/specs/xrpc#error-responses`).
- **Mechanics and preconditions:** Handlers using raw `Query<T>` / `Json<T>` emit Axum's plain-text `400`/`422` rejections instead of `application/json` `{"error": "InvalidRequest", "message": "..."}` with HTTP `400` (unlike `create_session` and `upload_blob`, which already use `XrpcError::body`).
- **Failing-first test:** `xrpc_malformed_query_or_json_returns_xrpc_json_error` — GET `repo.getRecord` with missing params and POST `repo.createRecord` with `{}`; assert HTTP `400`, `content-type: application/json`, and `error == "InvalidRequest"`.
- **Needs Ian:** no.

### `CONF-16` — Low — `applyWrites` does not enforce the Sync v1.1 2 MiB `#commit` `blocks` cap

- **Location:** `crates/runtime/src/xrpc/repo.rs:36` (`MAX_WRITES`), `crates/runtime/src/writer.rs:596-645` (`prepare_commit`), `crates/runtime/src/firehose.rs:44` (`CommitBody.too_big`).
- **Spec citation:** AT Protocol Sync v1.1 Specification § Commit Events (`com.atproto.sync.subscribeRepos#commit`: `blocks` `maxLength: 2000000` bytes).
- **Mechanics and preconditions:** `applyWrites` caps op count at `200` and Axum's default JSON body limit is 2 MiB, so a batch near 2 MiB plus MST covering-proof nodes and commit block can emit a `#commit` CAR whose `blocks` exceeds `2_000_000` bytes with `tooBig: false`, causing relays to drop or reject the frame.
- **Failing-first test:** `apply_writes_refuses_commit_whose_blocks_exceed_2mb` — submit an `applyWrites` batch whose serialized `#commit` CAR exceeds `2_000_000` bytes; assert `400 InvalidRequest` before persisting or broadcasting.
- **Needs Ian:** no.

---

## 3. AT Protocol Spaces Readiness & Gap Analysis (Public Beta, Dec 1, 2026)

Spaces (`at:space/<authority>/<space-type>/<space-key>/...`) introduce access-controlled, non-public records stored on each participating author's PDS without streaming over the global firehose.

1. **Already ready:** `Permission::Space` scope parsing, formatting, and `include:` permission-set support already exist in `crates/runtime/src/oauth/scopes.rs:148-157, 581, 813, 855`.
2. **Public/private repository isolation:** Space records must **never** enter the public MST, `subscribeRepos`, or `getRepo`. At the same time, they must replicate to the user's devices to preserve `pdsswarm`'s self-ownership guarantee — requiring a separate private space log/store alongside the public repo log.
3. **Permission enforcement & Space XRPC surface:** `Permissions` currently has no `allows_space` / `assert_space` helper (the doc comment at `scopes.rs:155` notes Space permissions currently allow nothing). Needed when Spaces leaves beta:
   - Author-side Space record CRUD endpoints gated on `Permission::Space`.
   - Authority-side `SpaceManager` policy and membership endpoints.
   - `MemberGrant` → `SpaceCredential` JWT issuance and verification.
   - Out-of-band `notifyWrite` / `notifyMembership` calls to the Space Authority's PDS (replacing the global relay firehose).
   - Authenticated Space-record fetch endpoints for authorized Space sync / Space-Jetstream consumers.
4. **Private blob partitioning:** `com.atproto.sync.getBlob` and `listBlobs` currently serve every blob in the bucket unauthenticated (`sync.rs:65-97, 111-137`). Space blobs will need isolated bucket prefixes/namespaces and credential-gated reads.
5. **Lease & offline-write interaction:** Design decision needed when Spaces enters the roadmap on whether Space writes require the active repo signing lease or only the `KeySlot`, and how offline device Space writes rebase against the private space log.

---

## 4. Already Tracked (Skipped to Avoid Duplication)

- **`MED-13`** (first audit): missing standard PDS endpoints (`com.atproto.sync.getBlocks`, `com.atproto.repo.listMissingBlobs`, unauthenticated `com.atproto.identity.resolveHandle`, `com.atproto.server.checkAccountStatus`, `/.well-known/atproto-did`); PAR requiring non-empty `state`; confidential client JWKS rotation breaking existing refresh tokens.
- **`AUD2-4` / `C2`**: `listBlobs?since=` and `getRepo?since=` O(N) S3 scans and exact snapshot-boot `since`.
- **`AUD2-11` / `LOW-5`**: `atjson_to_ipld` silently turning malformed `$link`/`$bytes` objects into maps.
- **`HIGH-14`**: legacy PLC `create` genesis operations (deferred to migration-in).
- **`MED-6`**: `uploadBlob` MIME normalization — verified fixed at `crates/runtime/src/xrpc/repo.rs:451-458`.
- **`HIGH-2a` / `HIGH-2b`**: tighter service-auth scopes (`transition:generic` blocked for chat; `uploadBlob` self-aud requires `blob:*/*`) — verified intact.
- **Intentional single-user / self-owned non-goals:** `createAccount` omitted; `updateHandle` and `signPlcOperation` device-owned; app passwords omitted; native client `https://` redirect URI origin lock (`client.rs:270-275`).

---

## 5. What Holds (Verified Conforming)

- **Repository & MST:** Format version 3, canonical fanout-4 MST, iterative bounded `root_layer` (`MAX_LAYER = 128`), inductive `verify_and_apply` over event CAR blocks alone, low-S ECDSA commit signatures.
- **CARv1:** Minimal unsigned LEB128 varints (≤ 9 bytes) and SHA2-256 multihash verification on every block read.
- **TID & event-stream `seq`:** 13-char base32-sortable TIDs, 300 s future skew bound, strictly increasing `seq < 2^53`, exclusive `cursor` (`seq > cursor`), `#info OutdatedCursor`, and `op: -1` error frames (`FutureCursor`, `ConsumerTooSlow`).
- **Sync v1.1 frames:** `#commit`, `#sync`, `#identity`, `#account` emitted cleanly; deprecated `#handle`, `#migration`, `#tombstone` absent; `blobs` field empty on `#commit`.
- **OAuth 2.1 core profile:** PAR required, PKCE S256 with replay protection, ES256 DPoP with stateless HMAC nonces, `ath` binding, RFC 9449 §4.3 query-stripping on `htu`, mandatory `atproto` scope, granular `repo`/`rpc`/`blob`/`account`/`identity` scopes + `_lexicon` TXT + verified `sync.getRecord` record proofs, RFC 9207 `iss` parameter, and SSRF protection via `PublicOnlyResolver`.

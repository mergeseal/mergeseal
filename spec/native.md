# Native certificate and status registry

This document describes the native layout that sits beside [v1.1](v1.1.md). It does not change `spec/v1.1.md`, `vectors/v1.1-golden.json`, or the v1 / v1.1 / v1.2 exports.

Wire version is the integer `2`. A token is still `ac1.` plus unpadded base64url of canonical CBOR. A v1.1 parser rejects it because key `0` is absent. This parser rejects a v1.1 token because key `0` is present.

## Map

| Key | Field                                                           |
| --- | --------------------------------------------------------------- |
| 1   | version `2`                                                     |
| 2   | subject, 32 bytes                                               |
| 3   | core                                                            |
| 4   | seals, omitted when absent                                      |
| 5   | claim commitments, deprecated and reserved, omitted when absent |
| 6   | undo, omitted when absent                                       |

Core keys are `issued_at_ms`, `fresh_until_ms`, `expires_at_ms`, `tier` (`0..7`, default `0`), and `caps_bits`. `caps_bits` has no assigned meaning and does not state which checks passed. Existing seals carry `0` or `1`. The field is reserved until v1.0. Times are integers. `issued_at_ms <= fresh_until_ms <= expires_at_ms` and `issued_at_ms < expires_at_ms`. One certificate is at most 4096 bytes.

`cert_id` is the first 16 bytes of `SHA-256(agent-cert:native:id\0 || canonical_cbor(cert))`. That 16-byte value stays on the certificate. A new status lookup uses the full 32-byte digest. A stored row that has no digest still resolves when it is the only row for that 16-byte id. Two rows that share the id do not share status.

## Seals

A seal is Ed25519 (`alg = 1`). `kid` is 32 bytes and `sig` is 64 bytes. `covers` names the map keys the signature protects. Signing bytes are `agent-cert:native:ed25519\0 || canonical_cbor(covered keys)`. A seal cannot cover key `4`. A seal over a missing key is invalid. Absent seals are a clear statement. A trust check asks for a seal that covers keys `2` and `3`.

The reference certificate (one seal, no claims, no undo, timestamps that fit in nine-byte integers, `caps_bits` equal to `1`) is at most **192** canonical bytes. `referenceCorePlusSeal` throws if it is larger. Claims, extra seals, and undo sit outside that budget. One claim commitment adds at most 40 bytes.

## Claims and undo

Map key `5` and the `aco.` opening are deprecated and reserved. They stay in this version so an old token still parses. They are removed at v1.0. Do not use them for anything new.

The claim scheme for anything new is the v1.1 Merkle tree. `claims_root` is 32 bytes, and each leaf salt is 32 bytes. See [v1.1](v1.1.md) Claims.

A deprecated claim commitment is `SHA-256(salt || canonical_cbor(value))` with a 16-byte salt. The value is not in the certificate. An `aco.` token carries one opening: claim id, salt, and the canonical value. A mismatch fails that disclosure only. `claimCommitment`, `openToken`, `parseOpenToken`, and `checkDisclosure` in `mergeseal/native` are the deprecated API for that opening.

Undo is `{replaces, reason, at_ms}`. Reason `1` is revoked, `2` superseded, `3` withdrawn. `at_ms` is at least the retired certificate's `issued_at_ms`. If the retired certificate had a seal, the new certificate's seal must verify and cover key `6`. A verifier that has pinned that `at_ms` keeps the retired certificate revoked after the undo certificate is deleted.

Cancel and closeout stay allowed for stale, expired, revoked, superseded, and withdrawn certificates.

## Registry

A status row stores only:

- cert id
- subject
- `issued_at_ms`
- latest undo (`replaces`, reason, `at_ms`), if any
- monotonic freshness pin
- trusted seal key ids

`submitStatus` rejects a payload that contains code, prompts, diffs, claim values, salts, or any other field. A suite row stores `stackId`, `suiteId`, `testedAtMs`, cert id, and subject. A `tier`, `grade`, `score`, or `rating` field is rejected.

Lookup, when a registry URL is configured, is required for live revocation and freshness-pin sync. The request path is the cert id, appended under the registry URL's path. A base path without a trailing slash is still a directory. An empty lookup does not change the local result. A connection failure or an HTTP 5xx means the registry cannot be reached: `--warn-only` uses the local check, and `--fail-closed` makes enforcing mode fail closed for a normal action. Cancel and closeout are still allowed in that case. A 4xx other than 404 is not an outage. With neither flag, enforcing mode uses the local check and records `registry_unreachable`. No registry URL means the check stays on the machine.

The loopback HTTP helper binds `127.0.0.1` only. It is not a deployment.

`mergeseal registry serve --trust-root FILE` is the self-hosted entrypoint. It reads that local trust-root file at startup, pins trusted key ids to the public keys in the file, and binds `127.0.0.1` only. It does not open an outbound socket. `GET /health` returns the file version, the SHA-256 of the file bytes, and each key's id and status. A status write whose trusted key id is not in the file is rejected. The response does not include code, prompts, diffs, or claim values.

`GET /lookup` is a no-account page. Pasting an id or an `ac1.` token shows only the id, the status (`current`, `revoked`, `superseded`, `withdrawn`, or `unknown`), the latest undo, and the freshness pin. The response does not include code, prompts, diffs, the subject, or claim values. `POST /v1/lookup` returns those same four fields as JSON. This page is not consulted by the offline merge gate.

## Multi-stack view

`readMultiStackView` returns `{ enabled: false }` unless `enabled: true`. The default is off. A reading is a suite id and a timestamp. The tier is computed from freshness (`one-step` by default, or `per-window`) and is marked `basis: "freshness"`. It is not stored. Opted-out stacks are `unrated` or omitted, by `optedOut`. A stack with no row is unrated. The summary is the lowest fresh tier. Unrated stacks do not count as zero.

# Code-point registry

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

This is the index of assigned code points. It does not define new bytes. Each row points at the spec section that does. A verifier keeps the behaviour that section and the code already implement.

## How a code point is added

A new point is added only in a change that also updates the spec section that defines its bytes, and adds the row here in that same change. Do not reuse a tag, a prefix, a key, an algorithm id, a reason, a tier meaning, a check bit, or a predicate. An unassigned value stays unused. Deprecating a point marks it reserved until the version named in the spec. The bytes stay until that version. A documentation change does not change a verifier.

## Version map

These are different version spaces. A wire version is not the package version.

| Surface           | Version                                                         | Where                                                                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| v1 JSON           | Payload field `v` = `1`. Frozen legacy. Not for anything new.   | [spec/v1.md](../spec/v1.md)                                                           |
| v1.1              | Wire integer `1`. Token prefix `ac1.`                           | [spec/v1.1.md](../spec/v1.1.md)                                                       |
| Native            | Wire integer `2`. Token prefix `ac1.` A v1.1 parser rejects it. | [spec/native.md](../spec/native.md)                                                   |
| Portable v0.2     | The native certificate with one seal and no claim or undo map.  | [spec/v0.2/SPEC.md](../spec/v0.2/SPEC.md) §7, [spec/portable.md](../spec/portable.md) |
| `acp.` policy     | Envelope integer `1`.                                           | [spec/coding-gate.md](../spec/coding-gate.md) Policy                                  |
| `acg.` bundle     | Bundle integer `1`.                                             | [spec/coding-gate.md](../spec/coding-gate.md) Bundle                                  |
| npm `mergeseal`   | `0.4.0`                                                         | `package.json`                                                                        |
| Crate `mergeseal` | `0.4.0`                                                         | `Cargo.toml`, `crates/mergeseal/Cargo.toml`                                           |
| `mergeseal-wasm`  | `0.4.0`                                                         | `crates/mergeseal-wasm/Cargo.toml`                                                    |
| GitHub Action     | No version field. The root `action.yml` runs this package.      | `action.yml`                                                                          |

The Bitbucket pipe image name in `integrations/bitbucket/pipe.yml` is `mergeseal/bitbucket-pipe:0.3.0`. This repository does not publish that image. This map does not change that name.

## Domain separation

Each tag includes the trailing NUL. Signatures are Ed25519 over `tag || body`. Identifiers are SHA-256 over `tag || bytes`, as the linked section says.

| Tag                                 | Use                     | Spec                                                  |
| ----------------------------------- | ----------------------- | ----------------------------------------------------- |
| `agent-cert:v1.1:cert\0`            | v1.1 root certificate   | [spec/v1.1.md](../spec/v1.1.md) Domain separation     |
| `agent-cert:v1.1:delegation\0`      | v1.1 delegation         | [spec/v1.1.md](../spec/v1.1.md) Domain separation     |
| `agent-cert:v1.1:revocation-root\0` | Revocation snapshot     | [spec/v1.1.md](../spec/v1.1.md) Domain separation     |
| `agent-exchange:v1:action\0`        | Action proof            | [spec/v1.1.md](../spec/v1.1.md) Domain separation     |
| `agent-cert:v1.1:agent-id\0`        | Agent id                | [spec/v1.1.md](../spec/v1.1.md) Domain separation     |
| `agent-cert:v1.1:swarm-id\0`        | Swarm id                | [spec/v1.1.md](../spec/v1.1.md) Domain separation     |
| `agent-cert:v1.1:coding-policy\0`   | Coding policy body      | [spec/coding-gate.md](../spec/coding-gate.md) Policy  |
| `agent-cert:v1.1:coding-record\0`   | Coding record body      | [spec/coding-gate.md](../spec/coding-gate.md) Bundle  |
| `agent-cert:v1.1:coding-cosign\0`   | Human co-signature      | [spec/coding-gate.md](../spec/coding-gate.md) Bundle  |
| `agent-cert:native:id\0`            | Native cert id          | [spec/native.md](../spec/native.md) Map               |
| `agent-cert:native:ed25519\0`       | Native Ed25519 seal     | [spec/native.md](../spec/native.md) Seals             |
| `agent-cert:portable:commit\0`      | Portable commit subject | [spec/v0.2/SPEC.md](../spec/v0.2/SPEC.md) §2 and §4   |
| `agent-cert:portable:agent\0`       | Host-shim agent subject | [spec/portable.md](../spec/portable.md) Post-run hook |

`agent-cert:portable:commit\0` is hashed, not signed as a DST prefix on the seal. The seal still uses `agent-cert:native:ed25519\0`. The commit subject is `SHA-256(agent-cert:portable:commit\0 || canonical payload)`. The host subject is `SHA-256(agent-cert:portable:agent\0 || host || 0x00 || raw id)`.

## Token prefixes

| Prefix | Bytes                                                                 | Spec                                                                           |
| ------ | --------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `ac1.` | Unpadded base64url of a v1.1 transport or a native certificate.       | [spec/v1.1.md](../spec/v1.1.md) Transport, [spec/native.md](../spec/native.md) |
| `aco.` | Deprecated. Unpadded base64url of one native claim opening. Reserved. | [spec/native.md](../spec/native.md) Claims and undo                            |
| `acp.` | Unpadded base64url of a coding-policy envelope.                       | [spec/coding-gate.md](../spec/coding-gate.md) Policy                           |
| `acg.` | Unpadded base64url of a coding-gate bundle.                           | [spec/coding-gate.md](../spec/coding-gate.md) Bundle                           |

The v1.1 action-proof envelope is unpadded base64url with no `ac1.` prefix. See [spec/v1.1.md](../spec/v1.1.md) Action proof.

## Trailer keys

| Key                          | Value                     | Spec                                                        |
| ---------------------------- | ------------------------- | ----------------------------------------------------------- |
| `Agent-Certificate`          | One `acg.` bundle.        | [spec/coding-gate.md](../spec/coding-gate.md) Hook and gate |
| `Agent-Certificate-Portable` | One compact `ac1.` token. | [spec/portable.md](../spec/portable.md) Commit trailer      |

Both keys may sit on one commit. `X-Agent-Certificate` is an HTTP header on the portable tool guard, not a git trailer. See [spec/portable.md](../spec/portable.md) Tool guard.

## v1.1 certificate body

Root body, kind `0`. All of keys `0` through `17` are required. [spec/v1.1.md](../spec/v1.1.md) Certificate body.

| Key | Field                                                                   |
| --- | ----------------------------------------------------------------------- |
| 0   | version `1`                                                             |
| 1   | kind `0`                                                                |
| 2   | `issuer_id`                                                             |
| 3   | `issuer_key_id`                                                         |
| 4   | `agent_pubkey`                                                          |
| 5   | `agent_id`                                                              |
| 6   | tier, integer `0..255` (attenuation, not the compact runner tier below) |
| 7   | capabilities                                                            |
| 8   | product allowlist                                                       |
| 9   | `usd_cap`                                                               |
| 10  | `notional_cap`                                                          |
| 11  | `issued_at_ms`                                                          |
| 12  | `fresh_until_ms`                                                        |
| 13  | `expires_at_ms`                                                         |
| 14  | `config_drift_hash`                                                     |
| 15  | `owner_binding`                                                         |
| 16  | `claims_root`                                                           |
| 17  | `behavior_score_bps`                                                    |

Delegation body, kind `1`. All of keys `0` through `15` are required. [spec/v1.1.md](../spec/v1.1.md) Certificate body.

| Key | Field                  |
| --- | ---------------------- |
| 0   | version `1`            |
| 1   | kind `1`               |
| 2   | `parent_cert_id`       |
| 3   | child `agent_pubkey`   |
| 4   | child `agent_id`       |
| 5   | tier, integer `0..255` |
| 6   | capabilities           |
| 7   | product allowlist      |
| 8   | `usd_cap`              |
| 9   | `notional_cap`         |
| 10  | `fresh_until_ms`       |
| 11  | `expires_at_ms`        |
| 12  | `config_drift_hash`    |
| 13  | `owner_binding`        |
| 14  | `claims_root`          |
| 15  | `behavior_score_bps`   |

A signed envelope is `{0: 1, 1: body, 2: signature}`. A single-certificate transport is `{0: 1, 1: 0, 2: envelope}` and may include key `3`, the staple. A bundle is `{0: 1, 1: 1, 2: [envelope, ...]}` with the same optional staple. [spec/v1.1.md](../spec/v1.1.md) Envelopes.

`claims_root` with 32-byte salts is the claim scheme for anything new. [spec/v1.1.md](../spec/v1.1.md) Claims.

## Native certificate, wire version 2

[spec/native.md](../spec/native.md) Map. The token prefix is still `ac1.`

| Key | Field                                                                             |
| --- | --------------------------------------------------------------------------------- |
| 1   | version `2`                                                                       |
| 2   | subject, 32 bytes                                                                 |
| 3   | core                                                                              |
| 4   | seals, omitted when absent                                                        |
| 5   | claim commitments. Deprecated and reserved. Omitted when absent. Removed at v1.0. |
| 6   | undo, omitted when absent                                                         |

Core map. [spec/native.md](../spec/native.md) Map and [spec/v0.2/SPEC.md](../spec/v0.2/SPEC.md) §7.

| Key | Field                                                      |
| --- | ---------------------------------------------------------- |
| 1   | `issued_at_ms`                                             |
| 2   | `fresh_until_ms`                                           |
| 3   | `expires_at_ms`                                            |
| 4   | `tier`, integer `0..7`. Omitted means `0`.                 |
| 5   | `caps_bits`. Required unsigned integer that fits in a u64. |

`caps_bits` has no assigned meaning. It does not state which checks passed. Existing seals carry `0` or `1`: issuers that omit the field write `0`, and the reference seal writes `1`. The field is reserved until v1.0. The decoder requires the key and requires a u64. It does not require zero, and no verifier reads the bits. The integer is inside the core map. A seal that covers key `3` signs those bytes, so a different value fails the signature. The compact check also requires the whole certificate to be at most 192 bytes.

Seal map. [spec/native.md](../spec/native.md) Seals.

| Key | Field                    |
| --- | ------------------------ |
| 1   | `alg`                    |
| 2   | `kid`, 32 bytes          |
| 3   | covered certificate keys |
| 4   | signature, 64 bytes      |

A seal cannot cover key `4`. Covering a missing key is invalid.

Undo map. [spec/native.md](../spec/native.md) Claims and undo.

| Key | Field                |
| --- | -------------------- |
| 1   | `replaces`, 16 bytes |
| 2   | reason               |
| 3   | `at_ms`              |

Deprecated opening carried by `aco.`. [spec/native.md](../spec/native.md) Claims and undo.

| Key | Field          |
| --- | -------------- |
| 1   | claim id       |
| 2   | salt, 16 bytes |
| 3   | value          |

## Portable compact certificate

The portable certificate is the native map with exactly one seal, key `5` absent, and key `6` absent, at most 192 canonical bytes. [spec/portable.md](../spec/portable.md) and [spec/v0.2/SPEC.md](../spec/v0.2/SPEC.md) §7. Core key `5` (`caps_bits`) is still required inside the core. It is the same integer as the native core, with the same lack of assigned meaning.

## `acg.` bundle

[spec/coding-gate.md](../spec/coding-gate.md) Bundle.

| Key | Field                                              |
| --- | -------------------------------------------------- |
| 0   | version `1`                                        |
| 1   | policy envelope                                    |
| 2   | record envelope                                    |
| 3   | human co-signature envelope, omitted when absent   |
| 4   | raw bytes of the v1.1 `ac1.` transport             |
| 5   | claim proofs for the fifteen `coding.*` predicates |

The record body inside key `2` uses these keys, all required. [spec/coding-gate.md](../spec/coding-gate.md) Bundle.

| Key | Field                               |
| --- | ----------------------------------- |
| 0   | version `1`                         |
| 1   | `policy_id`                         |
| 2   | policy digest                       |
| 3   | v1.1 cert id, 32 bytes              |
| 4   | diff digest                         |
| 5   | tree digest                         |
| 6   | test command                        |
| 7   | `tested_at_ms`                      |
| 8   | exit code                           |
| 9   | sorted paths                        |
| 10  | lines changed                       |
| 11  | insertions                          |
| 12  | deletions                           |
| 13  | test count, `0` through `2^32-1`    |
| 14  | dependency bit, `0` or `1`          |
| 15  | fingerprint                         |
| 16  | check bitfield                      |
| 17  | check-evidence digest               |
| 18  | secret bit, `0` or `1`              |
| 19  | self-declared agent bit, `0` or `1` |
| 20  | human signer id, or empty text      |
| 21  | test-file bit, `0` or `1`           |
| 22  | package path pattern, or empty text |

Policy body keys `0` through `15` are in [spec/coding-gate.md](../spec/coding-gate.md) Policy. Keys `11`, `12`, `13`, `14`, and `15` are optional there. Key `15` is extra test-path globs, added to the fixed test-file list.

## Revocation snapshot

[spec/v1.1.md](../spec/v1.1.md) Revocation. All six keys are required.

| Key | Field           |
| --- | --------------- |
| 0   | version `1`     |
| 1   | `issuer_id`     |
| 2   | `issuer_key_id` |
| 3   | `epoch_ms`      |
| 4   | `leaf_count`    |
| 5   | Merkle root     |

A staple is `{0: snapshot body, 1: signature, 2: [proof, ...]}`.

## Undo reasons

Native undo reason. Any other integer is rejected. [spec/native.md](../spec/native.md) Claims and undo.

| Value | Meaning    |
| ----- | ---------- |
| 1     | revoked    |
| 2     | superseded |
| 3     | withdrawn  |

## Algorithm ids

Native seal key `1`. Any other value is rejected. [spec/native.md](../spec/native.md) Seals and [spec/v0.2/SPEC.md](../spec/v0.2/SPEC.md) §7.

| Value | Meaning                              |
| ----- | ------------------------------------ |
| 1     | Ed25519, RFC 8032, 64-byte signature |

No other algorithm id is assigned.

## Compact runner tier

Native core key `4`, integer `0..7`. This is not the v1.1 attenuation tier (`0..255` on root key `6` and delegation key `5`). [spec/v0.2/SPEC.md](../spec/v0.2/SPEC.md) §7, [docs/intoto-predicate-v1.md](intoto-predicate-v1.md), and the tier table in [README.md](../README.md).

| Value | Meaning                                     |
| ----- | ------------------------------------------- |
| 0     | Reserved. No assigned runner. Wire default. |
| 1     | Developer machine. Defined.                 |
| 2     | Isolated CI runner. Defined.                |
| 3     | Reserved. Accepted on the wire, no meaning. |
| 4     | Reserved. Accepted on the wire, no meaning. |
| 5     | Reserved. Accepted on the wire, no meaning. |
| 6     | Reserved. Accepted on the wire, no meaning. |
| 7     | Reserved. Accepted on the wire, no meaning. |

A tier above `7` is rejected on the native certificate. The in-toto predicate also stores an integer `0..7` and gives meanings only to `1` and `2`.

## Check bits

Coding record key `16`, and the `coding.suite` claim. A bit is set only after that command exits 0. A value outside `0..15` is rejected. [spec/coding-gate.md](../spec/coding-gate.md) Bundle.

| Bit | Command                                                        |
| --- | -------------------------------------------------------------- |
| 1   | Policy test command.                                           |
| 2   | Lint command.                                                  |
| 4   | Type-check command.                                            |
| 8   | Package-script test that differs from the policy test command. |

## Coding predicates

The `acg.` bundle's key `5` carries one proof for each of these. The v1.1 `claims_root` commits to the same values. Salt on these leaves is 32 bytes. [spec/coding-gate.md](../spec/coding-gate.md) Bundle and [spec/v1.1.md](../spec/v1.1.md) Claims.

| Predicate            | Value                                 |
| -------------------- | ------------------------------------- |
| `coding.agent`       | Self-declared agent bit, `0` or `1`.  |
| `coding.command`     | Policy test command.                  |
| `coding.deps`        | Dependency bit, `0` or `1`.           |
| `coding.diff`        | SHA-256 of the git diff.              |
| `coding.evidence`    | Check-evidence digest.                |
| `coding.fingerprint` | Canonical tree and patch fingerprint. |
| `coding.package`     | Package path pattern, or empty.       |
| `coding.policy`      | Policy digest.                        |
| `coding.secret`      | Secret bit, `0` or `1`.               |
| `coding.signer`      | Human signer id, or empty.            |
| `coding.suite`       | Check bitfield.                       |
| `coding.tested`      | Test time in milliseconds.            |
| `coding.testfiles`   | Test-file bit, `0` or `1`.            |
| `coding.tests`       | Test count.                           |
| `coding.tree`        | SHA-256 of the tree id.               |

## in-toto predicate

| URI                                | Spec                                                                                                 |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `https://mergeseal.dev/receipt/v1` | [docs/intoto-predicate-v1.md](intoto-predicate-v1.md), [spec/v0.2/SPEC.md](../spec/v0.2/SPEC.md) §12 |

The statement type is `https://in-toto.io/Statement/v1`. The predicate does not replace verification of the compact token.

# Portable commit certificate, profile v0.2

Status: specification for third-party implementers. This document is not an Agentic AI Foundation filing and it does not open an in-toto predicate review.

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

This profile is the portable commit seal shipped with MergeSeal v0.2.0. It does not replace the JSON agent certificate in `spec/v1.md` or the v1.1 token in `spec/v1.1.md`. A verifier written from this document and the files next to it does not need the rest of the repository.

The words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are used as in RFC 2119 and RFC 8174.

## 1. Scope

A portable commit certificate binds a git diff to one signature. The signature is either:

- an Ed25519 signature by a static public key the verifier already holds, carried in the commit message trailer `Agent-Certificate-Portable`, or
- a keyless GitHub Actions OpenID Connect seal: an ephemeral Ed25519 key inside a short-lived X.509 certificate, carried in a DSSE bundle beside the commit.

The certificate does not contain source, a prompt, or the diff. The verifier already has the commit. Tamper detection recomputes a fingerprint of that diff and compares it to the signed payload.

Verification is local. A conforming verifier MUST NOT contact a network service to accept or reject a certificate. Fetching a trust anchor is out of scope for this profile. The conformance vectors carry their own public test root.

## 2. Wire identities

| Name                                     | Value                                                       |
| ---------------------------------------- | ----------------------------------------------------------- |
| Trailer key                              | `Agent-Certificate-Portable`                                |
| Compact token                            | `ac1.` plus unpadded base64url of deterministic CBOR        |
| Commit domain separator                  | ASCII `agent-cert:portable:commit` followed by one NUL byte |
| Ed25519 seal domain                      | ASCII `agent-cert:native:ed25519` followed by one NUL byte  |
| Keyless media type                       | `application/vnd.dev.mergeseal.keyless.v1+json`             |
| Keyless payload type                     | `application/vnd.dev.mergeseal.keyless.v1`                  |
| DSSE payload type for in-toto, when used | `application/vnd.in-toto+json`                              |
| in-toto predicate type                   | `https://mergeseal.dev/receipt/v1`                          |
| Permitted OIDC issuer                    | `https://token.actions.githubusercontent.com`               |

Media type strings are interoperability identifiers defined here. They are not a private API.

## 3. Trailer

The trailer block is the final paragraph of the commit message.

1. Replace each CRLF with LF. Delete trailing LF characters.
2. Walk lines upward from the end. A line stays in the block when it is a trailer line or begins with a space or a tab. An empty line ends the walk.
3. If the block contains no trailer line, the message has no trailers.

A trailer line is `key`, then `:`, then one or more spaces or tabs, then a value. `key` is one or more ASCII letters, digits, or `-`. The key is case-sensitive. The value is the remainder of the line after that whitespace. A continuation line is not a new key.

The portable key is exactly `Agent-Certificate-Portable`.

- Zero such lines means the trailer is absent.
- One such line is the token.
- Two or more such lines are malformed.
- A value that is not a compact token is malformed.

A compact token is `ac1.` plus a non-empty unpadded base64url payload. The alphabet is `A-Z`, `a-z`, `0-9`, `-`, and `_`. Padding `=` is rejected. A length of `4n+1` is rejected. Non-zero unused bits in a final quantum are rejected, as in the strict reading of RFC 4648 section 5. The decoded bytes MUST be non-empty.

Other trailer keys, including `Signed-off-by` and `Agent-Certificate`, are ignored by this profile.

## 4. Canonical payload

The payload is one JSON object. Its UTF-8 encoding, with no whitespace and with keys in this order, is the canonical byte string:

```text
{"diffFingerprint":"<64 lowercase hex>","paths":[<json strings>],"testFiles":<0 or 1>,"v":1}
```

`paths` is the list of changed paths, sorted by unsigned byte value, each encoded with the JSON string rules of RFC 8259 (`JSON.stringify` for that string). A path is taken from the diff as specified in section 5. `testFiles` is `1` when section 6 says the diff touches a test file, and `0` otherwise. `v` is the integer `1`.

The JSON Schema is `schemas/certificate-payload.schema.json`.

The Ed25519 subject is SHA-256 of the commit domain separator concatenated with the canonical payload bytes. The keyless DSSE payload is the canonical payload bytes themselves.

A host integration that seals only an agent id uses a different subject and does not bind a diff. That integration is outside this profile. A verifier of this profile MUST use the commit subject above.

## 5. Diff fingerprint

The fingerprint is SHA-256 over the diff the verifier already has. The diff is the UTF-8 byte string of the `diff` input. Conformance diffs are ASCII.

Split the diff into files on LF. A new file starts at a line whose bytes begin with `diff --git `. Lines before the first such line are ignored. Join each file's lines with LF.

For each file:

1. Drop a final empty line that exists only because the file ended with LF.
2. Drop every line that begins with `index `.
3. Rewrite a hunk header. A line matching `@@ -<digits>[,<digits>] +<digits>[,<digits>] @@` plus an optional suffix becomes `@@ -0,0 +0,0 @@` plus that same suffix. Other lines stay as they are.
4. Append one LF.
5. Hash those bytes with SHA-256. That is the file hash.
6. If the first line begins with `diff --git a/` and contains ` b/`, the path is the bytes after the last ` b/`. The ` b/` marker MUST begin at index 2 or later of the bytes after `diff --git `.

Sort the paths by unsigned byte order. Sort the file hashes by unsigned byte order. The fingerprint is SHA-256 of:

```text
path0 LF path1 LF ... pathN LF || hash0 || hash1 || ... || hashN
```

There is always a trailing LF after the path list, including when there are no paths. The lowercase hexadecimal encoding of this digest is `diffFingerprint`.

The commit SHA, hunk offsets, and `index` lines are not inputs. The same added and removed lines still match after a squash or a rebase. A different patch does not.

## 6. Test-file bit

`testFiles` is `1` when any path is a test file. A path is a test file when:

- any directory segment, other than the final segment, is `test`, `tests`, `__tests__`, `spec`, or `specs`, or
- the final segment contains `.test.` or `.spec.` or `_test.`, or starts with `test_` or `spec_`, or ends with `_test`, `.test`, or `.spec`.

Segments are split on `/`. The bit does not store the path list. An edit of a test file sets the bit even when a test count would be unchanged. A recorded bit that does not match the diff is a tamper, because the bit is inside the signed payload.

## 7. Ed25519 compact certificate

The trailer value is one compact token. The decoded bytes are deterministic CBOR (RFC 8949 section 4.2): definite lengths, shortest unsigned integers, map keys sorted ascending, no tags, no floating-point values, no indefinite lengths. The decoded certificate MUST be at most 192 bytes and at most 4096 bytes. A portable commit seal uses the 192-byte budget.

The certificate is a CBOR map:

| Key | Value                                                                  |
| --- | ---------------------------------------------------------------------- |
| 1   | Version integer `2`                                                    |
| 2   | Subject, 32 bytes. For this profile, the commit subject from section 4 |
| 3   | Core map                                                               |
| 4   | Array of exactly one seal                                              |

Keys 5 and 6 MUST be absent. They would carry claim openings or an undo record, which this profile does not use.

The core map:

| Key | Value                                                                                                                                        |
| --- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | `issued_at_ms`, unsigned integer, Unix milliseconds                                                                                          |
| 2   | `fresh_until_ms`                                                                                                                             |
| 3   | `expires_at_ms`                                                                                                                              |
| 4   | `tier`, integer 0 through 7. 1 is a developer machine. 2 is an isolated runner                                                               |
| 5   | `caps_bits`, unsigned integer. No assigned meaning. Existing seals carry 0 or 1. Reserved until v1.0. It does not state which checks passed. |

The times MUST satisfy `issued_at_ms <= fresh_until_ms <= expires_at_ms` and `issued_at_ms < expires_at_ms`. Millisecond values above 2^32-1 are encoded as 8-byte CBOR unsigned integers.

A seal is a CBOR map:

| Key | Value                                                                 |
| --- | --------------------------------------------------------------------- |
| 1   | Algorithm integer `1` (Ed25519, RFC 8032)                             |
| 2   | Key id, the 32-byte public key                                        |
| 3   | Array of covered certificate keys. A commit seal MUST include 2 and 3 |
| 4   | Signature, 64 bytes                                                   |

The signed message is the Ed25519 seal domain separator concatenated with the deterministic CBOR encoding of the map of covered keys and their values. The seal MUST NOT cover key 4. The verifier's public key MUST equal the seal key id.

The conformance trust input is 64 lowercase hexadecimal characters. A verifier MAY also accept an Ed25519 `did:key`. The vectors use hexadecimal.

A static `MERGESEAL_KEY` never leaves the runner. The agent does not receive it. This mode does not use OIDC.

## 8. Keyless OIDC bundle

Keyless mode has no `Agent-Certificate-Portable` trailer. The bundle is a JSON object supplied with the commit. The schema is `schemas/keyless-bundle.schema.json`.

Producers MUST emit only the schema's fields. Verifiers MUST ignore unknown fields. `verificationMaterial.certificateIdentity` and `verificationMaterial.certificateOidcIssuer` are hints. A verifier MUST read the identity from the leaf subject alternative name and the issuer from the certificate extension. It MUST NOT treat the hint strings as proof.

The DSSE signature is Ed25519 over the pre-authentication encoding:

```text
DSSEv1 <decimal length of payload type> SP <payload type> SP <decimal length of payload> SP <payload>
```

Lengths are ASCII decimal byte counts with no leading zeros. The payload type is `application/vnd.dev.mergeseal.keyless.v1`. `payload` and `sig` are standard Base64 with padding (RFC 4648 section 4). A non-empty `keyid` MUST equal the lowercase hex encoding of the leaf public key. An empty `keyid` is a hint the verifier skips.

There is exactly one signature.

### 8.1 Certificate profile

Certificates are X.509 (RFC 5280) with an Ed25519 subject public key (OID `1.3.101.112`). The signature over each certificate is Ed25519 over the exact `tbsCertificate` encoding. The signature bit string has zero unused bits and 64 content bytes.

The chain is ordered leaf first. Each certificate's issuer name MUST be the byte-identical distinguished name of the next certificate's subject, and the signature MUST verify under that certificate's public key. The last certificate MUST be signed by the configured trust anchor. A chain of one certificate is the leaf alone. That leaf MUST verify under the trust anchor and MUST NOT be required to sign itself. When the last certificate is the trust anchor, the anchor MUST be self-signed. A certificate with `cA` true is not a leaf. Conformance vectors embed a public test anchor. That anchor is not the production Sigstore Fulcio root. The algorithm is the same when a deployment configures the production root.

Every issuer, including the trust anchor when it is checked as an issuer, MUST have:

- `basicConstraints` (OID `2.5.29.19`) with `cA` true,
- `keyUsage` (OID `2.5.29.15`) present, with the `keyCertSign` bit (bit 5) set,
- `pathLenConstraint`, when present, greater than or equal to the number of certificates strictly between that certificate and the leaf.

A duplicate `basicConstraints` or `keyUsage` extension is invalid. A `pathLenConstraint` on a certificate that is not a CA is invalid.

The leaf MUST NOT have `cA` true. A leaf that is not a CA MUST NOT be treated as able to sign another certificate in the chain. The leaf MUST have the `digitalSignature` bit (bit 0) and the `extendedKeyUsage` (OID `2.5.29.37`) code-signing OID `1.3.6.1.5.5.7.3.3`.

The leaf identity is a URI general name (context tag 6) or an rfc822 name (context tag 2) in the subject alternative name (OID `2.5.29.17`). This profile's GitHub Actions identity is the URI `https://github.com/` plus the workflow ref `job_workflow_ref`. The conformance check is an exact match against the configured identity. A verifier SHOULD also offer a full-string regular expression as an alternative policy. The vectors use the exact match.

The OIDC issuer is extension OID `1.3.6.1.4.1.57264.1.8`, a DER UTF8String. OID `1.3.6.1.4.1.57264.1.1` MAY appear. If both appear they MUST be equal, and the verifier uses the `1.8` value. This profile permits one issuer: `https://token.actions.githubusercontent.com`. Any other value is a disallowed issuer.

Extension OID `1.3.6.1.4.1.57264.1.24` MAY carry the token subject. Verifiers MUST NOT use it as the identity.

Validity is `notBefore <= now < notAfter`, with times from the certificate (`UTCTime` or `GeneralizedTime`, tag `Z`). A leaf outside that window is expired. An issuer outside that window is an invalid certificate. `now` is a Unix millisecond timestamp supplied by the verifier.

Signing asks GitHub Actions for an OIDC token and a Fulcio-style issuer for a short-lived certificate. Verification of a bundle that is already in hand does not repeat that request.

## 9. Verification algorithm

Inputs are `nowMs`, the commit message, the diff, an optional bundle, and a trust policy. `nowMs` MUST be an integer in the safe range `0` through `2^53-1`. Otherwise the result is `malformed`.

Select the mode:

1. A malformed portable trailer produces `malformed` in mode `ed25519`.
2. A portable trailer together with a bundle produces `malformed` in mode `none`.
3. Neither a trailer nor a bundle produces `human_only` in mode `none`. This is an unsigned human commit. `accepted` is false. It is not a bad seal.
4. A trailer and no bundle is Ed25519 mode. The trust policy MUST be `ed25519`. Otherwise `malformed`.
5. A bundle and no trailer is keyless mode. The trust policy MUST be `keyless`. Otherwise `malformed`.

Ed25519 checks, in order. The first match is the result:

1. `malformed` when the token does not decode to one canonical certificate inside the 192-byte budget, with version 2, one seal, no claim map, no undo, well-formed times, and a seal that covers keys 2 and 3.
2. `bad_signature` when the public key is not 32 bytes of lowercase hex, the key id differs, or the Ed25519 signature does not verify.
3. `expired` when `nowMs >= expires_at_ms`.
4. `stale` when `nowMs >= fresh_until_ms`.
5. `tampered` when the certificate subject is not the commit subject of this diff.
6. `verified`.

A time before `issued_at_ms` does not by itself reject the seal. The fresh window is `nowMs < fresh_until_ms` and `nowMs < expires_at_ms`.

Keyless checks, in order:

1. The bundle shape, the certificate chain, the leaf key usage, the code-signing extended key usage, the issuer constraints, and the trust anchor. Failure is `invalid_certificate`, except a leaf outside its validity window, which is `expired`.
2. `identity` when no subject alternative name equals the configured identity.
3. `issuer` when the issuer extension is not the configured issuer.
4. `bad_signature` when the DSSE signature does not verify or a non-empty `keyid` does not match the leaf public key.
5. `tampered` when the DSSE payload bytes are not the canonical payload of this diff.
6. `verified`.

`accepted` MUST be true only for `verified`. The result schema is `schemas/verification-result.schema.json`.

## 10. Tamper detection

A change to the diff changes `diffFingerprint`, the sorted `paths`, or `testFiles`. Those three values are inside the signed payload.

- In Ed25519 mode the signature still verifies over the old subject, and the recomputed subject does not match. The code is `tampered`, not `bad_signature`.
- In keyless mode the DSSE signature still verifies over the old payload, and the recomputed payload does not match. The code is `tampered`.

A bad signature is reported before tamper detection. A structurally broken token is `malformed` before either check. The verifier MUST NOT report that a diff matches when no certificate was compared.

## 11. Human-only commits

A commit with no portable trailer and no keyless bundle is a human commit for this profile. The result is `human_only`, mode `none`, `accepted` false. A relying party that allows unsigned human commits reads that code. It MUST NOT treat the commit as an agent seal. Other trailers do not change this result.

## 12. in-toto ITE-9

ITE-9 is the in-toto process for registering a predicate type. The predicate defined for a verified Ed25519 receipt is:

| Field          | Value                                                                                                           |
| -------------- | --------------------------------------------------------------------------------------------------------------- |
| Statement type | `https://in-toto.io/Statement/v1`                                                                               |
| Predicate type | `https://mergeseal.dev/receipt/v1`                                                                              |
| Subject        | One artifact. `digest.sha256` is the lowercase hex of the compact certificate subject                           |
| Predicate      | `tier`, `testCount`, `secretsClean`, `humanCosigned`, `issuerId`, `keyId`, `timestamp`, `compactBytes`, `token` |

`timestamp` is `issued_at_ms` as RFC 3339, `YYYY-MM-DDTHH:mm:ss.sssZ`. `token` is the `ac1.` token. `compactBytes` is at most 192. The statement does not replace verification of the token. A consumer MUST verify the token with the public key it trusts.

The predicate field rules and the opt-in DSSE wrapper are specified in `docs/intoto-predicate-v1.md`. That document follows ITE-9. Registering the predicate is a pull request to `in-toto/attestation`, opened by a maintainer when the project asks. This specification does not open that pull request.

Keyless mode is already a DSSE envelope over the canonical payload. It is not a second predicate version. A producer MAY archive a verified Ed25519 seal as the statement above. A producer MUST NOT claim the statement proves a keyless bundle that was not verified with section 9.

## 13. SLSA

This certificate is not a SLSA provenance attestation. A SLSA verifier MUST NOT accept it in place of `https://slsa.dev/provenance/v1`.

| SLSA provenance v1                     | This profile                                           |
| -------------------------------------- | ------------------------------------------------------ |
| `runDetails.builder.id`                | Ed25519 key id, or the keyless certificate URI         |
| `buildDefinition.buildType`            | `ed25519` or `keyless`                                 |
| `buildDefinition.externalParameters`   | Not carried. The diff stays on the commit              |
| `buildDefinition.resolvedDependencies` | Not carried                                            |
| `runDetails.metadata.startedOn`        | Not a build start. `issued_at_ms` is the seal time     |
| `runDetails.metadata.finishedOn`       | Not a build finish. `expires_at_ms` is the seal expiry |
| invocation id                          | None                                                   |

A deployment MAY require both a SLSA provenance attestation and a portable commit certificate. They answer different questions. SLSA describes a build. This profile says a runner signed this diff's fingerprint and, for the keyless mode, that GitHub Actions OIDC issued the signing certificate.

## 14. Conformance

A verifier conforms when, for every vector in `conformance/vectors/manifest.json`, its result matches `accepted`, `code`, and `mode`. The vectors are deterministic. They contain public keys and a public test certificate authority. They do not contain production roots and they do not require a network.

The cases are:

| Vector                     | Result                                                                             |
| -------------------------- | ---------------------------------------------------------------------------------- |
| `valid-ed25519`            | `verified`, mode `ed25519`                                                         |
| `valid-keyless`            | `verified`, mode `keyless`                                                         |
| `valid-keyless-leaf`       | `verified`, mode `keyless`. The chain is the leaf and the trust anchor is external |
| `tampered-diff`            | `tampered`. The seal is intact and the diff is a different test file               |
| `bad-signature`            | `bad_signature`                                                                    |
| `malformed-trailer`        | `malformed`. The trailer is not base64url                                          |
| `disallowed-issuer`        | `issuer`. The certificate issuer is not GitHub Actions                             |
| `missing-x509-constraints` | `invalid_certificate`. A non-CA certificate signs the leaf                         |
| `human-only`               | `human_only`. No trailer and no bundle                                             |

How to run the suite is `conformance/README.md`.

## 15. Privacy

The signed payload is a fingerprint, a path list, a test-file bit, and a version. The trailer is at most 192 decoded bytes in Ed25519 mode. Verification does not upload source, prompts, diffs, or claim values. The diff is an input because the verifier is on the machine that already has the commit.

## 16. References

- RFC 2119 and RFC 8174, requirement words
- RFC 4648, Base64 and base64url
- RFC 5280, X.509
- RFC 8032, Ed25519
- RFC 8259, JSON
- RFC 8949, CBOR
- DSSE protocol, `DSSEv1` pre-authentication encoding
- in-toto Attestation Framework, Statement v1
- in-toto ITE-9, predicate type registration
- SLSA provenance v1
- Sigstore Fulcio certificate extensions under OID `1.3.6.1.4.1.57264`

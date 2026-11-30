# Predicate type: MergeSeal receipt

Type URI: `https://mergeseal.dev/receipt/v1`

Version: v1

Predicate Name: `mergeseal_receipt`

This document follows [ITE-9](https://github.com/in-toto/ITE/blob/master/ITE/9/README.adoc). It is the MergeSeal specification for predicate type `https://mergeseal.dev/receipt/v1`. It is not an upstream filing. The short name `mergeseal_receipt` is an unauthenticated hint. The protobuf definition in this repository is [spec/intoto/mergeseal_receipt_v1.proto](../spec/intoto/mergeseal_receipt_v1.proto).

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

## Purpose

An agent change can carry a MergeSeal receipt: one Ed25519 seal over a canonical certificate, at most 192 bytes, checked on the machine that already has the commit. in-toto consumers need that same fact as a Statement. This predicate is that fact, and nothing else. It records which checks the seal already covered. It does not re-check the seal, and it does not fetch a transparency log.

## Use Cases

A reviewer has a commit with an `Agent-Certificate-Portable` trailer. A local verifier has already accepted the compact seal. The project wants to archive that result next to other in-toto attestations, or to hand it to a policy engine that already speaks Statement v1.

Existing predicates do not carry this record. A SLSA provenance predicate describes a build. A test-result predicate describes a test suite's output. A link predicate describes a step's materials and products. None of them say that a compact MergeSeal seal verified, which tier it carried, whether a secret scan was clean, or whether a human co-signed, without putting the source or the diff into the attestation.

The export command verifies the compact seal first. Only then does it print this statement. A statement that has not been through that check is not a MergeSeal receipt, even if the JSON parses.

## Prerequisites

- [in-toto Attestation Framework](https://github.com/in-toto/attestation/tree/main/spec/v1), Statement v1 (`https://in-toto.io/Statement/v1`).
- A MergeSeal compact certificate, `ac1.`, core plus one Ed25519 seal, at most 192 canonical bytes. The normative layout is [spec/portable.md](../spec/portable.md) and [spec/native.md](../spec/native.md).
- DSSE is not required. Producers that want an envelope use [DSSE 1.0.2](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md) as described below. That wrapper is opt-in.

## Model

The functionary is the runner that holds the signing key. The agent does not. The step is "checks completed on this subject." The subject is one artifact, named by the producer, whose `digest.sha256` is the certificate subject.

The predicate is evidence about that step: tier, test count, secret-scan bit, human co-signature bit, issuer, key id, issuance time, the compact size, and the compact token. A consumer that wants to trust the statement still verifies the token with the public key. The statement does not itself prove the seal.

The compact trailer stays on the commit. This predicate does not change `Agent-Certificate` or `Agent-Certificate-Portable`, and it does not change the 192-byte budget.

## Schema

```jsonc
{
	"_type": "https://in-toto.io/Statement/v1",
	"subject": [
		{
			"name": "<artifact name>",
			"digest": { "sha256": "<64 lowercase hex chars>" }
		}
	],
	"predicateType": "https://mergeseal.dev/receipt/v1",
	"predicate": {
		"tier": 1,
		"testCount": 3,
		"secretsClean": true,
		"humanCosigned": false,
		"issuerId": "org",
		"keyId": "ed-1",
		"timestamp": "2023-11-14T22:13:20.000Z",
		"compactBytes": 128,
		"token": "ac1...."
	}
}
```

### Parsing Rules

This predicate opts in to the [attestation parsing rules](https://github.com/in-toto/attestation/blob/main/spec/v1/README.md#parsing-rules), including the monotonic rule. Consumers ignore unrecognized fields. Producers do not hide a required meaning in an unrecognized field.

Differences from the general rules, all of which are stricter:

- The statement has exactly one subject. `subject[0].digest.sha256` is required and is 64 lowercase hexadecimal characters. `subject[0].name` is a non-empty string.
- Every predicate field below is required. A missing field, or a field of the wrong JSON type, is rejected.
- `timestamp` is the issuance time of the compact seal (`issuedAtMs`), written as RFC 3339 with timezone `Z` and millisecond precision: `YYYY-MM-DDTHH:mm:ss.sssZ`. A decimal millisecond string is not a v1 predicate timestamp. A form without milliseconds, or with a numeric offset, is rejected. The instant is from `1970-01-01T00:00:00.000Z` through `9999-12-31T23:59:59.999Z`, and it must be a real civil date. `2023-02-31T00:00:00.000Z` is rejected.
- `tier` is an integer from 0 to 7.
- `testCount` is an integer from 0 to 2^53−1.
- `compactBytes` is an integer from 1 to 192.
- `secretsClean` and `humanCosigned` are JSON booleans.
- `issuerId` and `keyId` are non-empty strings.
- `token` is a non-empty string that starts with `ac1.`.
- Producers must not put source, prompts, diffs, or claim values in any field. Those bytes belong on the machine that ran the check, not in the attestation.

`timestamp` is specifically the compact seal's issuance time. It is not a build start, a scan time, or a policy expiry. Those other times stay inside the compact certificate and are not copied here.

### Fields

| Field           | Type             | Required | Meaning                                                                                                 |
| --------------- | ---------------- | -------- | ------------------------------------------------------------------------------------------------------- |
| `tier`          | integer 0–7      | yes      | Runner tier recorded on the seal. 1 is a developer machine. 2 is an isolated CI runner.                 |
| `testCount`     | integer 0–2^53−1 | yes      | How many tests the runner recorded.                                                                     |
| `secretsClean`  | boolean          | yes      | True when the secret-pattern scan recorded a clean bit.                                                 |
| `humanCosigned` | boolean          | yes      | True when a human co-signature covered the record.                                                      |
| `issuerId`      | string           | yes      | Issuer identifier the producer associates with the key.                                                 |
| `keyId`         | string           | yes      | Key identifier. The export command uses the hex public key when no other id is set.                     |
| `timestamp`     | RFC 3339 string  | yes      | Issuance time of the compact seal. See the parsing rules.                                               |
| `compactBytes`  | integer 1–192    | yes      | Canonical byte length of the compact certificate.                                                       |
| `token`         | string           | yes      | The compact `ac1.` token. A consumer re-verifies this token. The statement does not replace that check. |

The subject name is the artifact name the producer was given. For `mergeseal export --format in-toto`, that is `--name`. The subject digest is the certificate subject, hex-encoded SHA-256.

## Example

This example matches `toInTotoStatement` for a verified receipt whose issuance time is `1700000000000` milliseconds. The token is illustrative. A production statement carries a real `ac1.` token of at most 192 decoded bytes.

```json
{
	"_type": "https://in-toto.io/Statement/v1",
	"subject": [
		{
			"name": "pkg",
			"digest": {
				"sha256": "1111111111111111111111111111111111111111111111111111111111111111"
			}
		}
	],
	"predicateType": "https://mergeseal.dev/receipt/v1",
	"predicate": {
		"tier": 1,
		"testCount": 3,
		"secretsClean": true,
		"humanCosigned": false,
		"issuerId": "org",
		"keyId": "ed-1",
		"timestamp": "2023-11-14T22:13:20.000Z",
		"compactBytes": 128,
		"token": "ac1.abc"
	}
}
```

## DSSE envelope

DSSE is opt-in. `mergeseal export --format in-toto` prints the statement and does not wrap it. `--format dsse` is usage.

`signDsseEnvelope` wraps the statement. `verifyDsseEnvelope` checks one signature and then parses the same payload bytes. The payload type is `application/vnd.in-toto+json`. The signature is over the [DSSE PAE](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md):

```text
DSSEv1 <len(payloadType)> <payloadType> <len(payload)> <payload>
```

The `keyid` field is a hint. Verifiers must not treat it as proof of which key signed. The envelope uses standard Base64 on output and accepts standard or URL-safe Base64 on input. The library does not call Fulcio or Rekor.

The short name may appear in an unauthenticated media type such as `application/vnd.in-toto.mergeseal_receipt+dsse`. That hint is not the payload type.

## Verification

1. Parse the statement under the rules above.
2. Verify `predicate.token` as a MergeSeal compact certificate, with the public key the consumer trusts, at the time the consumer chooses. A parsed statement with a bad seal is not accepted.
3. If a DSSE envelope is present, verify the signature over the PAE before parsing the payload, and parse the verified bytes. Do not re-read the payload from the envelope after that.
4. Ignore unrecognized predicate fields. Reject a missing required field.

## Changelog and Migrations

v1 is the first published version of `https://mergeseal.dev/receipt/v1`.

An earlier draft of the exporter printed the issuance time as a decimal millisecond string. v1 prints RFC 3339, `YYYY-MM-DDTHH:mm:ss.sssZ`. Consumers of v1 reject the decimal form. The predicate type URI did not change, because that draft was not a published predicate. The compact trailer bytes did not change.

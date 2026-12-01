# UCAN, Biscuit, and Macaroons

UCAN, Biscuit, and Macaroons say what is allowed. The coding-gate bundle says which checks passed on this diff. The compact seal does not. `caps_bits` has no assigned meaning, existing seals carry 0 or 1, and the field is reserved until v1.0. MergeSeal does not replace those tokens. The compact seal stays at most 192 bytes. Nothing here opens a network connection.

## did:key trust root

A trust root can pin an Ed25519 public key as 64 hex characters or as `did:key:z6Mk...`. The did:key form is multibase `z` (base58btc) of multicodec `0xed 0x01` plus the 32-byte key. The identifier is 56 characters, starts with `did:key:z6Mk`, and uses only the base58btc alphabet. The same accept and reject rules apply in TypeScript, Rust, and `mergeseal-wasm`.

```json
{
	"version": 1,
	"keys": [
		{
			"issuerId": "org",
			"keyId": "ed-1",
			"publicKey": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
			"status": "active"
		}
	]
}
```

That identifier is the same key as hex `2e6fcce36701dc791488e0d0b1745cc1e33a4c1c9fcc41c63bd343dbbe0970e6`. `formatDidKey` turns 32 public-key bytes into this form. Verifiers also accept it on `--public-key` and on a `mergeseal-portable` status line.

## Biscuit facts

`toBiscuitFacts` (TypeScript) and `to_biscuit_facts` (Rust) accept only a result that has already verified. They emit escaped Datalog facts:

```
mergeseal_verified(true);
mergeseal_tests_passed(true);
mergeseal_secrets_clean(true);
mergeseal_human_cosigned(true);
mergeseal_issuer("org", "ed-1");
```

`mergeseal_issuer` is the issuer id and the key id. Quotes, backslashes, and newlines inside those ids are escaped.

A Biscuit authorizer can require the checks:

```
check if mergeseal_verified(true);
check if mergeseal_tests_passed(true);
check if mergeseal_secrets_clean(true);
```

`npx mergeseal gate --biscuit-facts` prints those facts when the gate verified a certificate. With `--json`, the one object includes `biscuitFacts`. A failed check does not include the field.

Macaroons are the same kind of comparison: they carry what is allowed. MergeSeal does not emit or verify a Macaroon.

## Ecosystem

MergeSeal is the small offline receipt: one compact seal, at most 192 bytes, checked on the machine that already has the commit. in-toto and Sigstore are the larger archive. `mergeseal export --format in-toto` verifies that seal first, then prints an [in-toto Statement v1](https://in-toto.io/Statement/v1) whose predicate type is `https://mergeseal.dev/receipt/v1`. The statement carries the tier, test count, secrets check, human co-sign, issuer and key id, the seal's issuance time as RFC 3339, compact byte length, and the compact token. It does not call Fulcio or Rekor, and it does not wrap the statement in DSSE. `signDsseEnvelope` is an opt-in wrapper around that statement. The predicate spec is [intoto-predicate-v1.md](intoto-predicate-v1.md).

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

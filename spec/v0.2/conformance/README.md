# Conformance suite

This directory is the third-party test suite for [the portable commit certificate](../SPEC.md). An implementation in any language conforms when every vector below produces the same `accepted`, `code`, and `mode`.

The vectors are self-contained. Public test keys and a public test certificate authority are inside the JSON. There is no production Fulcio root and there is no network call. The signing seeds used to generate the vectors are public test fixtures in `scripts/generate-conformance.mjs`. They are not production keys, and the vectors do not contain them.

## Layout

- `vectors/manifest.json` lists the vector ids, in suite order.
- `vectors/<id>.json` is one case.
- `input` is what the verifier receives: `nowMs`, `message`, `diff`, optional `bundle`, and `trust`.
- `expect` is the required result.
- `notes` is informative. A verifier MUST ignore it.

`trust.mode` is `ed25519`, `keyless`, or `none`.

- Ed25519 trust carries `publicKey`, 64 lowercase hex characters.
- Keyless trust carries `fulcioRootPem`, `certificateIdentity`, and `certificateOidcIssuer`.
- The keyless bundle is `input.bundle`. It is absent for the other modes.

## Run a third-party verifier

For each id in `vectors/manifest.json`:

1. Read `vectors/<id>.json`.
2. Pass `input` to the verification algorithm in `SPEC.md`.
3. Compare `accepted`, `code`, and `mode` with `expect`.

A mismatch is a conformance failure. Do not fetch a trust anchor and do not replace the test root with a production root.

## Reference implementations

From the repository root, after the vectors are present:

```sh
npm test
cargo test --workspace
```

`npm test` runs the TypeScript verifier in `test/conformance.test.ts`. `cargo test --workspace` runs the Rust verifier in `crates/mergeseal/tests/conformance.rs`. Both read this directory. Both must accept every pass vector and reject every fail vector.

Regenerate the vectors from the TypeScript issuer with:

```sh
npx tsc -p tsconfig.json
node scripts/generate-conformance.mjs
```

The generator checks each vector with `verifyCommit` before it writes `expect`.

## Cases

| Id                         | What it locks                                                                   |
| -------------------------- | ------------------------------------------------------------------------------- |
| `valid-ed25519`            | A fresh static-key seal whose subject is this diff                              |
| `valid-keyless`            | A GitHub Actions OIDC bundle over the same payload shape                        |
| `valid-keyless-leaf`       | The same seal with only the leaf in the chain, checked against an external root |
| `tampered-diff`            | The same Ed25519 seal, with the diff replaced by a test file                    |
| `bad-signature`            | One flipped signature byte                                                      |
| `malformed-trailer`        | `ac1.` followed by characters that are not base64url                            |
| `disallowed-issuer`        | A certificate whose OIDC issuer is not GitHub Actions                           |
| `missing-x509-constraints` | A leaf signed by a certificate that is not a CA                                 |
| `human-only`               | A commit message with no portable trailer and no bundle                         |

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

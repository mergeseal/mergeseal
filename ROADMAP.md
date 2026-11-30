# Roadmap

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

## v0.1.0, shipped

Released 2026-11-29 under Apache-2.0.

- Offline Ed25519 certificates. The core plus one seal is at most 192 bytes.
- The coding gate, the `Agent-Certificate-Portable` trailer, the Rust verifier, and `mergeseal-wasm`.
- Verification does not upload source, prompts, diffs, or claim values.

## AAIF Sandbox and in-toto interop

The next step is a Sandbox thesis for the Agentic AI Foundation and an in-toto predicate for the receipt.

- Governance in this repository is the Sandbox baseline: open maintainership, the Contributor Covenant, and the Developer Certificate of Origin.
- The predicate type is `https://mergeseal.dev/receipt/v1`. The issuance time is RFC 3339. A DSSE envelope is opt-in. See [docs/intoto-predicate-v1.md](docs/intoto-predicate-v1.md).
- The 192-byte offline trailer stays the local check. The statement is the archive form of a seal that has already verified.
- The thesis is [docs/aaif-sandbox-thesis.md](docs/aaif-sandbox-thesis.md). This repository does not file that thesis with the AAIF, and it does not open an in-toto pull request. A maintainer does that as a separate step.

## OSS agent integrations

After the predicate is stable, deepen integrations with open agent hosts and CI.

- Cursor, Claude Code, Codex, and Windsurf already have local shims. Those shims emit one compact certificate and do not open a socket.
- The root GitHub Action and `integrations/bitbucket/` run that check on the forge runner. Keyless OIDC signing is opt-in on seal. Verification of the seal does not call a registry.
- The work after that is other open-source agents that can carry the same trailer.
- An integration that needs an account, or a network call, to verify a seal is out of scope.

## v1.0

v1.0 freezes the compact trailer and predicate `https://mergeseal.dev/receipt/v1`, after the Sandbox path and the open-source agent integrations have used both.

- Domain-separation tags, the `ac1.` encoding, and the trailer keys stay as they are.
- A break of those bytes is a new major version.

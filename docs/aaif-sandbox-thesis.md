# MergeSeal and the AAIF Sandbox

A thesis for the Agentic AI Foundation Sandbox, and for the Identity & Trust Working Group. This document is the argument. It is not a filing. MergeSeal has not submitted it to the AAIF or to in-toto.

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

## The gap

Agents change code, then say the checks passed. The person who merges that change often cannot see which checks ran, on which bytes, or whether a human co-signed. Identity systems answer a different question: who the agent is, who it acts for, and what it is allowed to do. They do not, by themselves, bind a test run to a diff.

MergeSeal is that binding. A runner that holds the signing key issues one Ed25519 certificate. The agent never sees the key. The core plus one seal is at most 192 bytes. A verifier with the public key accepts or rejects it on the machine that already has the commit. The check does not upload source, prompts, diffs, or claim values. v0.1.0 shipped on 29 November 2026 under Apache-2.0. The project contact is MergeSeal <team@mergeseal.dev>.

## What the Sandbox asks for

The AAIF [described the Sandbox phase](https://aaif.io/blog/aaif-sandbox-phase) on 1 September 2026. Entry is a working implementation plus either early external interest or a credible thesis, and a named, active maintainer. In return the project gets standard foundation infrastructure. It does not get funding, marketing, or a promise of graduation. A six-month checkpoint and a twelve-month window lead either to a Growth application or to an archival discussion.

MergeSeal meets that bar as a thesis, not as a claim of membership. The implementation is public at [github.com/mergeseal/mergeseal](https://github.com/mergeseal/mergeseal) and [mergeseal.dev](https://mergeseal.dev). The maintainer of record is MergeSeal, at team@mergeseal.dev, listed in `MAINTAINERS.md`. Governance, the Contributor Covenant, and the Developer Certificate of Origin are in the repository. None of that is an application. A maintainer would still have to file one.

## Fit with Identity & Trust

The [Identity & Trust Working Group](https://aaif.io/working-groups/identity-trust) is open. Its [charter](https://github.com/aaif/wg-identity-and-trust/blob/main/charter.md), approved on 12 May 2026 and updated on 9 October 2026, covers how an agent is identified, how it authenticates, how it shows where it came from, how delegation and consent are represented, and how a relying party decides whether to trust an action. The charter is explicit about what the group does not do: it does not ratify formal standards, and it does not define a full security architecture for agent execution.

MergeSeal sits on the provenance edge of that charter, and stops there.

- **What produced this change.** The seal names a tier (a developer machine or an isolated runner), an issuer, and a key id. The subject digest is the certificate subject. A relying party can see which runner class signed the checks without learning the source.
- **What a human approved.** `humanCosigned` is one bit. It says a human signature covered the record. It does not say the review was careful. The threat model in `SECURITY.md` already says so.
- **Whether to trust the action.** Trust evaluation, in the charter's sense, needs evidence. The evidence here is narrow: the signature matches a key the verifier already has, the certificate is inside its fresh window, and the recorded diff fingerprint matches the commit when the coding gate is the check. That is a local decision. It is not a cross-organization identity.

MergeSeal does not identify the agent, does not delegate authority, and does not express consent beyond that one co-signature bit. UCAN, Biscuit, and Macaroons remain the layer that says what is allowed. The project documents that split so the working group does not have to treat a receipt as a credential.

## in-toto, without giving up the trailer

The local artifact stays a git trailer. `Agent-Certificate-Portable` carries the compact token. Those bytes are frozen: the reference core-plus-seal encoding in this repository is unchanged by the predicate work, and the budget remains 192 bytes.

The archive form is an in-toto Statement v1. The predicate type is `https://mergeseal.dev/receipt/v1`, specified under ITE-9 in `docs/intoto-predicate-v1.md`. The issuance time is RFC 3339, the form the attestation framework asks for, and it means the seal's `issuedAtMs`. A DSSE envelope is opt-in library code. The export command still prints the bare statement after it has verified the seal. It does not call Fulcio or Rekor.

That split is the interop proposal. in-toto consumers can store the statement next to other attestations. Git, CI, and agent hosts keep the 192-byte trailer and verify it offline. Neither side has to absorb the other's wire format.

The predicate is not filed upstream. ITE-9's vetting process is a pull request to `in-toto/attestation`, opened by a maintainer when the project chooses to ask. This thesis does not open that pull request.

## What Sandbox would be for

Sandbox would give the work a neutral home while the predicate and the host integrations are still early. The roadmap after v0.1.0 is: this Sandbox thesis and the in-toto predicate, then broader open-source agent and CI integrations, then a v1.0 that freezes the trailer and the predicate URI. Cursor, Claude Code, Codex, and Windsurf already have local shims. Those shims are not a network service.

Graduation to Growth, under the AAIF's own rule, needs production use by two unaffiliated organisations, commits from two or more organisations over six months, and a written growth plan. MergeSeal does not claim any of that today. Sandbox is the phase that matches the evidence.

## What this asks of the working group

If the project is accepted to the Sandbox, the useful relationship with Identity & Trust is review of the boundary: receipt versus identity, the human co-sign bit versus a consent protocol, and the in-toto statement versus the offline trailer. The working group would not be asked to adopt MergeSeal as a standard. The charter already says the group does not ratify standards.

The maintainers will keep the seal offline, the trailer bytes stable, and the predicate's claims no wider than the checks the runner actually recorded.

# Security

MergeSeal checks a signature locally. It does not send the repository, the prompt, the diff, or a claim value anywhere to do that check.

## Threat model

The compact certificate is canonical CBOR plus one Ed25519 seal, at most 192 bytes. The seal covers the subject and the core. A verifier with the public key can accept or reject that seal with no network.

These stay on the machine:

- source
- prompts
- diffs
- claim values

The coding gate stores a digest of the diff and one bit for a secret-pattern scan. It does not store the line. The status registry refuses a payload that contains code, a prompt, a diff, or a claim value. `mergeseal registry serve` binds `127.0.0.1` and does not open an outbound socket.

What a valid seal means:

- the signature matches a key the verifier was given, or a key in the local trust root
- the certificate is inside its fresh window at the time you pass
- the recorded diff fingerprint matches the commit under review, when the coding gate is the check

What a valid seal does not mean:

- the private key was safe from whoever can read it on that machine
- a human co-signature was a careful review
- a test command that exited 0 tested the right thing
- an opted-in registry you cannot reach has the latest undo, unless you pass `--fail-closed`

Domain-separation tags and the git trailer keys are part of the signed bytes. Changing them breaks verification of existing seals.

## Reporting

Report a vulnerability through [GitHub private advisories](https://github.com/mergeseal/mergeseal/security/advisories). Do not open a public issue for a vulnerability, and do not include source, prompts, diffs, or claim values in the report.

MergeSeal Contributors
https://mergeseal.dev
https://github.com/mergeseal/mergeseal

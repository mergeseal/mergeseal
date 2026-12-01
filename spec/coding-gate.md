# Coding gate

This document describes the offline coding policy, hook, and merge gate. It does not change [v1.1](v1.1.md). Certificate bodies, golden vectors, and the `ac1.` transport stay as specified there.

## Policy

An `acp.` token is unpadded base64url of a canonical CBOR envelope `{0: 1, 1: body, 2: signature}`. The issuer key signs `agent-cert:v1.1:coding-policy\0 || body`.

Policy body keys `0` through `10` are required:

| Key | Field                                      |
| --- | ------------------------------------------ |
| 0   | version `1`                                |
| 1   | `policy_id` token                          |
| 2   | allowed path globs, sorted unique, 1 to 64 |
| 3   | max files                                  |
| 4   | max lines added plus deleted               |
| 5   | test command that must exit 0              |
| 6   | protected path globs, sorted unique        |
| 7   | freshness window in milliseconds           |
| 8   | `issuer_id`                                |
| 9   | `issuer_key_id`                            |
| 10  | human Ed25519 keys, 32 bytes each, sorted  |

`*` matches inside one path segment. `**` matches across segments. A protected glob requires one of the human keys. Keys `11` and `12` are optional. They name the lint command and the type-check command. When they are absent, those commands come from `package.json`. Key `13` is optional. When it is `1`, the merge gate re-runs the test command instead of trusting the recorded exit code. Key `14` is optional. It is the sorted list of package path globs. Each glob is one package receipt. Key `15` is optional. It is a sorted list of extra test-path globs. Those globs are added to the fixed test-file list. When the key is absent, only the fixed list applies, and an older receipt still matches.

## Bundle

An `acg.` token binds that policy to one diff. It is canonical CBOR:

| Key | Field                                                                                                                                                                                                                                                                                 |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0   | version `1`                                                                                                                                                                                                                                                                           |
| 1   | policy envelope                                                                                                                                                                                                                                                                       |
| 2   | record envelope                                                                                                                                                                                                                                                                       |
| 3   | human co-signature envelope, omitted when absent                                                                                                                                                                                                                                      |
| 4   | raw bytes of the v1.1 `ac1.` transport                                                                                                                                                                                                                                                |
| 5   | claim proofs for `coding.agent`, `coding.command`, `coding.deps`, `coding.diff`, `coding.evidence`, `coding.fingerprint`, `coding.package`, `coding.policy`, `coding.secret`, `coding.signer`, `coding.suite`, `coding.tested`, `coding.testfiles`, `coding.tests`, and `coding.tree` |

The record is signed by the leaf agent key over `agent-cert:v1.1:coding-record\0 || body`. It stores the policy digest, cert id, SHA-256 of the git diff, SHA-256 of the tree id, the test command, the test time, exit code, the sorted paths, and the line counts. Key `13` is one test-count integer, `0` through `2^32-1`. Key `14` is one dependency bit, `0` or `1`. Key `15` is the canonical tree/patch fingerprint. Key `16` is the check bitfield. Key `17` is the check-evidence digest. Key `18` is the secret bit, `0` or `1`. Key `19` is the self-declared agent bit, `0` or `1`. Key `20` is the human signer id, or an empty text when no human stamped. Key `21` is the test-file bit, `0` or `1`. Key `22` is the package path pattern, or an empty text when the policy has no packages. The v1.1 certificate's claims root commits to those same values.

The fingerprint is SHA-256 of the sorted changed paths and the per-file patch hashes. Each file hash drops `index` lines and zeroes hunk offsets. It does not include the commit SHA. The same added and removed lines still verify after a squash or rebase. A different patch does not.

The check bitfield is tests `1`, lint `2`, type-check `4`, and a package-script test that differs from the policy command `8`. The evidence digest is SHA-256 of those command strings and the bitfield. The hook sets a bit only after that command exits 0. The gate rejects a receipt that does not cover the commands configured by the policy or by `package.json` scripts `test`, `lint`, `typecheck`, or `type-check`.

The secret bit is `1` when an added diff line matches a common key pattern (cloud access keys, private-key blocks, GitHub, Stripe, Slack, and Google API keys). The scan skips only a diff header that begins with `+++ `, so an added line whose text begins with `++` is still scanned. The matching line is not stored. Removed lines are not scanned. The scan does not leave the machine.

The agent bit is self-declared. Nothing inspects the diff for model output. When the bit is `1`, the human signer field is required and the human co-signature must use that same id. Prompts are not uploaded.

The test command's last non-empty line is that integer. An empty line means count `0`. The test-file bit is `1` when a changed path is a test file, even if the test count does not change. A path is a test file when a directory segment is `test`, `tests`, `__tests__`, `spec`, or `specs`, or when the file name contains `.test.` or `.spec.` or `_test.`, starts with `test_` or `spec_`, or ends with `_test`, `.test`, or `.spec`. The bit requires a human co-signature. A recorded bit that does not match the change is tampered.

The dependency bit is `1` when a changed path's basename is a lockfile or dependency manifest: `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `pnpm-lock.yml`, `yarn.lock`, `bun.lock`, `bun.lockb`, `Cargo.toml`, `Cargo.lock`, `requirements.txt`, `pyproject.toml`, `poetry.lock`, `Pipfile`, `Pipfile.lock`, `uv.lock`, `pdm.lock`, `go.mod`, `go.sum`, `go.work`, `go.work.sum`, `composer.json`, `composer.lock`, `Gemfile`, `Gemfile.lock`, `pubspec.yaml`, `pubspec.lock`, `mix.exs`, `mix.lock`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `Package.swift`, `Package.resolved`, `flake.lock`, `deno.json`, `deno.lock`, `gopkg.toml`, or `gopkg.lock`.

A human co-signature is `agent-cert:v1.1:coding-cosign\0 || body` over the record digest. The gate checks it in the same pass as the certificate.

## Hook and gate

`mergeseal hook run` hashes the index, scans added lines, and runs the policy test command, the configured linter, the type-check, and any distinct package test script in a checkout of that index. It hashes the index again and mints a bundle only when those commands exited 0, the index did not change, and the secret bit is `0`. `hook run --no-verify` is refused. `prepare-commit-msg` rejects `git commit --no-verify` unless this hook just recorded the same index, and it leaves the pending receipt in place. `commit-msg` adds the `Agent-Certificate` trailer again after the editor and then deletes that receipt.

`mergeseal gate` recomputes the canonical fingerprint, not the commit SHA. It rejects a missing trailer, a bad signature, a stale test time, a fingerprint that does not match, a path or a line count outside the policy, a revoked certificate, and a protected path without a valid human signature. It also rejects a test count below the parent commit's count, a dependency bit of `1`, a test-file bit of `1`, an agent bit of `1`, or a human signer id, unless a valid human co-signature covers that record and the signer id matches. It rejects missing check evidence and a secret bit of `1`. The parent count is the baseline. A parent without a certificate sets no baseline. When the parent's package receipts disagree on the test count, the baseline is the highest of those counts. The hook uses that same floor. `--warn-only` prints that result and exits 0.

`--verify-tests`, or policy key `13`, re-runs the policy test command against the tree of the commit under review. On a commit range it uses that commit, not the checkout the gate was started from. A receipt that claims exit 0 while that command exits non-zero is rejected. The gate does not keep the command output.

When policy key `14` lists package globs, the commit carries one `Agent-Certificate` trailer per touched package. Each receipt's key `22` is that package's glob, and its fingerprint covers only the files in that glob. The gate verifies every receipt whose glob covers a touched path. A touched package with no receipt fails. A receipt that does not verify fails. A changed path outside every package glob fails. The file cap and the line cap apply to each package slice and to the whole commit. A policy with no packages still uses one trailer for the whole diff. `git` range checks, including a pull request, apply the same rule to each commit.

The result is twelve pass or fail lines: signature, trust root, freshness, diff match, blast radius, test-count floor, dependency flag, test-file flag, human co-sign, revocation, checks, and secret scan. It is not a score. A missing bundle or a bad signature fails the signature check. It does not by itself fail freshness, blast radius, the dependency flag, revocation, the check evidence, or the secret scan. When no certificate was compared, the diff line says the check did not find a mismatch. It does not claim the diff matches. The gate does not call the status registry. An unborn branch has no test-count baseline.

`.github/workflows/pr-certificate.yml` is one pull-request job. It runs this gate with `--warn-only`, posts the plain-English summary on the pull request, and sets the job badge from pass or fail. The comment is the verdict. Source, diffs, and prompts are not uploaded. When `AGENT_CERT_HOLD` is `true`, or the action input `hold` is `true`, an uncertified pull request is labeled `agent-cert:hold` and, if it was open for review, marked draft so it stays out of the review queue until a valid receipt is attached. The `agent-cert:drafted` label is recorded before that conversion, and it is removed only after the pull request is successfully marked ready. A pull request that was already a draft stays a draft. A missing or invalid hold plan leaves the pull request unchanged: it is not marked ready and `agent-cert:hold` stays. A GitHub lookup failure does not change the certificate result. The hold does not request reviewers. The action prints the verdict in the job log.

The action input `label` writes one status label from that same offline result. The check still does not call a registry. When `label` is omitted it is true if `hold` is true, and false otherwise. `label` true with `hold` left false updates the status label and does not draft or undraft. The hold JSON lists the label to add and the labels to remove. Create, attach, and delete send that full name: create and attach put it in a JSON body, and delete puts the URL-encoded name in the path. A delete of a label that is not on the pull request is ignored. A comma, space, colon, or slash stays inside the one name. A verified result whose tests check and test-file check both passed adds `sealed: tests ran, no test files modified` (`#1F6F50`) and removes the warning labels. A failed test-file check adds `unsealed / tests touched` (`#A86A14`) and removes the other status labels. Any other failed or uncertified result adds `unsealed` (`#B83A2D`) and removes the other status labels. `agent-cert:drafted` still records that this action drafted the pull request, so `hold` true marks it ready only in that case.

## Org trust root

An org trust root is a local JSON file, version `1`. It is not fetched. Each key has `issuerId`, `keyId`, a 32-byte `publicKey`, and `status` `active` or `retired`. `publicKey` is 64 hex characters or an Ed25519 `did:key:z6Mk...` (multibase `z`, base58btc, multicodec `0xed 0x01`). A retired key has `retiredAtMs`. Keys are sorted by issuer id, then key id, and are unique. Unknown fields are rejected.

`mergeseal gate --trust-root FILE` verifies with those public keys. An active key has no cutoff. A retired key still verifies a commit whose certificate `issuedAtMs` is strictly before `retiredAtMs`, and rejects a commit issued at or after that cutoff.

## Off-agent signing

The org private key does not have to sit next to the coding agent. `policy sign` and `hook run` accept `--issuer-signer-command` and `--issuer-signer-mode external`, `ci`, or `keychain`. The command reads the bytes to sign on stdin and writes 64 signature bytes to stdout. The mode names where the key lives: an external process, a CI job, or a keychain wrapper. The agent stores the public key in the trust root. It does not write the private key.

# Portable certificate

The implementation-neutral profile, JSON Schemas, and third-party conformance vectors are in [v0.2/SPEC.md](v0.2/SPEC.md). This document describes the portable surface in `mergeseal/portable`. It does not change [v1.1](v1.1.md) or [the native layout](native.md). The certificate on this surface is a native certificate: core plus one Ed25519 seal, canonical CBOR, at most **192** bytes, wrapped as `ac1.`.

No field on this surface stores code, a prompt, a diff, or a claim value. The native `aco.` opening is deprecated. A new claim uses the v1.1 Merkle `claims_root` in [v1.1](v1.1.md). This compact certificate still omits claim openings.

## Commit trailer

The trailer key is `Agent-Certificate-Portable`. The value is the compact token:

```
Agent-Certificate-Portable: ac1.<base64url>
```

The coding gate keeps `Agent-Certificate` for its `acg.` bundle. The two keys can sit on the same commit. `applyAgentCertificate` replaces an older portable line and leaves the coding-gate line in place. `readAgentCertificate` returns the portable value. Git's own amend, cherry-pick, and push carry the commit message, so the token travels with the commit. The reader uses `git log` and `git interpret-trailers`. It does not write a notes ref, and it does not ask a forge whether the commit is valid.

## Verifier

`mergeseal portable verify TOKEN --now MS --public-key HEX` checks the token locally. The public key is 32-byte hex or an Ed25519 `did:key:z6Mk...`. Exit 0 means the certificate parsed, fits in 192 bytes, has one seal over the subject and the core, the seal verifies, and `now` is inside the fresh window. Exit 1 rejects. Exit 2 is usage.

These are the one-line checks:

| Host                | Line                                                                                                                                                                             |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GitLab CI           | `node dist/cli.js portable verify "$AGENT_CERTIFICATE" --now "$AGENT_CERT_NOW" --public-key "$AGENT_CERT_PUBLIC_KEY"`                                                            |
| Bitbucket Pipelines | `node dist/cli.js portable verify "$AGENT_CERTIFICATE" --now "$AGENT_CERT_NOW" --public-key "$AGENT_CERT_PUBLIC_KEY"`                                                            |
| Azure Pipelines     | `node dist/cli.js portable verify "$AGENT_CERTIFICATE" --now "$AGENT_CERT_NOW" --public-key "$AGENT_CERT_PUBLIC_KEY"`                                                            |
| Buildkite           | `node dist/cli.js portable verify "$AGENT_CERTIFICATE" --now "$AGENT_CERT_NOW" --public-key "$AGENT_CERT_PUBLIC_KEY"`                                                            |
| CircleCI            | `node dist/cli.js portable verify "$AGENT_CERTIFICATE" --now "$AGENT_CERT_NOW" --public-key "$AGENT_CERT_PUBLIC_KEY"`                                                            |
| git hook            | `node dist/cli.js portable verify "$(git log -1 --format='%(trailers:key=Agent-Certificate-Portable,valueonly)')" --now "$AGENT_CERT_NOW" --public-key "$AGENT_CERT_PUBLIC_KEY"` |

`crates/mergeseal` exposes the same accept/reject decision as a status word. `mergeseal-portable` prints that word. The WASM module `mergeseal-wasm` exports `portable_verify` and returns that same word for the same input line. `npm run wasm` builds both and compares them.

## Post-run hook

A host shim reads one id field and nothing else:

| Host        | Fields                      |
| ----------- | --------------------------- |
| Cursor      | `composerId`                |
| Claude Code | `sessionId` or `session_id` |
| Codex       | `threadId` or `thread_id`   |
| Windsurf    | `cascadeId`                 |
| CLI         | `agentId`                   |

The subject is `SHA-256(agent-cert:portable:agent\0 || host || 0x00 || raw id)`. The same host and the same raw id produce the same certificate for the same clock and key. A payload with any other field, or with code, a prompt, a diff, or a claim value, is rejected.

`mergeseal init --cursor`, `--claude-code`, `--codex`, and `--git-hook` install that host's opt-in hook. `--yes` installs every host it detects. The hook exits 0 when `MERGESEAL_KEY` is unset, forwards only the agent id, and reads that key from the environment. A worktree installs the git hook in the common git dir. An empty answer to a bare terminal init still writes the Cursor rule and skill. `--dry-run` writes nothing. `--uninstall` removes only MergeSeal's entries, including when there is no `.git`. Unrelated hooks and settings stay. `mergeseal mcp` is the local stdio server for `mergeseal_verify`, `mergeseal_inspect`, and `mergeseal_seal`. It flushes stdout before it exits. None of these open a socket.

## Tool guard

`guardCall` reads `X-Agent-Certificate` from the header map. `handleGuarded` does the same for a Node request. The call is either `{ kind: "mcp", name }` or `{ kind: "api", name }`. The name is a token. Verification is local. A fresh, sealed certificate is HTTP 200. A missing, stale, expired, or bad certificate is HTTP 403. The measured verify time is an integer nanosecond count and is below one millisecond on the warmed path.

## Compliance receipt

A receipt is one JSON object plus a Markdown summary. The JSON keys are `kind`, `version`, `deployId`, `token`, `certId`, `subject`, `tests`, and `approval`. `tests` is `{ id, exitCode, atMs }` with `exitCode` equal to 0. `approval` is `{ by, atMs }`. `certId` and `subject` must match the token. An auditor reads deploy, then tests, then the human approval, then the certificate id.

`parseReceipt` rejects unknown keys and rejects code, prompts, diffs, and claim values before it accepts the document.

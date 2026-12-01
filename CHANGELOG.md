# Changelog

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

## 0.4.0 - 2026-12-01

- Code points are indexed in `docs/registries.md`. `docs/what-a-pass-proves.md` says what a passing check proves in each mode. The v1 JSON certificate is frozen legacy.
- Native flat commitments are deprecated: map key `5`, the `aco.` opening, and `claimCommitment`, `openToken`, `parseOpenToken`, and `checkDisclosure`. They are not removed. v1.1 Merkle `claims_root`, with 32-byte salts, is the claim scheme for anything new. Key `5` and `aco.` stay reserved until v1.0.
- npm package `mergeseal`, crate `mergeseal`, and crate `mergeseal-wasm` are `0.4.0`. Consumer action pins are `@v0.4.0`. No certificate wire-format change.
- New native status lookups use the full 32-byte SHA-256 digest. The 16-byte id stays on the certificate. A stored row without a digest still loads. Two certificates that share that 16-byte prefix do not share status.
- `--as-of-issuance` checks freshness and expiry at the seal's issuance time. The default still uses `--now`.
- Coding policy key `15` is an optional list of extra test-path globs, added to the fixed test-file list. A policy that omits the key verifies as before.
- `caps_bits` has no assigned meaning. Existing seals carry 0 or 1. The field is reserved until v1.0. The compact seal does not state which checks passed.

## 0.3.0 - 2026-11-30

- GitHub Marketplace Action. `uses: mergeseal/mergeseal@v0.3.0` works out of the box on a Node.js 22 runner after checkout. It does not need a local `dist/cli.js`. The CLI resolves from `MERGESEAL_NODE_CLI`, `./dist/cli.js`, `$GITHUB_ACTION_PATH/dist/cli.js`, `/opt/mergeseal/dist/cli.js`, a `mergeseal` binary on `PATH`, or `npx --yes mergeseal@0.3.0`. `action.yml` names author MergeSeal, sets the green shield branding, and publishes typed inputs and outputs. `enforce` fails the job. `keyless` (and `oidc`) uses the same Fulcio signing path as the coding-gate action, and only after the offline gate passes. Hold and label steps use `mergeseal/mergeseal/.github/actions/coding-gate@v0.3.0` and the same CLI resolution, including `$GITHUB_ACTION_PATH/../../../dist/cli.js` and `npx --yes mergeseal@0.3.0`. They do not need a local `dist/cli.js`.
- Bitbucket Pipelines integration. `integrations/bitbucket/` is a pipe. `MODE` is `verify` or `seal`. `ENFORCE` fails the step. `OIDC` binds the step token into a portable seal and does not call Fulcio. The sample pipeline runs the entrypoint in the checkout.
- AAIF Phase 1 neutral specification, RFC, governance, and conformance test suite in `spec/v0.2/`.
- Standalone `mergeseal-opencode@0.1.0` OpenCode plugin package. OpenCode 2 loads a plain `{ id, setup }` export from `plugins`. OpenCode 1 imports `mergeseal-opencode/v1` from a local `.opencode/plugins` file. That subpath is not a plugin id. The commit-msg hook adds `Agent-Certificate-Portable:` through `GIT_CONFIG_COUNT` and `core.hooksPath` when `MERGESEAL_KEY` is set. The shell command is not rewritten. Keyless CI signing stays on the GitHub Action.
- The in-toto receipt predicate writes the seal's issuance time as RFC 3339 (`YYYY-MM-DDTHH:mm:ss.sssZ`). `signDsseEnvelope` is an opt-in DSSE wrapper. The export command still prints the bare statement. The compact trailer bytes are unchanged.
- The coding-gate action can set one pull request label from the offline checks: `sealed: tests ran, no test files modified`, `unsealed / tests touched`, or `unsealed`. Create, attach, and delete send the full name, so a comma in the sealed label stays part of that name.
- `npx mergeseal init` writes the Cursor rule and skill. No account, no API key, no network call.
- `mergeseal init` installs opt-in local sealing for `--claude-code`, `--cursor`, `--codex`, and `--git-hook`. `--yes` installs the hosts it detects. `--dry-run` writes nothing. `--uninstall` removes only MergeSeal's entries.
- `mergeseal mcp` is a local stdio JSON-RPC server with `mergeseal_verify`, `mergeseal_inspect`, and `mergeseal_seal`.
- Bare `mergeseal init` on a terminal still writes the Cursor rule and skill when the prompt is left empty. `--uninstall` removes editor entries and `.mergeseal/git-seal.mjs` when the directory is not a git checkout, and it does not write a git hook. Worktree hooks are installed in the common git dir. Hook scripts keep `MERGESEAL_KEY` in the environment. `mergeseal mcp` flushes stdout before it exits.
- `llms.txt` and `llms-full.txt` list install, commands, flags, exit codes, the `--json` object, and the next command.
- `--json` on exit 1 and exit 2 includes `error`, `exit`, and `next`.
- Text-mode check failures print `mergeseal: <error>` and `next: <command>`.
- The Rust crates list at most five crates.io keywords.
- Trust roots and verifiers accept an Ed25519 `did:key:z6Mk...` beside hex.
- `toBiscuitFacts` writes Datalog facts for a verified result. `gate --biscuit-facts` prints them.
- `mergeseal export --format in-toto` verifies a compact seal, then prints an in-toto Statement v1.

## 0.2.0 - 2026-11-30

- Opt-in keyless signing for GitHub Actions. `mergeseal keyless seal` and `mergeseal seal --keyless` (or `--oidc`) request an OIDC token from `ACTIONS_ID_TOKEN_REQUEST_URL` with `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, generate an ephemeral Ed25519 key, and ask Sigstore Fulcio for a short-lived code-signing certificate. The private key is not written. This path does not read `MERGESEAL_KEY`.
- `mergeseal keyless verify` checks the certificate chain against `--fulcio-root`, the SAN against `--certificate-identity` or `--certificate-identity-regexp`, and the issuer extension against `--certificate-oidc-issuer`. The default issuer is `https://token.actions.githubusercontent.com`. Verification does not open a socket.
- The coding-gate action takes `keyless: true`. The workflow needs `permissions: id-token: write`. The default action does not request a token. Keyless signing runs only when the gate JSON has `ok: true`. `--warn-only` with a failed gate does not call Fulcio.
- Keyless verification requires `basicConstraints` `cA` true, `keyUsage` `keyCertSign`, and any `pathLenConstraint` on every issuer. A leaf with `cA` true is rejected. A non-CA certificate cannot sign another certificate in the chain.
- Static `MERGESEAL_KEY` signing and the 192-byte `Agent-Certificate-Portable:` trailer are unchanged.

## 0.1.0 - 2026-11-29

First open-source release of MergeSeal.

- The `mergeseal` command issues and verifies certificates on the machine that holds them.
- The MergeSeal GitHub Action runs the same offline coding gate.
- Rust crates `mergeseal` and `mergeseal-wasm` verify the compact Ed25519 seal. The core plus one seal is at most 192 bytes.
- Verification does not upload source, prompts, diffs, or claim values.
- Licensed under Apache-2.0.

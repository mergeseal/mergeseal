# CLI contract

`npx mergeseal` is the CLI. Node.js 22 or newer. `cargo install mergeseal` installs the offline verifier `mergeseal-portable`, which uses the same exit codes and prints text. The JSON object below is the Node CLI.

Pass `--json` on a command. Stdout is one JSON object and nothing else. A second run with the same arguments prints the same bytes, aside from commands that mint a new key or read the clock because `--now` was omitted.

## Exit codes

| Exit | Meaning                 |
| ---- | ----------------------- |
| 0    | verified                |
| 1    | policy or verify failed |
| 2    | usage or config error   |

Exit 0 on `verify`, `portable verify`, `native verify`, and `gate` means the check passed. `--warn-only` on `gate` and `native verify` is the exception: the check can fail, `ok` is `false`, and the process still exits 0. That object does not include `error`, `exit`, or `next`.

`native quickstart` exits 0 only when the demo seal verifies. It does not open a socket.

## Error object

Exit 1 and exit 2 with `--json` always include these fields:

| Field   | Type       | Meaning                                                                                                                                                                              |
| ------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ok`    | `false`    | the command did not verify                                                                                                                                                           |
| `error` | string     | stable text. A policy or verify failure uses its reason token (`missing`, `tampered`, `stale`, and the other gate reasons). Usage uses the same sentence printed after `mergeseal:`. |
| `exit`  | `1` or `2` | the process exit code                                                                                                                                                                |
| `next`  | string     | the next command to run                                                                                                                                                              |

Usage (exit 2) prints only those four keys, in that order:

```json
{
	"ok": false,
	"error": "missing command",
	"exit": 2,
	"next": "npx mergeseal init"
}
```

A policy or verify failure keeps the command's fields and appends `error`, `exit`, and `next`. `ok` stays `false`.

```json
{
	"ok": false,
	"state": "rejected",
	"reason": "malformed",
	"error": "malformed",
	"exit": 1,
	"next": "npx mergeseal inspect TOKEN --now MS --json"
}
```

Text mode writes `mergeseal: <error>` and `next: <command>` to stderr. Stdout keeps the command's existing line.

## Next command

`next` is a fixed template for that command family. Replace the placeholders with values you already have. Do not invent a registry URL.

| Situation                                                            | `next`                                                                                                                                                                              |
| -------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No command                                                           | `npx mergeseal init`                                                                                                                                                                |
| Unknown command                                                      | `npx mergeseal --help`                                                                                                                                                              |
| `init` usage                                                         | `npx mergeseal init`                                                                                                                                                                |
| `init` success                                                       | `npx mergeseal native quickstart --json`                                                                                                                                            |
| `init --uninstall` success                                           | `npx mergeseal init`                                                                                                                                                                |
| `mcp` usage                                                          | `npx mergeseal mcp`                                                                                                                                                                 |
| `keygen` usage                                                       | `npx mergeseal keygen --json`                                                                                                                                                       |
| `verify`, `issue`, `delegate`, `revoke` usage                        | `npx mergeseal verify TOKEN --issuer-jwks FILE --now MS --json`                                                                                                                     |
| `verify`, `issue`, `delegate`, `revoke`, `inspect` failure           | `npx mergeseal inspect TOKEN --now MS --json`                                                                                                                                       |
| `inspect` usage                                                      | `npx mergeseal inspect TOKEN --now MS --json`                                                                                                                                       |
| `gate` or `hold` usage, and `gate`, `hook`, `policy`, `hold` failure | `npx mergeseal gate --rev HEAD --json`                                                                                                                                              |
| `hook` usage                                                         | `npx mergeseal hook install`                                                                                                                                                        |
| `policy` usage                                                       | `npx mergeseal policy sign --issuer-id ID --issuer-key-id KID --issuer-key KEY --policy-id ID --allow GLOB --max-files N --max-lines N --test-command CMD --fresh-window MS --json` |
| `portable` usage or failure                                          | `npx mergeseal portable verify TOKEN --now MS --public-key HEX --json`                                                                                                              |
| `native` or `registry` usage or failure                              | `npx mergeseal native verify TOKEN --now MS --public-key HEX --json`                                                                                                                |
| `native quickstart` failure                                          | `npx mergeseal native quickstart --json`                                                                                                                                            |
| `keyless` or `seal` usage                                            | `npx mergeseal keyless seal --payload-file FILE --json`                                                                                                                             |
| `keyless` or `seal` failure                                          | `npx mergeseal keyless verify --bundle FILE --certificate-identity ID --fulcio-root FILE --now MS --json`                                                                           |

Placeholders are `TOKEN`, `FILE`, `MS`, `HEX`, `HEAD`, `ID`, `KID`, `KEY`, `GLOB`, `N`, and `CMD`.

## init

```sh
npx mergeseal init
npx mergeseal init --repo DIR
npx mergeseal init --claude-code --cursor --codex --git-hook
npx mergeseal init --yes
npx mergeseal init --interactive
npx mergeseal init --dry-run --cursor
npx mergeseal init --uninstall
```

With no target flags, no `--yes`, and no `--interactive`, init writes `.cursor/rules/mergeseal.mdc` and `.cursor/skills/mergeseal/SKILL.md` from this package. No account, no API key, no network call. Success:

```json
{
	"ok": true,
	"wrote": [".cursor/rules/mergeseal.mdc", ".cursor/skills/mergeseal/SKILL.md"],
	"network": false,
	"next": "npx mergeseal native quickstart --json"
}
```

`--claude-code`, `--cursor`, `--codex`, and `--git-hook` install opt-in local sealing for that host. `--cursor` also writes the rule and the skill. `--yes` installs every detected host and does not prompt. Detection looks for `.claude`, `CLAUDE.md`, or `.mcp.json` (Claude Code), `.cursor` (Cursor), `.codex` (Codex), and `.git` (git hook). `--interactive` reads one line: `all`, `detected`, `none`, or a comma-separated list. A terminal with no flags prompts the same way. An empty answer still writes the Cursor rule and skill.

The install merges. A second run does not duplicate entries. Unrelated hooks, MCP servers, permissions, and git hook lines stay. Invalid JSON or TOML is left untouched and the command exits 2. `--dry-run` prints the plan and writes nothing. `--uninstall` removes only MergeSeal's entries, including when the directory is not a git repository. A rule or skill file is removed only when it still matches this package.

Agent hooks are `.cursor/hooks.json`, `.claude/settings.json`, and `.codex/config.toml`. Each runs `.*/hooks/mergeseal-seal.sh`, which exits 0 when `MERGESEAL_KEY` is unset. The key stays in the environment and is not passed as `--key`. The git target merges a marked block into the hook Git runs, `.git/hooks/commit-msg`, or the common git dir when `.git` is a worktree `gitdir:` file. It skips when `MERGESEAL_KEY` is unset. The hook forwards only the agent id. It does not open a socket.

Cursor and Claude Code also gain a local `mergeseal` stdio server in `.cursor/mcp.json` and `.mcp.json`. Codex gains `[mcp_servers.mergeseal]` in `.codex/config.toml`. The command is this machine's `node` and this package's `cli.js mcp`.

`--json` for a targeted install adds `unchanged`, `removed`, `targets`, `detected`, and `dryRun`. `network` is false. `--uninstall` sets `next` to `npx mergeseal init`.

## mcp

```sh
npx mergeseal mcp
```

stdio JSON-RPC 2.0. One JSON object per line. Methods: `initialize`, `tools/list`, `tools/call`. Notifications, including `notifications/initialized`, get no response. Tools:

| Tool                | Required arguments                                                     |
| ------------------- | ---------------------------------------------------------------------- |
| `mergeseal_verify`  | `token`, `now`, `publicKey`                                            |
| `mergeseal_inspect` | `token`                                                                |
| `mergeseal_seal`    | `host`, `agentId`, `privateKey`, `issuedAt`, `freshUntil`, `expiresAt` |

`now`, `issuedAt`, `freshUntil`, and `expiresAt` are decimal strings. `publicKey` is 32-byte hex or an Ed25519 `did:key`. `host` is `cursor`, `claude-code`, `codex`, `windsurf`, or `cli`. The seal tool does not return the private key. Verify and seal stay on this machine (`network` is false). A failed check is a tool result with `isError: true`, not a process exit. Extra arguments are rejected. `mcp` with arguments exits 2. Closing stdin flushes stdout, then exits 0.

## Commands that follow this contract

`keygen`, `init`, `issue`, `inspect`, `delegate`, `verify`, `revoke`, `policy`, `hook`, `gate`, `hold`, `registry`, `native`, `portable`, `export`, `keyless`, `seal`, `mcp`, and `--help`. `bench` runs `mergeseal-bench` and returns that process status. `mcp` writes JSON-RPC lines, not the `--json` object.

`mergeseal-portable verify TOKEN --now MS --public-key HEX` exits 0 when the compact seal verifies, 1 when it rejects, and 2 on usage. It prints `ok` or `reject` and does not print the JSON object. Use `npx mergeseal portable verify` when you need `--json`. The public key is 32-byte hex or `did:key:z6Mk...`.

`npx mergeseal gate --biscuit-facts` adds `biscuitFacts` when the gate verified a certificate. With `--json` that string is a field on the one object. A failed check omits the field, and exit 1 still carries `ok`, `error`, `exit`, and `next`. See [ucan-biscuit.md](ucan-biscuit.md).

`npx mergeseal export --format in-toto` verifies the compact seal first. Exit 0 prints one in-toto Statement v1 and nothing else. The predicate type is `https://mergeseal.dev/receipt/v1`. `predicate.timestamp` is the seal's issuance time in RFC 3339 form `YYYY-MM-DDTHH:mm:ss.sssZ`. Exit 1 is a verify failure. Exit 2 is usage. `--format dsse` is usage: this command does not wrap a DSSE envelope. `signDsseEnvelope` is the opt-in wrapper. With `--json`, a failure is still the error object with `ok`, `error`, `exit`, and `next`.

## keyless

GitHub Actions only. The workflow needs `permissions: id-token: write`. The runner sets `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`. This command does not read `MERGESEAL_KEY`.

```sh
npx mergeseal keyless seal --payload-file FILE --out FILE --json
npx mergeseal seal --keyless --payload-file FILE --json
npx mergeseal seal --oidc --payload-file FILE --json
npx mergeseal keyless verify --bundle FILE --fulcio-root FILE --now MS \
  --certificate-identity ID --json
npx mergeseal keyless verify --bundle FILE --fulcio-root FILE --now MS \
  --certificate-identity-regexp RE \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com --json
```

`keyless seal` requests an OIDC token for the audience `sigstore`, generates an ephemeral Ed25519 key, and posts a proof of possession to Sigstore Fulcio (`--fulcio-url` overrides the host; the default is `https://fulcio.sigstore.dev`). The certificate SAN is `https://github.com/` plus the token's `job_workflow_ref`. The issuer extension is the token `iss` claim. A token whose issuer is not `https://token.actions.githubusercontent.com` is refused before Fulcio is called. The private key is discarded. `--out` writes the bundle. `--json` prints one object with `ok`, `keyless`, `network: true`, `certificateIdentity`, `certificateOidcIssuer`, and `bundle`. `--ephemeral-seed` is 32 bytes of hex for a repeatable test key. Omit it on a runner.

`keyless verify` does not open a socket. It checks the bundle's certificate chain against `--fulcio-root`, the leaf validity window against `--now`, the SAN against exactly one of `--certificate-identity` or `--certificate-identity-regexp` (the expression must match the whole SAN), and the issuer extension against `--certificate-oidc-issuer`. The default issuer is `https://token.actions.githubusercontent.com`. It then checks the DSSE signature with the leaf key. Exit 0 is verified. Exit 1 is `expired`, `invalid_certificate`, `identity`, `issuer`, or `bad_signature`. Exit 2 is usage.

The static `MERGESEAL_KEY` commands, including `portable hook emit`, do not call this path. The `Agent-Certificate-Portable:` trailer stays the compact token, at most 192 bytes.

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

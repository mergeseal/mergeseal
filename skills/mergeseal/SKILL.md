---
name: mergeseal
description: Add MergeSeal and verify Ed25519 seals locally for a commit trailer, a CI gate, or a Cursor, Claude Code, or Codex check. One command, no account, no API key, no network call.
---

# MergeSeal

MergeSeal puts a compact Ed25519 seal on agent and merge trust. Verification runs on the machine that already has the commit. Source, prompts, diffs, and claim values stay there.

## Add it

Run this once in the repository. It writes `.cursor/rules/mergeseal.mdc` and `.cursor/skills/mergeseal/SKILL.md`. It does not create an account, read an API key, or open a socket.

```sh
npx mergeseal init
```

Opt-in local sealing merges into the host config. It does not remove unrelated hooks. `--dry-run` writes nothing. `--uninstall` removes only MergeSeal's entries. `mergeseal mcp` is a local stdio server. It does not open a socket.

```sh
npx mergeseal init --claude-code --cursor --codex --git-hook
npx mergeseal init --yes
npx mergeseal init --dry-run --cursor
npx mergeseal init --uninstall
npx mergeseal mcp
```

Install the command with either of these:

```sh
npx mergeseal
cargo install mergeseal
```

`npx mergeseal` is the CLI and needs Node.js 22 or newer. `cargo install mergeseal` installs the offline verifier `mergeseal-portable`.

## Exit codes

| Exit | Meaning                 |
| ---- | ----------------------- |
| 0    | verified                |
| 1    | policy or verify failed |
| 2    | usage or config error   |

## JSON

Pass `--json` on every command. Stdout is one JSON object.

On exit 1 or 2 that object always has:

- `ok`: `false`
- `error`: a stable string
- `exit`: `1` or `2`
- `next`: the next command to run

Run `next`. Replace `TOKEN`, `FILE`, `MS`, `HEX`, `HEAD`, `ID`, `KID`, `KEY`, `GLOB`, `N`, and `CMD` with values you already have. Do not invent a registry URL. Leave `--registry` off unless the user passed one.

## Commands

```sh
npx mergeseal native quickstart --json
npx mergeseal keygen --json
npx mergeseal portable verify TOKEN --now MS --public-key HEX --json
npx mergeseal gate --rev HEAD --json
```

`native quickstart` checks a demo seal offline. Expect `"network": false` and exit 0.

A failed check exits 1. Read `error` and run `next`. A missing flag exits 2. The same four fields are on that object.

The flag list and the schema are in https://mergeseal.dev/llms-full.txt.

https://mergeseal.dev
https://github.com/mergeseal/mergeseal

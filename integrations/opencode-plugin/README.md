# mergeseal-opencode

OpenCode plugin that adds a verified `Agent-Certificate-Portable:` trailer to commits the agent makes. Listing the package turns sealing on. The plugin does not edit the shell command.

```json
{
	"plugins": ["mergeseal-opencode"]
}
```

OpenCode 2 installs that package and loads its default export, a plain `{ id, setup }` object. The config key is `plugins` (`$schema`: `https://opencode.ai/config.json`). Reload OpenCode after saving the file.

OpenCode 2 rejects a function default export ([anomalyco/opencode#50590](https://github.com/anomalyco/opencode/issues/50590)). A `server` key on the same object skips `setup` ([anomalyco/opencode#52321](https://github.com/anomalyco/opencode/issues/52321)), so the package root does not export `server`.

OpenCode 1 calls a function. Do not put `mergeseal-opencode/v1` in `plugins`. OpenCode reads a slash there as a GitHub repository and the install fails. Install this package, then add one local file. OpenCode loads `.ts` and `.js` files under `.opencode/plugins/`:

```ts
export { default } from "mergeseal-opencode/v1";
```

`./v1` is a Node import subpath. The named export `Plugin` is that same function. The import resolves when `mergeseal-opencode` is installed in the project, or in `.opencode/package.json` if that directory is where the file lives.

The hook calls `mergeseal portable hook emit --host cli --agent-id opencode --issued-at MS --fresh-until MS --expires-at MS`. Put `mergeseal` on `PATH`. `MERGESEAL_KEY` must be set. The hook does not pass `--key`. This package does not do GitHub Actions keyless signing. That path is the MergeSeal GitHub Action (`keyless: true`) in CI. `portable hook emit` cannot mint a trailer without `MERGESEAL_KEY`.

## Configuration

| Variable             | Effect                                                                                                                       |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `OPENCODE_MERGESEAL` | Unset or `1` seals. `0` skips the seal. Listing the plugin is the opt-in.                                                    |
| `MERGESEAL_KEY`      | Static signing key. Required. The hook exits 0 without it, including when keyless CI variables are set.                      |
| `MERGESEAL_AGENT_ID` | Agent id in the certificate. Default `opencode`. An id outside `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}` falls back to `opencode`. |

`git commit --no-verify` and `git -c core.hooksPath=...` skip this hook because Git skips it.

## How it attaches the trailer

OpenCode 2 `setup` registers `shell` `create.before`. OpenCode 1's function returns `shell.env`. Both add a `GIT_CONFIG_COUNT` pair for `core.hooksPath`. The value is a temp directory mode `0700`. Git reads that pair for every command in the shell, including `cd repo && git commit`, `git -C repo commit`, `git commit && git push`, pipes, heredocs, and `git commit -- path`. `echo "git commit"` never runs Git, so the hook does not run.

`commit-msg` runs in the repository Git is committing. It chains the repo's existing `commit-msg` (the previous `core.hooksPath`, or `.git/hooks`) and keeps that hook's exit code. Other hook names in the temp directory exec the repo hook of the same name. The seal runs only after the repo hook exits 0.

The token must match `ac1.`, `acp.`, or `acg.` plus unpadded base64url. Anything else, including shell metacharacters, is refused. A passing token is appended with `git interpret-trailers --if-exists replace --in-place`. A missing `mergeseal` binary, a missing key, a bad token, or any MergeSeal error exits 0. The commit is not blocked. A repo hook that exits non-zero still fails the commit.

The shell command is not rewritten. OpenCode's TUI permission dialog keeps showing the command that will run ([anomalyco/opencode#63774](https://github.com/anomalyco/opencode/issues/63774)).

## Security

- The certificate is a public trailer. The plugin does not put `MERGESEAL_KEY` on the command line or in the commit.
- The hook refuses a token that is not the safe charset before it reaches `git interpret-trailers`.
- The temp hooks directory is owner-only. It is removed when the plugin unloads.
- Sealing is off when `OPENCODE_MERGESEAL=0`, when `mergeseal` is not on `PATH`, and when `MERGESEAL_KEY` is unset.

## Develop

Node.js 22 or newer. No runtime dependencies.

```sh
npm install
npm test
npm pack --dry-run
```

`mergeseal-opencode@0.1.0` is published on npm. `npm publish --access public` from this directory publishes a new version.

https://mergeseal.dev

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

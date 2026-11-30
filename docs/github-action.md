# GitHub Action

The Marketplace action is the root [`action.yml`](../action.yml). The author is MergeSeal. Branding is the shield icon and the color green. The action runs on the GitHub-hosted runner. It does not upload source, prompts, diffs, or claim values.

External repositories use `mergeseal/mergeseal@v0.3.0`. Checkout the repository and select Node.js 22. The action does not need a local `dist/cli.js`. It uses `MERGESEAL_NODE_CLI`, `./dist/cli.js`, `$GITHUB_ACTION_PATH/dist/cli.js`, `$GITHUB_ACTION_PATH/../../../dist/cli.js` from the coding-gate action, `/opt/mergeseal/dist/cli.js`, a `mergeseal` binary on `PATH`, or `npx --yes mergeseal@0.3.0`.

## Enforce mode

`enforce` defaults to `true`. A failed check exits 1.

`enforce: "false"` prints the verdict and exits 0. `warn-only: "true"` is the same non-enforcing path. Setting both `enforce: "true"` and `warn-only: "true"` exits 2.

## Commands

| `command` | What it runs                                     |
| --------- | ------------------------------------------------ |
| `gate`    | `mergeseal gate`. This is the default.           |
| `verify`  | `mergeseal portable verify` on a compact seal.   |
| `seal`    | `mergeseal portable hook emit` for one agent id. |

`verify` uses `token` when it is set. An empty token reads the `Agent-Certificate-Portable` trailer at `rev`. `public-key` is the Ed25519 key: base64url, 64 hex characters, or `did:key`.

`now` is the verification or issuance time in milliseconds. Empty uses the clock. `fresh-window` defaults to 86400000. `fresh-until` defaults to now plus that window. `expires-at` defaults to `fresh-until`.

## Keyless OIDC signing

`keyless: "true"` is the v0.2.0 GitHub Actions path. `oidc: "true"` is the same switch. The workflow permission is `id-token: write`.

On `gate`, the action runs the offline gate first. It calls `mergeseal keyless seal` only when that JSON has `ok: true` and the gate process exited 0. The payload is the gate JSON. Fulcio returns a short-lived certificate. The private key is not written and `MERGESEAL_KEY` is not read. A failed gate does not call Fulcio, including when `enforce` is off and the process exits 0 with `ok: false`.

On `seal`, pass `payload-file`. The action calls `mergeseal keyless seal` on that file. On `verify`, pass `bundle`, `fulcio-root`, and either `certificate-identity` or `certificate-identity-regexp`. That check does not open a socket. The default issuer is `https://token.actions.githubusercontent.com`.

The OIDC token is a bearer credential. The action does not print it. `certificate-identity` and `certificate-oidc-issuer` are the verified claims. `bundle` is the path of the keyless bundle.

## Hold and labels

`hold: "true"` drafts an uncertified pull request and applies the hold label. `label: "true"` applies the status label and does not draft. Both require `command: gate`. The root action then runs [`mergeseal/mergeseal/.github/actions/coding-gate@v0.3.0`](../.github/actions/coding-gate/action.yml), which performs that GitHub update. That step uses the same CLI resolution, including `npx --yes mergeseal@0.3.0`, and does not need a local `dist/cli.js`. Grant `pull-requests: write` for that step.

## Outputs

| Output                    | Type    | Meaning                                                        |
| ------------------------- | ------- | -------------------------------------------------------------- |
| `ok`                      | Boolean | `true` when the check passed.                                  |
| `summary`                 | String  | Plain-English verdict.                                         |
| `token`                   | String  | Compact seal from `seal`. Empty for `gate` and `verify`.       |
| `public-key`              | String  | Public key minted for a portable seal. Empty for keyless.      |
| `certificate-identity`    | String  | SAN from a keyless seal or verify. Empty otherwise.            |
| `certificate-oidc-issuer` | String  | OIDC issuer from a keyless bundle. Empty otherwise.            |
| `bundle`                  | String  | Path of the keyless bundle. Empty when keyless did not sign.   |
| `exit-code`               | String  | `0` verified, `1` failed, `2` usage.                           |
| `badge`                   | String  | `pass` or `fail` from the gate. Empty for `verify` and `seal`. |

## Example

Gate a pull request:

```yaml
name: MergeSeal
on: pull_request
permissions:
  contents: read
jobs:
  seal:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - uses: mergeseal/mergeseal@v0.3.0
        with:
          command: gate
          enforce: "true"
```

Keyless seal, then verify the same seal:

```yaml
permissions:
  contents: read
  id-token: write
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-node@v4
    with:
      node-version: "22"
  - id: seal
    uses: mergeseal/mergeseal@v0.3.0
    with:
      command: gate
      enforce: "true"
      keyless: "true"
      bundle-out: ${{ runner.temp }}/mergeseal-keyless.json
```

`oidc: "true"` selects that same keyless path. Checkout and Node.js 22 are the prerequisites. The action does not need a local `dist/cli.js`.

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

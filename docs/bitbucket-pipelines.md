# Bitbucket Pipelines

`integrations/bitbucket/` checks an agent commit on a Bitbucket Pipelines runner. The entrypoint is [`pipe.sh`](../integrations/bitbucket/pipe.sh). [`pipe.yml`](../integrations/bitbucket/pipe.yml) is the pipe metadata. [`Dockerfile`](../integrations/bitbucket/Dockerfile) builds a local image. The copy-paste pipeline is [`bitbucket-pipelines.yml`](../integrations/bitbucket/bitbucket-pipelines.yml).

This repository does not publish `mergeseal/bitbucket-pipe`. The sample pipeline does not pull it. It builds `dist/cli.js` in the checkout and runs the entrypoint there.

Verification does not upload source, prompts, diffs, or claim values. It does not call a registry.

## Modes

| `MODE`   | Behavior                                                                                          |
| -------- | ------------------------------------------------------------------------------------------------- |
| `verify` | Check `TOKEN`, or the `Agent-Certificate-Portable` trailer when it is empty. This is the default. |
| `seal`   | Mint one compact seal.                                                                            |
| `gate`   | Run the coding gate. `BASE` is the base revision.                                                 |

`ENFORCE` defaults to `true` and fails the step when the check fails. `ENFORCE=false` prints the failure and exits 0. `WARN_ONLY=true` is that same path. Both cannot be true.

`PUBLIC_KEY` is required for `verify`. It is base64url, 64 hex characters, or `did:key`. `NOW` is milliseconds. Empty uses the clock.

`PRIVATE_KEY` is a secured variable. Prefer the repository variable `MERGESEAL_KEY` and pass it only into the seal step. The entrypoint does not print it.

## Keyless OIDC

Set `oidc: true` on the step and `OIDC=true` for the entrypoint. Bitbucket injects `BITBUCKET_STEP_OIDC_TOKEN`. The issuer must start with `https://api.bitbucket.org/`. `OIDC_AUDIENCE` checks the `aud` claim when you set it. Empty accepts the audience already on the token.

The seal's agent id is `oidc-` plus the SHA-256 hex of the issuer, a NUL byte, and the subject. The token is not printed and is not part of the seal. Leave `PRIVATE_KEY` empty and the entrypoint mints a key. Do not set `AGENT_ID` and `OIDC` together.

## Example

Verify on pull requests. `MERGESEAL_PUBLIC_KEY` is a secured repository variable.

```yaml
image: node:22
pipelines:
  pull-requests:
    "**":
      - step:
          name: MergeSeal verify
          script:
            - npm ci
            - npm run build
            - export MODE=verify
            - export ENFORCE=true
            - export PUBLIC_KEY="$MERGESEAL_PUBLIC_KEY"
            - bash integrations/bitbucket/pipe.sh
```

Seal with the step OIDC token:

```yaml
- step:
    name: MergeSeal seal
    oidc: true
    script:
      - npm ci
      - npm run build
      - export MODE=seal
      - export ENFORCE=true
      - export OIDC=true
      - bash integrations/bitbucket/pipe.sh
```

Seal with a secured key instead:

```yaml
- step:
    name: MergeSeal seal with a secured key
    script:
      - npm ci
      - npm run build
      - export MODE=seal
      - export ENFORCE=true
      - export OIDC=false
      - export PRIVATE_KEY="$MERGESEAL_KEY"
      - export AGENT_ID="$BITBUCKET_COMMIT"
      - bash integrations/bitbucket/pipe.sh
```

`AGENT_ID` is a token of letters, digits, and `.`, `_`, `:`, `-`. A commit SHA fits. The OIDC subject often does not, which is why keyless mode hashes it.

## Local image

Build from the repository root when you want the pipe as a container. The image is local.

```sh
docker build -f integrations/bitbucket/Dockerfile -t mergeseal-bitbucket .
```

The image entrypoint is `pipe.sh`. Mount the checkout if the command needs the git trailer. `verify` with `TOKEN` and `PUBLIC_KEY` does not need the mount.

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

# MergeSeal Bitbucket pipe

Verify or seal an agent commit in Bitbucket Pipelines. The check runs in the step. It does not upload source.

| File                      | Role                                      |
| ------------------------- | ----------------------------------------- |
| `pipe.sh`                 | Entrypoint. `MODE=verify` or `MODE=seal`. |
| `pipe.yml`                | Pipe metadata.                            |
| `Dockerfile`              | Local image. It is not published.         |
| `bitbucket-pipelines.yml` | Copy-paste pipeline.                      |

`ENFORCE=true` fails the step. `OIDC=true` with `oidc: true` on the step uses `BITBUCKET_STEP_OIDC_TOKEN` and mints an ephemeral key when `PRIVATE_KEY` is empty. The token is not printed and is not written into the seal.

Build the CLI first: `npm ci` and `npm run build`. Then `bash integrations/bitbucket/pipe.sh`.

The image name in `pipe.yml` is `mergeseal/bitbucket-pipe:0.3.0`. This repository does not push that image. Build it from the repository root:

```sh
docker build -f integrations/bitbucket/Dockerfile -t mergeseal-bitbucket .
```

The normative walk-through is [docs/bitbucket-pipelines.md](../../docs/bitbucket-pipelines.md).

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

# Contributing

MergeSeal is licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>. MergeSeal Contributors.

Governance is in [GOVERNANCE.md](GOVERNANCE.md). Conduct is in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Maintainers are in [MAINTAINERS.md](MAINTAINERS.md).

## Developer Certificate of Origin

Every commit must include a `Signed-off-by` trailer. That trailer is the [Developer Certificate of Origin](https://developercertificate.org/), version 1.1. `git commit -s` writes it from your Git identity. Use your own name and email. Do not sign for someone else.

The certificate text follows. It is included verbatim.

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

## Commits

- Write the subject in the imperative, and say why in the body when the subject is not enough.
- Keep one change in one commit when you can.
- Add `Signed-off-by` on every commit.
- Do not commit source, prompts, diffs of private code, or claim values as test fixtures unless they are synthetic and already in this repository.
- Do not change domain-separation tags, the `ac1.` encoding, or a trailer key inside an unrelated commit.

## Pull requests

- Open the pull request against `main`.
- Describe what changed and how you checked it.
- Run the checks below for the code you touched. `npm run check` covers the TypeScript suite.
- If you change Rust, also run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`.
- A pull request does not bump the version, publish to a registry, or file an upstream issue. Maintainers do those as separate steps.
- Review comments stay on the pull request. [GOVERNANCE.md](GOVERNANCE.md) says how a disagreement is decided.

## Checks

Node.js 22 or newer, and Rust 1.83.

```sh
npm ci
npm run check
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
npm run wasm
npm run build:site
npm run smoke:site
```

`npm run check` is the Biome check and the node:test suite. `npm run wasm` checks that `mergeseal-wasm` returns the same status word as `mergeseal-portable`. `npm run build:site` writes `site/dist`. `npm run smoke:site` loads that bundle, accepts the sample seal, rejects a tampered seal, and checks that verification makes no network call.

## Wire format

Do not change domain-separation tags, the `ac1.` encoding, or the `Agent-Certificate` and `Agent-Certificate-Portable` trailer keys in a patch release. Those bytes are the seal. The core plus one seal is at most 192 bytes. The in-toto predicate in [docs/intoto-predicate-v1.md](docs/intoto-predicate-v1.md) is a statement about a seal that has already verified. It is not a new trailer.

Questions and issues: https://github.com/mergeseal/mergeseal/issues

https://mergeseal.dev

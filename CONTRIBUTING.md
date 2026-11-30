# Contributing

MergeSeal is licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Copyright 2026 MergeSeal. MergeSeal Contributors.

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

Do not change domain-separation tags, the `ac1.` encoding, or the `Agent-Certificate` and `Agent-Certificate-Portable` trailer keys in a patch release. Those bytes are the seal.

Questions and issues: https://github.com/mergeseal/mergeseal/issues

https://mergeseal.dev

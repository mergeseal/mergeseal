# Governance

MergeSeal is an open project. The license is Apache-2.0. Participation is open to anyone who follows the [Code of Conduct](CODE_OF_CONDUCT.md) and the [contribution rules](CONTRIBUTING.md).

This document is the governance a Sandbox project needs. MergeSeal is not an Agentic AI Foundation project unless and until that foundation accepts it. Nothing in this file files a proposal.

Copyright 2026 MergeSeal. MergeSeal <team@mergeseal.dev>

## Maintainers

Maintainers are listed in [MAINTAINERS.md](MAINTAINERS.md). The project contact is MergeSeal <team@mergeseal.dev>. There is no private maintainer list and no unnamed owner.

A maintainer reviews changes, merges them, publishes releases, and answers security reports. A maintainer may also nominate another maintainer. Adding or removing a maintainer is a pull request that changes `MAINTAINERS.md`, approved by a current maintainer.

## Decisions

Ordinary changes use lazy consensus. Open a pull request, leave time for review, and a maintainer merges it when the discussion is settled and the checks pass.

A disagreement stays on the pull request or on a public issue. Maintainers record the decision there. A private channel does not decide for the project.

Changes to the license, to this file, to the [code of conduct](CODE_OF_CONDUCT.md), or to the compact trailer bytes need an explicit maintainer approval on the pull request. Those are not drive-by edits.

## What the project keeps stable

The offline seal is the product. The core plus one seal is at most 192 bytes. The `ac1.` encoding, the domain-separation tags, and the git trailer keys `Agent-Certificate` and `Agent-Certificate-Portable` are part of that seal. A patch does not change those bytes.

The in-toto predicate `https://mergeseal.dev/receipt/v1` is the archive form of a receipt that has already verified. It is specified in [docs/intoto-predicate-v1.md](docs/intoto-predicate-v1.md). It does not replace the compact trailer.

## Scope

MergeSeal signs a receipt that checks ran on a particular change, and verifies that receipt on the machine that already has the commit. The check does not upload source, prompts, diffs, or claim values.

In scope:

- offline Ed25519 certificates and the coding gate
- the portable trailer and host shims that emit it locally
- an in-toto statement for a receipt that has already verified
- docs, tests, and governance that keep those pieces honest

Out of scope for a maintainer decision made in private:

- filing an Agentic AI Foundation Sandbox application
- filing an in-toto ITE or a predicate pull request upstream
- a version bump or a publish

Those are separate, explicit steps. This repository's roadmap names them. It does not perform them.

## Releases

Versions follow semantic versioning. v0.1.0 is the first open-source release. A release is a maintainer action: a changelog entry, a tag, and the published artifact match. The project does not ship a release that changes the compact trailer in a patch version.

## Changes to this file

Open a pull request. A maintainer merges it after public review. The code of conduct still applies to that review.

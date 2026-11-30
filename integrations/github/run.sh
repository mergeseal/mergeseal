#!/usr/bin/env bash
# GitHub Actions entrypoint. Inputs arrive as MERGESEAL_* environment variables.
# Keyless sealing asks GitHub for an OIDC token. The token is not printed and is not part of the seal.
#
# Copyright 2026 MergeSeal.

set -euo pipefail
umask 077

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/ci.sh
source "$HERE/../lib/ci.sh"
export MERGESEAL_LIB_DIR="$HERE/../lib"

if [ -n "${GITHUB_WORKSPACE:-}" ]; then
	cd "$GITHUB_WORKSPACE"
fi
# CLI lookup is mergeseal_cli. It runs after this directory change and does
# not overwrite MERGESEAL_NODE_CLI.

# `oidc` is the same switch as `keyless`. Both call `mergeseal keyless seal`.
# The CLI requests the GitHub OIDC token. This script does not print it.
if [ "${MERGESEAL_OIDC:-false}" = "true" ] || [ "${MERGESEAL_KEYLESS:-false}" = "true" ]; then
	export MERGESEAL_KEYLESS=true
	export MERGESEAL_OIDC=false
fi

mergeseal_run

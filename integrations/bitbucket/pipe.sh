#!/usr/bin/env bash
# Bitbucket Pipelines pipe entrypoint. MODE is verify or seal.
# A secured variable holds the private key. The OIDC token is not printed.
#
# Copyright 2026 MergeSeal.

set -euo pipefail
umask 077

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$HERE/../lib/ci.sh" ]; then
	# shellcheck source=../lib/ci.sh
	source "$HERE/../lib/ci.sh"
	export MERGESEAL_LIB_DIR="$HERE/../lib"
elif [ -f /opt/mergeseal/integrations/lib/ci.sh ]; then
	# shellcheck source=/opt/mergeseal/integrations/lib/ci.sh
	source /opt/mergeseal/integrations/lib/ci.sh
	export MERGESEAL_LIB_DIR="/opt/mergeseal/integrations/lib"
else
	printf 'mergeseal: missing CI library\n' >&2
	exit 2
fi

if [ -f "$PWD/dist/cli.js" ]; then
	MERGESEAL_NODE_CLI="$PWD/dist/cli.js"
	export MERGESEAL_NODE_CLI
elif [ -f /opt/mergeseal/dist/cli.js ]; then
	MERGESEAL_NODE_CLI="/opt/mergeseal/dist/cli.js"
	export MERGESEAL_NODE_CLI
fi

export MERGESEAL_COMMAND="${MODE:-verify}"
export MERGESEAL_ENFORCE="${ENFORCE:-true}"
export MERGESEAL_WARN_ONLY="${WARN_ONLY:-false}"
export MERGESEAL_OIDC="${OIDC:-false}"
export MERGESEAL_TOKEN="${TOKEN:-}"
export MERGESEAL_PUBLIC_KEY="${PUBLIC_KEY:-}"
if [ -n "${PRIVATE_KEY:-}" ]; then
	export MERGESEAL_PRIVATE_KEY="$PRIVATE_KEY"
	unset PRIVATE_KEY
fi
export MERGESEAL_NOW="${NOW:-}"
export MERGESEAL_REV="${REV:-HEAD}"
export MERGESEAL_BASE="${BASE:-}"
export MERGESEAL_JWKS="${ISSUER_JWKS:-}"
export MERGESEAL_HOST="${HOST:-cli}"
export MERGESEAL_AGENT_ID="${AGENT_ID:-}"
export MERGESEAL_ISSUED_AT="${ISSUED_AT:-}"
export MERGESEAL_FRESH_UNTIL="${FRESH_UNTIL:-}"
export MERGESEAL_EXPIRES_AT="${EXPIRES_AT:-}"
export MERGESEAL_FRESH_WINDOW="${FRESH_WINDOW:-86400000}"
if [ -n "${REPO:-}" ]; then
	export MERGESEAL_REPO="$REPO"
elif [ -n "${BITBUCKET_CLONE_DIR:-}" ]; then
	export MERGESEAL_REPO="$BITBUCKET_CLONE_DIR"
fi
export MERGESEAL_HOLD="false"
export MERGESEAL_LABEL=""

if [ "$MERGESEAL_OIDC" = "true" ]; then
	if [ -z "${BITBUCKET_STEP_OIDC_TOKEN:-}" ]; then
		RESULT_SUMMARY="keyless OIDC signing needs BITBUCKET_STEP_OIDC_TOKEN"
		mergeseal_finish 2
	fi
	export MERGESEAL_OIDC_TOKEN="$BITBUCKET_STEP_OIDC_TOKEN"
	unset BITBUCKET_STEP_OIDC_TOKEN
	export MERGESEAL_OIDC_ISS_PREFIX="https://api.bitbucket.org/"
	if [ -n "${OIDC_AUDIENCE:-}" ]; then
		export MERGESEAL_OIDC_AUDIENCE="$OIDC_AUDIENCE"
	fi
fi

if [ -n "${BITBUCKET_CLONE_DIR:-}" ] && [ -d "$BITBUCKET_CLONE_DIR" ]; then
	cd "$BITBUCKET_CLONE_DIR"
elif [ -n "${MERGESEAL_REPO:-}" ] && [ -d "$MERGESEAL_REPO" ]; then
	cd "$MERGESEAL_REPO"
fi

mergeseal_run

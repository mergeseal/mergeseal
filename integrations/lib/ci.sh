#!/usr/bin/env bash
# Shared verify, seal, and gate steps for GitHub Actions and Bitbucket Pipelines.
# The OIDC token and the private key are bearer secrets. This file never prints them.
# Verification of a seal does not open a socket.
#
# Copyright 2026 MergeSeal.

if [ -n "${MERGESEAL_CI_LIB:-}" ]; then
	return 0
fi
MERGESEAL_CI_LIB=1

RESULT_OK=false
RESULT_SUMMARY=""
RESULT_TOKEN=""
RESULT_PUBLIC_KEY=""
RESULT_OIDC_SUBJECT=""
RESULT_OIDC_ISSUER=""
RESULT_CERT_IDENTITY=""
RESULT_CERT_ISSUER=""
RESULT_BUNDLE=""
RESULT_EXIT=0
RESULT_BADGE=""
MERGESEAL_ENFORCING=true
TMP_FILES=()

cleanup_ci() {
	if [ "${#TMP_FILES[@]}" -gt 0 ]; then
		rm -f -- "${TMP_FILES[@]}"
	fi
	unset MERGESEAL_KEY
	unset MERGESEAL_PRIVATE_KEY
	unset MERGESEAL_OIDC_TOKEN
}
trap cleanup_ci EXIT

mergeseal_tmp() {
	local file
	file="$(mktemp)"
	chmod 600 "$file"
	TMP_FILES+=("$file")
	printf '%s' "$file"
}

mergeseal_output() {
	local name="$1"
	local value="$2"
	if [ -z "${GITHUB_OUTPUT:-}" ]; then
		return 0
	fi
	if [[ "$value" == *$'\n'* ]]; then
		{
			printf '%s<<MERGESEAL_EOF\n' "$name"
			printf '%s\n' "$value"
			printf 'MERGESEAL_EOF\n'
		} >>"$GITHUB_OUTPUT"
		return 0
	fi
	printf '%s=%s\n' "$name" "$value" >>"$GITHUB_OUTPUT"
}

mergeseal_finish() {
	local code="$1"
	RESULT_EXIT="$code"
	mergeseal_output ok "$RESULT_OK"
	mergeseal_output summary "$RESULT_SUMMARY"
	mergeseal_output token "$RESULT_TOKEN"
	mergeseal_output public-key "$RESULT_PUBLIC_KEY"
	mergeseal_output oidc-subject "$RESULT_OIDC_SUBJECT"
	mergeseal_output oidc-issuer "$RESULT_OIDC_ISSUER"
	mergeseal_output certificate-identity "$RESULT_CERT_IDENTITY"
	mergeseal_output certificate-oidc-issuer "$RESULT_CERT_ISSUER"
	mergeseal_output bundle "$RESULT_BUNDLE"
	mergeseal_output exit-code "$RESULT_EXIT"
	mergeseal_output badge "$RESULT_BADGE"
	if [ -n "${MERGESEAL_RESULT:-}" ]; then
		RESULT_OK="$RESULT_OK" \
			RESULT_SUMMARY="$RESULT_SUMMARY" \
			RESULT_TOKEN="$RESULT_TOKEN" \
			RESULT_PUBLIC_KEY="$RESULT_PUBLIC_KEY" \
			RESULT_OIDC_SUBJECT="$RESULT_OIDC_SUBJECT" \
			RESULT_OIDC_ISSUER="$RESULT_OIDC_ISSUER" \
			RESULT_CERT_IDENTITY="$RESULT_CERT_IDENTITY" \
			RESULT_CERT_ISSUER="$RESULT_CERT_ISSUER" \
			RESULT_BUNDLE="$RESULT_BUNDLE" \
			RESULT_EXIT="$RESULT_EXIT" \
			RESULT_BADGE="$RESULT_BADGE" \
			MERGESEAL_COMMAND="${MERGESEAL_COMMAND:-}" \
			node "$MERGESEAL_LIB_DIR/ci.mjs" write-result "$MERGESEAL_RESULT"
	fi
	if [ "$RESULT_OK" = "true" ]; then
		printf 'mergeseal: ok\n'
		if [ "${MERGESEAL_COMMAND:-}" = "seal" ] && [ -n "$RESULT_TOKEN" ]; then
			printf '%s\n' "$RESULT_TOKEN"
		fi
	else
		printf 'mergeseal: %s\n' "${RESULT_SUMMARY:-failed}"
	fi
	exit "$code"
}

mergeseal_usage() {
	RESULT_OK=false
	RESULT_SUMMARY="$1"
	mergeseal_finish 2
}

mergeseal_u64() {
	local name="$1"
	local value="$2"
	if [[ ! "$value" =~ ^[0-9]+$ ]]; then
		mergeseal_usage "${name} must be a millisecond count"
	fi
}

# External checkouts do not contain dist/cli.js. Walk a fixed list and stop
# at the first CLI that is actually present.
mergeseal_cli() {
	if [ -n "${MERGESEAL_NODE_CLI:-}" ]; then
		node "$MERGESEAL_NODE_CLI" "$@"
	elif [ -f dist/cli.js ]; then
		node dist/cli.js "$@"
	elif [ -n "${GITHUB_ACTION_PATH:-}" ] && [ -f "$GITHUB_ACTION_PATH/dist/cli.js" ]; then
		node "$GITHUB_ACTION_PATH/dist/cli.js" "$@"
	elif [ -n "${GITHUB_ACTION_PATH:-}" ] && [ -f "$GITHUB_ACTION_PATH/../../../dist/cli.js" ]; then
		node "$GITHUB_ACTION_PATH/../../../dist/cli.js" "$@"
	elif [ -f /opt/mergeseal/dist/cli.js ]; then
		node /opt/mergeseal/dist/cli.js "$@"
	elif command -v mergeseal >/dev/null 2>&1; then
		mergeseal "$@"
	else
		npx --yes mergeseal@0.4.0 "$@"
	fi
}

# Label helpers ship in the action checkout. A consumer workspace often has
# neither dist/cli.js nor dist/coding/hold.js.
mergeseal_hold_module() {
	if [ -f dist/coding/hold.js ]; then
		printf '%s\n' "$PWD/dist/coding/hold.js"
		return 0
	fi
	if [ -n "${GITHUB_ACTION_PATH:-}" ] && [ -f "$GITHUB_ACTION_PATH/../../../dist/coding/hold.js" ]; then
		printf '%s\n' "$GITHUB_ACTION_PATH/../../../dist/coding/hold.js"
		return 0
	fi
	if [ -f /opt/mergeseal/dist/coding/hold.js ]; then
		printf '%s\n' "/opt/mergeseal/dist/coding/hold.js"
		return 0
	fi
	if [ -n "${GITHUB_ACTION_PATH:-}" ] && [ -f "$GITHUB_ACTION_PATH/../../../integrations/lib/hold.mjs" ]; then
		printf '%s\n' "$GITHUB_ACTION_PATH/../../../integrations/lib/hold.mjs"
		return 0
	fi
	if [ -f integrations/lib/hold.mjs ]; then
		printf '%s\n' "$PWD/integrations/lib/hold.mjs"
		return 0
	fi
	echo "mergeseal: missing hold helper" >&2
	return 2
}

mergeseal_field() {
	node "$MERGESEAL_LIB_DIR/ci.mjs" field "$1" "$2"
}

# GitHub overrides this to request an OIDC token. Bitbucket sets the token first.
mergeseal_before_seal() {
	return 0
}

mergeseal_prepare() {
	local command="${MERGESEAL_COMMAND:-gate}"
	local enforce="${MERGESEAL_ENFORCE:-true}"
	local warn="${MERGESEAL_WARN_ONLY:-false}"
	case "$command" in
	gate | verify | seal) ;;
	*) mergeseal_usage "command must be gate, verify, or seal" ;;
	esac
	case "$enforce" in
	true | false) ;;
	*) mergeseal_usage "enforce must be true or false" ;;
	esac
	case "$warn" in
	true | false) ;;
	*) mergeseal_usage "warn-only must be true or false" ;;
	esac
	if [ "$enforce" = "true" ] && [ "$warn" = "true" ]; then
		mergeseal_usage "enforce and warn-only cannot both be true"
	fi
	if [ "$enforce" = "false" ] || [ "$warn" = "true" ]; then
		MERGESEAL_ENFORCING=false
	else
		MERGESEAL_ENFORCING=true
	fi
	MERGESEAL_COMMAND="$command"
	local oidc="${MERGESEAL_OIDC:-false}"
	local keyless="${MERGESEAL_KEYLESS:-false}"
	case "$oidc" in
	true | false) ;;
	*) mergeseal_usage "oidc must be true or false" ;;
	esac
	case "$keyless" in
	true | false) ;;
	*) mergeseal_usage "keyless must be true or false" ;;
	esac
	if [ "$oidc" = "true" ] && [ "$command" != "seal" ]; then
		mergeseal_usage "oidc signing applies to seal"
	fi
	local hold="${MERGESEAL_HOLD:-false}"
	case "$hold" in
	true | false) ;;
	*) mergeseal_usage "hold must be true or false" ;;
	esac
	if [ "$command" != "gate" ] && { [ "$hold" = "true" ] || [ "${MERGESEAL_LABEL:-}" = "true" ]; }; then
		mergeseal_usage "hold and label apply to gate"
	fi
}

mergeseal_clock() {
	local now="${MERGESEAL_NOW:-}"
	if [ -z "$now" ]; then
		now="$(node "$MERGESEAL_LIB_DIR/ci.mjs" now)"
	fi
	mergeseal_u64 now "$now"
	local issued="${MERGESEAL_ISSUED_AT:-$now}"
	mergeseal_u64 issued-at "$issued"
	local window="${MERGESEAL_FRESH_WINDOW:-86400000}"
	mergeseal_u64 fresh-window "$window"
	if [ "$window" = "0" ]; then
		mergeseal_usage "fresh-window must be greater than 0"
	fi
	local fresh="${MERGESEAL_FRESH_UNTIL:-}"
	if [ -z "$fresh" ]; then
		fresh="$(node "$MERGESEAL_LIB_DIR/ci.mjs" add "$now" "$window")"
	fi
	mergeseal_u64 fresh-until "$fresh"
	local expires="${MERGESEAL_EXPIRES_AT:-$fresh}"
	mergeseal_u64 expires-at "$expires"
	CLOCK_NOW="$now"
	CLOCK_ISSUED="$issued"
	CLOCK_FRESH="$fresh"
	CLOCK_EXPIRES="$expires"
}

mergeseal_apply_code() {
	local code="$1"
	if [ "$code" -eq 2 ]; then
		return 2
	fi
	if [ "$code" -ne 0 ] && [ "$MERGESEAL_ENFORCING" = "true" ]; then
		return "$code"
	fi
	return 0
}

mergeseal_read_summary() {
	local file="$1"
	local summary
	summary="$(mergeseal_field "$file" summary)"
	if [ -z "$summary" ]; then
		summary="$(mergeseal_field "$file" error)"
	fi
	if [ -z "$summary" ]; then
		summary="$(mergeseal_field "$file" reason)"
	fi
	printf '%s' "$summary"
}

mergeseal_gate() {
	local out code summary ok
	out="$(mergeseal_tmp)"
	local -a args=(gate "--rev=${MERGESEAL_REV:-HEAD}" --json)
	if [ "$MERGESEAL_ENFORCING" = "false" ]; then
		args+=(--warn-only)
	fi
	if [ -n "${MERGESEAL_BASE:-}" ]; then
		args+=("--base=${MERGESEAL_BASE}")
	fi
	if [ -n "${MERGESEAL_NOW:-}" ]; then
		args+=("--now=${MERGESEAL_NOW}")
	fi
	if [ -n "${MERGESEAL_JWKS:-}" ] && [ -f "$MERGESEAL_JWKS" ]; then
		args+=("--issuer-jwks=${MERGESEAL_JWKS}")
	fi
	set +e
	mergeseal_cli "${args[@]}" >"$out"
	code=$?
	set -e
	ok="$(mergeseal_field "$out" ok)"
	summary="$(mergeseal_read_summary "$out")"
	RESULT_BADGE="$(mergeseal_field "$out" badge)"
	RESULT_OK="$ok"
	if [ -z "$RESULT_OK" ]; then
		RESULT_OK=false
	fi
	RESULT_SUMMARY="${summary:-gate failed}"
	local exit_code=0
	if [ "$code" -eq 2 ]; then
		exit_code=2
	elif [ "$code" -ne 0 ] && [ "$MERGESEAL_ENFORCING" = "true" ]; then
		exit_code="$code"
	fi
	if [ "${MERGESEAL_KEYLESS:-false}" = "true" ]; then
		if [ "$RESULT_OK" != "true" ] || [ "$code" -ne 0 ]; then
			printf 'mergeseal: keyless signing skipped because the offline gate did not pass\n' >&2
		else
			mergeseal_keyless_seal "$out" || return $?
		fi
	fi
	return "$exit_code"
}

mergeseal_keyless_seal() {
	local payload="$1"
	if [ ! -s "$payload" ]; then
		mergeseal_usage "keyless signing needs a payload file"
	fi
	local dest="${MERGESEAL_BUNDLE_OUT:-}"
	if [ -z "$dest" ]; then
		dest="$(mergeseal_tmp)"
	fi
	local result code
	result="$(mergeseal_tmp)"
	set +e
	mergeseal_cli keyless seal --payload-file="$payload" --out="$dest" --json >"$result"
	code=$?
	set -e
	if [ "$code" -ne 0 ]; then
		RESULT_OK=false
		RESULT_SUMMARY="$(mergeseal_read_summary "$result")"
		RESULT_SUMMARY="${RESULT_SUMMARY:-keyless seal failed}"
		return "$code"
	fi
	RESULT_OK=true
	RESULT_SUMMARY="sealed"
	RESULT_CERT_IDENTITY="$(mergeseal_field "$result" certificateIdentity)"
	RESULT_CERT_ISSUER="$(mergeseal_field "$result" certificateOidcIssuer)"
	RESULT_BUNDLE="$dest"
	return 0
}

mergeseal_keyless_verify() {
	local bundle="${MERGESEAL_BUNDLE:-}"
	local root="${MERGESEAL_FULCIO_ROOT:-}"
	local identity="${MERGESEAL_CERTIFICATE_IDENTITY:-}"
	local pattern="${MERGESEAL_CERTIFICATE_IDENTITY_REGEXP:-}"
	if [ -z "$bundle" ] || [ -z "$root" ]; then
		mergeseal_usage "keyless verify needs a bundle and a fulcio root"
	fi
	if [ -n "$identity" ] && [ -n "$pattern" ]; then
		mergeseal_usage "pass certificate-identity or certificate-identity-regexp"
	fi
	if [ -z "$identity" ] && [ -z "$pattern" ]; then
		mergeseal_usage "pass certificate-identity or certificate-identity-regexp"
	fi
	mergeseal_clock
	local -a args=(keyless verify "--bundle=$bundle" "--fulcio-root=$root" "--now=$CLOCK_NOW" --json)
	if [ -n "$identity" ]; then
		args+=("--certificate-identity=$identity")
	else
		args+=("--certificate-identity-regexp=$pattern")
	fi
	if [ -n "${MERGESEAL_CERTIFICATE_OIDC_ISSUER:-}" ]; then
		args+=("--certificate-oidc-issuer=${MERGESEAL_CERTIFICATE_OIDC_ISSUER}")
	fi
	local out code ok
	out="$(mergeseal_tmp)"
	set +e
	mergeseal_cli "${args[@]}" >"$out"
	code=$?
	set -e
	ok="$(mergeseal_field "$out" ok)"
	RESULT_CERT_IDENTITY="$(mergeseal_field "$out" certificateIdentity)"
	RESULT_CERT_ISSUER="$(mergeseal_field "$out" certificateOidcIssuer)"
	RESULT_BUNDLE="$bundle"
	if [ "$ok" = "true" ]; then
		RESULT_OK=true
		RESULT_SUMMARY="verified"
		return 0
	fi
	RESULT_OK=false
	RESULT_SUMMARY="$(mergeseal_read_summary "$out")"
	RESULT_SUMMARY="${RESULT_SUMMARY:-reject}"
	mergeseal_apply_code "$code"
}

mergeseal_verify() {
	if [ "${MERGESEAL_KEYLESS:-false}" = "true" ]; then
		mergeseal_keyless_verify
		return
	fi
	local token="${MERGESEAL_TOKEN:-}"
	local key="${MERGESEAL_PUBLIC_KEY:-}"
	local repo="${MERGESEAL_REPO:-${BITBUCKET_CLONE_DIR:-${GITHUB_WORKSPACE:-$PWD}}}"
	local rev="${MERGESEAL_REV:-HEAD}"
	if [ -z "$key" ]; then
		mergeseal_usage "verify needs a public key"
	fi
	if [ -z "$token" ]; then
		local tout code
		tout="$(mergeseal_tmp)"
		set +e
		mergeseal_cli portable trailer read --repo="$repo" --rev="$rev" --json >"$tout"
		code=$?
		set -e
		if [ "$code" -ne 0 ]; then
			RESULT_OK=false
			RESULT_SUMMARY="$(mergeseal_read_summary "$tout")"
			RESULT_SUMMARY="${RESULT_SUMMARY:-missing certificate}"
			mergeseal_apply_code "$code"
			return
		fi
		token="$(mergeseal_field "$tout" token)"
	fi
	if [ -z "$token" ]; then
		RESULT_OK=false
		RESULT_SUMMARY="missing certificate"
		mergeseal_apply_code 1
		return
	fi
	mergeseal_clock
	local out code ok
	out="$(mergeseal_tmp)"
	set +e
	mergeseal_cli portable verify "$token" --now="$CLOCK_NOW" --public-key="$key" --json >"$out"
	code=$?
	set -e
	ok="$(mergeseal_field "$out" ok)"
	RESULT_OK="$ok"
	if [ "$ok" = "true" ]; then
		RESULT_SUMMARY="verified"
		return 0
	fi
	RESULT_OK=false
	RESULT_SUMMARY="$(mergeseal_read_summary "$out")"
	RESULT_SUMMARY="${RESULT_SUMMARY:-reject}"
	mergeseal_apply_code "$code"
}

mergeseal_bind_oidc() {
	if ! mergeseal_before_seal; then
		RESULT_OK=false
		RESULT_SUMMARY="${RESULT_SUMMARY:-keyless OIDC signing needs an OIDC token}"
		return 2
	fi
	if [ -z "${MERGESEAL_OIDC_TOKEN:-}" ]; then
		mergeseal_usage "keyless OIDC signing needs an OIDC token"
	fi
	if [ -n "${MERGESEAL_AGENT_ID:-}" ]; then
		mergeseal_usage "agent-id and oidc cannot both be set"
	fi
	local claims agent
	claims="$(mergeseal_tmp)"
	if ! node "$MERGESEAL_LIB_DIR/ci.mjs" oidc "$claims"; then
		unset MERGESEAL_OIDC_TOKEN
		RESULT_OK=false
		RESULT_SUMMARY="OIDC token was rejected"
		return 2
	fi
	unset MERGESEAL_OIDC_TOKEN
	RESULT_OIDC_ISSUER="$(mergeseal_field "$claims" iss)"
	RESULT_OIDC_SUBJECT="$(mergeseal_field "$claims" sub)"
	agent="$(mergeseal_field "$claims" agentId)"
	if [ -z "$agent" ] || [ -z "$RESULT_OIDC_SUBJECT" ]; then
		mergeseal_usage "OIDC token did not yield a subject"
	fi
	MERGESEAL_AGENT_ID="$agent"
}

mergeseal_mint_key() {
	local keyfile priv public
	keyfile="$(mergeseal_tmp)"
	if ! mergeseal_cli keygen --json >"$keyfile"; then
		mergeseal_usage "keygen failed"
	fi
	priv="$(mergeseal_tmp)"
	if ! public="$(node "$MERGESEAL_LIB_DIR/ci.mjs" extract-key "$keyfile" "$priv")"; then
		rm -f "$priv" "$keyfile"
		mergeseal_usage "keygen failed"
	fi
	RESULT_PUBLIC_KEY="$public"
	export MERGESEAL_KEY="$(cat "$priv")"
	rm -f "$priv" "$keyfile"
	if [ -z "${MERGESEAL_KEY:-}" ] || [ -z "$RESULT_PUBLIC_KEY" ]; then
		unset MERGESEAL_KEY
		mergeseal_usage "keygen failed"
	fi
}

mergeseal_seal() {
	if [ "${MERGESEAL_KEYLESS:-false}" = "true" ]; then
		mergeseal_keyless_seal "${MERGESEAL_PAYLOAD:-}"
		return
	fi
	local host="${MERGESEAL_HOST:-cli}"
	case "$host" in
	cursor | claude-code | codex | windsurf | cli) ;;
	*) mergeseal_usage "host must be cursor, claude-code, codex, windsurf, or cli" ;;
	esac
	if [ "${MERGESEAL_OIDC:-false}" = "true" ]; then
		mergeseal_bind_oidc || return $?
	elif [ -z "${MERGESEAL_AGENT_ID:-}" ]; then
		mergeseal_usage "seal needs an agent-id or oidc"
	fi
	if [ -n "${MERGESEAL_PRIVATE_KEY:-}" ]; then
		export MERGESEAL_KEY="$MERGESEAL_PRIVATE_KEY"
		unset MERGESEAL_PRIVATE_KEY
	elif [ -z "${MERGESEAL_KEY:-}" ]; then
		if [ "${MERGESEAL_OIDC:-false}" != "true" ]; then
			mergeseal_usage "seal needs a private key or oidc"
		fi
		mergeseal_mint_key
	fi
	mergeseal_clock
	local out code token
	out="$(mergeseal_tmp)"
	set +e
	mergeseal_cli portable hook emit \
		--host="$host" \
		--agent-id="$MERGESEAL_AGENT_ID" \
		--issued-at="$CLOCK_ISSUED" \
		--fresh-until="$CLOCK_FRESH" \
		--expires-at="$CLOCK_EXPIRES" \
		--json >"$out"
	code=$?
	set -e
	unset MERGESEAL_KEY
	if [ "$code" -ne 0 ]; then
		RESULT_OK=false
		RESULT_SUMMARY="$(mergeseal_read_summary "$out")"
		RESULT_SUMMARY="${RESULT_SUMMARY:-seal failed}"
		mergeseal_apply_code "$code"
		return
	fi
	token="$(mergeseal_field "$out" token)"
	if [ -z "$token" ]; then
		RESULT_OK=false
		RESULT_SUMMARY="seal failed"
		mergeseal_apply_code 1
		return
	fi
	RESULT_OK=true
	RESULT_TOKEN="$token"
	RESULT_SUMMARY="sealed"
	return 0
}

mergeseal_run() {
	mergeseal_prepare
	local code=0
	case "$MERGESEAL_COMMAND" in
	gate) mergeseal_gate || code=$? ;;
	verify) mergeseal_verify || code=$? ;;
	seal) mergeseal_seal || code=$? ;;
	*) mergeseal_usage "command must be gate, verify, or seal" ;;
	esac
	mergeseal_finish "$code"
}

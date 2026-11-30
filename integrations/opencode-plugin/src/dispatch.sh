#!/bin/sh
# Git hook dispatcher for mergeseal-opencode.
# Repository hooks keep their own exit status. MergeSeal failures exit 0.

hook_name=${1:-}
if [ "$#" -gt 0 ]; then
	shift
fi

case "$hook_name" in
applypatch-msg | pre-applypatch | post-applypatch | pre-commit | pre-merge-commit | prepare-commit-msg | commit-msg | post-commit | pre-rebase | post-checkout | post-merge | pre-push | pre-receive | update | proc-receive | post-receive | post-update | reference-transaction | push-to-checkout | pre-auto-gc | post-rewrite | sendemail-validate | fsmonitor-watchman | p4-changelist | p4-prepare-changelist | p4-post-changelist | p4-pre-submit | post-index-change) ;;
*)
	exit 0
	;;
esac

our_dir() {
	if [ -n "${MERGESEAL_HOOKS_DIR:-}" ]; then
		(CDPATH= cd -- "$MERGESEAL_HOOKS_DIR" && pwd)
		return
	fi
	(CDPATH= cd -- "$(dirname "$0")" && pwd)
}

canon() {
	if readlink -f "$1" >/dev/null 2>&1; then
		readlink -f "$1"
		return
	fi
	printf '%s\n' "$1"
}

previous_dir() {
	if [ -n "${MERGESEAL_PREVIOUS_HOOKS:-}" ]; then
		prev=$MERGESEAL_PREVIOUS_HOOKS
		case "$prev" in
		/*)
			printf '%s\n' "$prev"
			;;
		*)
			top=$(env -u GIT_CONFIG_COUNT git rev-parse --show-toplevel 2>/dev/null) || return 1
			printf '%s\n' "$top/$prev"
			;;
		esac
		return 0
	fi
	raw=$(env -u GIT_CONFIG_COUNT git rev-parse --path-format=absolute --git-path hooks 2>/dev/null) ||
		raw=$(env -u GIT_CONFIG_COUNT git rev-parse --git-path hooks 2>/dev/null) ||
		return 1
	case "$raw" in
	/*)
		printf '%s\n' "$raw"
		;;
	*)
		printf '%s\n' "$(pwd)/$raw"
		;;
	esac
}

run_real() {
	name=$1
	shift
	base=$(previous_dir) || return 0
	path=$base/$name
	if [ ! -f "$path" ] || [ ! -x "$path" ]; then
		return 0
	fi
	ours=$(our_dir) || return 0
	realdir=$(CDPATH= cd -- "$(dirname "$path")" && pwd) || return 0
	if [ "$realdir" = "$ours" ]; then
		return 0
	fi
	self=$(canon "$0") || return 0
	target=$(canon "$path") || return 0
	if [ "$target" = "$self" ]; then
		return 0
	fi
	"$path" "$@"
}

if [ "$hook_name" != "commit-msg" ]; then
	run_real "$hook_name" "$@"
	exit $?
fi

run_real commit-msg "$@"
status=$?
if [ "$status" -ne 0 ]; then
	exit "$status"
fi

# Listed in opencode.json, the seal is on. OPENCODE_MERGESEAL=0 turns it off.
case "${OPENCODE_MERGESEAL:-1}" in
0)
	exit 0
	;;
esac

command -v mergeseal >/dev/null 2>&1 || exit 0

# portable hook emit reads MERGESEAL_KEY. Keyless OIDC signing is a different
# command and does not print this trailer. A missing key skips the seal.
if [ -z "${MERGESEAL_KEY:-}" ]; then
	exit 0
fi

message=${1:-}
if [ -z "$message" ] || [ ! -f "$message" ]; then
	exit 0
fi

agent_id=${MERGESEAL_AGENT_ID:-opencode}
case "$agent_id" in
[A-Za-z0-9]*) ;;
*)
	agent_id=opencode
	;;
esac
case "$agent_id" in
*[!A-Za-z0-9._:-]*)
	agent_id=opencode
	;;
esac
if [ "${#agent_id}" -gt 128 ]; then
	agent_id=opencode
fi

now_ms=$(date +%s%3N 2>/dev/null || true)
case "$now_ms" in
"" | *[!0-9]*)
	now_ms=$(date +%s 2>/dev/null || true)000
	;;
esac
case "$now_ms" in
"" | *[!0-9]*)
	exit 0
	;;
esac
fresh_ms=$((now_ms + 86400000))
exp_ms=$((now_ms + 604800000))

token=$(
	mergeseal portable hook emit \
		--host cli \
		--agent-id "$agent_id" \
		--issued-at "$now_ms" \
		--fresh-until "$fresh_ms" \
		--expires-at "$exp_ms"
) || exit 0

case "$token" in
*.*) ;;
*)
	exit 0
	;;
esac
if [ "${#token}" -gt 131072 ]; then
	exit 0
fi
prefix=${token%%.*}
rest=${token#*.}
case "$prefix" in
ac1 | acp | acg) ;;
*)
	exit 0
	;;
esac
if [ -z "$rest" ] || [ "$rest" = "$token" ]; then
	exit 0
fi
case "$rest" in
*[!A-Za-z0-9_-]*)
	exit 0
	;;
esac

git interpret-trailers \
	--if-exists replace \
	--trailer "Agent-Certificate-Portable: $token" \
	--in-place "$message" || exit 0

exit 0

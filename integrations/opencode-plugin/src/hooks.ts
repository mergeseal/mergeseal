/**
 * Temp hooks directory. `commit-msg` seals. Every other name proxies the repo hook
 * so `core.hooksPath` does not hide hooks the repository already installed.
 */

import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

/** Hook names Git looks up by filename. A missing proxy would skip that repo hook. */
export const GIT_HOOK_NAMES = [
	"applypatch-msg",
	"pre-applypatch",
	"post-applypatch",
	"pre-commit",
	"pre-merge-commit",
	"prepare-commit-msg",
	"commit-msg",
	"post-commit",
	"pre-rebase",
	"post-checkout",
	"post-merge",
	"pre-push",
	"pre-receive",
	"update",
	"proc-receive",
	"post-receive",
	"post-update",
	"reference-transaction",
	"push-to-checkout",
	"pre-auto-gc",
	"post-rewrite",
	"sendemail-validate",
	"fsmonitor-watchman",
	"p4-changelist",
	"p4-prepare-changelist",
	"p4-post-changelist",
	"p4-pre-submit",
	"post-index-change",
] as const;

export function installSealHooks(hooksDir: string): void {
	mkdirSync(hooksDir, { recursive: true, mode: 0o700 });
	chmodSync(hooksDir, 0o700);
	writeExecutable(
		`${hooksDir}/dispatch`,
		readFileSync(new URL("./dispatch.sh", import.meta.url), "utf8"),
	);
	for (const name of GIT_HOOK_NAMES) {
		writeExecutable(`${hooksDir}/${name}`, wrapperSource(name));
	}
}

function wrapperSource(name: (typeof GIT_HOOK_NAMES)[number]): string {
	return `#!/bin/sh
dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd) || exit 0
exec "$dir/dispatch" ${name} "$@"
`;
}

function writeExecutable(path: string, source: string): void {
	const text = source.endsWith("\n") ? source : `${source}\n`;
	writeFileSync(path, text, { mode: 0o700 });
	chmodSync(path, 0o700);
}

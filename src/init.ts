/**
 * Copy the Cursor rule and skill into a repository.
 * Reads only the package files. No account, no API key, no network call.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const PACKAGE_ROOT = fileURLToPath(new URL("..", import.meta.url));

export const INIT_FILES = [
	{
		source: "templates/cursor-mergeseal.mdc",
		target: ".cursor/rules/mergeseal.mdc",
	},
	{
		source: "skills/mergeseal/SKILL.md",
		target: ".cursor/skills/mergeseal/SKILL.md",
	},
] as const;

export function readInitFile(source: string): Buffer {
	const path = join(PACKAGE_ROOT, source);
	if (!existsSync(path)) {
		throw new Error(`missing template ${source}`);
	}
	return readFileSync(path);
}

export function installMergeSeal(repo: string): string[] {
	const wrote: string[] = [];
	for (const file of INIT_FILES) {
		const target = join(repo, file.target);
		mkdirSync(dirname(target), { recursive: true });
		writeFileSync(target, readInitFile(file.source));
		wrote.push(file.target);
	}
	return wrote;
}

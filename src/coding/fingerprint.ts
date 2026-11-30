/**
 * Canonical tree/patch fingerprint of a diff.
 * Index lines and hunk offsets are removed, so the same changed files
 * still match after a squash or rebase. The commit SHA is not an input.
 */

import { compareBytes } from "../v1_1/bytes.js";
import { sha256 } from "../v1_1/domain.js";

const HUNK = /^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@(.*)$/;

export function patchFingerprint(diff: Uint8Array): Uint8Array {
	const text = Buffer.from(diff).toString("latin1");
	const files = splitFiles(text);
	const paths: string[] = [];
	const hashes: Uint8Array[] = [];
	for (const file of files) {
		const path = pathOf(file);
		if (path !== undefined) {
			paths.push(path);
		}
		hashes.push(sha256([latin1(canonicalize(file))]));
	}
	paths.sort();
	hashes.sort(compareBytes);
	return sha256([latin1(`${paths.join("\n")}\n`), ...hashes]);
}

/** Paths on the `b/` side of each `diff --git` file, in file order. */
export function changedPaths(diff: Uint8Array): string[] {
	const text = Buffer.from(diff).toString("latin1");
	const paths: string[] = [];
	for (const file of splitFiles(text)) {
		const path = pathOf(file);
		if (path !== undefined) {
			paths.push(path);
		}
	}
	return paths;
}

function splitFiles(text: string): string[] {
	const lines = text.split("\n");
	const files: string[][] = [];
	let current: string[] | undefined;
	for (const line of lines) {
		if (line.startsWith("diff --git ")) {
			current = [];
			files.push(current);
		}
		if (current === undefined) {
			continue;
		}
		current.push(line);
	}
	return files.map((file) => file.join("\n"));
}

function canonicalize(file: string): string {
	const lines = file.split("\n");
	const kept: string[] = [];
	for (let index = 0; index < lines.length; index += 1) {
		const line = lines[index] ?? "";
		if (index === lines.length - 1 && line.length === 0) {
			continue;
		}
		if (line.startsWith("index ")) {
			continue;
		}
		kept.push(rewriteHunk(line));
	}
	return `${kept.join("\n")}\n`;
}

function rewriteHunk(line: string): string {
	const match = HUNK.exec(line);
	if (match === null) {
		return line;
	}
	return `@@ -0,0 +0,0 @@${match[1] ?? ""}`;
}

function pathOf(file: string): string | undefined {
	const line = file.split("\n")[0] ?? "";
	if (!line.startsWith("diff --git ")) {
		return undefined;
	}
	const rest = line.slice("diff --git ".length);
	const marker = " b/";
	const index = rest.lastIndexOf(marker);
	if (!rest.startsWith("a/") || index < 2) {
		return undefined;
	}
	return rest.slice(index + marker.length);
}

function latin1(text: string): Uint8Array {
	return Uint8Array.from(Buffer.from(text, "latin1"));
}

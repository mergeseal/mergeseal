/**
 * Canonical local git views. The hook and the gate hash the same bytes.
 */

import { spawnSync } from "node:child_process";

import { utf8 } from "../v1_1/bytes.js";
import { sha256 } from "../v1_1/domain.js";
import { EMPTY_TREE } from "./domain.js";
import { patchFingerprint } from "./fingerprint.js";
import { globMatch } from "./glob.js";

const CONFIG = [
	"-c",
	"core.quotePath=false",
	"-c",
	"diff.mnemonicPrefix=false",
	"-c",
	"diff.renames=false",
	"-c",
	"core.abbrev=40",
];

const DIFF = [
	"--no-renames",
	"--binary",
	"--no-color",
	"--no-ext-diff",
	"--unified=0",
];

// A root commit is diffed against the empty tree, so stdout is the whole
// tree. spawnSync's 1 MiB default kills that diff and the gate exits 1
// before --warn-only can turn a missing certificate into exit 0.
const GIT_MAX_BUFFER = 1024 * 1024 * 1024;

export type FileStat = {
	readonly file: string;
	readonly insertions: number;
	readonly deletions: number;
};

export type WorkView = {
	readonly diff: Uint8Array;
	readonly diffDigest: Uint8Array;
	readonly treeOid: string;
	readonly treeDigest: Uint8Array;
	readonly files: readonly string[];
	readonly insertions: number;
	readonly deletions: number;
	readonly fingerprint: Uint8Array;
	readonly fileStats: readonly FileStat[];
};

export function readStaged(repo: string): WorkView {
	const diff = gitBytes(repo, ["diff", "--cached", ...DIFF]);
	const stat = gitBytes(repo, [
		"diff",
		"--cached",
		"--numstat",
		"-z",
		"--no-renames",
	]);
	const treeOid = gitText(repo, ["write-tree"]).trim();
	return viewOf(diff, stat, treeOid);
}

export function readCommit(repo: string, rev: string): WorkView {
	const parent = parentOf(repo, rev) ?? EMPTY_TREE;
	return readRange(repo, parent, rev);
}

export function readRange(repo: string, parent: string, rev: string): WorkView {
	const diff = gitBytes(repo, ["diff", ...DIFF, parent, rev]);
	const stat = gitBytes(repo, [
		"diff",
		"--numstat",
		"-z",
		"--no-renames",
		parent,
		rev,
	]);
	const treeOid = gitText(repo, ["rev-parse", `${rev}^{tree}`]).trim();
	return viewOf(diff, stat, treeOid);
}

export function parentOf(repo: string, rev: string): string | undefined {
	const result = spawnGit(repo, ["rev-parse", "--verify", `${rev}^`]);
	if (result.status !== 0) {
		return undefined;
	}
	return result.stdout.toString("utf8").trim();
}

export function commitMessage(repo: string, rev: string): string {
	return gitText(repo, ["log", "-1", "--format=%B", rev]);
}

export function revList(repo: string, base: string, head: string): string[] {
	const text = gitText(repo, ["rev-list", "--reverse", `${base}..${head}`]);
	return text
		.split("\n")
		.map((line) => line.trim())
		.filter((line) => line.length > 0);
}

export function headOid(repo: string, rev: string): string {
	return gitText(repo, ["rev-parse", "--verify", rev]).trim();
}

export function showFile(repo: string, spec: string): string | undefined {
	const result = spawnGit(repo, [...CONFIG, "show", spec]);
	if (result.status !== 0) {
		return undefined;
	}
	return result.stdout.toString("utf8");
}

export function scopeWork(work: WorkView, pattern: string): WorkView {
	const fileStats = work.fileStats.filter((stat) =>
		globMatch(pattern, stat.file),
	);
	let insertions = 0;
	let deletions = 0;
	const files: string[] = [];
	for (const stat of fileStats) {
		files.push(stat.file);
		insertions += stat.insertions;
		deletions += stat.deletions;
	}
	const diff = filterDiff(work.diff, new Set(files));
	return {
		diff,
		diffDigest: sha256([diff]),
		treeOid: work.treeOid,
		treeDigest: work.treeDigest,
		files,
		insertions,
		deletions,
		fingerprint: patchFingerprint(diff),
		fileStats,
	};
}

export function sameView(left: WorkView, right: WorkView): boolean {
	return (
		bytesEqual(left.diffDigest, right.diffDigest) &&
		bytesEqual(left.treeDigest, right.treeDigest)
	);
}

function viewOf(diff: Uint8Array, stat: Uint8Array, treeOid: string): WorkView {
	const counted = parseNumstat(stat);
	const fileStats = [...counted.fileStats].sort((left, right) =>
		left.file < right.file ? -1 : left.file > right.file ? 1 : 0,
	);
	return {
		diff,
		diffDigest: sha256([diff]),
		treeOid,
		treeDigest: sha256([utf8(treeOid)]),
		files: fileStats.map((stat) => stat.file),
		insertions: counted.insertions,
		deletions: counted.deletions,
		fingerprint: patchFingerprint(diff),
		fileStats,
	};
}

function parseNumstat(raw: Uint8Array): {
	files: string[];
	insertions: number;
	deletions: number;
	fileStats: FileStat[];
} {
	const files: string[] = [];
	const fileStats: FileStat[] = [];
	let insertions = 0;
	let deletions = 0;
	let offset = 0;
	while (offset < raw.length) {
		const end = raw.indexOf(0, offset);
		const stop = end === -1 ? raw.length : end;
		const record = Buffer.from(raw.subarray(offset, stop)).toString("utf8");
		offset = stop + 1;
		if (record.length === 0) {
			continue;
		}
		const first = record.indexOf("\t");
		const second = record.indexOf("\t", first + 1);
		if (first < 0 || second < 0) {
			throw new Error("git numstat record is invalid");
		}
		const added = record.slice(0, first);
		const removed = record.slice(first + 1, second);
		const path = record.slice(second + 1);
		if (path.length === 0) {
			throw new Error("git numstat path is empty");
		}
		const fileInsertions = added === "-" ? 0 : countLines(added);
		const fileDeletions = removed === "-" ? 0 : countLines(removed);
		files.push(path);
		fileStats.push({
			file: path,
			insertions: fileInsertions,
			deletions: fileDeletions,
		});
		insertions += fileInsertions;
		deletions += fileDeletions;
	}
	return { files, insertions, deletions, fileStats };
}

function filterDiff(diff: Uint8Array, files: ReadonlySet<string>): Uint8Array {
	const text = Buffer.from(diff).toString("latin1");
	if (text.length === 0 || files.size === 0) {
		return new Uint8Array();
	}
	const lines = text.split("\n");
	const chunks: string[][] = [];
	let current: string[] | undefined;
	for (const line of lines) {
		if (line.startsWith("diff --git ")) {
			current = [];
			chunks.push(current);
		}
		if (current !== undefined) {
			current.push(line);
		}
	}
	const kept = chunks.filter((chunk) => {
		const path = pathFromChunk(chunk, files);
		return path !== undefined && files.has(path);
	});
	if (kept.length === 0) {
		return new Uint8Array();
	}
	return Uint8Array.from(
		Buffer.from(kept.map((chunk) => chunk.join("\n")).join("\n"), "latin1"),
	);
}

function pathFromChunk(
	chunk: readonly string[],
	files: ReadonlySet<string>,
): string | undefined {
	const header = Buffer.from(chunk[0] ?? "", "latin1").toString("utf8");
	const fromHeader = pathFromHeader(header, files);
	if (fromHeader !== undefined) {
		return fromHeader;
	}
	for (const line of chunk) {
		const decoded = Buffer.from(line, "latin1").toString("utf8");
		const fromPlus = pathFromPlus(decoded, files);
		if (fromPlus !== undefined) {
			return fromPlus;
		}
	}
	return undefined;
}

function pathFromHeader(
	header: string,
	files: ReadonlySet<string>,
): string | undefined {
	const body = gitHeaderBody(header);
	if (body === undefined) {
		return undefined;
	}
	for (const path of files) {
		if (body === `a/${path} b/${path}`) {
			return path;
		}
	}
	return undefined;
}

function pathFromPlus(
	line: string,
	files: ReadonlySet<string>,
): string | undefined {
	if (!line.startsWith("+++ ")) {
		return undefined;
	}
	const rest = line.slice(4);
	const tab = rest.indexOf("\t");
	const body = tab === -1 ? rest : rest.slice(0, tab);
	const text = body.startsWith('"') ? unquoteGit(body) : body;
	if (text === undefined) {
		return undefined;
	}
	for (const path of files) {
		if (text === `b/${path}`) {
			return path;
		}
	}
	return undefined;
}

function gitHeaderBody(header: string): string | undefined {
	if (!header.startsWith("diff --git ")) {
		return undefined;
	}
	const rest = header.slice("diff --git ".length);
	if (!rest.startsWith('"')) {
		return rest;
	}
	const left = readQuoted(rest, 0);
	if (left === undefined || rest[left.end] !== " ") {
		return undefined;
	}
	const right = readQuoted(rest, left.end + 1);
	if (right === undefined || right.end !== rest.length) {
		return undefined;
	}
	return `${left.value} ${right.value}`;
}

function unquoteGit(text: string): string | undefined {
	const quoted = readQuoted(text, 0);
	if (quoted === undefined || quoted.end !== text.length) {
		return undefined;
	}
	return quoted.value;
}

function readQuoted(
	text: string,
	start: number,
): { readonly value: string; readonly end: number } | undefined {
	if (text[start] !== '"') {
		return undefined;
	}
	const bytes: number[] = [];
	let index = start + 1;
	while (index < text.length) {
		const ch = text[index];
		if (ch === '"') {
			return { value: Buffer.from(bytes).toString("utf8"), end: index + 1 };
		}
		if (ch !== "\\") {
			const code = ch?.codePointAt(0) ?? 0;
			if (code > 0x7f) {
				for (const byte of Buffer.from(ch ?? "", "utf8")) {
					bytes.push(byte);
				}
			} else {
				bytes.push(code);
			}
			index += ch?.length ?? 1;
			continue;
		}
		const next = text[index + 1];
		if (next === undefined) {
			return undefined;
		}
		const simple = GIT_ESCAPE.get(next);
		if (simple !== undefined) {
			bytes.push(simple);
			index += 2;
			continue;
		}
		if (next < "0" || next > "7") {
			return undefined;
		}
		let octal = "";
		let cursor = index + 1;
		while (
			cursor < text.length &&
			octal.length < 3 &&
			(text[cursor] ?? "") >= "0" &&
			(text[cursor] ?? "") <= "7"
		) {
			octal += text[cursor];
			cursor += 1;
		}
		bytes.push(Number.parseInt(octal, 8));
		index = cursor;
	}
	return undefined;
}

const GIT_ESCAPE = new Map<string, number>([
	["a", 7],
	["b", 8],
	["t", 9],
	["n", 10],
	["v", 11],
	["f", 12],
	["r", 13],
	["\\", 92],
	['"', 34],
]);

function countLines(text: string): number {
	if (!/^\d+$/.test(text)) {
		throw new Error("git numstat count is invalid");
	}
	const value = Number(text);
	if (!Number.isSafeInteger(value)) {
		throw new Error("git numstat count is too large");
	}
	return value;
}

function gitBytes(repo: string, args: string[]): Uint8Array {
	const result = spawnGit(repo, [...CONFIG, ...args]);
	if (result.status !== 0) {
		throw new Error(gitError(args, result.stderr));
	}
	return new Uint8Array(result.stdout);
}

function gitText(repo: string, args: string[]): string {
	const result = spawnGit(repo, [...CONFIG, ...args]);
	if (result.status !== 0) {
		throw new Error(gitError(args, result.stderr));
	}
	return result.stdout.toString("utf8");
}

function spawnGit(repo: string, args: string[]) {
	return spawnSync("git", ["--no-pager", ...args], {
		cwd: repo,
		encoding: "buffer",
		maxBuffer: GIT_MAX_BUFFER,
		env: {
			...process.env,
			GIT_CONFIG_NOSYSTEM: "1",
			GIT_CONFIG_GLOBAL: "/dev/null",
			GIT_PAGER: "cat",
		},
	});
}

function gitError(args: string[], stderr: Buffer): string {
	const detail = stderr.toString("utf8").trim();
	return detail.length === 0
		? `git ${args.join(" ")} failed`
		: `git ${args[0] ?? "command"} failed: ${detail}`;
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
	if (left.length !== right.length) {
		return false;
	}
	let diff = 0;
	for (let index = 0; index < left.length; index += 1) {
		diff |= (left[index] ?? 0) ^ (right[index] ?? 0);
	}
	return diff === 0;
}

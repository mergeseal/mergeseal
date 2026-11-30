/**
 * Opt-in local sealing for Cursor, Claude Code, Codex, and git.
 * Merges into existing config. Does not remove unrelated hooks or settings.
 * No account, no API key, no network call.
 */

import {
	chmodSync,
	existsSync,
	mkdirSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { INIT_FILES, readInitFile } from "./init.js";

const BEGIN = "# mergeseal:begin local-seal";
const END = "# mergeseal:end local-seal";
const SEAL_SCRIPT = "mergeseal-seal.sh";
const DAY_MS = 86_400_000;
const WEEK_MS = 604_800_000;

export const SEAL_TARGETS = [
	"claude-code",
	"cursor",
	"codex",
	"git-hook",
] as const;

export type SealTarget = (typeof SEAL_TARGETS)[number];

export class InitError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "InitError";
	}
}

export type SealInitInput = {
	readonly repo: string;
	readonly targets: readonly SealTarget[];
	readonly yes: boolean;
	readonly uninstall: boolean;
	readonly dryRun: boolean;
	readonly interactiveAnswer?: string;
};

export type SealInitResult = {
	readonly ok: true;
	readonly wrote: readonly string[];
	readonly unchanged: readonly string[];
	readonly removed: readonly string[];
	readonly targets: readonly SealTarget[];
	readonly detected: readonly SealTarget[];
	readonly dryRun: boolean;
	readonly network: false;
};

type WriteOp = {
	readonly kind: "write";
	readonly rel: string;
	readonly abs: string;
	readonly text: string;
	readonly mode?: number;
};

type DeleteOp = {
	readonly kind: "delete";
	readonly rel: string;
	readonly abs: string;
};

type FileOp = WriteOp | DeleteOp;

type HostName = "cursor" | "claude-code" | "codex";

export function detectSealTargets(repo: string): SealTarget[] {
	const root = resolve(repo);
	const found: SealTarget[] = [];
	if (
		pathExists(join(root, ".claude")) ||
		pathExists(join(root, "CLAUDE.md")) ||
		pathExists(join(root, ".mcp.json"))
	) {
		found.push("claude-code");
	}
	if (pathExists(join(root, ".cursor"))) {
		found.push("cursor");
	}
	if (pathExists(join(root, ".codex"))) {
		found.push("codex");
	}
	if (pathExists(join(root, ".git"))) {
		found.push("git-hook");
	}
	return found;
}

export function formatSealPrompt(detected: readonly SealTarget[]): string {
	const list = detected.length === 0 ? "none" : detected.join(", ");
	return `MergeSeal can install opt-in local sealing. No network call.\ndetected: ${list}\nChoose targets: all, detected, none, or a comma-separated list\n`;
}

/** A bare terminal init with an empty or declined prompt still writes the rule and skill. */
export function legacyAfterEmptyPrompt(input: {
	readonly explicitInteractive: boolean;
	readonly requested: number;
	readonly yes: boolean;
	readonly uninstall: boolean;
	readonly dryRun: boolean;
	readonly answer: string;
}): boolean {
	if (
		input.explicitInteractive ||
		input.requested > 0 ||
		input.yes ||
		input.uninstall ||
		input.dryRun
	) {
		return false;
	}
	const text = input.answer.trim().toLowerCase();
	return text.length === 0 || text === "none";
}

export function runLegacyDryRun(repo: string): SealInitResult {
	const root = resolve(repo);
	const wrote: string[] = [];
	const unchanged: string[] = [];
	for (const file of INIT_FILES) {
		const abs = join(root, file.target);
		const text = readInitFile(file.source).toString("utf8");
		const current = readOptionalText(abs, file.target);
		if (current === text) {
			unchanged.push(file.target);
		} else {
			wrote.push(file.target);
		}
	}
	return {
		ok: true,
		wrote,
		unchanged,
		removed: [],
		targets: [],
		detected: detectSealTargets(root),
		dryRun: true,
		network: false,
	};
}

export function runSealInit(input: SealInitInput): SealInitResult {
	const repo = resolve(input.repo);
	const detected = detectSealTargets(repo);
	const targets = chooseTargets(input, detected);
	const ops = planOps(repo, targets, input.uninstall);
	return applyOps(ops, input.dryRun, targets, detected);
}

export function mergeMarkedBlock(
	existing: string | undefined,
	inner: readonly string[],
): string {
	const block = [BEGIN, ...inner, END].join("\n");
	if (existing === undefined || existing.length === 0) {
		return `#!/bin/sh\n${block}\n`;
	}
	const start = existing.indexOf(BEGIN);
	if (start !== -1) {
		const end = existing.indexOf(END, start);
		if (end === -1) {
			throw new InitError("git hook mergeseal marker is incomplete");
		}
		const before = existing.slice(0, start).replace(/\n$/u, "");
		const after = existing.slice(end + END.length).replace(/^\n/u, "");
		const tail =
			after.endsWith("\n") || after.length === 0 ? after : `${after}\n`;
		return `${before}\n${block}\n${tail}`;
	}
	const trailing = existing.endsWith("\n");
	const lines = existing.split("\n");
	if (trailing) {
		lines.pop();
	}
	const execAt = lines.findIndex((line) => /^\s*exec\s/u.test(line));
	const insertAt = execAt === -1 ? lines.length : execAt;
	const next = [
		...lines.slice(0, insertAt),
		...block.split("\n"),
		...lines.slice(insertAt),
	];
	return `${next.join("\n")}\n`;
}

export function removeMarkedBlock(existing: string): {
	readonly text: string;
	readonly changed: boolean;
	readonly empty: boolean;
} {
	const start = existing.indexOf(BEGIN);
	if (start === -1) {
		return { text: existing, changed: false, empty: false };
	}
	const end = existing.indexOf(END, start);
	if (end === -1) {
		throw new InitError("git hook mergeseal marker is incomplete");
	}
	const before = existing.slice(0, start);
	let after = existing.slice(end + END.length);
	if (after.startsWith("\n")) {
		after = after.slice(1);
	}
	let text = `${before}${after}`;
	if (text.length > 0 && !text.endsWith("\n")) {
		text = `${text}\n`;
	}
	const body = text.replace(/^#![^\n]*\n/u, "").trim();
	return { text, changed: true, empty: body.length === 0 };
}

function chooseTargets(
	input: SealInitInput,
	detected: readonly SealTarget[],
): SealTarget[] {
	if (input.targets.length > 0) {
		return orderTargets(input.targets);
	}
	if (input.interactiveAnswer !== undefined && !input.yes) {
		return parseAnswer(input.interactiveAnswer, detected);
	}
	if (input.yes) {
		return [...detected];
	}
	if (input.uninstall) {
		return [...SEAL_TARGETS];
	}
	return [];
}

function parseAnswer(
	answer: string,
	detected: readonly SealTarget[],
): SealTarget[] {
	const text = answer.trim().toLowerCase();
	if (text.length === 0 || text === "none") {
		return [];
	}
	if (text === "all") {
		return [...SEAL_TARGETS];
	}
	if (text === "detected") {
		return [...detected];
	}
	const parts = text.split(/[\s,]+/u).filter((part) => part.length > 0);
	const chosen: SealTarget[] = [];
	for (const part of parts) {
		if (!isSealTarget(part)) {
			throw new InitError(`unknown target ${part}`);
		}
		if (!chosen.includes(part)) {
			chosen.push(part);
		}
	}
	return orderTargets(chosen);
}

function orderTargets(targets: readonly SealTarget[]): SealTarget[] {
	return SEAL_TARGETS.filter((target) => targets.includes(target));
}

function isSealTarget(value: string): value is SealTarget {
	return (SEAL_TARGETS as readonly string[]).includes(value);
}

function planOps(
	repo: string,
	targets: readonly SealTarget[],
	uninstall: boolean,
): FileOp[] {
	const ops: FileOp[] = [];
	for (const target of targets) {
		switch (target) {
			case "claude-code":
				ops.push(...planClaude(repo, uninstall));
				break;
			case "cursor":
				ops.push(...planCursor(repo, uninstall));
				break;
			case "codex":
				ops.push(...planCodex(repo, uninstall));
				break;
			case "git-hook":
				ops.push(...planGit(repo, uninstall));
				break;
			default:
				assertNever(target);
		}
	}
	return ops;
}

function planCursor(repo: string, uninstall: boolean): FileOp[] {
	const script = join(repo, ".cursor", "hooks", "mergeseal-seal.mjs");
	const shell = join(repo, ".cursor", "hooks", SEAL_SCRIPT);
	const hooks = join(repo, ".cursor", "hooks.json");
	const mcp = join(repo, ".cursor", "mcp.json");
	if (uninstall) {
		return [
			planJsonRemove(repo, hooks, (value) => removeCursorHooks(value, shell)),
			planJsonRemove(repo, mcp, removeMcpServer),
			planDelete(repo, shell),
			planDelete(repo, script),
			...planTemplateRemove(repo),
		];
	}
	const server = mcpServer();
	return [
		planWrite(repo, script, hostScript("cursor", repo), undefined),
		planWrite(repo, shell, hostShell(script), 0o755),
		planJsonMerge(repo, hooks, (value) => mergeCursorHooks(value, shell)),
		planJsonMerge(repo, mcp, (value) => mergeMcp(value, server)),
		...planTemplates(repo),
	];
}

function planClaude(repo: string, uninstall: boolean): FileOp[] {
	const script = join(repo, ".claude", "hooks", "mergeseal-seal.mjs");
	const shell = join(repo, ".claude", "hooks", SEAL_SCRIPT);
	const settings = join(repo, ".claude", "settings.json");
	const mcp = join(repo, ".mcp.json");
	if (uninstall) {
		return [
			planJsonRemove(repo, settings, (value) =>
				removeClaudeHooks(value, shell),
			),
			planJsonRemove(repo, mcp, removeMcpServer),
			planDelete(repo, shell),
			planDelete(repo, script),
		];
	}
	const server = mcpServer();
	return [
		planWrite(repo, script, hostScript("claude-code", repo), undefined),
		planWrite(repo, shell, hostShell(script), 0o755),
		planJsonMerge(repo, settings, (value) => mergeClaudeHooks(value, shell)),
		planJsonMerge(repo, mcp, (value) => mergeMcp(value, server)),
	];
}

function planCodex(repo: string, uninstall: boolean): FileOp[] {
	const script = join(repo, ".codex", "hooks", "mergeseal-seal.mjs");
	const shell = join(repo, ".codex", "hooks", SEAL_SCRIPT);
	const config = join(repo, ".codex", "config.toml");
	if (uninstall) {
		return [
			planTomlRemove(repo, config, shell),
			planDelete(repo, shell),
			planDelete(repo, script),
		];
	}
	return [
		planWrite(repo, script, hostScript("codex", repo), undefined),
		planWrite(repo, shell, hostShell(script), 0o755),
		planTomlMerge(repo, config, shell),
	];
}

function planGit(repo: string, uninstall: boolean): FileOp[] {
	const script = join(repo, ".mergeseal", "git-seal.mjs");
	if (uninstall && !existsSync(join(repo, ".git"))) {
		return [planDelete(repo, script)];
	}
	const hook = gitHookPath(repo);
	if (uninstall) {
		return [planGitRemove(repo, hook), planDelete(repo, script)];
	}
	const text = mergeMarkedBlock(readOptionalText(hook, display(repo, hook)), [
		"# Opt-in MergeSeal local seal. Skips when MERGESEAL_KEY is unset.",
		"# No network call. Unrelated lines in this hook stay in place.",
		`if [ -n "\${MERGESEAL_KEY:-}" ]; then`,
		`\t${shellQuote(process.execPath)} ${shellQuote(script)} "$1" || exit $?`,
		"fi",
	]);
	return [
		planWrite(repo, script, gitScript(), undefined),
		planWrite(repo, hook, text, 0o755),
	];
}

function planTemplates(repo: string): FileOp[] {
	return INIT_FILES.map((file) =>
		planWrite(
			repo,
			join(repo, file.target),
			readInitFile(file.source).toString("utf8"),
			undefined,
		),
	);
}

function planTemplateRemove(repo: string): FileOp[] {
	const ops: FileOp[] = [];
	for (const file of INIT_FILES) {
		const abs = join(repo, file.target);
		const current = readOptionalText(abs, file.target);
		if (current === undefined) {
			continue;
		}
		if (current === readInitFile(file.source).toString("utf8")) {
			ops.push(planDelete(repo, abs));
		}
	}
	return ops;
}

function planWrite(
	repo: string,
	abs: string,
	text: string,
	mode: number | undefined,
): WriteOp {
	return {
		kind: "write",
		rel: display(repo, abs),
		abs,
		text,
		...(mode === undefined ? {} : { mode }),
	};
}

function planDelete(repo: string, abs: string): DeleteOp {
	return { kind: "delete", rel: display(repo, abs), abs };
}

function planJsonMerge(
	repo: string,
	abs: string,
	merge: (value: unknown) => { value: unknown; changed: boolean },
): FileOp {
	const rel = display(repo, abs);
	const current = readOptionalText(abs, rel);
	const parsed = current === undefined ? undefined : parseJson(current, rel);
	const merged = merge(parsed);
	if (!merged.changed && current !== undefined) {
		return planWrite(repo, abs, current, undefined);
	}
	return planWrite(
		repo,
		abs,
		`${JSON.stringify(merged.value, null, "\t")}\n`,
		undefined,
	);
}

function planJsonRemove(
	repo: string,
	abs: string,
	remove: (value: unknown) => {
		value: unknown;
		changed: boolean;
		deleteFile: boolean;
	},
): FileOp {
	const rel = display(repo, abs);
	const current = readOptionalText(abs, rel);
	if (current === undefined) {
		return planWrite(repo, abs, "", undefined);
	}
	const removed = remove(parseJson(current, rel));
	if (!removed.changed) {
		return planWrite(repo, abs, current, undefined);
	}
	if (removed.deleteFile) {
		return planDelete(repo, abs);
	}
	return planWrite(
		repo,
		abs,
		`${JSON.stringify(removed.value, null, "\t")}\n`,
		undefined,
	);
}

function planTomlMerge(repo: string, abs: string, hook: string): FileOp {
	const rel = display(repo, abs);
	const current = readOptionalText(abs, rel);
	const next = upsertCodex(current ?? "", hook);
	if (current !== undefined && next === current) {
		return planWrite(repo, abs, current, undefined);
	}
	return planWrite(repo, abs, next, undefined);
}

function planTomlRemove(repo: string, abs: string, hook: string): FileOp {
	const rel = display(repo, abs);
	const current = readOptionalText(abs, rel);
	if (current === undefined) {
		return planWrite(repo, abs, "", undefined);
	}
	const removed = removeCodex(current, hook);
	if (!removed.changed) {
		return planWrite(repo, abs, current, undefined);
	}
	if (removed.empty) {
		return planDelete(repo, abs);
	}
	return planWrite(repo, abs, removed.text, undefined);
}

function planGitRemove(repo: string, abs: string): FileOp {
	const rel = display(repo, abs);
	const current = readOptionalText(abs, rel);
	if (current === undefined) {
		return planWrite(repo, abs, "", undefined);
	}
	const removed = removeMarkedBlock(current);
	if (!removed.changed) {
		return planWrite(repo, abs, current, undefined);
	}
	if (removed.empty) {
		return planDelete(repo, abs);
	}
	return planWrite(repo, abs, removed.text, 0o755);
}

function applyOps(
	ops: readonly FileOp[],
	dryRun: boolean,
	targets: readonly SealTarget[],
	detected: readonly SealTarget[],
): SealInitResult {
	const wrote: string[] = [];
	const unchanged: string[] = [];
	const removed: string[] = [];
	for (const op of ops) {
		if (op.kind === "delete") {
			if (!existsSync(op.abs)) {
				continue;
			}
			removed.push(op.rel);
			if (!dryRun) {
				rmSync(op.abs);
			}
			continue;
		}
		if (op.text.length === 0 && !existsSync(op.abs)) {
			continue;
		}
		const current = readOptionalText(op.abs, op.rel);
		if (current === op.text) {
			unchanged.push(op.rel);
			continue;
		}
		wrote.push(op.rel);
		if (!dryRun) {
			mkdirSync(dirname(op.abs), { recursive: true });
			writeFileSync(
				op.abs,
				op.text,
				op.mode === undefined ? {} : { mode: op.mode },
			);
			if (op.mode !== undefined) {
				chmodSync(op.abs, op.mode);
			}
		}
	}
	return {
		ok: true,
		wrote,
		unchanged,
		removed,
		targets,
		detected,
		dryRun,
		network: false,
	};
}

function mcpServer(): { command: string; args: readonly string[] } {
	return {
		command: process.execPath,
		args: [cliPath(), "mcp"],
	};
}

function mergeMcp(
	existing: unknown,
	server: { command: string; args: readonly string[] },
): { value: unknown; changed: boolean } {
	if (existing === undefined) {
		return { value: { mcpServers: { mergeseal: server } }, changed: true };
	}
	const root = objectOf(existing, "mcp config");
	if (root.mcpServers !== undefined && !isRecord(root.mcpServers)) {
		throw new InitError("mcpServers is not an object");
	}
	const servers = isRecord(root.mcpServers) ? { ...root.mcpServers } : {};
	const current = servers.mergeseal;
	if (sameJson(current, server)) {
		return { value: existing, changed: false };
	}
	servers.mergeseal = server;
	return { value: { ...root, mcpServers: servers }, changed: true };
}

function removeMcpServer(existing: unknown): {
	value: unknown;
	changed: boolean;
	deleteFile: boolean;
} {
	if (!isRecord(existing) || !isRecord(existing.mcpServers)) {
		return { value: existing, changed: false, deleteFile: false };
	}
	if (!Object.hasOwn(existing.mcpServers, "mergeseal")) {
		return { value: existing, changed: false, deleteFile: false };
	}
	const servers = { ...existing.mcpServers };
	delete servers.mergeseal;
	const next = { ...existing };
	if (Object.keys(servers).length === 0) {
		delete next.mcpServers;
	} else {
		next.mcpServers = servers;
	}
	return {
		value: next,
		changed: true,
		deleteFile: Object.keys(next).length === 0,
	};
}

function mergeCursorHooks(
	existing: unknown,
	command: string,
): { value: unknown; changed: boolean } {
	if (existing === undefined) {
		return {
			value: { version: 1, hooks: { stop: [{ command }] } },
			changed: true,
		};
	}
	const root = objectOf(existing, ".cursor/hooks.json");
	if (root.hooks !== undefined && !isRecord(root.hooks)) {
		throw new InitError(".cursor/hooks.json hooks is not an object");
	}
	const hooks = isRecord(root.hooks) ? { ...root.hooks } : {};
	if (hooks.stop !== undefined && !Array.isArray(hooks.stop)) {
		throw new InitError(".cursor/hooks.json stop is not an array");
	}
	const refreshed = refreshCommandList(
		Array.isArray(hooks.stop) ? hooks.stop : [],
		command,
	);
	if (!refreshed.changed) {
		return { value: existing, changed: false };
	}
	hooks.stop = refreshed.list;
	const version = "version" in root ? root.version : 1;
	return { value: { ...root, version, hooks }, changed: true };
}

function removeCursorHooks(
	existing: unknown,
	command: string,
): { value: unknown; changed: boolean; deleteFile: boolean } {
	if (!isRecord(existing) || !isRecord(existing.hooks)) {
		return { value: existing, changed: false, deleteFile: false };
	}
	if (!Array.isArray(existing.hooks.stop)) {
		return { value: existing, changed: false, deleteFile: false };
	}
	const stop = existing.hooks.stop.filter(
		(item) => !commandMatches(item, command),
	);
	if (stop.length === existing.hooks.stop.length) {
		return { value: existing, changed: false, deleteFile: false };
	}
	const hooks = { ...existing.hooks };
	if (stop.length === 0) {
		delete hooks.stop;
	} else {
		hooks.stop = stop;
	}
	const next = { ...existing };
	if (Object.keys(hooks).length === 0) {
		delete next.hooks;
	} else {
		next.hooks = hooks;
	}
	return {
		value: next,
		changed: true,
		deleteFile: cursorFileEmpty(next),
	};
}

function cursorFileEmpty(value: Record<string, unknown>): boolean {
	const keys = Object.keys(value);
	if (keys.length === 0) {
		return true;
	}
	if (keys.length === 1 && keys[0] === "version" && value.version === 1) {
		return true;
	}
	return false;
}

function mergeClaudeHooks(
	existing: unknown,
	command: string,
): { value: unknown; changed: boolean } {
	if (existing === undefined) {
		return {
			value: {
				hooks: { Stop: [{ hooks: [{ type: "command", command }] }] },
			},
			changed: true,
		};
	}
	const root = objectOf(existing, ".claude/settings.json");
	if (root.hooks !== undefined && !isRecord(root.hooks)) {
		throw new InitError(".claude/settings.json hooks is not an object");
	}
	const hooks = isRecord(root.hooks) ? { ...root.hooks } : {};
	if (hooks.Stop !== undefined && !Array.isArray(hooks.Stop)) {
		throw new InitError(".claude/settings.json Stop is not an array");
	}
	const stop = Array.isArray(hooks.Stop) ? [...hooks.Stop] : [];
	const state = { found: false, changed: false };
	const refreshed = stop.map((item) =>
		refreshCommandTree(item, command, state),
	);
	if (!state.found) {
		refreshed.push({ hooks: [{ type: "command", command }] });
		state.changed = true;
	}
	if (!state.changed) {
		return { value: existing, changed: false };
	}
	hooks.Stop = refreshed;
	return { value: { ...root, hooks }, changed: true };
}

function removeClaudeHooks(
	existing: unknown,
	command: string,
): { value: unknown; changed: boolean; deleteFile: boolean } {
	if (!isRecord(existing) || !isRecord(existing.hooks)) {
		return { value: existing, changed: false, deleteFile: false };
	}
	if (!Array.isArray(existing.hooks.Stop)) {
		return { value: existing, changed: false, deleteFile: false };
	}
	const stop = existing.hooks.Stop.flatMap((item) => {
		if (!isRecord(item)) {
			return [item];
		}
		if (!Array.isArray(item.hooks)) {
			return commandMatches(item, command) ? [] : [item];
		}
		const hooks = item.hooks.filter((hook) => !commandMatches(hook, command));
		if (hooks.length === item.hooks.length) {
			return [item];
		}
		if (hooks.length === 0) {
			return [];
		}
		return [{ ...item, hooks }];
	});
	if (stop.length === existing.hooks.Stop.length) {
		const nestedSame =
			JSON.stringify(stop) === JSON.stringify(existing.hooks.Stop);
		if (nestedSame) {
			return { value: existing, changed: false, deleteFile: false };
		}
	}
	const hooks = { ...existing.hooks };
	if (stop.length === 0) {
		delete hooks.Stop;
	} else {
		hooks.Stop = stop;
	}
	const next = { ...existing };
	if (Object.keys(hooks).length === 0) {
		delete next.hooks;
	} else {
		next.hooks = hooks;
	}
	return {
		value: next,
		changed: true,
		deleteFile: Object.keys(next).length === 0,
	};
}

function refreshCommandList(
	list: readonly unknown[],
	command: string,
): { list: unknown[]; changed: boolean } {
	let found = false;
	let changed = false;
	const next = list.map((item) => {
		if (!isRecord(item) || typeof item.command !== "string") {
			return item;
		}
		if (!isSealCommand(item.command, command)) {
			return item;
		}
		found = true;
		if (item.command === command) {
			return item;
		}
		changed = true;
		return { ...item, command };
	});
	if (!found) {
		next.push({ command });
		changed = true;
	}
	return { list: next, changed };
}

function refreshCommandTree(
	value: unknown,
	command: string,
	state: { found: boolean; changed: boolean },
): unknown {
	if (!isRecord(value)) {
		return value;
	}
	let next: Record<string, unknown> = value;
	if (
		typeof value.command === "string" &&
		isSealCommand(value.command, command)
	) {
		state.found = true;
		if (value.command !== command) {
			state.changed = true;
			next = { ...value, command };
		}
	}
	if (Array.isArray(next.hooks)) {
		next = {
			...next,
			hooks: next.hooks.map((hook) => refreshCommandTree(hook, command, state)),
		};
	}
	return next;
}

function commandMatches(value: unknown, command: string): boolean {
	if (!isRecord(value)) {
		return false;
	}
	if (
		typeof value.command === "string" &&
		isSealCommand(value.command, command)
	) {
		return true;
	}
	if (Array.isArray(value.hooks)) {
		return value.hooks.some((hook) => commandMatches(hook, command));
	}
	return false;
}

function isSealCommand(value: string, command: string): boolean {
	return value === command || value.endsWith(`/${SEAL_SCRIPT}`);
}

function upsertCodex(existing: string, hook: string): string {
	const lines = [...splitLines(existing).lines];
	const tables = findAllSections(lines, "[mcp_servers.mergeseal]");
	if (tables.length > 1) {
		throw new InitError(
			".codex/config.toml has more than one mergeseal server",
		);
	}
	const server = mcpServer();
	const body = [
		`command = ${tomlString(server.command)}`,
		`args = [${server.args.map(tomlString).join(", ")}]`,
	];
	const mcp = tables[0];
	let changed = existing.length === 0;
	if (mcp === undefined) {
		if (lines.length > 0 && lines[lines.length - 1] !== "") {
			lines.push("");
		}
		lines.push("[mcp_servers.mergeseal]", ...body);
		changed = true;
	} else if (!sameBody(lines, mcp, body)) {
		lines.splice(mcp.start + 1, mcp.end - (mcp.start + 1), ...body);
		changed = true;
	}
	const ours = findAllSections(lines, "[[hooks.stop]]").filter((section) => {
		const command = sectionCommand(lines, section);
		return command !== undefined && isSealCommand(command, hook);
	});
	if (ours.length === 0) {
		if (lines.length > 0 && lines[lines.length - 1] !== "") {
			lines.push("");
		}
		lines.push("[[hooks.stop]]", `command = ${tomlString(hook)}`);
		changed = true;
	} else {
		const first = ours[0];
		if (first !== undefined && sectionCommand(lines, first) !== hook) {
			replaceCommand(lines, first, hook);
			changed = true;
		}
		for (let index = ours.length - 1; index >= 1; index -= 1) {
			const extra = ours[index];
			if (extra !== undefined) {
				const removed = dropSection(lines, extra);
				lines.splice(0, lines.length, ...removed);
				changed = true;
			}
		}
	}
	if (!changed) {
		return existing;
	}
	return `${trimBlankEdges(lines).join("\n")}\n`;
}

function removeCodex(
	existing: string,
	hook: string,
): { text: string; changed: boolean; empty: boolean } {
	let lines = [...splitLines(existing).lines];
	let changed = false;
	const mcp = findSection(lines, "[mcp_servers.mergeseal]");
	if (mcp !== undefined) {
		lines = dropSection(lines, mcp);
		changed = true;
	}
	let guard = 0;
	while (guard < 32) {
		const section = findAllSections(lines, "[[hooks.stop]]").find((item) => {
			const command = sectionCommand(lines, item);
			return command !== undefined && isSealCommand(command, hook);
		});
		if (section === undefined) {
			break;
		}
		lines = dropSection(lines, section);
		changed = true;
		guard += 1;
	}
	if (!changed) {
		return { text: existing, changed: false, empty: false };
	}
	const kept = trimBlankEdges(lines);
	if (kept.length === 0) {
		return { text: "", changed: true, empty: true };
	}
	return { text: `${kept.join("\n")}\n`, changed: true, empty: false };
}

type SectionSpan = { readonly start: number; readonly end: number };

function findSection(
	lines: readonly string[],
	header: string,
): SectionSpan | undefined {
	return findAllSections(lines, header)[0];
}

function findAllSections(
	lines: readonly string[],
	header: string,
): SectionSpan[] {
	const spans: SectionSpan[] = [];
	for (let index = 0; index < lines.length; index += 1) {
		if ((lines[index] ?? "").trim() !== header) {
			continue;
		}
		let end = index + 1;
		while (end < lines.length && !/^\s*\[/u.test(lines[end] ?? "")) {
			end += 1;
		}
		spans.push({ start: index, end });
	}
	return spans;
}

function sameBody(
	lines: readonly string[],
	section: SectionSpan,
	body: readonly string[],
): boolean {
	const current = trimBlankEdges(lines.slice(section.start + 1, section.end));
	return (
		current.length === body.length &&
		current.every((line, i) => line === body[i])
	);
}

function replaceCommand(
	lines: string[],
	section: SectionSpan,
	hook: string,
): void {
	for (let index = section.start + 1; index < section.end; index += 1) {
		if (/^\s*command\s*=/u.test(lines[index] ?? "")) {
			lines[index] = `command = ${tomlString(hook)}`;
			return;
		}
	}
	lines.splice(section.start + 1, 0, `command = ${tomlString(hook)}`);
}

function sectionCommand(
	lines: readonly string[],
	section: SectionSpan,
): string | undefined {
	for (let index = section.start + 1; index < section.end; index += 1) {
		const match = /^\s*command\s*=\s*"(.*)"\s*$/u.exec(lines[index] ?? "");
		if (match?.[1] !== undefined) {
			return match[1].replaceAll("\\\\", "\\").replaceAll('\\"', '"');
		}
	}
	return undefined;
}

function dropSection(lines: readonly string[], section: SectionSpan): string[] {
	let start = section.start;
	if (start > 0 && lines[start - 1] === "") {
		start -= 1;
	}
	return [...lines.slice(0, start), ...lines.slice(section.end)];
}

function trimBlankEdges(lines: readonly string[]): string[] {
	let start = 0;
	let end = lines.length;
	while (start < end && (lines[start] ?? "") === "") {
		start += 1;
	}
	while (end > start && (lines[end - 1] ?? "") === "") {
		end -= 1;
	}
	return lines.slice(start, end);
}

function splitLines(text: string): { lines: string[] } {
	if (text.length === 0) {
		return { lines: [] };
	}
	const lines = text.split("\n");
	if (text.endsWith("\n")) {
		lines.pop();
	}
	return { lines };
}

function tomlString(value: string): string {
	return `"${value.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;
}

function hostShell(script: string): string {
	return `#!/bin/sh
# Opt-in MergeSeal local seal. Exits 0 when MERGESEAL_KEY is unset.
# Forwards only the agent id. No network call.
if [ -z "\${MERGESEAL_KEY:-}" ]; then
	exit 0
fi
exec ${shellQuote(process.execPath)} ${shellQuote(script)}
`;
}

function hostScript(host: HostName, repo: string): string {
	const keys = idKeys(host);
	return `import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const node = ${JSON.stringify(process.execPath)};
const cli = ${JSON.stringify(cliPath())};
const host = ${JSON.stringify(host)};
const repo = ${JSON.stringify(repo)};
const idKeys = ${JSON.stringify(keys)};
const idPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const key = process.env.MERGESEAL_KEY;

if (!key) {
	process.exit(0);
}
const raw = readFileSync(0, "utf8").trim();
let payload = {};
if (raw.length > 0) {
	try {
		const parsed = JSON.parse(raw);
		if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
			payload = parsed;
		}
	} catch {
		process.exit(0);
	}
}
let agentId = process.env.MERGESEAL_AGENT_ID;
if (!agentId) {
	for (const name of idKeys) {
		const value = payload[name];
		if (typeof value === "string") {
			agentId = value;
			break;
		}
	}
}
if (!agentId || !idPattern.test(agentId)) {
	process.exit(0);
}
const now = Date.now();
const emitted = spawnSync(
	node,
	[
		cli,
		"portable",
		"hook",
		"emit",
		"--host",
		host,
		"--agent-id",
		agentId,
		"--issued-at",
		String(now),
		"--fresh-until",
		String(now + ${DAY_MS}),
		"--expires-at",
		String(now + ${WEEK_MS}),
		"--json",
	],
	{ encoding: "utf8", env: { ...process.env, MERGESEAL_KEY: key } },
);
if (emitted.status !== 0) {
	process.stderr.write("mergeseal seal failed\\n");
	process.exit(0);
}
const body = JSON.parse(emitted.stdout);
if (typeof body.token !== "string") {
	process.exit(0);
}
const out = join(repo, ".mergeseal", "last-seal.json");
mkdirSync(dirname(out), { recursive: true });
writeFileSync(
	out,
	JSON.stringify({
		ok: true,
		host,
		subject: body.subject,
		token: body.token,
		bytes: body.bytes,
		network: false,
	}) + "\\n",
);
`;
}

function gitScript(): string {
	return `import { readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const node = ${JSON.stringify(process.execPath)};
const cli = ${JSON.stringify(cliPath())};
const key = process.env.MERGESEAL_KEY;
if (!key) {
	process.exit(0);
}
const messageFile = process.argv[2];
if (!messageFile) {
	process.stderr.write("mergeseal git seal needs a message file\\n");
	process.exit(2);
}
const agentId = process.env.MERGESEAL_AGENT_ID ?? "local";
if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u.test(agentId)) {
	process.stderr.write("mergeseal agent id is not a token\\n");
	process.exit(2);
}
const now = Date.now();
const emitted = spawnSync(
	node,
	[
		cli,
		"portable",
		"hook",
		"emit",
		"--host",
		"cli",
		"--agent-id",
		agentId,
		"--issued-at",
		String(now),
		"--fresh-until",
		String(now + ${DAY_MS}),
		"--expires-at",
		String(now + ${WEEK_MS}),
		"--json",
	],
	{ encoding: "utf8", env: { ...process.env, MERGESEAL_KEY: key } },
);
if (emitted.status !== 0) {
	process.stderr.write("mergeseal seal failed\\n");
	process.exit(emitted.status ?? 1);
}
const body = JSON.parse(emitted.stdout);
if (typeof body.token !== "string") {
	process.stderr.write("mergeseal seal failed\\n");
	process.exit(1);
}
const written = spawnSync(
	node,
	[
		cli,
		"portable",
		"trailer",
		"write",
		"--message-file",
		messageFile,
		"--token",
		body.token,
		"--json",
	],
	{ encoding: "utf8" },
);
if (written.status !== 0) {
	process.stderr.write("mergeseal seal failed\\n");
	process.exit(written.status ?? 1);
}
const next = JSON.parse(written.stdout);
if (typeof next.message !== "string") {
	process.stderr.write("mergeseal seal failed\\n");
	process.exit(1);
}
writeFileSync(messageFile, next.message);
`;
}

function idKeys(host: HostName): readonly string[] {
	switch (host) {
		case "cursor":
			return ["composerId", "conversation_id", "conversationId"];
		case "claude-code":
			return ["sessionId", "session_id"];
		case "codex":
			return ["threadId", "thread_id"];
		default:
			return assertNever(host);
	}
}

function gitHookPath(repo: string): string {
	const git = join(repo, ".git");
	if (!existsSync(git)) {
		throw new InitError("git-hook needs a git repository");
	}
	const stat = statSync(git);
	let gitDir: string;
	if (stat.isDirectory()) {
		gitDir = git;
	} else if (stat.isFile()) {
		const text = readFileSync(git, "utf8");
		const match = /^gitdir:\s*(.+)$/mu.exec(text);
		const dir = match?.[1]?.trim();
		if (dir === undefined || dir.length === 0) {
			throw new InitError("gitdir is unreadable");
		}
		gitDir = isAbsolute(dir) ? dir : resolve(repo, dir);
	} else {
		throw new InitError("git-hook needs a git repository");
	}
	return join(commonGitDir(gitDir), "hooks", "commit-msg");
}

function commonGitDir(gitDir: string): string {
	const pointer = join(gitDir, "commondir");
	if (!existsSync(pointer) || !statSync(pointer).isFile()) {
		return gitDir;
	}
	const raw = readFileSync(pointer, "utf8").trim();
	if (raw.length === 0) {
		throw new InitError("git commondir is unreadable");
	}
	return isAbsolute(raw) ? raw : resolve(gitDir, raw);
}

function cliPath(): string {
	return fileURLToPath(new URL("./cli.js", import.meta.url));
}

function readOptionalText(abs: string, label: string): string | undefined {
	if (!existsSync(abs)) {
		return undefined;
	}
	const stat = statSync(abs);
	if (!stat.isFile()) {
		throw new InitError(`${label} is not a file`);
	}
	const bytes = readFileSync(abs);
	if (bytes.includes(0)) {
		throw new InitError(`${label} is not text`);
	}
	return bytes.toString("utf8");
}

function parseJson(text: string, label: string): unknown {
	if (text.trim().length === 0) {
		return undefined;
	}
	try {
		return JSON.parse(text) as unknown;
	} catch {
		throw new InitError(`${label} is not JSON`);
	}
}

function objectOf(value: unknown, label: string): Record<string, unknown> {
	if (!isRecord(value)) {
		throw new InitError(`${label} is not an object`);
	}
	return value;
}

function sameJson(left: unknown, right: unknown): boolean {
	return JSON.stringify(left) === JSON.stringify(right);
}

function pathExists(path: string): boolean {
	return existsSync(path);
}

function display(repo: string, abs: string): string {
	const rel = relative(repo, abs);
	if (rel.startsWith("..") || isAbsolute(rel)) {
		return abs;
	}
	return rel.split(sep).join("/");
}

function shellQuote(value: string): string {
	return `'${value.replaceAll("'", `'\\''`)}'`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertNever(value: never): never {
	throw new InitError(`unexpected target ${String(value)}`);
}

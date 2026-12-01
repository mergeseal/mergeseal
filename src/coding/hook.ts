/**
 * Local pre-commit hook. Tests run on the machine, then a certificate
 * is minted for the exact index. Nothing is sent off the machine.
 */

import { spawnSync } from "node:child_process";
import {
	chmodSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { publicKeyBytesOf } from "../v1_1/ed25519.js";
import type { IssuerKeyset } from "../v1_1/types.js";
import { CertificateError } from "../v1_1/types.js";
import { type CheckCommands, requiredSuite, resolveChecks } from "./checks.js";
import { dependencyBit } from "./deps.js";
import type { GateReason } from "./domain.js";
import { PENDING_NAME, RAN_NAME, TRAILER } from "./domain.js";
import {
	commitMessage,
	readStaged,
	sameView,
	scopeWork,
	showFile,
} from "./git.js";
import { globMatch } from "./glob.js";
import {
	humanKeyMatches,
	openPolicy,
	requiresHuman,
	type SignedPolicy,
	scopeOf,
} from "./policy.js";
import { highestTestCount, sealBundle } from "./record.js";
import { secretBit } from "./secrets.js";
import type { OrgSigner } from "./signer.js";
import { testFilesBit } from "./testfiles.js";

export type HookResult = {
	readonly ok: boolean;
	readonly reason?: GateReason;
	readonly token?: string;
	readonly tokens?: readonly string[];
};

export type HookRunOptions = {
	readonly repo: string;
	readonly policyToken: string;
	readonly issuers: readonly IssuerKeyset[];
	readonly issuerPrivateKey?: string;
	readonly issuerSigner?: OrgSigner;
	readonly agentPrivateKey: string;
	readonly humanPrivateKey?: string;
	readonly humanId?: string;
	readonly nowMs?: bigint;
	readonly agentTouched?: boolean;
	readonly noVerify?: boolean;
};

export function runHook(options: HookRunOptions): HookResult {
	if (options.noVerify === true) {
		clearPending(options.repo);
		return { ok: false, reason: "skipped" };
	}
	const policy = openPolicy(options.policyToken, options.issuers);
	if (policy === undefined) {
		return { ok: false, reason: "tampered" };
	}
	const before = readStaged(options.repo);
	if (before.files.length === 0) {
		clearPending(options.repo);
		return { ok: true };
	}
	const scope = blastScope(policy.policy, before);
	if (scope !== undefined) {
		clearPending(options.repo);
		return { ok: false, reason: scope };
	}
	if (!humanReady(policy, before.files, options.humanPrivateKey)) {
		clearPending(options.repo);
		return { ok: false, reason: "human_required" };
	}
	if (
		dependencyBit(before.files) === 1 &&
		!humanAccepted(policy, options.humanPrivateKey)
	) {
		clearPending(options.repo);
		return { ok: false, reason: "deps" };
	}
	if (
		testFilesBit(before.files, policy.policy.testPaths) === 1 &&
		!humanAccepted(policy, options.humanPrivateKey)
	) {
		clearPending(options.repo);
		return { ok: false, reason: "test_files" };
	}
	if (
		options.agentTouched === true &&
		!humanAccepted(policy, options.humanPrivateKey)
	) {
		clearPending(options.repo);
		return { ok: false, reason: "human_required" };
	}
	if (secretBit(before.diff) === 1) {
		clearPending(options.repo);
		return { ok: false, reason: "secret" };
	}
	const resolved = resolveChecks(
		policy.policy,
		showFile(options.repo, ":package.json"),
	);
	if (resolved.invalidPackage) {
		clearPending(options.repo);
		return { ok: false, reason: "checks" };
	}
	const tested = runTestCommand(options.repo, resolved.commands.test);
	if (tested.exitCode !== 0) {
		clearPending(options.repo);
		return { ok: false, reason: "tests_failed" };
	}
	if (!runRemaining(options.repo, resolved.commands)) {
		clearPending(options.repo);
		return { ok: false, reason: "checks" };
	}
	const after = readStaged(options.repo);
	if (!sameView(before, after)) {
		clearPending(options.repo);
		return { ok: false, reason: "record_mismatch" };
	}
	const baseline = headTestCount(options.repo);
	if (
		baseline !== undefined &&
		tested.testCount < baseline &&
		!humanAccepted(policy, options.humanPrivateKey)
	) {
		clearPending(options.repo);
		return { ok: false, reason: "test_count" };
	}
	const sealed = sealReceipts(options, policy, after, tested.testCount, {
		...resolved.commands,
		suite: requiredSuite(resolved.commands),
	});
	if (typeof sealed === "string") {
		clearPending(options.repo);
		return { ok: false, reason: sealed };
	}
	writePending(options.repo, after.treeOid, sealed);
	writeMarker(options.repo, after.treeOid);
	const only = sealed.length === 1 ? sealed[0] : undefined;
	return {
		ok: true,
		tokens: sealed,
		...(only === undefined ? {} : { token: only }),
	};
}

export function installHooks(repo: string): void {
	const node = process.execPath;
	const cli = fileURLToPath(new URL("../cli.js", import.meta.url));
	const hooks = join(repo, ".git", "hooks");
	mkdirSync(hooks, { recursive: true });
	writeHook(
		join(hooks, "pre-commit"),
		`#!/bin/sh
# agent-cert-coding-gate
set -e
repo=$(git rev-parse --show-toplevel)
exec ${shellQuote(node)} ${shellQuote(cli)} hook run --repo "$repo" --config "$repo/agent-cert.json"
`,
	);
	writeHook(
		join(hooks, "prepare-commit-msg"),
		`#!/bin/sh
# agent-cert-coding-gate
set -e
repo=$(git rev-parse --show-toplevel)
exec ${shellQuote(node)} ${shellQuote(cli)} hook guard --repo "$repo" --message-file "$1"
`,
	);
	writeHook(
		join(hooks, "commit-msg"),
		`#!/bin/sh
# agent-cert-coding-gate
set -e
repo=$(git rev-parse --show-toplevel)
exec ${shellQuote(node)} ${shellQuote(cli)} hook stamp --repo "$repo" --message-file "$1"
`,
	);
}

export function guardCommit(repo: string, messageFile: string): HookResult {
	const staged = readStaged(repo);
	if (staged.files.length === 0) {
		return { ok: true };
	}
	const pending = readPendingFile(repo);
	if (
		readMarker(repo) !== staged.treeOid ||
		pending?.treeOid !== staged.treeOid
	) {
		return { ok: false, reason: "skipped" };
	}
	writeTrailer(repo, messageFile, false);
	return { ok: true };
}

export function stampCommitMessage(repo: string, messageFile: string): void {
	writeTrailer(repo, messageFile, true);
}

function writeTrailer(repo: string, messageFile: string, clear: boolean): void {
	const pending = readPendingFile(repo);
	if (pending === undefined) {
		return;
	}
	const current = readStaged(repo).treeOid;
	if (current !== pending.treeOid) {
		throw new Error("index changed after the coding certificate was minted");
	}
	const original = readFileSync(messageFile, "utf8");
	const lines = original
		.split(/\r?\n/)
		.filter((line) => !line.startsWith(`${TRAILER}: `));
	while (lines.length > 0 && lines[lines.length - 1] === "") {
		lines.pop();
	}
	if (!separatedTrailerBlock(lines)) {
		lines.push("");
	}
	for (const token of pending.tokens) {
		lines.push(`${TRAILER}: ${token}`);
	}
	lines.push("");
	writeFileSync(messageFile, lines.join("\n"));
	if (clear) {
		clearPending(repo);
	}
}

function separatedTrailerBlock(lines: readonly string[]): boolean {
	let index = lines.length - 1;
	let sawTrailer = false;
	while (index >= 0) {
		const line = lines[index] ?? "";
		if (line.length === 0) {
			return sawTrailer;
		}
		if (/^[A-Za-z0-9-]+:[ \t]+/.test(line)) {
			sawTrailer = true;
			index -= 1;
			continue;
		}
		// A folded trailer continues on a line that starts with space or tab.
		if (/^[ \t]/u.test(line)) {
			index -= 1;
			continue;
		}
		return false;
	}
	return sawTrailer;
}

function sealReceipts(
	options: HookRunOptions,
	policy: SignedPolicy,
	work: ReturnType<typeof readStaged>,
	testCount: number,
	checks: CheckCommands & { readonly suite: number },
): readonly string[] | GateReason {
	if (
		options.issuerSigner === undefined &&
		(options.issuerPrivateKey === undefined ||
			options.issuerPrivateKey.length === 0)
	) {
		throw new CertificateError("invalid_input", "org signer is missing");
	}
	const testedAtMs = options.nowMs ?? BigInt(Date.now());
	const issuerPrivateKey = options.issuerPrivateKey ?? "";
	const orgSigner = options.issuerSigner;
	const shared = {
		policy,
		work,
		issuerPrivateKey,
		...(orgSigner === undefined ? {} : { issuerSigner: orgSigner }),
		agentPrivateKey: options.agentPrivateKey,
		testedAtMs,
		exitCode: 0,
		testCount,
		checks,
		...(options.agentTouched === true ? { agentTouched: true as const } : {}),
		...(options.humanPrivateKey === undefined
			? {}
			: { humanPrivateKey: options.humanPrivateKey }),
		...(options.humanId === undefined ? {} : { humanId: options.humanId }),
	};
	const packages = policy.policy.packages;
	if (packages.length === 0) {
		return [sealBundle(shared)];
	}
	const uncovered = work.files.filter(
		(file) => !packages.some((pattern) => globMatch(pattern, file)),
	);
	if (uncovered.length > 0) {
		return "missing";
	}
	const tokens: string[] = [];
	for (const pattern of packages) {
		const slice = scopeWork(work, pattern);
		if (slice.files.length === 0) {
			continue;
		}
		tokens.push(
			sealBundle({
				...shared,
				work: slice,
				packagePattern: pattern,
			}),
		);
	}
	if (tokens.length === 0) {
		return "missing";
	}
	return tokens;
}

function blastScope(
	policy: SignedPolicy["policy"],
	work: ReturnType<typeof readStaged>,
): GateReason | undefined {
	const whole = scopeOf(policy, work.files, work.insertions + work.deletions);
	if (whole !== undefined) {
		return whole;
	}
	for (const pattern of policy.packages) {
		const slice = scopeWork(work, pattern);
		if (slice.files.length === 0) {
			continue;
		}
		const sliced = scopeOf(
			policy,
			slice.files,
			slice.insertions + slice.deletions,
		);
		if (sliced !== undefined) {
			return sliced;
		}
	}
	return undefined;
}

function humanReady(
	policy: SignedPolicy,
	files: readonly string[],
	humanPrivateKey: string | undefined,
): boolean {
	if (!requiresHuman(policy.policy, files)) {
		return true;
	}
	return humanAccepted(policy, humanPrivateKey);
}

function humanAccepted(
	policy: SignedPolicy,
	humanPrivateKey: string | undefined,
): boolean {
	if (humanPrivateKey === undefined) {
		return false;
	}
	return humanKeyMatches(policy.policy, publicKeyBytesOf(humanPrivateKey));
}

function runRemaining(repo: string, commands: CheckCommands): boolean {
	const commandsToRun = [commands.repoTest, commands.lint, commands.typecheck];
	for (const command of commandsToRun) {
		if (command.length === 0) {
			continue;
		}
		if (runOnStagedIndex(repo, command).exitCode !== 0) {
			return false;
		}
	}
	return true;
}

function runTestCommand(
	repo: string,
	command: string,
): { exitCode: number; testCount: number } {
	const result = runOnStagedIndex(repo, command);
	return {
		exitCode: result.exitCode,
		testCount: testCountFromOutput(result.stdout),
	};
}

// The command sees the staged index. Unstaged worktree edits are not tested.
function runOnStagedIndex(
	repo: string,
	command: string,
): { exitCode: number; stdout: string } {
	const scratch = mkdtempSync(join(tmpdir(), "agent-cert-staged-"));
	try {
		const exported = spawnSync(
			"git",
			["--no-pager", "checkout-index", "-a", `--prefix=${scratch}/`],
			{ cwd: repo, encoding: "utf8" },
		);
		if (exported.status !== 0) {
			return { exitCode: 1, stdout: "" };
		}
		const result = spawnSync(command, {
			cwd: scratch,
			shell: true,
			encoding: "utf8",
			timeout: 10 * 60 * 1000,
			env: stagedCommandEnv(),
		});
		return {
			exitCode: result.status ?? 1,
			stdout: result.stdout ?? "",
		};
	} finally {
		rmSync(scratch, { recursive: true, force: true });
	}
}

function stagedCommandEnv(): NodeJS.ProcessEnv {
	const env = { ...process.env };
	delete env.GIT_DIR;
	delete env.GIT_WORK_TREE;
	delete env.GIT_INDEX_FILE;
	delete env.GIT_PREFIX;
	return env;
}

function testCountFromOutput(stdout: string): number {
	const lines = stdout.split(/\r?\n/);
	for (let index = lines.length - 1; index >= 0; index -= 1) {
		const line = lines[index]?.trim() ?? "";
		if (line.length === 0) {
			continue;
		}
		if (!/^\d+$/.test(line)) {
			return 0;
		}
		const value = Number(line);
		if (!Number.isSafeInteger(value) || value > 0xffffffff) {
			return 0;
		}
		return value;
	}
	return 0;
}

function headTestCount(repo: string): number | undefined {
	let message: string;
	try {
		message = commitMessage(repo, "HEAD");
	} catch {
		return undefined;
	}
	return highestTestCount(message);
}

function writeHook(path: string, script: string): void {
	if (existsForeign(path)) {
		throw new Error(`${path} already exists and is not a mergeseal hook`);
	}
	writeFileSync(path, script, { mode: 0o755 });
	chmodSync(path, 0o755);
}

function existsForeign(path: string): boolean {
	try {
		const text = readFileSync(path, "utf8");
		return !text.includes("agent-cert-coding-gate");
	} catch {
		return false;
	}
}

function pendingPath(repo: string): string {
	return join(repo, ".git", PENDING_NAME);
}

function writePending(
	repo: string,
	treeOid: string,
	tokens: readonly string[],
): void {
	const path = pendingPath(repo);
	mkdirSync(dirname(path), { recursive: true });
	writeFileSync(path, `${treeOid}\n${tokens.join("\n")}\n`);
}

function clearPending(repo: string): void {
	rmSync(pendingPath(repo), { force: true });
	rmSync(markerPath(repo), { force: true });
}

function markerPath(repo: string): string {
	return join(repo, ".git", RAN_NAME);
}

function writeMarker(repo: string, treeOid: string): void {
	const path = markerPath(repo);
	mkdirSync(dirname(path), { recursive: true });
	writeFileSync(path, `${treeOid}\n`);
}

function readMarker(repo: string): string | undefined {
	try {
		const text = readFileSync(markerPath(repo), "utf8").trim();
		return text.length === 0 ? undefined : text;
	} catch {
		return undefined;
	}
}

function readPendingFile(
	repo: string,
): { treeOid: string; tokens: readonly string[] } | undefined {
	try {
		const lines = readFileSync(pendingPath(repo), "utf8")
			.split("\n")
			.map((line) => line.trim())
			.filter((line) => line.length > 0);
		const treeOid = lines[0];
		const tokens = lines.slice(1);
		if (treeOid === undefined || tokens.length === 0) {
			return undefined;
		}
		return { treeOid, tokens };
	} catch {
		return undefined;
	}
}

export function readPendingTokens(repo: string): readonly string[] | undefined {
	return readPendingFile(repo)?.tokens;
}

export function readPendingToken(repo: string): string | undefined {
	const tokens = readPendingTokens(repo);
	if (tokens === undefined || tokens.length !== 1) {
		return undefined;
	}
	return tokens[0];
}

function shellQuote(value: string): string {
	return `'${value.replaceAll("'", `'\\''`)}'`;
}

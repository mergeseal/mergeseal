/**
 * CLI for the coding policy, the local hook, and the offline merge gate.
 */

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { toBiscuitFacts } from "../biscuit.js";
import { EXIT_FAIL, NEXT, textFailure, withError } from "../cli-contract.js";
import { parseTrustRoot } from "../trust.js";
import { readEd25519Key } from "../v1_1/didkey.js";
import { publicKeyBytesOf } from "../v1_1/ed25519.js";
import { formatIssuerJwks, parseIssuerJwks } from "../v1_1/jwks.js";
import type { IssuerKeyset } from "../v1_1/types.js";
import type { GateReason } from "./domain.js";
import { runGate } from "./gate.js";
import { type GateSnapshot, reviewQueuePlan } from "./hold.js";
import {
	guardCommit,
	installHooks,
	runHook,
	stampCommitMessage,
} from "./hook.js";
import { signPolicy } from "./policy.js";
import { commandSigner, type OrgSigner, type SignerMode } from "./signer.js";
import { explainVerdict } from "./verdict.js";

export class CodingUsageError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "CodingUsageError";
	}
}

type Flags = Map<string, string[]>;

export function runCodingCli(
	command: string,
	positionals: readonly string[],
	flags: Flags,
	json: boolean,
): void {
	const action = positionals[0] ?? "";
	switch (command) {
		case "policy":
			if (action !== "sign") {
				throw new CodingUsageError("policy requires sign");
			}
			signPolicyCommand(flags, json);
			return;
		case "hook":
			hookCommand(action, flags, json);
			return;
		case "gate":
			gateCommand(flags, json);
			return;
		case "hold":
			holdCommand(flags, json);
			return;
		case "bench":
			benchCommand();
			return;
		default:
			throw new CodingUsageError(`unknown command ${command}`);
	}
}

function signPolicyCommand(flags: Flags, json: boolean): void {
	const config = readOptionalConfig(flags);
	const repo = optional(flags, "repo") ?? process.cwd();
	const signer = signerFromFlags(flags);
	const issuerPrivateKey =
		signer === undefined
			? keyMaterial(flags, "issuer-key", config, repo, "issuer")
			: undefined;
	const signed = signPolicy({
		policyId: flagOr(flags, "policy-id", config?.policyId, "policy-id"),
		issuerId: flagOr(flags, "issuer-id", config?.issuerId, "issuer-id"),
		issuerKeyId: flagOr(
			flags,
			"issuer-key-id",
			config?.issuerKeyId,
			"issuer-key-id",
		),
		...(issuerPrivateKey === undefined ? {} : { issuerPrivateKey }),
		...(signer === undefined ? {} : { issuerSigner: signer }),
		allowedPaths: listOr(flags, "allow", config?.allowedPaths),
		protectedPaths: listOr(flags, "protect", config?.protectedPaths ?? []),
		maxFiles: numberOr(flags, "max-files", config?.maxFiles, "max-files"),
		maxLines: numberOr(flags, "max-lines", config?.maxLines, "max-lines"),
		testCommand: flagOr(
			flags,
			"test-command",
			config?.testCommand,
			"test-command",
		),
		lintCommand: optional(flags, "lint-command") ?? config?.lintCommand ?? "",
		typecheckCommand:
			optional(flags, "typecheck-command") ?? config?.typecheckCommand ?? "",
		freshWindowMs: windowOr(flags, config?.freshWindowMs),
		humanKeys: humanKeys(flags, config, repo),
		verifyTests: flags.has("verify-tests") || config?.verifyTests === true,
		packages: listOr(flags, "package", config?.packages ?? []),
		testPaths: listOr(flags, "test-path", config?.testPaths ?? []),
	});
	const out = optional(flags, "out") ?? configPath(config, repo, "policyFile");
	if (out !== undefined) {
		writeFileSync(resolve(repo, out), `${signed.token}\n`);
	}
	const jwksPath = configPath(config, repo, "issuerJwksFile");
	if (jwksPath !== undefined) {
		const publicKey =
			issuerPrivateKey === undefined
				? publicFromFlags(flags)
				: publicKeyBytesOf(issuerPrivateKey);
		const jwks = formatIssuerJwks({
			issuerId: signed.policy.issuerId,
			keys: [
				{
					kid: signed.policy.issuerKeyId,
					publicKey,
				},
			],
		});
		writeFileSync(
			resolve(repo, jwksPath),
			`${JSON.stringify(jwks, null, "\t")}\n`,
		);
	}
	emit(
		json,
		{ ok: true, token: signed.token, policyId: signed.policy.policyId },
		`${signed.token}\n`,
	);
}

function hookCommand(action: string, flags: Flags, json: boolean): void {
	if (flags.has("no-verify")) {
		throw new CodingUsageError("refusing --no-verify");
	}
	const repo = optional(flags, "repo") ?? process.cwd();
	switch (action) {
		case "install":
			installHooks(repo);
			emit(json, { ok: true, installed: true }, "installed\n");
			return;
		case "stamp":
			stampCommitMessage(repo, required(flags, "message-file"));
			emit(json, { ok: true }, "stamped\n");
			return;
		case "guard": {
			const guarded = guardCommit(repo, required(flags, "message-file"));
			if (!guarded.ok) {
				deny(json, guarded.reason ?? "skipped", false);
			}
			emit(json, { ok: true }, "guarded\n");
			return;
		}
		case "run":
			runHookCommand(repo, flags, json);
			return;
		default:
			throw new CodingUsageError("hook requires install, run, stamp, or guard");
	}
}

function runHookCommand(repo: string, flags: Flags, json: boolean): void {
	const config = readOptionalConfig(flags);
	const issuers = loadIssuers(flags, config, repo, true);
	const policyToken = readPolicyToken(flags, config, repo);
	const humanPrivateKey = optionalHuman(flags, config, repo);
	const humanId = optional(flags, "human-id") ?? config?.humanId;
	const now = optional(flags, "now");
	const agentTouched =
		flags.has("agent-touched") || config?.agentTouched === true;
	const signer = signerFromFlags(flags);
	const issuerPrivateKey =
		signer === undefined
			? keyMaterial(flags, "issuer-key", config, repo, "issuer")
			: undefined;
	const result = runHook({
		repo,
		policyToken,
		issuers,
		...(issuerPrivateKey === undefined ? {} : { issuerPrivateKey }),
		...(signer === undefined ? {} : { issuerSigner: signer }),
		agentPrivateKey: keyMaterial(flags, "agent-key", config, repo, "agent"),
		...(humanPrivateKey === undefined ? {} : { humanPrivateKey }),
		...(humanId === undefined ? {} : { humanId }),
		...(now === undefined ? {} : { nowMs: u64(now, "now") }),
		...(agentTouched ? { agentTouched: true } : {}),
	});
	if (!result.ok) {
		deny(json, result.reason ?? "tampered", false);
	}
	const tokens = result.tokens ?? [];
	emit(
		json,
		{
			ok: true,
			...(result.token === undefined ? {} : { token: result.token }),
			...(tokens.length === 0 ? {} : { tokens }),
		},
		tokens.length === 0 ? "nothing staged\n" : `${tokens.join("\n")}\n`,
	);
}

function gateCommand(flags: Flags, json: boolean): void {
	const repo = optional(flags, "repo") ?? process.cwd();
	const config = readOptionalConfig(flags);
	const warnOnly = flags.has("warn-only");
	const issuers = loadIssuers(flags, config, repo, false);
	const trust = loadTrust(flags, config, repo);
	const result = runGate({
		repo,
		issuers,
		...(trust === undefined ? {} : { trust }),
		...(flags.has("verify-tests") || config?.verifyTests === true
			? { verifyTests: true }
			: {}),
		...(optional(flags, "rev") === undefined
			? {}
			: { rev: required(flags, "rev") }),
		...(optional(flags, "base") === undefined
			? {}
			: { base: required(flags, "base") }),
		...(flags.has("staged") ? { staged: true } : {}),
		...(optional(flags, "token") === undefined
			? {}
			: { token: required(flags, "token") }),
		...(optional(flags, "now") === undefined
			? {}
			: { nowMs: u64(required(flags, "now"), "now") }),
		...(flags.has("as-of-issuance") ? { asOf: "issuance" as const } : {}),
	});
	const summary = explainVerdict({
		ok: result.ok,
		checks: result.checks,
		checked: result.checked,
		failed: result.failed,
		testsDetail: result.testsDetail,
		diffCompared: result.diffCompared,
		...(warnOnly ? { warnOnly: true } : {}),
		...(result.testCount === undefined ? {} : { testCount: result.testCount }),
		...(result.baseline === undefined ? {} : { baseline: result.baseline }),
		...(result.reason === undefined ? {} : { reason: result.reason }),
	});
	const facts = biscuitFacts(flags, result);
	const body = {
		ok: result.ok,
		badge: result.ok ? "pass" : "fail",
		checks: result.checks,
		summary,
		...(result.reason === undefined ? {} : { reason: result.reason }),
		...(result.rev === undefined ? {} : { rev: result.rev }),
		checked: result.checked,
		failed: result.failed,
		...(warnOnly ? { warnOnly: true } : {}),
		...(facts === undefined ? {} : { biscuitFacts: facts }),
	};
	const failing = !result.ok && !warnOnly;
	const error = result.reason ?? "verify failed";
	const payload = failing ? withError(body, error, EXIT_FAIL, NEXT.gate) : body;
	const text = facts === undefined ? `${summary}\n` : `${summary}\n${facts}\n`;
	emit(json, payload, text);
	if (failing) {
		if (!json) {
			process.stderr.write(textFailure(error, NEXT.gate));
		}
		process.exit(EXIT_FAIL);
	}
}

function holdCommand(flags: Flags, json: boolean): void {
	const path = required(flags, "result");
	const parsed = JSON.parse(readFileSync(path, "utf8")) as unknown;
	if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
		throw new CodingUsageError("--result must be a gate JSON object");
	}
	const plan = reviewQueuePlan(parsed as GateSnapshot);
	emit(
		json,
		plan,
		`${plan.hold ? "hold" : "release"}\n${plan.label}\n${plan.draft ? "draft" : "ready"}\n`,
	);
}

function benchCommand(): void {
	const result = spawnSync(
		"cargo",
		["run", "--release", "-p", "mergeseal", "--bin", "mergeseal-bench"],
		{ stdio: "inherit" },
	);
	process.exit(result.status ?? 1);
}

type ConfigFile = {
	readonly policyId?: string;
	readonly issuerId?: string;
	readonly issuerKeyId?: string;
	readonly allowedPaths?: readonly string[];
	readonly protectedPaths?: readonly string[];
	readonly maxFiles?: number;
	readonly maxLines?: number;
	readonly testCommand?: string;
	readonly lintCommand?: string;
	readonly typecheckCommand?: string;
	readonly freshWindowMs?: string;
	readonly humanId?: string;
	readonly agentTouched?: boolean;
	readonly verifyTests?: boolean;
	readonly packages?: readonly string[];
	readonly testPaths?: readonly string[];
	readonly trustRootFile?: string;
	readonly issuerPrivateKeyFile?: string;
	readonly agentPrivateKeyFile?: string;
	readonly humanPrivateKeyFile?: string;
	readonly issuerJwksFile?: string;
	readonly policyFile?: string;
};

function readOptionalConfig(flags: Flags): ConfigFile | undefined {
	const path = optional(flags, "config");
	if (path === undefined) {
		return undefined;
	}
	const value = JSON.parse(readFileSync(path, "utf8")) as unknown;
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw new CodingUsageError("--config must be a JSON object");
	}
	return value as ConfigFile;
}

function loadIssuers(
	flags: Flags,
	config: ConfigFile | undefined,
	repo: string,
	requiredJwks: boolean,
): IssuerKeyset[] {
	const path =
		optional(flags, "issuer-jwks") ??
		configPath(config, repo, "issuerJwksFile");
	if (path === undefined || !existsSync(resolve(repo, path))) {
		if (!requiredJwks) {
			return [];
		}
		throw new CodingUsageError("missing --issuer-jwks");
	}
	return [
		parseIssuerJwks(JSON.parse(readFileSync(resolve(repo, path), "utf8"))),
	];
}

function readPolicyToken(
	flags: Flags,
	config: ConfigFile | undefined,
	repo: string,
): string {
	const inline = optional(flags, "policy");
	if (inline?.startsWith("acp.")) {
		return inline;
	}
	const path = inline ?? configPath(config, repo, "policyFile");
	if (path === undefined) {
		throw new CodingUsageError("missing --policy");
	}
	return readFileSync(resolve(repo, path), "utf8").trim();
}

function keyMaterial(
	flags: Flags,
	flag: string,
	config: ConfigFile | undefined,
	repo: string,
	kind: "issuer" | "agent",
): string {
	const inline = optional(flags, flag);
	if (inline !== undefined) {
		return inline;
	}
	const file =
		kind === "issuer"
			? config?.issuerPrivateKeyFile
			: config?.agentPrivateKeyFile;
	if (file === undefined) {
		throw new CodingUsageError(`missing --${flag}`);
	}
	return readFileSync(resolve(repo, file), "utf8").trim();
}

function optionalHuman(
	flags: Flags,
	config: ConfigFile | undefined,
	repo: string,
): string | undefined {
	const inline = optional(flags, "human-key");
	if (inline !== undefined) {
		return inline;
	}
	if (config?.humanPrivateKeyFile === undefined) {
		return undefined;
	}
	return readFileSync(resolve(repo, config.humanPrivateKeyFile), "utf8").trim();
}

function humanKeys(
	flags: Flags,
	config: ConfigFile | undefined,
	repo: string,
): Uint8Array[] {
	const listed = flags.get("human-public-key") ?? [];
	const keys = listed.map((value) => publicFromText(value));
	const human = optionalHuman(flags, config, repo);
	if (human !== undefined) {
		keys.push(publicKeyBytesOf(human));
	}
	return keys;
}

function signerFromFlags(flags: Flags): OrgSigner | undefined {
	const command = optional(flags, "issuer-signer-command");
	if (command === undefined) {
		return undefined;
	}
	return commandSigner(
		command,
		signerMode(optional(flags, "issuer-signer-mode")),
	);
}

function signerMode(value: string | undefined): SignerMode {
	switch (value) {
		case "external":
		case "ci":
		case "keychain":
			return value;
		default:
			throw new CodingUsageError(
				"--issuer-signer-mode must be external, ci, or keychain",
			);
	}
}

function publicFromFlags(flags: Flags): Uint8Array {
	const listed = optional(flags, "issuer-public-key");
	if (listed === undefined) {
		throw new CodingUsageError("missing --issuer-public-key");
	}
	return publicFromText(listed);
}

function loadTrust(flags: Flags, config: ConfigFile | undefined, repo: string) {
	const path =
		optional(flags, "trust-root") ?? configPath(config, repo, "trustRootFile");
	if (path === undefined) {
		return undefined;
	}
	return parseTrustRoot(new Uint8Array(readFileSync(resolve(repo, path))));
}

function biscuitFacts(
	flags: Flags,
	result: ReturnType<typeof runGate>,
): string | undefined {
	if (!flags.has("biscuit-facts") || result.ok !== true) {
		return undefined;
	}
	const issuerId = result.issuerId;
	const keyId = result.keyId;
	if (issuerId === undefined || keyId === undefined) {
		return undefined;
	}
	return toBiscuitFacts({
		verified: true,
		testsPassed: result.checks.tests === "pass",
		secretsClean: result.checks.secrets === "pass",
		humanCosigned: result.checks.human === "pass",
		issuerId,
		keyId,
	});
}

function publicFromText(value: string): Uint8Array {
	const raw = readEd25519Key(value);
	if (raw === undefined) {
		throw new CodingUsageError("human public key must be 32 bytes");
	}
	return raw;
}

function flagOr(
	flags: Flags,
	name: string,
	fallback: string | undefined,
	label: string,
): string {
	return optional(flags, name) ?? fallback ?? missing(label);
}

function listOr(
	flags: Flags,
	name: string,
	fallback: readonly string[] | undefined,
): string[] {
	const values = flags.get(name);
	if (values !== undefined && values.length > 0) {
		return values;
	}
	return [...(fallback ?? [])];
}

function numberOr(
	flags: Flags,
	name: string,
	fallback: number | undefined,
	label: string,
): number {
	const text = optional(flags, name);
	if (text === undefined) {
		if (fallback === undefined) {
			return missing(label);
		}
		return fallback;
	}
	if (!/^\d+$/.test(text)) {
		throw new CodingUsageError(`${label} must be an integer`);
	}
	const value = Number(text);
	if (!Number.isSafeInteger(value)) {
		throw new CodingUsageError(`${label} is out of range`);
	}
	return value;
}

function windowOr(flags: Flags, fallback: string | undefined): bigint {
	const text = optional(flags, "fresh-window") ?? fallback;
	if (text === undefined) {
		return missing("fresh-window");
	}
	return u64(text, "fresh-window");
}

function configPath(
	config: ConfigFile | undefined,
	repo: string,
	key: "policyFile" | "issuerJwksFile" | "trustRootFile",
): string | undefined {
	const value = config?.[key];
	if (value === undefined) {
		return undefined;
	}
	return resolve(repo, value);
}

function resolve(repo: string, path: string): string {
	return isAbsolute(path) ? path : join(repo, path);
}

function required(flags: Flags, name: string): string {
	return optional(flags, name) ?? missing(name);
}

function optional(flags: Flags, name: string): string | undefined {
	const values = flags.get(name);
	return values === undefined ? undefined : values[values.length - 1];
}

function u64(text: string, label: string): bigint {
	if (!/^\d+$/.test(text)) {
		throw new CodingUsageError(`${label} must be an unsigned integer`);
	}
	const value = BigInt(text);
	if (value >= 2n ** 64n) {
		throw new CodingUsageError(`${label} must fit in u64`);
	}
	return value;
}

function missing(label: string): never {
	throw new CodingUsageError(`missing --${label}`);
}

function deny(json: boolean, reason: GateReason, warnOnly: boolean): never {
	if (warnOnly) {
		const warned = { ok: false, reason, warnOnly: true };
		if (json) {
			process.stdout.write(`${JSON.stringify(warned)}\n`);
		} else {
			process.stderr.write(`mergeseal: ${reason}\n`);
		}
		process.exit(0);
	}
	const body = withError({ reason }, reason, EXIT_FAIL, NEXT.gate);
	if (json) {
		process.stdout.write(`${JSON.stringify(body)}\n`);
	} else {
		process.stderr.write(textFailure(reason, NEXT.gate));
	}
	process.exit(EXIT_FAIL);
}

function emit(json: boolean, value: unknown, text: string): void {
	if (json) {
		process.stdout.write(`${JSON.stringify(value)}\n`);
		return;
	}
	process.stdout.write(text);
}

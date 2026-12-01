/**
 * CLI for the native certificate, the warn-only local check, and the
 * multi-stack view. The quickstart never opens a socket.
 */

import { readFileSync } from "node:fs";

import { EXIT_FAIL, NEXT, textFailure, withError } from "../cli-contract.js";
import { fromHex, toHex } from "../v1_1/bytes.js";
import { readEd25519Key } from "../v1_1/didkey.js";
import { publicKeyBytesOf } from "../v1_1/ed25519.js";
import {
	certificateDigest,
	claimCommitment,
	type IssueInput,
	issueNative,
	parseNativeToken,
	referenceCorePlusSeal,
	textValue,
} from "./cert.js";
import { CORE_PLUS_SEAL_BUDGET } from "./domain.js";
import {
	type CheckAction,
	type CheckResult,
	checkCertificate,
	type LookupAnswer,
} from "./hook.js";
import { lookupStatus } from "./http.js";
import { loadRegistry } from "./registry.js";
import { type Decay, type OptedOut, readMultiStackView } from "./view.js";

export class NativeUsageError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "NativeUsageError";
	}
}

type Flags = Map<string, string[]>;

export function runNativeCli(
	positionals: readonly string[],
	flags: Flags,
	json: boolean,
): void | Promise<void> {
	const action = positionals[0] ?? "";
	switch (action) {
		case "quickstart":
			writeQuickstart(json);
			return;
		case "issue":
			writeIssue(flags, json);
			return;
		case "verify":
			return verifyCommand(positionals[1], flags, json);
		case "stacks":
			writeStacks(flags, json);
			return;
		default:
			throw new NativeUsageError(
				"native requires quickstart, issue, verify, or stacks",
			);
	}
}

function writeQuickstart(json: boolean): void {
	const issued = referenceCorePlusSeal();
	const keys = new Map([[toHex(issued.publicKey), issued.publicKey]]);
	const result = checkCertificate(issued.token, {
		nowMs: BigInt(Date.now()),
		warnOnly: true,
		requireSeal: true,
		keys,
		lookup: { status: "offline" },
	});
	const body = {
		...resultBody(result),
		warnOnly: true,
		budget: CORE_PLUS_SEAL_BUDGET,
		withinBudget: issued.bytes.length <= CORE_PLUS_SEAL_BUDGET,
	};
	const failing = !result.ok || issued.bytes.length > CORE_PLUS_SEAL_BUDGET;
	const error = result.reason ?? result.state;
	const payload = failing
		? withError(body, error, EXIT_FAIL, NEXT.quickstart)
		: body;
	emit(
		json,
		payload,
		`warn-only local check ${result.ok ? "passed" : "failed"}\nregistry: offline\nbytes: ${issued.bytes.length}/${CORE_PLUS_SEAL_BUDGET}\nno certificate bytes and no code left this machine\n`,
	);
	if (failing) {
		if (!json) {
			process.stderr.write(textFailure(error, NEXT.quickstart));
		}
		process.exit(EXIT_FAIL);
	}
}

function writeIssue(flags: Flags, json: boolean): void {
	const claims = claimFromFlags(flags);
	const undo = undoFromFlags(flags);
	const input: IssueInput = {
		subject: hexWidth(required(flags, "subject-hex"), 32, "subject-hex"),
		issuedAtMs: u64(required(flags, "issued-at"), "issued-at"),
		freshUntilMs: u64(required(flags, "fresh-until"), "fresh-until"),
		expiresAtMs: u64(required(flags, "expires-at"), "expires-at"),
		...(optional(flags, "tier") === undefined
			? {}
			: { tier: numberFlag(required(flags, "tier"), "tier") }),
		...(optional(flags, "caps") === undefined
			? {}
			: { capsBits: u64(required(flags, "caps"), "caps") }),
		...(claims === undefined ? {} : { claims }),
		...(undo === undefined ? {} : { undo }),
	};
	const key = optional(flags, "key");
	const issued = issueNative(
		key === undefined
			? input
			: {
					...input,
					seals: [
						{
							privateKey: key,
							kid:
								optional(flags, "kid") === undefined
									? publicKeyBytesOf(key)
									: hexWidth(required(flags, "kid"), 32, "kid"),
							covers: coversOf(flags),
						},
					],
				},
	);
	emit(
		json,
		{
			ok: true,
			token: issued.token,
			id: toHex(issued.id),
			bytes: issued.bytes.length,
		},
		`${issued.token}\n`,
	);
}

function verifyCommand(
	token: string | undefined,
	flags: Flags,
	json: boolean,
): Promise<void> | void {
	if (token === undefined || token === "") {
		throw new NativeUsageError("missing token");
	}
	const registry = optional(flags, "registry");
	if (registry === undefined) {
		finishVerify(token, flags, json, { status: "offline" });
		return;
	}
	return verifyOnline(token, flags, json, registry);
}

async function verifyOnline(
	token: string,
	flags: Flags,
	json: boolean,
	registry: string,
): Promise<void> {
	const parsed = parseNativeToken(token);
	const lookup =
		parsed === undefined
			? { status: "offline" as const }
			: await lookupStatus(registry, certificateDigest(parsed.bytes));
	finishVerify(token, flags, json, lookup);
}

function finishVerify(
	token: string,
	flags: Flags,
	json: boolean,
	lookup: LookupAnswer,
): void {
	const keys = keysFromFlags(flags);
	const result = checkCertificate(token, {
		nowMs:
			optional(flags, "now") === undefined
				? BigInt(Date.now())
				: u64(required(flags, "now"), "now"),
		...(flags.has("as-of-issuance") ? { asOf: "issuance" as const } : {}),
		lookup,
		action: actionOf(optional(flags, "action") ?? "use"),
		...(flags.has("warn-only") ? { warnOnly: true } : {}),
		...(flags.has("fail-closed") ? { failClosed: true } : {}),
		...(flags.has("require-seal") ? { requireSeal: true } : {}),
		...(keys === undefined ? {} : { keys }),
		...(optional(flags, "pin") === undefined
			? {}
			: { pinMs: u64(required(flags, "pin"), "pin") }),
		...(optional(flags, "undo-pin") === undefined
			? {}
			: { undoPinMs: u64(required(flags, "undo-pin"), "undo-pin") }),
	});
	const warnOnly = flags.has("warn-only");
	const failing = !result.ok && !warnOnly;
	const body = {
		...resultBody(result),
		...(warnOnly ? { warnOnly: true } : {}),
	};
	const error = result.reason ?? result.state;
	const payload = failing
		? withError(body, error, EXIT_FAIL, NEXT.nativeVerify)
		: body;
	emit(
		json,
		payload,
		`${result.ok ? "pass" : "deny"} ${result.state}${result.reason === undefined ? "" : ` ${result.reason}`}\nregistry: ${result.registry}\n`,
	);
	if (failing) {
		if (!json) {
			process.stderr.write(textFailure(error, NEXT.nativeVerify));
		}
		process.exit(EXIT_FAIL);
	}
}

function writeStacks(flags: Flags, json: boolean): void {
	if (!flags.has("enable-multi-stack")) {
		throw new NativeUsageError("multi-stack view is off");
	}
	const registry = loadRegistry(readJson(required(flags, "file")));
	const view = readMultiStackView(
		registry,
		hexWidth(required(flags, "subject-hex"), 32, "subject-hex"),
		{
			enabled: true,
			nowMs: u64(required(flags, "now"), "now"),
			windowMs: u64(required(flags, "window"), "window"),
			decay: decayOf(optional(flags, "decay") ?? "one-step"),
			optedOut: optedOutOf(optional(flags, "opted-out") ?? "unrated"),
			stacks: repeat(flags, "stack"),
		},
	);
	if (!view.enabled) {
		throw new NativeUsageError("multi-stack view is off");
	}
	emit(
		json,
		{
			enabled: true,
			worst: view.worst,
			stacks: view.stacks.map((stack) => ({
				stackId: stack.stackId,
				tier: stack.tier,
				...(stack.suiteId === undefined ? {} : { suiteId: stack.suiteId }),
				...(stack.testedAtMs === undefined
					? {}
					: { testedAtMs: stack.testedAtMs.toString() }),
			})),
		},
		`${view.stacks.length} stacks\n`,
	);
}

function resultBody(result: CheckResult): Record<string, unknown> {
	return {
		ok: result.ok,
		parsed: result.parsed,
		authenticated: result.authenticated,
		state: result.state,
		blocks: result.blocks,
		registry: result.registry,
		synced: result.synced,
		network: result.network,
		...(result.reason === undefined ? {} : { reason: result.reason }),
		...(result.warning === undefined ? {} : { warning: result.warning }),
		...(result.bytes === undefined ? {} : { bytes: result.bytes }),
		...(result.id === undefined ? {} : { id: result.id }),
		...(result.pinMs === undefined ? {} : { pinMs: result.pinMs.toString() }),
		...(result.undoPinMs === undefined
			? {}
			: { undoPinMs: result.undoPinMs.toString() }),
	};
}

function claimFromFlags(flags: Flags): Map<number, Uint8Array> | undefined {
	const id = optional(flags, "claim-id");
	if (id === undefined) {
		return undefined;
	}
	const salt = hexWidth(required(flags, "claim-salt"), 16, "claim-salt");
	const value = textValue(required(flags, "claim-value-text"));
	return new Map([[numberFlag(id, "claim-id"), claimCommitment(salt, value)]]);
}

function undoFromFlags(flags: Flags): IssueInput["undo"] {
	const replaces = optional(flags, "undo-replaces");
	if (replaces === undefined) {
		return undefined;
	}
	const reason = numberFlag(required(flags, "undo-reason"), "undo-reason");
	switch (reason) {
		case 1:
		case 2:
		case 3:
			return {
				replaces: hexWidth(replaces, 16, "undo-replaces"),
				reason,
				atMs: u64(required(flags, "undo-at"), "undo-at"),
			};
		default:
			throw new NativeUsageError("undo reason must be 1, 2, or 3");
	}
}

function coversOf(flags: Flags): number[] {
	const listed = repeat(flags, "cover");
	if (listed.length === 0) {
		return [2, 3];
	}
	return listed.map((item) => numberFlag(item, "cover"));
}

function keysFromFlags(flags: Flags): Map<string, Uint8Array> | undefined {
	const raw = optional(flags, "public-key");
	if (raw === undefined) {
		return undefined;
	}
	const publicKey = key32(raw, "public-key");
	const kid =
		optional(flags, "kid") === undefined
			? publicKey
			: hexWidth(required(flags, "kid"), 32, "kid");
	return new Map([[toHex(kid), publicKey]]);
}

function actionOf(value: string): CheckAction {
	switch (value) {
		case "use":
		case "cancel":
		case "closeout":
			return value;
		default:
			throw new NativeUsageError("action must be use, cancel, or closeout");
	}
}

function decayOf(value: string): Decay {
	switch (value) {
		case "one-step":
		case "per-window":
			return value;
		default:
			throw new NativeUsageError("decay must be one-step or per-window");
	}
}

function optedOutOf(value: string): OptedOut {
	switch (value) {
		case "unrated":
		case "omit":
			return value;
		default:
			throw new NativeUsageError("opted-out must be unrated or omit");
	}
}

function required(flags: Flags, name: string): string {
	const value = optional(flags, name);
	if (value === undefined) {
		throw new NativeUsageError(`missing --${name}`);
	}
	return value;
}

function optional(flags: Flags, name: string): string | undefined {
	const values = flags.get(name);
	return values === undefined ? undefined : values[values.length - 1];
}

function repeat(flags: Flags, name: string): string[] {
	return flags.get(name) ?? [];
}

function u64(text: string, label: string): bigint {
	if (!/^\d+$/.test(text)) {
		throw new NativeUsageError(`${label} must be an unsigned integer`);
	}
	return BigInt(text);
}

function numberFlag(text: string, label: string): number {
	if (!/^\d+$/.test(text)) {
		throw new NativeUsageError(`${label} must be an integer`);
	}
	const value = Number(text);
	if (!Number.isSafeInteger(value)) {
		throw new NativeUsageError(`${label} is out of range`);
	}
	return value;
}

function hexWidth(text: string, width: number, label: string): Uint8Array {
	if (!/^[0-9a-fA-F]+$/.test(text) || text.length !== width * 2) {
		throw new NativeUsageError(`${label} must be ${width} bytes of hex`);
	}
	return fromHex(text.toLowerCase());
}

function key32(text: string, label: string): Uint8Array {
	const raw = readEd25519Key(text);
	if (raw === undefined) {
		throw new NativeUsageError(`${label} must be 32 bytes`);
	}
	return raw;
}

function readJson(path: string): unknown {
	try {
		return JSON.parse(readFileSync(path, "utf8")) as unknown;
	} catch (error) {
		const message = error instanceof Error ? error.message : "unreadable";
		throw new NativeUsageError(`cannot read ${path}: ${message}`);
	}
}

function emit(json: boolean, value: unknown, text: string): void {
	if (json) {
		process.stdout.write(`${JSON.stringify(value)}\n`);
		return;
	}
	process.stdout.write(text);
}

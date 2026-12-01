/**
 * Portable commands: verify, trailer, hook, and receipt.
 * Exit 0 is verified, exit 1 is a policy or verify failure, exit 2 is usage or config.
 */

import { readFileSync } from "node:fs";

import { EXIT_FAIL, NEXT, textFailure, withError } from "../cli-contract.js";
import { checkCertificate } from "../native/hook.js";
import { toHex } from "../v1_1/bytes.js";
import { readEd25519Key } from "../v1_1/didkey.js";
import { readCompact } from "./compact.js";
import {
	type AgentHost,
	PortableError,
	PortableUsageError,
	TRAILER_KEY,
} from "./domain.js";
import { emitCertificate } from "./hook.js";
import { createReceipt } from "./receipt.js";
import { CI_SNIPPETS, CI_TARGETS } from "./snippets.js";
import {
	applyAgentCertificate,
	readAgentCertificate,
	readCommitCertificate,
} from "./trailer.js";

type Flags = Map<string, string[]>;

export function runPortableCli(
	positionals: readonly string[],
	flags: Flags,
	json: boolean,
): void {
	const action = positionals[0] ?? "";
	switch (action) {
		case "verify":
			verifyCommand(positionals[1], flags, json);
			return;
		case "trailer":
			trailerCommand(positionals[1] ?? "", flags, json);
			return;
		case "hook":
			hookCommand(positionals[1] ?? "", flags, json);
			return;
		case "receipt":
			receiptCommand(flags, json);
			return;
		case "snippets":
			snippetsCommand(json);
			return;
		default:
			throw new PortableUsageError(
				"portable requires verify, trailer, hook, receipt, or snippets",
			);
	}
}

function verifyCommand(
	tokenArg: string | undefined,
	flags: Flags,
	json: boolean,
): void {
	const token = tokenArg ?? required(flags, "token");
	const now = u64(required(flags, "now"), "now");
	const publicKey = key32(required(flags, "public-key"));
	const compact = readCompact(token);
	const keys = new Map([[toHex(publicKey), publicKey]]);
	const result = checkCertificate(token, {
		nowMs: now,
		...(flags.has("as-of-issuance") ? { asOf: "issuance" as const } : {}),
		requireSeal: true,
		keys,
		lookup: { status: "offline" },
		action: "use",
	});
	const ok = result.ok && result.authenticated && result.state === "fresh";
	const body = {
		ok,
		state: result.state,
		bytes: compact.bytes.length,
		...(result.reason === undefined ? {} : { reason: result.reason }),
	};
	const text = ok
		? `ok ${result.state} ${compact.bytes.length}\n`
		: `reject ${result.state}\n`;
	if (ok) {
		emit(json, body, text);
		return;
	}
	const error = result.reason ?? result.state;
	emit(json, withError(body, error, EXIT_FAIL, NEXT.portableVerify), text);
	if (!json) {
		process.stderr.write(textFailure(error, NEXT.portableVerify));
	}
	process.exit(EXIT_FAIL);
}

function trailerCommand(action: string, flags: Flags, json: boolean): void {
	switch (action) {
		case "write": {
			const message = readText(required(flags, "message-file"));
			const token = required(flags, "token");
			const next = applyAgentCertificate(message, token);
			emit(json, { ok: true, message: next, token }, next);
			return;
		}
		case "read": {
			const token = readTrailer(flags);
			if (token === undefined) {
				throw new PortableError("invalid", `commit has no ${TRAILER_KEY}`);
			}
			readCompact(token);
			emit(json, { ok: true, token }, `${token}\n`);
			return;
		}
		default:
			throw new PortableUsageError("trailer requires write or read");
	}
}

function readTrailer(flags: Flags): string | undefined {
	const file = optional(flags, "message-file");
	if (file !== undefined) {
		return readAgentCertificate(readText(file));
	}
	const repo = optional(flags, "repo");
	const rev = optional(flags, "rev");
	if (repo === undefined || rev === undefined) {
		throw new PortableUsageError(
			"trailer read needs --message-file or --repo and --rev",
		);
	}
	return readCommitCertificate(repo, rev);
}

function hookCommand(action: string, flags: Flags, json: boolean): void {
	if (action !== "emit") {
		throw new PortableUsageError("hook requires emit");
	}
	const host = hostOf(required(flags, "host"));
	const emitted = emitCertificate(
		host,
		required(flags, "agent-id"),
		{
			issuedAtMs: u64(required(flags, "issued-at"), "issued-at"),
			freshUntilMs: u64(required(flags, "fresh-until"), "fresh-until"),
			expiresAtMs: u64(required(flags, "expires-at"), "expires-at"),
			...(optional(flags, "tier") === undefined
				? {}
				: { tier: numberFlag(required(flags, "tier"), "tier") }),
			...(optional(flags, "caps") === undefined
				? {}
				: { capsBits: u64(required(flags, "caps"), "caps") }),
		},
		hookKey(flags),
	);
	emit(
		json,
		{
			ok: true,
			host: emitted.host,
			subject: emitted.subject,
			token: emitted.token,
			bytes: emitted.bytes,
		},
		`${emitted.token}\n`,
	);
}

function receiptCommand(flags: Flags, json: boolean): void {
	const built = createReceipt({
		deployId: required(flags, "deploy"),
		token: required(flags, "token"),
		tests: {
			id: required(flags, "tests-id"),
			exitCode: numberFlag(required(flags, "tests-exit"), "tests-exit"),
			atMs: u64(required(flags, "tests-at"), "tests-at"),
		},
		approval: {
			by: required(flags, "approval-by"),
			atMs: u64(required(flags, "approval-at"), "approval-at"),
		},
	});
	const now = optional(flags, "now");
	const key = optional(flags, "public-key");
	if (now !== undefined && key !== undefined) {
		const publicKey = key32(key);
		const checked = checkCertificate(built.token, {
			nowMs: u64(now, "now"),
			requireSeal: true,
			keys: new Map([[toHex(publicKey), publicKey]]),
			lookup: { status: "offline" },
			action: "use",
		});
		if (!checked.ok) {
			throw new PortableError("invalid", "certificate did not verify");
		}
	}
	emit(
		json,
		{ ok: true, receipt: built.receipt, markdown: built.markdown },
		built.markdown,
	);
}

function snippetsCommand(json: boolean): void {
	const lines = CI_TARGETS.map((target) => CI_SNIPPETS[target]);
	emit(json, { ok: true, snippets: CI_SNIPPETS }, `${lines.join("\n")}\n`);
}

function hostOf(value: string): AgentHost {
	switch (value) {
		case "cursor":
		case "claude-code":
		case "codex":
		case "windsurf":
		case "cli":
			return value;
		default:
			throw new PortableUsageError(`unknown host ${value}`);
	}
}

function key32(text: string): Uint8Array {
	const raw = readEd25519Key(text);
	if (raw === undefined) {
		throw new PortableUsageError("public-key must be 32 bytes");
	}
	return raw;
}

function readText(path: string): string {
	try {
		return readFileSync(path, "utf8");
	} catch (error) {
		const message = error instanceof Error ? error.message : "unreadable";
		throw new PortableUsageError(`cannot read ${path}: ${message}`);
	}
}

function hookKey(flags: Flags): string {
	const flagged = optional(flags, "key");
	if (flagged !== undefined && flagged.length > 0) {
		return flagged;
	}
	const fromEnv = process.env.MERGESEAL_KEY;
	if (fromEnv !== undefined && fromEnv.length > 0) {
		return fromEnv;
	}
	throw new PortableUsageError("missing --key");
}

function required(flags: Flags, name: string): string {
	const value = optional(flags, name);
	if (value === undefined) {
		throw new PortableUsageError(`missing --${name}`);
	}
	return value;
}

function optional(flags: Flags, name: string): string | undefined {
	const values = flags.get(name);
	return values === undefined ? undefined : values[values.length - 1];
}

function u64(text: string, label: string): bigint {
	if (!/^\d+$/u.test(text) || BigInt(text) >= 2n ** 64n) {
		throw new PortableUsageError(`${label} must be a u64`);
	}
	return BigInt(text);
}

function numberFlag(text: string, label: string): number {
	if (!/^\d+$/u.test(text)) {
		throw new PortableUsageError(`${label} must be an integer`);
	}
	const value = Number(text);
	if (!Number.isSafeInteger(value)) {
		throw new PortableUsageError(`${label} is out of range`);
	}
	return value;
}

function emit(json: boolean, value: unknown, text: string): void {
	if (json) {
		process.stdout.write(`${JSON.stringify(value)}\n`);
		return;
	}
	process.stdout.write(text);
}

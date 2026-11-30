/**
 * Header guard for an MCP or API tool call.
 * Reads `X-Agent-Certificate` and verifies the compact certificate locally.
 */

import type { IncomingMessage, ServerResponse } from "node:http";

import { installNodeCrypto } from "../coding/fast-ed25519.js";
import { forbiddenContent } from "../native/domain.js";
import { checkCertificate, type NativeState } from "../native/hook.js";
import { isToken } from "../v1_1/domain.js";
import { readCompact } from "./compact.js";
import { assertNever, PortableError } from "./domain.js";

const HEADER = "x-agent-certificate";
const SUB_MILLISECOND = 1_000_000n;

export type GuardKind = "mcp" | "api";

export type GuardedCall = {
	readonly kind: GuardKind;
	readonly name: string;
};

export type GuardOptions = {
	readonly nowMs: bigint;
	readonly keys: ReadonlyMap<string, Uint8Array>;
};

export type GuardResult = {
	readonly allow: boolean;
	readonly status: 200 | 403;
	readonly state: NativeState;
	readonly nanoseconds: bigint;
	readonly subMillisecond: boolean;
	readonly kind: GuardKind;
	readonly reason?: string;
};

let cryptoReady = false;

export function guardCall(
	headers: Readonly<Record<string, string | string[] | undefined>>,
	call: GuardedCall,
	options: GuardOptions,
): GuardResult {
	assertKind(call.kind);
	const nameKind = forbiddenContent(call.name);
	if (!isToken(call.name) || nameKind !== undefined) {
		return reject(call.kind, "rejected", "forbidden_tool", 0n);
	}
	const token = headerToken(headers);
	if (token === undefined) {
		return reject(call.kind, "rejected", "missing", 0n);
	}
	try {
		readCompact(token);
	} catch (error) {
		if (error instanceof PortableError) {
			return reject(call.kind, "rejected", "not_compact", 0n);
		}
		throw error;
	}
	ensureCrypto();
	const started = process.hrtime.bigint();
	const checked = checkCertificate(token, {
		nowMs: options.nowMs,
		requireSeal: true,
		keys: options.keys,
		lookup: { status: "offline" },
		action: "use",
	});
	const nanoseconds = process.hrtime.bigint() - started;
	const allow =
		checked.ok && checked.authenticated && checked.state === "fresh";
	return {
		allow,
		status: allow ? 200 : 403,
		state: checked.state,
		nanoseconds,
		subMillisecond: nanoseconds < SUB_MILLISECOND,
		kind: call.kind,
		...(checked.reason === undefined ? {} : { reason: checked.reason }),
	};
}

export function handleGuarded(
	req: IncomingMessage,
	res: ServerResponse,
	call: GuardedCall,
	options: GuardOptions,
): GuardResult {
	const result = guardCall(req.headers, call, options);
	const body = JSON.stringify({
		allow: result.allow,
		state: result.state,
	});
	res.writeHead(result.status, {
		"content-type": "application/json; charset=utf-8",
		"x-verify-us": microseconds(result.nanoseconds),
	});
	res.end(body);
	return result;
}

function headerToken(
	headers: Readonly<Record<string, string | string[] | undefined>>,
): string | undefined {
	let token: string | undefined;
	for (const [name, value] of Object.entries(headers)) {
		if (name.toLowerCase() !== HEADER) {
			continue;
		}
		if (Array.isArray(value) || value === undefined || token !== undefined) {
			return undefined;
		}
		token = value.trim();
	}
	if (token === undefined || token.length === 0) {
		return undefined;
	}
	return token;
}

function reject(
	kind: GuardKind,
	state: NativeState,
	reason: string,
	nanoseconds: bigint,
): GuardResult {
	return {
		allow: false,
		status: 403,
		state,
		nanoseconds,
		subMillisecond: false,
		kind,
		reason,
	};
}

function microseconds(nanoseconds: bigint): string {
	return (nanoseconds / 1000n).toString();
}

function ensureCrypto(): void {
	if (!cryptoReady) {
		installNodeCrypto();
		cryptoReady = true;
	}
}

function assertKind(kind: GuardKind): void {
	switch (kind) {
		case "mcp":
		case "api":
			return;
		default:
			assertNever(kind);
	}
}

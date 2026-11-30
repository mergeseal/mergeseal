/**
 * Local stdio MCP server. JSON-RPC 2.0, one message per line.
 * Tools verify, inspect, and seal on this machine. No network call.
 */

import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { parseNativeToken } from "./native/cert.js";
import { checkCertificate } from "./native/hook.js";
import { readCompact } from "./portable/compact.js";
import type { AgentHost } from "./portable/domain.js";
import { PortableError } from "./portable/domain.js";
import { emitCertificate } from "./portable/hook.js";
import { toHex } from "./v1_1/bytes.js";
import { parseToken } from "./v1_1/cert.js";
import { readEd25519Key } from "./v1_1/didkey.js";
import type { CertView } from "./v1_1/types.js";
import { assertNever } from "./v1_1/types.js";

const PARSE_ERROR = -32700;
const INVALID_REQUEST = -32600;
const METHOD_NOT_FOUND = -32601;
const INVALID_PARAMS = -32602;
const PROTOCOLS = ["2024-11-05", "2025-03-26", "2025-06-18"] as const;
const HOSTS = ["cursor", "claude-code", "codex", "windsurf", "cli"] as const;

const UNSIGNED = {
	type: "string",
	pattern: "^[0-9]+$",
	description: "Unix milliseconds as a decimal string",
} as const;

export const MCP_TOOLS = [
	{
		name: "mergeseal_verify",
		description: "Verify a compact MergeSeal on this machine. No network call.",
		inputSchema: {
			$schema: "https://json-schema.org/draft/2020-12/schema",
			type: "object",
			additionalProperties: false,
			required: ["token", "now", "publicKey"],
			properties: {
				token: {
					type: "string",
					description: "Compact ac1. token",
				},
				now: UNSIGNED,
				publicKey: {
					type: "string",
					description: "32-byte hex or an Ed25519 did:key",
				},
			},
		},
	},
	{
		name: "mergeseal_inspect",
		description:
			"Read a MergeSeal token on this machine. No network call and no signature check.",
		inputSchema: {
			$schema: "https://json-schema.org/draft/2020-12/schema",
			type: "object",
			additionalProperties: false,
			required: ["token"],
			properties: {
				token: {
					type: "string",
					description: "ac1. token",
				},
			},
		},
	},
	{
		name: "mergeseal_seal",
		description:
			"Mint a compact MergeSeal on this machine. The private key is not returned. No network call.",
		inputSchema: {
			$schema: "https://json-schema.org/draft/2020-12/schema",
			type: "object",
			additionalProperties: false,
			required: [
				"host",
				"agentId",
				"privateKey",
				"issuedAt",
				"freshUntil",
				"expiresAt",
			],
			properties: {
				host: {
					type: "string",
					enum: HOSTS,
					description: "Agent host that names the subject",
				},
				agentId: {
					type: "string",
					pattern: "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
					description: "Host agent id. Not a prompt, diff, or claim value",
				},
				privateKey: {
					type: "string",
					minLength: 1,
					description: "Ed25519 private key. It stays in this process",
				},
				issuedAt: UNSIGNED,
				freshUntil: UNSIGNED,
				expiresAt: UNSIGNED,
			},
		},
	},
] as const;

export type JsonRpcId = string | number | null;

export type JsonRpcResponse = {
	readonly jsonrpc: "2.0";
	readonly id: JsonRpcId;
	readonly result?: unknown;
	readonly error?: {
		readonly code: number;
		readonly message: string;
	};
};

class ParamError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "ParamError";
	}
}

export function dispatchMcp(message: unknown): JsonRpcResponse | undefined {
	if (!isRecord(message) || Array.isArray(message)) {
		return errorResponse(null, INVALID_REQUEST, "invalid request");
	}
	if (message.jsonrpc !== "2.0" || typeof message.method !== "string") {
		return errorResponse(
			idOrNull(message.id),
			INVALID_REQUEST,
			"invalid request",
		);
	}
	if (!Object.hasOwn(message, "id")) {
		return undefined;
	}
	if (!isId(message.id)) {
		return errorResponse(null, INVALID_REQUEST, "invalid request");
	}
	const id = message.id;
	try {
		switch (message.method) {
			case "initialize":
				return resultResponse(id, initializeResult(paramsOf(message)));
			case "tools/list":
				return resultResponse(id, { tools: MCP_TOOLS });
			case "tools/call":
				return resultResponse(id, callTool(paramsOf(message)));
			case "ping":
			case "initialized":
				return resultResponse(id, {});
			default:
				return errorResponse(id, METHOD_NOT_FOUND, "method not found");
		}
	} catch (error) {
		if (error instanceof ParamError) {
			return errorResponse(id, INVALID_PARAMS, error.message);
		}
		return errorResponse(id, -32603, "internal error");
	}
}

export function serveMcp(
	input: Readable,
	output: Writable,
	exit: (code: number) => void = (code) => {
		process.exit(code);
	},
): void {
	const lines = createInterface({ input, crlfDelay: Infinity });
	lines.on("line", (line) => {
		const trimmed = line.trim();
		if (trimmed.length === 0) {
			return;
		}
		let response: JsonRpcResponse | undefined;
		try {
			response = dispatchMcp(JSON.parse(trimmed) as unknown);
		} catch {
			response = errorResponse(null, PARSE_ERROR, "parse error");
		}
		if (response !== undefined) {
			output.write(`${JSON.stringify(response)}\n`);
		}
	});
	lines.on("close", () => {
		flushWritable(output, () => {
			exit(0);
		});
	});
}

function flushWritable(output: Writable, done: () => void): void {
	if (output.destroyed || output.writableEnded) {
		done();
		return;
	}
	output.write("", () => {
		done();
	});
}

function initializeResult(params: unknown): Record<string, unknown> {
	const requested = isRecord(params) ? params.protocolVersion : undefined;
	const protocolVersion =
		typeof requested === "string" &&
		(PROTOCOLS as readonly string[]).includes(requested)
			? requested
			: "2024-11-05";
	return {
		protocolVersion,
		capabilities: { tools: { listChanged: false } },
		serverInfo: { name: "mergeseal", version: packageVersion() },
		instructions:
			"Local MergeSeal tools. Verification and sealing stay on this machine. No network call.",
	};
}

function callTool(params: unknown): Record<string, unknown> {
	if (!isRecord(params) || typeof params.name !== "string") {
		throw new ParamError("tools/call needs a tool name");
	}
	const args = params.arguments === undefined ? {} : params.arguments;
	if (!isRecord(args)) {
		throw new ParamError("tools/call arguments must be an object");
	}
	switch (params.name) {
		case "mergeseal_verify":
			return toolContent(verifyTool(args));
		case "mergeseal_inspect":
			return toolContent(inspectTool(args));
		case "mergeseal_seal":
			return toolContent(sealTool(args));
		default:
			throw new ParamError(`unknown tool ${params.name}`);
	}
}

function verifyTool(args: Record<string, unknown>): Record<string, unknown> {
	requireKeys(args, ["token", "now", "publicKey"]);
	const token = stringField(args, "token");
	const now = u64Field(args, "now");
	const publicKey = key32(stringField(args, "publicKey"));
	try {
		const compact = readCompact(token);
		const keys = new Map([[toHex(publicKey), publicKey]]);
		const result = checkCertificate(token, {
			nowMs: now,
			requireSeal: true,
			keys,
			lookup: { status: "offline" },
			action: "use",
		});
		const ok = result.ok && result.authenticated && result.state === "fresh";
		return {
			ok,
			state: result.state,
			bytes: compact.bytes.length,
			network: false,
			...(result.reason === undefined ? {} : { reason: result.reason }),
		};
	} catch (error) {
		if (error instanceof PortableError) {
			return {
				ok: false,
				state: "rejected",
				reason: "malformed",
				network: false,
			};
		}
		throw error;
	}
}

function inspectTool(args: Record<string, unknown>): Record<string, unknown> {
	requireKeys(args, ["token"]);
	const token = stringField(args, "token");
	const native = parseNativeToken(token);
	if (native !== undefined) {
		return {
			ok: true,
			format: "native",
			id: toHex(native.id),
			subject: toHex(native.cert.subject),
			bytes: native.bytes.length,
			tier: native.cert.core.tier,
			issuedAtMs: native.cert.core.issuedAtMs.toString(),
			freshUntilMs: native.cert.core.freshUntilMs.toString(),
			expiresAtMs: native.cert.core.expiresAtMs.toString(),
			seals: native.cert.seals.length,
			network: false,
		};
	}
	const parsed = parseToken(token);
	if (parsed === undefined) {
		return { ok: false, error: "malformed", network: false };
	}
	return {
		ok: true,
		format: "v1.1",
		bytes: parsed.bytes.length,
		hops: parsed.certs.length,
		network: false,
		certs: parsed.certs.map((cert) => certSummary(cert)),
	};
}

function sealTool(args: Record<string, unknown>): Record<string, unknown> {
	requireKeys(args, [
		"host",
		"agentId",
		"privateKey",
		"issuedAt",
		"freshUntil",
		"expiresAt",
	]);
	const host = hostField(stringField(args, "host"));
	const agentId = stringField(args, "agentId");
	const privateKey = stringField(args, "privateKey");
	try {
		const emitted = emitCertificate(
			host,
			agentId,
			{
				issuedAtMs: u64Field(args, "issuedAt"),
				freshUntilMs: u64Field(args, "freshUntil"),
				expiresAtMs: u64Field(args, "expiresAt"),
			},
			privateKey,
		);
		return {
			ok: true,
			host: emitted.host,
			subject: emitted.subject,
			token: emitted.token,
			bytes: emitted.bytes,
			network: false,
		};
	} catch (error) {
		if (error instanceof PortableError) {
			throw new ParamError(redact(error.message, privateKey));
		}
		throw error;
	}
}

function certSummary(cert: CertView): Record<string, unknown> {
	const common = {
		kind: cert.kind,
		certId: toHex(cert.certId),
		tier: cert.tier,
		capabilities: cert.capabilities,
		freshUntilMs: cert.freshUntilMs.toString(),
		expiresAtMs: cert.expiresAtMs.toString(),
	};
	switch (cert.kind) {
		case "agent":
			return {
				...common,
				issuerId: cert.issuerId,
				issuedAtMs: cert.issuedAtMs.toString(),
			};
		case "delegation":
			return common;
		default:
			return assertNever(cert);
	}
}

function toolContent(body: Record<string, unknown>): Record<string, unknown> {
	return {
		content: [{ type: "text", text: JSON.stringify(body) }],
		structuredContent: body,
		isError: body.ok !== true,
	};
}

function requireKeys(
	args: Record<string, unknown>,
	required: readonly string[],
): void {
	const allowed = new Set(required);
	for (const key of Object.keys(args)) {
		if (!allowed.has(key)) {
			throw new ParamError(`unknown argument ${key}`);
		}
	}
	for (const key of required) {
		if (!Object.hasOwn(args, key)) {
			throw new ParamError(`missing argument ${key}`);
		}
	}
}

function stringField(args: Record<string, unknown>, key: string): string {
	const value = args[key];
	if (typeof value !== "string" || value.length === 0) {
		throw new ParamError(`${key} must be a string`);
	}
	return value;
}

function u64Field(args: Record<string, unknown>, key: string): bigint {
	const text = stringField(args, key);
	if (!/^\d+$/u.test(text)) {
		throw new ParamError(`${key} must be an unsigned integer string`);
	}
	const value = BigInt(text);
	if (value >= 2n ** 64n) {
		throw new ParamError(`${key} must fit in u64`);
	}
	return value;
}

function key32(text: string): Uint8Array {
	const raw = readEd25519Key(text);
	if (raw === undefined || raw.length !== 32) {
		throw new ParamError("publicKey must be 32-byte hex or did:key");
	}
	return raw;
}

function hostField(value: string): AgentHost {
	switch (value) {
		case "cursor":
		case "claude-code":
		case "codex":
		case "windsurf":
		case "cli":
			return value;
		default:
			throw new ParamError(
				"host must be cursor, claude-code, codex, windsurf, or cli",
			);
	}
}

function paramsOf(message: Record<string, unknown>): unknown {
	if (!Object.hasOwn(message, "params") || message.params === null) {
		return {};
	}
	return message.params;
}

function packageVersion(): string {
	try {
		const raw = JSON.parse(
			readFileSync(new URL("../package.json", import.meta.url), "utf8"),
		) as { version?: unknown };
		return typeof raw.version === "string" ? raw.version : "0.1.0";
	} catch {
		return "0.1.0";
	}
}

function redact(message: string, secret: string): string {
	return secret.length === 0
		? message
		: message.replaceAll(secret, "[redacted]");
}

function isId(value: unknown): value is JsonRpcId {
	if (value === null || typeof value === "string") {
		return true;
	}
	return typeof value === "number" && Number.isFinite(value);
}

function idOrNull(value: unknown): JsonRpcId {
	return isId(value) ? value : null;
}

function resultResponse(id: JsonRpcId, result: unknown): JsonRpcResponse {
	return { jsonrpc: "2.0", id, result };
}

function errorResponse(
	id: JsonRpcId,
	code: number,
	message: string,
): JsonRpcResponse {
	return { jsonrpc: "2.0", id, error: { code, message } };
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Post-run hook. Each host shim emits one compact certificate.
 * The subject is a normalized agent id. Payloads cannot carry code, prompts,
 * diffs, or claim values.
 */

import { issueNative } from "../native/cert.js";
import { forbiddenContent, forbiddenKey } from "../native/domain.js";
import { toHex, utf8 } from "../v1_1/bytes.js";
import { sha256 } from "../v1_1/domain.js";
import { publicKeyBytesOf } from "../v1_1/ed25519.js";
import { readCompact } from "./compact.js";
import { type AgentHost, assertNever, PortableError } from "./domain.js";

const DST = utf8("agent-cert:portable:agent\0");
const RAW_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;

export type RunClock = {
	readonly issuedAtMs: bigint;
	readonly freshUntilMs: bigint;
	readonly expiresAtMs: bigint;
	readonly tier?: number;
	readonly capsBits?: bigint;
};

export type EmittedCertificate = {
	readonly host: AgentHost;
	readonly subject: string;
	readonly token: string;
	readonly bytes: number;
};

export function normalizedSubject(host: AgentHost, rawId: string): Uint8Array {
	assertRawId(rawId);
	return sha256([DST, utf8(host), Uint8Array.of(0), utf8(rawId)]);
}

export function emitCertificate(
	host: AgentHost,
	rawId: string,
	clock: RunClock,
	privateKey: string,
): EmittedCertificate {
	const subject = normalizedSubject(host, rawId);
	const issued = issueNative({
		subject,
		issuedAtMs: clock.issuedAtMs,
		freshUntilMs: clock.freshUntilMs,
		expiresAtMs: clock.expiresAtMs,
		...(clock.tier === undefined ? {} : { tier: clock.tier }),
		...(clock.capsBits === undefined ? {} : { capsBits: clock.capsBits }),
		seals: [
			{
				privateKey,
				kid: publicKeyBytesOf(privateKey),
				covers: [2, 3],
			},
		],
	});
	const compact = readCompact(issued.token);
	return {
		host,
		subject: toHex(subject),
		token: compact.token,
		bytes: compact.bytes.length,
	};
}

export function fromCursor(
	payload: unknown,
	clock: RunClock,
	privateKey: string,
): EmittedCertificate {
	return emitFromHost("cursor", payload, clock, privateKey);
}

export function fromClaudeCode(
	payload: unknown,
	clock: RunClock,
	privateKey: string,
): EmittedCertificate {
	return emitFromHost("claude-code", payload, clock, privateKey);
}

export function fromCodex(
	payload: unknown,
	clock: RunClock,
	privateKey: string,
): EmittedCertificate {
	return emitFromHost("codex", payload, clock, privateKey);
}

export function fromWindsurf(
	payload: unknown,
	clock: RunClock,
	privateKey: string,
): EmittedCertificate {
	return emitFromHost("windsurf", payload, clock, privateKey);
}

export function fromCli(
	payload: unknown,
	clock: RunClock,
	privateKey: string,
): EmittedCertificate {
	return emitFromHost("cli", payload, clock, privateKey);
}

function emitFromHost(
	host: AgentHost,
	payload: unknown,
	clock: RunClock,
	privateKey: string,
): EmittedCertificate {
	return emitCertificate(host, readRawId(host, payload), clock, privateKey);
}

function readRawId(host: AgentHost, payload: unknown): string {
	if (!isRecord(payload)) {
		throw new PortableError("invalid", "host payload must be an object");
	}
	const keys = Object.keys(payload);
	for (const key of keys) {
		const kind = forbiddenKey(key);
		if (kind !== undefined) {
			throw new PortableError("forbidden", `payload contains ${kind}`, kind);
		}
		const value = payload[key];
		if (typeof value === "string") {
			const content = forbiddenContent(value);
			if (content !== undefined) {
				throw new PortableError(
					"forbidden",
					`payload contains ${content}`,
					content,
				);
			}
		}
	}
	const allowed = aliasesOf(host);
	if (
		keys.length !== 1 ||
		keys[0] === undefined ||
		!allowed.includes(keys[0])
	) {
		throw new PortableError("invalid", "host payload has one agent id");
	}
	const raw = payload[keys[0]];
	if (typeof raw !== "string") {
		throw new PortableError("invalid", "agent id must be a string");
	}
	assertRawId(raw);
	return raw;
}

function assertRawId(rawId: string): void {
	if (!RAW_ID.test(rawId)) {
		throw new PortableError("invalid", "agent id is not a normalized token");
	}
	const kind = forbiddenContent(rawId);
	if (kind !== undefined) {
		throw new PortableError("forbidden", `agent id contains ${kind}`, kind);
	}
}

function aliasesOf(host: AgentHost): readonly string[] {
	switch (host) {
		case "cursor":
			return ["composerId"];
		case "claude-code":
			return ["sessionId", "session_id"];
		case "codex":
			return ["threadId", "thread_id"];
		case "windsurf":
			return ["cascadeId"];
		case "cli":
			return ["agentId"];
		default:
			return assertNever(host);
	}
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

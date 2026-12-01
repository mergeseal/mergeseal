/**
 * Self-hosted status registry pinned to a local org trust root.
 * It binds the loopback interface and does not open an outbound socket.
 */

import { readFileSync } from "node:fs";
import { parseTrustRoot, type TrustRoot } from "../trust.js";
import { toHex } from "../v1_1/bytes.js";
import { NativeError } from "./domain.js";
import { openStatusRegistry } from "./http.js";
import { createRegistry, type Registry } from "./registry.js";

const LOOPBACK = "127.0.0.1";

export type PinnedRegistry = {
	readonly url: string;
	readonly trust: TrustRoot;
	close(): Promise<void>;
};

export function serveTrustRegistry(options: {
	readonly trustRootPath: string;
	readonly port?: number;
}): Promise<PinnedRegistry> {
	const port = options.port ?? 0;
	if (!Number.isInteger(port) || port < 0 || port > 65535) {
		throw new NativeError("invalid", "registry port is invalid");
	}
	const bytes = new Uint8Array(readFileSync(options.trustRootPath));
	const trust = parseTrustRoot(bytes);
	return openStatusRegistry(pinRegistry(createRegistry(), trust), LOOPBACK, {
		port,
		health: healthBody(trust),
	}).then((opened) => ({
		url: opened.url,
		trust,
		close: opened.close,
	}));
}

export function pinRegistry(registry: Registry, trust: TrustRoot): Registry {
	const allowed = new Set(trust.keys.map((key) => toHex(key.publicKey)));
	return {
		submitStatus(payload: unknown) {
			assertPinned(payload, allowed);
			return registry.submitStatus(payload);
		},
		readStatus(id) {
			return registry.readStatus(id);
		},
		readStatusByDigest(digest) {
			return registry.readStatusByDigest(digest);
		},
		submitSuite(payload: unknown) {
			return registry.submitSuite(payload);
		},
		readSuites(subject) {
			return registry.readSuites(subject);
		},
		setOptIn(subject, stacks) {
			registry.setOptIn(subject, stacks);
		},
		optInOf(subject) {
			return registry.optInOf(subject);
		},
	};
}

function assertPinned(payload: unknown, allowed: ReadonlySet<string>): void {
	if (!isRecord(payload) || !Array.isArray(payload.trustedKeyIds)) {
		return;
	}
	for (const item of payload.trustedKeyIds) {
		if (typeof item !== "string" || !allowed.has(item.toLowerCase())) {
			throw new NativeError("invalid", "trusted key is not in the trust root");
		}
	}
}

function healthBody(trust: TrustRoot): Record<string, unknown> {
	return {
		ok: true,
		pinned: true,
		version: trust.version,
		digest: toHex(trust.digest),
		keys: trust.keys.map((key) => ({
			issuerId: key.issuerId,
			keyId: key.keyId,
			status: key.status,
			...(key.status === "retired"
				? { retiredAtMs: key.retiredAtMs.toString() }
				: {}),
		})),
	};
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

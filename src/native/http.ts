/**
 * Loopback status client. Lookup sends a cert id and receives a status row.
 * Certificate bytes, claim values, and source never go on the wire.
 */

import {
	createServer,
	type IncomingMessage,
	type ServerResponse,
} from "node:http";

import { fromHex, toHex } from "../v1_1/bytes.js";
import { NativeError } from "./domain.js";
import type { LookupAnswer } from "./hook.js";
import { lookupPage, publicLookupJson, readPublicLookup } from "./lookup.js";
import { ingestStatus, type Registry, type StatusRow } from "./registry.js";

const BODY_LIMIT = 4096;
const LOOKUP_LIMIT = 16384;

function statusLookupUrl(baseUrl: string, key: Uint8Array): URL {
	const base = new URL(baseUrl);
	if (!base.pathname.endsWith("/")) {
		base.pathname = `${base.pathname}/`;
	}
	return new URL(`v1/status/${toHex(key)}`, base);
}

export async function lookupStatus(
	baseUrl: string,
	id: Uint8Array,
	timeoutMs = 500,
): Promise<LookupAnswer> {
	let response: Response;
	try {
		response = await fetch(statusLookupUrl(baseUrl, id), {
			method: "GET",
			redirect: "error",
			signal: AbortSignal.timeout(timeoutMs),
			headers: { accept: "application/json" },
		});
	} catch {
		return { status: "unreachable" };
	}
	if (response.status === 404) {
		await response.body?.cancel();
		return { status: "miss" };
	}
	if (response.status >= 500) {
		await response.body?.cancel();
		return { status: "unreachable" };
	}
	if (!response.ok) {
		await response.body?.cancel();
		return { status: "invalid" };
	}
	try {
		const payload: unknown = await response.json();
		return { status: "hit", row: ingestStatus(payload) };
	} catch {
		return { status: "invalid" };
	}
}

export type RegistryListenOptions = {
	readonly port?: number;
	readonly health?: Record<string, unknown>;
};

export function openStatusRegistry(
	registry: Registry,
	host = "127.0.0.1",
	listen?: RegistryListenOptions,
): Promise<{ url: string; close(): Promise<void> }> {
	const port = listen?.port ?? 0;
	const server = createServer((request, response) => {
		void handle(registry, request, response, listen?.health);
	});
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(port, host, () => {
			const address = server.address();
			if (address === null || typeof address === "string") {
				reject(new NativeError("invalid", "registry did not bind"));
				return;
			}
			resolve({
				url: `http://${host}:${address.port}/`,
				close: () =>
					new Promise((done, fail) => {
						server.close((error) => {
							if (error === undefined) {
								done();
								return;
							}
							fail(error);
						});
					}),
			});
		});
	});
}

async function handle(
	registry: Registry,
	request: IncomingMessage,
	response: ServerResponse,
	health?: Record<string, unknown>,
): Promise<void> {
	try {
		const url = new URL(request.url ?? "/", "http://127.0.0.1");
		if (request.method === "GET" && url.pathname === "/health") {
			if (health === undefined) {
				send(response, 404, { ok: false, error: "miss" });
				return;
			}
			send(response, 200, health);
			return;
		}
		if (request.method === "GET" && url.pathname === "/lookup") {
			const query = url.searchParams.get("id") ?? "";
			const view = /^[0-9a-fA-F]{32}$/.test(query)
				? readPublicLookup(registry, query)
				: undefined;
			sendHtml(response, 200, lookupPage(view, query.toLowerCase()));
			return;
		}
		if (request.method === "POST" && url.pathname === "/lookup") {
			const query = await readQuery(request);
			const view = readPublicLookup(registry, query);
			sendHtml(response, 200, lookupPage(view, view.id));
			return;
		}
		if (request.method === "POST" && url.pathname === "/v1/lookup") {
			const query = await readQuery(request);
			send(response, 200, publicLookupJson(readPublicLookup(registry, query)));
			return;
		}
		if (request.method === "GET") {
			const byDigest = /^\/v1\/status\/([0-9a-f]{64})$/.exec(url.pathname);
			if (byDigest !== null) {
				const row = registry.readStatusByDigest(fromHex(byDigest[1] ?? ""));
				if (row === undefined) {
					send(response, 404, { ok: false, error: "miss" });
					return;
				}
				send(response, 200, statusJson(row, true));
				return;
			}
			const match = /^\/v1\/status\/([0-9a-f]{32})$/.exec(url.pathname);
			if (match === null) {
				send(response, 404, { ok: false, error: "miss" });
				return;
			}
			const row = registry.readStatus(fromHex(match[1] ?? ""));
			if (row === undefined) {
				send(response, 404, { ok: false, error: "miss" });
				return;
			}
			send(response, 200, statusJson(row, false));
			return;
		}
		if (request.method === "PUT" && url.pathname === "/v1/status") {
			const raw = await readBody(request, BODY_LIMIT);
			let payload: unknown;
			try {
				payload = JSON.parse(raw.toString("utf8")) as unknown;
			} catch {
				send(response, 400, { ok: false, error: "invalid" });
				return;
			}
			const stored = registry.submitStatus(payload);
			send(response, 200, statusJson(stored, stored.digest !== undefined));
			return;
		}
		send(response, 404, { ok: false, error: "miss" });
	} catch (error) {
		if (error instanceof NativeError) {
			send(response, 400, {
				ok: false,
				error: error.code,
				...(error.kind === undefined ? {} : { kind: error.kind }),
			});
			return;
		}
		send(response, 400, { ok: false, error: "invalid" });
	}
}

function statusJson(
	row: StatusRow,
	includeDigest: boolean,
): Record<string, unknown> {
	return {
		id: toHex(row.id),
		...(includeDigest && row.digest !== undefined
			? { digest: toHex(row.digest) }
			: {}),
		subject: toHex(row.subject),
		issuedAtMs: row.issuedAtMs.toString(),
		freshnessPinMs: row.freshnessPinMs.toString(),
		trustedKeyIds: row.trustedKeyIds.map((key) => toHex(key)),
		...(row.undo === undefined
			? {}
			: {
					undo: {
						replaces: toHex(row.undo.replaces),
						reason: row.undo.reason,
						atMs: row.undo.atMs.toString(),
					},
				}),
	};
}

async function readQuery(request: IncomingMessage): Promise<string> {
	const raw = await readBody(request, LOOKUP_LIMIT);
	const text = raw.toString("utf8");
	const type = request.headers["content-type"] ?? "";
	if (type.includes("application/json")) {
		return queryFromJson(text);
	}
	return new URLSearchParams(text).get("q") ?? "";
}

function queryFromJson(text: string): string {
	let payload: unknown;
	try {
		payload = JSON.parse(text);
	} catch {
		return "";
	}
	if (
		typeof payload !== "object" ||
		payload === null ||
		Array.isArray(payload) ||
		!("q" in payload)
	) {
		return "";
	}
	const query = payload.q;
	return typeof query === "string" ? query : "";
}

function readBody(request: IncomingMessage, limit: number): Promise<Buffer> {
	return new Promise((resolve, reject) => {
		const chunks: Buffer[] = [];
		let total = 0;
		let settled = false;
		const fail = (error: unknown): void => {
			if (settled) {
				return;
			}
			settled = true;
			reject(error);
		};
		request.on("data", (chunk: Buffer | string) => {
			const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
			total += buffer.length;
			if (total > limit) {
				fail(new NativeError("invalid", "payload is too large"));
				request.destroy();
				return;
			}
			chunks.push(buffer);
		});
		request.on("end", () => {
			if (settled) {
				return;
			}
			settled = true;
			resolve(Buffer.concat(chunks));
		});
		request.on("error", fail);
	});
}

function sendHtml(
	response: ServerResponse,
	status: number,
	html: string,
): void {
	const encoded = Buffer.from(html);
	response.writeHead(status, {
		"content-type": "text/html; charset=utf-8",
		"content-length": String(encoded.length),
		"cache-control": "no-store",
	});
	response.end(encoded);
}

function send(
	response: ServerResponse,
	status: number,
	body: Record<string, unknown>,
): void {
	const encoded = Buffer.from(JSON.stringify(body));
	response.writeHead(status, {
		"content-type": "application/json",
		"content-length": String(encoded.length),
	});
	response.end(encoded);
}

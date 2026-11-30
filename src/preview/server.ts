/**
 * Offline preview server for the playground.
 * A test demo key is required via header, query, or the lock-page input.
 * This process does not issue production credentials and it has no
 * payment or trading endpoint.
 */

import { timingSafeEqual } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import {
	createServer,
	type IncomingMessage,
	type ServerResponse,
} from "node:http";
import { dirname, join, normalize, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const TEST_DEMO_KEY = "ac-demo-preview";

const TEST_DEMO_KEYS = new Set<string>([TEST_DEMO_KEY]);
const MAX_BODY_BYTES = 2048;

type PreviewOptions = {
	readonly host?: string;
	readonly port?: number;
	readonly keys?: readonly string[];
	readonly playgroundDir?: string;
};

export type PreviewServer = {
	readonly port: number;
	readonly url: string;
	close: () => Promise<void>;
};

type Gate = {
	readonly keys: ReadonlySet<string>;
	readonly root: string;
};

export function resolveDemoKeys(env: NodeJS.ProcessEnv): readonly string[] {
	const raw = env.DEMO_ACCESS_KEYS;
	if (raw === undefined || raw.trim() === "") {
		return [TEST_DEMO_KEY];
	}
	const requested = [
		...new Set(
			raw
				.split(",")
				.map((item) => item.trim())
				.filter((item) => item !== ""),
		),
	];
	if (requested.length === 0) {
		return [TEST_DEMO_KEY];
	}
	if (requested.some((key) => !TEST_DEMO_KEYS.has(key))) {
		throw new Error("DEMO_ACCESS_KEYS must list test keys only");
	}
	return requested;
}

export function createPreviewServer(
	options: PreviewOptions = {},
): Promise<PreviewServer> {
	const host = options.host ?? "0.0.0.0";
	const port = options.port ?? 8787;
	const gate: Gate = {
		keys: new Set(options.keys ?? [TEST_DEMO_KEY]),
		root: options.playgroundDir ?? defaultPlaygroundDir(),
	};
	const server = createServer((request, response) => {
		void handle(request, response, gate).catch((error: unknown) => {
			const message = error instanceof Error ? error.message : "preview failed";
			if (!response.headersSent) {
				sendText(response, 500, message);
				return;
			}
			response.end();
		});
	});
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(port, host, () => {
			const address = server.address();
			if (address === null || typeof address === "string") {
				reject(new Error("preview server has no port"));
				return;
			}
			resolve({
				port: address.port,
				url: `http://127.0.0.1:${address.port}`,
				close: () =>
					new Promise((done, fail) => {
						server.close((error) => {
							if (error) {
								fail(error);
								return;
							}
							done();
						});
					}),
			});
		});
	});
}

async function handle(
	request: IncomingMessage,
	response: ServerResponse,
	gate: Gate,
): Promise<void> {
	const url = new URL(request.url ?? "/", "http://127.0.0.1");
	if (request.method === "GET" && url.pathname === "/healthz") {
		sendText(response, 200, "ok\n");
		return;
	}
	if (request.method === "POST" && url.pathname === "/unlock") {
		await unlock(request, response, gate);
		return;
	}
	if (request.method !== "GET") {
		sendText(response, 405, "method not allowed\n");
		return;
	}
	const presented = presentedKeys(request, url);
	const key = matchedKey(presented, gate.keys);
	if (key === undefined) {
		if (url.pathname === "/" || url.pathname === "/index.html") {
			sendHtml(response, 401, lockPage(gateMessage(presented)));
			return;
		}
		sendText(response, 401, `${gateMessage(presented)}\n`);
		return;
	}
	const file = safeFile(gate.root, url.pathname);
	if (file === undefined) {
		sendText(response, 404, "not found\n");
		return;
	}
	let body: Buffer;
	try {
		const info = await stat(file);
		if (!info.isFile()) {
			sendText(response, 404, "not found\n");
			return;
		}
		body = await readFile(file);
	} catch {
		sendText(response, 404, "not found\n");
		return;
	}
	const headers: Record<string, string> = {
		"content-type": contentType(file),
		"cache-control": "no-store",
		"x-content-type-options": "nosniff",
		"set-cookie": cookieHeader(key, secureRequest(request)),
	};
	response.writeHead(200, headers);
	response.end(body);
}

async function unlock(
	request: IncomingMessage,
	response: ServerResponse,
	gate: Gate,
): Promise<void> {
	const body = await readBody(request);
	const key = new URLSearchParams(body).get("key") ?? "";
	if (!acceptsKey(key, gate.keys)) {
		sendHtml(response, 401, lockPage("That key is not a valid test key."));
		return;
	}
	response.writeHead(303, {
		location: "/",
		"cache-control": "no-store",
		"set-cookie": cookieHeader(key, secureRequest(request)),
	});
	response.end();
}

function presentedKeys(request: IncomingMessage, url: URL): string[] {
	const found: string[] = [];
	const header = headerValue(request.headers["x-demo-key"]);
	if (header !== undefined) {
		found.push(header);
	}
	const query = url.searchParams.get("key");
	if (query !== null && query !== "") {
		found.push(query);
	}
	const cookie = cookieValue(request.headers.cookie, "demo_key");
	if (cookie !== undefined && cookie !== "") {
		found.push(cookie);
	}
	return found;
}

function matchedKey(
	presented: readonly string[],
	keys: ReadonlySet<string>,
): string | undefined {
	return presented.find((value) => acceptsKey(value, keys));
}

function acceptsKey(presented: string, keys: ReadonlySet<string>): boolean {
	const actual = Buffer.from(presented);
	for (const key of keys) {
		const expected = Buffer.from(key);
		if (
			expected.length === actual.length &&
			timingSafeEqual(expected, actual)
		) {
			return true;
		}
	}
	return false;
}

function gateMessage(presented: readonly string[]): string {
	return presented.length === 0
		? "A test demo key is required."
		: "That key is not a valid test key.";
}

function headerValue(value: string | string[] | undefined): string | undefined {
	if (typeof value !== "string") {
		return undefined;
	}
	const trimmed = value.trim();
	return trimmed === "" ? undefined : trimmed;
}

function cookieValue(
	header: string | undefined,
	name: string,
): string | undefined {
	if (header === undefined) {
		return undefined;
	}
	for (const part of header.split(";")) {
		const eq = part.indexOf("=");
		if (eq === -1) {
			continue;
		}
		if (part.slice(0, eq).trim() !== name) {
			continue;
		}
		try {
			const value = decodeURIComponent(part.slice(eq + 1).trim());
			return value === "" ? undefined : value;
		} catch {
			return undefined;
		}
	}
	return undefined;
}

function cookieHeader(key: string, secure: boolean): string {
	const parts = [
		`demo_key=${encodeURIComponent(key)}`,
		"HttpOnly",
		"SameSite=Lax",
		"Path=/",
		"Max-Age=3600",
	];
	if (secure) {
		parts.push("Secure");
	}
	return parts.join("; ");
}

function secureRequest(request: IncomingMessage): boolean {
	const forwarded = request.headers["x-forwarded-proto"];
	return forwarded === "https";
}

function safeFile(root: string, pathname: string): string | undefined {
	let decoded: string;
	try {
		decoded = decodeURIComponent(pathname);
	} catch {
		return undefined;
	}
	if (decoded.includes("\0")) {
		return undefined;
	}
	const relative = decoded === "/" ? "index.html" : decoded.replace(/^\/+/, "");
	if (relative === "" || relative.includes("\\")) {
		return undefined;
	}
	const rootNormal = normalize(root);
	const candidate = normalize(join(root, relative));
	if (
		candidate !== rootNormal &&
		!candidate.startsWith(`${rootNormal}${sep}`)
	) {
		return undefined;
	}
	return candidate;
}

async function readBody(request: IncomingMessage): Promise<string> {
	const chunks: Buffer[] = [];
	let total = 0;
	for await (const chunk of request) {
		const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
		total += buf.length;
		if (total > MAX_BODY_BYTES) {
			return "";
		}
		chunks.push(buf);
	}
	return Buffer.concat(chunks).toString("utf8");
}

function contentType(file: string): string {
	if (file.endsWith(".html")) {
		return "text/html; charset=utf-8";
	}
	if (file.endsWith(".css")) {
		return "text/css; charset=utf-8";
	}
	if (file.endsWith(".js")) {
		return "text/javascript; charset=utf-8";
	}
	if (file.endsWith(".json")) {
		return "application/json; charset=utf-8";
	}
	return "application/octet-stream";
}

function sendText(
	response: ServerResponse,
	status: number,
	body: string,
): void {
	response.writeHead(status, {
		"content-type": "text/plain; charset=utf-8",
		"cache-control": "no-store",
		"x-content-type-options": "nosniff",
	});
	response.end(body);
}

function sendHtml(
	response: ServerResponse,
	status: number,
	body: string,
): void {
	response.writeHead(status, {
		"content-type": "text/html; charset=utf-8",
		"cache-control": "no-store",
		"x-content-type-options": "nosniff",
	});
	response.end(body);
}

function lockPage(message: string): string {
	const status = escapeHtml(message);
	return `<!doctype html>
<html lang="en">
	<head>
		<meta charset="utf-8" />
		<meta name="viewport" content="width=device-width, initial-scale=1" />
		<title>MergeSeal preview</title>
		<style>
			:root { color: #1c1915; background: #f4efe6; font-family: Georgia, serif; }
			body { margin: 0 auto; max-width: 640px; padding: 48px 20px; }
			h1 { font-size: 40px; font-weight: 500; letter-spacing: -0.03em; margin: 0; }
			p { line-height: 1.45; }
			.eyebrow { font-family: ui-monospace, Menlo, monospace; font-size: 12px; letter-spacing: 0.08em; text-transform: uppercase; }
			form { background: #fffaf3; border: 1px solid #1c1915; padding: 16px; }
			label, button, input { font-family: ui-monospace, Menlo, monospace; font-size: 12px; }
			label { display: block; }
			input { box-sizing: border-box; display: block; margin: 6px 0 12px; padding: 8px; width: 100%; }
			button { background: #1c1915; border: 0; color: #f4efe6; cursor: pointer; padding: 8px 10px; }
			#gate-status { min-height: 1.4em; }
		</style>
	</head>
	<body>
		<p class="eyebrow">MergeSeal preview · test key</p>
		<h1>MergeSeal</h1>
		<p>Offline test preview. Certificates issued here are not production credentials and cannot move money.</p>
		<form method="post" action="/unlock">
			<p id="gate-status">${status}</p>
			<label for="demo-key">Demo key</label>
			<input id="demo-key" name="key" type="password" autocomplete="current-password" required />
			<button id="unlock" type="submit">Unlock preview</button>
		</form>
	</body>
</html>
`;
}

function escapeHtml(value: string): string {
	return value
		.replaceAll("&", "&amp;")
		.replaceAll("<", "&lt;")
		.replaceAll(">", "&gt;")
		.replaceAll('"', "&quot;");
}

function defaultPlaygroundDir(): string {
	return join(dirname(fileURLToPath(import.meta.url)), "../../playground/dist");
}

function isMain(): boolean {
	const entry = process.argv[1];
	if (entry === undefined) {
		return false;
	}
	return import.meta.url === pathToFileURL(entry).href;
}

async function main(): Promise<void> {
	const keys = resolveDemoKeys(process.env);
	const port = Number(process.env.PORT ?? "8787");
	if (!Number.isInteger(port) || port < 0 || port > 65535) {
		throw new Error("PORT must be a TCP port");
	}
	const preview = await createPreviewServer({
		port,
		host: "0.0.0.0",
		keys,
	});
	process.stdout.write(`preview ${preview.url}\n`);
}

if (isMain()) {
	main().catch((error: unknown) => {
		const message = error instanceof Error ? error.message : "preview failed";
		process.stderr.write(`mergeseal-preview: ${message}\n`);
		process.exit(1);
	});
}

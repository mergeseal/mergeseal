/**
 * Smoke test for site/dist.
 * The built /verify page must accept the sample seal, reject a tampered
 * seal, reject the same one-byte flip from the Tamper 1 byte button, and
 * make no network call while it does that.
 */

import { type ChildProcess, spawn } from "node:child_process";
import {
	existsSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
} from "node:fs";
import { createServer, type Server } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

import {
	parseNativeToken,
	referenceCorePlusSeal,
	tokenOf,
} from "mergeseal/native";

const root = join(fileURLToPath(new URL("..", import.meta.url)));
const dist = join(root, "site", "dist");
const chromeProfile = "/tmp/mergeseal-chrome-profile";

const ALLOWED_URL = [
	"https://mergeseal.dev",
	"https://github.com/mergeseal",
	// XML namespace identifiers. Browsers do not fetch these.
	"http://www.w3.org/2000/svg",
	"http://www.sitemaps.org/schemas/sitemap/0.9",
];

type Verdict = {
	readonly ok: boolean;
	readonly tier: number | null;
	readonly checks: {
		readonly parsed: boolean;
		readonly budget: boolean;
		readonly oneSeal: boolean;
		readonly bare: boolean;
		readonly trust: boolean;
		readonly seal: boolean;
		readonly fresh: boolean;
		readonly stale: boolean;
		readonly expired: boolean;
		readonly times: boolean;
	};
	readonly timestamp: {
		readonly nowMs: number | null;
		readonly issuedAtMs: number | null;
		readonly freshUntilMs: number | null;
		readonly expiresAtMs: number | null;
	};
	readonly bytes: number | null;
};

type Engine = {
	createVerifier(bytes: Uint8Array): Promise<{
		verify(input: { token: string; publicKey: string; nowMs: string }): Verdict;
	}>;
};

type SampleFile = {
	SAMPLE: {
		token: string;
		publicKey: string;
		nowMs: string;
	};
};

type CdpMessage = {
	id?: number;
	method?: string;
	params?: unknown;
	result?: unknown;
	error?: { message?: string };
};

type Socket = {
	addEventListener(
		type: string,
		listener: (event: { data?: unknown }) => void,
	): void;
	send(data: string): void;
	close(): void;
};

class Session {
	private nextId = 0;
	private readonly pending = new Map<
		number,
		{
			resolve: (value: unknown) => void;
			reject: (error: Error) => void;
		}
	>();
	private readonly listeners: Array<(message: CdpMessage) => void> = [];

	private readonly socket: Socket;

	constructor(socket: Socket) {
		this.socket = socket;
		socket.addEventListener("message", (event) => {
			const message = JSON.parse(String(event.data)) as CdpMessage;
			if (message.id !== undefined) {
				const pending = this.pending.get(message.id);
				if (pending === undefined) {
					return;
				}
				this.pending.delete(message.id);
				if (message.error !== undefined) {
					pending.reject(new Error(message.error.message ?? "cdp error"));
					return;
				}
				pending.resolve(message.result);
				return;
			}
			for (const listener of this.listeners) {
				listener(message);
			}
		});
	}

	send(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
		const id = this.nextId + 1;
		this.nextId = id;
		this.socket.send(JSON.stringify({ id, method, params }));
		return new Promise((resolve, reject) => {
			const timer = setTimeout(() => {
				if (!this.pending.has(id)) {
					return;
				}
				this.pending.delete(id);
				reject(new Error(`timeout ${method}`));
			}, 15000);
			this.pending.set(id, {
				resolve: (value) => {
					clearTimeout(timer);
					resolve(value);
				},
				reject: (error) => {
					clearTimeout(timer);
					reject(error);
				},
			});
		});
	}

	listen(listener: (message: CdpMessage) => void): void {
		this.listeners.push(listener);
	}

	waitFor(method: string): Promise<void> {
		return new Promise((resolve, reject) => {
			const timer = setTimeout(
				() => reject(new Error(`timeout ${method}`)),
				15000,
			);
			this.listeners.push((message) => {
				if (message.method !== method) {
					return;
				}
				clearTimeout(timer);
				resolve();
			});
		});
	}

	close(): void {
		this.socket.close();
	}
}

function assert(condition: boolean, message: string): asserts condition {
	if (!condition) {
		throw new Error(message);
	}
}

function flat(value: string): string {
	return value.replace(/\s+/g, " ").trim();
}

function delay(ms: number): Promise<void> {
	return new Promise((resolve) => {
		setTimeout(resolve, ms);
	});
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
	if (typeof value !== "object" || value === null) {
		return undefined;
	}
	return value as Record<string, unknown>;
}

async function loadModule<T>(relative: string): Promise<T> {
	const href = new URL(relative, import.meta.url).href;
	return (await import(href)) as T;
}

function tamper(token: string): string {
	const parsed = parseNativeToken(token);
	assert(parsed !== undefined, "sample token did not parse");
	const bytes = new Uint8Array(parsed.bytes);
	const last = bytes.length - 1;
	const byte = bytes[last];
	assert(byte !== undefined, "sample token is empty");
	bytes[last] = byte ^ 0x01;
	const next = tokenOf(bytes);
	assert(next !== token, "tamper did not change the token");
	assert(parseNativeToken(next) !== undefined, "tamper broke CBOR structure");
	return next;
}

function checkBundle(): void {
	assert(existsSync(join(dist, "index.html")), "site/dist is missing");
	const required = [
		"index.html",
		"styles.css",
		"theme.js",
		"robots.txt",
		"sitemap.xml",
		"llms.txt",
		"llms-full.txt",
		"mergeseal-mark.svg",
		"verify/index.html",
		"verify/app.js",
		"verify/engine.js",
		"verify/decode.js",
		"verify/wasm.js",
		"verify/sample.js",
	];
	for (const file of required) {
		assert(existsSync(join(dist, file)), `missing ${file}`);
	}
	identical(join(root, "llms.txt"), join(dist, "llms.txt"));
	identical(join(root, "llms-full.txt"), join(dist, "llms-full.txt"));
	identical(
		join(root, "site", "mergeseal-mark.svg"),
		join(dist, "mergeseal-mark.svg"),
	);
	assertBrand();
	assertFormStaysLocal();
	const robots = readFileSync(join(dist, "robots.txt"), "utf8");
	assert(
		robots.includes("Sitemap: https://mergeseal.dev/sitemap.xml"),
		"robots.txt is missing the sitemap",
	);
	const sitemap = readFileSync(join(dist, "sitemap.xml"), "utf8");
	for (const loc of [
		"https://mergeseal.dev/",
		"https://mergeseal.dev/verify",
		"https://mergeseal.dev/llms.txt",
		"https://mergeseal.dev/llms-full.txt",
	]) {
		assert(sitemap.includes(loc), `sitemap is missing ${loc}`);
	}
	for (const file of walk(dist)) {
		if (
			!file.endsWith(".html") &&
			!file.endsWith(".css") &&
			!file.endsWith(".js") &&
			!file.endsWith(".txt") &&
			!file.endsWith(".xml") &&
			!file.endsWith(".svg")
		) {
			continue;
		}
		const text = readFileSync(file, "utf8");
		assert(
			!/google-analytics|googletagmanager|jsdelivr|unpkg|cdnjs|fonts\.googleapis|sentry\.io|posthog|doubleclick/u.test(
				text,
			),
			`${file} contains a tracker`,
		);
		const urls = text.match(/https?:\/\/[^\s"'<>)]+/g) ?? [];
		for (const url of urls) {
			assert(
				ALLOWED_URL.some((prefix) => url.startsWith(prefix)),
				`${file} links to ${url}`,
			);
		}
	}
}

function assertBrand(): void {
	const css = readFileSync(join(dist, "styles.css"), "utf8");
	const cssColors = css.toLowerCase();
	for (const color of ["#14171a", "#f4f2ec", "#b83a2d", "#1f6f50", "#a86a14"]) {
		assert(cssColors.includes(color), `styles.css is missing ${color}`);
	}
	const mark = readFileSync(join(dist, "mergeseal-mark.svg"), "utf8");
	for (const color of ["#14171A", "#F4F2EC", "#B83A2D", "#1F6F50"]) {
		assert(mark.includes(color), `seal is missing ${color}`);
	}
	assert(
		css.includes('"IBM Plex Sans"'),
		"sans stack is missing IBM Plex Sans",
	);
	assert(
		css.includes('"IBM Plex Mono"'),
		"mono stack is missing IBM Plex Mono",
	);
	assert(
		css.indexOf('"IBM Plex Sans"') < css.indexOf("system-ui"),
		"sans stack does not start with IBM Plex Sans",
	);
	assert(
		css.indexOf('"IBM Plex Mono"') < css.indexOf("ui-monospace"),
		"mono stack does not start with IBM Plex Mono",
	);
	const home = readFileSync(join(dist, "index.html"), "utf8");
	const verify = readFileSync(join(dist, "verify/index.html"), "utf8");
	for (const html of [home, verify]) {
		assert(
			html.includes('href="/mergeseal-mark.svg"'),
			"favicon is not the seal",
		);
		assert(
			html.includes('src="/mergeseal-mark.svg"'),
			"header icon is not the seal",
		);
		assert(html.includes("MergeSeal"), "wordmark is missing");
	}
	for (const phrase of [
		`Don't trust the agent's "all tests pass." Verify it.`,
		"Flags agent PRs that weakened tests or skipped checks.",
		"MergeSeal gives every agent code change a signed receipt: which checks ran, which passed, on exactly which code. Change one line and the seal breaks. Verify offline in under 0.5 ms.",
		"The runner holds the signing key; the agent never sees it.",
		"Signed receipts for agent code changes · <0.5 ms offline verify",
		"Tier 1",
		"Developer machine",
		"Tier 2",
		"Isolated CI runner",
	]) {
		assert(home.includes(phrase), `home page source is missing ${phrase}`);
	}
	assert(
		verify.includes(">Tamper 1 byte<"),
		"verify page is missing the tamper button",
	);
}

function assertFormStaysLocal(): void {
	const html = readFileSync(join(dist, "verify/index.html"), "utf8");
	const app = readFileSync(join(dist, "verify/app.js"), "utf8");
	for (const name of ["token", "public-key", "now"]) {
		assert(!html.includes(`name="${name}"`), `${name} is a named form field`);
	}
	const verifyTag = html.match(/<button id="verify"[^>]*>/u)?.[0];
	assert(
		verifyTag?.includes("disabled") === true,
		"verify button is enabled before WASM loads",
	);
	const tamperTag = html.match(/<button id="tamper-byte"[^>]*>/u)?.[0];
	assert(
		tamperTag?.includes('type="button"') === true &&
			tamperTag.includes("disabled") === true,
		"tamper button can submit or starts enabled",
	);
	const submitAt = app.indexOf('addEventListener("submit"');
	const awaitAt = app.indexOf("await createVerifier");
	const loadAt = app.indexOf("loadButton.addEventListener");
	const clearAt = app.indexOf("clearResult()");
	assert(
		submitAt !== -1 && awaitAt !== -1 && submitAt < awaitAt,
		"submit handler is registered after WASM",
	);
	assert(
		loadAt !== -1 &&
			clearAt > loadAt &&
			app.slice(loadAt, clearAt).includes("if (initFailed)"),
		"load sample can clear an init failure",
	);
}

function identical(source: string, target: string): void {
	const left = readFileSync(source);
	const right = readFileSync(target);
	assert(left.equals(right), `${target} drifted from ${source}`);
}

function walk(dir: string): string[] {
	const out: string[] = [];
	for (const name of readdirSync(dir)) {
		const full = join(dir, name);
		if (statSync(full).isDirectory()) {
			out.push(...walk(full));
		} else {
			out.push(full);
		}
	}
	return out;
}

async function checkEngine(tampered: string): Promise<Verdict> {
	const engine = await loadModule<Engine>("../site/dist/verify/engine.js");
	const wasmFile = await loadModule<{ WASM_BYTES: Uint8Array }>(
		"../site/dist/verify/wasm.js",
	);
	const sampleFile = await loadModule<SampleFile>(
		"../site/dist/verify/sample.js",
	);
	const issued = referenceCorePlusSeal();
	assert(sampleFile.SAMPLE.token === issued.token, "sample token drifted");
	assert(
		sampleFile.SAMPLE.publicKey === toHex(issued.publicKey),
		"sample key drifted",
	);
	assert(wasmFile.WASM_BYTES.byteLength > 0, "wasm bytes are empty");
	const verifier = await withoutNetwork(() =>
		engine.createVerifier(wasmFile.WASM_BYTES),
	);
	const valid = await withoutNetwork(() =>
		verifier.verify({
			token: sampleFile.SAMPLE.token,
			publicKey: sampleFile.SAMPLE.publicKey,
			nowMs: sampleFile.SAMPLE.nowMs,
		}),
	);
	assertVerdict(valid, issued, true);
	const rejected = await withoutNetwork(() =>
		verifier.verify({
			token: tampered,
			publicKey: sampleFile.SAMPLE.publicKey,
			nowMs: sampleFile.SAMPLE.nowMs,
		}),
	);
	assert(rejected.ok === false, "tampered seal was accepted");
	assert(rejected.checks.seal === false, "tampered seal still verified");
	assert(rejected.checks.parsed === true, "tampered seal did not parse");
	assert(rejected.tier === issued.cert.core.tier, "tampered tier changed");
	assert(rejected.bytes === issued.bytes.length, "tampered length changed");
	return valid;
}

function assertVerdict(
	verdict: Verdict,
	issued: ReturnType<typeof referenceCorePlusSeal>,
	ok: boolean,
): void {
	assert(verdict.ok === ok, `expected ok ${String(ok)}`);
	assert(verdict.tier === issued.cert.core.tier, "tier mismatch");
	assert(verdict.bytes === issued.bytes.length, "byte length mismatch");
	assert(
		verdict.timestamp.issuedAtMs === Number(issued.cert.core.issuedAtMs),
		"issued timestamp mismatch",
	);
	assert(
		verdict.timestamp.freshUntilMs === Number(issued.cert.core.freshUntilMs),
		"fresh timestamp mismatch",
	);
	assert(
		verdict.timestamp.expiresAtMs === Number(issued.cert.core.expiresAtMs),
		"expiry timestamp mismatch",
	);
	assert(verdict.timestamp.nowMs === 1_700_000_000_000, "now mismatch");
	assert(verdict.checks.parsed, "parsed check failed");
	assert(verdict.checks.budget, "budget check failed");
	assert(verdict.checks.oneSeal, "one seal check failed");
	assert(verdict.checks.bare, "bare check failed");
	assert(verdict.checks.trust, "trust check failed");
	assert(verdict.checks.seal, "seal check failed");
	assert(verdict.checks.fresh, "fresh check failed");
	assert(verdict.checks.times, "times check failed");
	assert(!verdict.checks.stale, "stale bit was set");
	assert(!verdict.checks.expired, "expired bit was set");
}

async function withoutNetwork<T>(run: () => T | Promise<T>): Promise<T> {
	const host = globalThis as {
		fetch: ((...args: unknown[]) => Promise<unknown>) | undefined;
	};
	const original = host.fetch;
	let calls = 0;
	host.fetch = () => {
		calls += 1;
		return Promise.reject(new Error("network"));
	};
	try {
		const value = await run();
		assert(calls === 0, `verifier called fetch ${calls} times`);
		return value;
	} catch (error) {
		if (calls !== 0) {
			throw new Error(`verifier called fetch ${calls} times`, {
				cause: error,
			});
		}
		throw error;
	} finally {
		host.fetch = original;
	}
}

function toHex(bytes: Uint8Array): string {
	const alphabet = "0123456789abcdef";
	let out = "";
	for (const byte of bytes) {
		out += alphabet[byte >> 4] ?? "";
		out += alphabet[byte & 0x0f] ?? "";
	}
	return out;
}

function startServer(): Promise<{ server: Server; port: number }> {
	const server = createServer((request, response) => {
		const path = fileFor(dist, request.url ?? "/");
		if (path === undefined) {
			response.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
			response.end("not found");
			return;
		}
		response.writeHead(200, {
			"content-type": contentType(path),
			"cache-control": "no-store",
		});
		response.end(readFileSync(path));
	});
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => {
			const address = server.address();
			if (address === null || typeof address === "string") {
				reject(new Error("server has no port"));
				return;
			}
			resolve({ server, port: address.port });
		});
	});
}

function fileFor(base: string, url: string): string | undefined {
	const pathname = decodeURIComponent(url.split("?")[0] ?? "/");
	if (pathname.includes("\0")) {
		return undefined;
	}
	const trimmed = pathname.replace(/\/+$/u, "") || "/";
	const relative = trimmed === "/" ? "index.html" : trimmed.slice(1);
	const direct = safeJoin(base, relative);
	if (direct !== undefined && isFile(direct)) {
		return direct;
	}
	const index = safeJoin(base, join(relative, "index.html"));
	if (index !== undefined && isFile(index)) {
		return index;
	}
	return undefined;
}

function safeJoin(base: string, relative: string): string | undefined {
	const full = normalize(join(base, relative));
	const root = base.endsWith("/") ? base : `${base}/`;
	if (full !== base && !full.startsWith(root)) {
		return undefined;
	}
	return full;
}

function isFile(path: string): boolean {
	try {
		return statSync(path).isFile();
	} catch {
		return false;
	}
}

function contentType(path: string): string {
	switch (extname(path)) {
		case ".html":
			return "text/html; charset=utf-8";
		case ".css":
			return "text/css; charset=utf-8";
		case ".js":
			return "text/javascript; charset=utf-8";
		case ".txt":
			return "text/plain; charset=utf-8";
		case ".xml":
			return "application/xml; charset=utf-8";
		case ".svg":
			return "image/svg+xml";
		case ".wasm":
			return "application/wasm";
		default:
			return "application/octet-stream";
	}
}

function startChrome(): { child: ChildProcess; port: Promise<number> } {
	rmSync(chromeProfile, { recursive: true, force: true });
	const child = spawn(
		"/usr/local/bin/google-chrome",
		[
			"--headless=new",
			"--no-sandbox",
			"--disable-gpu",
			"--disable-dev-shm-usage",
			"--disable-extensions",
			"--no-first-run",
			"--disable-background-networking",
			"--disable-sync",
			"--disable-default-apps",
			"--disable-translate",
			"--disable-component-update",
			"--disable-domain-reliability",
			"--metrics-recording-only",
			"--no-pings",
			"--remote-debugging-port=0",
			"--remote-allow-origins=*",
			`--user-data-dir=${chromeProfile}`,
			"about:blank",
		],
		{ stdio: ["ignore", "pipe", "pipe"] },
	);
	const port = new Promise<number>((resolve, reject) => {
		let settled = false;
		let output = "";
		const timer = setTimeout(() => {
			if (settled) {
				return;
			}
			settled = true;
			reject(new Error("chrome debugger did not start"));
		}, 15000);
		const onData = (chunk: Buffer) => {
			if (settled) {
				return;
			}
			output += chunk.toString("utf8");
			const match = output.match(
				/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//,
			);
			if (match?.[1] === undefined) {
				return;
			}
			settled = true;
			clearTimeout(timer);
			resolve(Number(match[1]));
		};
		child.stdout?.on("data", onData);
		child.stderr?.on("data", onData);
		child.once("exit", (code) => {
			if (settled) {
				return;
			}
			settled = true;
			clearTimeout(timer);
			reject(new Error(`chrome exited ${String(code)}`));
		});
	});
	return { child, port };
}

async function getJson(url: string): Promise<unknown> {
	const fetchFn = (globalThis as { fetch: FetchFn | undefined }).fetch;
	assert(fetchFn !== undefined, "fetch is unavailable");
	const response = await fetchFn(url);
	assert(response.ok, `GET ${url} failed`);
	return response.json();
}

async function browserSocket(port: number): Promise<string> {
	const version = asRecord(
		await getJson(`http://127.0.0.1:${port}/json/version`),
	);
	assert(
		typeof version?.webSocketDebuggerUrl === "string",
		"chrome browser socket missing",
	);
	return version.webSocketDebuggerUrl;
}

type FetchFn = (url: string) => Promise<{
	ok: boolean;
	json(): Promise<unknown>;
}>;

async function pageTarget(port: number): Promise<string> {
	const deadline = Date.now() + 15000;
	while (Date.now() < deadline) {
		const list = await getJson(`http://127.0.0.1:${port}/json/list`);
		if (Array.isArray(list)) {
			for (const item of list) {
				const record = asRecord(item);
				if (
					record?.type === "page" &&
					typeof record.webSocketDebuggerUrl === "string"
				) {
					return record.webSocketDebuggerUrl;
				}
			}
		}
		await delay(100);
	}
	throw new Error("chrome page target missing");
}

function openSocket(url: string): Promise<Session> {
	const WS = (globalThis as { WebSocket?: new (target: string) => Socket })
		.WebSocket;
	assert(WS !== undefined, "WebSocket is unavailable");
	const socket = new WS(url);
	return new Promise((resolve, reject) => {
		const timer = setTimeout(
			() => reject(new Error("websocket timeout")),
			15000,
		);
		socket.addEventListener("error", () => {
			clearTimeout(timer);
			reject(new Error("websocket failed"));
		});
		socket.addEventListener("open", () => {
			clearTimeout(timer);
			resolve(new Session(socket));
		});
	});
}

async function checkBrowser(
	origin: string,
	tampered: string,
	expected: Verdict,
): Promise<void> {
	const chrome = startChrome();
	let session: Session | undefined;
	try {
		const port = await chrome.port;
		session = await openSocket(await pageTarget(port));
		const browser = await openSocket(await browserSocket(port));
		await browser.send("Browser.grantPermissions", {
			origin,
			permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"],
		});
		browser.close();
		const requests: string[] = [];
		session.listen((message) => {
			if (message.method !== "Network.requestWillBeSent") {
				return;
			}
			const params = asRecord(message.params);
			const request = asRecord(params?.request);
			if (typeof request?.url === "string") {
				requests.push(request.url);
			}
		});
		await session.send("Page.enable");
		await session.send("Network.enable");
		await session.send("Runtime.enable");
		await session.send("Page.addScriptToEvaluateOnNewDocument", {
			source: trapSource(),
		});
		await openAt(session, requests, `${origin}/`, 1280);
		await assertHome(session);
		await assertFits(session, "home desktop");
		await openAt(session, requests, `${origin}/`, 390);
		await assertFits(session, "home mobile");
		await openAt(session, requests, `${origin}/verify/`, 1280);
		await assertVerify(session, requests, tampered, expected, "desktop");
		await assertFits(session, "verify desktop");
		await openAt(session, requests, `${origin}/verify/`, 390);
		await assertVerify(session, requests, tampered, expected, "mobile");
		await assertFits(session, "verify mobile");
		await assertInitFailure(session, requests, `${origin}/verify/`);
		for (const url of requests) {
			assert(
				url.startsWith(origin) || url.startsWith("data:"),
				`off-origin request ${url}`,
			);
		}
	} finally {
		session?.close();
		if (chrome.child.exitCode === null) {
			chrome.child.kill("SIGKILL");
		}
	}
}

async function openAt(
	session: Session,
	requests: string[],
	url: string,
	width: number,
): Promise<void> {
	await session.send("Emulation.setDeviceMetricsOverride", {
		width,
		height: 900,
		deviceScaleFactor: 1,
		mobile: width < 600,
	});
	const loaded = session.waitFor("Page.loadEventFired");
	const before = requests.length;
	await session.send("Page.navigate", { url });
	await loaded;
	await delay(300);
	for (const request of requests.slice(before)) {
		assert(
			request.startsWith("http://127.0.0.1:") || request.startsWith("data:"),
			`page load requested ${request}`,
		);
	}
}

async function assertHome(session: Session): Promise<void> {
	const text = await evaluate(session, `document.body.innerText`);
	assert(typeof text === "string", "home page has no text");
	const body = flat(text);
	const heading = await evaluate(
		session,
		`document.querySelector("h1")?.textContent ?? ""`,
	);
	assert(typeof heading === "string", "home page has no heading");
	assert(
		flat(heading) === `Don't trust the agent's "all tests pass." Verify it.`,
		"positioning sentence changed",
	);
	for (const phrase of [
		"The runner holds the signing key; the agent never sees it.",
		"Flags agent PRs that weakened tests or skipped checks.",
		"MergeSeal gives every agent code change a signed receipt: which checks ran, which passed, on exactly which code. Change one line and the seal breaks. Verify offline in under 0.5 ms.",
		"Signed receipts for agent code changes · <0.5 ms offline verify",
		"Tier 1",
		"Developer machine",
		"Tier 2",
		"Isolated CI runner",
	]) {
		assert(body.includes(phrase), `home page is missing ${phrase}`);
	}
	for (const phrase of [
		"npx mergeseal init",
		"cargo install mergeseal",
		"GitHub Action",
		"Cursor",
		"Claude Code",
		"Codex",
		"Windsurf",
		"CLI",
		"60-second quickstart",
		"npx mergeseal native quickstart --json",
		"Apache-2.0",
		"mergeseal.dev",
		"github.com/mergeseal",
		"@mergesealdev",
		"llms.txt",
		"llms-full.txt",
	]) {
		assert(body.includes(phrase), `home page is missing ${phrase}`);
	}
}

async function assertVerify(
	session: Session,
	requests: string[],
	tampered: string,
	expected: Verdict,
	label: string,
): Promise<void> {
	const ready = await evaluate(
		session,
		`document.querySelector("#verify") instanceof HTMLButtonElement && document.querySelector("#load-sample") instanceof HTMLButtonElement && document.querySelector("#tamper-byte") instanceof HTMLButtonElement && document.querySelector("#tamper-byte")?.textContent === "Tamper 1 byte"`,
	);
	assert(ready === true, `${label} verify controls are missing`);
	await session.send("Page.bringToFront");
	const callsBefore = await netCalls(session);
	const mark = requests.length;
	const raw = await evaluate(session, verifyExpression(tampered), true);
	const after = requests.length;
	assert(
		after === mark,
		`${label} verify made ${after - mark} network requests`,
	);
	const callsAfter = await netCalls(session);
	assert(
		callsAfter === callsBefore,
		`${label} page called fetch, XHR, WebSocket, or sendBeacon`,
	);
	const report = asRecord(raw);
	assert(report !== undefined, `${label} verify returned nothing`);
	const valid = parseVerdict(report.validJson, `${label} valid`);
	const rejected = parseVerdict(report.tamperedJson, `${label} tampered`);
	assert(
		JSON.stringify(valid) === JSON.stringify(expected),
		`${label} valid JSON drifted`,
	);
	assert(rejected.ok === false, `${label} tampered seal was accepted`);
	assert(
		rejected.checks.seal === false,
		`${label} tampered seal bit stayed set`,
	);
	assert(report.validState === "valid", `${label} verdict was not Valid`);
	assert(
		report.tamperedState === "invalid",
		`${label} tampered verdict was not Invalid`,
	);
	assert(
		report.copied === "Copied",
		`${label} copy status ${String(report.copied)}`,
	);
	assert(
		typeof report.checks === "string" &&
			report.checks.includes("Ed25519 seal: yes"),
		`${label} did not show the seal check`,
	);
	assert(
		typeof report.tamperedChecks === "string" &&
			report.tamperedChecks.includes("Ed25519 seal: no"),
		`${label} did not show the rejected seal`,
	);
	assert(report.tier === String(expected.tier), `${label} tier text mismatch`);
	assert(
		report.bytes === `${String(expected.bytes)} bytes`,
		`${label} byte length text mismatch`,
	);
	assert(report.search === "", `${label} verify leaked a query string`);
	assert(report.serialized === "", `${label} verify serialized form fields`);
	assert(report.names === "||", `${label} verify fields are named`);
	assert(
		report.buttonToken === tampered,
		`${label} tamper button did not flip one byte of the sample`,
	);
	assert(
		report.buttonState === "invalid",
		`${label} tamper button verdict was not Invalid`,
	);
	assert(
		typeof report.buttonChecks === "string" &&
			report.buttonChecks.includes("Ed25519 seal: no"),
		`${label} tamper button did not show the rejected seal`,
	);
	const buttonVerdict = parseVerdict(
		report.buttonJson,
		`${label} tamper button`,
	);
	assert(
		buttonVerdict.ok === false,
		`${label} tamper button accepted the seal`,
	);
	assert(
		buttonVerdict.checks.seal === false,
		`${label} tamper button seal bit stayed set`,
	);
	assert(
		buttonVerdict.checks.parsed === true,
		`${label} tamper button broke the sample structure`,
	);
	assert(
		report.buttonJson === report.tamperedJson,
		`${label} tamper button result drifted from the one-byte tamper`,
	);
}

function parseVerdict(value: unknown, label: string): Verdict {
	assert(typeof value === "string", `${label} JSON missing`);
	return JSON.parse(value) as Verdict;
}

async function netCalls(session: Session): Promise<number> {
	const value = await evaluate(
		session,
		`Array.isArray(window.__net) ? window.__net.length : 0`,
	);
	assert(typeof value === "number", "network trap missing");
	return value;
}

async function assertFits(session: Session, label: string): Promise<void> {
	const overflow = await evaluate(
		session,
		`document.documentElement.scrollWidth - document.documentElement.clientWidth`,
	);
	assert(
		typeof overflow === "number" && overflow <= 1,
		`${label} overflows by ${String(overflow)}`,
	);
}

async function evaluate(
	session: Session,
	expression: string,
	userGesture = false,
): Promise<unknown> {
	const result = await session.send("Runtime.evaluate", {
		expression,
		awaitPromise: true,
		returnByValue: true,
		userGesture,
	});
	const record = asRecord(result);
	if (record?.exceptionDetails !== undefined) {
		throw new Error(`page error: ${JSON.stringify(record.exceptionDetails)}`);
	}
	const remote = asRecord(record?.result);
	return remote?.value;
}

function trapSource(): string {
	return `window.__net = [];
const originalFetch = window.fetch;
window.fetch = function () {
	window.__net.push("fetch");
	return originalFetch.apply(this, arguments);
};
const originalOpen = XMLHttpRequest.prototype.open;
XMLHttpRequest.prototype.open = function () {
	window.__net.push("xhr");
	return originalOpen.apply(this, arguments);
};
const OriginalSocket = window.WebSocket;
window.WebSocket = function () {
	window.__net.push("websocket");
	return new OriginalSocket(...arguments);
};
if (navigator.sendBeacon) {
	const originalBeacon = navigator.sendBeacon.bind(navigator);
	navigator.sendBeacon = function () {
		window.__net.push("beacon");
		return originalBeacon.apply(navigator, arguments);
	};
}`;
}

function verifyExpression(tampered: string): string {
	return `(() => (async () => {
		const load = document.querySelector("#load-sample");
		const form = document.querySelector("#verify-form");
		const verdict = document.querySelector("#verdict");
		const token = document.querySelector("#token");
		const copy = document.querySelector("#copy");
		if (!(load instanceof HTMLButtonElement) || !(form instanceof HTMLFormElement) || !(verdict instanceof HTMLElement) || !(token instanceof HTMLTextAreaElement) || !(copy instanceof HTMLButtonElement)) {
			throw new Error("missing controls");
		}
		load.click();
		form.requestSubmit();
		const validState = verdict.dataset.state ?? "";
		const validJson = document.querySelector("#json")?.textContent ?? "";
		const checks = document.querySelector("#checks")?.textContent ?? "";
		const tier = document.querySelector("#tier")?.textContent ?? "";
		const bytes = document.querySelector("#bytes")?.textContent ?? "";
		copy.click();
		const deadline = performance.now() + 2000;
		let copied = document.querySelector("#copy-state")?.textContent ?? "";
		while (copied === "" && performance.now() < deadline) {
			await new Promise((resolve) => setTimeout(resolve, 20));
			copied = document.querySelector("#copy-state")?.textContent ?? "";
		}
		load.click();
		const loadedToken = token.value;
		const tamperButton = document.querySelector("#tamper-byte");
		if (!(tamperButton instanceof HTMLButtonElement) || tamperButton.disabled) {
			throw new Error("tamper button is not ready");
		}
		tamperButton.click();
		const buttonToken = token.value;
		const buttonState = verdict.dataset.state ?? "";
		const buttonJson = document.querySelector("#json")?.textContent ?? "";
		const buttonChecks = document.querySelector("#checks")?.textContent ?? "";
		if (buttonToken === loadedToken) {
			throw new Error("tamper button did not change the loaded sample");
		}
		token.value = ${JSON.stringify(tampered)};
		form.requestSubmit();
		const key = document.querySelector("#public-key");
		const now = document.querySelector("#now");
		const verify = document.querySelector("#verify");
		if (!(key instanceof HTMLInputElement) || !(now instanceof HTMLInputElement) || !(verify instanceof HTMLButtonElement)) {
			throw new Error("missing fields");
		}
		if (verify.disabled) {
			throw new Error("verify stayed disabled after WASM loaded");
		}
		return {
			validState,
			validJson,
			checks,
			tier,
			bytes,
			copied,
			tamperedState: verdict.dataset.state ?? "",
			tamperedJson: document.querySelector("#json")?.textContent ?? "",
			tamperedChecks: document.querySelector("#checks")?.textContent ?? "",
			buttonToken,
			buttonState,
			buttonJson,
			buttonChecks,
			search: location.search,
			serialized: new URLSearchParams(new FormData(form)).toString(),
			names: token.name + "|" + key.name + "|" + now.name,
		};
	})())()`;
}

async function assertInitFailure(
	session: Session,
	requests: string[],
	url: string,
): Promise<void> {
	await session.send("Page.addScriptToEvaluateOnNewDocument", {
		source:
			"WebAssembly.instantiate = function () { return Promise.reject(new Error('wasm failed')); };",
	});
	const mark = requests.length;
	await openAt(session, requests, url, 1280);
	const raw = await evaluate(session, initFailureExpression());
	assert(requests.length >= mark, "init failure page did not load");
	const report = asRecord(raw);
	assert(report !== undefined, "init failure returned nothing");
	assert(
		report.verdict === "The local verifier did not load.",
		`init failure verdict was ${String(report.verdict)}`,
	);
	assert(
		report.afterLoad === report.verdict,
		"load sample cleared the init failure",
	);
	assert(report.loadDisabled === true, "load sample stayed enabled");
	assert(
		report.tamperDisabled === true,
		"tamper button stayed enabled after init failure",
	);
	assert(
		report.afterTamper === report.verdict,
		"tamper button cleared the init failure",
	);
	assert(
		report.verifyDisabled === true,
		"verify stayed enabled after init failure",
	);
	assert(report.search === "", "init failure leaked a query string");
	assert(report.serialized === "", "init failure serialized form fields");
	assert(report.stayed === true, "init failure navigated away");
	assert(report.names === "||", "init failure fields are named");
}

function initFailureExpression(): string {
	return `(() => {
		const load = document.querySelector("#load-sample");
		const tamper = document.querySelector("#tamper-byte");
		const verify = document.querySelector("#verify");
		const form = document.querySelector("#verify-form");
		const verdict = document.querySelector("#verdict");
		const token = document.querySelector("#token");
		const key = document.querySelector("#public-key");
		const now = document.querySelector("#now");
		if (!(load instanceof HTMLButtonElement) || !(tamper instanceof HTMLButtonElement) || !(verify instanceof HTMLButtonElement) || !(form instanceof HTMLFormElement) || !(verdict instanceof HTMLElement) || !(token instanceof HTMLTextAreaElement) || !(key instanceof HTMLInputElement) || !(now instanceof HTMLInputElement)) {
			throw new Error("missing controls");
		}
		token.value = "ac1.secret";
		key.value = "${"ab".repeat(32)}";
		now.value = "1700000000000";
		load.dispatchEvent(new MouseEvent("click", { bubbles: true }));
		const afterLoad = verdict.textContent ?? "";
		tamper.dispatchEvent(new MouseEvent("click", { bubbles: true }));
		const afterTamper = verdict.textContent ?? "";
		const href = location.href;
		form.requestSubmit();
		return {
			verdict: verdict.textContent ?? "",
			afterLoad,
			loadDisabled: load.disabled,
			tamperDisabled: tamper.disabled,
			afterTamper,
			verifyDisabled: verify.disabled,
			serialized: new URLSearchParams(new FormData(form)).toString(),
			search: location.search,
			stayed: location.href === href,
			names: token.name + "|" + key.name + "|" + now.name,
		};
	})()`;
}

async function main(): Promise<void> {
	checkBundle();
	const issued = referenceCorePlusSeal();
	const tampered = tamper(issued.token);
	const expected = await checkEngine(tampered);
	const server = await startServer();
	try {
		await checkBrowser(`http://127.0.0.1:${server.port}`, tampered, expected);
	} finally {
		await new Promise<void>((resolve) => {
			server.server.close(() => resolve());
		});
	}
	process.stdout.write(
		"smoke: sample valid, tampered rejected, tamper button rejected, verify network 0\n",
	);
}

main().catch((error: unknown) => {
	const message =
		error instanceof Error ? (error.stack ?? error.message) : "smoke failed";
	process.stderr.write(`${message}\n`);
	process.exitCode = 1;
});

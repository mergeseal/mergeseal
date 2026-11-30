/**
 * Headless Chrome screenshots of the gated preview.
 * Requires google-chrome and a built playground.
 */

import { type ChildProcess, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

import { createPreviewServer, TEST_DEMO_KEY } from "../dist/preview/server.js";

const outDir = "/opt/cursor/artifacts";

type SocketEvent = { data: unknown };

type MinimalSocket = {
	addEventListener(
		type: "message",
		listener: (event: SocketEvent) => void,
	): void;
	addEventListener(type: "open", listener: () => void): void;
	addEventListener(type: "error", listener: () => void): void;
	send(data: string): void;
	close(): void;
};

type CdpMessage = {
	id?: number;
	method?: string;
	result?: unknown;
	error?: { message?: string };
};

class Cdp {
	private next = 0;
	private readonly pending = new Map<
		number,
		{
			resolve: (value: unknown) => void;
			reject: (error: Error) => void;
		}
	>();
	private readonly waits: { method: string; resolve: () => void }[] = [];
	private readonly socket: MinimalSocket;

	constructor(socket: MinimalSocket) {
		this.socket = socket;
		socket.addEventListener("message", (event) => {
			const message = JSON.parse(textData(event.data)) as CdpMessage;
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
			if (message.method === undefined) {
				return;
			}
			const index = this.waits.findIndex(
				(item) => item.method === message.method,
			);
			if (index < 0) {
				return;
			}
			const wait = this.waits.splice(index, 1)[0];
			wait?.resolve();
		});
	}

	send(method: string, params?: Record<string, unknown>): Promise<unknown> {
		const id = this.next + 1;
		this.next = id;
		const payload =
			params === undefined ? { id, method } : { id, method, params };
		return new Promise((resolve, reject) => {
			this.pending.set(id, { resolve, reject });
			this.socket.send(JSON.stringify(payload));
		});
	}

	waitFor(method: string): Promise<void> {
		return new Promise((resolve) => {
			this.waits.push({ method, resolve });
		});
	}

	close(): void {
		this.socket.close();
	}
}

async function main(): Promise<void> {
	mkdirSync(outDir, { recursive: true });
	const preview = await createPreviewServer({
		port: 0,
		host: "127.0.0.1",
		keys: [TEST_DEMO_KEY],
	});
	const profile = mkdtempSync(join(tmpdir(), "mergeseal-chrome-"));
	const debugPort = await freePort();
	let chrome: ChildProcess | undefined;
	let page: Cdp | undefined;
	try {
		chrome = launchChrome(debugPort, profile);
		await waitForChrome(debugPort);
		page = await openPage(debugPort, `${preview.url}/`);
		await page.send("Page.enable");
		await page.send("Emulation.setDeviceMetricsOverride", {
			width: 1280,
			height: 1100,
			deviceScaleFactor: 1,
			mobile: false,
		});
		await navigate(page, `${preview.url}/`);
		const locked = await pageText(page, "#gate-status");
		if (!locked.includes("test demo key")) {
			throw new Error(`lock screen missing gate text: ${locked}`);
		}
		await shoot(page, "preview-locked.png");

		const loaded = page.waitFor("Page.loadEventFired");
		try {
			await page.send("Runtime.evaluate", {
				expression: `(() => {
					const input = document.querySelector("#demo-key");
					const form = document.querySelector("form");
					if (!(input instanceof HTMLInputElement) || !(form instanceof HTMLFormElement)) {
						return "missing";
					}
					input.value = ${JSON.stringify(TEST_DEMO_KEY)};
					form.requestSubmit();
					return "submitted";
				})()`,
				returnByValue: true,
			});
		} catch {
			// A navigation can cancel the evaluation that submitted the form.
		}
		await withTimeout(loaded, 10000, "unlock navigation");
		await fonts(page);
		const unlocked = await pageText(page, "#policy-result");
		if (!unlocked.includes("Issue a certificate to begin")) {
			throw new Error(`unlocked playground missing prompt: ${unlocked}`);
		}
		await shoot(page, "preview-unlocked.png");

		const issued = await click(page, "#issue");
		if (!issued.includes("state fresh") || !issued.includes("allow")) {
			throw new Error(`issued certificate was not verified: ${issued}`);
		}
		await shoot(page, "preview-issued.png");

		const stale = await click(page, "#stale");
		if (!stale.includes("state stale") || !stale.includes("deny")) {
			throw new Error(`stale certificate was not blocked: ${stale}`);
		}
		await shoot(page, "preview-stale.png");

		await click(page, "#issue");
		const revoked = await click(page, "#revoke");
		if (!revoked.includes("state revoked") || !revoked.includes("deny")) {
			throw new Error(`revoked certificate was not blocked: ${revoked}`);
		}
		await shoot(page, "preview-revoked.png");
		const shots = [
			"preview-locked.png",
			"preview-unlocked.png",
			"preview-issued.png",
			"preview-stale.png",
			"preview-revoked.png",
		];
		process.stdout.write(
			`${shots.map((name) => join(outDir, name)).join("\n")}\n`,
		);
	} finally {
		page?.close();
		chrome?.kill("SIGKILL");
		await preview.close();
		rmSync(profile, { recursive: true, force: true });
	}
}

function launchChrome(port: number, profile: string): ChildProcess {
	return spawn(
		"google-chrome",
		[
			"--headless=new",
			"--disable-gpu",
			"--no-sandbox",
			"--disable-dev-shm-usage",
			`--remote-debugging-port=${port}`,
			"--remote-debugging-address=127.0.0.1",
			`--user-data-dir=${profile}`,
			"--window-size=1280,1100",
			"--no-first-run",
			"--no-default-browser-check",
			"about:blank",
		],
		{ stdio: "ignore" },
	);
}

async function waitForChrome(port: number): Promise<void> {
	const started = Date.now();
	let last = "chrome did not open a debugging port";
	while (Date.now() - started < 15000) {
		try {
			const response = await fetch(`http://127.0.0.1:${port}/json/version`);
			if (response.ok) {
				return;
			}
			last = `chrome status ${response.status}`;
		} catch (error) {
			last = error instanceof Error ? error.message : "chrome unreachable";
		}
		await delay(100);
	}
	throw new Error(last);
}

async function openPage(port: number, url: string): Promise<Cdp> {
	const endpoint = `http://127.0.0.1:${port}/json/new?${encodeURIComponent(url)}`;
	let response = await fetch(endpoint, { method: "PUT" });
	if (!response.ok) {
		response = await fetch(endpoint);
	}
	if (!response.ok) {
		throw new Error(`chrome did not open a page (${response.status})`);
	}
	const target = (await response.json()) as { webSocketDebuggerUrl?: string };
	if (target.webSocketDebuggerUrl === undefined) {
		throw new Error("chrome page has no debugger socket");
	}
	const socket = await connect(target.webSocketDebuggerUrl);
	return new Cdp(socket);
}

function connect(url: string): Promise<MinimalSocket> {
	const SocketCtor = (
		globalThis as { WebSocket?: new (target: string) => MinimalSocket }
	).WebSocket;
	if (SocketCtor === undefined) {
		throw new Error("WebSocket is not available in this Node runtime");
	}
	return new Promise((resolve, reject) => {
		const socket = new SocketCtor(url);
		socket.addEventListener("open", () => resolve(socket));
		socket.addEventListener("error", () => {
			reject(new Error("chrome debugger socket failed"));
		});
	});
}

async function navigate(page: Cdp, url: string): Promise<void> {
	const loaded = page.waitFor("Page.loadEventFired");
	await page.send("Page.navigate", { url });
	await withTimeout(loaded, 10000, "navigation");
	await fonts(page);
}

async function fonts(page: Cdp): Promise<void> {
	await page.send("Runtime.evaluate", {
		expression: "document.fonts ? document.fonts.ready : Promise.resolve()",
		awaitPromise: true,
	});
}

async function pageText(page: Cdp, selector: string): Promise<string> {
	const value = await evaluate(
		page,
		`document.querySelector(${JSON.stringify(selector)})?.textContent ?? ""`,
	);
	return value;
}

async function click(page: Cdp, selector: string): Promise<string> {
	return evaluate(
		page,
		`(() => {
			const node = document.querySelector(${JSON.stringify(selector)});
			if (!(node instanceof HTMLElement)) return "missing ${selector}";
			node.click();
			return document.querySelector("#inspect-result")?.textContent ?? "";
		})()`,
	);
}

async function evaluate(page: Cdp, expression: string): Promise<string> {
	const result = (await page.send("Runtime.evaluate", {
		expression,
		returnByValue: true,
	})) as { result?: { value?: unknown } };
	const value = result.result?.value;
	if (typeof value !== "string") {
		throw new Error(`unexpected evaluate result for ${expression}`);
	}
	return value;
}

async function shoot(page: Cdp, name: string): Promise<void> {
	const result = (await page.send("Page.captureScreenshot", {
		format: "png",
		captureBeyondViewport: true,
	})) as { data?: string };
	if (result.data === undefined) {
		throw new Error(`screenshot ${name} was empty`);
	}
	const bytes = Buffer.from(result.data, "base64");
	if (
		bytes.length < 8 ||
		bytes[0] !== 0x89 ||
		bytes.toString("utf8", 1, 4) !== "PNG"
	) {
		throw new Error(`screenshot ${name} is not a png`);
	}
	writeFileSync(join(outDir, name), bytes);
}

function textData(data: unknown): string {
	if (typeof data === "string") {
		return data;
	}
	throw new Error("unexpected debugger payload");
}

function withTimeout<T>(
	promise: Promise<T>,
	ms: number,
	label: string,
): Promise<T> {
	return new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error(`${label} timed out`)), ms);
		promise.then(
			(value) => {
				clearTimeout(timer);
				resolve(value);
			},
			(error: unknown) => {
				clearTimeout(timer);
				reject(error instanceof Error ? error : new Error(label));
			},
		);
	});
}

function freePort(): Promise<number> {
	return new Promise((resolve, reject) => {
		const server = createServer();
		server.listen(0, "127.0.0.1", () => {
			const address = server.address();
			if (address === null || typeof address === "string") {
				reject(new Error("no free port"));
				return;
			}
			const { port } = address;
			server.close(() => resolve(port));
		});
	});
}

main().catch((error: unknown) => {
	const message = error instanceof Error ? error.message : "screenshots failed";
	process.stderr.write(`preview-shots: ${message}\n`);
	process.exit(1);
});

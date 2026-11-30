/**
 * Local stdio MCP server: JSON-RPC initialize, tools/list, and tools/call.
 */

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { describe, it } from "node:test";

import { keyPairFromSeed } from "mergeseal/v1.1";

import { dispatchMcp, type MCP_TOOLS } from "../dist/mcp.js";

const cli = new URL("../dist/cli.js", import.meta.url);
const pair = keyPairFromSeed(Uint8Array.from({ length: 32 }, (_, i) => i + 1));

describe("mcp dispatch", () => {
	it("lists three tools with closed object schemas", () => {
		const listed = dispatchMcp({
			jsonrpc: "2.0",
			id: 2,
			method: "tools/list",
		});
		assert.ok(listed !== undefined && listed.result !== undefined);
		const tools = (listed.result as { tools: typeof MCP_TOOLS }).tools;
		assert.deepEqual(
			tools.map((tool) => tool.name),
			["mergeseal_verify", "mergeseal_inspect", "mergeseal_seal"],
		);
		for (const tool of tools) {
			assert.equal(tool.inputSchema.type, "object");
			assert.equal(tool.inputSchema.additionalProperties, false);
			assert.ok(Array.isArray(tool.inputSchema.required));
			assert.equal(typeof tool.inputSchema.properties, "object");
		}
		const verify = tools[0];
		assert.deepEqual(verify?.inputSchema.required, [
			"token",
			"now",
			"publicKey",
		]);
		const inspect = tools[1];
		assert.deepEqual(inspect?.inputSchema.required, ["token"]);
		const seal = tools[2];
		assert.deepEqual(seal?.inputSchema.required, [
			"host",
			"agentId",
			"privateKey",
			"issuedAt",
			"freshUntil",
			"expiresAt",
		]);
	});

	it("ignores notifications and rejects a bad method", () => {
		assert.equal(
			dispatchMcp({
				jsonrpc: "2.0",
				method: "notifications/initialized",
			}),
			undefined,
		);
		const missing = dispatchMcp({ jsonrpc: "2.0", id: 4, method: "nope" });
		assert.equal(missing?.error?.code, -32601);
		const init = dispatchMcp({
			jsonrpc: "2.0",
			id: 1,
			method: "initialize",
			params: { protocolVersion: "2025-03-26" },
		});
		const result = init?.result as {
			protocolVersion: string;
			serverInfo: { name: string };
		};
		assert.equal(result.protocolVersion, "2025-03-26");
		assert.equal(result.serverInfo.name, "mergeseal");
	});

	it("seals, inspects, and verifies without returning the private key", () => {
		const sealed = call("mergeseal_seal", {
			host: "cli",
			agentId: "local",
			privateKey: pair.privateKey,
			issuedAt: "1000",
			freshUntil: "5000",
			expiresAt: "9000",
		});
		assert.equal(sealed.isError, false);
		const body = sealed.structuredContent;
		assert.equal(body.ok, true);
		assert.equal(body.network, false);
		assert.equal(body.host, "cli");
		assert.equal(typeof body.token, "string");
		assert.equal(JSON.stringify(sealed).includes(pair.privateKey), false);

		const inspected = call("mergeseal_inspect", { token: body.token });
		assert.equal(inspected.isError, false);
		assert.equal(inspected.structuredContent.format, "native");
		assert.equal(inspected.structuredContent.subject, body.subject);
		assert.equal(inspected.structuredContent.network, false);

		const verified = call("mergeseal_verify", {
			token: body.token,
			now: "1000",
			publicKey: pair.publicKey,
		});
		assert.equal(verified.isError, false);
		assert.equal(verified.structuredContent.ok, true);
		assert.equal(verified.structuredContent.state, "fresh");
		assert.equal(verified.structuredContent.network, false);

		const token = String(body.token);
		const tampered = `${token.slice(0, -1)}${token.endsWith("a") ? "b" : "a"}`;
		const rejected = call("mergeseal_verify", {
			token: tampered,
			now: "1000",
			publicKey: pair.publicKey,
		});
		assert.equal(rejected.isError, true);
		assert.equal(rejected.structuredContent.ok, false);
		assert.equal(rejected.structuredContent.network, false);

		const extra = dispatchMcp({
			jsonrpc: "2.0",
			id: 9,
			method: "tools/call",
			params: {
				name: "mergeseal_verify",
				arguments: {
					token: "ac1.x",
					now: "1",
					publicKey: pair.publicKey,
					extra: true,
				},
			},
		});
		assert.equal(extra?.error?.code, -32602);
	});
});

describe("mcp stdio", () => {
	it("speaks JSON-RPC on stdio and exits 0", async () => {
		const session = openMcp();
		const init = await session.request({
			jsonrpc: "2.0",
			id: 1,
			method: "initialize",
			params: {
				protocolVersion: "2024-11-05",
				capabilities: {},
				clientInfo: { name: "mergeseal-test", version: "0" },
			},
		});
		session.notify({ jsonrpc: "2.0", method: "notifications/initialized" });
		const listed = await session.request({
			jsonrpc: "2.0",
			id: 2,
			method: "tools/list",
		});
		const sealed = await session.request({
			jsonrpc: "2.0",
			id: 3,
			method: "tools/call",
			params: {
				name: "mergeseal_seal",
				arguments: {
					host: "cursor",
					agentId: "comp-1",
					privateKey: pair.privateKey,
					issuedAt: "1000",
					freshUntil: "5000",
					expiresAt: "9000",
				},
			},
		});
		const token = sealed.result?.structuredContent?.token;
		const inspected = await session.request({
			jsonrpc: "2.0",
			id: 4,
			method: "tools/call",
			params: { name: "mergeseal_inspect", arguments: { token } },
		});
		const verified = await session.request({
			jsonrpc: "2.0",
			id: 5,
			method: "tools/call",
			params: {
				name: "mergeseal_verify",
				arguments: { token, now: "1000", publicKey: pair.publicKey },
			},
		});
		const rejected = await session.request({
			jsonrpc: "2.0",
			id: 6,
			method: "tools/call",
			params: {
				name: "mergeseal_verify",
				arguments: {
					token: "ac1.not-a-seal",
					now: "1000",
					publicKey: pair.publicKey,
				},
			},
		});
		session.notify({ jsonrpc: "2.0", method: "notifications/initialized" });
		const ping = await session.request({
			jsonrpc: "2.0",
			id: 7,
			method: "ping",
		});
		const closed = await session.close();
		assert.equal(closed.code, 0);
		assert.equal(closed.stderr.includes(pair.privateKey), false);
		assert.equal(closed.stdout.includes(pair.privateKey), false);
		assert.equal(init.result?.protocolVersion, "2024-11-05");
		assert.equal(init.result?.serverInfo?.name, "mergeseal");
		assert.deepEqual(
			(listed.result?.tools ?? []).map((tool) => tool.name),
			["mergeseal_verify", "mergeseal_inspect", "mergeseal_seal"],
		);
		assert.equal(sealed.result?.structuredContent?.ok, true);
		assert.equal(sealed.result?.structuredContent?.network, false);
		assert.equal(inspected.result?.structuredContent?.format, "native");
		assert.equal(
			inspected.result?.structuredContent?.subject,
			sealed.result?.structuredContent?.subject,
		);
		assert.equal(verified.result?.isError, false);
		assert.equal(verified.result?.structuredContent?.ok, true);
		assert.equal(verified.result?.structuredContent?.network, false);
		assert.equal(rejected.result?.isError, true);
		assert.equal(rejected.result?.structuredContent?.network, false);
		assert.deepEqual(ping.result, {});
	});

	it("exits 2 when arguments are passed", () => {
		const result = spawnSync(process.execPath, [cli.pathname, "mcp", "extra"], {
			encoding: "utf8",
		});
		assert.equal(result.status, 2);
		assert.match(result.stderr, /mcp takes no arguments/);
	});
});

type ToolResult = {
	readonly isError?: boolean;
	readonly structuredContent: Record<string, unknown>;
};

type Result = {
	readonly protocolVersion?: string;
	readonly serverInfo?: { readonly name?: string };
	readonly tools?: ReadonlyArray<{ readonly name: string }>;
	readonly structuredContent?: Record<string, unknown>;
	readonly isError?: boolean;
};

function call(name: string, args: Record<string, unknown>): ToolResult {
	const response = dispatchMcp({
		jsonrpc: "2.0",
		id: name,
		method: "tools/call",
		params: { name, arguments: args },
	});
	assert.equal(response?.error, undefined);
	return response?.result as ToolResult;
}

type Rpc = { id?: number; result?: Result };

function openMcp(): {
	request: (message: unknown) => Promise<Rpc>;
	notify: (message: unknown) => void;
	close: () => Promise<{ code: number | null; stdout: string; stderr: string }>;
} {
	const child = spawn(process.execPath, [cli.pathname, "mcp"], {
		stdio: ["pipe", "pipe", "pipe"],
	});
	let stdout = "";
	let stderr = "";
	let buffer = "";
	const queued: string[] = [];
	let waiting: ((line: string) => void) | undefined;
	child.stdout.setEncoding("utf8");
	child.stderr.setEncoding("utf8");
	child.stdout.on("data", (chunk: string) => {
		stdout += chunk;
		buffer += chunk;
		let splitAt = buffer.indexOf("\n");
		while (splitAt !== -1) {
			const line = buffer.slice(0, splitAt);
			buffer = buffer.slice(splitAt + 1);
			const waiter = waiting;
			waiting = undefined;
			if (waiter !== undefined) {
				waiter(line);
			} else {
				queued.push(line);
			}
			splitAt = buffer.indexOf("\n");
		}
	});
	child.stderr.on("data", (chunk: string) => {
		stderr += chunk;
	});
	return {
		notify(message: unknown): void {
			child.stdin.write(`${JSON.stringify(message)}\n`);
		},
		request(message: unknown): Promise<Rpc> {
			child.stdin.write(`${JSON.stringify(message)}\n`);
			const ready = queued.shift();
			if (ready !== undefined) {
				return Promise.resolve(JSON.parse(ready) as Rpc);
			}
			return new Promise((resolve) => {
				waiting = (line) => resolve(JSON.parse(line) as Rpc);
			});
		},
		close(): Promise<{ code: number | null; stdout: string; stderr: string }> {
			return new Promise((resolve, reject) => {
				child.on("error", reject);
				child.on("exit", (code) => {
					resolve({ code, stdout, stderr });
				});
				child.stdin.end();
			});
		},
	};
}

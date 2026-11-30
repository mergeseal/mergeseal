import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";

import {
	createPreviewServer,
	type PreviewServer,
	resolveDemoKeys,
	TEST_DEMO_KEY,
} from "../dist/preview/server.js";

describe("preview demo key", () => {
	let server: PreviewServer;

	before(async () => {
		server = await createPreviewServer({
			port: 0,
			keys: [TEST_DEMO_KEY],
		});
	});

	after(async () => {
		await server.close();
	});

	it("accepts only the built-in test key from the environment", () => {
		assert.deepEqual(resolveDemoKeys({}), [TEST_DEMO_KEY]);
		assert.deepEqual(resolveDemoKeys({ DEMO_ACCESS_KEYS: "" }), [
			TEST_DEMO_KEY,
		]);
		assert.deepEqual(
			resolveDemoKeys({ DEMO_ACCESS_KEYS: ` ${TEST_DEMO_KEY} ` }),
			[TEST_DEMO_KEY],
		);
		assert.throws(
			() => resolveDemoKeys({ DEMO_ACCESS_KEYS: "live-trading-key" }),
			/test keys only/,
		);
	});

	it("blocks a missing key", async () => {
		const response = await fetch(`${server.url}/`);
		const body = await response.text();
		assert.equal(response.status, 401);
		assert.match(body, /A test demo key is required/);
		assert.match(body, /cannot move money/);
		assert.equal(body.includes("issueAgentCertificate"), false);
		assert.equal(response.headers.get("set-cookie"), null);
	});

	it("blocks an invalid key from the header, query, and input", async () => {
		const header = await fetch(`${server.url}/`, {
			headers: { "x-demo-key": "not-the-test-key" },
		});
		assert.equal(header.status, 401);
		assert.match(await header.text(), /not a valid test key/);

		const query = await fetch(`${server.url}/?key=not-the-test-key`);
		assert.equal(query.status, 401);
		assert.match(await query.text(), /not a valid test key/);

		const form = await fetch(`${server.url}/unlock`, {
			method: "POST",
			headers: { "content-type": "application/x-www-form-urlencoded" },
			body: "key=not-the-test-key",
			redirect: "manual",
		});
		assert.equal(form.status, 401);
		assert.equal(form.headers.get("set-cookie"), null);
		assert.match(await form.text(), /not a valid test key/);
	});

	it("opens the playground for a valid header, query, or input", async () => {
		const header = await fetch(`${server.url}/`, {
			headers: { "x-demo-key": TEST_DEMO_KEY },
		});
		const headerBody = await header.text();
		assert.equal(header.status, 200);
		assert.match(headerBody, /Issue certificate/);
		assert.match(headerBody, /cannot\s+move money/);

		const query = await fetch(`${server.url}/?key=${TEST_DEMO_KEY}`);
		assert.equal(query.status, 200);
		assert.match(query.headers.get("set-cookie") ?? "", /demo_key=/);

		const form = await fetch(`${server.url}/unlock`, {
			method: "POST",
			headers: { "content-type": "application/x-www-form-urlencoded" },
			body: `key=${encodeURIComponent(TEST_DEMO_KEY)}`,
			redirect: "manual",
		});
		assert.equal(form.status, 303);
		assert.equal(form.headers.get("location"), "/");
		const cookie = form.headers.get("set-cookie") ?? "";
		assert.match(cookie, new RegExp(`demo_key=${TEST_DEMO_KEY}`));
		const unlocked = await fetch(`${server.url}/`, {
			headers: { cookie: cookie.split(";")[0] ?? "" },
		});
		assert.equal(unlocked.status, 200);
		assert.match(await unlocked.text(), /Inspect and verify/);
	});

	it("keeps the playground script behind the same key", async () => {
		const blocked = await fetch(`${server.url}/app.js`);
		const blockedBody = await blocked.text();
		assert.equal(blocked.status, 401);
		assert.equal(blockedBody.includes("verifyCertificate"), false);

		const opened = await fetch(`${server.url}/app.js`, {
			headers: { "x-demo-key": TEST_DEMO_KEY },
		});
		const openedBody = await opened.text();
		assert.equal(opened.status, 200);
		assert.match(openedBody, /verifyCertificate/);
		assert.match(openedBody, /issueAgentCertificate/);
	});

	it("answers health checks without the playground", async () => {
		const response = await fetch(`${server.url}/healthz`);
		assert.equal(response.status, 200);
		assert.equal(await response.text(), "ok\n");
	});

	it("does not expose a trading or issuance endpoint", async () => {
		const response = await fetch(`${server.url}/trade`, {
			method: "POST",
			headers: {
				"content-type": "application/json",
				"x-demo-key": TEST_DEMO_KEY,
			},
			body: JSON.stringify({ usd: 1 }),
		});
		assert.equal(response.status, 405);
	});

	it("does not serve files outside the playground", async () => {
		const response = await fetch(`${server.url}/..%2fpackage.json`, {
			headers: { "x-demo-key": TEST_DEMO_KEY },
		});
		const body = await response.text();
		assert.equal(response.status, 404);
		assert.equal(body.includes("mergeseal"), false);
	});
});

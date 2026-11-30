/**
 * Portable certificate: trailer, host shims, header guard, and receipt.
 * The certificate is the native core plus one seal. v1.1 is unchanged.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	writeFileSync,
} from "node:fs";
import {
	createServer,
	type IncomingMessage,
	type ServerResponse,
} from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { stampCommitMessage } from "mergeseal/coding";

import {
	CORE_PLUS_SEAL_BUDGET,
	checkCertificate,
	DST_ED25519,
	issueNative,
	referenceCorePlusSeal,
} from "mergeseal/native";
import {
	applyAgentCertificate,
	auditReceipt,
	CI_SNIPPETS,
	CI_TARGETS,
	createReceipt,
	emitCertificate,
	fromClaudeCode,
	fromCli,
	fromCodex,
	fromCursor,
	fromWindsurf,
	guardCall,
	handleGuarded,
	normalizedSubject,
	PortableError,
	parseReceipt,
	type RunClock,
	readAgentCertificate,
	readCommitCertificate,
	TRAILER_KEY,
} from "mergeseal/portable";
import {
	base64UrlEncode,
	cArray,
	cBytes,
	cInt,
	cMap,
	concat,
	encodeCbor,
	keyPairFromSeed,
	signMessage,
} from "mergeseal/v1.1";

const cli = new URL("../dist/cli.js", import.meta.url);
const NOW = 1_700_000_000_000n;
const CLOCK: RunClock = {
	issuedAtMs: NOW,
	freshUntilMs: 1_800_000_000_000n,
	expiresAtMs: 1_900_000_000_000n,
	tier: 1,
	capsBits: 1n,
};

describe("portable certificate", () => {
	const issued = referenceCorePlusSeal();
	const keys = new Map([[hex(issued.publicKey), issued.publicKey]]);

	it("keeps the core and one seal inside 192 bytes", () => {
		assert.ok(issued.bytes.length <= CORE_PLUS_SEAL_BUDGET);
		assert.equal(issued.cert.seals.length, 1);
		assert.equal(issued.cert.claims.size, 0);
		assert.equal(issued.cert.undo, undefined);
	});

	it("round-trips the portable trailer across amend, cherry-pick, and a local push", () => {
		const repo = gitRepo();
		const token = issued.token;
		git(repo, ["init", "-b", "main"]);
		git(repo, ["config", "user.email", "test@example.com"]);
		git(repo, ["config", "user.name", "Test"]);
		git(repo, ["config", "commit.gpgsign", "false"]);
		writeFileSync(join(repo, "base.txt"), "base\n");
		git(repo, ["add", "base.txt"]);
		git(repo, ["commit", "-m", "base"]);
		git(repo, ["checkout", "-b", "feature"]);
		writeFileSync(join(repo, "change.txt"), "change\n");
		git(repo, ["add", "change.txt"]);
		const message = applyAgentCertificate(
			"Record the change\n\nSigned-off-by: Test <test@example.com>\n",
			token,
		);
		writeFileSync(join(repo, "msg.txt"), message);
		git(repo, ["commit", "-F", "msg.txt"]);
		assert.equal(readCommitCertificate(repo, "HEAD"), token);

		writeFileSync(join(repo, "change.txt"), "changed\n");
		git(repo, ["add", "change.txt"]);
		git(repo, ["commit", "--amend", "--no-edit"]);
		assert.equal(readCommitCertificate(repo, "HEAD"), token);

		const retitled = applyAgentCertificate(
			"Retitle the change\n\nSigned-off-by: Test <test@example.com>\n",
			token,
		);
		writeFileSync(join(repo, "msg.txt"), retitled);
		git(repo, ["commit", "--amend", "-F", "msg.txt"]);
		assert.equal(readCommitCertificate(repo, "HEAD"), token);
		const parsed = git(repo, ["interpret-trailers", "--parse"], retitled);
		assert.ok(parsed.includes(`${TRAILER_KEY}: ${token}`));
		assert.ok(parsed.includes("Signed-off-by: Test <test@example.com>"));

		git(repo, ["checkout", "main"]);
		git(repo, ["cherry-pick", "feature"]);
		assert.equal(readCommitCertificate(repo, "HEAD"), token);
		const valueOnly = git(repo, [
			"log",
			"-1",
			`--format=%(trailers:key=${TRAILER_KEY},valueonly)`,
		]).trim();
		assert.equal(valueOnly, token);

		const bare = mkdtempSync(join(tmpdir(), "agent-cert-bare-"));
		git(bare, ["init", "--bare"]);
		git(repo, ["remote", "add", "origin", bare]);
		git(repo, ["push", "origin", "HEAD:refs/heads/demo"]);
		const pushed = spawnSync(
			"git",
			["--git-dir", bare, "log", "-1", "--format=%B", "demo"],
			{ encoding: "utf8" },
		);
		assert.equal(pushed.status, 0);
		assert.equal(readAgentCertificate(pushed.stdout), token);
		const notes = spawnSync("git", ["notes", "list"], {
			cwd: repo,
			encoding: "utf8",
		});
		assert.equal(notes.stdout.trim(), "");
		const notesRef = spawnSync(
			"git",
			["rev-parse", "--verify", "refs/notes/commits"],
			{ cwd: repo, encoding: "utf8" },
		);
		assert.notEqual(notesRef.status, 0);
		for (const file of readdirSync(
			new URL("../src/portable/", import.meta.url),
		)) {
			if (!file.endsWith(".ts")) {
				continue;
			}
			const source = readFileSync(
				new URL(`../src/portable/${file}`, import.meta.url),
				"utf8",
			);
			assert.equal(source.includes("git notes"), false, file);
		}
	});

	it("keeps the coding-gate trailer and the portable trailer on one commit", () => {
		const repo = gitRepo();
		const token = issued.token;
		const coding = "acg.codingbundle";
		git(repo, ["init", "-b", "main"]);
		git(repo, ["config", "user.email", "test@example.com"]);
		git(repo, ["config", "user.name", "Test"]);
		git(repo, ["config", "commit.gpgsign", "false"]);
		writeFileSync(join(repo, "note.txt"), "note\n");
		git(repo, ["add", "note.txt"]);
		const message = applyAgentCertificate(
			`Record both\n\nAgent-Certificate: ${coding}\n`,
			token,
		);
		assert.ok(message.includes(`Agent-Certificate: ${coding}`));
		assert.ok(message.includes(`${TRAILER_KEY}: ${token}`));
		writeFileSync(join(repo, "msg.txt"), message);
		git(repo, ["commit", "-F", "msg.txt"]);
		const committed = git(repo, ["log", "-1", "--format=%B"]);
		assert.equal(readCommitCertificate(repo, "HEAD"), token);
		assert.ok(committed.includes(`Agent-Certificate: ${coding}`));
		assert.ok(committed.includes(`${TRAILER_KEY}: ${token}`));

		const tree = git(repo, ["write-tree"]).trim();
		mkdirSync(join(repo, ".git", "agent-cert"), { recursive: true });
		writeFileSync(
			join(repo, ".git", "agent-cert", "pending"),
			`${tree}\n${coding}\n`,
		);
		const edited = committed.replace(`Agent-Certificate: ${coding}\n`, "");
		const messageFile = join(repo, "edited.txt");
		writeFileSync(messageFile, edited);
		stampCommitMessage(repo, messageFile);
		const restored = readFileSync(messageFile, "utf8");
		assert.ok(restored.includes(`Agent-Certificate: ${coding}`));
		assert.ok(restored.includes(`${TRAILER_KEY}: ${token}`));
		assert.equal(readAgentCertificate(restored), token);
	});

	it("rejects a trailer that is not core plus one seal", () => {
		const seed = new Uint8Array(32);
		seed[0] = 3;
		const pair = keyPairFromSeed(seed);
		const subject = new Uint8Array(32);
		subject.fill(2);
		const extra = issueNative({
			subject,
			issuedAtMs: CLOCK.issuedAtMs,
			freshUntilMs: CLOCK.freshUntilMs,
			expiresAtMs: CLOCK.expiresAtMs,
			claims: new Map([[1, new Uint8Array(32).fill(9)]]),
			seals: [
				{
					privateKey: pair.privateKey,
					kid: pair.publicKeyBytes,
					covers: [2, 3],
				},
			],
		});
		assert.throws(
			() => applyAgentCertificate("subject\n", extra.token),
			(error: unknown) =>
				error instanceof PortableError && error.code === "budget",
		);
	});

	it("emits one compact certificate from each host shim", () => {
		const seed = new Uint8Array(32);
		seed[0] = 9;
		const pair = keyPairFromSeed(seed);
		const raw = "agent-1";
		const cursor = fromCursor({ composerId: raw }, CLOCK, pair.privateKey);
		const claude = fromClaudeCode({ session_id: raw }, CLOCK, pair.privateKey);
		const claudeAgain = fromClaudeCode(
			{ sessionId: raw },
			CLOCK,
			pair.privateKey,
		);
		const codex = fromCodex({ threadId: raw }, CLOCK, pair.privateKey);
		const windsurf = fromWindsurf({ cascadeId: raw }, CLOCK, pair.privateKey);
		const generic = fromCli({ agentId: raw }, CLOCK, pair.privateKey);
		const again = emitCertificate("cursor", raw, CLOCK, pair.privateKey);
		assert.equal(cursor.token, again.token);
		assert.equal(claude.token, claudeAgain.token);
		assert.equal(cursor.bytes <= CORE_PLUS_SEAL_BUDGET, true);
		const subjects = new Set(
			[cursor, claude, codex, windsurf, generic].map((item) => item.subject),
		);
		assert.equal(subjects.size, 5);
		assert.equal(cursor.subject, hex(normalizedSubject("cursor", raw)));
		assert.equal(generic.subject, hex(normalizedSubject("cli", raw)));
		for (const item of [cursor, claude, codex, windsurf, generic]) {
			assert.equal(item.bytes <= CORE_PLUS_SEAL_BUDGET, true);
			const verified = guardCall(
				{ "x-agent-certificate": item.token },
				{ kind: "api", name: "run" },
				{
					nowMs: NOW,
					keys: new Map([[hex(pair.publicKeyBytes), pair.publicKeyBytes]]),
				},
			);
			assert.equal(verified.allow, true);
		}
		assert.throws(
			() =>
				fromCursor(
					{ composerId: raw, prompt: "you are a bot" },
					CLOCK,
					pair.privateKey,
				),
			(error: unknown) =>
				error instanceof PortableError && error.kind === "prompt",
		);
		assert.throws(
			() =>
				fromCodex(
					{ threadId: raw, diff: "diff --git a/a b/a" },
					CLOCK,
					pair.privateKey,
				),
			(error: unknown) =>
				error instanceof PortableError && error.kind === "diff",
		);
		assert.throws(
			() =>
				fromCli(
					{ agentId: raw, code: "function f() {}" },
					CLOCK,
					pair.privateKey,
				),
			(error: unknown) =>
				error instanceof PortableError && error.kind === "code",
		);
	});

	it("guards MCP and API calls, including the latency check", async () => {
		const headers = { "X-Agent-Certificate": issued.token };
		const options = { nowMs: NOW, keys };
		const mcp = { kind: "mcp" as const, name: "list" };
		const api = { kind: "api" as const, name: "tools" };
		for (let warm = 0; warm < 5; warm += 1) {
			guardCall(headers, mcp, options);
		}
		let best = guardCall(headers, mcp, options);
		for (let sample = 0; sample < 20; sample += 1) {
			const result = guardCall(headers, mcp, options);
			if (result.nanoseconds < best.nanoseconds) {
				best = result;
			}
		}
		assert.equal(best.allow, true);
		assert.equal(best.status, 200);
		assert.equal(best.state, "fresh");
		assert.equal(best.subMillisecond, true);
		assert.ok(best.nanoseconds < 1_000_000n);
		assert.equal(guardCall(headers, api, options).allow, true);
		assert.equal(guardCall({}, mcp, options).status, 403);
		const tampered = `${issued.token.slice(0, -1)}x`;
		const rejected = guardCall(
			{ "x-agent-certificate": tampered },
			mcp,
			options,
		);
		assert.equal(rejected.allow, false);
		assert.equal(rejected.status, 403);
		const seed = new Uint8Array(32);
		seed[0] = 5;
		const pair = keyPairFromSeed(seed);
		const subject = new Uint8Array(32);
		subject.fill(5);
		const wide = issueNative({
			subject,
			issuedAtMs: CLOCK.issuedAtMs,
			freshUntilMs: CLOCK.freshUntilMs,
			expiresAtMs: CLOCK.expiresAtMs,
			tier: 1,
			capsBits: 1n,
			seals: [
				{
					privateKey: pair.privateKey,
					kid: pair.publicKeyBytes,
					covers: [2, 3],
				},
				{
					privateKey: pair.privateKey,
					kid: pair.publicKeyBytes,
					covers: [1, 2, 3],
				},
			],
		});
		assert.equal(wide.cert.seals.length, 2);
		assert.ok(wide.bytes.length > CORE_PLUS_SEAL_BUDGET);
		const oversized = guardCall({ "x-agent-certificate": wide.token }, mcp, {
			nowMs: NOW,
			keys: new Map([[hex(pair.publicKeyBytes), pair.publicKeyBytes]]),
		});
		assert.equal(oversized.allow, false);
		assert.equal(oversized.status, 403);
		assert.equal(oversized.reason, "not_compact");

		await withServer(
			(req, res) => {
				const call =
					req.url === "/mcp"
						? { kind: "mcp" as const, name: "list" }
						: { kind: "api" as const, name: "tools" };
				handleGuarded(req, res, call, options);
			},
			async (base) => {
				const pass = await fetch(`${base}/mcp`, { headers });
				assert.equal(pass.status, 200);
				const body = (await pass.json()) as { allow: boolean; state: string };
				assert.equal(body.allow, true);
				assert.equal(body.state, "fresh");
				const apiPass = await fetch(`${base}/v1/tools`, { headers });
				assert.equal(apiPass.status, 200);
				const missing = await fetch(`${base}/mcp`);
				assert.equal(missing.status, 403);
				const bad = await fetch(`${base}/v1/tools`, {
					headers: { "X-Agent-Certificate": tampered },
				});
				assert.equal(bad.status, 403);
			},
		);
	});

	it("builds a metadata receipt and rejects code, diffs, and prompts", () => {
		const built = createReceipt({
			deployId: "deploy-1",
			token: issued.token,
			tests: { id: "suite-1", exitCode: 0, atMs: NOW },
			approval: { by: "human-1", atMs: NOW + 1n },
		});
		assert.equal(built.token, issued.token);
		assert.ok(built.markdown.includes("deploy-1"));
		assert.ok(built.markdown.includes("suite-1"));
		assert.ok(built.markdown.includes("human-1"));
		assert.ok(built.markdown.includes(issued.token));
		const parsed = parseReceipt(JSON.parse(built.json) as unknown);
		assert.equal(parsed.certId, built.receipt.certId);
		const trail = auditReceipt(parsed, NOW, keys);
		assert.deepEqual(
			trail.steps.map((step) => step.stage),
			["deploy", "tests", "approval", "certificate"],
		);
		assert.equal(trail.steps[0]?.id, "deploy-1");
		assert.equal(trail.steps[1]?.id, "suite-1");
		assert.equal(trail.steps[2]?.id, "human-1");
		assert.equal(trail.steps[3]?.id, parsed.certId);
		const poisoned = {
			...parsed,
			prompt: "you are an auditor",
		};
		assert.throws(
			() => parseReceipt(poisoned),
			(error: unknown) =>
				error instanceof PortableError && error.kind === "prompt",
		);
		assert.throws(
			() => parseReceipt({ ...parsed, diff: "diff --git a/a b/a" }),
			(error: unknown) =>
				error instanceof PortableError && error.kind === "diff",
		);
		assert.throws(
			() => parseReceipt({ ...parsed, code: "function f() { return 1 }" }),
			(error: unknown) =>
				error instanceof PortableError && error.kind === "code",
		);
		assert.throws(
			() => parseReceipt({ ...parsed, value: "hidden claim" }),
			(error: unknown) =>
				error instanceof PortableError && error.kind === "claim",
		);
		assert.throws(() =>
			createReceipt({
				deployId: "deploy-1",
				token: issued.token,
				tests: { id: "suite-1", exitCode: 1, atMs: NOW },
				approval: { by: "human-1", atMs: NOW },
			}),
		);
		const suffixed = createReceipt({
			deployId: "deploy-1",
			token: issued.token,
			tests: { id: "suite-function", exitCode: 0, atMs: NOW },
			approval: { by: "lead-import", atMs: NOW },
		});
		assert.equal(suffixed.receipt.tests.id, "suite-function");
		assert.equal(suffixed.receipt.approval.by, "lead-import");
		assert.ok(suffixed.markdown.includes("suite-function"));
		assert.ok(suffixed.markdown.includes("lead-import"));
		const defined = createReceipt({
			deployId: "deploy-1",
			token: issued.token,
			tests: { id: "suite-1", exitCode: 0, atMs: NOW },
			approval: { by: "pkg-def", atMs: NOW },
		});
		assert.equal(defined.receipt.approval.by, "pkg-def");
		assert.ok(defined.markdown.includes("pkg-def"));
	});

	it("accepts an omitted tier and unsorted covers", () => {
		const seed = new Uint8Array(32);
		seed[0] = 4;
		const pair = keyPairFromSeed(seed);
		const subject = new Uint8Array(32);
		subject.fill(0x44);
		const core = cMap([
			[1, cInt(CLOCK.issuedAtMs)],
			[2, cInt(CLOCK.freshUntilMs)],
			[3, cInt(CLOCK.expiresAtMs)],
			[5, cInt(1n)],
		]);
		const covered = encodeCbor(
			cMap([
				[2, cBytes(subject)],
				[3, core],
			]),
		);
		const signature = signMessage(
			pair.privateKey,
			concat([DST_ED25519, covered]),
		);
		const token = `ac1.${base64UrlEncode(
			encodeCbor(
				cMap([
					[1, cInt(2)],
					[2, cBytes(subject)],
					[3, core],
					[
						4,
						cArray([
							cMap([
								[1, cInt(1)],
								[2, cBytes(pair.publicKeyBytes)],
								[3, cArray([cInt(3), cInt(2)])],
								[4, cBytes(signature)],
							]),
						]),
					],
				]),
			),
		)}`;
		const result = checkCertificate(token, {
			nowMs: NOW,
			requireSeal: true,
			keys: new Map([[hex(pair.publicKeyBytes), pair.publicKeyBytes]]),
			lookup: { status: "offline" },
			action: "use",
		});
		assert.equal(result.ok, true, result.reason);
		assert.equal(result.state, "fresh");
		assert.equal(result.authenticated, true);
		const verified = run([
			"portable",
			"verify",
			token,
			"--now",
			NOW.toString(),
			"--public-key",
			hex(pair.publicKeyBytes),
			"--json",
		]);
		assert.equal(verified.status, 0, verified.stdout);
	});

	it("publishes one verification line for each CI host", () => {
		assert.equal(CI_TARGETS.length, 6);
		for (const target of CI_TARGETS) {
			const line = CI_SNIPPETS[target];
			assert.equal(line.includes("\n"), false);
			assert.equal(line.includes("portable verify"), true);
			assert.equal(line.includes("--now"), true);
			assert.equal(line.includes("--public-key"), true);
		}
		const missingFlags = run(["portable", "verify", issued.token]);
		assert.equal(missingFlags.status, 2);
		const root = fileURLToPath(new URL("..", import.meta.url));
		const snippet = CI_SNIPPETS.gitlab
			.replaceAll("$AGENT_CERTIFICATE", issued.token)
			.replaceAll("$AGENT_CERT_NOW", NOW.toString())
			.replaceAll("$AGENT_CERT_PUBLIC_KEY", hex(issued.publicKey));
		const ran = spawnSync(snippet, {
			shell: true,
			cwd: root,
			encoding: "utf8",
		});
		assert.equal(ran.status, 0, ran.stderr);
		const result = run([
			"portable",
			"verify",
			issued.token,
			"--now",
			NOW.toString(),
			"--public-key",
			hex(issued.publicKey),
			"--json",
		]);
		assert.equal(result.status, 0);
		const body = JSON.parse(result.stdout) as { ok: boolean; bytes: number };
		assert.equal(body.ok, true);
		assert.ok(body.bytes <= CORE_PLUS_SEAL_BUDGET);
		const rejected = run([
			"portable",
			"verify",
			`${issued.token}x`,
			"--now",
			NOW.toString(),
			"--public-key",
			hex(issued.publicKey),
		]);
		assert.equal(rejected.status, 1);
	});
});

function hex(bytes: Uint8Array): string {
	return Buffer.from(bytes).toString("hex");
}

function gitRepo(): string {
	return mkdtempSync(join(tmpdir(), "agent-cert-portable-"));
}

function git(repo: string, args: readonly string[], input?: string): string {
	const result = spawnSync("git", args, {
		cwd: repo,
		encoding: "utf8",
		input,
	});
	assert.equal(result.status, 0, `${args.join(" ")}\n${result.stderr}`);
	return result.stdout;
}

function run(args: string[]): { status: number | null; stdout: string } {
	const result = spawnSync(process.execPath, [cli.pathname, ...args], {
		encoding: "utf8",
	});
	return { status: result.status, stdout: result.stdout };
}

async function withServer(
	handler: (req: IncomingMessage, res: ServerResponse) => void,
	body: (base: string) => Promise<void>,
): Promise<void> {
	const server = createServer(handler);
	await new Promise<void>((resolve) => {
		server.listen(0, "127.0.0.1", () => resolve());
	});
	const address = server.address();
	if (address === null || typeof address === "string") {
		throw new Error("missing port");
	}
	try {
		await body(`http://127.0.0.1:${address.port}`);
	} finally {
		await new Promise<void>((resolve, reject) => {
			server.close((error) => {
				if (error) {
					reject(error);
					return;
				}
				resolve();
			});
		});
	}
}

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

const cli = new URL("../dist/cli.js", import.meta.url);
const root = new URL("..", import.meta.url);

const NEXT_INIT = "npx mergeseal init";
const NEXT_HELP = "npx mergeseal --help";
const NEXT_VERIFY =
	"npx mergeseal verify TOKEN --issuer-jwks FILE --now MS --json";
const NEXT_INSPECT = "npx mergeseal inspect TOKEN --now MS --json";
const NEXT_GATE = "npx mergeseal gate --rev HEAD --json";
const NEXT_PORTABLE =
	"npx mergeseal portable verify TOKEN --now MS --public-key HEX --json";
const NEXT_NATIVE =
	"npx mergeseal native verify TOKEN --now MS --public-key HEX --json";
const NEXT_QUICKSTART = "npx mergeseal native quickstart --json";

type Run = {
	status: number | null;
	stdout: string;
	stderr: string;
};

function run(args: string[]): Run {
	const result = spawnSync(process.execPath, [cli.pathname, ...args], {
		encoding: "utf8",
	});
	return {
		status: result.status,
		stdout: result.stdout,
		stderr: result.stderr,
	};
}

function jsonBody(args: string[]): {
	status: number | null;
	stdout: string;
	stderr: string;
	body: Record<string, unknown>;
} {
	const result = run(args);
	return {
		status: result.status,
		stdout: result.stdout,
		stderr: result.stderr,
		body: JSON.parse(result.stdout) as Record<string, unknown>,
	};
}

describe("CLI json and exit codes", () => {
	it("prints a deterministic usage error and the init command", () => {
		const first = jsonBody(["--json"]);
		const second = jsonBody(["--json"]);
		assert.equal(first.status, 2);
		assert.equal(first.stdout, second.stdout);
		assert.deepEqual(Object.keys(first.body), ["ok", "error", "exit", "next"]);
		assert.equal(first.body.ok, false);
		assert.equal(first.body.error, "missing command");
		assert.equal(first.body.exit, 2);
		assert.equal(first.body.next, NEXT_INIT);
		const text = run([]);
		assert.equal(text.status, 2);
		assert.match(text.stderr, /missing command/);
		assert.match(text.stderr, /npx mergeseal init/);
	});

	it("points an unknown command at help", () => {
		const unknown = jsonBody(["nope", "--json"]);
		assert.equal(unknown.status, 2);
		assert.equal(unknown.body.ok, false);
		assert.equal(unknown.body.error, "unknown command nope");
		assert.equal(unknown.body.exit, 2);
		assert.equal(unknown.body.next, NEXT_HELP);
		const again = jsonBody(["nope", "--json"]);
		assert.equal(unknown.stdout, again.stdout);
	});

	it("uses the verify template when flags are missing", () => {
		const missing = jsonBody(["verify", "--json"]);
		assert.equal(missing.status, 2);
		assert.equal(missing.body.exit, 2);
		assert.equal(missing.body.error, "verify requires a token");
		assert.equal(missing.body.next, NEXT_VERIFY);
		const portable = jsonBody(["portable", "verify", "--json"]);
		assert.equal(portable.status, 2);
		assert.equal(portable.body.exit, 2);
		assert.equal(typeof portable.body.error, "string");
		assert.equal(portable.body.next, NEXT_PORTABLE);
	});

	it("adds error, exit, and next when a check fails", () => {
		const denied = jsonBody([
			"native",
			"verify",
			"ac1.not-a-token",
			"--now",
			"1",
			"--json",
		]);
		assert.equal(denied.status, 1);
		assert.equal(denied.body.ok, false);
		assert.equal(denied.body.exit, 1);
		assert.equal(typeof denied.body.error, "string");
		assert.equal((denied.body.error as string).length > 0, true);
		assert.equal(denied.body.next, NEXT_NATIVE);
		const again = jsonBody([
			"native",
			"verify",
			"ac1.not-a-token",
			"--now",
			"1",
			"--json",
		]);
		assert.equal(denied.stdout, again.stdout);

		const repo = gitRepo();
		const gate = jsonBody(["gate", "--repo", repo, "--now", "10", "--json"]);
		assert.equal(gate.status, 1, gate.stderr);
		assert.equal(gate.body.ok, false);
		assert.equal(gate.body.exit, 1);
		assert.equal(gate.body.error, gate.body.reason);
		assert.equal(gate.body.next, NEXT_GATE);
	});

	it("keeps inspect's failure on the contract", () => {
		const bad = jsonBody(["inspect", "ac1.aaaa", "--json"]);
		assert.equal(bad.status, 1);
		assert.equal(bad.body.ok, false);
		assert.equal(bad.body.exit, 1);
		assert.equal(typeof bad.body.error, "string");
		assert.equal(bad.body.next, NEXT_INSPECT);
	});

	it("init writes the rule and skill with no network flag", () => {
		const repo = mkdtempSync(join(tmpdir(), "mergeseal-init-"));
		const first = jsonBody(["init", "--repo", repo, "--json"]);
		const second = jsonBody(["init", "--repo", repo, "--json"]);
		assert.equal(first.status, 0, first.stderr);
		assert.equal(first.stdout, second.stdout);
		assert.equal(first.body.ok, true);
		assert.equal(first.body.network, false);
		assert.equal(first.body.next, NEXT_QUICKSTART);
		assert.deepEqual(first.body.wrote, [
			".cursor/rules/mergeseal.mdc",
			".cursor/skills/mergeseal/SKILL.md",
		]);
		const rule = readFileSync(join(repo, ".cursor/rules/mergeseal.mdc"));
		const skill = readFileSync(join(repo, ".cursor/skills/mergeseal/SKILL.md"));
		assert.deepEqual(
			rule,
			readFileSync(new URL("templates/cursor-mergeseal.mdc", root)),
		);
		assert.deepEqual(
			skill,
			readFileSync(new URL("skills/mergeseal/SKILL.md", root)),
		);
		const skillText = skill.toString("utf8");
		assert.match(skillText, /npx mergeseal init/);
		assert.match(skillText, /no account/i);
		assert.match(skillText, /API key/);
		assert.match(skillText, /no network call/);
	});

	it("prints the error and the next command on text-mode check failures", () => {
		const nativeArgs = ["native", "verify", "ac1.not-a-token", "--now", "1"];
		const nativeJson = jsonBody([...nativeArgs, "--json"]);
		const nativeText = run(nativeArgs);
		assertTextFailure(nativeText, nativeJson.body);

		const repo = gitRepo();
		const gateArgs = ["gate", "--repo", repo, "--now", "10"];
		const gateJson = jsonBody([...gateArgs, "--json"]);
		const gateText = run(gateArgs);
		assertTextFailure(gateText, gateJson.body);

		const issued = sealedToken();
		const portableArgs = [
			"portable",
			"verify",
			issued.token,
			"--now",
			"5000",
			"--public-key",
			issued.publicKey,
		];
		const portableJson = jsonBody([...portableArgs, "--json"]);
		const portableText = run(portableArgs);
		assertTextFailure(portableText, portableJson.body);

		const verified = expiredCertificate();
		const verifyArgs = [
			"verify",
			verified.token,
			"--issuer-jwks",
			verified.jwks,
			"--now",
			"9000",
		];
		const verifyJson = jsonBody([...verifyArgs, "--json"]);
		const verifyText = run(verifyArgs);
		assertTextFailure(verifyText, verifyJson.body);
	});

	it("quickstart text failure uses the same error and next lines", () => {
		const source = readFileSync(new URL("src/native/cli.ts", root), "utf8");
		const start = source.indexOf("function writeQuickstart");
		const end = source.indexOf("function writeIssue");
		const body = source.slice(start, end);
		assert.ok(start >= 0 && end > start);
		assert.match(body, /textFailure\(error, NEXT\.quickstart\)/);
		assert.equal(body.includes("nextLine("), false);
	});
});

describe("crate keywords", () => {
	it("keeps each Cargo.toml inside the crates.io keyword limit", () => {
		for (const file of [
			"crates/mergeseal/Cargo.toml",
			"crates/mergeseal-wasm/Cargo.toml",
		]) {
			const words = crateKeywords(new URL(file, root));
			assert.ok(words.length > 0, file);
			assert.ok(words.length <= 5, `${file} has ${words.length} keywords`);
			for (const word of words) {
				assert.ok(word.length <= 20, word);
				assert.match(word, /^[A-Za-z0-9_-]+$/u);
			}
		}
	});
});

function assertTextFailure(text: Run, body: Record<string, unknown>): void {
	assert.equal(text.status, 1, text.stderr);
	assert.equal(typeof body.error, "string");
	assert.equal(typeof body.next, "string");
	assert.equal(text.stderr, `mergeseal: ${body.error}\nnext: ${body.next}\n`);
}

function sealedToken(): { token: string; publicKey: string } {
	const keys = jsonBody(["keygen", "--json"]);
	assert.equal(keys.status, 0, keys.stderr);
	const issued = jsonBody([
		"native",
		"issue",
		"--json",
		"--subject-hex",
		"11".repeat(32),
		"--issued-at",
		"1000",
		"--fresh-until",
		"2000",
		"--expires-at",
		"9000",
		"--key",
		String(keys.body.privateKey),
	]);
	assert.equal(issued.status, 0, issued.stderr);
	return {
		token: String(issued.body.token),
		publicKey: String(keys.body.publicKey),
	};
}

function expiredCertificate(): { token: string; jwks: string } {
	const dir = mkdtempSync(join(tmpdir(), "mergeseal-verify-"));
	const suite = join(dir, "suite.json");
	writeFileSync(
		suite,
		JSON.stringify({
			id: "held",
			cases: [{ id: "one", input: "a", expected: "yes" }],
		}),
	);
	const issuer = jsonBody(["keygen", "--json"]);
	const agent = jsonBody(["keygen", "--json"]);
	assert.equal(issuer.status, 0, issuer.stderr);
	assert.equal(agent.status, 0, agent.stderr);
	const jwks = join(dir, "jwks.json");
	writeFileSync(
		jwks,
		JSON.stringify({
			issuer: "issuer",
			keys: [
				{
					kty: "OKP",
					crv: "Ed25519",
					kid: "ed-1",
					use: "sig",
					x: issuer.body.publicKey,
				},
			],
		}),
	);
	const issued = jsonBody([
		"issue",
		"--json",
		"--issuer-id",
		"issuer",
		"--issuer-key-id",
		"ed-1",
		"--issuer-key",
		String(issuer.body.privateKey),
		"--agent-public-key",
		String(agent.body.publicKey),
		"--tier",
		"1",
		"--usd-cap",
		"1",
		"--notional-cap",
		"1",
		"--issued-at",
		"1000",
		"--fresh-until",
		"2000",
		"--expires-at",
		"3000",
		"--suite",
		suite,
		"--config-hex",
		"01",
		"--owner-secret-hex",
		"09",
	]);
	assert.equal(issued.status, 0, issued.stderr);
	return { token: String(issued.body.token), jwks };
}

function crateKeywords(file: URL): string[] {
	const text = readFileSync(file, "utf8");
	const match = text.match(/^keywords\s*=\s*(\[[\s\S]*?\])/m);
	assert.ok(match, file.pathname);
	const block = match[1] ?? "";
	return [...block.matchAll(/"([^"]*)"/g)].map((found) => found[1] ?? "");
}

function gitRepo(): string {
	const repo = mkdtempSync(join(tmpdir(), "mergeseal-gate-"));
	git(repo, ["init"]);
	git(repo, ["config", "user.email", "mergeseal@mergeseal.dev"]);
	git(repo, ["config", "user.name", "MergeSeal"]);
	git(repo, ["config", "commit.gpgsign", "false"]);
	writeFileSync(join(repo, "README"), "base\n");
	git(repo, ["add", "README"]);
	git(repo, ["commit", "-m", "base"]);
	return repo;
}

function git(repo: string, args: readonly string[]): void {
	const result = spawnSync("git", args, { cwd: repo, encoding: "utf8" });
	assert.equal(result.status, 0, `${args.join(" ")}\n${result.stderr}`);
}

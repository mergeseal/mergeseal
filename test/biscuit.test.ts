import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import {
	runHook,
	signPolicy,
	stampCommitMessage,
	toBiscuitFacts,
	type VerifiedFacts,
} from "mergeseal/coding";
import { formatIssuerJwks, generateKeyPair } from "mergeseal/v1.1";

import { installNodeCrypto } from "../dist/coding/fast-ed25519.js";
import { installFastCrypto } from "../dist/v1_1/ed25519.js";

const NOW = 1_700_000_000_000n;
const WINDOW = 60_000n;

installNodeCrypto();
after(() => {
	installFastCrypto(undefined);
});

describe("biscuit facts", () => {
	it("emits escaped facts only for a verified result", () => {
		const facts = toBiscuitFacts({
			verified: true,
			testsPassed: true,
			secretsClean: false,
			humanCosigned: true,
			issuerId: "org",
			keyId: "ed-1",
		});
		assert.equal(
			facts,
			[
				"mergeseal_verified(true);",
				"mergeseal_tests_passed(true);",
				"mergeseal_secrets_clean(false);",
				"mergeseal_human_cosigned(true);",
				'mergeseal_issuer("org", "ed-1");',
			].join("\n"),
		);
		const escaped = toBiscuitFacts({
			verified: true,
			testsPassed: false,
			secretsClean: true,
			humanCosigned: false,
			issuerId: 'a"b\\c',
			keyId: "line\nnext",
		});
		assert.match(escaped, /mergeseal_issuer\("a\\"b\\\\c", "line\\nnext"\);/);
		assert.match(escaped, /mergeseal_tests_passed\(false\);/);
		assert.throws(() =>
			toBiscuitFacts({
				verified: false,
				testsPassed: true,
				secretsClean: true,
				humanCosigned: true,
				issuerId: "org",
				keyId: "ed-1",
			} as unknown as VerifiedFacts),
		);
		assert.throws(() =>
			toBiscuitFacts({
				verified: true,
				testsPassed: true,
				secretsClean: true,
				humanCosigned: true,
				issuerId: "org",
				keyId: "bad\u0001",
			}),
		);
	});

	it("adds biscuitFacts to a passing gate and omits them on failure", () => {
		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const issuers = [
			{
				issuerId: "local",
				keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
			},
		];
		const policy = signPolicy({
			policyId: "repo",
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			allowedPaths: ["src/**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "true",
			freshWindowMs: WINDOW,
			humanKeys: [],
		});
		stage(repo, "src/a.txt", "hello\n");
		const hooked = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(hooked.ok, true, hooked.reason);
		commitStaged(repo, "add source");
		const jwks = join(repo, "issuer.jwks.json");
		writeFileSync(
			jwks,
			`${JSON.stringify(
				formatIssuerJwks({
					issuerId: "local",
					keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
				}),
			)}\n`,
		);
		const cli = new URL("../dist/cli.js", import.meta.url);
		const passed = spawnSync(
			process.execPath,
			[
				cli.pathname,
				"gate",
				"--repo",
				repo,
				"--issuer-jwks",
				jwks,
				"--now",
				NOW.toString(),
				"--biscuit-facts",
				"--json",
			],
			{ encoding: "utf8" },
		);
		assert.equal(passed.status, 0, passed.stderr);
		const body = JSON.parse(passed.stdout) as {
			ok: boolean;
			biscuitFacts?: string;
			error?: string;
		};
		assert.equal(body.ok, true);
		assert.equal(body.error, undefined);
		assert.equal(
			body.biscuitFacts,
			toBiscuitFacts({
				verified: true,
				testsPassed: true,
				secretsClean: true,
				humanCosigned: true,
				issuerId: "local",
				keyId: "ed-1",
			}),
		);
		assert.equal(
			Object.keys(JSON.parse(passed.stdout)).includes("exit"),
			false,
		);
		const text = spawnSync(
			process.execPath,
			[
				cli.pathname,
				"gate",
				"--repo",
				repo,
				"--issuer-jwks",
				jwks,
				"--now",
				NOW.toString(),
				"--biscuit-facts",
			],
			{ encoding: "utf8" },
		);
		assert.equal(text.status, 0, text.stderr);
		assert.match(text.stdout, /mergeseal_verified\(true\);/);
		assert.equal(text.stdout.includes("{"), false);

		const failed = spawnSync(
			process.execPath,
			[
				cli.pathname,
				"gate",
				"--repo",
				repo,
				"--issuer-jwks",
				jwks,
				"--now",
				(NOW + WINDOW).toString(),
				"--biscuit-facts",
				"--json",
			],
			{ encoding: "utf8" },
		);
		assert.equal(failed.status, 1, failed.stdout);
		const denial = JSON.parse(failed.stdout) as {
			ok: boolean;
			error: string;
			exit: number;
			next: string;
			biscuitFacts?: string;
		};
		assert.equal(denial.ok, false);
		assert.equal(denial.exit, 1);
		assert.equal(typeof denial.error, "string");
		assert.equal(typeof denial.next, "string");
		assert.equal(denial.biscuitFacts, undefined);
	});

	it("keeps biscuitFacts on an all-pass range", () => {
		const repo = initRepo();
		const base = gitOutput(repo, ["rev-parse", "HEAD"]);
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const issuers = [
			{
				issuerId: "local",
				keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
			},
		];
		const policy = signPolicy({
			policyId: "repo",
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			allowedPaths: ["src/**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "true",
			freshWindowMs: WINDOW,
			humanKeys: [],
		});
		stage(repo, "src/a.txt", "hello\n");
		const hooked = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(hooked.ok, true, hooked.reason);
		commitStaged(repo, "add source");
		const jwks = join(repo, "issuer.jwks.json");
		writeFileSync(
			jwks,
			`${JSON.stringify(
				formatIssuerJwks({
					issuerId: "local",
					keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
				}),
			)}\n`,
		);
		const expected = toBiscuitFacts({
			verified: true,
			testsPassed: true,
			secretsClean: true,
			humanCosigned: true,
			issuerId: "local",
			keyId: "ed-1",
		});
		const cli = new URL("../dist/cli.js", import.meta.url);
		const args = [
			cli.pathname,
			"gate",
			"--repo",
			repo,
			"--base",
			base,
			"--issuer-jwks",
			jwks,
			"--now",
			NOW.toString(),
			"--biscuit-facts",
		];
		const json = spawnSync(process.execPath, [...args, "--json"], {
			encoding: "utf8",
		});
		assert.equal(json.status, 0, json.stderr || json.stdout);
		const body = JSON.parse(json.stdout) as {
			ok: boolean;
			biscuitFacts?: string;
		};
		assert.equal(body.ok, true);
		assert.equal(body.biscuitFacts, expected);
		const text = spawnSync(process.execPath, args, { encoding: "utf8" });
		assert.equal(text.status, 0, text.stderr);
		assert.equal(text.stdout.includes(expected), true);
		assert.equal(text.stdout.includes("{"), false);
	});
});

function git(repo: string, args: string[]): void {
	gitOutput(repo, args);
}

function gitOutput(repo: string, args: string[]): string {
	const result = spawnSync("git", args, { cwd: repo, encoding: "utf8" });
	assert.equal(result.status, 0, result.stderr);
	return result.stdout.trim();
}

function initRepo(): string {
	const repo = mkdtempSync(join(tmpdir(), "biscuit-"));
	git(repo, ["init"]);
	git(repo, ["config", "user.email", "gate@example.com"]);
	git(repo, ["config", "user.name", "Gate"]);
	git(repo, ["config", "commit.gpgsign", "false"]);
	writeFileSync(join(repo, "README"), "base\n");
	git(repo, ["add", "README"]);
	git(repo, ["commit", "-m", "base"]);
	return repo;
}

function stage(repo: string, path: string, text: string): void {
	const file = join(repo, path);
	mkdirSync(join(file, ".."), { recursive: true });
	writeFileSync(file, text);
	git(repo, ["add", path]);
}

function commitStaged(repo: string, message: string): void {
	const file = join(repo, "COMMIT_MSG");
	writeFileSync(file, `${message}\n`);
	stampCommitMessage(repo, file);
	git(repo, ["commit", "-F", file]);
}

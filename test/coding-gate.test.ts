import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	realpathSync,
	symlinkSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
	CHECKS,
	commandSigner,
	DRAFTED_LABEL,
	dependencyBit,
	encodeLabelName,
	explainVerdict,
	formatLabelEdits,
	globMatch,
	guardCommit,
	HOLD_LABEL,
	holdDecision,
	installHooks,
	labelAttachBody,
	labelCreateBody,
	labelUpdateBody,
	openPolicy,
	parseBundle,
	parseTrustRoot,
	patchFingerprint,
	readPendingToken,
	rebindCertificate,
	reviewHoldAction,
	reviewQueuePlan,
	runGate,
	runHook,
	SEALED_COLOR,
	SEALED_LABEL,
	SUITE_LINT,
	SUITE_REPO_TEST,
	SUITE_TEST,
	SUITE_TYPECHECK,
	sealBundle,
	secretBit,
	signPolicy,
	stampCommitMessage,
	TESTS_TOUCHED_COLOR,
	TESTS_TOUCHED_LABEL,
	testFilesBit,
	UNSEALED_COLOR,
	UNSEALED_LABEL,
	withoutCosign,
} from "mergeseal/coding";
import {
	encodeChainToken,
	formatIssuerJwks,
	generateKeyPair,
	parseToken,
	proveBoundary,
	signRevocationSnapshot,
	toHex,
	verifyCertificate,
} from "mergeseal/v1.1";

import { installNodeCrypto } from "../dist/coding/fast-ed25519.js";
import { readCommit, readStaged, scopeWork } from "../dist/coding/git.js";
import { installFastCrypto } from "../dist/v1_1/ed25519.js";

const NOW = 1_700_000_000_000n;
const WINDOW = 60_000n;

installNodeCrypto();
after(() => {
	installFastCrypto(undefined);
});

function git(repo: string, args: string[]): string {
	const result = spawnSync("git", args, {
		cwd: repo,
		encoding: "utf8",
	});
	assert.equal(result.status, 0, result.stderr);
	return result.stdout;
}

function initRepo(): string {
	const repo = mkdtempSync(join(tmpdir(), "coding-gate-"));
	git(repo, ["init"]);
	git(repo, ["config", "user.email", "gate@example.com"]);
	git(repo, ["config", "user.name", "Gate"]);
	git(repo, ["config", "commit.gpgsign", "false"]);
	writeFileSync(join(repo, "README"), "base\n");
	git(repo, ["add", "README"]);
	git(repo, ["commit", "-m", "base"]);
	return repo;
}

function wideRootRepo(): string {
	const repo = mkdtempSync(join(tmpdir(), "coding-gate-root-"));
	git(repo, ["init"]);
	git(repo, ["config", "user.email", "gate@example.com"]);
	git(repo, ["config", "user.name", "Gate"]);
	git(repo, ["config", "commit.gpgsign", "false"]);
	const line = Buffer.alloc(128, 0x61);
	line[127] = 0x0a;
	const pieces: Buffer[] = [];
	for (let index = 0; index < 20_000; index += 1) {
		pieces.push(line);
	}
	writeFileSync(join(repo, "wide.txt"), Buffer.concat(pieces));
	git(repo, ["add", "wide.txt"]);
	git(repo, ["commit", "-m", "root"]);
	return repo;
}

function stage(repo: string, path: string, text: string): void {
	const file = join(repo, path);
	const directory = join(file, "..");
	spawnSync("mkdir", ["-p", directory], { cwd: repo });
	writeFileSync(file, text);
	git(repo, ["add", path]);
}

function evidence(command: string, suite = SUITE_TEST) {
	return {
		test: command,
		lint: "",
		typecheck: "",
		repoTest: "",
		suite,
	};
}

function commitStaged(repo: string, message: string): void {
	const file = join(repo, "COMMIT_MSG");
	writeFileSync(file, `${message}\n`);
	stampCommitMessage(repo, file);
	git(repo, ["commit", "-F", file]);
}

describe("coding gate", () => {
	it("matches path globs", () => {
		assert.equal(globMatch("src/**", "src/a.ts"), true);
		assert.equal(globMatch("src/**", "src/b/c.ts"), true);
		assert.equal(globMatch("src/**", "README"), false);
		assert.equal(globMatch("*.md", "README.md"), true);
		assert.equal(globMatch("*.md", "doc/README.md"), false);
		assert.equal(globMatch("**/*.md", "doc/README.md"), true);
	});

	it("passes a clean tested diff and blocks the failure cases", () => {
		const repo = initRepo();
		const base = git(repo, ["rev-parse", "HEAD"]).trim();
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
		const opened = openPolicy(policy.token, issuers);
		assert.ok(opened);
		assert.deepEqual(opened?.policy.testPaths, []);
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
		assert.equal(typeof hooked.token, "string");
		const token = hooked.token ?? "";
		installFastCrypto(undefined);
		const parsed = parseBundle(token);
		assert.ok(parsed);
		const strict = verifyCertificate(parsed.certificate, {
			issuers,
			nowMs: NOW,
			claims: parsed.claims,
		});
		assert.equal(strict.state, "fresh");
		installNodeCrypto();
		commitStaged(repo, "add source");
		const pass = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(pass.ok, true, pass.reason);

		const stale = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW + WINDOW,
		});
		assert.equal(stale.ok, false);
		assert.equal(stale.reason, "stale");
		const audited = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW + WINDOW,
			asOf: "issuance",
		});
		assert.equal(audited.ok, true, audited.reason);

		const missing = runGate({ repo, issuers, rev: base, nowMs: NOW });
		assert.equal(missing.reason, "missing");

		const flipped = token[20] === "A" ? "B" : "A";
		const tampered = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: `${token.slice(0, 20)}${flipped}${token.slice(21)}`,
		});
		assert.equal(tampered.ok, false);
		assert.equal(tampered.reason, "tampered");

		stage(repo, "notes.txt", "nope\n");
		const outside = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(outside.reason, "out_of_scope");
		const sealed = sealBundle({
			policy,
			work: readStaged(repo),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			checks: evidence("true"),
		});
		commitStaged(repo, "notes");
		const scope = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: sealed,
		});
		assert.equal(scope.reason, "out_of_scope");

		const edited = join(repo, "src/a.txt");
		writeFileSync(edited, "hello\nchanged\n");
		git(repo, ["add", "src/a.txt"]);
		git(repo, ["commit", "-m", "edit after the test"]);
		const drifted = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token,
		});
		assert.equal(drifted.reason, "record_mismatch");
	});

	it("requires a human co-signature on protected paths", () => {
		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const human = generateKeyPair();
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
			allowedPaths: ["**"],
			protectedPaths: ["secrets/**"],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "true",
			freshWindowMs: WINDOW,
			humanKeys: [human.publicKeyBytes],
		});
		stage(repo, "secrets/key.txt", "secret\n");
		const blocked = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(blocked.reason, "human_required");
		const allowed = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			humanPrivateKey: human.privateKey,
			humanId: "reviewer",
			nowMs: NOW,
		});
		assert.equal(allowed.ok, true, allowed.reason);
		commitStaged(repo, "secret");
		const pass = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(pass.ok, true, pass.reason);
		const stripped = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: withoutCosign(allowed.token ?? ""),
		});
		assert.equal(stripped.reason, "human_required");
	});

	it("rejects a certificate whose cert id was revoked", () => {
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
		const bundle = parseBundle(hooked.token ?? "");
		assert.ok(bundle);
		const parsed = parseToken(bundle.certificate);
		assert.ok(parsed);
		const ids = parsed.certs.map((cert) => cert.certId);
		const snapshot = signRevocationSnapshot({
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			epochMs: 50,
			revokedIds: ids,
		});
		const revokedToken = encodeChainToken(parsed.certs, {
			snapshot,
			proofs: ids.map((id) => proveBoundary(ids, id)),
		});
		commitStaged(repo, "source");
		const revoked = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: rebindCertificate(hooked.token ?? "", revokedToken),
		});
		assert.equal(revoked.reason, "revoked");
	});

	it("refuses to mint when the index changes after the test", () => {
		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const issuers = [
			{
				issuerId: "local",
				keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
			},
		];
		const script = `require('fs').appendFileSync(${JSON.stringify(join(repo, "src/a.txt"))}, 'x\\n'); require('child_process').execFileSync('git', ['-C', ${JSON.stringify(repo)}, 'add', 'src/a.txt'])`;
		const command = `node -e ${JSON.stringify(script)}`;
		const policy = signPolicy({
			policyId: "repo",
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			allowedPaths: ["src/**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: command,
			freshWindowMs: WINDOW,
			humanKeys: [],
		});
		stage(repo, "src/a.txt", "hello\n");
		const changed = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(changed.reason, "record_mismatch");
	});

	it("does not treat unstaged worktree edits as the tested tree", () => {
		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const issuers = [
			{
				issuerId: "local",
				keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
			},
		];
		const command = `node -e "if (!require('fs').readFileSync('src/a.txt','utf8').includes('good')) process.exit(1)"`;
		const policy = signPolicy({
			policyId: "repo",
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			allowedPaths: ["src/**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: command,
			freshWindowMs: WINDOW,
			humanKeys: [],
		});
		stage(repo, "src/a.txt", "bad\n");
		writeFileSync(join(repo, "src/a.txt"), "good\n");
		const result = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(result.ok, false);
		assert.equal(result.reason, "tests_failed");
	});

	it("installs the pre-commit and commit-msg hooks", () => {
		const repo = initRepo();
		installHooks(repo);
		const pre = readFileSync(join(repo, ".git", "hooks", "pre-commit"), "utf8");
		const msg = readFileSync(join(repo, ".git", "hooks", "commit-msg"), "utf8");
		const prepare = readFileSync(
			join(repo, ".git", "hooks", "prepare-commit-msg"),
			"utf8",
		);
		assert.match(pre, /hook run/);
		assert.match(msg, /hook stamp/);
		assert.match(prepare, /hook guard/);
	});

	it("warn-only reports a missing certificate and exits 0", () => {
		const repo = initRepo();
		const cli = new URL("../dist/cli.js", import.meta.url);
		const result = spawnSync(
			process.execPath,
			[
				cli.pathname,
				"gate",
				"--repo",
				repo,
				"--warn-only",
				"--json",
				"--now",
				"10",
			],
			{ encoding: "utf8" },
		);
		assert.equal(result.status, 0, result.stderr);
		const body = JSON.parse(result.stdout) as {
			ok: boolean;
			reason: string;
			checks: { signature: string };
		};
		assert.equal(body.ok, false);
		assert.equal(body.reason, "missing");
		assert.equal(body.checks.signature, "fail");
		assert.equal("score" in body, false);
	});

	it("warn-only accepts a root commit larger than the 1 MiB git buffer", () => {
		const repo = wideRootRepo();
		const view = readCommit(repo, "HEAD");
		assert.ok(view.diff.length > 1024 * 1024);
		assert.equal(view.files.includes("wide.txt"), true);
		const cli = new URL("../dist/cli.js", import.meta.url);
		const warned = spawnSync(
			process.execPath,
			[
				cli.pathname,
				"gate",
				"--repo",
				repo,
				"--rev",
				"HEAD",
				"--warn-only",
				"--json",
				"--now",
				"10",
			],
			{ encoding: "utf8" },
		);
		assert.equal(warned.status, 0, warned.stderr);
		const warning = JSON.parse(warned.stdout) as {
			ok: boolean;
			reason: string;
			warnOnly: boolean;
		};
		assert.equal(warning.ok, false);
		assert.equal(warning.reason, "missing");
		assert.equal(warning.warnOnly, true);
		const enforced = spawnSync(
			process.execPath,
			[
				cli.pathname,
				"gate",
				"--repo",
				repo,
				"--rev",
				"HEAD",
				"--json",
				"--now",
				"10",
			],
			{ encoding: "utf8" },
		);
		assert.equal(enforced.status, 1, enforced.stderr);
		const failure = JSON.parse(enforced.stdout) as {
			ok: boolean;
			reason: string;
			warnOnly?: boolean;
		};
		assert.equal(failure.ok, false);
		assert.equal(failure.reason, "missing");
		assert.equal(failure.warnOnly, undefined);
		assert.equal(enforced.stderr.includes("git "), false);
	});

	it("blocks a test-count drop unless a human co-signs", () => {
		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const human = generateKeyPair();
		const issuers = [
			{
				issuerId: "local",
				keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
			},
		];
		const firstPolicy = signPolicy({
			policyId: "repo",
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			allowedPaths: ["**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "echo 4",
			freshWindowMs: WINDOW,
			humanKeys: [human.publicKeyBytes],
		});
		stage(repo, "src/a.txt", "hello\n");
		const first = runHook({
			repo,
			policyToken: firstPolicy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(first.ok, true, first.reason);
		const firstBundle = parseBundle(first.token ?? "");
		assert.equal(firstBundle?.record.testCount, 4);
		assert.equal(firstBundle?.record.deps, 0);
		assert.equal(
			firstBundle?.claims.find((claim) => claim.predicate === "coding.tests")
				?.value,
			4n,
		);
		commitStaged(repo, "four tests");
		const passed = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(passed.ok, true, passed.reason);
		assert.deepEqual(passed.checks, {
			signature: "pass",
			freshness: "pass",
			diff: "pass",
			blast: "pass",
			tests: "pass",
			deps: "pass",
			testfiles: "pass",
			trust: "pass",
			human: "pass",
			revocation: "pass",
			suite: "pass",
			secrets: "pass",
		});
		assert.equal("score" in passed, false);
		const stale = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW + WINDOW,
		});
		assert.equal(stale.reason, "stale");
		assert.equal(stale.checks.freshness, "fail");
		assert.equal(stale.checks.signature, "pass");
		assert.equal(stale.checks.revocation, "pass");
		assert.equal(stale.checks.tests, "pass");

		const lowPolicy = signPolicy({
			policyId: "repo",
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			allowedPaths: ["**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "echo 1",
			freshWindowMs: WINDOW,
			humanKeys: [human.publicKeyBytes],
		});
		stage(repo, "src/b.txt", "next\n");
		const refused = runHook({
			repo,
			policyToken: lowPolicy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(refused.reason, "test_count");
		const work = readStaged(repo);
		const raw = sealBundle({
			policy: lowPolicy,
			work,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 1,
			checks: evidence("echo 1"),
		});
		const cosigned = sealBundle({
			policy: lowPolicy,
			work,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 1,
			humanPrivateKey: human.privateKey,
			humanId: "reviewer",
			checks: evidence("echo 1"),
		});
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(message, `drop\n\nAgent-Certificate: ${raw}\n`);
		git(repo, ["commit", "-F", message]);
		const blocked = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(blocked.ok, false);
		assert.equal(blocked.reason, "test_count");
		assert.equal(blocked.checks.tests, "fail");
		assert.equal(blocked.checks.human, "fail");
		assert.equal(blocked.checks.signature, "pass");
		const waived = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: cosigned,
		});
		assert.equal(waived.ok, true, waived.reason);
		assert.equal(waived.checks.tests, "pass");
		assert.equal(waived.checks.human, "pass");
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
		const warned = spawnSync(
			process.execPath,
			[
				cli.pathname,
				"gate",
				"--repo",
				repo,
				"--issuer-jwks",
				jwks,
				"--warn-only",
				"--json",
				"--now",
				NOW.toString(),
			],
			{ encoding: "utf8" },
		);
		assert.equal(warned.status, 0, warned.stderr);
		const body = JSON.parse(warned.stdout) as {
			ok: boolean;
			badge: string;
			reason: string;
			summary: string;
			checks: { tests: string; signature: string };
		};
		assert.equal(body.ok, false);
		assert.equal(body.badge, "fail");
		assert.equal(body.reason, "test_count");
		assert.equal(body.checks.tests, "fail");
		assert.equal(body.checks.signature, "pass");
		assert.match(body.summary, /below the baseline/);
		assert.equal(body.summary.includes("diff --git"), false);
		assert.equal("score" in body, false);
	});

	it("flags lockfiles and manifests unless a human co-signs", () => {
		assert.equal(dependencyBit(["src/app.ts", "README"]), 0);
		assert.equal(dependencyBit(["apps/web/package-lock.json"]), 1);
		assert.equal(dependencyBit(["pnpm-lock.yaml"]), 1);
		assert.equal(dependencyBit(["yarn.lock"]), 1);
		assert.equal(dependencyBit(["crates/foo/Cargo.lock"]), 1);
		assert.equal(dependencyBit(["crates/foo/Cargo.toml"]), 1);
		assert.equal(dependencyBit(["package.json"]), 1);
		assert.equal(dependencyBit(["requirements.txt"]), 1);
		assert.equal(dependencyBit(["services/pyproject.toml"]), 1);
		assert.equal(dependencyBit(["go.sum"]), 1);
		assert.equal(dependencyBit(["go.mod"]), 1);
		assert.equal(dependencyBit(["notes/package.json.bak"]), 0);

		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const human = generateKeyPair();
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
			allowedPaths: ["**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "echo 3",
			freshWindowMs: WINDOW,
			humanKeys: [human.publicKeyBytes],
		});
		stage(repo, "package-lock.json", "{}\n");
		const refused = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(refused.reason, "deps");
		const work = readStaged(repo);
		const raw = sealBundle({
			policy,
			work,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 3,
			checks: evidence("echo 3"),
		});
		const bundle = parseBundle(raw);
		assert.equal(bundle?.record.deps, 1);
		assert.equal(
			bundle?.claims.find((claim) => claim.predicate === "coding.deps")?.value,
			1n,
		);
		const cosigned = sealBundle({
			policy,
			work,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 3,
			humanPrivateKey: human.privateKey,
			humanId: "reviewer",
			checks: evidence("echo 3"),
		});
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(message, `deps\n\nAgent-Certificate: ${raw}\n`);
		git(repo, ["commit", "-F", message]);
		const blocked = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(blocked.reason, "deps");
		assert.equal(blocked.checks.deps, "fail");
		assert.equal(blocked.checks.human, "fail");
		assert.equal(blocked.checks.diff, "pass");
		const waived = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: cosigned,
		});
		assert.equal(waived.ok, true, waived.reason);
		assert.equal(waived.checks.deps, "pass");
		assert.equal(waived.checks.human, "pass");
	});

	it("keeps the pull-request check to one job and posts no source", () => {
		const workflow = readFileSync(
			new URL("../.github/workflows/pr-certificate.yml", import.meta.url),
			"utf8",
		);
		const jobs = workflow.split(/^jobs:\n/m)[1] ?? "";
		const names = [...jobs.matchAll(/^ {2}([a-z0-9-]+):/gm)].map(
			(match) => match[1],
		);
		assert.deepEqual(names, ["certificate"]);
		assert.match(workflow, /--warn-only/);
		assert.equal(workflow.includes("upload-artifact"), false);
		assert.equal(workflow.includes("actions/upload"), false);
		const gate = readFileSync(
			new URL("../src/coding/gate.ts", import.meta.url),
			"utf8",
		);
		assert.equal(gate.includes("readPublicLookup"), false);
		assert.equal(gate.includes("openStatusRegistry"), false);
	});

	it("keeps action inputs out of the shell script", () => {
		const action = readFileSync(
			new URL("../.github/actions/coding-gate/action.yml", import.meta.url),
			"utf8",
		);
		const workflow = readFileSync(
			new URL("../.github/workflows/pr-certificate.yml", import.meta.url),
			"utf8",
		);
		const actionRuns = runScripts(action);
		const workflowRuns = runScripts(workflow);
		assert.ok(actionRuns.length > 0);
		assert.ok(workflowRuns.length > 0);
		const inputMarker = ["$", "{{ inputs."].join("");
		for (const script of [...actionRuns, ...workflowRuns]) {
			assert.equal(script.includes(inputMarker), false);
		}
		const script = actionRuns[0] ?? "";
		for (const name of [
			"GATE_REV",
			"GATE_BASE",
			"GATE_NOW",
			"GATE_JWKS",
			"GATE_WARN_ONLY",
			"GATE_HOLD",
			"GATE_LABEL",
			"GATE_KEYLESS",
		]) {
			assert.match(script, new RegExp(`"\\$${name}"`));
		}
		assert.equal(
			action.includes(["GATE_REV: $", "{{ inputs.rev }}"].join("")),
			true,
		);
		assert.equal(
			action.includes(["GATE_HOLD: $", "{{ inputs.hold }}"].join("")),
			true,
		);
		assert.equal(
			action.includes(["GATE_LABEL: $", "{{ inputs.label }}"].join("")),
			true,
		);
		assert.equal(
			action.includes(["GATE_KEYLESS: $", "{{ inputs.keyless }}"].join("")),
			true,
		);
		const dir = mkdtempSync(join(tmpdir(), "gate-action-"));
		const bin = join(dir, "bin");
		mkdirSync(bin);
		localCli(dir);
		writeFileSync(
			join(bin, "node"),
			'#!/bin/sh\nif [ "$1" = "dist/cli.js" ] && [ "$2" = "gate" ]; then\n  printf \'%s\\0\' "$@" > "$GATE_ARGV"\n  printf \'%s\\n\' \'{}\'\nfi\nexit 0\n',
			{ mode: 0o755 },
		);
		const argvFile = join(dir, "argv");
		const injected = "HEAD; touch injected";
		const result = spawnSync("bash", ["-c", script], {
			cwd: dir,
			encoding: "utf8",
			env: {
				...process.env,
				PATH: `${bin}:${process.env.PATH ?? ""}`,
				GITHUB_ACTION_PATH: actionDir,
				GATE_ARGV: argvFile,
				RUNNER_TEMP: dir,
				GATE_REV: injected,
				GATE_BASE: "$(touch injected-base)",
				GATE_NOW: "1; touch injected-now",
				GATE_JWKS: "missing; touch injected-jwks",
				GATE_WARN_ONLY: "true; touch injected-warn",
				GATE_HOLD: "true; touch injected-hold",
				GATE_LABEL: "true; touch injected-label",
				GATE_KEYLESS: "true; touch injected-keyless",
			},
		});
		assert.equal(result.status, 0, result.stderr);
		const argv = readFileSync(argvFile, "utf8").split("\0").filter(Boolean);
		assert.deepEqual(argv, [
			"dist/cli.js",
			"gate",
			"--rev",
			injected,
			"--json",
			"--base",
			"$(touch injected-base)",
			"--now",
			"1; touch injected-now",
		]);
		for (const name of [
			"injected",
			"injected-base",
			"injected-now",
			"injected-jwks",
			"injected-warn",
			"injected-hold",
			"injected-label",
			"injected-keyless",
		]) {
			assert.equal(spawnSync("test", ["!", "-e", join(dir, name)]).status, 0);
		}
	});

	it("lets warn-only exit 0 and keeps an enforcing gate failure", () => {
		const action = readFileSync(
			new URL("../.github/actions/coding-gate/action.yml", import.meta.url),
			"utf8",
		);
		const script = runScripts(action)[0] ?? "";
		const dir = mkdtempSync(join(tmpdir(), "gate-action-exit-"));
		const bin = join(dir, "bin");
		mkdirSync(bin);
		localCli(dir);
		writeFileSync(
			join(bin, "node"),
			[
				"#!/bin/sh",
				'if [ "$1" = "dist/cli.js" ] && [ "$2" = "gate" ]; then',
				'  printf \'%s\\n\' \'{"ok":false,"summary":"missing certificate","reason":"missing"}\'',
				'  for arg in "$@"; do',
				'    if [ "$arg" = "--warn-only" ]; then',
				"      exit 0",
				"    fi",
				"  done",
				"  exit 1",
				"fi",
				'exec "$REAL_NODE" "$@"',
				"",
			].join("\n"),
			{ mode: 0o755 },
		);
		const env = {
			...process.env,
			PATH: `${bin}:${process.env.PATH ?? ""}`,
			GITHUB_ACTION_PATH: actionDir,
			REAL_NODE: process.execPath,
			RUNNER_TEMP: dir,
			GATE_REV: "HEAD",
			GATE_BASE: "",
			GATE_NOW: "",
			GATE_JWKS: join(dir, "missing-jwks"),
			GATE_HOLD: "false",
			GATE_LABEL: "",
			GATE_KEYLESS: "false",
		};
		const warned = spawnSync("bash", ["-c", script], {
			cwd: dir,
			encoding: "utf8",
			env: { ...env, GATE_WARN_ONLY: "true" },
		});
		assert.equal(warned.status, 0, warned.stderr);
		assert.match(warned.stdout, /missing certificate/);
		const enforced = spawnSync("bash", ["-c", script], {
			cwd: dir,
			encoding: "utf8",
			env: { ...env, GATE_WARN_ONLY: "false" },
		});
		assert.equal(enforced.status, 1, enforced.stdout);
		assert.match(enforced.stdout, /missing certificate/);
	});

	it("does not keyless-sign a warn-only gate whose JSON is not ok", () => {
		const action = readFileSync(
			new URL("../.github/actions/coding-gate/action.yml", import.meta.url),
			"utf8",
		);
		const script = runScripts(action)[0] ?? "";
		const dir = mkdtempSync(join(tmpdir(), "gate-action-warn-keyless-"));
		const bin = join(dir, "bin");
		mkdirSync(bin);
		localCli(dir);
		writeFileSync(
			join(bin, "node"),
			[
				"#!/bin/sh",
				'if [ "$1" = "dist/cli.js" ] && [ "$2" = "keyless" ]; then',
				'  printf keyless > "$RUNNER_TEMP/keyless-invoked"',
				"  exit 99",
				"fi",
				'if [ "$1" = "dist/cli.js" ] && [ "$2" = "gate" ]; then',
				'  printf \'%s\\n\' \'{"ok":false,"summary":"missing certificate","reason":"missing"}\'',
				"  exit 0",
				"fi",
				'exec "$REAL_NODE" "$@"',
				"",
			].join("\n"),
			{ mode: 0o755 },
		);
		const result = spawnSync("bash", ["-c", script], {
			cwd: dir,
			encoding: "utf8",
			env: {
				...process.env,
				PATH: `${bin}:${process.env.PATH ?? ""}`,
				GITHUB_ACTION_PATH: actionDir,
				REAL_NODE: process.execPath,
				RUNNER_TEMP: dir,
				GATE_REV: "HEAD",
				GATE_BASE: "",
				GATE_NOW: "",
				GATE_JWKS: join(dir, "missing-jwks"),
				GATE_WARN_ONLY: "true",
				GATE_HOLD: "false",
				GATE_LABEL: "",
				GATE_KEYLESS: "true",
			},
		});
		assert.equal(result.status, 0, result.stderr);
		assert.match(result.stderr, /keyless signing skipped/);
		assert.equal(
			spawnSync("test", ["!", "-e", join(dir, "keyless-invoked")]).status,
			0,
		);
	});

	it("resolves the action checkout CLI when the workspace has no dist/cli.js", () => {
		const action = readFileSync(
			new URL("../.github/actions/coding-gate/action.yml", import.meta.url),
			"utf8",
		);
		assert.equal(action.includes("node dist/cli.js"), false);
		const script = runScripts(action)[0] ?? "";
		const layout = actionLayout();
		const consumer = mkdtempSync(join(tmpdir(), "gate-consumer-"));
		writeFileSync(join(layout.root, "dist/cli.js"), "");
		const bin = join(consumer, "bin");
		mkdirSync(bin);
		const argvFile = join(consumer, "argv");
		writeFileSync(
			join(bin, "node"),
			[
				"#!/bin/sh",
				'if [ "$2" = "gate" ]; then',
				'  printf \'%s\\0\' "$@" > "$GATE_ARGV"',
				"  printf '%s\\n' '{}'",
				"  exit 0",
				"fi",
				'exec "$REAL_NODE" "$@"',
				"",
			].join("\n"),
			{ mode: 0o755 },
		);
		const ran = spawnSync("bash", ["-c", script], {
			cwd: consumer,
			encoding: "utf8",
			env: {
				...process.env,
				PATH: `${bin}:/usr/bin:/bin`,
				GITHUB_ACTION_PATH: layout.action,
				REAL_NODE: process.execPath,
				RUNNER_TEMP: consumer,
				GATE_ARGV: argvFile,
				...gateEnv(consumer),
			},
		});
		assert.equal(ran.status, 0, `${ran.stdout}\n${ran.stderr}`);
		const argv = readFileSync(argvFile, "utf8").split("\0").filter(Boolean);
		assert.match(argv[0] ?? "", /\/\.\.\/\.\.\/\.\.\/dist\/cli\.js$/u);
		assert.equal(
			realpathSync(argv[0] ?? ""),
			realpathSync(join(layout.root, "dist/cli.js")),
		);
		assert.equal(existsSync(join(consumer, "dist/cli.js")), false);
	});

	it("falls back to npx mergeseal@0.4.0 when no CLI file exists", () => {
		const script =
			runScripts(
				readFileSync(
					new URL("../.github/actions/coding-gate/action.yml", import.meta.url),
					"utf8",
				),
			)[0] ?? "";
		const layout = actionLayout();
		const consumer = mkdtempSync(join(tmpdir(), "gate-npx-"));
		const bin = join(consumer, "bin");
		mkdirSync(bin);
		const argvFile = join(consumer, "npx-argv");
		writeFileSync(
			join(bin, "npx"),
			[
				"#!/bin/sh",
				'printf \'%s\\0\' "$@" > "$GATE_ARGV"',
				'printf \'%s\\n\' \'{"ok":true,"summary":"clean"}\'',
				"exit 0",
				"",
			].join("\n"),
			{ mode: 0o755 },
		);
		writeFileSync(
			join(bin, "node"),
			["#!/bin/sh", 'exec "$REAL_NODE" "$@"', ""].join("\n"),
			{ mode: 0o755 },
		);
		const ran = spawnSync("bash", ["-c", script], {
			cwd: consumer,
			encoding: "utf8",
			env: {
				...process.env,
				PATH: `${bin}:/usr/bin:/bin`,
				GITHUB_ACTION_PATH: layout.action,
				REAL_NODE: process.execPath,
				RUNNER_TEMP: consumer,
				GATE_ARGV: argvFile,
				...gateEnv(consumer),
			},
		});
		assert.equal(ran.status, 0, `${ran.stdout}\n${ran.stderr}`);
		const argv = readFileSync(argvFile, "utf8").split("\0").filter(Boolean);
		assert.deepEqual(argv.slice(0, 3), ["--yes", "mergeseal@0.4.0", "gate"]);
		assert.equal(existsSync(join(consumer, "dist/cli.js")), false);
		assert.equal(existsSync(join(layout.root, "dist/cli.js")), false);
	});

	it("holds a pull request through the action checkout when dist/cli.js is absent", async () => {
		const built = await import(
			pathToFileURL(
				fileURLToPath(new URL("../dist/coding/hold.js", import.meta.url)),
			).href
		);
		const helper = await import(
			pathToFileURL(
				fileURLToPath(new URL("../integrations/lib/hold.mjs", import.meta.url)),
			).href
		);
		const plan = JSON.stringify({
			hold: true,
			label: "agent-cert:hold",
			requestReview: false,
			add: [
				{
					name: "sealed: tests ran, no test files modified",
					color: "#1F6F50",
					description: "Tests ran and no test files were modified",
				},
			],
			remove: ["unsealed"],
		});
		assert.equal(helper.holdDecision(plan), built.holdDecision(plan));
		assert.equal(
			helper.formatLabelEdits(plan, "unsealed\n"),
			built.formatLabelEdits(plan, "unsealed\n"),
		);
		assert.equal(
			helper.encodeLabelName("sealed: tests ran, no test files modified"),
			built.encodeLabelName("sealed: tests ran, no test files modified"),
		);
		assert.equal(
			helper.labelCreateBody("name", "#1F6F50", "detail"),
			built.labelCreateBody("name", "#1F6F50", "detail"),
		);
		assert.equal(
			helper.labelUpdateBody("#1F6F50", "detail"),
			built.labelUpdateBody("#1F6F50", "detail"),
		);
		assert.equal(helper.labelAttachBody("name"), built.labelAttachBody("name"));

		const script =
			runScripts(
				readFileSync(
					new URL("../.github/actions/coding-gate/action.yml", import.meta.url),
					"utf8",
				),
			)[0] ?? "";
		const layout = actionLayout();
		const consumer = mkdtempSync(join(tmpdir(), "gate-hold-"));
		const bin = join(consumer, "bin");
		mkdirSync(bin);
		const cliLog = join(consumer, "cli-log");
		const ghLog = join(consumer, "gh-log");
		writeFileSync(
			join(bin, "mergeseal"),
			[
				"#!/bin/sh",
				'printf \'%s\\0\' "$@" >> "$CLI_LOG"',
				'if [ "$1" = "hold" ]; then',
				'  printf \'%s\\n\' \'{"hold":true,"label":"agent-cert:hold","requestReview":false}\'',
				"  exit 0",
				"fi",
				'printf \'%s\\n\' \'{"ok":true,"summary":"clean"}\'',
				"exit 0",
				"",
			].join("\n"),
			{ mode: 0o755 },
		);
		writeFileSync(
			join(bin, "gh"),
			[
				"#!/bin/sh",
				'printf \'%s\\n\' "$*" >> "$GH_LOG"',
				'if [ "$1" = "pr" ] && [ "$2" = "view" ]; then',
				"  printf '%s\\n' false",
				"fi",
				"exit 0",
				"",
			].join("\n"),
			{ mode: 0o755 },
		);
		writeFileSync(
			join(bin, "node"),
			["#!/bin/sh", 'exec "$REAL_NODE" "$@"', ""].join("\n"),
			{ mode: 0o755 },
		);
		const ran = spawnSync("bash", ["-c", script], {
			cwd: consumer,
			encoding: "utf8",
			env: {
				...process.env,
				PATH: `${bin}:/usr/bin:/bin`,
				GITHUB_ACTION_PATH: layout.action,
				REAL_NODE: process.execPath,
				RUNNER_TEMP: consumer,
				CLI_LOG: cliLog,
				GH_LOG: ghLog,
				...gateEnv(consumer),
				GATE_HOLD: "true",
				GATE_PR_NUMBER: "17",
				GATE_REPOSITORY: "mergeseal/mergeseal",
			},
		});
		assert.equal(ran.status, 0, `${ran.stdout}\n${ran.stderr}`);
		const cli = readFileSync(cliLog, "utf8");
		assert.match(cli, /hold/);
		assert.match(readFileSync(ghLog, "utf8"), /pr edit 17/);
		assert.equal(existsSync(join(consumer, "dist/cli.js")), false);
		const holdModule = spawnSync(
			"bash",
			[
				"-c",
				'source "$GITHUB_ACTION_PATH/../../../integrations/lib/ci.sh"; mergeseal_hold_module',
			],
			{
				cwd: consumer,
				encoding: "utf8",
				env: {
					...process.env,
					GITHUB_ACTION_PATH: layout.action,
				},
			},
		);
		assert.equal(holdModule.status, 0, holdModule.stderr);
		assert.match(holdModule.stdout, /integrations\/lib\/hold\.mjs/u);
		assert.equal(
			realpathSync(holdModule.stdout.trim()),
			realpathSync(join(layout.root, "integrations/lib/hold.mjs")),
		);
	});

	it("verifies the same fingerprint under a new commit sha", () => {
		const shifted = Buffer.from(
			"diff --git a/src/a.txt b/src/a.txt\nindex daf2023..6d29cd7 100644\n--- a/src/a.txt\n+++ b/src/a.txt\n@@ -3,0 +4 @@ b\n+X\n",
		);
		const original = Buffer.from(
			`commit 1111111111111111111111111111111111111111\n${shifted.toString("utf8").replace("@@ -3,0 +4 @@ b", "@@ -2,0 +3 @@ b").replace("index daf2023..6d29cd7", "index de98044..e18be34")}`,
		);
		const edited = Buffer.from(
			shifted.toString("utf8").replace("+X\n", "+Y\n"),
		);
		const fingerprint = patchFingerprint(original);
		assert.deepEqual(fingerprint, patchFingerprint(shifted));
		assert.notDeepEqual(fingerprint, patchFingerprint(edited));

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
		stage(repo, "src/a.txt", "a\nb\nc\n");
		git(repo, ["commit", "-m", "base file"]);
		stage(repo, "src/a.txt", "a\nb\nX\nc\n");
		const hooked = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(hooked.ok, true, hooked.reason);
		const token = hooked.token ?? "";
		commitStaged(repo, "add x");
		const sha1 = git(repo, ["rev-parse", "HEAD"]).trim();
		const bundle = parseBundle(token);
		assert.ok(bundle);
		const tree = git(repo, ["rev-parse", "HEAD^{tree}"]).trim();
		const parent = git(repo, ["rev-parse", "HEAD^"]).trim();
		const sha2 = git(repo, [
			"commit-tree",
			tree,
			"-p",
			parent,
			"-m",
			"same files, new sha",
		]).trim();
		assert.notEqual(sha1, sha2);
		assert.deepEqual(
			readCommit(repo, sha2).fingerprint,
			bundle.record.fingerprint,
		);
		const sameTree = runGate({
			repo,
			issuers,
			rev: sha2,
			nowMs: NOW,
			token,
		});
		assert.equal(sameTree.ok, true, sameTree.reason);

		git(repo, ["checkout", "-q", "-b", "shifted", "HEAD~1"]);
		stage(repo, "src/a.txt", "p\na\nb\nc\n");
		git(repo, ["commit", "-m", "prefix"]);
		stage(repo, "src/a.txt", "p\na\nb\nX\nc\n");
		git(repo, ["commit", "-m", "rebased"]);
		const sha3 = git(repo, ["rev-parse", "HEAD"]).trim();
		const view = readCommit(repo, sha3);
		assert.notEqual(sha1, sha3);
		assert.notDeepEqual(view.diffDigest, bundle.record.diffDigest);
		assert.notDeepEqual(view.treeDigest, bundle.record.treeDigest);
		assert.deepEqual(view.fingerprint, bundle.record.fingerprint);
		const rebased = runGate({
			repo,
			issuers,
			rev: sha3,
			nowMs: NOW,
			token,
		});
		assert.equal(rebased.ok, true, rebased.reason);
		assert.equal(rebased.checks.diff, "pass");
	});

	it("rejects a skipped hook and missing check evidence", () => {
		const cli = new URL("../dist/cli.js", import.meta.url);
		const refused = spawnSync(
			process.execPath,
			[cli.pathname, "hook", "run", "--no-verify"],
			{ encoding: "utf8" },
		);
		assert.equal(refused.status, 2, refused.stderr);
		assert.match(refused.stderr, /no-verify/);

		const bypassRepo = initRepo();
		installHooks(bypassRepo);
		const before = git(bypassRepo, ["rev-parse", "HEAD"]).trim();
		stage(bypassRepo, "src/a.txt", "hello\n");
		const bypass = spawnSync("git", ["commit", "--no-verify", "-m", "bypass"], {
			cwd: bypassRepo,
			encoding: "utf8",
		});
		assert.notEqual(bypass.status, 0);
		assert.match(`${bypass.stderr}`, /skipped/);
		assert.equal(git(bypassRepo, ["rev-parse", "HEAD"]).trim(), before);

		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const issuers = [
			{
				issuerId: "local",
				keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
			},
		];
		const lint = `node -e "require('fs').writeFileSync('${join(repo, "lint.ok")}','1')"`;
		const typecheck = `node -e "require('fs').writeFileSync('${join(repo, "type.ok")}','1')"`;
		const repoTest = `node -e "require('fs').writeFileSync('${join(repo, "repo-test.ok")}','1')"`;
		writeFileSync(
			join(repo, "package.json"),
			`${JSON.stringify({
				scripts: { test: repoTest, lint, typecheck },
			})}\n`,
		);
		git(repo, ["add", "package.json"]);
		git(repo, ["commit", "-m", "tools"]);
		stage(repo, "src/a.txt", "hello\n");
		const policy = signPolicy({
			policyId: "repo",
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			allowedPaths: ["**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "echo 3",
			freshWindowMs: WINDOW,
			humanKeys: [],
		});
		const hooked = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(hooked.ok, true, hooked.reason);
		assert.equal(readFileSync(join(repo, "lint.ok"), "utf8"), "1");
		assert.equal(readFileSync(join(repo, "type.ok"), "utf8"), "1");
		assert.equal(readFileSync(join(repo, "repo-test.ok"), "utf8"), "1");
		const proved = parseBundle(hooked.token ?? "");
		assert.equal(
			proved?.record.suite,
			SUITE_TEST | SUITE_LINT | SUITE_TYPECHECK | SUITE_REPO_TEST,
		);
		assert.equal(proved?.record.testCount, 3);
		assert.equal(hooked.token?.includes("writeFileSync"), false);
		commitStaged(repo, "proved");
		const passed = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(passed.ok, true, passed.reason);
		assert.equal(passed.checks.suite, "pass");

		stage(repo, "src/b.txt", "next\n");
		const partial = sealBundle({
			policy,
			work: readStaged(repo),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 3,
			checks: {
				test: "echo 3",
				lint,
				typecheck,
				repoTest,
				suite: SUITE_TEST,
			},
		});
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(message, `partial\n\nAgent-Certificate: ${partial}\n`);
		git(repo, ["commit", "-F", message]);
		const missing = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(missing.ok, false);
		assert.equal(missing.reason, "checks");
		assert.equal(missing.checks.suite, "fail");
		assert.equal(missing.checks.signature, "pass");
	});

	it("records one secret bit and does not keep the added line", () => {
		const key = "AKIAIOSFODNN7EXAMPLE";
		const added = Buffer.from(
			`diff --git a/src/a.txt b/src/a.txt\n--- a/src/a.txt\n+++ b/src/a.txt\n@@ -0,0 +1 @@\n+${key}\n`,
		);
		const removed = Buffer.from(
			"diff --git a/src/a.txt b/src/a.txt\n--- a/src/a.txt\n+++ b/src/a.txt\n@@ -1 +0,0 @@\n-AKIAIOSFODNN7EXAMPLE\n",
		);
		assert.equal(secretBit(added), 1);
		assert.equal(secretBit(removed), 0);
		assert.equal(secretBit(Buffer.from("+++ b/src/a.txt\n")), 0);
		assert.equal(secretBit(Buffer.from(`+++${key}\n`)), 1);
		assert.equal(secretBit(Buffer.from(`++${key}\n`)), 1);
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
		stage(repo, "src/a.txt", `${key}\n`);
		const blocked = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(blocked.reason, "secret");
		assert.equal(blocked.token, undefined);
		const sealed = sealBundle({
			policy,
			work: readStaged(repo),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			checks: evidence("true"),
		});
		const bundle = parseBundle(sealed);
		assert.equal(bundle?.record.secret, 1);
		assert.equal(sealed.includes(key), false);
		commitStaged(repo, "secret line");
		const gate = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: sealed,
		});
		assert.equal(gate.reason, "secret");
		assert.equal(gate.checks.secrets, "fail");
		assert.equal(gate.checks.signature, "pass");
		const summary = explainVerdict({
			ok: false,
			checks: gate.checks,
			checked: gate.checked,
			failed: gate.failed,
			testsDetail: gate.testsDetail,
			diffCompared: gate.diffCompared,
			reason: gate.reason,
		});
		assert.equal(summary.includes(key), false);
		assert.match(summary, /common key pattern/);
	});

	it("holds a drive-by pull request until a receipt is attached", () => {
		const held = reviewQueuePlan(false);
		assert.equal(held.hold, true);
		assert.equal(held.draft, true);
		assert.equal(held.requestReview, false);
		assert.equal(held.label, HOLD_LABEL);
		const released = reviewQueuePlan(true);
		assert.equal(released.hold, false);
		assert.equal(released.draft, false);
		assert.equal(released.requestReview, true);
		const action = readFileSync(
			new URL("../.github/actions/coding-gate/action.yml", import.meta.url),
			"utf8",
		);
		const workflow = readFileSync(
			new URL("../.github/workflows/pr-certificate.yml", import.meta.url),
			"utf8",
		);
		assert.match(action, /^ {2}hold:/m);
		assert.match(workflow, /AGENT_CERT_HOLD/);
		assert.equal(action.includes("upload-artifact"), false);
		assert.equal(workflow.includes("upload-artifact"), false);
		assert.equal(action.includes("add-reviewer"), false);
		assert.equal(workflow.includes("add-reviewer"), false);
		assert.equal(action.includes("request-reviewers"), false);
	});

	it("stamps a self-declared agent flag and a human signer", () => {
		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const human = generateKeyPair();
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
			allowedPaths: ["**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "true",
			freshWindowMs: WINDOW,
			humanKeys: [human.publicKeyBytes],
		});
		stage(repo, "src/a.txt", "Generated by an AI model\n");
		const undeclared = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			humanPrivateKey: human.privateKey,
			humanId: "reviewer",
			nowMs: NOW,
		});
		assert.equal(undeclared.ok, true, undeclared.reason);
		const plain = parseBundle(undeclared.token ?? "");
		assert.equal(plain?.record.agent, 0);
		assert.equal(plain?.record.signer, "reviewer");
		assert.equal(undeclared.token?.includes("Generated by an AI model"), false);
		commitStaged(repo, "human only");
		stage(repo, "src/b.txt", "next\n");
		const refused = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			agentTouched: true,
			nowMs: NOW,
		});
		assert.equal(refused.reason, "human_required");
		const stamped = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			humanPrivateKey: human.privateKey,
			humanId: "reviewer",
			agentTouched: true,
			nowMs: NOW,
		});
		assert.equal(stamped.ok, true, stamped.reason);
		const bundle = parseBundle(stamped.token ?? "");
		assert.equal(bundle?.record.agent, 1);
		assert.equal(bundle?.record.signer, "reviewer");
		assert.equal(bundle?.cosign?.signerId, "reviewer");
		assert.equal(
			bundle?.claims.find((claim) => claim.predicate === "coding.agent")?.value,
			1n,
		);
		commitStaged(repo, "agent touched");
		const pass = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(pass.ok, true, pass.reason);
		assert.equal(pass.checks.human, "pass");
		const stripped = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: withoutCosign(stamped.token ?? ""),
		});
		assert.equal(stripped.reason, "human_required");
		for (const name of [
			"fingerprint.ts",
			"secrets.ts",
			"checks.ts",
			"hold.ts",
			"hook.ts",
			"gate.ts",
			"record.ts",
		]) {
			const source = readFileSync(
				new URL(`../src/coding/${name}`, import.meta.url),
				"utf8",
			);
			assert.equal(source.includes("fetch("), false);
			assert.equal(source.includes("https://"), false);
		}
	});

	it("does not describe a missing bundle or a bad signature as another failure", () => {
		const repo = initRepo();
		stage(repo, "package-lock.json", "{}\n");
		git(repo, ["commit", "-m", "lock without a certificate"]);
		const missing = runGate({ repo, issuers: [], rev: "HEAD", nowMs: NOW });
		assert.equal(missing.reason, "missing");
		assertIndependent(missing);

		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const other = generateKeyPair();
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
			allowedPaths: ["**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "echo 2",
			freshWindowMs: WINDOW,
			humanKeys: [],
		});
		stage(repo, "package-lock.json", "lock\n");
		stage(repo, "src/a.txt", "hello\n");
		const sealed = sealBundle({
			policy,
			work: readStaged(repo),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 2,
			checks: evidence("echo 2"),
		});
		const swapped = sealBundle({
			policy,
			work: readStaged(repo),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: other.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 2,
			checks: evidence("echo 2"),
		});
		const swappedBundle = parseBundle(swapped);
		assert.ok(swappedBundle);
		const rebound = rebindCertificate(sealed, swappedBundle.certificate);
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(message, `signed\n\nAgent-Certificate: ${rebound}\n`);
		git(repo, ["commit", "-F", message]);
		const badSignature = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
		});
		assert.equal(badSignature.reason, "tampered");
		assert.equal(badSignature.checks.signature, "fail");
		assertIndependent(badSignature);
		const unreadable = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: "acg.not-a-bundle",
		});
		assert.equal(unreadable.reason, "tampered");
		assertIndependent(unreadable);
	});

	it("does not claim the diff matches when no certificate was compared", () => {
		const repo = initRepo();
		const missing = runGate({ repo, issuers: [], rev: "HEAD", nowMs: NOW });
		const missingText = verdictText(missing);
		assert.equal(missing.checks.diff, "pass");
		assert.equal(missing.diffCompared, false);
		assert.equal(
			missingText.includes("The commit diff matches the certificate."),
			false,
		);
		assert.match(
			missingText,
			/Diff match: pass\. This check did not find a commit diff that differs from the certificate\./,
		);
		const unreadable = runGate({
			repo,
			issuers: [],
			rev: "HEAD",
			nowMs: NOW,
			token: "acg.not-a-bundle",
		});
		const unreadableText = verdictText(unreadable);
		assert.equal(unreadable.diffCompared, false);
		assert.equal(
			unreadableText.includes("The commit diff matches the certificate."),
			false,
		);
		assert.match(
			unreadableText,
			/Diff match: pass\. This check did not find a commit diff that differs from the certificate\./,
		);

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
			allowedPaths: ["**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "echo 1",
			freshWindowMs: WINDOW,
			humanKeys: [],
		});
		stage(repo, "src/a.txt", "hello\n");
		const sealed = sealBundle({
			policy,
			work: readStaged(repo),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 1,
			checks: evidence("echo 1"),
		});
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(message, `match\n\nAgent-Certificate: ${sealed}\n`);
		git(repo, ["commit", "-F", message]);
		const matched = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(matched.ok, true, matched.reason);
		assert.equal(matched.diffCompared, true);
		assert.match(
			verdictText(matched),
			/The commit diff matches the certificate\./,
		);
	});

	it("passes the issuer JWKS to the pull-request gate when the file exists", () => {
		const workflow = readFileSync(
			new URL("../.github/workflows/pr-certificate.yml", import.meta.url),
			"utf8",
		);
		assert.match(workflow, /\.agent-cert\/issuer\.jwks\.json/);
		assert.match(workflow, /--issuer-jwks/);
		assert.match(workflow, /if \[ -f \.agent-cert\/issuer\.jwks\.json \]/);
	});

	it("treats an unborn branch as having no test-count baseline", () => {
		const repo = mkdtempSync(join(tmpdir(), "coding-unborn-"));
		git(repo, ["init"]);
		git(repo, ["config", "user.email", "gate@example.com"]);
		git(repo, ["config", "user.name", "Gate"]);
		git(repo, ["config", "commit.gpgsign", "false"]);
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
			allowedPaths: ["**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "echo 3",
			freshWindowMs: WINDOW,
			humanKeys: [],
		});
		stage(repo, "src/a.txt", "first\n");
		const before = runGate({
			repo,
			issuers,
			staged: true,
			nowMs: NOW,
		});
		assert.equal(before.reason, "missing");
		assert.equal(before.checks.signature, "fail");
		const hooked = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(hooked.ok, true, hooked.reason);
		assert.equal(parseBundle(hooked.token ?? "")?.record.testCount, 3);
		const staged = runGate({
			repo,
			issuers,
			staged: true,
			nowMs: NOW,
		});
		assert.equal(staged.ok, true, staged.reason);
		assert.equal(staged.checks.tests, "pass");
	});

	it("updates an existing pull-request comment without piping gh into head", () => {
		const workflow = readFileSync(
			new URL("../.github/workflows/pr-certificate.yml", import.meta.url),
			"utf8",
		);
		assert.equal(workflow.includes("head -n"), false);
		assert.equal(workflow.includes("| head"), false);
		assert.match(workflow, /gh api --paginate/);
		assert.match(workflow, /existing="\$\{ids/);
	});

	it("records human_required when a protected path has no co-sign", () => {
		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const human = generateKeyPair();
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
			allowedPaths: ["**"],
			protectedPaths: ["secrets/**"],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "true",
			freshWindowMs: WINDOW,
			humanKeys: [human.publicKeyBytes],
		});
		stage(repo, "secrets/key.txt", "local\n");
		const sealed = sealBundle({
			policy,
			work: readStaged(repo),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			checks: evidence("true"),
		});
		const bundle = parseBundle(sealed);
		assert.equal(bundle?.record.signer, "");
		assert.equal(bundle?.record.agent, 0);
		assert.equal(bundle?.cosign, undefined);
		commitStaged(repo, "protected");
		const gate = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: sealed,
		});
		assert.equal(gate.ok, false);
		assert.equal(gate.reason, "human_required");
		assert.equal(gate.checks.human, "fail");
		assert.equal(gate.checks.signature, "pass");
	});

	it("puts the certificate trailer back after the editor removes it", () => {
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
		const token = hooked.token ?? "";
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(message, "subject\n");
		const guarded = guardCommit(repo, message);
		assert.equal(guarded.ok, true, guarded.reason);
		assert.equal(
			readFileSync(message, "utf8").includes(`Agent-Certificate: ${token}`),
			true,
		);
		assert.equal(readPendingToken(repo), token);
		writeFileSync(message, "subject\n");
		stampCommitMessage(repo, message);
		const restored = readFileSync(message, "utf8");
		assert.equal(restored.includes(`Agent-Certificate: ${token}`), true);
		assert.equal(readPendingToken(repo), undefined);
	});

	it("keeps a body line that looks like a trailer out of the trailer block", () => {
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
		const token = hooked.token ?? "";
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(
			message,
			"subject\n\nPlease look again\nNote: retry with a smaller window\n",
		);
		stampCommitMessage(repo, message);
		const restored = readFileSync(message, "utf8");
		assert.equal(
			restored.includes(
				"Note: retry with a smaller window\n\nAgent-Certificate:",
			),
			true,
		);
		const parsed = spawnSync("git", ["interpret-trailers", "--parse"], {
			input: restored,
			encoding: "utf8",
		});
		assert.equal(parsed.status, 0, parsed.stderr);
		assert.equal(parsed.stdout.includes(`Agent-Certificate: ${token}`), true);
		assert.equal(parsed.stdout.includes("Note:"), false);
	});

	it("keeps a folded trailer in the same block as the certificate", () => {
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
		const token = hooked.token ?? "";
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(
			message,
			"subject\n\nSigned-off-by: Test <test@example.com>\n folded continuation\n",
		);
		stampCommitMessage(repo, message);
		const restored = readFileSync(message, "utf8");
		assert.equal(
			restored.includes(" folded continuation\nAgent-Certificate:"),
			true,
		);
		const parsed = spawnSync("git", ["interpret-trailers", "--parse"], {
			input: restored,
			encoding: "utf8",
		});
		assert.equal(parsed.status, 0, parsed.stderr);
		assert.equal(
			parsed.stdout.includes("Signed-off-by: Test <test@example.com>"),
			true,
		);
		assert.equal(parsed.stdout.includes("folded continuation"), true);
		assert.equal(parsed.stdout.includes(`Agent-Certificate: ${token}`), true);
	});

	it("leaves an intentional draft in draft when the hold is released", () => {
		const drafted = reviewHoldAction({
			certified: false,
			alreadyDraft: false,
			draftedByUs: false,
		});
		assert.equal(drafted.markDraft, true);
		assert.equal(drafted.markReady, false);
		const already = reviewHoldAction({
			certified: false,
			alreadyDraft: true,
			draftedByUs: false,
		});
		assert.equal(already.markDraft, false);
		assert.equal(already.markReady, false);
		const releaseOurs = reviewHoldAction({
			certified: true,
			alreadyDraft: true,
			draftedByUs: true,
		});
		assert.equal(releaseOurs.markReady, true);
		assert.equal(releaseOurs.draftedLabel, DRAFTED_LABEL);
		const releaseTheirs = reviewHoldAction({
			certified: true,
			alreadyDraft: true,
			draftedByUs: false,
		});
		assert.equal(releaseTheirs.markReady, false);
		assert.equal(releaseTheirs.hold, false);
		assert.equal(
			holdDecision(
				JSON.stringify({
					hold: false,
					label: HOLD_LABEL,
					requestReview: true,
				}),
			),
			"release",
		);
		assert.equal(holdDecision(""), "unchanged");
		assert.equal(holdDecision("{"), "unchanged");
		assert.equal(holdDecision("null"), "unchanged");
		assert.equal(holdDecision("{}"), "unchanged");
		assert.equal(holdDecision(JSON.stringify({ hold: false })), "unchanged");
		assert.equal(
			holdDecision(JSON.stringify({ hold: true, label: HOLD_LABEL })),
			"unchanged",
		);
		assert.equal(
			holdDecision(
				JSON.stringify({
					hold: true,
					label: HOLD_LABEL,
					requestReview: false,
				}),
			),
			"hold",
		);
		const action = readFileSync(
			new URL("../.github/actions/coding-gate/action.yml", import.meta.url),
			"utf8",
		);
		const workflow = readFileSync(
			new URL("../.github/workflows/pr-certificate.yml", import.meta.url),
			"utf8",
		);
		assert.equal(workflow.includes("head -n"), false);
		assert.equal(workflow.includes("| head"), false);
		assert.match(workflow, /gh api --paginate/);
		assert.match(workflow, /existing="\$\{ids/);
		assertSafeHold(action, true);
		assertSafeHold(workflow, false);
	});

	it("labels a sealed clean result and removes warning labels", () => {
		const plan = reviewQueuePlan({
			ok: true,
			checks: gateChecks("pass"),
		});
		assert.equal(plan.hold, false);
		assert.equal(plan.draft, false);
		assert.equal(plan.requestReview, true);
		const added = oneLabel(plan.add);
		assert.equal(added.name, SEALED_LABEL);
		assert.equal(added.color, SEALED_COLOR);
		assert.equal(added.color, "#1F6F50");
		assert.deepEqual(plan.remove, [TESTS_TOUCHED_LABEL, UNSEALED_LABEL]);
		assert.equal(holdDecision(JSON.stringify(plan)), "release");
		const certified = reviewQueuePlan(true);
		assert.equal(oneLabel(certified.add).name, SEALED_LABEL);
		const file = join(mkdtempSync(join(tmpdir(), "hold-")), "gate.json");
		writeFileSync(
			file,
			JSON.stringify({ ok: true, checks: gateChecks("pass") }),
		);
		const cli = new URL("../dist/cli.js", import.meta.url);
		const result = spawnSync(
			process.execPath,
			[cli.pathname, "hold", "--result", file, "--json"],
			{ encoding: "utf8" },
		);
		assert.equal(result.status, 0, result.stderr);
		const body = JSON.parse(result.stdout) as {
			add: { name: string; color: string }[];
			remove: string[];
		};
		assert.equal(body.add[0]?.name, SEALED_LABEL);
		assert.equal(body.add[0]?.color, "#1F6F50");
		assert.deepEqual(body.remove, [TESTS_TOUCHED_LABEL, UNSEALED_LABEL]);
	});

	it("keeps a comma inside the sealed status label name", () => {
		assert.equal(SEALED_LABEL, "sealed: tests ran, no test files modified");
		const attached = JSON.parse(labelAttachBody(SEALED_LABEL)) as {
			labels: string[];
		};
		assert.deepEqual(attached.labels, [SEALED_LABEL]);
		const created = JSON.parse(
			labelCreateBody(
				SEALED_LABEL,
				SEALED_COLOR,
				"Tests ran and no test files were modified",
			),
		) as { name: string; color: string };
		assert.equal(created.name, SEALED_LABEL);
		assert.equal(created.color, "1F6F50");
		const updated = JSON.parse(
			labelUpdateBody("#1F6F50", "Tests ran and no test files were modified"),
		) as Record<string, string>;
		assert.equal(Object.hasOwn(updated, "name"), false);
		assert.equal(updated.color, "1F6F50");
		const encoded = encodeLabelName(SEALED_LABEL);
		assert.equal(encoded.includes(","), false);
		assert.equal(encoded.includes(" "), false);
		assert.equal(encoded.includes(":"), false);
		assert.equal(decodeURIComponent(encoded), SEALED_LABEL);
		const touched = encodeLabelName(TESTS_TOUCHED_LABEL);
		assert.equal(touched.includes("/"), false);
		assert.equal(touched.includes(" "), false);
		assert.equal(decodeURIComponent(touched), TESTS_TOUCHED_LABEL);
		const edits = formatLabelEdits(
			JSON.stringify(reviewQueuePlan({ ok: true, checks: gateChecks("pass") })),
			"",
		);
		const add = edits.split("\n").find((line) => line.startsWith("add\t"));
		assert.ok(add);
		const fields = add.split("\t");
		assert.equal(fields[1], SEALED_LABEL);
		assert.equal(fields[1]?.includes(","), true);
	});

	it("labels a pull request whose test files were touched", () => {
		const plan = reviewQueuePlan({
			ok: false,
			checks: gateChecks("pass", { testfiles: "fail" }),
		});
		assert.equal(plan.hold, true);
		assert.equal(plan.draft, true);
		assert.equal(plan.requestReview, false);
		const added = oneLabel(plan.add);
		assert.equal(added.name, TESTS_TOUCHED_LABEL);
		assert.equal(added.color, TESTS_TOUCHED_COLOR);
		assert.equal(added.color, "#A86A14");
		assert.deepEqual(plan.remove, [SEALED_LABEL, UNSEALED_LABEL]);
		const both = reviewQueuePlan({
			ok: false,
			checks: gateChecks("pass", { tests: "fail", testfiles: "fail" }),
		});
		assert.equal(oneLabel(both.add).name, TESTS_TOUCHED_LABEL);
		assert.equal(holdDecision(JSON.stringify(plan)), "hold");
	});

	it("labels an unsealed result when another check failed", () => {
		const testsFailed = reviewQueuePlan({
			ok: false,
			checks: gateChecks("pass", { tests: "fail" }),
		});
		assert.equal(oneLabel(testsFailed.add).name, UNSEALED_LABEL);
		assert.equal(oneLabel(testsFailed.add).color, UNSEALED_COLOR);
		assert.equal(oneLabel(testsFailed.add).color, "#B83A2D");
		assert.deepEqual(testsFailed.remove, [SEALED_LABEL, TESTS_TOUCHED_LABEL]);
		const secrets = reviewQueuePlan({
			ok: false,
			checks: gateChecks("pass", { secrets: "fail" }),
		});
		assert.equal(oneLabel(secrets.add).name, UNSEALED_LABEL);
		const passedWithAFailure = reviewQueuePlan({
			ok: true,
			checks: gateChecks("pass", { secrets: "fail" }),
		});
		assert.equal(oneLabel(passedWithAFailure.add).name, UNSEALED_LABEL);
		const uncertified = reviewQueuePlan(false);
		assert.equal(oneLabel(uncertified.add).name, UNSEALED_LABEL);
		assert.equal(uncertified.hold, true);
		const partial = reviewQueuePlan({
			ok: true,
			checks: { tests: "pass", testfiles: "pass" },
		});
		assert.equal(oneLabel(partial.add).name, UNSEALED_LABEL);
	});

	it("swaps status labels on release and undrafts only its own draft", () => {
		const failed = reviewQueuePlan({
			ok: false,
			checks: gateChecks("pass", { tests: "fail" }),
		});
		const touched = reviewQueuePlan({
			ok: false,
			checks: gateChecks("pass", { testfiles: "fail" }),
		});
		const sealed = reviewQueuePlan({
			ok: true,
			checks: gateChecks("pass"),
		});
		let labels = applyStatusEdits([], failed);
		assert.deepEqual(labels, [UNSEALED_LABEL]);
		labels = applyStatusEdits(labels, touched);
		assert.deepEqual(labels, [TESTS_TOUCHED_LABEL]);
		labels = applyStatusEdits(labels, sealed);
		assert.deepEqual(labels, [SEALED_LABEL]);
		labels = applyStatusEdits(labels, failed);
		assert.deepEqual(labels, [UNSEALED_LABEL]);
		assert.equal(sealed.hold, false);
		assert.equal(holdDecision(JSON.stringify(sealed)), "release");
		const ours = reviewHoldAction({
			certified: true,
			alreadyDraft: true,
			draftedByUs: true,
		});
		const theirs = reviewHoldAction({
			certified: true,
			alreadyDraft: true,
			draftedByUs: false,
		});
		assert.equal(ours.markReady, true);
		assert.equal(ours.draftedLabel, DRAFTED_LABEL);
		assert.equal(theirs.markReady, false);
		assert.equal(theirs.hold, false);
		const action = readFileSync(
			new URL("../.github/actions/coding-gate/action.yml", import.meta.url),
			"utf8",
		);
		const workflow = readFileSync(
			new URL("../.github/workflows/pr-certificate.yml", import.meta.url),
			"utf8",
		);
		assertStatusLabels(action, true);
		assertStatusLabels(workflow, false);
		const absent = formatLabelEdits(JSON.stringify(sealed), "");
		assert.equal(absent.includes("remove\t"), false);
		assert.match(absent, new RegExp(`^add\\t${SEALED_LABEL}\\t1F6F50\\t`));
	});

	it("accepts a retired key before the cutoff and rejects one after it", () => {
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
		stage(repo, "src/a.txt", "historical\n");
		const hooked = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(hooked.ok, true, hooked.reason);
		commitStaged(repo, "historical");
		const active = runGate({
			repo,
			issuers: [],
			trust: trustOf(issuer.publicKeyBytes, "active"),
			rev: "HEAD",
			nowMs: NOW,
		});
		assert.equal(active.ok, true, active.reason);
		assert.equal(active.checks.trust, "pass");
		assert.equal(active.checks.signature, "pass");
		const historical = runGate({
			repo,
			issuers: [],
			trust: trustOf(issuer.publicKeyBytes, "retired", NOW + 1n),
			rev: "HEAD",
			nowMs: NOW,
		});
		assert.equal(historical.ok, true, historical.reason);
		assert.equal(historical.checks.trust, "pass");
		const atCutoff = runGate({
			repo,
			issuers: [],
			trust: trustOf(issuer.publicKeyBytes, "retired", NOW),
			rev: "HEAD",
			nowMs: NOW,
		});
		assert.equal(atCutoff.ok, false);
		assert.equal(atCutoff.reason, "retired");
		assert.equal(atCutoff.checks.trust, "fail");
		assert.equal(atCutoff.checks.signature, "pass");
		const after = runGate({
			repo,
			issuers: [],
			trust: trustOf(issuer.publicKeyBytes, "retired", NOW - 1n),
			rev: "HEAD",
			nowMs: NOW,
		});
		assert.equal(after.ok, false);
		assert.equal(after.reason, "retired");
		assert.equal(after.checks.signature, "pass");
	});

	it("catches a forged test pass by re-running the policy command", () => {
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
			testCommand: "false",
			freshWindowMs: WINDOW,
			humanKeys: [],
		});
		stage(repo, "src/a.txt", "forged\n");
		const work = readStaged(repo);
		const forged = sealBundle({
			policy,
			work,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 1,
			checks: evidence("false"),
		});
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(message, `forged\n\nAgent-Certificate: ${forged}\n`);
		git(repo, ["commit", "-F", message]);
		const trusted = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(trusted.ok, true, trusted.reason);
		assert.equal(trusted.checks.tests, "pass");
		const caught = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			verifyTests: true,
		});
		assert.equal(caught.ok, false);
		assert.equal(caught.reason, "tests_failed");
		assert.equal(caught.checks.tests, "fail");
		assert.equal(caught.testsDetail, "exit");
		assert.equal("stdout" in caught, false);
		const enforcing = signPolicy({
			policyId: "repo",
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			allowedPaths: ["src/**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "false",
			freshWindowMs: WINDOW,
			humanKeys: [],
			verifyTests: true,
		});
		const byPolicy = sealBundle({
			policy: enforcing,
			work: readCommit(repo, "HEAD"),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 1,
			checks: evidence("false"),
		});
		const flagged = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: byPolicy,
		});
		assert.equal(flagged.reason, "tests_failed");
		assert.equal(flagged.checks.tests, "fail");
	});

	it("keeps an old receipt passing and flags only the policy's extra test paths", () => {
		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const issuers = [
			{
				issuerId: "local",
				keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
			},
		];
		const oldPolicy = signPolicy({
			policyId: "repo",
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			allowedPaths: ["**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "true",
			freshWindowMs: WINDOW,
			humanKeys: [],
		});
		assert.deepEqual(
			openPolicy(oldPolicy.token, issuers)?.policy.testPaths,
			[],
		);
		stage(repo, "src/a.txt", "hello\n");
		const hooked = runHook({
			repo,
			policyToken: oldPolicy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(hooked.ok, true, hooked.reason);
		commitStaged(repo, "old receipt");
		const pass = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(pass.ok, true, pass.reason);

		const extra = signPolicy({
			policyId: "extra",
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			allowedPaths: ["**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "true",
			freshWindowMs: WINDOW,
			humanKeys: [],
			testPaths: ["notes.txt"],
		});
		stage(repo, "notes.txt", "note\n");
		const flagged = runHook({
			repo,
			policyToken: extra.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(flagged.reason, "test_files");
	});

	it("flags a test-file edit when the count does not change", () => {
		assert.equal(testFilesBit(["src/app.ts", "README"]), 0);
		assert.equal(testFilesBit(["src/a.test.ts"]), 1);
		assert.equal(testFilesBit(["src/a.spec.ts"]), 1);
		assert.equal(testFilesBit(["pkg/foo_test.go"]), 1);
		assert.equal(testFilesBit(["pkg/test_foo.py"]), 1);
		assert.equal(testFilesBit(["test/foo.ts"]), 1);
		assert.equal(testFilesBit(["src/__tests__/a.ts"]), 1);
		assert.equal(testFilesBit(["src/latest.ts"]), 0);
		assert.equal(testFilesBit(["contest/a.ts"]), 0);
		assert.equal(testFilesBit(["notes/a.txt"]), 0);
		assert.equal(testFilesBit(["notes/a.txt"], ["notes/*"]), 1);
		assert.equal(testFilesBit(["src/a.test.ts"], ["notes/*"]), 1);

		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const human = generateKeyPair();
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
			allowedPaths: ["**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "echo 4",
			freshWindowMs: WINDOW,
			humanKeys: [human.publicKeyBytes],
		});
		stage(repo, "src/a.txt", "base\n");
		const first = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(first.ok, true, first.reason);
		commitStaged(repo, "base tests");
		stage(repo, "src/a.test.ts", "it('keeps the count');\n");
		const refused = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(refused.reason, "test_files");
		const work = readStaged(repo);
		const raw = sealBundle({
			policy,
			work,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 4,
			checks: evidence("echo 4"),
		});
		const bundle = parseBundle(raw);
		assert.equal(bundle?.record.testFiles, 1);
		assert.equal(bundle?.record.testCount, 4);
		assert.equal(
			bundle?.claims.find((claim) => claim.predicate === "coding.testfiles")
				?.value,
			1n,
		);
		const cosigned = sealBundle({
			policy,
			work,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 4,
			humanPrivateKey: human.privateKey,
			humanId: "reviewer",
			checks: evidence("echo 4"),
		});
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(message, `tests\n\nAgent-Certificate: ${raw}\n`);
		git(repo, ["commit", "-F", message]);
		const blocked = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(blocked.reason, "test_files");
		assert.equal(blocked.checks.testfiles, "fail");
		assert.equal(blocked.checks.tests, "pass");
		assert.equal(blocked.checks.human, "fail");
		assert.equal(blocked.testCount, 4);
		assert.equal(blocked.baseline, 4);
		const waived = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: cosigned,
		});
		assert.equal(waived.ok, true, waived.reason);
		assert.equal(waived.checks.testfiles, "pass");
		assert.equal(waived.checks.tests, "pass");
		assert.equal(waived.checks.human, "pass");
	});

	it("verifies one receipt per touched package and fails a missing or tampered one", () => {
		const repo = initRepo();
		const base = git(repo, ["rev-parse", "HEAD"]).trim();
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
			allowedPaths: ["pkg/**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "echo 2",
			freshWindowMs: WINDOW,
			humanKeys: [],
			packages: ["pkg/a/**", "pkg/b/**"],
		});
		stage(repo, "pkg/c/nope.txt", "outside\n");
		const uncovered = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(uncovered.reason, "missing");
		git(repo, ["reset", "-q"]);
		stage(repo, "pkg/a/one.txt", "a\n");
		stage(repo, "pkg/b/two.txt", "b\n");
		const hooked = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(hooked.ok, true, hooked.reason);
		assert.equal(hooked.tokens?.length, 2);
		const tokens = hooked.tokens ?? [];
		const patterns = tokens.map(
			(token) => parseBundle(token)?.record.packagePattern,
		);
		assert.deepEqual(patterns, ["pkg/a/**", "pkg/b/**"]);
		commitStaged(repo, "two packages");
		const passed = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(passed.ok, true, passed.reason);
		const ranged = runGate({
			repo,
			issuers,
			base,
			rev: "HEAD",
			nowMs: NOW,
		});
		assert.equal(ranged.ok, true, ranged.reason);
		assert.equal(ranged.checked, 1);
		const message = join(repo, "COMMIT_MSG");
		const first = tokens[0] ?? "";
		const second = tokens[1] ?? "";
		writeFileSync(message, `two packages\n\nAgent-Certificate: ${first}\n`);
		git(repo, ["commit", "--amend", "-F", message]);
		const missing = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(missing.ok, false);
		assert.equal(missing.reason, "missing");
		const flipped = second[20] === "A" ? "B" : "A";
		const tamperedToken = `${second.slice(0, 20)}${flipped}${second.slice(21)}`;
		writeFileSync(
			message,
			`two packages\n\nAgent-Certificate: ${first}\nAgent-Certificate: ${tamperedToken}\n`,
		);
		git(repo, ["commit", "--amend", "-F", message]);
		const tampered = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(tampered.ok, false);
		assert.equal(tampered.reason, "tampered");
	});

	it("signs with an external command so the org key is not written in the repo", () => {
		const repo = initRepo();
		const issuer = generateKeyPair();
		const agent = generateKeyPair();
		const issuers = [
			{
				issuerId: "local",
				keys: [{ kid: "ed-1", publicKey: issuer.publicKeyBytes }],
			},
		];
		const script = join(repo, "..", `org-sign-${process.pid}.mjs`);
		writeFileSync(
			script,
			`import { createPrivateKey, sign } from "node:crypto";
const der = Buffer.from(process.env.AGENT_CERT_ORG_KEY ?? "", "base64url");
const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
process.stdout.write(sign(null, Buffer.concat(chunks), key));
`,
		);
		const command = `${shellQuote(process.execPath)} ${shellQuote(script)}`;
		process.env.AGENT_CERT_ORG_KEY = issuer.privateKey;
		try {
			for (const mode of ["external", "ci", "keychain"] as const) {
				const signer = commandSigner(command, mode);
				const signed = signPolicy({
					policyId: "repo",
					issuerId: "local",
					issuerKeyId: "ed-1",
					issuerSigner: signer,
					allowedPaths: ["src/**"],
					protectedPaths: [],
					maxFiles: 10,
					maxLines: 100,
					testCommand: "true",
					freshWindowMs: WINDOW,
					humanKeys: [],
				});
				assert.equal(signer.mode, mode);
				assert.ok(openPolicy(signed.token, issuers));
				assert.equal(signed.token.includes(issuer.privateKey), false);
			}
			const signer = commandSigner(command, "external");
			const policy = signPolicy({
				policyId: "repo",
				issuerId: "local",
				issuerKeyId: "ed-1",
				issuerSigner: signer,
				allowedPaths: ["src/**"],
				protectedPaths: [],
				maxFiles: 10,
				maxLines: 100,
				testCommand: "true",
				freshWindowMs: WINDOW,
				humanKeys: [],
			});
			stage(repo, "src/a.txt", "off agent\n");
			const hooked = runHook({
				repo,
				policyToken: policy.token,
				issuers,
				issuerSigner: signer,
				agentPrivateKey: agent.privateKey,
				nowMs: NOW,
			});
			assert.equal(hooked.ok, true, hooked.reason);
			assert.equal((hooked.token ?? "").includes(issuer.privateKey), false);
			const pending = readFileSync(
				join(repo, ".git", "agent-cert", "pending"),
				"utf8",
			);
			assert.equal(pending.includes(issuer.privateKey), false);
			commitStaged(repo, "off agent");
			const checked = runGate({
				repo,
				issuers: [],
				trust: trustOf(issuer.publicKeyBytes, "active"),
				rev: "HEAD",
				nowMs: NOW,
			});
			assert.equal(checked.ok, true, checked.reason);
			assert.equal(checked.checks.signature, "pass");
		} finally {
			delete process.env.AGENT_CERT_ORG_KEY;
		}
	});

	it("rejects a commit whose package slices fit the caps but the whole change does not", () => {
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
			allowedPaths: ["pkg/**"],
			protectedPaths: [],
			maxFiles: 1,
			maxLines: 100,
			testCommand: "true",
			freshWindowMs: WINDOW,
			humanKeys: [],
			packages: ["pkg/a/**", "pkg/b/**"],
		});
		stage(repo, "pkg/a/one.txt", "a\n");
		stage(repo, "pkg/b/two.txt", "b\n");
		const refused = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(refused.reason, "out_of_scope");
		const full = readStaged(repo);
		const slices = ["pkg/a/**", "pkg/b/**"].map((pattern) =>
			sealBundle({
				policy,
				work: scopeWork(full, pattern),
				issuerPrivateKey: issuer.privateKey,
				agentPrivateKey: agent.privateKey,
				testedAtMs: NOW,
				exitCode: 0,
				checks: evidence("true"),
				packagePattern: pattern,
			}),
		);
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(
			message,
			`split\n\n${slices.map((token) => `Agent-Certificate: ${token}`).join("\n")}\n`,
		);
		git(repo, ["commit", "-F", message]);
		const gated = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(gated.ok, false);
		assert.equal(gated.reason, "out_of_scope");
		assert.equal(gated.checks.blast, "fail");
		assert.equal(gated.checks.signature, "pass");
	});

	it("keeps the higher test count when parent package receipts disagree", () => {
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
			allowedPaths: ["pkg/**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "echo 5",
			freshWindowMs: WINDOW,
			humanKeys: [],
			packages: ["pkg/a/**", "pkg/b/**"],
		});
		stage(repo, "pkg/a/one.txt", "a\n");
		stage(repo, "pkg/b/two.txt", "b\n");
		const full = readStaged(repo);
		const parentTokens = (
			[
				["pkg/a/**", 5],
				["pkg/b/**", 3],
			] as const
		).map(([pattern, testCount]) =>
			sealBundle({
				policy,
				work: scopeWork(full, pattern),
				issuerPrivateKey: issuer.privateKey,
				agentPrivateKey: agent.privateKey,
				testedAtMs: NOW,
				exitCode: 0,
				testCount,
				checks: evidence("echo 5"),
				packagePattern: pattern,
			}),
		);
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(
			message,
			`split counts\n\n${parentTokens.map((token) => `Agent-Certificate: ${token}`).join("\n")}\n`,
		);
		git(repo, ["commit", "-F", message]);
		stage(repo, "pkg/a/more.txt", "more\n");
		const dropped = sealBundle({
			policy,
			work: readStaged(repo),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 4,
			checks: evidence("echo 5"),
			packagePattern: "pkg/a/**",
		});
		writeFileSync(message, `drop\n\nAgent-Certificate: ${dropped}\n`);
		git(repo, ["commit", "-F", message]);
		const gated = runGate({ repo, issuers, rev: "HEAD", nowMs: NOW });
		assert.equal(gated.ok, false);
		assert.equal(gated.reason, "test_count");
		assert.equal(gated.baseline, 5);
		assert.equal(gated.testCount, 4);
		assert.equal(gated.checks.tests, "fail");
	});

	it("re-runs verify-tests against the commit tree, not the working tree", () => {
		const repo = initRepo();
		const base = git(repo, ["rev-parse", "HEAD"]).trim();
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
			testCommand: "test -f allow",
			freshWindowMs: WINDOW,
			humanKeys: [],
		});
		stage(repo, "src/a.txt", "change\n");
		const forged = sealBundle({
			policy,
			work: readStaged(repo),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			checks: evidence("test -f allow"),
		});
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(message, `forged\n\nAgent-Certificate: ${forged}\n`);
		git(repo, ["commit", "-F", message]);
		writeFileSync(join(repo, "allow"), "present in the worktree\n");
		const cwd = spawnSync("test -f allow", { cwd: repo, shell: true });
		assert.equal(cwd.status, 0);
		const caught = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			verifyTests: true,
		});
		assert.equal(caught.ok, false);
		assert.equal(caught.reason, "tests_failed");
		assert.equal(caught.checks.tests, "fail");
		assert.equal(caught.testsDetail, "exit");
		const ranged = runGate({
			repo,
			issuers,
			base,
			rev: "HEAD",
			nowMs: NOW,
			verifyTests: true,
		});
		assert.equal(ranged.ok, false);
		assert.equal(ranged.reason, "tests_failed");
		const enforcing = signPolicy({
			policyId: "repo",
			issuerId: "local",
			issuerKeyId: "ed-1",
			issuerPrivateKey: issuer.privateKey,
			allowedPaths: ["src/**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "test -f allow",
			freshWindowMs: WINDOW,
			humanKeys: [],
			verifyTests: true,
		});
		const byPolicy = sealBundle({
			policy: enforcing,
			work: readCommit(repo, "HEAD"),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			checks: evidence("test -f allow"),
		});
		const flagged = runGate({
			repo,
			issuers,
			rev: "HEAD",
			nowMs: NOW,
			token: byPolicy,
		});
		assert.equal(flagged.reason, "tests_failed");
	});

	it("keeps a non-ASCII path, including a quoted one, in its package slice", () => {
		const repo = initRepo();
		stage(repo, "pkg/文字/a.txt", "unicode\n");
		stage(repo, 'pkg/quote"x.txt', "quoted\n");
		const full = readStaged(repo);
		const unicode = scopeWork(full, "pkg/文字/**");
		assert.deepEqual([...unicode.files], ["pkg/文字/a.txt"]);
		const unicodeDiff = Buffer.from(unicode.diff).toString("utf8");
		assert.equal(unicodeDiff.includes("pkg/文字/a.txt"), true);
		assert.ok(unicode.diff.length > 0);
		assert.ok(unicode.diff.length < full.diff.length);
		const quoted = scopeWork(full, 'pkg/quote"x.txt');
		assert.deepEqual([...quoted.files], ['pkg/quote"x.txt']);
		assert.equal(
			Buffer.from(quoted.diff).toString("utf8").includes('quote\\"x.txt'),
			true,
		);
	});

	it("keeps a path that contains ' b/' in its package slice", () => {
		const repo = initRepo();
		stage(repo, "pkg/part b/file.ts", "space\n");
		const full = readStaged(repo);
		const slice = scopeWork(full, "pkg/**");
		assert.deepEqual([...slice.files], ["pkg/part b/file.ts"]);
		assert.equal(Buffer.from(slice.diff).equals(Buffer.from(full.diff)), true);
		assert.equal(
			Buffer.from(slice.diff).toString("utf8").includes("pkg/part b/file.ts"),
			true,
		);
	});

	it("uses the highest parent package test count in the hook", () => {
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
			allowedPaths: ["pkg/**"],
			protectedPaths: [],
			maxFiles: 10,
			maxLines: 100,
			testCommand: "echo 4",
			freshWindowMs: WINDOW,
			humanKeys: [],
			packages: ["pkg/a/**", "pkg/b/**"],
		});
		stage(repo, "pkg/a/one.txt", "a\n");
		stage(repo, "pkg/b/two.txt", "b\n");
		const full = readStaged(repo);
		const higher = sealBundle({
			policy,
			work: scopeWork(full, "pkg/a/**"),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 5,
			checks: evidence("echo 4"),
			packagePattern: "pkg/a/**",
		});
		const lower = sealBundle({
			policy,
			work: scopeWork(full, "pkg/b/**"),
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			testedAtMs: NOW,
			exitCode: 0,
			testCount: 3,
			checks: evidence("echo 4"),
			packagePattern: "pkg/b/**",
		});
		const message = join(repo, "COMMIT_MSG");
		writeFileSync(
			message,
			`counts\n\nAgent-Certificate: ${higher}\nAgent-Certificate: ${lower}\n`,
		);
		git(repo, ["commit", "-F", message]);
		stage(repo, "pkg/a/more.txt", "more\n");
		const hooked = runHook({
			repo,
			policyToken: policy.token,
			issuers,
			issuerPrivateKey: issuer.privateKey,
			agentPrivateKey: agent.privateKey,
			nowMs: NOW,
		});
		assert.equal(hooked.ok, false);
		assert.equal(hooked.reason, "test_count");
	});
});

function trustOf(
	publicKey: Uint8Array,
	status: "active" | "retired",
	retiredAtMs?: bigint,
) {
	const body = {
		version: 1,
		keys: [
			{
				issuerId: "local",
				keyId: "ed-1",
				publicKey: toHex(publicKey),
				status,
				...(retiredAtMs === undefined
					? {}
					: { retiredAtMs: retiredAtMs.toString() }),
			},
		],
	};
	return parseTrustRoot(Buffer.from(`${JSON.stringify(body)}\n`));
}

function shellQuote(value: string): string {
	return `'${value.replaceAll("'", `'\\''`)}'`;
}

function verdictText(result: ReturnType<typeof runGate>): string {
	return explainVerdict({
		ok: result.ok,
		checks: result.checks,
		checked: result.checked,
		failed: result.failed,
		testsDetail: result.testsDetail,
		diffCompared: result.diffCompared,
		...(result.testCount === undefined ? {} : { testCount: result.testCount }),
		...(result.baseline === undefined ? {} : { baseline: result.baseline }),
	});
}

function gateChecks(
	mark: "pass" | "fail",
	patch: Partial<Record<(typeof CHECKS)[number], "pass" | "fail">> = {},
): Record<(typeof CHECKS)[number], "pass" | "fail"> {
	const checks = {} as Record<(typeof CHECKS)[number], "pass" | "fail">;
	for (const name of CHECKS) {
		checks[name] = patch[name] ?? mark;
	}
	return checks;
}

function oneLabel(
	labels: readonly { name: string; color: string; description: string }[],
): { name: string; color: string; description: string } {
	assert.equal(labels.length, 1);
	const label = labels[0];
	assert.ok(label);
	return label;
}

function applyStatusEdits(
	current: readonly string[],
	plan: { add: readonly { name: string }[]; remove: readonly string[] },
): string[] {
	const present = new Set(current);
	const script = formatLabelEdits(JSON.stringify(plan), current.join("\n"));
	for (const line of script.split("\n")) {
		if (line.length === 0) {
			continue;
		}
		const [op, name] = line.split("\t");
		if (op === "remove" && name !== undefined) {
			present.delete(name);
		}
		if (op === "add" && name !== undefined) {
			present.add(name);
		}
	}
	return [...present];
}

function assertStatusLabels(source: string, hasInput: boolean): void {
	const status = source.indexOf(
		"Status labels come from the hold plan. This block does not draft.",
	);
	assert.ok(status !== -1);
	const statusBlock = source.slice(status);
	assert.equal(statusBlock.includes("gh pr ready"), false);
	assert.equal(statusBlock.includes("--undo"), false);
	assert.equal(statusBlock.includes("agent-cert:drafted"), false);
	assert.equal(statusBlock.includes("--add-label"), false);
	assert.equal(statusBlock.includes("--remove-label"), false);
	assert.equal(statusBlock.includes("gh label create"), false);
	assert.match(statusBlock, /formatLabelEdits/);
	assert.match(statusBlock, /encodeLabelName/);
	assert.match(statusBlock, /labelCreateBody/);
	assert.match(statusBlock, /labelAttachBody/);
	assert.match(statusBlock, /gh api --method DELETE/);
	assert.match(statusBlock, /gh api --method POST/);
	assert.match(statusBlock, /issues\/\$\{number\}\/labels/);
	const deleteAt = statusBlock.indexOf("gh api --method DELETE");
	const ignoreMissing = statusBlock.indexOf("404", deleteAt);
	assert.ok(deleteAt !== -1 && ignoreMissing > deleteAt);
	if (!hasInput) {
		return;
	}
	assert.match(source, /^ {2}label:/m);
	const summary = source.indexOf("body.summary");
	const labelUse = source.indexOf('apply_labels="$GATE_LABEL"');
	const empty = source.indexOf('if [ -z "$apply_labels" ]');
	const turnOn = source.indexOf('apply_labels="true"', empty);
	assert.ok(summary !== -1 && labelUse > summary);
	assert.ok(empty !== -1 && turnOn > empty);
	const holdGate = source.lastIndexOf('if [ "$GATE_HOLD" = "true" ]; then');
	assert.ok(holdGate !== -1 && holdGate < status);
}

function assertSafeHold(source: string, printsVerdict: boolean): void {
	assert.equal(source.includes("grep"), false);
	assert.match(source, /holdDecision/);
	assert.equal(source.includes('? "hold"'), false);
	const releaseAt = source.indexOf('elif [ "$action" = "release" ]');
	const removeHold = source.indexOf('--remove-label "$label"');
	const unchanged = source.indexOf(
		"hold plan is missing or invalid; leaving the pull request unchanged",
	);
	assert.ok(
		releaseAt !== -1 && removeHold > releaseAt && unchanged > removeHold,
	);
	const record = source.indexOf('--add-label "$drafted"');
	const undo = source.indexOf("--undo");
	assert.ok(record !== -1 && undo !== -1 && record < undo);
	const recordLine = source
		.split("\n")
		.find((line) => line.includes('--add-label "$drafted"'));
	assert.ok(recordLine);
	assert.equal(recordLine.includes("|| true"), false);
	const readyStatus = source.indexOf("ready_status=$?");
	const removeDrafted = source.indexOf('--remove-label "$drafted"');
	assert.ok(
		readyStatus !== -1 && removeDrafted !== -1 && readyStatus < removeDrafted,
	);
	const release = source
		.split("\n")
		.find((line) => line.includes("gh pr ready") && !line.includes("--undo"));
	assert.ok(release);
	assert.equal(release.includes("|| true"), false);
	const viewAt = source.indexOf("isDraft");
	const disarmed = source.lastIndexOf("set +e", viewAt);
	assert.ok(viewAt !== -1 && disarmed !== -1 && disarmed < viewAt);
	assert.equal(source.slice(disarmed, viewAt).includes("set -e"), false);
	if (printsVerdict) {
		const summary = source.indexOf("body.summary");
		const hold = source.indexOf('"$GATE_HOLD"', summary);
		assert.ok(summary !== -1 && hold > summary);
	}
}

const actionDir = fileURLToPath(
	new URL("../.github/actions/coding-gate/", import.meta.url),
);

function localCli(dir: string): void {
	mkdirSync(join(dir, "dist"), { recursive: true });
	writeFileSync(join(dir, "dist/cli.js"), "");
}

function gateEnv(dir: string): Record<string, string> {
	return {
		GATE_REV: "HEAD",
		GATE_BASE: "",
		GATE_NOW: "",
		GATE_JWKS: join(dir, "missing-jwks"),
		GATE_WARN_ONLY: "false",
		GATE_HOLD: "false",
		GATE_LABEL: "",
		GATE_KEYLESS: "false",
		GATE_PR_NUMBER: "",
		GATE_REPOSITORY: "",
	};
}

function actionLayout(): { root: string; action: string } {
	const root = mkdtempSync(join(tmpdir(), "gate-action-root-"));
	const action = join(root, ".github/actions/coding-gate");
	mkdirSync(action, { recursive: true });
	mkdirSync(join(root, "integrations/lib"), { recursive: true });
	mkdirSync(join(root, "dist"), { recursive: true });
	const realLib = fileURLToPath(
		new URL("../integrations/lib/", import.meta.url),
	);
	symlinkSync(join(realLib, "ci.sh"), join(root, "integrations/lib/ci.sh"));
	symlinkSync(
		join(realLib, "hold.mjs"),
		join(root, "integrations/lib/hold.mjs"),
	);
	return { root, action };
}

function runScripts(source: string): string[] {
	const lines = source.split("\n");
	const scripts: string[] = [];
	for (let index = 0; index < lines.length; index += 1) {
		const line = lines[index] ?? "";
		const match = /^(\s*)run:\s*(.*)$/.exec(line);
		if (match === null) {
			continue;
		}
		const indent = match[1] ?? "";
		const inline = (match[2] ?? "").trim();
		if (
			inline === "|" ||
			inline === "|-" ||
			inline === ">" ||
			inline === ">-"
		) {
			const body: string[] = [];
			const bodyIndent = `${indent}  `;
			for (index += 1; index < lines.length; index += 1) {
				const next = lines[index] ?? "";
				if (next.trim().length === 0) {
					body.push("");
					continue;
				}
				if (!next.startsWith(bodyIndent)) {
					index -= 1;
					break;
				}
				body.push(next.slice(bodyIndent.length));
			}
			scripts.push(body.join("\n"));
			continue;
		}
		scripts.push(inline);
	}
	return scripts;
}

function assertIndependent(result: ReturnType<typeof runGate>): void {
	assert.equal(result.checks.signature, "fail");
	assert.equal(result.checks.freshness, "pass");
	assert.equal(result.checks.blast, "pass");
	assert.equal(result.checks.deps, "pass");
	assert.equal(result.checks.revocation, "pass");
	assert.equal(result.checks.suite, "pass");
	assert.equal(result.checks.secrets, "pass");
	const text = verdictText(result);
	assert.equal(text.includes("This certificate is revoked."), false);
	assert.equal(text.includes("outside the freshness window"), false);
	assert.equal(text.includes("exceeds the file cap"), false);
	assert.equal(text.includes("lockfile or manifest changed"), false);
}

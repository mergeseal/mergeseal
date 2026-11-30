/**
 * Offline checks for the Bitbucket pipe metadata, entrypoint, and sample pipeline.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
	assertClean,
	jwt,
	keygen,
	NOW,
	pipeScript,
	readResult,
	root,
	runScript,
} from "./ci-harness.ts";
import { asList, asMap, asString, parseYaml } from "./yaml.ts";

const VARIABLES = {
	MODE: "verify",
	ENFORCE: "true",
	WARN_ONLY: "false",
	OIDC: "false",
	OIDC_AUDIENCE: "",
	TOKEN: "",
	PUBLIC_KEY: "",
	PRIVATE_KEY: "",
	NOW: "",
	REV: "HEAD",
	BASE: "",
	ISSUER_JWKS: "",
	HOST: "cli",
	AGENT_ID: "",
	ISSUED_AT: "",
	FRESH_UNTIL: "",
	EXPIRES_AT: "",
	FRESH_WINDOW: "86400000",
	REPO: "",
} as const;

describe("Bitbucket pipe metadata", () => {
	const pipe = parseYaml(
		readFileSync(join(root, "integrations/bitbucket/pipe.yml"), "utf8"),
	);
	const maintainer = asMap(pipe.maintainer, "maintainer");
	const vendor = asMap(pipe.vendor, "vendor");
	const variables = asMap(pipe.variables, "variables");

	it("names MergeSeal and does not publish from this repository", () => {
		assert.equal(asString(pipe.name, "name"), "MergeSeal");
		assert.equal(
			asString(pipe.image, "image"),
			"mergeseal/bitbucket-pipe:0.3.0",
		);
		assert.match(asString(pipe.description, "description"), /Enforce/);
		assert.match(asString(pipe.description, "description"), /OIDC/);
		assert.equal(
			asString(pipe.repository, "repository"),
			"https://github.com/mergeseal/mergeseal",
		);
		for (const party of [maintainer, vendor]) {
			assert.equal(asString(party.name, "name"), "MergeSeal");
			assert.equal(asString(party.website, "website"), "https://mergeseal.dev");
			assert.equal(asString(party.email, "email"), "team@mergeseal.dev");
		}
		assert.deepEqual(asList(pipe.tags, "tags"), ["security", "ci"]);
		const readme = readFileSync(
			join(root, "integrations/bitbucket/README.md"),
			"utf8",
		);
		assert.match(readme, /does not push that image/);
		assert.match(readme, /MODE=verify/);
	});

	it("types verify and seal variables and keeps their defaults", () => {
		assert.deepEqual(
			Object.keys(variables).sort(),
			Object.keys(VARIABLES).sort(),
		);
		for (const [name, fallback] of Object.entries(VARIABLES)) {
			const variable = asMap(variables[name], name);
			const description = asString(variable.description, `${name} description`);
			assert.match(description, /^(Boolean|String|Choice)\. /u);
			assert.equal(asString(variable.default, `${name} default`), fallback);
			assert.equal(asString(variable.required, `${name} required`), "false");
		}
		assert.match(
			asString(asMap(variables.MODE, "MODE").description, "mode"),
			/verify/,
		);
		assert.match(
			asString(asMap(variables.MODE, "MODE").description, "mode"),
			/seal/,
		);
	});

	it("ships a Dockerfile and a pipeline that does not pull the image", () => {
		const docker = readFileSync(
			join(root, "integrations/bitbucket/Dockerfile"),
			"utf8",
		);
		assert.match(docker, /FROM node:22-bookworm-slim/);
		assert.match(docker, /ENTRYPOINT \["\/usr\/local\/bin\/pipe\.sh"\]/);
		assert.match(docker, /integrations\/bitbucket\/pipe\.sh/);
		assert.equal(docker.includes("COPY . "), false);
		const pipeline = readFileSync(
			join(root, "integrations/bitbucket/bitbucket-pipelines.yml"),
			"utf8",
		);
		assert.match(pipeline, /MODE=verify/);
		assert.match(pipeline, /MODE=seal/);
		assert.match(pipeline, /ENFORCE=true/);
		assert.match(pipeline, /OIDC=true/);
		assert.match(pipeline, /oidc: true/);
		assert.match(pipeline, /integrations\/bitbucket\/pipe\.sh/);
		assert.equal(pipeline.includes("docker://"), false);
		assert.equal(pipeline.includes("mergeseal/bitbucket-pipe"), false);
		const guide = readFileSync(
			join(root, "docs/bitbucket-pipelines.md"),
			"utf8",
		);
		assert.match(guide, /MODE=verify/);
		assert.match(guide, /MODE=seal/);
		assert.match(guide, /BITBUCKET_STEP_OIDC_TOKEN/);
		assert.match(guide, /does not publish/);
	});
});

describe("Bitbucket pipe entrypoint", () => {
	it("verifies a seal and fails closed unless enforce is off", () => {
		const pair = keygen();
		const sealed = sealWithKey(pair);
		const dir = mkdtempSync(join(tmpdir(), "mergeseal-bb-verify-"));
		const ok = runPipe(dir, {
			MODE: "verify",
			ENFORCE: "true",
			TOKEN: sealed.token,
			PUBLIC_KEY: pair.publicKey,
			NOW,
		});
		assert.equal(ok.status, 0, ok.stderr);
		assert.equal(readResult(join(dir, "result.json")).ok, true);
		const bad = runPipe(dir, {
			MODE: "verify",
			ENFORCE: "true",
			TOKEN: `${sealed.token}x`,
			PUBLIC_KEY: pair.publicKey,
			NOW,
			MERGESEAL_RESULT: join(dir, "bad.json"),
		});
		assert.equal(bad.status, 1, bad.stdout);
		const warned = runPipe(dir, {
			MODE: "verify",
			ENFORCE: "false",
			TOKEN: `${sealed.token}x`,
			PUBLIC_KEY: pair.publicKey,
			NOW,
			MERGESEAL_RESULT: join(dir, "warn.json"),
		});
		assert.equal(warned.status, 0, warned.stderr);
		assert.equal(readResult(join(dir, "warn.json")).ok, false);
	});

	it("reads the portable trailer from the checkout", () => {
		const pair = keygen();
		const sealed = sealWithKey(pair);
		const repo = mkdtempSync(join(tmpdir(), "mergeseal-bb-repo-"));
		const gitEnv = {
			...process.env,
			GIT_AUTHOR_NAME: "MergeSeal",
			GIT_AUTHOR_EMAIL: "team@mergeseal.dev",
			GIT_COMMITTER_NAME: "MergeSeal",
			GIT_COMMITTER_EMAIL: "team@mergeseal.dev",
		};
		const git = (args: readonly string[]) => {
			const result = spawnSync("git", [...args], {
				cwd: repo,
				env: gitEnv,
				encoding: "utf8",
			});
			assert.equal(result.status, 0, result.stderr);
		};
		git(["init", "-b", "main"]);
		git(["config", "user.name", "MergeSeal"]);
		git(["config", "user.email", "team@mergeseal.dev"]);
		writeFileSync(join(repo, "README.md"), "seal\n");
		git(["add", "README.md"]);
		git([
			"commit",
			"-m",
			"add file",
			"-m",
			`Agent-Certificate-Portable: ${sealed.token}`,
		]);
		const dir = mkdtempSync(join(tmpdir(), "mergeseal-bb-trailer-"));
		const ran = runPipe(dir, {
			MODE: "verify",
			ENFORCE: "true",
			PUBLIC_KEY: pair.publicKey,
			NOW,
			BITBUCKET_CLONE_DIR: repo,
		});
		assert.equal(ran.status, 0, `${ran.stdout}\n${ran.stderr}`);
		assert.equal(readResult(join(dir, "result.json")).summary, "verified");
	});

	it("seals from the step OIDC token and does not print it", () => {
		const token = jwt({
			iss: "https://api.bitbucket.org/2.0/workspaces/mergeseal/pipelines-config/identity/oidc",
			sub: "{repository-uuid}:{step-uuid}",
			aud: "ari:cloud:bitbucket::workspace/mergeseal",
		});
		const dir = mkdtempSync(join(tmpdir(), "mergeseal-bb-oidc-"));
		const ran = runPipe(dir, {
			MODE: "seal",
			ENFORCE: "true",
			OIDC: "true",
			NOW,
			BITBUCKET_STEP_OIDC_TOKEN: token,
		});
		assert.equal(ran.status, 0, `${ran.stdout}\n${ran.stderr}`);
		const body = readResult(join(dir, "result.json"));
		assert.equal(body.ok, true);
		assert.match(body.token, /^ac1\./u);
		assert.ok(body.publicKey.length > 0);
		assert.equal(body.oidcSubject, "{repository-uuid}:{step-uuid}");
		assert.match(body.oidcIssuer, /^https:\/\/api\.bitbucket\.org\//u);
		assertClean(
			`${ran.stdout}\n${ran.stderr}\n${readFileSync(join(dir, "result.json"), "utf8")}`,
			[token],
		);
		const verified = runPipe(dir, {
			MODE: "verify",
			ENFORCE: "true",
			TOKEN: body.token,
			PUBLIC_KEY: body.publicKey,
			NOW,
			MERGESEAL_RESULT: join(dir, "verify.json"),
		});
		assert.equal(verified.status, 0, verified.stderr);
	});

	it("rejects a token whose issuer is not Bitbucket", () => {
		const token = jwt({
			iss: "https://token.actions.githubusercontent.com",
			sub: "repo:mergeseal/mergeseal:ref:refs/heads/main",
			aud: "https://mergeseal.dev",
		});
		const dir = mkdtempSync(join(tmpdir(), "mergeseal-bb-iss-"));
		const ran = runPipe(dir, {
			MODE: "seal",
			ENFORCE: "true",
			OIDC: "true",
			NOW,
			BITBUCKET_STEP_OIDC_TOKEN: token,
		});
		assert.equal(ran.status, 2, ran.stdout);
		assert.match(ran.stdout, /OIDC token was rejected/);
		assertClean(`${ran.stdout}\n${ran.stderr}`, [token]);
	});

	it("requires a key when seal is not keyless", () => {
		const dir = mkdtempSync(join(tmpdir(), "mergeseal-bb-usage-"));
		const ran = runPipe(dir, {
			MODE: "seal",
			ENFORCE: "true",
			OIDC: "false",
			AGENT_ID: "",
			NOW,
		});
		assert.equal(ran.status, 2, ran.stdout);
		assert.match(ran.stdout, /agent-id or oidc/);
	});
});

function sealWithKey(pair: { publicKey: string; privateKey: string }): {
	token: string;
} {
	const dir = mkdtempSync(join(tmpdir(), "mergeseal-bb-seal-"));
	const ran = runPipe(dir, {
		MODE: "seal",
		ENFORCE: "true",
		OIDC: "false",
		PRIVATE_KEY: pair.privateKey,
		AGENT_ID: "pipeline-1",
		NOW,
	});
	assert.equal(ran.status, 0, ran.stderr);
	const body = readResult(join(dir, "result.json"));
	assert.match(body.token, /^ac1\./u);
	assertClean(`${ran.stdout}\n${ran.stderr}`, [pair.privateKey]);
	return { token: body.token };
}

function runPipe(
	dir: string,
	extra: Readonly<Record<string, string | undefined>>,
): { status: number; stdout: string; stderr: string } {
	mkdirSync(dir, { recursive: true });
	return runScript(pipeScript, {
		MERGESEAL_RESULT: join(dir, "result.json"),
		...extra,
	});
}

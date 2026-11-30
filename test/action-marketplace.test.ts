/**
 * Marketplace metadata for the root action, and offline runs of its entrypoint.
 */

import assert from "node:assert/strict";
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
	assertClean,
	githubScript,
	keygen,
	NOW,
	readResult,
	root,
	runScript,
} from "./ci-harness.ts";
import { asList, asMap, asString, parseYaml } from "./yaml.ts";

const COLORS = [
	"white",
	"yellow",
	"blue",
	"green",
	"orange",
	"red",
	"purple",
	"gray-dark",
] as const;

const ICONS = new Set([
	"activity",
	"alert-circle",
	"alert-triangle",
	"archive",
	"award",
	"bell",
	"book",
	"bookmark",
	"box",
	"briefcase",
	"calendar",
	"check",
	"check-circle",
	"check-square",
	"circle",
	"clipboard",
	"clock",
	"code",
	"cpu",
	"database",
	"eye",
	"file-text",
	"flag",
	"folder",
	"git-branch",
	"git-commit",
	"git-merge",
	"git-pull-request",
	"github",
	"globe",
	"hash",
	"heart",
	"home",
	"info",
	"key",
	"link",
	"lock",
	"package",
	"search",
	"server",
	"settings",
	"shield",
	"shield-off",
	"slash",
	"tag",
	"target",
	"terminal",
	"tool",
	"unlock",
	"user-check",
	"zap",
]);

const INPUTS = {
	command: ["MERGESEAL_COMMAND", "gate"],
	enforce: ["MERGESEAL_ENFORCE", "true"],
	"warn-only": ["MERGESEAL_WARN_ONLY", "false"],
	oidc: ["MERGESEAL_OIDC", "false"],
	keyless: ["MERGESEAL_KEYLESS", "false"],
	"payload-file": ["MERGESEAL_PAYLOAD", ""],
	bundle: ["MERGESEAL_BUNDLE", ""],
	"bundle-out": ["MERGESEAL_BUNDLE_OUT", ""],
	"fulcio-root": ["MERGESEAL_FULCIO_ROOT", ""],
	"certificate-identity": ["MERGESEAL_CERTIFICATE_IDENTITY", ""],
	"certificate-identity-regexp": ["MERGESEAL_CERTIFICATE_IDENTITY_REGEXP", ""],
	"certificate-oidc-issuer": ["MERGESEAL_CERTIFICATE_OIDC_ISSUER", ""],
	rev: ["MERGESEAL_REV", "HEAD"],
	base: ["MERGESEAL_BASE", ""],
	"issuer-jwks": ["MERGESEAL_JWKS", ".agent-cert/issuer.jwks.json"],
	now: ["MERGESEAL_NOW", ""],
	token: ["MERGESEAL_TOKEN", ""],
	"public-key": ["MERGESEAL_PUBLIC_KEY", ""],
	"private-key": ["MERGESEAL_PRIVATE_KEY", ""],
	host: ["MERGESEAL_HOST", "cli"],
	"agent-id": ["MERGESEAL_AGENT_ID", ""],
	"issued-at": ["MERGESEAL_ISSUED_AT", ""],
	"fresh-until": ["MERGESEAL_FRESH_UNTIL", ""],
	"expires-at": ["MERGESEAL_EXPIRES_AT", ""],
	"fresh-window": ["MERGESEAL_FRESH_WINDOW", "86400000"],
	hold: ["MERGESEAL_HOLD", "false"],
	label: ["MERGESEAL_LABEL", ""],
} as const;

const OUTPUTS = [
	"ok",
	"summary",
	"token",
	"public-key",
	"certificate-identity",
	"certificate-oidc-issuer",
	"bundle",
	"exit-code",
	"badge",
] as const;

describe("GitHub Marketplace action", () => {
	const action = parseYaml(readFileSync(join(root, "action.yml"), "utf8"));
	const inputs = asMap(action.inputs, "inputs");
	const outputs = asMap(action.outputs, "outputs");
	const runs = asMap(action.runs, "runs");
	const steps = asList(runs.steps, "steps");
	const branding = asMap(action.branding, "branding");

	it("has the Marketplace name, author, description, and branding", () => {
		assert.equal(asString(action.name, "name"), "MergeSeal");
		assert.equal(asString(action.author, "author"), "MergeSeal");
		const description = asString(action.description, "description");
		assert.ok(description.length > 0);
		assert.ok(description.length <= 125);
		assert.match(description, /enforce/i);
		assert.match(description, /OIDC/);
		const icon = asString(branding.icon, "icon");
		const color = asString(branding.color, "color");
		assert.equal(icon, "shield");
		assert.equal(color, "green");
		assert.ok(ICONS.has(icon));
		assert.ok((COLORS as readonly string[]).includes(color));
		assert.equal(asString(runs.using, "using"), "composite");
	});

	it("types every input and output and keeps the documented defaults", () => {
		assert.deepEqual(Object.keys(inputs).sort(), Object.keys(INPUTS).sort());
		for (const [name, [envName, fallback]] of Object.entries(INPUTS)) {
			const input = asMap(inputs[name], name);
			const description = asString(input.description, `${name} description`);
			assert.match(description, /^(Boolean|String|Choice)\. /u);
			assert.equal(asString(input.required, `${name} required`), "false");
			assert.equal(asString(input.default, `${name} default`), fallback);
			assert.equal(envName.length > 0, true);
		}
		assert.deepEqual(Object.keys(outputs).sort(), [...OUTPUTS].sort());
		for (const name of OUTPUTS) {
			const output = asMap(outputs[name], name);
			const description = asString(output.description, `${name} description`);
			assert.match(description, /^(Boolean|String)\. /u);
			assert.equal(
				asString(output.value, `${name} value`),
				`\${{ steps.mergeseal.outputs.${name} }}`,
			);
		}
	});

	it("passes inputs through the environment and keeps them out of the shell script", () => {
		assert.equal(steps.length, 2);
		const step = asMap(steps[0], "step");
		assert.equal(asString(step.id, "id"), "mergeseal");
		assert.equal(asString(step.shell, "shell"), "bash");
		const run = asString(step.run, "run");
		assert.equal(run.includes("${{"), false);
		assert.match(run, /integrations\/github\/run\.sh/);
		const env = asMap(step.env, "env");
		for (const [name, [envName]] of Object.entries(INPUTS)) {
			assert.equal(asString(env[envName], envName), `\${{ inputs.${name} }}`);
		}
		const hold = asMap(steps[1], "hold step");
		assert.match(asString(hold.if, "if"), /inputs\.hold == 'true'/);
		assert.match(asString(hold.if, "if"), /inputs\.label == 'true'/);
		assert.match(asString(hold.if, "if"), /inputs\.command == 'gate'/);
		assert.equal(
			asString(hold.uses, "uses"),
			"mergeseal/mergeseal/.github/actions/coding-gate@v0.3.0",
		);
		const withInputs = asMap(hold.with, "with");
		assert.match(
			asString(withInputs["warn-only"], "warn-only"),
			/inputs\.enforce/,
		);
		const text = readFileSync(join(root, "action.yml"), "utf8");
		assert.equal(text.includes("./.github/actions/coding-gate"), false);
		assert.equal(text.includes("upload-artifact"), false);
		assert.equal(run.includes("inputs."), false);
	});

	it("documents enforce mode and keyless OIDC signing", () => {
		const readme = readFileSync(join(root, "README.md"), "utf8");
		const guide = readFileSync(join(root, "docs/github-action.md"), "utf8");
		for (const text of [readme, guide]) {
			assert.match(text, /command: gate/);
			assert.match(text, /enforce: "true"/);
			assert.match(text, /oidc: "true"/);
			assert.match(text, /keyless: "true"/);
			assert.match(text, /id-token: write/);
			assert.match(text, /Fulcio/);
		}
		assert.match(guide, /author is MergeSeal/);
		assert.match(guide, /shield/);
		assert.match(readme, /integrations\/bitbucket\/pipe\.sh/);
		assert.match(readme, /uses: mergeseal\/mergeseal@v0\.3\.0/);
		assert.match(guide, /uses: mergeseal\/mergeseal@v0\.3\.0/);
		assert.match(readme, /node-version: "22"/);
		assert.match(guide, /actions\/checkout@v4/);
	});
});

describe("GitHub Action entrypoint", () => {
	it("rejects enforce together with warn-only", () => {
		const dir = workspace();
		const ran = runScript(githubScript, {
			...files(dir),
			GITHUB_WORKSPACE: dir,
			MERGESEAL_COMMAND: "verify",
			MERGESEAL_ENFORCE: "true",
			MERGESEAL_WARN_ONLY: "true",
			MERGESEAL_OIDC: "false",
		});
		assert.equal(ran.status, 2, ran.stderr);
		assert.match(ran.stdout, /cannot both be true/);
		assert.equal(existsSync(join(dir, "argv")), false);
	});

	it("keeps gate arguments quoted when enforce is on", () => {
		const dir = workspace();
		writeNode(dir);
		const injected = "HEAD; touch injected";
		const ran = runScript(
			githubScript,
			{
				...files(dir),
				...nodeEnv(dir),
				GITHUB_WORKSPACE: dir,
				MERGESEAL_COMMAND: "gate",
				MERGESEAL_ENFORCE: "true",
				MERGESEAL_WARN_ONLY: "false",
				MERGESEAL_OIDC: "false",
				MERGESEAL_REV: injected,
				MERGESEAL_BASE: "$(touch injected-base)",
				MERGESEAL_JWKS: "missing; touch injected-jwks",
			},
			dir,
		);
		assert.equal(ran.status, 0, ran.stderr);
		const argv = readFileSync(join(dir, "argv"), "utf8").split("\0");
		assert.equal(argv[0], "dist/cli.js");
		assert.deepEqual(
			argv.slice(1).filter((part) => part.length > 0),
			["gate", `--rev=${injected}`, "--json", "--base=$(touch injected-base)"],
		);
		for (const name of ["injected", "injected-base", "injected-jwks"]) {
			assert.equal(existsSync(join(dir, name)), false);
		}
		assert.equal(readResult(join(dir, "result.json")).ok, true);
	});

	it("lets a failed gate exit 0 only when enforce is off", () => {
		const dir = workspace();
		writeNode(dir);
		const env = {
			...files(dir),
			...nodeEnv(
				dir,
				"1",
				'{"ok":false,"summary":"missing certificate","reason":"missing"}',
			),
			GITHUB_WORKSPACE: dir,
			MERGESEAL_COMMAND: "gate",
			MERGESEAL_WARN_ONLY: "false",
			MERGESEAL_OIDC: "false",
			MERGESEAL_REV: "HEAD",
		};
		const enforced = runScript(
			githubScript,
			{ ...env, MERGESEAL_ENFORCE: "true" },
			dir,
		);
		assert.equal(enforced.status, 1, enforced.stdout);
		assert.match(enforced.stdout, /missing certificate/);
		const warned = runScript(
			githubScript,
			{ ...env, MERGESEAL_ENFORCE: "false" },
			dir,
		);
		assert.equal(warned.status, 0, warned.stderr);
		assert.equal(readResult(join(dir, "result.json")).ok, false);
		const argv = readFileSync(join(dir, "argv"), "utf8");
		assert.match(argv, /--warn-only/);
	});

	it("seals with a stored key and does not print or request OIDC", () => {
		const pair = keygen();
		const dir = mkdtempSync(join(tmpdir(), "mergeseal-action-"));
		const bin = join(dir, "bin");
		mkdirSync(bin);
		const marker = join(dir, "curl-called");
		writeFileSync(join(bin, "curl"), `#!/bin/sh\ntouch '${marker}'\nexit 1\n`, {
			mode: 0o755,
		});
		const resultPath = join(dir, "result.json");
		const ran = runScript(githubScript, {
			...files(dir, resultPath),
			PATH: `${bin}:${process.env.PATH ?? ""}`,
			GITHUB_WORKSPACE: root,
			MERGESEAL_COMMAND: "seal",
			MERGESEAL_ENFORCE: "true",
			MERGESEAL_WARN_ONLY: "false",
			MERGESEAL_OIDC: "false",
			MERGESEAL_PRIVATE_KEY: pair.privateKey,
			MERGESEAL_AGENT_ID: "pipeline-1",
			MERGESEAL_NOW: NOW,
			MERGESEAL_HOST: "cli",
		});
		assert.equal(ran.status, 0, ran.stderr);
		assert.equal(existsSync(marker), false);
		const body = readResult(resultPath);
		assert.equal(body.ok, true);
		assert.equal(body.publicKey, "");
		assert.match(body.token, /^ac1\./u);
		assertClean(
			`${ran.stdout}\n${ran.stderr}\n${readFileSync(resultPath, "utf8")}`,
			[pair.privateKey],
		);
		const verified = runScript(githubScript, {
			...files(dir, join(dir, "verify.json")),
			GITHUB_WORKSPACE: root,
			MERGESEAL_COMMAND: "verify",
			MERGESEAL_ENFORCE: "true",
			MERGESEAL_WARN_ONLY: "false",
			MERGESEAL_OIDC: "false",
			MERGESEAL_TOKEN: body.token,
			MERGESEAL_PUBLIC_KEY: pair.publicKey,
			MERGESEAL_NOW: NOW,
		});
		assert.equal(verified.status, 0, verified.stderr);
		assert.equal(readResult(join(dir, "verify.json")).ok, true);
	});

	it("calls Fulcio keyless seal only after a passing gate", () => {
		const dir = workspace();
		writeNode(dir);
		const request = "job-request-token";
		const passed = runScript(
			githubScript,
			{
				...files(dir),
				...nodeEnv(
					dir,
					"0",
					'{"ok":true,"summary":"clean","badge":"pass","certificateIdentity":"repo","certificateOidcIssuer":"https://token.actions.githubusercontent.com"}',
				),
				GITHUB_WORKSPACE: dir,
				MERGESEAL_COMMAND: "gate",
				MERGESEAL_ENFORCE: "true",
				MERGESEAL_WARN_ONLY: "false",
				MERGESEAL_KEYLESS: "true",
				MERGESEAL_OIDC: "false",
				MERGESEAL_REV: "HEAD",
				ACTIONS_ID_TOKEN_REQUEST_TOKEN: request,
			},
			dir,
		);
		assert.equal(passed.status, 0, `${passed.stdout}\n${passed.stderr}`);
		const argv = readFileSync(join(dir, "argv"), "utf8");
		assert.match(argv, /keyless/);
		assert.match(argv, /--payload-file=/);
		assertClean(`${passed.stdout}\n${passed.stderr}`, [request]);
		assert.equal(
			readResult(join(dir, "result.json")).certificateIdentity,
			"repo",
		);
	});

	it("does not keyless-sign a gate whose JSON is not ok", () => {
		const dir = workspace();
		writeNode(dir);
		const ran = runScript(
			githubScript,
			{
				...files(dir),
				...nodeEnv(
					dir,
					"0",
					'{"ok":false,"summary":"missing certificate","reason":"missing"}',
				),
				GITHUB_WORKSPACE: dir,
				MERGESEAL_COMMAND: "gate",
				MERGESEAL_ENFORCE: "false",
				MERGESEAL_WARN_ONLY: "false",
				MERGESEAL_KEYLESS: "true",
				MERGESEAL_OIDC: "false",
				MERGESEAL_REV: "HEAD",
			},
			dir,
		);
		assert.equal(ran.status, 0, ran.stderr);
		assert.match(ran.stderr, /keyless signing skipped/);
		const argv = readFileSync(join(dir, "argv"), "utf8");
		assert.equal(argv.includes("keyless"), false);
		assert.equal(readResult(join(dir, "result.json")).ok, false);
	});

	it("prefers MERGESEAL_NODE_CLI over a checkout dist/cli.js", () => {
		const dir = workspace();
		writeNode(dir);
		const custom = join(dir, "custom-cli.js");
		writeFileSync(custom, "");
		const ran = runScript(
			githubScript,
			{
				...files(dir),
				...nodeEnv(dir),
				GITHUB_WORKSPACE: dir,
				MERGESEAL_NODE_CLI: custom,
				MERGESEAL_COMMAND: "gate",
				MERGESEAL_ENFORCE: "true",
				MERGESEAL_WARN_ONLY: "false",
				MERGESEAL_OIDC: "false",
				MERGESEAL_REV: "HEAD",
			},
			dir,
		);
		assert.equal(ran.status, 0, ran.stderr);
		const argv = readFileSync(join(dir, "argv"), "utf8").split("\0");
		assert.equal(argv[0], custom);
	});

	it("uses ./dist/cli.js before the action checkout", () => {
		const dir = workspace();
		writeNode(dir);
		const action = join(dir, "action");
		mkdirSync(join(action, "dist"), { recursive: true });
		writeFileSync(join(action, "dist/cli.js"), "");
		const ran = runScript(
			githubScript,
			{
				...files(dir),
				...nodeEnv(dir),
				GITHUB_WORKSPACE: dir,
				GITHUB_ACTION_PATH: action,
				MERGESEAL_COMMAND: "gate",
				MERGESEAL_ENFORCE: "true",
				MERGESEAL_WARN_ONLY: "false",
				MERGESEAL_OIDC: "false",
				MERGESEAL_REV: "HEAD",
			},
			dir,
		);
		assert.equal(ran.status, 0, ran.stderr);
		const argv = readFileSync(join(dir, "argv"), "utf8").split("\0");
		assert.equal(argv[0], "dist/cli.js");
	});

	it("uses the action checkout when ./dist/cli.js is absent", () => {
		const dir = mkdtempSync(join(tmpdir(), "mergeseal-action-path-"));
		writeNode(dir);
		const action = join(dir, "action");
		mkdirSync(join(action, "dist"), { recursive: true });
		writeFileSync(join(action, "dist/cli.js"), "");
		const ran = runScript(
			githubScript,
			{
				...files(dir),
				...nodeEnv(dir),
				GITHUB_WORKSPACE: dir,
				GITHUB_ACTION_PATH: action,
				MERGESEAL_COMMAND: "gate",
				MERGESEAL_ENFORCE: "true",
				MERGESEAL_WARN_ONLY: "false",
				MERGESEAL_OIDC: "false",
				MERGESEAL_REV: "HEAD",
			},
			dir,
		);
		assert.equal(ran.status, 0, `${ran.stdout}\n${ran.stderr}`);
		const argv = readFileSync(join(dir, "argv"), "utf8").split("\0");
		assert.equal(argv[0], join(action, "dist/cli.js"));
		assert.equal(existsSync(join(dir, "dist/cli.js")), false);
	});

	it("uses a mergeseal binary on PATH when no dist/cli.js exists", () => {
		const dir = mkdtempSync(join(tmpdir(), "mergeseal-path-bin-"));
		writeNode(dir);
		const log = join(dir, "mergeseal-argv");
		writeRecorder(join(dir, "bin/mergeseal"), log);
		const ran = runScript(
			githubScript,
			{
				...files(dir),
				...nodeEnv(dir),
				GITHUB_WORKSPACE: dir,
				MERGESEAL_COMMAND: "gate",
				MERGESEAL_ENFORCE: "true",
				MERGESEAL_WARN_ONLY: "false",
				MERGESEAL_OIDC: "false",
				MERGESEAL_REV: "HEAD",
			},
			dir,
		);
		assert.equal(ran.status, 0, `${ran.stdout}\n${ran.stderr}`);
		const argv = readFileSync(log, "utf8")
			.split("\0")
			.filter((part) => part.length > 0);
		assert.deepEqual(argv, ["gate", "--rev=HEAD", "--json"]);
		assert.equal(existsSync(join(dir, "argv")), false);
		assert.equal(existsSync(join(dir, "dist/cli.js")), false);
	});

	it("falls back to npx mergeseal@0.3.0 when no CLI is installed", () => {
		const dir = mkdtempSync(join(tmpdir(), "mergeseal-npx-"));
		writeNode(dir);
		const log = join(dir, "npx-argv");
		writeRecorder(join(dir, "bin/npx"), log);
		const ran = runScript(
			githubScript,
			{
				...files(dir),
				...nodeEnv(
					dir,
					"0",
					'{"ok":true,"summary":"clean","badge":"pass"}',
					true,
				),
				GITHUB_WORKSPACE: dir,
				MERGESEAL_COMMAND: "gate",
				MERGESEAL_ENFORCE: "true",
				MERGESEAL_WARN_ONLY: "false",
				MERGESEAL_OIDC: "false",
				MERGESEAL_REV: "HEAD",
			},
			dir,
		);
		assert.equal(ran.status, 0, `${ran.stdout}\n${ran.stderr}`);
		const argv = readFileSync(log, "utf8")
			.split("\0")
			.filter((part) => part.length > 0);
		assert.deepEqual(argv, [
			"--yes",
			"mergeseal@0.3.0",
			"gate",
			"--rev=HEAD",
			"--json",
		]);
		assert.equal(existsSync(join(dir, "dist/cli.js")), false);
	});

	it("lists the CLI search order in ci.sh", () => {
		const text = readFileSync(join(root, "integrations/lib/ci.sh"), "utf8");
		const markers = [
			"MERGESEAL_NODE_CLI:-",
			"[ -f dist/cli.js ]",
			"$GITHUB_ACTION_PATH/dist/cli.js",
			"$GITHUB_ACTION_PATH/../../../dist/cli.js",
			"/opt/mergeseal/dist/cli.js",
			"command -v mergeseal",
			"npx --yes mergeseal@0.3.0",
		];
		let at = -1;
		for (const marker of markers) {
			const next = text.indexOf(marker, at + 1);
			assert.ok(next > at, marker);
			at = next;
		}
		assert.equal(text.includes("missing dist/cli.js"), false);
	});

	it("requires a bundle for keyless verify", () => {
		const ran = runScript(githubScript, {
			GITHUB_WORKSPACE: root,
			MERGESEAL_COMMAND: "verify",
			MERGESEAL_ENFORCE: "true",
			MERGESEAL_WARN_ONLY: "false",
			MERGESEAL_OIDC: "true",
			MERGESEAL_KEYLESS: "false",
		});
		assert.equal(ran.status, 2, `${ran.stdout}\n${ran.stderr}`);
		assert.match(ran.stdout, /keyless verify needs a bundle/);
	});
});

function workspace(): string {
	const dir = mkdtempSync(join(tmpdir(), "mergeseal-gate-"));
	mkdirSync(join(dir, "dist"));
	writeFileSync(join(dir, "dist/cli.js"), "");
	return dir;
}

function files(
	dir: string,
	result = join(dir, "result.json"),
): Record<string, string> {
	return {
		MERGESEAL_RESULT: result,
		GITHUB_OUTPUT: join(dir, "github-output"),
	};
}

function nodeEnv(
	dir: string,
	exitCode = "0",
	json = '{"ok":true,"summary":"clean","badge":"pass"}',
	isolated = false,
): Record<string, string> {
	const bin = join(dir, "bin");
	return {
		PATH: isolated
			? `${bin}:/usr/bin:/bin`
			: `${bin}:${process.env.PATH ?? ""}`,
		REAL_NODE: process.execPath,
		MOCK_ARGV: join(dir, "argv"),
		MOCK_JSON: json,
		MOCK_EXIT: exitCode,
	};
}

function writeRecorder(path: string, log: string): void {
	writeFileSync(
		path,
		[
			"#!/bin/sh",
			`printf '%s\\0' "$@" > '${log}'`,
			"printf '%s\\n' \"$MOCK_JSON\"",
			'exit "$MOCK_EXIT"',
			"",
		].join("\n"),
		{ mode: 0o755 },
	);
}

function writeNode(dir: string): void {
	const bin = join(dir, "bin");
	mkdirSync(bin);
	writeFileSync(
		join(bin, "node"),
		[
			"#!/bin/sh",
			'case "$1" in',
			"  *.mjs)",
			'    exec "$REAL_NODE" "$@"',
			"    ;;",
			"esac",
			'printf \'%s\\0\' "$@" > "$MOCK_ARGV"',
			"printf '%s\\n' \"$MOCK_JSON\"",
			'exit "$MOCK_EXIT"',
			"",
		].join("\n"),
		{ mode: 0o755 },
	);
}

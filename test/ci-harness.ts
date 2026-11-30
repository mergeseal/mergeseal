/**
 * Shared process helpers for the action and Bitbucket pipe tests.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const root = fileURLToPath(new URL("..", import.meta.url));
export const githubScript = join(root, "integrations/github/run.sh");
export const pipeScript = join(root, "integrations/bitbucket/pipe.sh");
export const NOW = "1700000000000";

const CLEARED = [
	"ACTIONS_ID_TOKEN_REQUEST_TOKEN",
	"ACTIONS_ID_TOKEN_REQUEST_URL",
	"BITBUCKET_CLONE_DIR",
	"BITBUCKET_STEP_OIDC_TOKEN",
	"GITHUB_ACTION_PATH",
	"GITHUB_REPOSITORY",
	"GITHUB_SHA",
	"GITHUB_WORKSPACE",
	"MERGESEAL_AGENT_ID",
	"MERGESEAL_KEY",
	"MERGESEAL_KEYLESS",
	"MERGESEAL_NODE_CLI",
	"MERGESEAL_OIDC",
	"MERGESEAL_OIDC_TOKEN",
	"MERGESEAL_PRIVATE_KEY",
	"MODE",
	"OIDC",
	"PRIVATE_KEY",
	"PUBLIC_KEY",
	"TOKEN",
] as const;

export function runScript(
	script: string,
	extra: Readonly<Record<string, string | undefined>>,
	cwd = root,
): { status: number; stdout: string; stderr: string } {
	const env: NodeJS.ProcessEnv = { ...process.env };
	for (const key of CLEARED) {
		delete env[key];
	}
	for (const [key, value] of Object.entries(extra)) {
		if (value === undefined) {
			delete env[key];
		} else {
			env[key] = value;
		}
	}
	const result = spawnSync("bash", [script], {
		cwd,
		env,
		encoding: "utf8",
	});
	return {
		status: result.status ?? 1,
		stdout: result.stdout,
		stderr: result.stderr,
	};
}

export function jwt(payload: Readonly<Record<string, unknown>>): string {
	const header = Buffer.from(
		JSON.stringify({ alg: "none", typ: "JWT" }),
	).toString("base64url");
	const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
	return `${header}.${body}.sig`;
}

export function keygen(): { publicKey: string; privateKey: string } {
	const result = spawnSync(
		process.execPath,
		["dist/cli.js", "keygen", "--json"],
		{ cwd: root, encoding: "utf8" },
	);
	assert.equal(result.status, 0, result.stderr);
	return JSON.parse(result.stdout) as {
		publicKey: string;
		privateKey: string;
	};
}

export interface CiResult {
	readonly ok: boolean;
	readonly summary: string;
	readonly token: string;
	readonly publicKey: string;
	readonly oidcSubject: string;
	readonly oidcIssuer: string;
	readonly certificateIdentity: string;
	readonly certificateOidcIssuer: string;
	readonly bundle: string;
	readonly exitCode: number;
	readonly badge: string;
	readonly command: string;
}

export function readResult(path: string): CiResult {
	return JSON.parse(readFileSync(path, "utf8")) as CiResult;
}

export function assertClean(text: string, secrets: readonly string[]): void {
	for (const secret of secrets) {
		assert.equal(text.includes(secret), false);
	}
}

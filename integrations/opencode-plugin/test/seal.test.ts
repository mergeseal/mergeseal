/**
 * Offline proof that the commit-msg hook seals real commits and leaves the
 * shell command alone. A fake `mergeseal` on PATH stands in for the CLI.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
	chmodSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { injectGitHooksPath } from "../dist/git-config.js";
import { installSealHooks } from "../dist/hooks.js";
import type { ShellCreateBefore } from "../dist/index.js";
import plugin, { PLUGIN_ID, Plugin, releaseSealHooks } from "../dist/index.js";
import { isSafeTrailerToken, TRAILER_KEY } from "../dist/token.js";

const SAFE = "ac1.SafeToken_1";

after(() => {
	releaseSealHooks();
});

describe("token charset", () => {
	it("accepts ac1, acp, and acg base64url", () => {
		assert.equal(isSafeTrailerToken("ac1.abc"), true);
		assert.equal(isSafeTrailerToken("acp.abc_DEF-09"), true);
		assert.equal(isSafeTrailerToken("acg.ok"), true);
		assert.equal(TRAILER_KEY, "Agent-Certificate-Portable");
	});

	it("rejects shell metacharacters and malformed tokens", () => {
		const rejected = [
			"",
			"ac1.",
			"ac1",
			"xx.abc",
			"AC1.abc",
			"ac1.abc=",
			"ac1.a.b",
			"ac1.foo bar",
			"ac1.bad;id",
			"ac1.$(id)",
			"ac1.a|b",
			"ac1.a&b",
			"ac1.a`id`",
			"ac1.a>b",
			"ac1.a<b",
			"ac1.foo'bar",
			'ac1.foo"bar',
			"ac1.foo\\bar",
			"ac1.foo$bar",
			"ac1.foo\nbar",
			"ac1.foo\rbar",
			`ac1.${"a".repeat(131_072)}`,
		];
		for (const token of rejected) {
			assert.equal(isSafeTrailerToken(token), false, token);
		}
	});
});

describe("GIT_CONFIG_COUNT", () => {
	it("appends core.hooksPath and keeps earlier pairs", () => {
		const hooksDir = mkdtempSync(join(tmpdir(), "mergeseal-hooks-"));
		const env: Record<string, string | undefined> = {
			GIT_CONFIG_COUNT: "1",
			GIT_CONFIG_KEY_0: "user.name",
			GIT_CONFIG_VALUE_0: "Kept",
		};
		assert.equal(injectGitHooksPath(env, hooksDir), true);
		assert.equal(env.GIT_CONFIG_COUNT, "2");
		assert.equal(env.GIT_CONFIG_KEY_0, "user.name");
		assert.equal(env.GIT_CONFIG_VALUE_0, "Kept");
		assert.equal(env.GIT_CONFIG_KEY_1, "core.hooksPath");
		assert.equal(env.GIT_CONFIG_VALUE_1, hooksDir);
		assert.equal(env.MERGESEAL_HOOKS_DIR, hooksDir);
		assert.equal(injectGitHooksPath(env, hooksDir), true);
		assert.equal(env.GIT_CONFIG_COUNT, "2");
		rmSync(hooksDir, { recursive: true, force: true });
	});

	it("records a previous core.hooksPath and ignores a malformed count", () => {
		const hooksDir = mkdtempSync(join(tmpdir(), "mergeseal-hooks-"));
		const env: Record<string, string | undefined> = {
			GIT_CONFIG_COUNT: "1",
			GIT_CONFIG_KEY_0: "core.hooksPath",
			GIT_CONFIG_VALUE_0: "/repo/.githooks",
		};
		injectGitHooksPath(env, hooksDir);
		assert.equal(env.MERGESEAL_PREVIOUS_HOOKS, "/repo/.githooks");
		assert.equal(env.GIT_CONFIG_VALUE_1, hooksDir);

		const broken: Record<string, string | undefined> = {
			GIT_CONFIG_COUNT: "nope",
			GIT_CONFIG_KEY_0: "user.name",
			GIT_CONFIG_VALUE_0: "Kept",
		};
		assert.equal(injectGitHooksPath(broken, hooksDir), false);
		assert.equal(broken.GIT_CONFIG_COUNT, "nope");
		assert.equal(broken.GIT_CONFIG_KEY_0, "user.name");
		assert.equal(broken.GIT_CONFIG_KEY_1, undefined);
		rmSync(hooksDir, { recursive: true, force: true });
	});
});

describe("OpenCode plugin entry", () => {
	it("exports a plain V2 object and a V1 function", async () => {
		assert.equal(typeof plugin, "object");
		assert.ok(plugin !== null);
		assert.notEqual(typeof plugin, "function");
		assert.equal(Object.prototype.toString.call(plugin), "[object Object]");
		assert.deepEqual(Object.keys(plugin).sort(), ["id", "setup"]);
		assert.equal(plugin.id, PLUGIN_ID);
		assert.equal(typeof plugin.setup, "function");
		assert.equal(Object.hasOwn(plugin, "server"), false);

		assert.equal(typeof Plugin, "function");
		const fromNamed = await Plugin();
		assert.equal(typeof fromNamed["shell.env"], "function");

		const v1 = await import("../dist/v1.js");
		assert.equal(typeof v1.default, "function");
		assert.equal(v1.default, Plugin);
		const fromV1 = await v1.default();
		assert.equal(typeof fromV1["shell.env"], "function");

		const localDir = mkdtempSync(join(tmpdir(), "opencode-plugin-"));
		const localFile = join(localDir, "mergeseal.mjs");
		const v1Href = pathToFileURL(
			fileURLToPath(new URL("../dist/v1.js", import.meta.url)),
		).href;
		writeFileSync(
			localFile,
			`export { default } from ${JSON.stringify(v1Href)};\n`,
		);
		const local = await import(pathToFileURL(localFile).href);
		assert.equal(typeof local.default, "function");
		assert.equal(local.default, Plugin);
		const fromLocal = await local.default();
		assert.equal(typeof fromLocal["shell.env"], "function");
		rmSync(localDir, { recursive: true, force: true });

		const output: { env: Record<string, string | undefined> } = { env: {} };
		await fromV1["shell.env"]({ cwd: tmpdir() }, output);
		assert.equal(output.env.GIT_CONFIG_KEY_0, "core.hooksPath");
		assert.equal(JSON.stringify(output.env).includes("--trailer"), false);
		const hooksDir = output.env.MERGESEAL_HOOKS_DIR;
		assert.ok(hooksDir !== undefined);
		assert.equal(statSync(hooksDir).mode & 0o777, 0o700);
		assert.equal(spawnSync("sh", ["-n", join(hooksDir, "dispatch")]).status, 0);

		const commands = [
			'git commit -m "a" && git push',
			"git commit -F - <<'EOF'\nsubject\nEOF",
			'echo "git commit"',
			'git commit -m "path" -- note.txt',
			'cd repo && git commit -m "cd"',
			'git -C repo commit -m "c"',
		];
		let seen = 0;
		const release = await plugin.setup({
			shell: {
				async hook(name, callback) {
					assert.equal(name, "create.before");
					for (const command of commands) {
						const event: ShellCreateBefore = {
							command,
							cwd: tmpdir(),
							timeout: 1_000,
							shell: "bash",
							env: {},
						};
						await callback(event);
						assert.equal(event.command, command);
						assert.equal(event.env.GIT_CONFIG_KEY_0, "core.hooksPath");
						assert.equal(
							JSON.stringify(event.env).includes("--trailer"),
							false,
						);
						seen += 1;
					}
				},
			},
		});
		assert.equal(seen, commands.length);
		release();
		assert.equal(existsSync(hooksDir), false);
	});

	it("does not list the v1 subpath as an opencode.json plugin", () => {
		const broken = /"plugins"\s*:\s*\[\s*"mergeseal-opencode\/v1"\s*\]/;
		const files = [
			new URL("../README.md", import.meta.url),
			new URL("../package.json", import.meta.url),
			new URL("../src/plugin.ts", import.meta.url),
			new URL("../src/v1.ts", import.meta.url),
			new URL("../../../README.md", import.meta.url),
			new URL("../../../CHANGELOG.md", import.meta.url),
			new URL("../../../llms.txt", import.meta.url),
			new URL("../../../llms-full.txt", import.meta.url),
		];
		for (const file of files) {
			assert.equal(
				broken.test(readFileSync(file, "utf8")),
				false,
				file.pathname,
			);
		}
		const manifest = JSON.parse(
			readFileSync(new URL("../package.json", import.meta.url), "utf8"),
		) as { exports: { "./v1": { import: string } } };
		assert.equal(manifest.exports["./v1"].import, "./dist/v1.js");
	});
});

describe("commit-msg hook", () => {
	it("seals a clean commit", () => {
		const fixture = createFixture(SAFE);
		const result = bash(
			fixture.repo,
			'git commit --allow-empty -m "clean"',
			fixture.env,
		);
		assert.equal(result.status, 0, result.stderr);
		assert.equal(trailer(fixture.repo, fixture.env), SAFE);
		assertEmitArgs(readFileSync(fixture.log, "utf8"));
		cleanup(fixture);
	});

	it("seals git commit && git push", () => {
		const fixture = createFixture(SAFE);
		const bare = join(fixture.root, "bare.git");
		must(
			spawnSync("git", ["init", "--bare", "-b", "main", bare], {
				env: fixture.plain,
			}),
		);
		must(
			spawnSync("git", ["remote", "add", "origin", bare], {
				cwd: fixture.repo,
				env: fixture.plain,
			}),
		);
		must(
			spawnSync("git", ["push", "origin", "HEAD"], {
				cwd: fixture.repo,
				env: fixture.plain,
			}),
		);
		const result = bash(
			fixture.repo,
			'git commit --allow-empty -m "chained" && git push origin HEAD',
			fixture.env,
		);
		assert.equal(result.status, 0, result.stderr);
		assert.equal(trailer(fixture.repo, fixture.env), SAFE);
		assert.equal(trailer(bare, fixture.plain), SAFE);
		cleanup(fixture);
	});

	it("seals a commit whose output is piped and ignores a pipe that only mentions git commit", () => {
		const fixture = createFixture(SAFE);
		const piped = bash(
			fixture.repo,
			'git commit --allow-empty -m "piped" | cat',
			fixture.env,
		);
		assert.equal(piped.status, 0, piped.stderr);
		assert.equal(trailer(fixture.repo, fixture.env), SAFE);
		const head = rev(fixture.repo, fixture.env);
		const echo = bash(
			fixture.repo,
			"printf 'git commit\\n' | cat",
			fixture.env,
		);
		assert.equal(echo.status, 0, echo.stderr);
		assert.equal(echo.stdout, "git commit\n");
		assert.equal(rev(fixture.repo, fixture.env), head);
		cleanup(fixture);
	});

	it("seals a heredoc commit message", () => {
		const fixture = createFixture(SAFE);
		const result = bash(
			fixture.repo,
			`git commit --allow-empty -F - <<'EOF'
heredoc subject

heredoc body
EOF`,
			fixture.env,
		);
		assert.equal(result.status, 0, result.stderr);
		const message = logMessage(fixture.repo, fixture.env);
		assert.match(message, /heredoc subject/);
		assert.match(message, /heredoc body/);
		assert.equal(trailer(fixture.repo, fixture.env), SAFE);
		cleanup(fixture);
	});

	it("seals git commit -- pathspec", () => {
		const fixture = createFixture(SAFE);
		writeFileSync(join(fixture.repo, "note.txt"), "note\n");
		const result = bash(
			fixture.repo,
			'git add note.txt && git commit -m "pathspec" -- note.txt',
			fixture.env,
		);
		assert.equal(result.status, 0, result.stderr);
		assert.equal(trailer(fixture.repo, fixture.env), SAFE);
		assert.match(logMessage(fixture.repo, fixture.env), /pathspec/);
		cleanup(fixture);
	});

	it("seals cd && git commit and git -C commit in the target repo", () => {
		const fixture = createFixture(SAFE);
		const other = join(fixture.root, "other");
		mkdirSync(other);
		initRepo(other, fixture.plain);
		const otherHead = rev(other, fixture.plain);
		const fromCd = bash(
			fixture.root,
			'cd repo && git commit --allow-empty -m "from cd"',
			fixture.env,
		);
		assert.equal(fromCd.status, 0, fromCd.stderr);
		assert.equal(trailer(fixture.repo, fixture.env), SAFE);
		const fromC = bash(
			fixture.root,
			'git -C other commit --allow-empty -m "from -C"',
			fixture.env,
		);
		assert.equal(fromC.status, 0, fromC.stderr);
		assert.equal(trailer(other, fixture.env), SAFE);
		assert.notEqual(rev(other, fixture.plain), otherHead);
		assert.equal(trailer(fixture.repo, fixture.env), SAFE);
		cleanup(fixture);
	});

	it("does not treat echo of git commit as a commit", () => {
		const fixture = createFixture(SAFE);
		const head = rev(fixture.repo, fixture.env);
		const result = bash(fixture.repo, 'echo "git commit"', fixture.env);
		assert.equal(result.status, 0, result.stderr);
		assert.equal(result.stdout, "git commit\n");
		assert.equal(rev(fixture.repo, fixture.env), head);
		cleanup(fixture);
	});

	it("rejects a token that contains shell metacharacters", () => {
		for (const token of [
			"ac1.bad;touch pwned",
			"ac1.$(touch pwned)",
			"ac1.a|b",
		]) {
			const fixture = createFixture(token);
			const result = bash(
				fixture.repo,
				'git commit --allow-empty -m "unsafe"',
				fixture.env,
			);
			assert.equal(result.status, 0, result.stderr);
			assert.equal(trailer(fixture.repo, fixture.env), "");
			assert.equal(existsSync(join(fixture.repo, "pwned")), false);
			assert.equal(
				logMessage(fixture.repo, fixture.env).includes(token),
				false,
			);
			cleanup(fixture);
		}
	});

	it("accepts acp and acg tokens", () => {
		for (const token of ["acp.Policy_1", "acg.Bundle_1"]) {
			const fixture = createFixture(token);
			const result = bash(
				fixture.repo,
				'git commit --allow-empty -m "prefix"',
				fixture.env,
			);
			assert.equal(result.status, 0, result.stderr);
			assert.equal(trailer(fixture.repo, fixture.env), token);
			cleanup(fixture);
		}
	});

	it("chains an existing commit-msg hook and keeps its failure", () => {
		const fixture = createFixture(SAFE);
		writeHook(
			fixture.repo,
			"commit-msg",
			"#!/bin/sh\nprintf '\\nExisting-Hook: ran\\n' >> \"$1\"\n",
		);
		const ok = bash(
			fixture.repo,
			'git commit --allow-empty -m "chained-hook"',
			fixture.env,
		);
		assert.equal(ok.status, 0, ok.stderr);
		const message = logMessage(fixture.repo, fixture.env);
		assert.match(message, /Existing-Hook: ran/);
		assert.equal(trailer(fixture.repo, fixture.env), SAFE);

		writeHook(
			fixture.repo,
			"commit-msg",
			"#!/bin/sh\necho blocked >&2\nexit 1\n",
		);
		const head = rev(fixture.repo, fixture.env);
		const blocked = bash(
			fixture.repo,
			'git commit --allow-empty -m "blocked"',
			fixture.env,
		);
		assert.notEqual(blocked.status, 0);
		assert.match(blocked.stderr, /blocked/);
		assert.equal(rev(fixture.repo, fixture.env), head);
		cleanup(fixture);
	});

	it("still runs the repo hook when sealing is opted out", () => {
		const fixture = createFixture(SAFE);
		fixture.env.OPENCODE_MERGESEAL = "0";
		writeHook(
			fixture.repo,
			"commit-msg",
			"#!/bin/sh\nprintf '\\nExisting-Hook: ran\\n' >> \"$1\"\n",
		);
		const result = bash(
			fixture.repo,
			'git commit --allow-empty -m "opt-out"',
			fixture.env,
		);
		assert.equal(result.status, 0, result.stderr);
		assert.match(logMessage(fixture.repo, fixture.env), /Existing-Hook: ran/);
		assert.equal(trailer(fixture.repo, fixture.env), "");
		cleanup(fixture);
	});

	it("proxies pre-commit and a configured core.hooksPath", () => {
		const fixture = createFixture(SAFE);
		writeHook(fixture.repo, "pre-commit", "#!/bin/sh\ntouch pre-commit-ran\n");
		const direct = bash(
			fixture.repo,
			'git commit --allow-empty -m "proxy"',
			fixture.env,
		);
		assert.equal(direct.status, 0, direct.stderr);
		assert.equal(existsSync(join(fixture.repo, "pre-commit-ran")), true);

		const configured = createFixture(SAFE);
		const hooks = join(configured.repo, ".githooks");
		mkdirSync(hooks);
		writeFileSync(
			join(hooks, "commit-msg"),
			"#!/bin/sh\nprintf '\\nConfig-Hook: ran\\n' >> \"$1\"\n",
			{ mode: 0o755 },
		);
		chmodSync(join(hooks, "commit-msg"), 0o755);
		must(
			spawnSync("git", ["config", "core.hooksPath", ".githooks"], {
				cwd: configured.repo,
				env: configured.plain,
			}),
		);
		const result = bash(
			configured.repo,
			'git commit --allow-empty -m "config-path"',
			configured.env,
		);
		assert.equal(result.status, 0, result.stderr);
		assert.match(
			logMessage(configured.repo, configured.env),
			/Config-Hook: ran/,
		);
		assert.equal(trailer(configured.repo, configured.env), SAFE);
		cleanup(fixture);
		cleanup(configured);
	});

	it("exits 0 when mergeseal or the key is missing", () => {
		const missingBin = createFixture(SAFE);
		missingBin.env.PATH = "/usr/bin:/bin";
		const noBin = bash(
			missingBin.repo,
			'git commit --allow-empty -m "no-bin"',
			missingBin.env,
		);
		assert.equal(noBin.status, 0, noBin.stderr);
		assert.equal(trailer(missingBin.repo, missingBin.env), "");

		const missingKey = createFixture(SAFE);
		delete missingKey.env.MERGESEAL_KEY;
		delete missingKey.env.MERGESEAL_KEYLESS;
		delete missingKey.env.ACTIONS_ID_TOKEN_REQUEST_URL;
		delete missingKey.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
		const noKey = bash(
			missingKey.repo,
			'git commit --allow-empty -m "no-key"',
			missingKey.env,
		);
		assert.equal(noKey.status, 0, noKey.stderr);
		assert.equal(trailer(missingKey.repo, missingKey.env), "");
		assert.equal(existsSync(missingKey.log), false);

		const broken = createFixture(SAFE, "exit 1\n");
		const failed = bash(
			broken.repo,
			'git commit --allow-empty -m "cli-failed"',
			broken.env,
		);
		assert.equal(failed.status, 0, failed.stderr);
		assert.equal(trailer(broken.repo, broken.env), "");

		const keyless = createFixture(SAFE);
		delete keyless.env.MERGESEAL_KEY;
		keyless.env.MERGESEAL_KEYLESS = "1";
		const sealed = bash(
			keyless.repo,
			'git commit --allow-empty -m "keyless"',
			keyless.env,
		);
		assert.equal(sealed.status, 0, sealed.stderr);
		assert.equal(trailer(keyless.repo, keyless.env), "");
		assert.equal(existsSync(keyless.log), false);

		const actions = createFixture(SAFE);
		delete actions.env.MERGESEAL_KEY;
		actions.env.ACTIONS_ID_TOKEN_REQUEST_URL = "https://example.test/token";
		actions.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN = "token";
		const oidc = bash(
			actions.repo,
			'git commit --allow-empty -m "actions"',
			actions.env,
		);
		assert.equal(oidc.status, 0, oidc.stderr);
		assert.equal(trailer(actions.repo, actions.env), "");
		assert.equal(existsSync(actions.log), false);

		cleanup(missingBin);
		cleanup(missingKey);
		cleanup(broken);
		cleanup(keyless);
		cleanup(actions);
	});
});

type Fixture = {
	readonly root: string;
	readonly repo: string;
	readonly hooks: string;
	readonly log: string;
	readonly env: NodeJS.ProcessEnv;
	readonly plain: NodeJS.ProcessEnv;
};

function createFixture(token: string, body?: string): Fixture {
	const root = mkdtempSync(join(tmpdir(), "mergeseal-opencode-"));
	const repo = join(root, "repo");
	const bin = join(root, "bin");
	const hooks = join(root, "hooks");
	const log = join(root, "mergeseal.log");
	mkdirSync(repo);
	mkdirSync(bin);
	const script = body ?? fakeMergeseal(log, token);
	writeFileSync(join(bin, "mergeseal"), script, { mode: 0o755 });
	chmodSync(join(bin, "mergeseal"), 0o755);
	installSealHooks(hooks);
	const plain = baseEnv(bin);
	const env: NodeJS.ProcessEnv = { ...plain };
	const injected: Record<string, string | undefined> = {};
	for (const [key, value] of Object.entries(env)) {
		injected[key] = value;
	}
	assert.equal(injectGitHooksPath(injected, hooks), true);
	for (const [key, value] of Object.entries(injected)) {
		if (value === undefined) {
			delete env[key];
		} else {
			env[key] = value;
		}
	}
	initRepo(repo, plain);
	return { root, repo, hooks, log, env, plain };
}

function fakeMergeseal(log: string, token: string): string {
	return `#!/bin/sh
printf '%s\\n' "$@" > ${shellQuote(log)}
[ "$1" = portable ] && [ "$2" = hook ] && [ "$3" = emit ] || exit 2
shift 3
host=
agent=
issued=
fresh=
exp=
while [ "$#" -gt 0 ]; do
	case "$1" in
	--host) host=\${2:-}; shift 2 ;;
	--agent-id) agent=\${2:-}; shift 2 ;;
	--issued-at) issued=\${2:-}; shift 2 ;;
	--fresh-until) fresh=\${2:-}; shift 2 ;;
	--expires-at) exp=\${2:-}; shift 2 ;;
	*) exit 2 ;;
	esac
done
[ "$host" = cli ] || exit 2
[ "$agent" = opencode ] || exit 2
case "$issued" in "" | *[!0-9]*) exit 2 ;; esac
case "$fresh" in "" | *[!0-9]*) exit 2 ;; esac
case "$exp" in "" | *[!0-9]*) exit 2 ;; esac
[ "$fresh" -eq "$((issued + 86400000))" ] || exit 2
[ "$exp" -eq "$((issued + 604800000))" ] || exit 2
[ -n "\${MERGESEAL_KEY:-}" ] || exit 2
printf '%s\\n' ${shellQuote(token)}
`;
}

function assertEmitArgs(log: string): void {
	const args = log.split("\n").filter((line) => line.length > 0);
	assert.deepEqual(args.slice(0, 3), ["portable", "hook", "emit"]);
	const flags = new Map<string, string>();
	for (let index = 3; index < args.length; index += 2) {
		const name = args[index];
		const value = args[index + 1];
		assert.equal(name?.startsWith("--"), true);
		assert.notEqual(name, "--key");
		assert.equal(value !== undefined && !value.startsWith("--"), true);
		flags.set(name ?? "", value ?? "");
	}
	assert.equal(flags.get("--host"), "cli");
	assert.equal(flags.get("--agent-id"), "opencode");
	const issued = Number(flags.get("--issued-at"));
	assert.equal(Number.isSafeInteger(issued), true);
	assert.equal(Number(flags.get("--fresh-until")), issued + 86_400_000);
	assert.equal(Number(flags.get("--expires-at")), issued + 604_800_000);
	assert.equal(flags.size, 5);
}

function shellQuote(value: string): string {
	return `'${value.replaceAll("'", "'\\''")}'`;
}

function baseEnv(bin: string): NodeJS.ProcessEnv {
	const env: NodeJS.ProcessEnv = { ...process.env };
	for (const key of Object.keys(env)) {
		if (
			key === "GIT_CONFIG_COUNT" ||
			key.startsWith("GIT_CONFIG_KEY_") ||
			key.startsWith("GIT_CONFIG_VALUE_") ||
			key === "MERGESEAL_KEY" ||
			key === "MERGESEAL_KEYLESS" ||
			key === "MERGESEAL_AGENT_ID" ||
			key === "MERGESEAL_HOOKS_DIR" ||
			key === "MERGESEAL_PREVIOUS_HOOKS" ||
			key === "OPENCODE_MERGESEAL" ||
			key === "ACTIONS_ID_TOKEN_REQUEST_URL" ||
			key === "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
		) {
			delete env[key];
		}
	}
	env.PATH = `${bin}:${env.PATH ?? "/usr/bin:/bin"}`;
	env.GIT_AUTHOR_NAME = "MergeSeal";
	env.GIT_AUTHOR_EMAIL = "team@mergeseal.dev";
	env.GIT_COMMITTER_NAME = "MergeSeal";
	env.GIT_COMMITTER_EMAIL = "team@mergeseal.dev";
	env.GIT_CONFIG_NOSYSTEM = "1";
	env.GIT_CONFIG_GLOBAL = "/dev/null";
	env.GIT_TERMINAL_PROMPT = "0";
	env.MERGESEAL_KEY = "test-key";
	return env;
}

function initRepo(repo: string, env: NodeJS.ProcessEnv): void {
	must(spawnSync("git", ["init", "-b", "main"], { cwd: repo, env }));
	must(
		spawnSync("git", ["config", "user.name", "MergeSeal"], { cwd: repo, env }),
	);
	must(
		spawnSync("git", ["config", "user.email", "team@mergeseal.dev"], {
			cwd: repo,
			env,
		}),
	);
	must(
		spawnSync("git", ["config", "commit.gpgsign", "false"], { cwd: repo, env }),
	);
	must(
		spawnSync("git", ["commit", "--allow-empty", "-m", "init"], {
			cwd: repo,
			env,
		}),
	);
}

function writeHook(repo: string, name: string, source: string): void {
	const dir = join(repo, ".git", "hooks");
	mkdirSync(dir, { recursive: true });
	const path = join(dir, name);
	writeFileSync(path, source, { mode: 0o755 });
	chmodSync(path, 0o755);
}

function bash(
	cwd: string,
	script: string,
	env: NodeJS.ProcessEnv,
): { status: number | null; stdout: string; stderr: string } {
	const result = spawnSync("bash", ["-lc", script], {
		cwd,
		env,
		encoding: "utf8",
	});
	return {
		status: result.status,
		stdout: result.stdout,
		stderr: result.stderr,
	};
}

function trailer(repo: string, env: NodeJS.ProcessEnv): string {
	const result = spawnSync(
		"git",
		["log", "-1", `--format=%(trailers:key=${TRAILER_KEY},valueonly)`],
		{ cwd: repo, env, encoding: "utf8" },
	);
	assert.equal(result.status, 0, result.stderr);
	return result.stdout.trim();
}

function logMessage(repo: string, env: NodeJS.ProcessEnv): string {
	const result = spawnSync("git", ["log", "-1", "--format=%B"], {
		cwd: repo,
		env,
		encoding: "utf8",
	});
	assert.equal(result.status, 0, result.stderr);
	return result.stdout;
}

function rev(repo: string, env: NodeJS.ProcessEnv): string {
	const result = spawnSync("git", ["rev-parse", "HEAD"], {
		cwd: repo,
		env,
		encoding: "utf8",
	});
	assert.equal(result.status, 0, result.stderr);
	return result.stdout.trim();
}

function must(result: ReturnType<typeof spawnSync>): void {
	assert.equal(
		result.status,
		0,
		result.stderr?.toString() ?? result.stdout?.toString(),
	);
}

function cleanup(fixture: Fixture): void {
	rmSync(fixture.root, { recursive: true, force: true });
}

/**
 * Opt-in init: merge, idempotency, dry-run, and uninstall for every host.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { describe, it } from "node:test";

import { keyPairFromSeed } from "mergeseal/v1.1";

import {
	mergeMarkedBlock,
	removeMarkedBlock,
	runSealInit,
	type SealTarget,
} from "../dist/init-seal.js";

const cli = new URL("../dist/cli.js", import.meta.url);
const pair = keyPairFromSeed(Uint8Array.from({ length: 32 }, (_, i) => i + 1));

type Run = {
	status: number | null;
	stdout: string;
	stderr: string;
	body: Record<string, unknown>;
};

function tempRepo(): string {
	return mkdtempSync(join(tmpdir(), "mergeseal-seal-"));
}

function gitRepo(): string {
	const repo = tempRepo();
	const git = spawnSync("git", ["init"], { cwd: repo, encoding: "utf8" });
	assert.equal(git.status, 0, git.stderr);
	return repo;
}

function run(repo: string, args: readonly string[], input?: string): Run {
	const result = spawnSync(
		process.execPath,
		[cli.pathname, ...args, "--repo", repo, "--json"],
		{ encoding: "utf8", input },
	);
	let body: Record<string, unknown> = {};
	if (result.stdout.trim().startsWith("{")) {
		body = JSON.parse(result.stdout) as Record<string, unknown>;
	}
	return {
		status: result.status,
		stdout: result.stdout,
		stderr: result.stderr,
		body,
	};
}

function text(repo: string, rel: string): string {
	return readFileSync(join(repo, rel), "utf8");
}

function snapshot(repo: string): Record<string, string> {
	const out: Record<string, string> = {};
	const walk = (dir: string): void => {
		for (const name of readdirSync(dir)) {
			const abs = join(dir, name);
			if (statSync(abs).isDirectory()) {
				walk(abs);
				continue;
			}
			out[relative(repo, abs)] = readFileSync(abs, "utf8");
		}
	};
	walk(repo);
	return out;
}

describe("marked git hook block", () => {
	const foreign = "#!/bin/sh\necho keep-git\nexec /usr/bin/true\n";

	it("inserts before exec and stays idempotent", () => {
		const once = mergeMarkedBlock(foreign, ["echo seal"]);
		const twice = mergeMarkedBlock(once, ["echo seal"]);
		assert.equal(twice, once);
		assert.match(once, /echo keep-git\n# mergeseal:begin local-seal/);
		assert.match(once, /# mergeseal:end local-seal\nexec \/usr\/bin\/true\n/);
		assert.equal(once.split("# mergeseal:begin").length, 2);
	});

	it("removes only the marked block", () => {
		const once = mergeMarkedBlock(foreign, ["echo seal"]);
		const removed = removeMarkedBlock(once);
		assert.equal(removed.changed, true);
		assert.equal(removed.empty, false);
		assert.equal(removed.text, foreign);
	});
});

describe("init sealing", () => {
	it("installs each target idempotently and keeps foreign config", () => {
		const repo = gitRepo();
		mkdirSync(join(repo, ".cursor"), { recursive: true });
		mkdirSync(join(repo, ".claude"), { recursive: true });
		mkdirSync(join(repo, ".codex"), { recursive: true });
		writeFileSync(
			join(repo, ".cursor", "hooks.json"),
			`${JSON.stringify(
				{
					version: 1,
					hooks: {
						stop: [{ command: "/usr/bin/true" }],
						beforeShellExecution: [{ command: "echo keep-cursor" }],
					},
				},
				null,
				"\t",
			)}\n`,
		);
		writeFileSync(
			join(repo, ".cursor", "mcp.json"),
			`${JSON.stringify(
				{ mcpServers: { other: { command: "echo", args: ["keep-cursor"] } } },
				null,
				"\t",
			)}\n`,
		);
		writeFileSync(
			join(repo, ".claude", "settings.json"),
			`${JSON.stringify(
				{
					permissions: { allow: ["Bash"] },
					hooks: {
						Stop: [
							{
								hooks: [{ type: "command", command: "echo keep-claude" }],
							},
						],
						PostToolUse: [
							{ hooks: [{ type: "command", command: "echo keep-post" }] },
						],
					},
				},
				null,
				"\t",
			)}\n`,
		);
		writeFileSync(
			join(repo, ".mcp.json"),
			`${JSON.stringify(
				{ mcpServers: { other: { command: "echo", args: ["keep-claude"] } } },
				null,
				"\t",
			)}\n`,
		);
		writeFileSync(
			join(repo, ".codex", "config.toml"),
			'model = "local"\n\n[mcp_servers.other]\ncommand = "echo"\nargs = ["keep-codex"]\n\n[[hooks.stop]]\ncommand = "/usr/bin/true"\n',
		);
		writeFileSync(
			join(repo, ".git", "hooks", "commit-msg"),
			"#!/bin/sh\necho keep-git\nexec /usr/bin/true\n",
		);

		const flags: Record<SealTarget, string> = {
			"claude-code": "--claude-code",
			cursor: "--cursor",
			codex: "--codex",
			"git-hook": "--git-hook",
		};
		for (const target of Object.keys(flags) as SealTarget[]) {
			const flag = flags[target];
			if (flag === undefined) {
				throw new Error(`missing flag ${target}`);
			}
			const first = run(repo, ["init", flag]);
			assert.equal(first.status, 0, first.stderr);
			assert.equal(first.body.ok, true);
			assert.equal(first.body.network, false);
			assert.deepEqual(first.body.targets, [target]);
			const before = snapshot(repo);
			const second = run(repo, ["init", flag]);
			assert.equal(second.status, 0, second.stderr);
			assert.deepEqual(second.body.wrote, []);
			assert.deepEqual(snapshot(repo), before);
		}

		const hooks = JSON.parse(text(repo, ".cursor/hooks.json")) as {
			hooks: { stop: { command: string }[]; beforeShellExecution: unknown[] };
		};
		assert.equal(hooks.hooks.stop[0]?.command, "/usr/bin/true");
		assert.equal(hooks.hooks.stop.length, 2);
		assert.equal(hooks.hooks.beforeShellExecution.length, 1);
		const cursorMcp = JSON.parse(text(repo, ".cursor/mcp.json")) as {
			mcpServers: Record<string, { command: string; args: string[] }>;
		};
		assert.equal(cursorMcp.mcpServers.other?.command, "echo");
		assert.deepEqual(cursorMcp.mcpServers.mergeseal?.args.slice(-1), ["mcp"]);
		assert.equal(cursorMcp.mcpServers.mergeseal?.command, process.execPath);

		const settings = JSON.parse(text(repo, ".claude/settings.json")) as {
			permissions: { allow: string[] };
			hooks: { Stop: unknown[]; PostToolUse: unknown[] };
		};
		assert.deepEqual(settings.permissions.allow, ["Bash"]);
		assert.equal(settings.hooks.Stop.length, 2);
		assert.equal(settings.hooks.PostToolUse.length, 1);
		const claudeMcp = JSON.parse(text(repo, ".mcp.json")) as {
			mcpServers: Record<string, { args: string[] }>;
		};
		assert.deepEqual(claudeMcp.mcpServers.other?.args, ["keep-claude"]);
		assert.ok(claudeMcp.mcpServers.mergeseal);

		const toml = text(repo, ".codex/config.toml");
		assert.match(toml, /keep-codex/);
		assert.match(toml, /command = "\/usr\/bin\/true"/);
		assert.equal(toml.split("[mcp_servers.mergeseal]").length, 2);
		assert.equal(toml.split("mergeseal-seal.sh").length, 2);

		const hook = text(repo, ".git/hooks/commit-msg");
		assert.match(hook, /echo keep-git/);
		assert.match(hook, /exec \/usr\/bin\/true/);
		assert.equal(hook.split("# mergeseal:begin").length, 2);
		assert.ok(statSync(join(repo, ".git/hooks/commit-msg")).mode & 0o111);

		const dry = snapshot(repo);
		const preview = run(repo, ["init", "--dry-run", "--cursor"]);
		assert.equal(preview.status, 0, preview.stderr);
		assert.equal(preview.body.dryRun, true);
		assert.deepEqual(snapshot(repo), dry);

		for (const target of Object.keys(flags) as SealTarget[]) {
			const flag = flags[target];
			if (flag === undefined) {
				throw new Error(`missing flag ${target}`);
			}
			const removed = run(repo, ["init", "--uninstall", flag]);
			assert.equal(removed.status, 0, removed.stderr);
			assert.equal(removed.body.next, "npx mergeseal init");
			const again = run(repo, ["init", "--uninstall", flag]);
			assert.equal(again.status, 0, again.stderr);
			assert.deepEqual(again.body.removed, []);
		}

		const leftHooks = JSON.parse(text(repo, ".cursor/hooks.json")) as {
			hooks: { stop: { command: string }[]; beforeShellExecution: unknown[] };
		};
		assert.deepEqual(
			leftHooks.hooks.stop.map((item) => item.command),
			["/usr/bin/true"],
		);
		assert.equal(leftHooks.hooks.beforeShellExecution.length, 1);
		const leftMcp = JSON.parse(text(repo, ".cursor/mcp.json")) as {
			mcpServers: Record<string, unknown>;
		};
		assert.equal(leftMcp.mcpServers.mergeseal, undefined);
		assert.ok(leftMcp.mcpServers.other);
		const leftSettings = JSON.parse(text(repo, ".claude/settings.json")) as {
			permissions: { allow: string[] };
			hooks: {
				Stop: { hooks: { command: string }[] }[];
				PostToolUse: unknown[];
			};
		};
		assert.deepEqual(leftSettings.permissions.allow, ["Bash"]);
		assert.equal(leftSettings.hooks.Stop.length, 1);
		assert.equal(
			leftSettings.hooks.Stop[0]?.hooks[0]?.command,
			"echo keep-claude",
		);
		const leftToml = text(repo, ".codex/config.toml");
		assert.equal(leftToml.includes("mergeseal"), false);
		assert.match(leftToml, /keep-codex/);
		assert.match(leftToml, /\/usr\/bin\/true/);
		const leftHook = text(repo, ".git/hooks/commit-msg");
		assert.equal(leftHook, "#!/bin/sh\necho keep-git\nexec /usr/bin/true\n");
		assert.equal(
			existsSync(join(repo, ".cursor/hooks/mergeseal-seal.sh")),
			false,
		);
		assert.equal(existsSync(join(repo, ".mergeseal/git-seal.mjs")), false);
	});

	it("refuses invalid JSON and writes nothing", () => {
		const repo = tempRepo();
		mkdirSync(join(repo, ".cursor"), { recursive: true });
		writeFileSync(join(repo, ".cursor/hooks.json"), "{");
		assert.throws(
			() =>
				runSealInit({
					repo,
					targets: ["cursor"],
					yes: false,
					uninstall: false,
					dryRun: false,
				}),
			/is not JSON/u,
		);
		assert.equal(text(repo, ".cursor/hooks.json"), "{");
		assert.equal(existsSync(join(repo, ".cursor/mcp.json")), false);
		const cliRun = run(repo, ["init", "--cursor"]);
		assert.equal(cliRun.status, 2);
		assert.equal(cliRun.body.exit, 2);
		assert.equal(text(repo, ".cursor/hooks.json"), "{");
	});

	it("detects hosts with --yes and does not prompt", () => {
		const empty = tempRepo();
		const none = run(empty, ["init", "--yes"]);
		assert.equal(none.status, 0, none.stderr);
		assert.deepEqual(none.body.detected, []);
		assert.deepEqual(none.body.targets, []);
		assert.deepEqual(none.body.wrote, []);
		assert.equal(readdirSync(empty).length, 0);

		const repo = gitRepo();
		mkdirSync(join(repo, ".cursor"));
		mkdirSync(join(repo, ".claude"));
		mkdirSync(join(repo, ".codex"));
		const all = run(repo, ["init", "--yes"]);
		assert.deepEqual(all.body.targets, [
			"claude-code",
			"cursor",
			"codex",
			"git-hook",
		]);
		const codexRepo = tempRepo();
		const only = run(codexRepo, ["init", "--yes", "--codex"]);
		assert.equal(only.status, 0, only.stderr);
		assert.deepEqual(only.body.targets, ["codex"]);
		assert.equal(existsSync(join(codexRepo, ".cursor")), false);
		assert.equal(existsSync(join(codexRepo, ".codex/config.toml")), true);
	});

	it("reads an interactive answer and skips a dry-run write", () => {
		const repo = gitRepo();
		mkdirSync(join(repo, ".cursor"));
		const chosen = run(repo, ["init", "--interactive"], "cursor\n");
		assert.equal(chosen.status, 0, chosen.stderr);
		assert.deepEqual(chosen.body.targets, ["cursor"]);
		assert.equal(existsSync(join(repo, ".git/hooks/commit-msg")), false);
		const before = snapshot(repo);
		const dry = run(repo, ["init", "--dry-run", "--git-hook"]);
		assert.equal(dry.body.dryRun, true);
		assert.deepEqual(snapshot(repo), before);
		const none = run(tempRepo(), ["init", "--interactive"], "none\n");
		assert.deepEqual(none.body.targets, []);
		assert.deepEqual(none.body.wrote, []);
		const bad = run(tempRepo(), ["init", "--interactive"], "nope\n");
		assert.equal(bad.status, 2);
		assert.match(String(bad.body.error), /unknown target nope/);
	});

	it("seals from each installed hook and skips when the key is unset", () => {
		const repo = gitRepo();
		const installed = run(repo, [
			"init",
			"--cursor",
			"--claude-code",
			"--codex",
			"--git-hook",
		]);
		assert.equal(installed.status, 0, installed.stderr);
		const hosts: ReadonlyArray<{
			script: string;
			payload: Record<string, string>;
		}> = [
			{
				script: ".cursor/hooks/mergeseal-seal.sh",
				payload: { composerId: "comp-1", prompt: "secret-prompt" },
			},
			{
				script: ".claude/hooks/mergeseal-seal.sh",
				payload: { sessionId: "sess-1", transcript_path: "secret-prompt" },
			},
			{
				script: ".codex/hooks/mergeseal-seal.sh",
				payload: { threadId: "thread-1", prompt: "secret-prompt" },
			},
		];
		for (const host of hosts) {
			const script = join(repo, host.script);
			const skipped = spawnSync(script, [], {
				encoding: "utf8",
				input: JSON.stringify(host.payload),
				env: envWithoutKey(),
			});
			assert.equal(skipped.status, 0, skipped.stderr);
			const sealed = spawnSync(script, [], {
				encoding: "utf8",
				input: JSON.stringify(host.payload),
				env: { ...process.env, MERGESEAL_KEY: pair.privateKey },
			});
			assert.equal(sealed.status, 0, sealed.stderr);
			assert.equal(sealed.stderr.includes(pair.privateKey), false);
			const last = text(repo, ".mergeseal/last-seal.json");
			assert.equal(last.includes("secret-prompt"), false);
			assert.equal(last.includes(pair.privateKey), false);
			assert.match(last, /"network":false/);
			assert.match(last, /"token":"ac1\./);
		}
		const bad = spawnSync(join(repo, ".cursor/hooks/mergeseal-seal.sh"), [], {
			encoding: "utf8",
			input: JSON.stringify({ composerId: "not a token" }),
			env: { ...process.env, MERGESEAL_KEY: pair.privateKey },
		});
		assert.equal(bad.status, 0, bad.stderr);

		const message = join(repo, "COMMIT_EDITMSG");
		writeFileSync(message, "seal the change\n");
		const hook = join(repo, ".git/hooks/commit-msg");
		const skipped = spawnSync(hook, [message], {
			encoding: "utf8",
			env: envWithoutKey(),
		});
		assert.equal(skipped.status, 0, skipped.stderr);
		assert.equal(readFileSync(message, "utf8"), "seal the change\n");
		const sealed = spawnSync(hook, [message], {
			encoding: "utf8",
			env: { ...process.env, MERGESEAL_KEY: pair.privateKey },
		});
		assert.equal(sealed.status, 0, sealed.stderr);
		assert.equal(sealed.stderr.includes(pair.privateKey), false);
		const body = readFileSync(message, "utf8");
		assert.equal(body.includes(pair.privateKey), false);
		assert.equal(countTrailer(body), 1);
		const again = spawnSync(hook, [message], {
			encoding: "utf8",
			env: { ...process.env, MERGESEAL_KEY: pair.privateKey },
		});
		assert.equal(again.status, 0, again.stderr);
		assert.equal(countTrailer(readFileSync(message, "utf8")), 1);
	});
});

function envWithoutKey(): NodeJS.ProcessEnv {
	const env = { ...process.env };
	delete env.MERGESEAL_KEY;
	return env;
}

function countTrailer(message: string): number {
	return message.split("Agent-Certificate-Portable:").length - 1;
}

/**
 * Regressions for the five init and MCP review findings.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable, Writable } from "node:stream";
import { describe, it } from "node:test";

import { keyPairFromSeed } from "mergeseal/v1.1";

import { legacyAfterEmptyPrompt } from "../dist/init-seal.js";
import { serveMcp } from "../dist/mcp.js";

const cli = new URL("../dist/cli.js", import.meta.url);
const pair = keyPairFromSeed(Uint8Array.from({ length: 32 }, (_, i) => i + 1));

function tempRepo(): string {
	return mkdtempSync(join(tmpdir(), "mergeseal-bugbot-"));
}

function run(
	repo: string,
	args: readonly string[],
): {
	status: number | null;
	stdout: string;
	stderr: string;
} {
	const result = spawnSync(
		process.execPath,
		[cli.pathname, ...args, "--repo", repo, "--json"],
		{ encoding: "utf8" },
	);
	return {
		status: result.status,
		stdout: result.stdout,
		stderr: result.stderr,
	};
}

describe("init and mcp regressions", () => {
	it("writes the Cursor rule and skill when a terminal init gets an empty answer", () => {
		assert.equal(
			legacyAfterEmptyPrompt({
				explicitInteractive: false,
				requested: 0,
				yes: false,
				uninstall: false,
				dryRun: false,
				answer: "",
			}),
			true,
		);
		assert.equal(
			legacyAfterEmptyPrompt({
				explicitInteractive: false,
				requested: 0,
				yes: false,
				uninstall: false,
				dryRun: false,
				answer: "none",
			}),
			true,
		);
		assert.equal(
			legacyAfterEmptyPrompt({
				explicitInteractive: false,
				requested: 0,
				yes: false,
				uninstall: false,
				dryRun: false,
				answer: "cursor",
			}),
			false,
		);
		const repo = tempRepo();
		const tty = runOnTty(repo, "\n");
		assert.equal(tty.status, 0, tty.output);
		assert.equal(existsSync(join(repo, ".cursor/rules/mergeseal.mdc")), true);
		assert.equal(
			existsSync(join(repo, ".cursor/skills/mergeseal/SKILL.md")),
			true,
		);
	});

	it("uninstalls editor entries when the directory has no git repository", () => {
		const repo = tempRepo();
		mkdirSync(join(repo, ".cursor"), { recursive: true });
		writeFileSync(
			join(repo, ".cursor/mcp.json"),
			`${JSON.stringify({ mcpServers: { other: { command: "echo", args: ["keep"] } } })}\n`,
		);
		const installed = run(repo, [
			"init",
			"--cursor",
			"--claude-code",
			"--codex",
		]);
		assert.equal(installed.status, 0, installed.stderr);
		assert.equal(
			existsSync(join(repo, ".cursor/hooks/mergeseal-seal.sh")),
			true,
		);
		const removed = run(repo, ["init", "--uninstall"]);
		assert.equal(removed.status, 0, removed.stderr);
		assert.equal(
			existsSync(join(repo, ".cursor/hooks/mergeseal-seal.sh")),
			false,
		);
		assert.equal(
			existsSync(join(repo, ".claude/hooks/mergeseal-seal.sh")),
			false,
		);
		assert.equal(
			existsSync(join(repo, ".codex/hooks/mergeseal-seal.sh")),
			false,
		);
		const mcp = JSON.parse(
			readFileSync(join(repo, ".cursor/mcp.json"), "utf8"),
		) as {
			mcpServers: Record<string, unknown>;
		};
		assert.equal(mcp.mcpServers.mergeseal, undefined);
		assert.ok(mcp.mcpServers.other);
		const blocked = run(tempRepo(), ["init", "--git-hook"]);
		assert.equal(blocked.status, 2);
		const body = JSON.parse(blocked.stdout) as { error?: string };
		assert.match(body.error ?? "", /git repository/);
	});

	it("deletes git-seal.mjs on uninstall when .git is missing", () => {
		const repo = tempRepo();
		const script = join(repo, ".mergeseal", "git-seal.mjs");
		mkdirSync(join(repo, ".mergeseal"));
		writeFileSync(script, "export {}\n");
		const removed = run(repo, ["init", "--uninstall"]);
		assert.equal(removed.status, 0, removed.stderr);
		assert.equal(existsSync(script), false);
		assert.equal(existsSync(join(repo, ".git")), false);
	});

	it("installs the commit-msg hook in the common git dir for a worktree gitdir file", () => {
		const root = tempRepo();
		const common = join(root, "common.git");
		const worktreeGit = join(common, "worktrees", "feature");
		const checkout = join(root, "checkout");
		mkdirSync(worktreeGit, { recursive: true });
		mkdirSync(checkout);
		writeFileSync(join(worktreeGit, "commondir"), "../..\n");
		writeFileSync(join(checkout, ".git"), `gitdir: ${worktreeGit}\n`);
		const installed = run(checkout, ["init", "--git-hook"]);
		assert.equal(installed.status, 0, installed.stderr);
		const hook = join(common, "hooks", "commit-msg");
		assert.equal(existsSync(hook), true);
		assert.equal(existsSync(join(worktreeGit, "hooks", "commit-msg")), false);
		assert.match(readFileSync(hook, "utf8"), /mergeseal:begin local-seal/);
	});

	it("passes MERGESEAL_KEY through the environment, not argv", () => {
		const repo = tempRepo();
		mkdirSync(join(repo, ".git"));
		const installed = run(repo, ["init", "--cursor", "--git-hook"]);
		assert.equal(installed.status, 0, installed.stderr);
		for (const rel of [
			".cursor/hooks/mergeseal-seal.mjs",
			".mergeseal/git-seal.mjs",
		]) {
			const source = readFileSync(join(repo, rel), "utf8");
			assert.equal(source.includes("--key"), false, rel);
			assert.equal(source.includes(pair.privateKey), false, rel);
			assert.match(source, /MERGESEAL_KEY: key/);
		}
		const emitted = spawnSync(
			process.execPath,
			[
				cli.pathname,
				"portable",
				"hook",
				"emit",
				"--host",
				"cli",
				"--agent-id",
				"local",
				"--issued-at",
				"1000",
				"--fresh-until",
				"5000",
				"--expires-at",
				"9000",
				"--json",
			],
			{
				encoding: "utf8",
				env: { ...process.env, MERGESEAL_KEY: pair.privateKey },
			},
		);
		assert.equal(emitted.status, 0, emitted.stderr);
		assert.equal(emitted.stdout.includes(pair.privateKey), false);
		assert.equal(emitted.stderr.includes(pair.privateKey), false);
		const body = JSON.parse(emitted.stdout) as { token?: string };
		assert.match(body.token ?? "", /^ac1\./u);
		const sealed = spawnSync(
			join(repo, ".cursor/hooks/mergeseal-seal.sh"),
			[],
			{
				encoding: "utf8",
				input: JSON.stringify({
					composerId: "comp-1",
					prompt: "secret-prompt",
				}),
				env: { ...process.env, MERGESEAL_KEY: pair.privateKey },
			},
		);
		assert.equal(sealed.status, 0, sealed.stderr);
		assert.equal(sealed.stderr.includes(pair.privateKey), false);
		const last = readFileSync(join(repo, ".mergeseal/last-seal.json"), "utf8");
		assert.equal(last.includes(pair.privateKey), false);
		assert.equal(last.includes("secret-prompt"), false);
		assert.match(last, /"token":"ac1\./u);
	});

	it("flushes the last JSON-RPC reply before exiting", async () => {
		const events: string[] = [];
		const output = new Writable({
			write(chunk, _encoding, callback) {
				const text = chunk.toString();
				events.push(`queued:${text}`);
				setImmediate(() => {
					events.push(`flushed:${text}`);
					callback();
				});
			},
		});
		const input = Readable.from([
			`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" })}\n`,
		]);
		const code = await Promise.race([
			new Promise<number>((resolve) => {
				serveMcp(input, output, (status) => {
					events.push(`exit:${status}`);
					resolve(status);
				});
			}),
			new Promise<number>((_resolve, reject) => {
				setTimeout(() => reject(new Error("mcp did not exit")), 2000);
			}),
		]);
		assert.equal(code, 0);
		const exitAt = events.findIndex((event) => event.startsWith("exit:"));
		const flushed = events.findIndex(
			(event) => event.startsWith("flushed:") && event.includes('"id":1'),
		);
		assert.ok(flushed !== -1 && exitAt !== -1 && flushed < exitAt);
	});
});

function runOnTty(
	repo: string,
	answer: string,
): {
	status: number | null;
	output: string;
} {
	const result = spawnSync(
		"python3",
		[
			"-c",
			`import os, pty, select, subprocess, sys, time
node, cli, repo, answer = sys.argv[1:5]
master, slave = pty.openpty()
proc = subprocess.Popen(
    [node, cli, "init", "--repo", repo, "--json"],
    stdin=slave,
    stdout=slave,
    stderr=slave,
    close_fds=True,
)
os.close(slave)
os.write(master, answer.encode())
buf = bytearray()
end = time.time() + 8
while time.time() < end and proc.poll() is None:
    ready, _, _ = select.select([master], [], [], 0.2)
    if not ready:
        continue
    try:
        chunk = os.read(master, 8192)
    except OSError:
        break
    if not chunk:
        break
    buf.extend(chunk)
while True:
    ready, _, _ = select.select([master], [], [], 0.1)
    if not ready:
        break
    try:
        chunk = os.read(master, 8192)
    except OSError:
        break
    if not chunk:
        break
    buf.extend(chunk)
code = proc.wait(timeout=2)
os.close(master)
sys.stdout.buffer.write(buf)
raise SystemExit(0 if code is None else code)
`,
			process.execPath,
			cli.pathname,
			repo,
			answer,
		],
		{ encoding: "utf8" },
	);
	return {
		status: result.status,
		output: `${result.stdout}\n${result.stderr}`,
	};
}

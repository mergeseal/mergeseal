/**
 * Local command runner for the enforcing gate.
 * Output stays on this machine. Callers keep the exit code.
 * A commit check runs in a detached worktree of that commit, not the
 * caller's current checkout. The hook tests a checkout of the index.
 */

import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export function runCommand(
	repo: string,
	command: string,
): { readonly exitCode: number; readonly stdout: string } {
	const result = spawnSync(command, {
		cwd: repo,
		shell: true,
		encoding: "utf8",
		timeout: 10 * 60 * 1000,
	});
	return {
		exitCode: result.status ?? 1,
		stdout: result.stdout ?? "",
	};
}

export function runCommandAtRevision(
	repo: string,
	rev: string,
	command: string,
): { readonly exitCode: number; readonly stdout: string } {
	const parent = mkdtempSync(join(tmpdir(), "agent-cert-tree-"));
	const dir = join(parent, "tree");
	const added = spawnSync(
		"git",
		["worktree", "add", "--detach", "--quiet", dir, rev],
		{ cwd: repo, encoding: "utf8" },
	);
	if (added.status !== 0) {
		rmSync(parent, { recursive: true, force: true });
		return { exitCode: 1, stdout: "" };
	}
	try {
		return runCommand(dir, command);
	} finally {
		spawnSync("git", ["worktree", "remove", "--force", dir], {
			cwd: repo,
			encoding: "utf8",
		});
		rmSync(parent, { recursive: true, force: true });
	}
}

/**
 * OpenCode plugin.
 *
 * OpenCode 2 loads the default export, a plain `{ id, setup }` object. A function
 * default is rejected, and a `server` key on that object skips `setup`
 * (anomalyco/opencode#50590, #52321). OpenCode 1 imports the function from
 * "mergeseal-opencode/v1" in a local plugin file. That subpath is not a
 * plugin id: OpenCode reads a slash in `plugins` as a GitHub repo.
 *
 * Neither path edits the shell command. The TUI permission dialog stays on the
 * command that runs.
 */

import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { injectGitHooksPath } from "./git-config.js";
import { installSealHooks } from "./hooks.js";

export const PLUGIN_ID = "mergeseal-opencode";

export type ShellEnvInput = {
	readonly cwd?: string;
	readonly sessionID?: string;
	readonly callID?: string;
};

export type ShellEnvOutput = {
	env: Record<string, string | undefined>;
};

export type PluginHooks = {
	readonly "shell.env": (
		input: ShellEnvInput,
		output: ShellEnvOutput,
	) => Promise<void> | void;
	readonly dispose?: () => Promise<void> | void;
};

export type ShellCreateBefore = {
	command: string;
	cwd: string;
	timeout: number;
	shell: string;
	env: Record<string, string | undefined>;
};

export type OpenCodeContext = {
	readonly shell?: {
		readonly hook: (
			name: "create.before",
			callback: (event: ShellCreateBefore) => Promise<void> | void,
		) => Promise<unknown>;
	};
};

let hooksDir: string | undefined;

export function applyShellEnv(env: Record<string, string | undefined>): void {
	injectGitHooksPath(env, sealHooksDirectory());
}

export function sealHooksDirectory(): string {
	if (hooksDir !== undefined && existsSync(join(hooksDir, "dispatch"))) {
		return hooksDir;
	}
	const dir = mkdtempSync(join(tmpdir(), "mergeseal-opencode-"));
	try {
		installSealHooks(dir);
	} catch (error) {
		rmSync(dir, { recursive: true, force: true });
		throw error;
	}
	hooksDir = dir;
	return dir;
}

export function releaseSealHooks(): void {
	if (hooksDir === undefined) {
		return;
	}
	rmSync(hooksDir, { recursive: true, force: true });
	hooksDir = undefined;
}

async function createHooks(): Promise<PluginHooks> {
	return {
		"shell.env"(_input, output) {
			try {
				applyShellEnv(output.env);
			} catch {
				// A missing temp directory must not fail the OpenCode tool call.
			}
		},
		dispose() {
			releaseSealHooks();
		},
	};
}

export async function Plugin(): Promise<PluginHooks> {
	return createHooks();
}

async function setup(ctx: OpenCodeContext): Promise<() => void> {
	const shell = ctx.shell;
	if (shell !== undefined) {
		await shell.hook("create.before", (event) => {
			try {
				applyShellEnv(event.env);
			} catch {
				// Same rule as shell.env: leave the command alone and continue.
			}
		});
	}
	return () => {
		releaseSealHooks();
	};
}

const plugin = {
	id: PLUGIN_ID,
	setup,
};

export default plugin;

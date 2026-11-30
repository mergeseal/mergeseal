/**
 * Append `core.hooksPath` through Git's `GIT_CONFIG_COUNT` pairs.
 * Existing pairs stay in place. A later pair wins, which is how Git applies them.
 */

const COUNT = "GIT_CONFIG_COUNT";
const HOOKS_DIR = "MERGESEAL_HOOKS_DIR";
const PREVIOUS = "MERGESEAL_PREVIOUS_HOOKS";

export function injectGitHooksPath(
	env: Record<string, string | undefined>,
	hooksDir: string,
): boolean {
	const count = readCount(env[COUNT]);
	if (count === undefined) {
		return false;
	}
	for (let index = 0; index < count; index += 1) {
		if (
			env[keyName(index)] === "core.hooksPath" &&
			env[valueName(index)] === hooksDir
		) {
			env[HOOKS_DIR] = hooksDir;
			return true;
		}
	}
	let previous: string | undefined;
	for (let index = 0; index < count; index += 1) {
		if (env[keyName(index)] !== "core.hooksPath") {
			continue;
		}
		const value = env[valueName(index)];
		if (value !== undefined && value.length > 0 && value !== hooksDir) {
			previous = value;
		}
	}
	env[COUNT] = String(count + 1);
	env[keyName(count)] = "core.hooksPath";
	env[valueName(count)] = hooksDir;
	env[HOOKS_DIR] = hooksDir;
	if (previous !== undefined) {
		env[PREVIOUS] = previous;
	}
	return true;
}

function readCount(raw: string | undefined): number | undefined {
	if (raw === undefined || raw === "") {
		return 0;
	}
	if (!/^\d+$/u.test(raw)) {
		return undefined;
	}
	const value = Number(raw);
	if (!Number.isSafeInteger(value)) {
		return undefined;
	}
	return value;
}

function keyName(index: number): string {
	return `GIT_CONFIG_KEY_${index}`;
}

function valueName(index: number): string {
	return `GIT_CONFIG_VALUE_${index}`;
}

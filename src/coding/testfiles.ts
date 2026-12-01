/**
 * Test-file bit. One bit is set when a changed path is a test file.
 * The gate stores that bit, not the file list. The test count is separate:
 * an edit flags even when the count stays the same.
 * Extra patterns come from the policy and are added to the fixed list.
 */

import { globMatch } from "./glob.js";

const TEST_DIRECTORIES = new Set([
	"test",
	"tests",
	"__tests__",
	"spec",
	"specs",
]);

export function testFilesBit(
	files: readonly string[],
	extra: readonly string[] = [],
): 0 | 1 {
	for (const file of files) {
		if (isTestFile(file) || extra.some((pattern) => globMatch(pattern, file))) {
			return 1;
		}
	}
	return 0;
}

function isTestFile(file: string): boolean {
	const parts = file.split("/");
	const base = parts[parts.length - 1] ?? "";
	for (let index = 0; index < parts.length - 1; index += 1) {
		const part = parts[index];
		if (part !== undefined && TEST_DIRECTORIES.has(part)) {
			return true;
		}
	}
	return (
		base.includes(".test.") ||
		base.includes(".spec.") ||
		base.includes("_test.") ||
		base.startsWith("test_") ||
		base.startsWith("spec_") ||
		base.endsWith("_test") ||
		base.endsWith(".test") ||
		base.endsWith(".spec")
	);
}

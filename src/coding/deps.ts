/**
 * Dependency-change bit. One bit is set when a path is a lockfile
 * or a dependency manifest. The gate stores that bit, not the file list.
 */

const DEPENDENCY_FILES = new Set([
	"package.json",
	"package-lock.json",
	"npm-shrinkwrap.json",
	"pnpm-lock.yaml",
	"pnpm-lock.yml",
	"yarn.lock",
	"bun.lock",
	"bun.lockb",
	"Cargo.toml",
	"Cargo.lock",
	"requirements.txt",
	"pyproject.toml",
	"poetry.lock",
	"Pipfile",
	"Pipfile.lock",
	"uv.lock",
	"pdm.lock",
	"go.mod",
	"go.sum",
	"go.work",
	"go.work.sum",
	"composer.json",
	"composer.lock",
	"Gemfile",
	"Gemfile.lock",
	"pubspec.yaml",
	"pubspec.lock",
	"mix.exs",
	"mix.lock",
	"pom.xml",
	"build.gradle",
	"build.gradle.kts",
	"Package.swift",
	"Package.resolved",
	"flake.lock",
	"deno.json",
	"deno.lock",
	"gopkg.toml",
	"gopkg.lock",
]);

export function dependencyBit(files: readonly string[]): 0 | 1 {
	for (const file of files) {
		const slash = file.lastIndexOf("/");
		const base = slash === -1 ? file : file.slice(slash + 1);
		if (DEPENDENCY_FILES.has(base)) {
			return 1;
		}
	}
	return 0;
}

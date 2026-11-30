/**
 * `Agent-Certificate-Portable` commit trailer. Git carries it on amend, cherry-pick, and push.
 * Amend, cherry-pick, and push keep this trailer. Notes refs are not written.
 */

import { spawnSync } from "node:child_process";

import { readCompact } from "./compact.js";
import { PortableError, TRAILER_KEY } from "./domain.js";

const TRAILER_LINE = /^([A-Za-z0-9-]+):[ \t]+(.*)$/;
const REV = /^[A-Za-z0-9][A-Za-z0-9._/@^{}~^-]*$/;

export function applyAgentCertificate(message: string, token: string): string {
	readCompact(token);
	const normalized = message.replaceAll("\r\n", "\n");
	const parts = splitTrailers(normalized);
	const kept = parts.trailers.filter(
		(line) => trailerKey(line) !== TRAILER_KEY,
	);
	kept.push(`${TRAILER_KEY}: ${token}`);
	const head = parts.body.replace(/\n+$/u, "");
	if (head.length === 0) {
		return `${kept.join("\n")}\n`;
	}
	return `${head}\n\n${kept.join("\n")}\n`;
}

export function readAgentCertificate(message: string): string | undefined {
	const parts = splitTrailers(message.replaceAll("\r\n", "\n"));
	let found: string | undefined;
	for (const line of parts.trailers) {
		if (trailerKey(line) !== TRAILER_KEY) {
			continue;
		}
		const match = TRAILER_LINE.exec(line);
		if (match?.[2] !== undefined && match[2].length > 0) {
			found = match[2];
		}
	}
	return found;
}

export function readCommitCertificate(
	repo: string,
	rev: string,
): string | undefined {
	if (!REV.test(rev)) {
		throw new PortableError("invalid", "rev is not a local git revision");
	}
	return readAgentCertificate(gitText(repo, ["log", "-1", "--format=%B", rev]));
}

function splitTrailers(message: string): {
	readonly body: string;
	readonly trailers: string[];
} {
	const trimmed = message.replace(/\n+$/u, "");
	if (trimmed.length === 0) {
		return { body: "", trailers: [] };
	}
	const lines = trimmed.split("\n");
	let index = lines.length;
	const trailerLines: string[] = [];
	while (index > 0) {
		const line = lines[index - 1] ?? "";
		if (line.length === 0) {
			break;
		}
		if (TRAILER_LINE.test(line) || /^[ \t]/u.test(line)) {
			trailerLines.push(line);
			index -= 1;
			continue;
		}
		break;
	}
	trailerLines.reverse();
	if (!trailerLines.some((line) => TRAILER_LINE.test(line))) {
		return { body: trimmed, trailers: [] };
	}
	const body = lines.slice(0, index).join("\n").replace(/\n+$/u, "");
	return { body, trailers: trailerLines };
}

function trailerKey(line: string): string | undefined {
	return TRAILER_LINE.exec(line)?.[1];
}

function gitText(repo: string, args: readonly string[]): string {
	const result = spawnSync("git", args, {
		cwd: repo,
		encoding: "utf8",
	});
	if (result.status !== 0) {
		const detail = result.stderr.trim();
		throw new PortableError(
			"invalid",
			detail.length > 0 ? detail : "git failed",
		);
	}
	return result.stdout;
}

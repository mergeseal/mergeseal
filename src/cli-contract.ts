/**
 * Exit codes and the JSON error object for the mergeseal CLI.
 * Exit 0 is verified. Exit 1 is a policy or verify failure.
 * Exit 2 is usage or config. A non-zero --json result always
 * carries ok, error, exit, and next, in that order for usage errors.
 */

export const EXIT_VERIFIED = 0;
export const EXIT_FAIL = 1;
export const EXIT_USAGE = 2;

export type FailExit = typeof EXIT_FAIL | typeof EXIT_USAGE;

export const NEXT = {
	help: "npx mergeseal --help",
	init: "npx mergeseal init",
	keygen: "npx mergeseal keygen --json",
	quickstart: "npx mergeseal native quickstart --json",
	verify: "npx mergeseal verify TOKEN --issuer-jwks FILE --now MS --json",
	inspect: "npx mergeseal inspect TOKEN --now MS --json",
	gate: "npx mergeseal gate --rev HEAD --json",
	portableVerify:
		"npx mergeseal portable verify TOKEN --now MS --public-key HEX --json",
	nativeVerify:
		"npx mergeseal native verify TOKEN --now MS --public-key HEX --json",
	hookInstall: "npx mergeseal hook install",
	mcp: "npx mergeseal mcp",
	exportStatement:
		"npx mergeseal export --format in-toto --token TOKEN --now MS --public-key KEY --name NAME --issuer-id ID --test-count N",
	policySign:
		"npx mergeseal policy sign --issuer-id ID --issuer-key-id KID --issuer-key KEY --policy-id ID --allow GLOB --max-files N --max-lines N --test-command CMD --fresh-window MS --json",
	keylessSeal: "npx mergeseal keyless seal --payload-file FILE --json",
	keylessVerify:
		"npx mergeseal keyless verify --bundle FILE --certificate-identity ID --fulcio-root FILE --now MS --json",
} as const;

export function nextLine(next: string): string {
	return `next: ${next}\n`;
}

export function textFailure(error: string, next: string): string {
	return `mergeseal: ${error}\n${nextLine(next)}`;
}

export function errorBody(
	error: string,
	exit: FailExit,
	next: string,
): { ok: false; error: string; exit: FailExit; next: string } {
	return { ok: false, error, exit, next };
}

export function withError<T extends object>(
	body: T,
	error: string,
	exit: FailExit,
	next: string,
): T & { ok: false; error: string; exit: FailExit; next: string } {
	return { ...body, ok: false, error, exit, next };
}

export function nextFor(
	command: string,
	exit: FailExit,
	message: string,
): string {
	if (exit === EXIT_USAGE && message === "missing command") {
		return NEXT.init;
	}
	if (exit === EXIT_USAGE) {
		return usageNext(command);
	}
	return failNext(command);
}

function usageNext(command: string): string {
	switch (command) {
		case "init":
			return NEXT.init;
		case "mcp":
			return NEXT.mcp;
		case "keygen":
			return NEXT.keygen;
		case "verify":
		case "issue":
		case "delegate":
		case "revoke":
			return NEXT.verify;
		case "inspect":
			return NEXT.inspect;
		case "gate":
		case "hold":
			return NEXT.gate;
		case "hook":
			return NEXT.hookInstall;
		case "policy":
			return NEXT.policySign;
		case "portable":
			return NEXT.portableVerify;
		case "export":
			return NEXT.exportStatement;
		case "native":
		case "registry":
			return NEXT.nativeVerify;
		case "keyless":
		case "seal":
			return NEXT.keylessSeal;
		default:
			return NEXT.help;
	}
}

function failNext(command: string): string {
	switch (command) {
		case "verify":
		case "issue":
		case "delegate":
		case "revoke":
		case "inspect":
			return NEXT.inspect;
		case "gate":
		case "hook":
		case "policy":
		case "hold":
			return NEXT.gate;
		case "portable":
			return NEXT.portableVerify;
		case "export":
			return NEXT.exportStatement;
		case "native":
		case "registry":
			return NEXT.nativeVerify;
		case "keyless":
		case "seal":
			return NEXT.keylessVerify;
		default:
			return NEXT.help;
	}
}

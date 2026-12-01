#!/usr/bin/env node

/**
 * mergeseal: issue, delegate, inspect, verify, and revoke v1.1 certificates.
 * Exit 0 is verified, exit 1 is a policy or verify failure, exit 2 is usage or config.
 * --json on exit 1 and 2 prints ok, error, exit, and next.
 */

import { readFileSync, readSync } from "node:fs";

import {
	EXIT_FAIL,
	EXIT_USAGE,
	errorBody,
	NEXT,
	nextFor,
	textFailure,
	withError,
} from "./cli-contract.js";
import { CodingUsageError, runCodingCli } from "./coding/cli.js";
import { installNodeCrypto } from "./coding/fast-ed25519.js";
import { installMergeSeal } from "./init.js";
import {
	detectSealTargets,
	formatSealPrompt,
	InitError,
	legacyAfterEmptyPrompt,
	runLegacyDryRun,
	runSealInit,
	SEAL_TARGETS,
	type SealTarget,
} from "./init-seal.js";
import { toInTotoStatement } from "./intoto.js";
import { KeylessUsageError, runKeylessCli } from "./keyless/cli.js";
import { serveMcp } from "./mcp.js";
import { NativeUsageError, runNativeCli } from "./native/cli.js";
import { checkCertificate } from "./native/hook.js";
import { serveTrustRegistry } from "./native/serve.js";
import { runPortableCli } from "./portable/cli.js";
import { readCompact } from "./portable/compact.js";
import { PortableUsageError } from "./portable/domain.js";
import { fromHex, toHex } from "./v1_1/bytes.js";
import {
	delegateCertificate,
	encodeChainToken,
	issueAgentCertificate,
	parseToken,
} from "./v1_1/cert.js";
import { readEd25519Key } from "./v1_1/didkey.js";
import { generateKeyPair } from "./v1_1/ed25519.js";
import { parseIssuerJwks } from "./v1_1/jwks.js";
import { evaluateMembership, proveBoundary } from "./v1_1/merkle.js";
import { verifyAgentRequest } from "./v1_1/request.js";
import { signRevocationSnapshot } from "./v1_1/revocation.js";
import type {
	AgentBehavior,
	CertView,
	HeldOutSuite,
	MerkleStep,
	NonInclusionProof,
	ProofNode,
	Staple,
} from "./v1_1/types.js";
import { CertificateError } from "./v1_1/types.js";
import { verifyCertificate } from "./v1_1/verify.js";

class UsageError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "UsageError";
	}
}

type Flags = Map<string, string[]>;

const HELP = `mergeseal <command> [options]

  keygen
  init       [--repo DIR]
             [--claude-code] [--cursor] [--codex] [--git-hook]
             [--yes] [--interactive] [--dry-run] [--uninstall]
             Cursor rule and skill, or opt-in local sealing.
             No account, no API key, no network call
  mcp        stdio JSON-RPC tools mergeseal_verify, mergeseal_inspect,
             mergeseal_seal. Local only. No network call
  issue      --issuer-id --issuer-key-id --issuer-key --agent-public-key
             --tier --usd-cap --notional-cap --issued-at --fresh-until
             --expires-at --suite --config-hex --owner-secret-hex
             [--capability TOKEN] [--product TOKEN] [--behavior FILE]
  inspect    TOKEN [--now MS] [--issuer-jwks FILE]
  delegate   --parent-token --parent-key --agent-public-key
             --tier --usd-cap --notional-cap --fresh-until --expires-at
             --suite --config-hex --owner-secret-hex
             [--capability TOKEN] [--product TOKEN] [--behavior FILE]
  verify     TOKEN --issuer-jwks FILE [--now MS] [--action trade|cancel|closeout]
             [--proof ENVELOPE] [--revocation-root HEX] [--revocation-epoch MS]
             [--staple FILE] [--require-revocation]
  revoke     --issuer-id --issuer-key-id --issuer-key --epoch MS
             [--cert-id HEX] [--for-token TOKEN] [--previous-epoch MS]
  policy sign --issuer-id --issuer-key-id --issuer-key --policy-id
             --allow GLOB --max-files N --max-lines N --test-command CMD
             --fresh-window MS [--protect GLOB] [--human-key KEY]
             [--lint-command CMD] [--typecheck-command CMD]
             [--package GLOB] [--test-path GLOB] [--verify-tests]
             [--issuer-signer-command CMD --issuer-signer-mode external|ci|keychain]
  hook install|run|stamp|guard [--agent-touched]
  gate       [--rev REV] [--base REV] [--token ACG] [--warn-only] [--now MS]
             [--as-of-issuance]
             [--verify-tests] [--trust-root FILE] [--biscuit-facts]
             prints one pass or fail line per check
  registry serve --trust-root FILE [--port N]
             loopback status registry pinned to that local file
  hold       --result FILE
  bench
  native quickstart
  native issue --subject-hex --issued-at --fresh-until --expires-at
             [--tier N] [--caps N] [--key PRIVATE] [--kid HEX] [--cover N]
  native verify TOKEN [--now MS] [--as-of-issuance] [--warn-only] [--fail-closed] [--require-seal]
             [--registry URL] [--public-key KEY] [--action use|cancel|closeout]
  native stacks --file REGISTRY --subject-hex --now MS --window MS --stack ID
             [--enable-multi-stack] [--decay one-step|per-window]
             [--opted-out unrated|omit]
  portable verify TOKEN --now MS --public-key HEX [--as-of-issuance]
  portable trailer write --message-file FILE --token TOKEN
  portable trailer read (--message-file FILE | --repo DIR --rev REV)
  portable hook emit --host cursor|claude-code|codex|windsurf|cli
             --agent-id ID --issued-at MS --fresh-until MS --expires-at MS
             (--key PRIVATE | MERGESEAL_KEY)
  portable receipt --deploy ID --token TOKEN --tests-id ID --tests-exit 0
             --tests-at MS --approval-by ID --approval-at MS
  portable snippets
  keyless seal --payload-file FILE [--out FILE] [--fulcio-url URL]
             [--audience AUD] [--ephemeral-seed HEX]
             GitHub Actions OIDC only. No MERGESEAL_KEY.
             Requires ACTIONS_ID_TOKEN_REQUEST_URL and
             ACTIONS_ID_TOKEN_REQUEST_TOKEN
  keyless verify --bundle FILE --fulcio-root FILE --now MS
             (--certificate-identity ID | --certificate-identity-regexp RE)
             [--certificate-oidc-issuer URL]
             Default issuer https://token.actions.githubusercontent.com
             No network call
  seal --keyless | seal --oidc
             same as keyless seal
  export --format in-toto --token TOKEN --now MS --public-key KEY
             --name NAME --issuer-id ID --test-count N
             [--key-id KID] [--secrets-clean] [--human-cosigned]
             verifies the compact seal, then prints an in-toto Statement

  --json     write one JSON object to stdout
             exit 0 verified; exit 1 policy or verify failure; exit 2 usage or config
             exit 1 and 2 include error, exit, and next
`;

function main(): void {
	installNodeCrypto();
	const argv = process.argv.slice(2);
	const json = argv.includes("--json");
	const command = leadingCommand(argv);
	try {
		const parsed = parseArgv(argv);
		if (parsed.help || parsed.command === "help") {
			emit(json, { ok: true, help: HELP }, HELP);
			return;
		}
		switch (parsed.command) {
			case "keygen":
				keygen(json);
				return;
			case "init":
				initCommand(parsed.flags, json);
				return;
			case "mcp":
				mcpCommand(parsed.positionals);
				return;
			case "issue":
				issue(parsed.flags, json);
				return;
			case "inspect":
				inspect(parsed, json);
				return;
			case "delegate":
				delegate(parsed.flags, json);
				return;
			case "verify":
				verify(parsed, json);
				return;
			case "revoke":
				revoke(parsed.flags, json);
				return;
			case "policy":
			case "hook":
			case "gate":
			case "hold":
			case "bench":
				runCodingCli(parsed.command, parsed.positionals, parsed.flags, json);
				return;
			case "registry": {
				const pending = runRegistryCli(parsed.positionals, parsed.flags, json);
				pending.catch((error: unknown) => {
					report(error, json, "registry");
				});
				return;
			}
			case "portable":
				runPortableCli(parsed.positionals, parsed.flags, json);
				return;
			case "export":
				exportStatement(parsed.positionals, parsed.flags, json);
				return;
			case "keyless":
			case "seal": {
				const pending = runKeylessCli(
					parsed.command,
					parsed.positionals,
					parsed.flags,
					json,
				);
				pending.catch((error: unknown) => {
					report(error, json, parsed.command);
				});
				return;
			}
			case "native": {
				const pending = runNativeCli(parsed.positionals, parsed.flags, json);
				if (pending instanceof Promise) {
					pending.catch((error: unknown) => {
						report(error, json, "native");
					});
				}
				return;
			}
			default:
				throw new UsageError(
					parsed.command === ""
						? "missing command"
						: `unknown command ${parsed.command}`,
				);
		}
	} catch (error) {
		report(error, json, command);
	}
}

function initCommand(flags: Flags, json: boolean): void {
	const repo = optional(flags, "repo") ?? process.cwd();
	const requested = SEAL_TARGETS.filter((target) => flags.has(target));
	const yes = flags.has("yes");
	const dryRun = flags.has("dry-run");
	const uninstall = flags.has("uninstall");
	const explicitInteractive = flags.has("interactive");
	const interactive =
		explicitInteractive ||
		(process.stdin.isTTY === true &&
			requested.length === 0 &&
			!yes &&
			!uninstall &&
			!dryRun);
	if (requested.length === 0 && !yes && !interactive && !uninstall && !dryRun) {
		writeLegacyInit(repo, json);
		return;
	}
	try {
		if (
			requested.length === 0 &&
			!yes &&
			!interactive &&
			!uninstall &&
			dryRun
		) {
			emitSeal(json, runLegacyDryRun(repo), false);
			return;
		}
		const answer =
			interactive && requested.length === 0 && !yes && !uninstall
				? readInitAnswer(repo)
				: undefined;
		if (
			answer !== undefined &&
			legacyAfterEmptyPrompt({
				explicitInteractive,
				requested: requested.length,
				yes,
				uninstall,
				dryRun,
				answer,
			})
		) {
			writeLegacyInit(repo, json);
			return;
		}
		const result = runSealInit({
			repo,
			targets: requested,
			yes,
			uninstall,
			dryRun,
			...(answer === undefined ? {} : { interactiveAnswer: answer }),
		});
		emitSeal(json, result, uninstall);
	} catch (error) {
		if (error instanceof InitError) {
			throw new UsageError(error.message);
		}
		const message = error instanceof Error ? error.message : "init failed";
		throw new UsageError(message);
	}
}

function writeLegacyInit(repo: string, json: boolean): void {
	let wrote: readonly string[];
	try {
		wrote = installMergeSeal(repo);
	} catch (error) {
		const message = error instanceof Error ? error.message : "init failed";
		throw new UsageError(message);
	}
	emit(
		json,
		{
			ok: true,
			wrote,
			network: false,
			next: NEXT.quickstart,
		},
		`wrote ${wrote.join(", ")}\nno account, no API key, no network call\nnext: ${NEXT.quickstart}\n`,
	);
}

function emitSeal(
	json: boolean,
	result: {
		readonly ok: true;
		readonly wrote: readonly string[];
		readonly unchanged: readonly string[];
		readonly removed: readonly string[];
		readonly targets: readonly SealTarget[];
		readonly detected: readonly SealTarget[];
		readonly dryRun: boolean;
		readonly network: false;
	},
	uninstall: boolean,
): void {
	const next = uninstall ? NEXT.init : NEXT.quickstart;
	const body = { ...result, next };
	const text = [
		result.dryRun ? "dry-run" : uninstall ? "uninstalled" : "installed",
		`targets: ${result.targets.join(", ")}`,
		`wrote: ${result.wrote.join(", ")}`,
		`unchanged: ${result.unchanged.join(", ")}`,
		`removed: ${result.removed.join(", ")}`,
		"no account, no API key, no network call",
		`next: ${next}`,
		"",
	].join("\n");
	emit(json, body, text);
}

function readInitAnswer(repo: string): string {
	process.stderr.write(formatSealPrompt(detectSealTargets(repo)));
	return readStdinLine();
}

function readStdinLine(): string {
	let line = "";
	const buf = Buffer.alloc(1);
	while (true) {
		const n = readSync(0, buf, 0, 1, null);
		if (n === 0) {
			break;
		}
		const ch = buf.toString("utf8");
		if (ch === "\n") {
			break;
		}
		if (ch !== "\r") {
			line += ch;
		}
	}
	return line;
}

function mcpCommand(positionals: readonly string[]): void {
	if (positionals.length > 0) {
		throw new UsageError("mcp takes no arguments");
	}
	serveMcp(process.stdin, process.stdout);
}

function keygen(json: boolean): void {
	const keys = generateKeyPair();
	emit(
		json,
		{ ok: true, publicKey: keys.publicKey, privateKey: keys.privateKey },
		`public key: ${keys.publicKey}\nprivate key: ${keys.privateKey}\n`,
	);
}

function issue(flags: Flags, json: boolean): void {
	const suite = readSuite(required(flags, "suite"));
	const issued = issueAgentCertificate({
		issuerId: required(flags, "issuer-id"),
		issuerKeyId: required(flags, "issuer-key-id"),
		issuerPrivateKey: required(flags, "issuer-key"),
		agentPublicKey: key32(
			required(flags, "agent-public-key"),
			"agent-public-key",
		),
		tier: numberFlag(required(flags, "tier"), "tier"),
		capabilities: repeat(flags, "capability"),
		products: repeat(flags, "product"),
		usdCap: u64(required(flags, "usd-cap"), "usd-cap"),
		notionalCap: u64(required(flags, "notional-cap"), "notional-cap"),
		issuedAtMs: u64(required(flags, "issued-at"), "issued-at"),
		freshUntilMs: u64(required(flags, "fresh-until"), "fresh-until"),
		expiresAtMs: u64(required(flags, "expires-at"), "expires-at"),
		configBytes: hexBytes(required(flags, "config-hex"), "config-hex"),
		ownerSecret: hexBytes(
			required(flags, "owner-secret-hex"),
			"owner-secret-hex",
		),
		claims: [],
		behavior: behaviorFor(optional(flags, "behavior"), suite),
		suite,
	});
	const body = {
		ok: true,
		token: issued.token,
		certId: toHex(issued.view.certId),
		agentId: toHex(issued.view.agentId),
		behaviorScoreBps: issued.view.behaviorScoreBps,
	};
	emit(
		json,
		body,
		`token: ${issued.token}\ncert: ${body.certId}\nscore: ${body.behaviorScoreBps}\n`,
	);
}

function delegate(flags: Flags, json: boolean): void {
	const parsed = requireToken(required(flags, "parent-token"));
	const parent = parsed.certs[parsed.certs.length - 1];
	if (parent === undefined) {
		throw new UsageError("parent token has no certificate");
	}
	const suite = readSuite(required(flags, "suite"));
	const delegated = delegateCertificate({
		parent,
		parentPrivateKey: required(flags, "parent-key"),
		agentPublicKey: key32(
			required(flags, "agent-public-key"),
			"agent-public-key",
		),
		tier: numberFlag(required(flags, "tier"), "tier"),
		capabilities: repeat(flags, "capability"),
		products: repeat(flags, "product"),
		usdCap: u64(required(flags, "usd-cap"), "usd-cap"),
		notionalCap: u64(required(flags, "notional-cap"), "notional-cap"),
		freshUntilMs: u64(required(flags, "fresh-until"), "fresh-until"),
		expiresAtMs: u64(required(flags, "expires-at"), "expires-at"),
		configBytes: hexBytes(required(flags, "config-hex"), "config-hex"),
		ownerSecret: hexBytes(
			required(flags, "owner-secret-hex"),
			"owner-secret-hex",
		),
		claims: [],
		behavior: behaviorFor(optional(flags, "behavior"), suite),
		suite,
	});
	const token = encodeChainToken([...parsed.certs, delegated.view]);
	const body = {
		ok: true,
		token,
		hops: parsed.certs.length,
		certId: toHex(delegated.view.certId),
		behaviorScoreBps: delegated.view.behaviorScoreBps,
	};
	emit(
		json,
		body,
		`token: ${token}\nhops: ${body.hops}\ncert: ${body.certId}\n`,
	);
}

function inspect(
	parsed: { positionals: string[]; flags: Flags },
	json: boolean,
): void {
	const token = parsed.positionals[0];
	if (token === undefined) {
		throw new UsageError("inspect requires a token");
	}
	const decoded = requireToken(token);
	const now =
		optionalU64(optional(parsed.flags, "now"), "now") ?? BigInt(Date.now());
	const summary = describeChain(decoded.certs, now);
	const jwks = optional(parsed.flags, "issuer-jwks");
	let verification: { ok: boolean; state: string; reason?: string } | undefined;
	if (jwks !== undefined) {
		const result = verifyCertificate(token, {
			issuers: [parseIssuerJwks(readJson(jwks))],
			nowMs: now,
		});
		verification = {
			ok: result.ok,
			state: result.state,
			...(result.reason === undefined ? {} : { reason: result.reason }),
		};
		summary.freshness.state = result.state;
	}
	const body = {
		ok: true,
		...summary,
		...(verification === undefined ? {} : { verification }),
	};
	const text = [
		`hops: ${summary.caps.hops}`,
		`tier: ${summary.caps.tier}`,
		`capabilities: ${summary.caps.capabilities.join(",")}`,
		`products: ${summary.caps.products.join(",")}`,
		`usd: ${summary.caps.usdCap}`,
		`claims: ${summary.claims.roots.join(",")}`,
		`freshness: ${summary.freshness.state}`,
		"",
	].join("\n");
	emit(json, body, text);
}

function verify(
	parsed: { positionals: string[]; flags: Flags },
	json: boolean,
): void {
	const tokenArg = parsed.positionals[0];
	if (tokenArg === undefined) {
		throw new UsageError("verify requires a token");
	}
	const staplePath = optional(parsed.flags, "staple");
	const token =
		staplePath === undefined ? tokenArg : withStaple(tokenArg, staplePath);
	const now =
		optionalU64(optional(parsed.flags, "now"), "now") ?? BigInt(Date.now());
	const rootHex = optional(parsed.flags, "revocation-root");
	const epoch = optionalU64(
		optional(parsed.flags, "revocation-epoch"),
		"revocation-epoch",
	);
	const options = {
		issuers: [parseIssuerJwks(readJson(required(parsed.flags, "issuer-jwks")))],
		nowMs: now,
		...(parsed.flags.has("require-revocation")
			? { requireRevocation: true }
			: {}),
		...(rootHex === undefined
			? {}
			: { pinnedRevocationRoot: hexBytes(rootHex, "revocation-root") }),
		...(epoch === undefined ? {} : { notBeforeRevocationEpochMs: epoch }),
	};
	const action = optional(parsed.flags, "action");
	if (
		action !== undefined &&
		action !== "trade" &&
		action !== "cancel" &&
		action !== "closeout"
	) {
		throw new UsageError("--action must be trade, cancel, or closeout");
	}
	if (action === undefined) {
		const result = verifyCertificate(token, options);
		const body = {
			ok: result.ok,
			state: result.state,
			...(result.reason === undefined ? {} : { reason: result.reason }),
			...(result.meet === undefined ? {} : { meet: meetJson(result.meet) }),
		};
		finishCheck(
			json,
			result.ok,
			body,
			`${result.state}\n`,
			result.reason ?? result.state,
			NEXT.inspect,
		);
		return;
	}
	const proof = optional(parsed.flags, "proof");
	const decision = verifyAgentRequest(
		{
			certificate: token,
			actionKind: action,
			...(proof === undefined ? {} : { proof }),
		},
		options,
	);
	const body = {
		ok: decision.allow,
		allow: decision.allow,
		state: decision.state,
		action,
		blockedByCert: decision.blockedByCert,
		proofOk: decision.proofOk,
		...(decision.reason === undefined ? {} : { reason: decision.reason }),
		...(decision.meet === undefined ? {} : { meet: meetJson(decision.meet) }),
	};
	finishCheck(
		json,
		decision.allow,
		body,
		`${decision.allow ? "allow" : "deny"} ${decision.state} ${action}\n`,
		decision.reason ?? decision.state,
		NEXT.inspect,
	);
}

function revoke(flags: Flags, json: boolean): void {
	const epoch = u64(required(flags, "epoch"), "epoch");
	const previous = optionalU64(
		optional(flags, "previous-epoch"),
		"previous-epoch",
	);
	if (previous !== undefined && epoch <= previous) {
		throw new UsageError("revocation epoch must increase");
	}
	const revokedIds = repeat(flags, "cert-id").map((hex) =>
		exactHex(hex, 32, "cert-id"),
	);
	const snapshot = signRevocationSnapshot({
		issuerId: required(flags, "issuer-id"),
		issuerKeyId: required(flags, "issuer-key-id"),
		issuerPrivateKey: required(flags, "issuer-key"),
		epochMs: epoch,
		revokedIds,
	});
	const forToken = optional(flags, "for-token");
	const targets =
		forToken === undefined
			? revokedIds
			: requireToken(forToken).certs.map((cert) => cert.certId);
	const proofs = targets.map((target) => proveBoundary(revokedIds, target));
	const staple: Staple = { snapshot, proofs };
	const stapleJson = {
		issuerId: snapshot.issuerId,
		issuerKeyId: snapshot.issuerKeyId,
		epochMs: snapshot.epochMs.toString(),
		leafCount: snapshot.leafCount,
		root: toHex(snapshot.root),
		signature: toHex(snapshot.signature),
		proofs: proofs.map((proof, index) => {
			const target = targets[index];
			return {
				...proofToJson(proof),
				target: target === undefined ? "" : toHex(target),
				membership:
					target === undefined
						? "invalid"
						: evaluateMembership(snapshot.root, proof, target),
			};
		}),
	};
	const token =
		forToken === undefined
			? undefined
			: encodeChainToken(requireToken(forToken).certs, staple);
	const body = {
		ok: true,
		snapshot: {
			issuerId: snapshot.issuerId,
			issuerKeyId: snapshot.issuerKeyId,
			epochMs: snapshot.epochMs.toString(),
			leafCount: snapshot.leafCount,
			root: toHex(snapshot.root),
			signature: toHex(snapshot.signature),
		},
		proofs: stapleJson.proofs,
		staple: stapleJson,
		...(token === undefined ? {} : { token }),
	};
	emit(
		json,
		body,
		`root: ${toHex(snapshot.root)}\nepoch: ${snapshot.epochMs.toString()}\nproofs: ${proofs.length}\n`,
	);
}

function describeChain(certs: readonly CertView[], now: bigint) {
	let tier = 255;
	let capabilities: string[] | undefined;
	let products: string[] | undefined;
	let usdCap: bigint | undefined;
	let notionalCap: bigint | undefined;
	let freshUntilMs: bigint | undefined;
	let expiresAtMs: bigint | undefined;
	let score = 10_000;
	for (const cert of certs) {
		tier = Math.min(tier, cert.tier);
		capabilities =
			capabilities === undefined
				? [...cert.capabilities]
				: capabilities.filter((item) => cert.capabilities.includes(item));
		products =
			products === undefined
				? [...cert.products]
				: products.filter((item) => cert.products.includes(item));
		usdCap =
			usdCap === undefined || cert.usdCap < usdCap ? cert.usdCap : usdCap;
		notionalCap =
			notionalCap === undefined || cert.notionalCap < notionalCap
				? cert.notionalCap
				: notionalCap;
		freshUntilMs =
			freshUntilMs === undefined || cert.freshUntilMs < freshUntilMs
				? cert.freshUntilMs
				: freshUntilMs;
		expiresAtMs =
			expiresAtMs === undefined || cert.expiresAtMs < expiresAtMs
				? cert.expiresAtMs
				: expiresAtMs;
		score = Math.min(score, cert.behaviorScoreBps);
	}
	const root = certs.find((cert) => cert.kind === "agent");
	const fresh = freshUntilMs ?? 0n;
	const expires = expiresAtMs ?? 0n;
	let state = "fresh";
	if (now >= expires) {
		state = "expired";
	} else if (now >= fresh) {
		state = "stale";
	}
	return {
		chain: certs.map(certJson),
		caps: {
			hops: Math.max(0, certs.length - 1),
			tier,
			capabilities: capabilities ?? [],
			products: products ?? [],
			usdCap: (usdCap ?? 0n).toString(),
			notionalCap: (notionalCap ?? 0n).toString(),
			behaviorScoreBps: score,
		},
		claims: { roots: certs.map((cert) => toHex(cert.claimsRoot)) },
		freshness: {
			nowMs: now.toString(),
			issuedAtMs: root === undefined ? "0" : root.issuedAtMs.toString(),
			freshUntilMs: fresh.toString(),
			expiresAtMs: expires.toString(),
			state,
		},
	};
}

function certJson(cert: CertView) {
	return {
		kind: cert.kind,
		certId: toHex(cert.certId),
		agentId: toHex(cert.agentId),
		tier: cert.tier,
		capabilities: cert.capabilities,
		products: cert.products,
		usdCap: cert.usdCap.toString(),
		notionalCap: cert.notionalCap.toString(),
		freshUntilMs: cert.freshUntilMs.toString(),
		expiresAtMs: cert.expiresAtMs.toString(),
		behaviorScoreBps: cert.behaviorScoreBps,
		claimsRoot: toHex(cert.claimsRoot),
		...(cert.kind === "agent"
			? {
					issuerId: cert.issuerId,
					issuerKeyId: cert.issuerKeyId,
					issuedAtMs: cert.issuedAtMs.toString(),
				}
			: { parentCertId: toHex(cert.parentCertId) }),
	};
}

function meetJson(meet: {
	hops: number;
	tier: number;
	capabilities: readonly string[];
	products: readonly string[];
	usdCap: bigint;
	notionalCap: bigint;
	freshUntilMs: bigint;
	expiresAtMs: bigint;
	issuedAtMs: bigint;
	behaviorScoreBps: number;
	certId: Uint8Array;
	agentId: Uint8Array;
}) {
	return {
		hops: meet.hops,
		tier: meet.tier,
		capabilities: meet.capabilities,
		products: meet.products,
		usdCap: meet.usdCap.toString(),
		notionalCap: meet.notionalCap.toString(),
		freshUntilMs: meet.freshUntilMs.toString(),
		expiresAtMs: meet.expiresAtMs.toString(),
		issuedAtMs: meet.issuedAtMs.toString(),
		behaviorScoreBps: meet.behaviorScoreBps,
		certId: toHex(meet.certId),
		agentId: toHex(meet.agentId),
	};
}

function withStaple(token: string, path: string): string {
	const parsed = requireToken(token);
	if (parsed.staple !== undefined) {
		throw new UsageError("token already carries a revocation staple");
	}
	return encodeChainToken(parsed.certs, readStaple(path));
}

function readStaple(path: string): Staple {
	const value = readJson(path);
	if (!isRecord(value) || !Array.isArray(value.proofs)) {
		throw new UsageError("staple file is invalid");
	}
	const document = value.staple === undefined ? value : value.staple;
	if (!isRecord(document) || !Array.isArray(document.proofs)) {
		throw new UsageError("staple file is invalid");
	}
	return {
		snapshot: {
			issuerId: textField(document, "issuerId"),
			issuerKeyId: textField(document, "issuerKeyId"),
			epochMs: u64(textField(document, "epochMs"), "epochMs"),
			leafCount: numberFlag(String(document.leafCount), "leafCount"),
			root: exactHex(textField(document, "root"), 32, "root"),
			signature: exactHex(textField(document, "signature"), 64, "signature"),
		},
		proofs: document.proofs.map(readProof),
	};
}

function readProof(value: unknown): NonInclusionProof {
	if (!isRecord(value) || typeof value.leafCount !== "number") {
		throw new UsageError("revocation proof is invalid");
	}
	return {
		leafCount: value.leafCount,
		...(value.pred === undefined ? {} : { pred: readNode(value.pred) }),
		...(value.succ === undefined ? {} : { succ: readNode(value.succ) }),
	};
}

function readNode(value: unknown): ProofNode {
	if (
		!isRecord(value) ||
		typeof value.index !== "number" ||
		!Array.isArray(value.steps)
	) {
		throw new UsageError("revocation proof node is invalid");
	}
	const certId = value.certId;
	if (typeof certId !== "string") {
		throw new UsageError("revocation proof node is invalid");
	}
	return {
		index: value.index,
		certId: exactHex(certId, 32, "certId"),
		steps: value.steps.map(readStep),
	};
}

function readStep(value: unknown): MerkleStep {
	if (!isRecord(value)) {
		throw new UsageError("revocation proof step is invalid");
	}
	if (value.kind === "carry") {
		return { kind: "carry" };
	}
	if (value.kind !== "sibling" || (value.side !== 0 && value.side !== 1)) {
		throw new UsageError("revocation proof step is invalid");
	}
	if (typeof value.hash !== "string") {
		throw new UsageError("revocation proof step is invalid");
	}
	return {
		kind: "sibling",
		side: value.side,
		hash: exactHex(value.hash, 32, "hash"),
	};
}

function proofToJson(proof: NonInclusionProof) {
	return {
		leafCount: proof.leafCount,
		...(proof.pred === undefined ? {} : { pred: nodeToJson(proof.pred) }),
		...(proof.succ === undefined ? {} : { succ: nodeToJson(proof.succ) }),
	};
}

function nodeToJson(node: ProofNode) {
	return {
		index: node.index,
		certId: toHex(node.certId),
		steps: node.steps.map((step) =>
			step.kind === "carry"
				? { kind: "carry" }
				: { kind: "sibling", side: step.side, hash: toHex(step.hash) },
		),
	};
}

function behaviorFor(
	path: string | undefined,
	suite: HeldOutSuite,
): AgentBehavior {
	if (path === undefined) {
		return {
			invoke(input: string): string {
				return suite.cases.find((item) => item.input === input)?.expected ?? "";
			},
		};
	}
	const table = readJson(path);
	if (!isRecord(table)) {
		throw new UsageError("--behavior must be a JSON object");
	}
	return {
		invoke(input: string): string {
			const value = table[input];
			if (typeof value !== "string") {
				throw new Error(`no behavior for ${input}`);
			}
			return value;
		},
	};
}

function readSuite(path: string): HeldOutSuite {
	const value = readJson(path);
	if (
		!isRecord(value) ||
		typeof value.id !== "string" ||
		!Array.isArray(value.cases)
	) {
		throw new UsageError("--suite must be a held-out suite JSON file");
	}
	const cases = value.cases.map((item) => {
		if (
			!isRecord(item) ||
			typeof item.id !== "string" ||
			typeof item.input !== "string" ||
			typeof item.expected !== "string"
		) {
			throw new UsageError("suite case is invalid");
		}
		return { id: item.id, input: item.input, expected: item.expected };
	});
	return { id: value.id, cases };
}

function requireToken(token: string) {
	const parsed = parseToken(token);
	if (parsed === undefined) {
		throw new CertificateError("malformed", "token is malformed");
	}
	return parsed;
}

function runRegistryCli(
	positionals: readonly string[],
	flags: Flags,
	json: boolean,
): Promise<void> {
	if ((positionals[0] ?? "") !== "serve") {
		throw new UsageError("registry requires serve");
	}
	const trustRootPath = required(flags, "trust-root");
	const portText = optional(flags, "port");
	const port =
		portText === undefined ? undefined : numberFlag(portText, "port");
	return serveTrustRegistry({
		trustRootPath,
		...(port === undefined ? {} : { port }),
	}).then((opened) => {
		const body = {
			ok: true,
			url: opened.url,
			pinned: true,
			version: opened.trust.version,
			digest: toHex(opened.trust.digest),
		};
		emit(
			json,
			body,
			`registry ${opened.url}\npinned ${body.digest}\nno outbound phone-home\n`,
		);
	});
}

function exportStatement(
	positionals: readonly string[],
	flags: Flags,
	json: boolean,
): void {
	const format = required(flags, "format");
	if (format !== "in-toto") {
		throw new UsageError("--format must be in-toto");
	}
	const token = positionals[0] ?? required(flags, "token");
	const now = u64(required(flags, "now"), "now");
	const publicKey = key32(required(flags, "public-key"), "public-key");
	const name = required(flags, "name");
	const issuerId = required(flags, "issuer-id");
	const testCount = numberFlag(required(flags, "test-count"), "test-count");
	const keyId = optional(flags, "key-id") ?? toHex(publicKey);
	if (name.length === 0 || issuerId.length === 0 || keyId.length === 0) {
		throw new UsageError("export names must be non-empty");
	}
	const compact = readCompact(token);
	const result = checkCertificate(token, {
		nowMs: now,
		requireSeal: true,
		keys: new Map([[toHex(publicKey), publicKey]]),
		lookup: { status: "offline" },
		action: "use",
	});
	const verified =
		result.ok && result.authenticated && result.state === "fresh";
	if (!verified) {
		const error = result.reason ?? result.state;
		const body = {
			ok: false as const,
			state: result.state,
			...(result.reason === undefined ? {} : { reason: result.reason }),
		};
		emit(
			json,
			withError(body, error, EXIT_FAIL, NEXT.exportStatement),
			`reject ${result.state}\n`,
		);
		if (!json) {
			process.stderr.write(textFailure(error, NEXT.exportStatement));
		}
		process.exit(EXIT_FAIL);
	}
	const statement = toInTotoStatement({
		verified: true,
		name,
		digestSha256: toHex(compact.cert.subject),
		tier: compact.cert.core.tier,
		testCount,
		secretsClean: flags.has("secrets-clean"),
		humanCosigned: flags.has("human-cosigned"),
		issuerId,
		keyId,
		timestamp: compact.cert.core.issuedAtMs.toString(),
		compactBytes: compact.bytes.length,
		token,
	});
	process.stdout.write(`${JSON.stringify(statement)}\n`);
}

function parseArgv(argv: string[]): {
	command: string;
	positionals: string[];
	flags: Flags;
	help: boolean;
} {
	const flags: Flags = new Map();
	const positionals: string[] = [];
	let command = "";
	const booleans = new Set([
		"json",
		"help",
		"require-revocation",
		"warn-only",
		"staged",
		"no-verify",
		"agent-touched",
		"fail-closed",
		"require-seal",
		"enable-multi-stack",
		"verify-tests",
		"as-of-issuance",
		"biscuit-facts",
		"secrets-clean",
		"human-cosigned",
		"yes",
		"dry-run",
		"uninstall",
		"interactive",
		"claude-code",
		"cursor",
		"codex",
		"git-hook",
		"keyless",
		"oidc",
	]);
	for (let index = 0; index < argv.length; index += 1) {
		const arg = argv[index] ?? "";
		if (arg === "--") {
			positionals.push(...argv.slice(index + 1));
			break;
		}
		if (!arg.startsWith("--")) {
			if (command === "") {
				command = arg;
			} else {
				positionals.push(arg);
			}
			continue;
		}
		const eq = arg.indexOf("=");
		const name = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
		if (name === "") {
			throw new UsageError("empty flag");
		}
		if (booleans.has(name) && eq === -1) {
			flags.set(name, ["true"]);
			continue;
		}
		const value = eq === -1 ? argv[index + 1] : arg.slice(eq + 1);
		if (value === undefined || (eq === -1 && value.startsWith("--"))) {
			throw new UsageError(`missing value for --${name}`);
		}
		if (eq === -1) {
			index += 1;
		}
		const list = flags.get(name) ?? [];
		list.push(value);
		flags.set(name, list);
	}
	return { command, positionals, flags, help: flags.has("help") };
}

function required(flags: Flags, name: string): string {
	const value = optional(flags, name);
	if (value === undefined) {
		throw new UsageError(`missing --${name}`);
	}
	return value;
}

function optional(flags: Flags, name: string): string | undefined {
	const values = flags.get(name);
	return values === undefined ? undefined : values[values.length - 1];
}

function repeat(flags: Flags, name: string): string[] {
	return flags.get(name) ?? [];
}

function u64(text: string, label: string): bigint {
	if (!/^\d+$/.test(text)) {
		throw new UsageError(`${label} must be an unsigned integer`);
	}
	const value = BigInt(text);
	if (value >= 2n ** 64n) {
		throw new UsageError(`${label} must fit in u64`);
	}
	return value;
}

function optionalU64(
	text: string | undefined,
	label: string,
): bigint | undefined {
	return text === undefined ? undefined : u64(text, label);
}

function numberFlag(text: string, label: string): number {
	if (!/^\d+$/.test(text)) {
		throw new UsageError(`${label} must be an integer`);
	}
	const value = Number(text);
	if (!Number.isSafeInteger(value)) {
		throw new UsageError(`${label} is out of range`);
	}
	return value;
}

function key32(text: string, label: string): Uint8Array {
	const raw = readEd25519Key(text);
	if (raw === undefined) {
		throw new UsageError(`${label} must be 32 bytes`);
	}
	return raw;
}

function hexBytes(text: string, label: string): Uint8Array {
	if (text.length % 2 !== 0 || /[^0-9a-fA-F]/.test(text)) {
		throw new UsageError(`${label} must be hex`);
	}
	return fromHex(text.toLowerCase());
}

function exactHex(text: string, length: number, label: string): Uint8Array {
	const bytes = hexBytes(text, label);
	if (bytes.length !== length) {
		throw new UsageError(`${label} must be ${length} bytes`);
	}
	return bytes;
}

function readJson(path: string): unknown {
	try {
		return JSON.parse(readFileSync(path, "utf8")) as unknown;
	} catch (error) {
		const message = error instanceof Error ? error.message : "unreadable";
		throw new UsageError(`cannot read ${path}: ${message}`);
	}
}

function textField(value: Record<string, unknown>, key: string): string {
	const field = value[key];
	if (typeof field !== "string") {
		throw new UsageError(`staple ${key} is missing`);
	}
	return field;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function leadingCommand(argv: readonly string[]): string {
	for (const arg of argv) {
		if (arg === "--") {
			return "";
		}
		if (!arg.startsWith("--")) {
			return arg;
		}
	}
	return "";
}

function finishCheck<T extends object>(
	json: boolean,
	ok: boolean,
	body: T,
	text: string,
	error: string,
	next: string,
): void {
	if (ok) {
		emit(json, body, text);
		return;
	}
	emit(json, withError(body, error, EXIT_FAIL, next), text);
	if (!json) {
		process.stderr.write(textFailure(error, next));
	}
	process.exit(EXIT_FAIL);
}

function emit(json: boolean, value: unknown, text: string): void {
	if (json) {
		process.stdout.write(`${JSON.stringify(value)}\n`);
		return;
	}
	process.stdout.write(text);
}

function report(error: unknown, json: boolean, command: string): void {
	const message = error instanceof Error ? error.message : "unknown failure";
	const code =
		error instanceof UsageError ||
		error instanceof CodingUsageError ||
		error instanceof NativeUsageError ||
		error instanceof PortableUsageError ||
		error instanceof KeylessUsageError ||
		(error instanceof CertificateError && error.code === "invalid_input")
			? EXIT_USAGE
			: EXIT_FAIL;
	fail(code, json, message, nextFor(command, code, message));
}

function fail(
	code: typeof EXIT_FAIL | typeof EXIT_USAGE,
	json: boolean,
	message: string,
	next: string,
): never {
	if (json) {
		process.stdout.write(`${JSON.stringify(errorBody(message, code, next))}\n`);
	} else {
		process.stderr.write(textFailure(message, next));
	}
	process.exit(code);
}

main();

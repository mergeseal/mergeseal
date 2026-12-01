/**
 * No-account lookup. A caller pastes an id or a certificate and receives
 * only the id, status, latest undo, and freshness pin.
 */

import { fromHex, toHex } from "../v1_1/bytes.js";
import { certificateDigest, parseNativeToken } from "./cert.js";
import { assertNever, CERT_ID_BYTES } from "./domain.js";
import type { Registry, StatusRow } from "./registry.js";

export type LookupStatus =
	| "current"
	| "revoked"
	| "superseded"
	| "withdrawn"
	| "unknown";

export type PublicUndo = {
	readonly reason: "revoked" | "superseded" | "withdrawn";
	readonly atMs: string;
};

export type PublicLookup = {
	readonly id: string;
	readonly status: LookupStatus;
	readonly undo: PublicUndo | null;
	readonly freshnessPin: string | null;
};

export function readPublicLookup(
	registry: Registry,
	query: string,
): PublicLookup {
	const found = lookupQuery(registry, query.trim());
	if (found === undefined) {
		return { id: "", status: "unknown", undo: null, freshnessPin: null };
	}
	return present(toHex(found.id), found.row);
}

export function publicLookupJson(view: PublicLookup): Record<string, unknown> {
	return {
		id: view.id,
		status: view.status,
		undo: view.undo,
		freshnessPin: view.freshnessPin,
	};
}

export function lookupPage(
	view: PublicLookup | undefined,
	prefill: string,
): string {
	const shown = /^[0-9a-f]{32}$/.test(prefill) ? prefill : "";
	const result =
		view === undefined
			? `<p id="empty">Paste an id or a certificate to look it up.</p>`
			: resultList(view);
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Certificate lookup</title>
<style>
  :root { color-scheme: light; }
  body { margin: 0; font: 16px/1.45 Palatino, "Palatino Linotype", serif; background: #f3efe6; color: #1d1a16; }
  main { max-width: 40rem; margin: 0 auto; padding: 2rem 1.25rem 3rem; }
  h1 { font-size: 1.8rem; margin: 0.2rem 0 0.6rem; }
  .eyebrow { letter-spacing: 0.08em; text-transform: uppercase; font: 0.72rem/1 sans-serif; color: #6b6256; margin: 0; }
  p { margin: 0.4rem 0 1rem; }
  form { display: grid; gap: 0.6rem; margin: 1.2rem 0; }
  textarea { width: 100%; box-sizing: border-box; font: 0.9rem/1.4 ui-monospace, monospace; padding: 0.6rem; border: 1px solid #c8bfb0; background: #fffdf8; }
  button { justify-self: start; font: 0.95rem/1 sans-serif; background: #1d4a3f; color: #f6f3ec; border: 0; padding: 0.55rem 0.9rem; }
  dl { display: grid; grid-template-columns: 9rem 1fr; gap: 0.45rem 0.8rem; margin: 0; background: #fffdf8; border: 1px solid #c8bfb0; padding: 1rem; }
  dt { font: 0.78rem/1.3 sans-serif; text-transform: uppercase; letter-spacing: 0.04em; color: #6b6256; }
  dd { margin: 0; font-family: ui-monospace, monospace; overflow-wrap: anywhere; }
</style>
</head>
<body>
<main>
<p class="eyebrow">No account</p>
<h1>Certificate lookup</h1>
<p>Paste a certificate id or an ac1 token. This page shows the id, the status, the latest undo, and the freshness pin. It does not show code, prompts, or diffs. The offline merge gate does not use this lookup.</p>
<form method="post" action="/lookup">
<label>Id or certificate
<textarea name="q" rows="6" spellcheck="false">${shown}</textarea>
</label>
<button type="submit">Look up</button>
</form>
<section id="result" aria-label="Lookup result">
<h2>Result</h2>
${result}
</section>
</main>
</body>
</html>
`;
}

function resultList(view: PublicLookup): string {
	const id = view.id.length === 0 ? "unknown" : view.id;
	const undo =
		view.undo === null ? "none" : `${view.undo.reason} at ${view.undo.atMs}`;
	const pin = view.freshnessPin ?? "none";
	return `<dl>
<dt>Id</dt><dd id="lookup-id">${id}</dd>
<dt>Status</dt><dd id="lookup-status">${view.status}</dd>
<dt>Latest undo</dt><dd id="lookup-undo">${undo}</dd>
<dt>Freshness pin</dt><dd id="lookup-pin">${pin}</dd>
</dl>`;
}

function present(id: string, row: StatusRow | undefined): PublicLookup {
	if (row === undefined) {
		return { id, status: "unknown", undo: null, freshnessPin: null };
	}
	const undo = undoOf(row);
	return {
		id,
		status: statusOf(row),
		undo,
		freshnessPin: row.freshnessPinMs.toString(),
	};
}

function statusOf(row: StatusRow): LookupStatus {
	if (row.undo === undefined) {
		return "current";
	}
	switch (row.undo.reason) {
		case 1:
			return "revoked";
		case 2:
			return "superseded";
		case 3:
			return "withdrawn";
		default:
			return assertNever(row.undo.reason);
	}
}

function undoOf(row: StatusRow): PublicUndo | null {
	if (row.undo === undefined) {
		return null;
	}
	switch (row.undo.reason) {
		case 1:
			return { reason: "revoked", atMs: row.undo.atMs.toString() };
		case 2:
			return { reason: "superseded", atMs: row.undo.atMs.toString() };
		case 3:
			return { reason: "withdrawn", atMs: row.undo.atMs.toString() };
		default:
			return assertNever(row.undo.reason);
	}
}

function lookupQuery(
	registry: Registry,
	query: string,
): { id: Uint8Array; row: StatusRow | undefined } | undefined {
	if (/^[0-9a-fA-F]{64}$/.test(query)) {
		const digest = fromHex(query.toLowerCase());
		return {
			id: digest.subarray(0, CERT_ID_BYTES),
			row: registry.readStatusByDigest(digest),
		};
	}
	if (query.startsWith("ac1.")) {
		const parsed = parseNativeToken(query);
		if (parsed === undefined || parsed.id.length !== CERT_ID_BYTES) {
			return undefined;
		}
		return {
			id: parsed.id,
			row: registry.readStatusByDigest(certificateDigest(parsed.bytes)),
		};
	}
	const id = idFromQuery(query);
	if (id === undefined) {
		return undefined;
	}
	return { id, row: registry.readStatus(id) };
}

function idFromQuery(query: string): Uint8Array | undefined {
	if (/^[0-9a-fA-F]{32}$/.test(query)) {
		return fromHex(query.toLowerCase());
	}
	if (!query.startsWith("ac1.")) {
		return undefined;
	}
	const parsed = parseNativeToken(query);
	if (parsed === undefined || parsed.id.length !== CERT_ID_BYTES) {
		return undefined;
	}
	return parsed.id;
}

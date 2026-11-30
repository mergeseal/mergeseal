/**
 * Display fields for an ac1. token. The WASM verifier decides validity.
 * This reader only lifts tier, timestamps, and the compact byte length.
 */

const MAX_CERT = 4096;
const MAX_DEPTH = 16;
const U64 = 2n ** 64n;

const ALPHABET =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const DECODE = new Int16Array(128).fill(-1);
for (let index = 0; index < ALPHABET.length; index += 1) {
	DECODE[ALPHABET.charCodeAt(index)] = index;
}

export function flipOneByte(token) {
	const trimmed = token.trim();
	if (!trimmed.startsWith("ac1.")) {
		return undefined;
	}
	const bytes = base64UrlDecodeStrict(trimmed.slice(4));
	if (bytes === undefined || bytes.length === 0) {
		return undefined;
	}
	const next = new Uint8Array(bytes);
	const index = next.length - 1;
	const byte = next[index];
	if (byte === undefined) {
		return undefined;
	}
	next[index] = byte ^ 0x01;
	return `ac1.${base64UrlEncode(next)}`;
}

export function readDisplay(token) {
	const trimmed = token.trim();
	if (!trimmed.startsWith("ac1.")) {
		return undefined;
	}
	const payload = trimmed.slice(4);
	if (payload.length === 0) {
		return undefined;
	}
	const bytes = base64UrlDecodeStrict(payload);
	if (bytes === undefined) {
		return undefined;
	}
	const core = bytes.length <= MAX_CERT ? readCore(bytes) : undefined;
	return {
		bytes: bytes.length,
		tier: core?.tier ?? null,
		issuedAtMs: core?.issuedAtMs ?? null,
		freshUntilMs: core?.freshUntilMs ?? null,
		expiresAtMs: core?.expiresAtMs ?? null,
	};
}

function readCore(bytes) {
	let value;
	try {
		const reader = new Reader(bytes);
		value = readValue(reader, 0);
		if (reader.offset !== bytes.length || value.type !== "map") {
			return undefined;
		}
	} catch {
		return undefined;
	}
	const core = mapGet(value.entries, 3n);
	if (core === undefined || core.type !== "map") {
		return undefined;
	}
	const issuedAtMs = uintOf(mapGet(core.entries, 1n));
	const freshUntilMs = uintOf(mapGet(core.entries, 2n));
	const expiresAtMs = uintOf(mapGet(core.entries, 3n));
	if (
		issuedAtMs === undefined ||
		freshUntilMs === undefined ||
		expiresAtMs === undefined
	) {
		return undefined;
	}
	const tierRaw = mapGet(core.entries, 4n);
	let tier = 0;
	if (tierRaw !== undefined) {
		const parsed = uintOf(tierRaw);
		if (parsed === undefined || parsed > 7n) {
			return undefined;
		}
		tier = Number(parsed);
	}
	return { tier, issuedAtMs, freshUntilMs, expiresAtMs };
}

function mapGet(entries, key) {
	for (const entry of entries) {
		if (entry[0] === key) {
			return entry[1];
		}
	}
	return undefined;
}

function uintOf(value) {
	if (value === undefined || value.type !== "int") {
		return undefined;
	}
	if (value.value < 0n || value.value >= U64) {
		return undefined;
	}
	return value.value;
}

class Reader {
	constructor(bytes) {
		this.bytes = bytes;
		this.offset = 0;
	}

	u8() {
		const byte = this.bytes[this.offset];
		if (byte === undefined) {
			throw new Error("truncated");
		}
		this.offset += 1;
		return byte;
	}

	take(length) {
		if (length > this.bytes.length - this.offset) {
			throw new Error("truncated");
		}
		const slice = this.bytes.subarray(this.offset, this.offset + length);
		this.offset += length;
		return slice;
	}
}

function readValue(reader, depth) {
	const initial = reader.u8();
	const major = initial >> 5;
	const additional = initial & 0x1f;
	if (additional > 27 || additional === 31 || major === 6 || major === 7) {
		throw new Error("unsupported");
	}
	const argument = readArgument(reader, additional);
	if (minimalAdditional(argument) !== additional) {
		throw new Error("non-minimal");
	}
	if (major === 0) {
		return { type: "int", value: argument };
	}
	if (major === 1) {
		return { type: "int", value: -1n - argument };
	}
	if ((major === 4 || major === 5) && depth >= MAX_DEPTH) {
		throw new Error("depth");
	}
	const length = argumentToLength(
		argument,
		reader.bytes.length - reader.offset,
	);
	if (major === 2) {
		return { type: "bytes", value: reader.take(length) };
	}
	if (major === 3) {
		const raw = reader.take(length);
		const text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
		return { type: "text", value: text };
	}
	if (major === 4) {
		const items = [];
		for (let index = 0; index < length; index += 1) {
			items.push(readValue(reader, depth + 1));
		}
		return { type: "array", value: items };
	}
	if (major === 5) {
		const entries = [];
		let previous;
		for (let index = 0; index < length; index += 1) {
			const key = readValue(reader, depth + 1);
			if (key.type !== "int" || key.value < 0n) {
				throw new Error("map key");
			}
			if (previous !== undefined && key.value <= previous) {
				throw new Error("map order");
			}
			previous = key.value;
			entries.push([key.value, readValue(reader, depth + 1)]);
		}
		return { type: "map", entries };
	}
	throw new Error("unsupported");
}

function readArgument(reader, additional) {
	if (additional < 24) {
		return BigInt(additional);
	}
	const width = argumentWidth(additional);
	let value = 0n;
	for (let index = 0; index < width; index += 1) {
		value = (value << 8n) | BigInt(reader.u8());
	}
	return value;
}

function argumentWidth(additional) {
	if (additional === 24) {
		return 1;
	}
	if (additional === 25) {
		return 2;
	}
	if (additional === 26) {
		return 4;
	}
	return 8;
}

function minimalAdditional(value) {
	if (value < 24n) {
		return Number(value);
	}
	if (value < 256n) {
		return 24;
	}
	if (value < 65536n) {
		return 25;
	}
	if (value < 2n ** 32n) {
		return 26;
	}
	return 27;
}

function argumentToLength(argument, remaining) {
	if (argument > BigInt(remaining)) {
		throw new Error("length");
	}
	return Number(argument);
}

function base64UrlDecodeStrict(input) {
	if (input.length % 4 === 1) {
		return undefined;
	}
	const values = new Uint8Array(input.length);
	for (let index = 0; index < input.length; index += 1) {
		const code = input.charCodeAt(index);
		if (code > 127) {
			return undefined;
		}
		const value = DECODE[code] ?? -1;
		if (value < 0) {
			return undefined;
		}
		values[index] = value;
	}
	const mod = input.length % 4;
	if (mod === 2 && ((values[input.length - 1] ?? 0) & 0b001111) !== 0) {
		return undefined;
	}
	if (mod === 3 && ((values[input.length - 1] ?? 0) & 0b000011) !== 0) {
		return undefined;
	}
	const out = new Uint8Array(Math.floor((input.length * 3) / 4));
	let offset = 0;
	let index = 0;
	while (index + 4 <= input.length) {
		const chunk =
			((values[index] ?? 0) << 18) |
			((values[index + 1] ?? 0) << 12) |
			((values[index + 2] ?? 0) << 6) |
			(values[index + 3] ?? 0);
		out[offset] = (chunk >> 16) & 0xff;
		out[offset + 1] = (chunk >> 8) & 0xff;
		out[offset + 2] = chunk & 0xff;
		offset += 3;
		index += 4;
	}
	if (mod === 2) {
		const chunk =
			((values[index] ?? 0) << 18) | ((values[index + 1] ?? 0) << 12);
		out[offset] = (chunk >> 16) & 0xff;
	} else if (mod === 3) {
		const chunk =
			((values[index] ?? 0) << 18) |
			((values[index + 1] ?? 0) << 12) |
			((values[index + 2] ?? 0) << 6);
		out[offset] = (chunk >> 16) & 0xff;
		out[offset + 1] = (chunk >> 8) & 0xff;
	}
	if (base64UrlEncode(out) !== input) {
		return undefined;
	}
	return out;
}

function base64UrlEncode(bytes) {
	let out = "";
	let index = 0;
	while (index + 3 <= bytes.length) {
		const chunk =
			((bytes[index] ?? 0) << 16) |
			((bytes[index + 1] ?? 0) << 8) |
			(bytes[index + 2] ?? 0);
		out += charAt(chunk >> 18);
		out += charAt(chunk >> 12);
		out += charAt(chunk >> 6);
		out += charAt(chunk);
		index += 3;
	}
	const rest = bytes.length - index;
	if (rest === 1) {
		const chunk = (bytes[index] ?? 0) << 16;
		out += charAt(chunk >> 18);
		out += charAt(chunk >> 12);
	} else if (rest === 2) {
		const chunk = ((bytes[index] ?? 0) << 16) | ((bytes[index + 1] ?? 0) << 8);
		out += charAt(chunk >> 18);
		out += charAt(chunk >> 12);
		out += charAt(chunk >> 6);
	}
	return out;
}

function charAt(value) {
	return ALPHABET[value & 63] ?? "";
}

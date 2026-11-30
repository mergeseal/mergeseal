/**
 * RFC 8949 §4.2 Core Deterministic CBOR.
 * Integer map keys only, minimal lengths, definite lengths,
 * no tags, no floats, no simple values. Booleans are integers 0 and 1.
 */

import { bytesEqual } from "./bytes.js";
import { MAX_CBOR_DEPTH } from "./domain.js";

export class CborError extends Error {
	readonly code = "cbor";

	constructor(message: string) {
		super(message);
		this.name = "CborError";
	}
}

export type Cbor =
	| { readonly type: "int"; readonly value: bigint }
	| { readonly type: "bytes"; readonly value: Uint8Array }
	| { readonly type: "text"; readonly value: string }
	| { readonly type: "array"; readonly value: readonly Cbor[] }
	| { readonly type: "map"; readonly value: readonly MapEntry[] };

export type MapEntry = readonly [bigint, Cbor];

const U64 = 2n ** 64n;

export function cInt(value: bigint | number): Cbor {
	const parsed = typeof value === "bigint" ? value : BigInt(value);
	if (parsed >= 0n) {
		if (parsed >= U64) {
			throw new CborError("unsigned integer exceeds u64");
		}
	} else if (-1n - parsed >= U64) {
		throw new CborError("negative integer exceeds CBOR nint range");
	}
	return { type: "int", value: parsed };
}

export function cBytes(value: Uint8Array): Cbor {
	return { type: "bytes", value: value.slice() };
}

export function cText(value: string): Cbor {
	const encoded = new TextEncoder().encode(value);
	const decoded = new TextDecoder("utf-8", { fatal: true }).decode(encoded);
	if (decoded !== value) {
		throw new CborError("text is not valid unicode");
	}
	return { type: "text", value };
}

export function cArray(value: readonly Cbor[]): Cbor {
	return { type: "array", value: value.slice() };
}

export function cMap(
	entries: readonly (readonly [number | bigint, Cbor])[],
): Cbor {
	const normalized: MapEntry[] = entries.map(([key, value]) => {
		const parsed = typeof key === "bigint" ? key : BigInt(key);
		if (parsed < 0n || parsed >= U64) {
			throw new CborError("map keys must be uint");
		}
		return [parsed, value];
	});
	normalized.sort((left, right) => compareBigint(left[0], right[0]));
	for (let index = 1; index < normalized.length; index += 1) {
		if (normalized[index]?.[0] === normalized[index - 1]?.[0]) {
			throw new CborError("duplicate map key");
		}
	}
	return { type: "map", value: normalized };
}

export function encodeCbor(value: Cbor): Uint8Array {
	const out: number[] = [];
	writeValue(value, 0, out);
	return Uint8Array.from(out);
}

export function decodeCbor(bytes: Uint8Array): Cbor {
	const reader = new Reader(bytes);
	const value = readValue(reader, 0);
	if (reader.offset !== bytes.length) {
		throw new CborError("trailing bytes");
	}
	return value;
}

export function decodeCanonical(bytes: Uint8Array): Cbor {
	const value = decodeCbor(bytes);
	if (!bytesEqual(encodeCbor(value), bytes)) {
		throw new CborError("not canonical");
	}
	return value;
}

export function readMap(
	value: Cbor,
	allowed: readonly number[],
	required: readonly number[],
): Map<number, Cbor> | undefined {
	if (value.type !== "map") {
		return undefined;
	}
	const allow = new Set(allowed);
	const out = new Map<number, Cbor>();
	for (const [key, item] of value.value) {
		if (key > BigInt(Number.MAX_SAFE_INTEGER)) {
			return undefined;
		}
		const index = Number(key);
		if (!allow.has(index) || out.has(index)) {
			return undefined;
		}
		out.set(index, item);
	}
	for (const key of required) {
		if (!out.has(key)) {
			return undefined;
		}
	}
	return out;
}

export function asUint(value: Cbor | undefined): bigint | undefined {
	if (value === undefined || value.type !== "int") {
		return undefined;
	}
	if (value.value < 0n || value.value >= U64) {
		return undefined;
	}
	return value.value;
}

export function asBytes(
	value: Cbor | undefined,
	length?: number,
): Uint8Array | undefined {
	if (value === undefined || value.type !== "bytes") {
		return undefined;
	}
	if (length !== undefined && value.value.length !== length) {
		return undefined;
	}
	return value.value;
}

export function asText(value: Cbor | undefined): string | undefined {
	if (value === undefined || value.type !== "text") {
		return undefined;
	}
	return value.value;
}

export function asArray(value: Cbor | undefined): readonly Cbor[] | undefined {
	if (value === undefined || value.type !== "array") {
		return undefined;
	}
	return value.value;
}

function writeValue(value: Cbor, depth: number, out: number[]): void {
	if (
		(value.type === "array" || value.type === "map") &&
		depth >= MAX_CBOR_DEPTH
	) {
		throw new CborError("max nesting depth");
	}
	switch (value.type) {
		case "int":
			writeInteger(value.value, out);
			return;
		case "bytes":
			writeHeader(2, BigInt(value.value.length), out);
			for (const byte of value.value) {
				out.push(byte);
			}
			return;
		case "text": {
			const encoded = new TextEncoder().encode(value.value);
			writeHeader(3, BigInt(encoded.length), out);
			for (const byte of encoded) {
				out.push(byte);
			}
			return;
		}
		case "array":
			writeHeader(4, BigInt(value.value.length), out);
			for (const item of value.value) {
				writeValue(item, depth + 1, out);
			}
			return;
		case "map":
			writeHeader(5, BigInt(value.value.length), out);
			for (const [key, item] of value.value) {
				writeInteger(key, out);
				writeValue(item, depth + 1, out);
			}
			return;
		default: {
			const _exhaustive: never = value;
			throw new CborError(`unexpected ${_exhaustive}`);
		}
	}
}

function writeInteger(value: bigint, out: number[]): void {
	if (value >= 0n) {
		writeHeader(0, value, out);
		return;
	}
	writeHeader(1, -1n - value, out);
}

function writeHeader(major: number, value: bigint, out: number[]): void {
	if (value < 0n || value >= U64) {
		throw new CborError("CBOR argument out of range");
	}
	const additional = minimalAdditional(value);
	if (additional < 24) {
		out.push((major << 5) | additional);
		return;
	}
	out.push((major << 5) | additional);
	const width = widthOf(additional);
	for (let shift = width - 1; shift >= 0; shift -= 1) {
		out.push(Number((value >> BigInt(shift * 8)) & 0xffn));
	}
}

function minimalAdditional(value: bigint): number {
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

function widthOf(additional: number): number {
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

class Reader {
	offset = 0;

	constructor(readonly bytes: Uint8Array) {}

	u8(): number {
		const byte = this.bytes[this.offset];
		if (byte === undefined) {
			throw new CborError("truncated");
		}
		this.offset += 1;
		return byte;
	}

	take(length: number): Uint8Array {
		if (length > this.bytes.length - this.offset) {
			throw new CborError("truncated");
		}
		const slice = this.bytes.subarray(this.offset, this.offset + length);
		this.offset += length;
		return slice;
	}
}

function readValue(reader: Reader, depth: number): Cbor {
	const initial = reader.u8();
	const major = initial >> 5;
	const additional = initial & 0x1f;
	if (additional === 31) {
		throw new CborError("indefinite length");
	}
	if (major === 6 || major === 7) {
		throw new CborError("tags and simple values are rejected");
	}
	if (additional > 27) {
		throw new CborError("reserved additional info");
	}
	const argument = readArgument(reader, additional);
	if (minimalAdditional(argument) !== additional) {
		throw new CborError("non-minimal integer");
	}
	if ((major === 4 || major === 5) && depth >= MAX_CBOR_DEPTH) {
		throw new CborError("max nesting depth");
	}
	if (major === 0) {
		return { type: "int", value: argument };
	}
	if (major === 1) {
		return { type: "int", value: -1n - argument };
	}
	const length = argumentToLength(
		argument,
		reader.bytes.length - reader.offset,
	);
	if (major === 2) {
		return { type: "bytes", value: reader.take(length).slice() };
	}
	if (major === 3) {
		const raw = reader.take(length);
		try {
			const text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
			return { type: "text", value: text };
		} catch {
			throw new CborError("invalid utf-8");
		}
	}
	if (major === 4) {
		const items: Cbor[] = [];
		for (let index = 0; index < length; index += 1) {
			items.push(readValue(reader, depth + 1));
		}
		return { type: "array", value: items };
	}
	if (major === 5) {
		const entries: MapEntry[] = [];
		let previous: bigint | undefined;
		for (let index = 0; index < length; index += 1) {
			const key = readValue(reader, depth + 1);
			if (key.type !== "int" || key.value < 0n) {
				throw new CborError("map keys must be uint");
			}
			if (previous !== undefined && key.value <= previous) {
				throw new CborError("map keys must be strictly increasing");
			}
			previous = key.value;
			entries.push([key.value, readValue(reader, depth + 1)]);
		}
		return { type: "map", value: entries };
	}
	throw new CborError("unsupported major type");
}

function readArgument(reader: Reader, additional: number): bigint {
	if (additional < 24) {
		return BigInt(additional);
	}
	const width = widthOf(additional);
	let value = 0n;
	for (let index = 0; index < width; index += 1) {
		value = (value << 8n) | BigInt(reader.u8());
	}
	return value;
}

function argumentToLength(argument: bigint, remaining: number): number {
	if (argument > BigInt(remaining)) {
		throw new CborError("length exceeds input");
	}
	return Number(argument);
}

function compareBigint(left: bigint, right: bigint): number {
	if (left < right) {
		return -1;
	}
	if (left > right) {
		return 1;
	}
	return 0;
}

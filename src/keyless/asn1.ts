/**
 * Minimal DER for the Ed25519 certificates Fulcio-style keyless signing uses.
 * Lengths are definite and, on the way out, as short as DER allows.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import { concat } from "../v1_1/bytes.js";
import { KeylessVerifyError } from "./errors.js";

const BASE64 =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_DEC = new Int16Array(128).fill(-1);
for (let index = 0; index < BASE64.length; index += 1) {
	BASE64_DEC[BASE64.charCodeAt(index)] = index;
}

export type DerNode = {
	readonly tag: number;
	readonly constructed: boolean;
	readonly value: Uint8Array;
	readonly children: readonly DerNode[];
};

export function tlv(tag: number, content: Uint8Array): Uint8Array {
	const length = derLength(content.length);
	const out = new Uint8Array(1 + length.length + content.length);
	out[0] = tag;
	out.set(length, 1);
	out.set(content, 1 + length.length);
	return out;
}

export function sequence(parts: readonly Uint8Array[]): Uint8Array {
	return tlv(0x30, concat(parts));
}

export function derOid(dotted: string): Uint8Array {
	const arcs = dotted.split(".");
	if (arcs.length < 2) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const first = Number(arcs[0]);
	const second = Number(arcs[1]);
	if (
		!Number.isInteger(first) ||
		!Number.isInteger(second) ||
		first < 0 ||
		second < 0
	) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const body: number[] = [];
	pushBase128(body, first * 40 + second);
	for (let index = 2; index < arcs.length; index += 1) {
		const arc = Number(arcs[index]);
		if (!Number.isInteger(arc) || arc < 0) {
			throw new KeylessVerifyError("invalid_certificate");
		}
		pushBase128(body, arc);
	}
	return tlv(0x06, Uint8Array.from(body));
}

export function oidContent(dotted: string): Uint8Array {
	const encoded = derOid(dotted);
	const length = encoded[1] ?? 0;
	if (length >= 0x80) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return encoded.subarray(2, 2 + length);
}

export function derUtf8(text: string): Uint8Array {
	return tlv(0x0c, utf8(text));
}

export function derBoolean(value: boolean): Uint8Array {
	return tlv(0x01, Uint8Array.of(value ? 0xff : 0x00));
}

export function derInteger(bytes: Uint8Array): Uint8Array {
	let start = 0;
	while (
		start < bytes.length - 1 &&
		bytes[start] === 0 &&
		((bytes[start + 1] ?? 0) & 0x80) === 0
	) {
		start += 1;
	}
	let content = bytes.subarray(start);
	if (content.length === 0) {
		content = Uint8Array.of(0);
	}
	if (((content[0] ?? 0) & 0x80) !== 0) {
		const padded = new Uint8Array(content.length + 1);
		padded.set(content, 1);
		content = padded;
	}
	return tlv(0x02, content);
}

export function derBitString(bytes: Uint8Array): Uint8Array {
	const content = new Uint8Array(bytes.length + 1);
	content.set(bytes, 1);
	return tlv(0x03, content);
}

export function parseDer(bytes: Uint8Array): DerNode {
	const read = readNode(bytes, 0);
	if (read.next !== bytes.length) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	return read.node;
}

export function encodeBase64(bytes: Uint8Array): string {
	let out = "";
	let index = 0;
	while (index + 3 <= bytes.length) {
		const chunk =
			((bytes[index] ?? 0) << 16) |
			((bytes[index + 1] ?? 0) << 8) |
			(bytes[index + 2] ?? 0);
		out += at(chunk >> 18);
		out += at(chunk >> 12);
		out += at(chunk >> 6);
		out += at(chunk);
		index += 3;
	}
	const rest = bytes.length - index;
	if (rest === 1) {
		const chunk = (bytes[index] ?? 0) << 16;
		out += at(chunk >> 18);
		out += at(chunk >> 12);
		out += "==";
	} else if (rest === 2) {
		const chunk = ((bytes[index] ?? 0) << 16) | ((bytes[index + 1] ?? 0) << 8);
		out += at(chunk >> 18);
		out += at(chunk >> 12);
		out += at(chunk >> 6);
		out += "=";
	}
	return out;
}

export function decodeBase64(input: string): Uint8Array | undefined {
	if (input.length === 0 || input.length % 4 !== 0) {
		return undefined;
	}
	let padding = 0;
	if (input.endsWith("==")) {
		padding = 2;
	} else if (input.endsWith("=")) {
		padding = 1;
	}
	const values = new Uint8Array(input.length);
	for (let index = 0; index < input.length - padding; index += 1) {
		const code = input.charCodeAt(index);
		if (code > 127) {
			return undefined;
		}
		const value = BASE64_DEC[code] ?? -1;
		if (value < 0) {
			return undefined;
		}
		values[index] = value;
	}
	if (padding === 1 && ((values[input.length - 2] ?? 0) & 0b0011) !== 0) {
		return undefined;
	}
	if (padding === 2 && ((values[input.length - 3] ?? 0) & 0b001111) !== 0) {
		return undefined;
	}
	const out = new Uint8Array((input.length / 4) * 3 - padding);
	let offset = 0;
	for (let index = 0; index < input.length; index += 4) {
		const chunk =
			((values[index] ?? 0) << 18) |
			((values[index + 1] ?? 0) << 12) |
			((values[index + 2] ?? 0) << 6) |
			(values[index + 3] ?? 0);
		if (offset < out.length) {
			out[offset] = (chunk >> 16) & 0xff;
			offset += 1;
		}
		if (offset < out.length) {
			out[offset] = (chunk >> 8) & 0xff;
			offset += 1;
		}
		if (offset < out.length) {
			out[offset] = chunk & 0xff;
			offset += 1;
		}
	}
	return out;
}

export function encodePem(label: string, der: Uint8Array): string {
	const body = encodeBase64(der);
	const lines: string[] = [];
	for (let index = 0; index < body.length; index += 64) {
		lines.push(body.slice(index, index + 64));
	}
	return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

export function decodePemBody(pem: string): Uint8Array | undefined {
	const lines = pem.replaceAll("\r\n", "\n").split("\n");
	let body = "";
	for (const line of lines) {
		if (line.startsWith("-----") || line.length === 0) {
			continue;
		}
		body += line.trim();
	}
	return decodeBase64(body);
}

function at(value: number): string {
	return BASE64[value & 63] ?? "";
}

function derLength(length: number): Uint8Array {
	if (length < 0x80) {
		return Uint8Array.of(length);
	}
	if (length <= 0xff) {
		return Uint8Array.of(0x81, length);
	}
	if (length <= 0xffff) {
		return Uint8Array.of(0x82, (length >> 8) & 0xff, length & 0xff);
	}
	throw new KeylessVerifyError("invalid_certificate");
}

function pushBase128(out: number[], value: number): void {
	const stack = [value & 0x7f];
	let rest = Math.floor(value / 128);
	while (rest > 0) {
		stack.push((rest & 0x7f) | 0x80);
		rest = Math.floor(rest / 128);
	}
	for (let index = stack.length - 1; index >= 0; index -= 1) {
		out.push(stack[index] ?? 0);
	}
}

function readNode(
	bytes: Uint8Array,
	offset: number,
): { readonly node: DerNode; readonly next: number } {
	if (offset >= bytes.length) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const tag = bytes[offset] ?? 0;
	if ((tag & 0x1f) === 0x1f) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	let cursor = offset + 1;
	if (cursor >= bytes.length) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	let length = bytes[cursor] ?? 0;
	cursor += 1;
	if ((length & 0x80) !== 0) {
		const count = length & 0x7f;
		if (count === 0 || count > 3) {
			throw new KeylessVerifyError("invalid_certificate");
		}
		length = 0;
		for (let index = 0; index < count; index += 1) {
			if (cursor >= bytes.length) {
				throw new KeylessVerifyError("invalid_certificate");
			}
			length = (length << 8) | (bytes[cursor] ?? 0);
			cursor += 1;
		}
	}
	const end = cursor + length;
	if (end > bytes.length) {
		throw new KeylessVerifyError("invalid_certificate");
	}
	const value = bytes.subarray(cursor, end);
	const constructed = (tag & 0x20) !== 0;
	const children: DerNode[] = [];
	if (constructed) {
		let childAt = 0;
		while (childAt < value.length) {
			const child = readNode(value, childAt);
			children.push(child.node);
			childAt = child.next;
		}
	}
	return {
		node: { tag, constructed, value, children },
		next: end,
	};
}

function utf8(text: string): Uint8Array {
	return new TextEncoder().encode(text);
}

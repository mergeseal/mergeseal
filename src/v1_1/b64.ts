/**
 * Strict base64url (RFC 4648 §5): no padding, no whitespace,
 * and non-zero unused trailing bits are rejected.
 */

const ALPHABET =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const DECODE = new Int16Array(128).fill(-1);
for (let index = 0; index < ALPHABET.length; index += 1) {
	DECODE[ALPHABET.charCodeAt(index)] = index;
}

export function base64UrlEncode(bytes: Uint8Array): string {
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

export function base64UrlDecodeStrict(input: string): Uint8Array | undefined {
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
	if (mod === 2) {
		const last = values[input.length - 1] ?? 0;
		if ((last & 0b001111) !== 0) {
			return undefined;
		}
	} else if (mod === 3) {
		const last = values[input.length - 1] ?? 0;
		if ((last & 0b000011) !== 0) {
			return undefined;
		}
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

function charAt(value: number): string {
	return ALPHABET[value & 63] ?? "";
}

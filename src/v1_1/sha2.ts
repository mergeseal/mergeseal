/**
 * FIPS 180-4 SHA-256 and SHA-512.
 * Integer operations only, so v1.1 runs in Node and in the browser
 * without a runtime dependency.
 */

const H256 = [
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
	0x1f83d9ab, 0x5be0cd19,
];

const K256 = [
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
	0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
	0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
	0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
	0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
	0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const MASK64 = (1n << 64n) - 1n;

const H512 = [
	0x6a09e667f3bcc908n,
	0xbb67ae8584caa73bn,
	0x3c6ef372fe94f82bn,
	0xa54ff53a5f1d36f1n,
	0x510e527fade682d1n,
	0x9b05688c2b3e6c1fn,
	0x1f83d9abfb41bd6bn,
	0x5be0cd19137e2179n,
];

const K512 = [
	0x428a2f98d728ae22n,
	0x7137449123ef65cdn,
	0xb5c0fbcfec4d3b2fn,
	0xe9b5dba58189dbbcn,
	0x3956c25bf348b538n,
	0x59f111f1b605d019n,
	0x923f82a4af194f9bn,
	0xab1c5ed5da6d8118n,
	0xd807aa98a3030242n,
	0x12835b0145706fben,
	0x243185be4ee4b28cn,
	0x550c7dc3d5ffb4e2n,
	0x72be5d74f27b896fn,
	0x80deb1fe3b1696b1n,
	0x9bdc06a725c71235n,
	0xc19bf174cf692694n,
	0xe49b69c19ef14ad2n,
	0xefbe4786384f25e3n,
	0x0fc19dc68b8cd5b5n,
	0x240ca1cc77ac9c65n,
	0x2de92c6f592b0275n,
	0x4a7484aa6ea6e483n,
	0x5cb0a9dcbd41fbd4n,
	0x76f988da831153b5n,
	0x983e5152ee66dfabn,
	0xa831c66d2db43210n,
	0xb00327c898fb213fn,
	0xbf597fc7beef0ee4n,
	0xc6e00bf33da88fc2n,
	0xd5a79147930aa725n,
	0x06ca6351e003826fn,
	0x142929670a0e6e70n,
	0x27b70a8546d22ffcn,
	0x2e1b21385c26c926n,
	0x4d2c6dfc5ac42aedn,
	0x53380d139d95b3dfn,
	0x650a73548baf63den,
	0x766a0abb3c77b2a8n,
	0x81c2c92e47edaee6n,
	0x92722c851482353bn,
	0xa2bfe8a14cf10364n,
	0xa81a664bbc423001n,
	0xc24b8b70d0f89791n,
	0xc76c51a30654be30n,
	0xd192e819d6ef5218n,
	0xd69906245565a910n,
	0xf40e35855771202an,
	0x106aa07032bbd1b8n,
	0x19a4c116b8d2d0c8n,
	0x1e376c085141ab53n,
	0x2748774cdf8eeb99n,
	0x34b0bcb5e19b48a8n,
	0x391c0cb3c5c95a63n,
	0x4ed8aa4ae3418acbn,
	0x5b9cca4f7763e373n,
	0x682e6ff3d6b2b8a3n,
	0x748f82ee5defb2fcn,
	0x78a5636f43172f60n,
	0x84c87814a1f0ab72n,
	0x8cc702081a6439ecn,
	0x90befffa23631e28n,
	0xa4506cebde82bde9n,
	0xbef9a3f7b2c67915n,
	0xc67178f2e372532bn,
	0xca273eceea26619cn,
	0xd186b8c721c0c207n,
	0xeada7dd6cde0eb1en,
	0xf57d4f7fee6ed178n,
	0x06f067aa72176fban,
	0x0a637dc5a2c898a6n,
	0x113f9804bef90daen,
	0x1b710b35131c471bn,
	0x28db77f523047d84n,
	0x32caab7b40c72493n,
	0x3c9ebe0a15c9bebcn,
	0x431d67c49c100d4cn,
	0x4cc5d4becb3e42b6n,
	0x597f299cfc657e2an,
	0x5fcb6fab3ad6faecn,
	0x6c44198c4a475817n,
];

export function sha256Bytes(bytes: Uint8Array): Uint8Array {
	const padded = pad(bytes, 64, 56, 8);
	const state = H256.slice();
	const view = new DataView(
		padded.buffer,
		padded.byteOffset,
		padded.byteLength,
	);
	for (let offset = 0; offset < padded.length; offset += 64) {
		const words = new Uint32Array(64);
		for (let index = 0; index < 16; index += 1) {
			words[index] = view.getUint32(offset + index * 4);
		}
		for (let index = 16; index < 64; index += 1) {
			const s0 = xor3(
				rotr32(wordAt(words, index - 15), 7),
				rotr32(wordAt(words, index - 15), 18),
				wordAt(words, index - 15) >>> 3,
			);
			const s1 = xor3(
				rotr32(wordAt(words, index - 2), 17),
				rotr32(wordAt(words, index - 2), 19),
				wordAt(words, index - 2) >>> 10,
			);
			words[index] = add32(
				add32(add32(wordAt(words, index - 16), s0), wordAt(words, index - 7)),
				s1,
			);
		}
		let a = state[0] ?? 0;
		let b = state[1] ?? 0;
		let c = state[2] ?? 0;
		let d = state[3] ?? 0;
		let e = state[4] ?? 0;
		let f = state[5] ?? 0;
		let g = state[6] ?? 0;
		let h = state[7] ?? 0;
		for (let index = 0; index < 64; index += 1) {
			const s1 = xor3(rotr32(e, 6), rotr32(e, 11), rotr32(e, 25));
			const ch = (e & f) ^ (~e & g);
			const temp1 = add32(
				add32(add32(add32(h, s1), ch), K256[index] ?? 0),
				wordAt(words, index),
			);
			const s0 = xor3(rotr32(a, 2), rotr32(a, 13), rotr32(a, 22));
			const maj = (a & b) ^ (a & c) ^ (b & c);
			const temp2 = add32(s0, maj);
			h = g;
			g = f;
			f = e;
			e = add32(d, temp1);
			d = c;
			c = b;
			b = a;
			a = add32(temp1, temp2);
		}
		state[0] = add32(state[0] ?? 0, a);
		state[1] = add32(state[1] ?? 0, b);
		state[2] = add32(state[2] ?? 0, c);
		state[3] = add32(state[3] ?? 0, d);
		state[4] = add32(state[4] ?? 0, e);
		state[5] = add32(state[5] ?? 0, f);
		state[6] = add32(state[6] ?? 0, g);
		state[7] = add32(state[7] ?? 0, h);
	}
	const out = new Uint8Array(32);
	const outView = new DataView(out.buffer);
	for (let index = 0; index < 8; index += 1) {
		outView.setUint32(index * 4, state[index] ?? 0);
	}
	return out;
}

export function sha512Bytes(bytes: Uint8Array): Uint8Array {
	const padded = pad(bytes, 128, 112, 16);
	const state = H512.slice();
	for (let offset = 0; offset < padded.length; offset += 128) {
		const words: bigint[] = [];
		for (let index = 0; index < 16; index += 1) {
			words.push(readU64(padded, offset + index * 8));
		}
		for (let index = 16; index < 80; index += 1) {
			const w15 = words[index - 15] ?? 0n;
			const w2 = words[index - 2] ?? 0n;
			const s0 = xor3b(rotr64(w15, 1), rotr64(w15, 8), w15 >> 7n);
			const s1 = xor3b(rotr64(w2, 19), rotr64(w2, 61), w2 >> 6n);
			words.push(
				add64(
					add64(add64(words[index - 16] ?? 0n, s0), words[index - 7] ?? 0n),
					s1,
				),
			);
		}
		let a = state[0] ?? 0n;
		let b = state[1] ?? 0n;
		let c = state[2] ?? 0n;
		let d = state[3] ?? 0n;
		let e = state[4] ?? 0n;
		let f = state[5] ?? 0n;
		let g = state[6] ?? 0n;
		let h = state[7] ?? 0n;
		for (let index = 0; index < 80; index += 1) {
			const s1 = xor3b(rotr64(e, 14), rotr64(e, 18), rotr64(e, 41));
			const ch = (e & f) ^ (~e & MASK64 & g);
			const temp1 = add64(
				add64(add64(add64(h, s1), ch), K512[index] ?? 0n),
				words[index] ?? 0n,
			);
			const s0 = xor3b(rotr64(a, 28), rotr64(a, 34), rotr64(a, 39));
			const maj = (a & b) ^ (a & c) ^ (b & c);
			const temp2 = add64(s0, maj);
			h = g;
			g = f;
			f = e;
			e = add64(d, temp1);
			d = c;
			c = b;
			b = a;
			a = add64(temp1, temp2);
		}
		state[0] = add64(state[0] ?? 0n, a);
		state[1] = add64(state[1] ?? 0n, b);
		state[2] = add64(state[2] ?? 0n, c);
		state[3] = add64(state[3] ?? 0n, d);
		state[4] = add64(state[4] ?? 0n, e);
		state[5] = add64(state[5] ?? 0n, f);
		state[6] = add64(state[6] ?? 0n, g);
		state[7] = add64(state[7] ?? 0n, h);
	}
	const out = new Uint8Array(64);
	for (let index = 0; index < 8; index += 1) {
		writeU64(out, index * 8, state[index] ?? 0n);
	}
	return out;
}

function pad(
	bytes: Uint8Array,
	block: number,
	tailAt: number,
	lengthBytes: number,
): Uint8Array {
	const bitLen = BigInt(bytes.length) * 8n;
	const used = (bytes.length + 1) % block;
	const zeros = (tailAt - used + block) % block;
	const out = new Uint8Array(bytes.length + 1 + zeros + lengthBytes);
	out.set(bytes);
	out[bytes.length] = 0x80;
	let rest = bitLen;
	for (let index = lengthBytes - 1; index >= 0; index -= 1) {
		out[out.length - lengthBytes + index] = Number(rest & 0xffn);
		rest >>= 8n;
	}
	return out;
}

function rotr32(value: number, bits: number): number {
	return ((value >>> bits) | (value << (32 - bits))) >>> 0;
}

function add32(left: number, right: number): number {
	return (left + right) >>> 0;
}

function xor3(a: number, b: number, c: number): number {
	return (a ^ b ^ c) >>> 0;
}

function wordAt(words: Uint32Array, index: number): number {
	return words[index] ?? 0;
}

function rotr64(value: bigint, bits: number): bigint {
	return ((value >> BigInt(bits)) | (value << BigInt(64 - bits))) & MASK64;
}

function add64(left: bigint, right: bigint): bigint {
	return (left + right) & MASK64;
}

function xor3b(a: bigint, b: bigint, c: bigint): bigint {
	return (a ^ b ^ c) & MASK64;
}

function readU64(bytes: Uint8Array, offset: number): bigint {
	let value = 0n;
	for (let index = 0; index < 8; index += 1) {
		value = (value << 8n) | BigInt(bytes[offset + index] ?? 0);
	}
	return value;
}

function writeU64(bytes: Uint8Array, offset: number, value: bigint): void {
	let rest = value & MASK64;
	for (let index = 7; index >= 0; index -= 1) {
		bytes[offset + index] = Number(rest & 0xffn);
		rest >>= 8n;
	}
}

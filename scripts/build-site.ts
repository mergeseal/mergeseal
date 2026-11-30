/**
 * Write site/dist. llms.txt and llms-full.txt are copied from the
 * repository root. The sample seal comes from referenceCorePlusSeal.
 */

import {
	cpSync,
	mkdirSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { referenceCorePlusSeal } from "mergeseal/native";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dest = join(root, "site", "dist");
const wasmPath = join(
	root,
	"target",
	"wasm32-unknown-unknown",
	"release",
	"mergeseal_wasm.wasm",
);

const staticFiles = [
	"index.html",
	"styles.css",
	"theme.js",
	"mergeseal-mark.svg",
	"robots.txt",
	"sitemap.xml",
	"verify/index.html",
	"verify/app.js",
	"verify/engine.js",
	"verify/decode.js",
];

function main(): void {
	const wasm = readWasm();
	const sample = referenceCorePlusSeal();
	rmSync(dest, { recursive: true, force: true });
	mkdirSync(join(dest, "verify"), { recursive: true });
	for (const file of staticFiles) {
		cpSync(join(root, "site", file), join(dest, file));
	}
	copyIdentical(join(root, "llms.txt"), join(dest, "llms.txt"));
	copyIdentical(join(root, "llms-full.txt"), join(dest, "llms-full.txt"));
	writeFileSync(join(dest, "verify", "wasm.js"), wasmModule(wasm));
	writeFileSync(
		join(dest, "verify", "sample.js"),
		sampleModule(sample.token, sample.publicKey),
	);
	const lines = [
		`site dist: ${dest}`,
		...staticFiles.map((file) => `${file}: ${size(join(dest, file))} bytes`),
		`llms.txt: copied ${size(join(dest, "llms.txt"))} bytes, identical`,
		`llms-full.txt: copied ${size(join(dest, "llms-full.txt"))} bytes, identical`,
		`robots.txt: ${size(join(dest, "robots.txt"))} bytes`,
		`sitemap.xml: ${size(join(dest, "sitemap.xml"))} bytes`,
		`wasm: ${wasm.length} bytes inlined`,
		`sample compact bytes: ${sample.bytes.length}`,
	];
	process.stdout.write(`${lines.join("\n")}\n`);
}

function readWasm(): Buffer {
	try {
		return readFileSync(wasmPath);
	} catch {
		throw new Error(
			"missing mergeseal-wasm. Run npm run wasm before npm run build:site.",
		);
	}
}

function copyIdentical(source: string, target: string): void {
	cpSync(source, target);
	const left = readFileSync(source);
	const right = readFileSync(target);
	if (!left.equals(right)) {
		throw new Error(`${target} drifted from ${source}`);
	}
}

function wasmModule(bytes: Buffer): string {
	return `const encoded = ${JSON.stringify(bytes.toString("base64"))};
export const WASM_BYTES = decode(encoded);

function decode(value) {
	const binary = atob(value);
	const out = new Uint8Array(binary.length);
	for (let index = 0; index < binary.length; index += 1) {
		out[index] = binary.charCodeAt(index);
	}
	return out;
}
`;
}

function sampleModule(token: string, publicKey: Uint8Array): string {
	const sample = {
		token,
		publicKey: toHex(publicKey),
		nowMs: "1700000000000",
	};
	return `export const SAMPLE = ${JSON.stringify(sample, null, "\t")};\n`;
}

function toHex(bytes: Uint8Array): string {
	const alphabet = "0123456789abcdef";
	let out = "";
	for (const byte of bytes) {
		out += alphabet[byte >> 4] ?? "";
		out += alphabet[byte & 0x0f] ?? "";
	}
	return out;
}

function size(path: string): number {
	return statSync(path).size;
}

main();

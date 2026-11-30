/**
 * Bit-parity between the native Rust verifier and the WASM module.
 * Both consume tokens issued by the TypeScript core.
 */

import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

import { issueNative, referenceCorePlusSeal } from "mergeseal/native";
import { formatDidKey, keyPairFromSeed } from "mergeseal/v1.1";

type WasmMemory = {
	readonly buffer: ArrayBuffer;
};

type WasmExports = {
	memory: WasmMemory;
	portable_input_ptr: () => number;
	portable_input_cap: () => number;
	portable_verify: (len: number) => number;
};

type WasmModule = {
	instantiate(
		bytes: Uint8Array,
		imports: Record<string, never>,
	): Promise<{ instance: { exports: Record<string, unknown> } }>;
};

type Case = {
	readonly label: string;
	readonly line: string;
	readonly pass: boolean;
};

function hex(bytes: Uint8Array): string {
	return Buffer.from(bytes).toString("hex");
}

function cases(): Case[] {
	const reference = referenceCorePlusSeal();
	const referenceKey = hex(reference.publicKey);
	const seed = new Uint8Array(32);
	seed[0] = 4;
	const pair = keyPairFromSeed(seed);
	const subject = new Uint8Array(32);
	subject.fill(0x44);
	const second = issueNative({
		subject,
		issuedAtMs: 1_700_000_000_000n,
		freshUntilMs: 1_800_000_000_000n,
		expiresAtMs: 1_900_000_000_000n,
		tier: 1,
		capsBits: 1n,
		seals: [
			{
				privateKey: pair.privateKey,
				kid: pair.publicKeyBytes,
				covers: [2, 3],
			},
		],
	});
	const referenceDid = formatDidKey(reference.publicKey);
	return [
		{
			label: "reference fresh",
			line: `${reference.token} 1700000000000 ${referenceKey}`,
			pass: true,
		},
		{
			label: "reference did:key",
			line: `${reference.token} 1700000000000 ${referenceDid}`,
			pass: true,
		},
		{
			label: "reference bad did:key",
			line: `${reference.token} 1700000000000 ${referenceDid.slice(0, -1)}0`,
			pass: false,
		},
		{
			label: "reference expired",
			line: `${reference.token} 4102444800001 ${referenceKey}`,
			pass: false,
		},
		{
			label: "reference wrong key",
			line: `${reference.token} 1700000000000 ${"ab".repeat(32)}`,
			pass: false,
		},
		{
			label: "second fresh",
			line: `${second.token} 1700000000000 ${hex(pair.publicKeyBytes)}`,
			pass: true,
		},
		{
			label: "garbage",
			line: "not-a-certificate 1 aa",
			pass: false,
		},
	];
}

function nativeStatuses(lines: readonly string[]): number[] {
	const bin = "target/debug/mergeseal-portable";
	const result = spawnSync(bin, ["status"], {
		input: `${lines.join("\n")}\n`,
		encoding: "utf8",
	});
	if (result.status !== 0) {
		throw new Error(result.stderr || "native status failed");
	}
	return result.stdout
		.trim()
		.split("\n")
		.map((line) => Number(line));
}

function nativeVerify(line: string): number {
	const [token, now, key] = line.split(" ");
	const result = spawnSync(
		"target/debug/mergeseal-portable",
		[
			"verify",
			"--token",
			token ?? "",
			"--now",
			now ?? "",
			"--public-key",
			key ?? "",
		],
		{ encoding: "utf8" },
	);
	return result.status ?? 1;
}

async function wasmStatuses(lines: readonly string[]): Promise<number[]> {
	const bytes = readFileSync(
		"target/wasm32-unknown-unknown/release/mergeseal_wasm.wasm",
	);
	const webAssembly = (globalThis as { WebAssembly?: WasmModule }).WebAssembly;
	if (webAssembly === undefined) {
		throw new Error("WebAssembly is unavailable");
	}
	const loaded = await webAssembly.instantiate(bytes, {});
	const wasm = loaded.instance.exports as unknown as WasmExports;
	const pointer = wasm.portable_input_ptr();
	return lines.map((line) => {
		const encoded = new TextEncoder().encode(line);
		if (encoded.length > wasm.portable_input_cap()) {
			throw new Error("wasm input is too long");
		}
		const memory = new Uint8Array(wasm.memory.buffer);
		memory.set(encoded, pointer);
		return wasm.portable_verify(encoded.length);
	});
}

async function main(): Promise<void> {
	const rows = cases();
	const lines = rows.map((row) => row.line);
	const native = nativeStatuses(lines);
	const wasm = await wasmStatuses(lines);
	if (native.length !== wasm.length) {
		throw new Error(`status count native ${native.length} wasm ${wasm.length}`);
	}
	for (let index = 0; index < rows.length; index += 1) {
		const row = rows[index];
		if (row === undefined || native[index] !== wasm[index]) {
			throw new Error(
				`${row?.label ?? index}: native ${native[index]} wasm ${wasm[index]}`,
			);
		}
		const exit = nativeVerify(row.line);
		if (row.pass && exit !== 0) {
			throw new Error(`${row.label} did not pass on the native verifier`);
		}
		if (!row.pass && exit === 0) {
			throw new Error(`${row.label} passed on the native verifier`);
		}
	}
	process.stdout.write(`wasm bit-parity ok ${rows.length} cases\n`);
}

main().catch((error: unknown) => {
	const message = error instanceof Error ? error.message : "wasm check failed";
	process.stderr.write(`${message}\n`);
	process.exit(1);
});

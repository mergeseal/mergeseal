/**
 * Third-party vectors in spec/v0.2/conformance/vectors.
 *
 * Copyright 2026 MergeSeal
 * MergeSeal <team@mergeseal.dev>
 */

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { type CommitInput, verifyCommit } from "mergeseal/portable";

const root = fileURLToPath(new URL("../spec/v0.2/", import.meta.url));
const conformance = join(root, "conformance");

type Vector = {
	readonly id: string;
	readonly input: CommitInput;
	readonly expect: {
		readonly accepted: boolean;
		readonly code: string;
		readonly mode: string;
	};
};

describe("spec v0.2 conformance", () => {
	const manifest = JSON.parse(
		readFileSync(join(conformance, "vectors/manifest.json"), "utf8"),
	) as { readonly vectors: readonly string[] };
	const files = readdirSync(join(conformance, "vectors"))
		.filter((name) => name.endsWith(".json") && name !== "manifest.json")
		.map((name) => name.slice(0, -".json".length))
		.sort();
	const ids = [...manifest.vectors].sort();

	it("lists every vector file", () => {
		assert.deepEqual(ids, files);
		assert.ok(ids.length >= 8);
	});

	for (const id of manifest.vectors) {
		it(id, () => {
			const vector = JSON.parse(
				readFileSync(join(conformance, "vectors", `${id}.json`), "utf8"),
			) as Vector;
			assert.equal(vector.id, id);
			const result = verifyCommit(vector.input);
			assert.deepEqual(
				{
					accepted: result.accepted,
					code: result.code,
					mode: result.mode,
				},
				vector.expect,
			);
		});
	}

	it("publishes draft 2020-12 schemas", () => {
		for (const name of [
			"certificate-payload.schema.json",
			"keyless-bundle.schema.json",
			"verification-result.schema.json",
		]) {
			const schema = JSON.parse(
				readFileSync(join(root, "schemas", name), "utf8"),
			) as { readonly $schema?: string };
			assert.equal(
				schema.$schema,
				"https://json-schema.org/draft/2020-12/schema",
			);
		}
	});
});

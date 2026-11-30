/**
 * Small YAML reader for the action and pipe metadata tests.
 * It accepts maps, lists, and quoted scalars. It does not accept anchors.
 */

export type Yaml = string | Yaml[] | { readonly [key: string]: Yaml };

interface Frame {
	readonly indent: number;
	readonly value: Yaml[] | { [key: string]: Yaml };
}

export function parseYaml(source: string): { readonly [key: string]: Yaml } {
	const root: { [key: string]: Yaml } = {};
	const stack: Frame[] = [{ indent: -1, value: root }];
	const lines = source.split("\n");
	for (let index = 0; index < lines.length; index += 1) {
		const line = (lines[index] ?? "").replace(/\s+$/u, "");
		if (line.trim() === "" || line.trimStart().startsWith("#")) {
			continue;
		}
		const indent = line.length - line.trimStart().length;
		const trimmed = line.trim();
		popTo(stack, indent);
		const parent = stack[stack.length - 1]?.value;
		if (parent === undefined) {
			throw new Error(`line ${index + 1} has no parent`);
		}
		if (trimmed.startsWith("- ")) {
			if (!Array.isArray(parent)) {
				throw new Error(`line ${index + 1} is a list item outside a list`);
			}
			const item = trimmed.slice(2).trim();
			const split = item.includes(":") ? splitKey(item) : undefined;
			if (split === undefined) {
				parent.push(unquote(item));
				continue;
			}
			if (split.value === "") {
				throw new Error(`line ${index + 1} uses an unsupported list item`);
			}
			const object: { [key: string]: Yaml } = {
				[split.key]: unquote(split.value),
			};
			parent.push(object);
			stack.push({ indent, value: object });
			continue;
		}
		if (Array.isArray(parent)) {
			throw new Error(`line ${index + 1} is a bare key under a list`);
		}
		const split = splitKey(trimmed);
		if (split === undefined || split.key.length === 0) {
			throw new Error(`line ${index + 1} is not a key`);
		}
		if (split.value !== "") {
			parent[split.key] = unquote(split.value);
			continue;
		}
		const next = nextContent(lines, index + 1);
		const nested: Yaml[] | { [key: string]: Yaml } = next
			?.trimStart()
			.startsWith("- ")
			? []
			: {};
		parent[split.key] = nested;
		stack.push({ indent, value: nested });
	}
	return root;
}

export function asMap(
	value: Yaml | undefined,
	label: string,
): {
	readonly [key: string]: Yaml;
} {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw new Error(`${label} is not a map`);
	}
	return value;
}

export function asList(
	value: Yaml | undefined,
	label: string,
): readonly Yaml[] {
	if (!Array.isArray(value)) {
		throw new Error(`${label} is not a list`);
	}
	return value;
}

export function asString(value: Yaml | undefined, label: string): string {
	if (typeof value !== "string") {
		throw new Error(`${label} is not a string`);
	}
	return value;
}

function popTo(stack: Frame[], indent: number): void {
	while (stack.length > 1 && (stack[stack.length - 1]?.indent ?? 0) >= indent) {
		stack.pop();
	}
}

function nextContent(
	lines: readonly string[],
	start: number,
): string | undefined {
	for (let index = start; index < lines.length; index += 1) {
		const line = lines[index] ?? "";
		if (line.trim() === "" || line.trimStart().startsWith("#")) {
			continue;
		}
		return line;
	}
	return undefined;
}

function splitKey(text: string): { key: string; value: string } | undefined {
	let quoted = false;
	for (let index = 0; index < text.length; index += 1) {
		const char = text[index];
		if (char === '"') {
			quoted = !quoted;
			continue;
		}
		if (char === ":" && !quoted) {
			return {
				key: text.slice(0, index).trim(),
				value: text.slice(index + 1).trim(),
			};
		}
	}
	return undefined;
}

function unquote(value: string): string {
	if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
		return value.slice(1, -1);
	}
	return value;
}

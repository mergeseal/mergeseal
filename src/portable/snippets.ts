/**
 * One verification line for each host. The command is the same check everywhere.
 * `--now` and `--public-key` are required; without them verify exits 2.
 */

import { TRAILER_KEY } from "./domain.js";

const VERIFY =
	'node dist/cli.js portable verify "$AGENT_CERTIFICATE" --now "$AGENT_CERT_NOW" --public-key "$AGENT_CERT_PUBLIC_KEY"';

export const CI_SNIPPETS = {
	gitlab: VERIFY,
	bitbucket: VERIFY,
	azure: VERIFY,
	buildkite: VERIFY,
	circleci: VERIFY,
	gitHook: `node dist/cli.js portable verify "$(git log -1 --format='%(trailers:key=${TRAILER_KEY},valueonly)')" --now "$AGENT_CERT_NOW" --public-key "$AGENT_CERT_PUBLIC_KEY"`,
} as const;

export type CiTarget = keyof typeof CI_SNIPPETS;

export const CI_TARGETS = [
	"gitlab",
	"bitbucket",
	"azure",
	"buildkite",
	"circleci",
	"gitHook",
] as const satisfies readonly CiTarget[];

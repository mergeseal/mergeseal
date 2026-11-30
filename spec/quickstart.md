# 60-second local check

Nothing below opens a socket. The demo key, the certificate, and the result stay in this process. Source, prompts, and diffs are not arguments to the command.

```sh
npm ci
npm run build
npx mergeseal native quickstart --json
```

You want exit 0 and a JSON object with:

- `warnOnly: true`
- `registry: "offline"`
- `network: false`
- `withinBudget: true` (canonical core plus one seal is at most 192 bytes)
- `authenticated: true`

`native quickstart` issues one sealed certificate from a fixed demo seed, verifies that seal, and stops. It does not read `--registry`. The same check on a token you already hold is:

```sh
npx mergeseal native verify ac1.... --warn-only --require-seal --public-key <hex> --json
```

Leave off `--registry`. The process does not look anything up. `--warn-only` prints a local failure and still exits 0. Add `--fail-closed` only when a configured registry must answer before an enforcing check treats the certificate as usable. Cancel and closeout stay available when the registry cannot be reached.

The status registry refuses a payload that contains code, a prompt, a diff, or a claim value. Those fields are not part of a status row. The multi-stack view stays off until `--enable-multi-stack`. A tier in that view is derived from freshness when you ask for it. It is not a stored grade.

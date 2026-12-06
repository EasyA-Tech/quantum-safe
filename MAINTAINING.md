# Maintaining

The skill is only as good as its facts, and post-quantum support changes every month. This is how it stays current.

## Every month (automatic)

`.github/workflows/upstream.yml` runs on the 3rd of each month, and on demand from the Actions tab. It runs `tools/check-upstream.mjs`, which compares the latest releases of the runtimes, libraries and proxies the references depend on (Node.js, Go, OpenSSL, the JDK, .NET, pyca/cryptography, rustls, Bouncy Castle, @noble/post-quantum, OpenSSH, Traefik, Caddy) with `tools/upstream.json`, and opens an issue listing what changed and the facts to check by hand.

For each issue:

1. For each changed release, read its release notes for post-quantum changes: new algorithms, new defaults, removed options.
2. Update the matching row of `skills/quantum-safe/references/sources.md`, the language file in `references/languages/`, and, if a threshold moved, the version checks in `scripts/lib/deps.mjs` (with a fixture and an expectation in `test/`).
3. Work through the "Check by hand" list: NIST, CNSA 2.0, IETF, browsers, cloud KMS and the chain roadmaps in `references/blockchain.md`.
4. Run `node tools/check-upstream.mjs --update` and `npm test`, change the date at the top of `sources.md` and in the README's Limits section, and commit.
5. Close the issue, noting anything left open.

A changed version is a prompt to look, not proof that anything is wrong. An issue with nothing to change is closed with "checked".

## When a scan misses something

A miss found in a real audit is the best test case there is:

1. Reduce it to a line or two in `test/fixtures/sample/`, marked `expect: <priority>` (or `expect: OK`, or nothing if it must not be found).
2. Add or change the rule in `scripts/lib/rules.mjs` (or the catalogue in `scripts/lib/catalog.mjs` for a dependency) until `npm test` passes.
3. If the miss was in triage rather than the scan, fix the wording in `SKILL.md` or the reference the agent read.

Fixtures must be made up: never copy code from a private repository into them.

## Each quarter

- Run the skill end to end on two or three public repositories (a web service, something with its own PKI, a smart-contract project) and compare the result with the last run. Look for misses, false positives that triage didn't catch, and steps the agent skipped or got wrong.
- Re-read `SKILL.md` as a newcomer would: is every step still needed, and still true?

## Releases

Tag a release (`vYYYY.MM.N`) after a change to the rules or the facts, so users can pin a version. Note in the release what changed and the date the facts were checked.

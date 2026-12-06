# quantum-safe

An agent skill that audits a codebase for quantum-vulnerable cryptography and migrates it to post-quantum algorithms.

A large quantum computer breaks RSA, Diffie-Hellman and every elliptic-curve scheme: the cryptography behind TLS, SSH, JWTs, certificates, code signing and blockchain accounts. NIST deprecates them after 2030 and disallows them after 2035 (NIST IR 8547), and data encrypted with them today can be recorded now and decrypted later. The replacements, ML-KEM, ML-DSA and SLH-DSA, are standardised and shipping in OpenSSL, Go, Node, the JDK, .NET, Python, Rust and Apple's platforms.

This skill gives a coding agent (Claude Code, or any agent that reads [Agent Skills](https://agentskills.io)) what it needs to do the migration properly:

- **A scanner** (`scripts/scan.mjs`, Node 18+, no dependencies) that inventories public-key cryptography across 13 languages, configuration (nginx, OpenSSL, SSH, IPsec and VPNs, Terraform, Kubernetes), key and certificate files, package manifests and lockfiles in 8 ecosystems, and runtime versions. It ranks every finding by urgency.
- **A method** (`SKILL.md`): triage each finding in context, report and plan in waves, migrate with hybrids and versioned formats, and verify with a rescan against a baseline and checks of what is actually negotiated.
- **References** with code that was run, per language; TLS and infrastructure; JWTs, PKI and code signing; and every version and date the skill relies on, with its source.
- **Blockchain coverage:** EVM, Bitcoin, Solana, Sui, Aptos, Cosmos, Polkadot, NEAR, XRPL and Algorand keys, on-chain `ecrecover`, and each chain's post-quantum plan. Chain keys can't be migrated by an app, so the skill says how to get ready.
- **Reports** as Markdown, SARIF (GitHub code scanning) or a CycloneDX 1.6 cryptography bill of materials.

## Install

**Claude Code** (as a plugin):

```
/plugin marketplace add EasyA-Tech/quantum-safe
/plugin install quantum-safe@quantum-safe
```

**Any agent that reads skills:** copy `skills/quantum-safe/` into its skills folder (for Claude Code, `~/.claude/skills/` or a project's `.claude/skills/`).

Then ask, for example: *"Audit this repo for post-quantum readiness"*, or *"Migrate our service-to-service encryption to post-quantum"*.

## Use the scanner on its own

```bash
node skills/quantum-safe/scripts/scan.mjs path/to/repo
node skills/quantum-safe/scripts/report.mjs path/to/repo/.quantum-safe/scan.json --out inventory.md
node skills/quantum-safe/scripts/report.mjs path/to/repo/.quantum-safe/scan.json --format sarif --out pq.sarif
```

In CI, fail the build on new quantum-vulnerable key exchange:

```bash
node skills/quantum-safe/scripts/scan.mjs . --no-json --fail-on P1
```

| Priority | What |
| --- | --- |
| P1 | Key exchange and encryption: exposed to harvest-now-decrypt-later today |
| P2 | Long-lived signatures, certificates, committed keys |
| P3 | Short-lived signatures (JWTs) |
| P4 | Weak symmetric ciphers and hashes |
| CHAIN | Blockchain keys (protocol-dependent) |
| OK | Already post-quantum, or ready for it |

Suppress false positives with a `.quantum-safe-ignore` file (or `.quantum-safe/ignore`, for audits that shouldn't touch the repository's own files) or a `quantum-safe-ignore` comment: see `SKILL.md`.

## What it won't do

- **An audit only reads.** It writes its report to `.quantum-safe/` and changes nothing else in the repository.
- **A migration changes code, and only code you asked it to change.** Run it on a branch and review every change as you would any other.
- **It never** merges, pushes to a protected branch, generates, rotates or deletes production keys and certificates, changes production systems, or changes how blockchain accounts sign. It writes those up as steps for a person.
- **It never** reads, prints or copies private keys, passwords or tokens into its output.

## An agent is not a guarantee

The limits above are instructions to an AI agent, not controls it can't get round. Enforce them yourself: give the agent only the access the job needs, protect your default branches, and review what it changes. Its findings are a starting point for a person's judgement, not a security certification, and a quiet scan doesn't mean a system is quantum-safe. You run it on your code at your own risk; see the [licence](LICENSE).

## Limits

The scanner matches patterns: it finds candidates, and an agent or a person decides which are real. It doesn't see inside dependencies, algorithms chosen at runtime, or infrastructure outside the repository (CDNs, load balancers, KMS, custody providers): the skill tells the agent to ask about those. Post-quantum support changes monthly; `references/sources.md` records what was true on 2026-12-04 and where each fact came from.

## Develop

```bash
npm test
```

The tests scan `test/fixtures/sample`, where every line that should be found says `expect: <priority>`, and fail on any finding that isn't marked.

Post-quantum support moves monthly. `tools/check-upstream.mjs` checks the releases the references depend on, and a monthly workflow opens an issue when one changes. See [MAINTAINING.md](MAINTAINING.md).

MIT licensed.

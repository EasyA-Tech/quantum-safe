---
name: quantum-safe
description: Audit a codebase for quantum-vulnerable cryptography (RSA, elliptic curves, Diffie-Hellman, and the keys behind TLS, SSH, JWTs, certificates and blockchain accounts) and migrate it to post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA, hybrids). Use when someone asks about post-quantum or quantum-safe readiness, "harvest now, decrypt later", a cryptography inventory or CBOM, CNSA 2.0 / NIST IR 8547 deadlines, or replacing RSA/ECDSA/ECDH/Ed25519/X25519. Covers JavaScript/TypeScript, Python, Go, Rust, Java/Kotlin, .NET, Swift, Dart/Flutter, C/C++, Ruby, PHP, Solidity and Move, infrastructure config, and EVM, Bitcoin, Solana, Sui, Aptos, Cosmos and Polkadot keys.
---

# Quantum-safe: audit and migrate to post-quantum cryptography

A large quantum computer running Shor's algorithm breaks every widely deployed public-key algorithm: RSA, Diffie-Hellman, and all elliptic-curve schemes (ECDSA, ECDH, EdDSA/Ed25519, X25519, secp256k1, BLS). Symmetric ciphers and hashes survive (AES-256, SHA-256 and up). The replacements are standardised: **ML-KEM** (FIPS 203) for key exchange and encryption, **ML-DSA** (FIPS 204) and **SLH-DSA** (FIPS 205) for signatures.

The deadlines are real and close: NIST deprecates RSA and elliptic curves after 2030 and disallows them after 2035 (NIST IR 8547, final October 2026), and anything encrypted today can be recorded now and decrypted later. `references/sources.md` has every date and version this skill relies on, with sources.

This skill finds the cryptography, ranks it, and changes it safely. **It does not invent cryptography.** Every change uses a maintained library's implementation of a standard algorithm.

**Limits that always hold:**

- An audit only reads. Write nothing but `.quantum-safe/` until the user asks for a migration.
- Never merge, push to a protected branch, generate, rotate or delete production keys or certificates, change production systems, or change how blockchain accounts sign. Write those up as steps for a person.
- Never print, copy or store private keys, passwords or tokens. Report where a secret is, never what it is.
- Your findings are a starting point for a person's judgement. Say so in the report, and never call a system quantum-safe because the scan went quiet.

## Modes

Work out which the user wants. If it isn't clear, **audit first**, and offer to migrate after.

- **Audit** (default): inventory, triage, report and plan. Changes no code.
- **Migrate**: the audit, then the changes, one category at a time, each verified.
- **Gate**: add a CI check that fails when new quantum-vulnerable key exchange appears (step 6).

## Step 1: Inventory

Run the scanner from this skill's folder against the repository root. It needs Node 18+ and has no dependencies:

```bash
node <skill>/scripts/scan.mjs <repo> --json <repo>/.quantum-safe/scan.json
node <skill>/scripts/report.mjs <repo>/.quantum-safe/scan.json --out <repo>/.quantum-safe/inventory.md
```

The scan reads every source and config file (skipping `node_modules`, build output and vendored code, unless `--include-vendored` is passed), parses keys and certificates it finds, reads package manifests and lockfiles, and checks runtime versions. It writes `.quantum-safe/`, which it never scans itself. Suggest adding that folder to `.gitignore` unless the user wants to keep the reports.

Each finding has a **priority**:

| Priority | What | Why |
| --- | --- | --- |
| P1 | Key exchange and encryption (ECDH, X25519, RSA-OAEP, TLS/SSH key exchange), and post-quantum switched off | Harvest now, decrypt later: the clock has already started |
| P2 | Long-lived signatures, certificates, keys committed to the repo | Forgery needs the quantum computer first, but trust anchors take years to replace |
| P3 | Short-lived signatures (JWTs, session tokens) | Rotate when the ecosystem supports it |
| P4 | AES-128, 3DES, RC4, MD5, SHA-1 | Grover halves AES-128; the rest are broken already |
| CHAIN | Blockchain account and transaction keys | Fixed by the chain's protocol, not by the app |
| OK | Already post-quantum, or a seam that makes migration easier | Inventory only |

`references/priorities.md` explains the ranking and how to adjust it with Mosca's inequality (how long must the data stay secret, against how long migration takes).

**The scanner is regex-based and errs towards reporting.** Its output is a list of places to look, not a verdict. Step 2 is what makes it an audit.

Also look beyond the code: ask (or check, if you have access) what terminates TLS in front of the services (a CDN, load balancer or API gateway), where keys live (a KMS, HSM, Secret Manager, a wallet provider), and which third parties hold keys on the user's behalf. Those are often the largest exposures and the easiest wins, and no scanner can see them.

## Step 2: Triage

Open every P1, P2 and CHAIN finding outside tests, and a sample of the rest, and read the code around it. Count distinct findings, not lines: ten lines that build one certificate are one finding. For each, decide:

1. **Real?** Rule out false positives: an algorithm name in a comment, docs, a string of lesson or tutorial content, a test vector, dead code. `references/false-positives.md` lists the common ones per rule.
2. **What does it protect, and for how long?** Session traffic, data at rest, backups, identity, code integrity, money. The longer the secrecy or trust has to last, the higher it goes.
3. **Who controls the other end?** Code you own on both sides can change in one release. A third-party API, a browser, a phone OS, an HSM or a blockchain moves on its own schedule: the job is then to be ready, and to say what you're waiting for.
4. **What fixes it?** One of:
   - **Upgrade**: a runtime or library version turns on hybrid TLS or adds the API (see the scan's "Runtimes and libraries", and `references/sources.md`).
   - **Configure**: a TLS, SSH or KMS setting.
   - **Code**: a change in this repository (step 4).
   - **Blocked**: waiting on a standard, a vendor, a platform or a chain. Name what it's waiting for, and what reduces the exposure meanwhile (`references/tls-and-infra.md`, "Systems that can't be upgraded yet").
   - **Accept**: low value, short-lived, or being retired. Say why.

Record false positives and accepted findings in `<repo>/.quantum-safe-ignore` with the reason, so later scans stay quiet about them:

```
# Tutorial code shown to readers, not code we run.
content/tutorials/
rule:jwt.alg docs/**
src/legacy/export.ts:42  # retired in Q1, see ticket 123
id:3f9a0c1d2e4b5a69      # by finding id: survives the line moving
```

A `quantum-safe-ignore` comment on the line or the line above does the same inline.

For an audit that must not change the repository's own files, keep the ignore list at `<repo>/.quantum-safe/ignore` instead, next to the report. The scanner reads either.

## Step 3: Report and plan

Write the audit to `<repo>/.quantum-safe/report.md` from `templates/report.md`. Use the inventory as the appendix and add what only triage knows:

- A short summary in plain words: the exposure, the one or two most important changes, and what is blocked on others.
- The P1 items with verdicts, each with what it protects and how long that must last.
- A **plan in waves**, cheapest and most urgent first:
  1. Upgrades and config that turn on hybrid key exchange (often no code change at all).
  2. Code changes for P1 key exchange and encryption, using hybrids.
  3. Crypto agility: put algorithm choices behind one seam, version wire formats and stored data, so the signature migration is a change in one place.
  4. Signatures and certificates, as each ecosystem supports ML-DSA (P2, then P3).
  5. Blockchain readiness (`references/blockchain.md`).
- What is blocked, on whom, and how to tell when it unblocks.

For a cryptography bill of materials, also run `report.mjs --format cbom` (CycloneDX 1.6). For GitHub code scanning, `--format sarif`.

If the user only asked for an audit, stop here and offer the migration.

## Step 4: Migrate

Change one category at a time, and verify each before the next (step 5). Read the language file in `references/languages/` before writing code, and `references/tls-and-infra.md` or `references/jwt-and-pki.md` for those areas.

Rules that hold everywhere:

- **Use standard algorithms from maintained libraries.** ML-KEM, ML-DSA, SLH-DSA from the platform (OpenSSL 3.5+, Go, the JDK, .NET 10, CryptoKit, pyca/cryptography) or a well-known library (Bouncy Castle, AWS-LC, liboqs, RustCrypto, @noble/post-quantum). Never write the maths, never use a "Kyber"/"Dilithium" pre-standard implementation for new work, and say plainly when a library is unaudited.
- **Key exchange goes hybrid.** Combine ML-KEM with X25519 (or P-256/P-384 where compliance needs it): X25519MLKEM768 in TLS, X-Wing or the library's own hybrid elsewhere. Security then holds if either part does. Use ML-KEM alone only where a standard or a regulator requires it.
- **Don't break what's deployed.** Every format change is versioned. Readers accept old and new; writers move to new once every reader can read it. Keep decrypting data encrypted with old keys; re-encrypt it under new ones on a schedule; record which algorithm protected each stored item.
- **Signatures change when verifiers can follow.** A signature nobody can verify is an outage. Where both ends are yours, sign with both (classical and ML-DSA) through the transition, or use composite ML-DSA keys where the library has them. Where verifiers belong to others (browsers, JWT consumers, app stores, chains), build the seam now and switch when they support it.
- **Size and speed change.** ML-KEM-768 public keys are 1,184 bytes and ciphertexts 1,088; ML-DSA-65 signatures are 3,309 bytes and public keys 1,952. Check database columns, headers, cookies, QR codes, packet sizes, on-chain storage and gas before changing an algorithm.
- **Keep the tests.** Never delete or weaken a test to make a migration pass. Add tests that round-trip new formats and read old ones.
- **Stay in scope.** Don't touch blockchain signing schemes in app code, rotate production keys, or change infrastructure the user didn't ask about. Write those up as steps for a person.

## Step 5: Verify

After each change:

1. Run the project's own build, linters and tests.
2. Rescan against the earlier scan and check the change did what it should, and nothing new appeared:
   ```bash
   node <skill>/scripts/scan.mjs <repo> --baseline <repo>/.quantum-safe/scan.json --json <repo>/.quantum-safe/scan-after.json
   ```
3. Check the behaviour, not just the code. For TLS, confirm the hybrid group is negotiated: `references/tls-and-infra.md` has probes for OpenSSL, curl, Go, Node, Python and Dart. For data formats, decrypt or verify something written by the old version.
4. Update the report: what changed, what was verified and how, and what remains.

Say what you checked and what you couldn't. Never report a change as quantum-safe because the scan went quiet.

## Step 6: Keep it that way (optional)

Offer a CI step that fails on new P1 findings:

```bash
node <skill>/scripts/scan.mjs . --no-json --fail-on P1
```

Vendoring the scripts (`scripts/` is self-contained) avoids depending on this skill being installed in CI. `report.mjs --format sarif` output can be uploaded to GitHub code scanning.

### Reviewing a pull request

When asked to review a change for post-quantum regressions, scan the base branch and the change, and compare:

```bash
node <skill>/scripts/scan.mjs <base-checkout> --json /tmp/qs-base.json --quiet
node <skill>/scripts/scan.mjs <pr-checkout> --baseline /tmp/qs-base.json --json /tmp/qs-pr.json
```

Then read the diff itself for what a pattern scan can miss, and flag each of these with the file and line:

- **Downgrades:** a TLS minimum lowered below 1.3 on a new or changed endpoint, a hybrid group removed from a groups or curves list, `X25519MLKEM768` (or `mlkem` in SSH or IKE) taken out, a post-quantum switch turned off (`GODEBUG=tlsmlkem=0`, a `-ke1_mlkem` dropped from an IPsec proposal).
- **New classical-only key exchange or encryption** on a path that carries sensitive or long-lived data, where a hybrid is available in that stack.
- **New long-lived classical keys:** a new CA, code-signing key, device identity or committed key.
- **Agility lost:** algorithm choices moved out of the one place that chooses them, or a format version dropped.

Say what is fine too: a change that only touches symmetric crypto or hashes needs no post-quantum comment.

### The NSA's six actions

`references/advisories.md` maps the NSA's December 2026 advisory, as reported, to this skill's steps. Use it when someone asks to follow that advisory or to show progress against it.

## Blockchain code

Accounts on every major chain are elliptic-curve keys (secp256k1, Ed25519, sr25519, BLS12-381). Moving them to post-quantum is a protocol change: an app that signed with ML-DSA today would produce transactions the chain rejects. So for CHAIN findings, the work is readiness, and `references/blockchain.md` has it chain by chain:

- Find every place that creates, imports, stores or uses keys, and every on-chain `ecrecover`.
- Put signing behind one interface, so a new account type is one implementation.
- In contracts, accept ERC-1271 signatures (smart accounts) alongside `ecrecover`, so post-quantum accounts can use them when they exist.
- Reduce exposure: a public key that has never appeared on-chain (an unspent Bitcoin address, an Ethereum account that has never sent) is harder to attack than one that has.
- Know each chain's plan (Sui, Cosmos and Algorand have post-quantum accounts live or close; Bitcoin and Ethereum have drafts) and when the project will need to act.

## References

- `references/priorities.md`: the ranking, harvest-now-decrypt-later, Mosca's inequality.
- `references/algorithms.md`: what is broken, what replaces it, sizes and parameter choices.
- `references/tls-and-infra.md`: TLS, SSH, certificates, KMS/HSM, CDNs, and how to check each.
- `references/tls-and-infra.md` also covers IPsec, VPNs and systems that can't be upgraded.
- `references/jwt-and-pki.md`: JWT/JOSE, X.509 and moving a private CA, WebAuthn and passkeys, code signing.
- `references/advisories.md`: the NSA's six actions (December 2026), mapped to this skill.
- `references/blockchain.md`: chain by chain.
- `references/languages/*.md`: code recipes per language.
- `references/false-positives.md`: what each rule gets wrong.
- `references/sources.md`: every version and date, with its source.

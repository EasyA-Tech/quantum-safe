# Post-quantum readiness: <project>

<date> · scanned with quantum-safe <version> · <files> files

## Summary

<Three to five sentences in plain words. What is exposed to harvest-now-decrypt-later today, if anything. The one or two changes that matter most, and what they cost. What is blocked on others (vendors, platforms, chains), and when that is expected to move.>

| | Findings | Real after triage |
| --- | ---: | ---: |
| P1 key exchange and encryption | | |
| P2 long-lived signatures and keys | | |
| P3 short-lived signatures | | |
| P4 weak symmetric and hashes | | |
| CHAIN blockchain keys | | |

## What is exposed now (P1)

<For each real P1 finding or group of findings. If there are none, say so in one line and what makes that true (e.g. "TLS ends at the load balancer, which already offers X25519MLKEM768"), then go on.>

### <What it is, e.g. "Messages between users are sealed with X25519">

- **Where:** `path:line`, …
- **Protects:** <what data, and for how long it must stay secret>
- **Who controls both ends:** <us / a vendor / a platform>
- **Fix:** <upgrade / configure / code / blocked: on what>
- **Effort:** <small / medium / large>

## Ready for the change (seams present)

<What already makes the migration easier: one module or interface that chooses algorithms, versioned formats, JWKS with key ids, ERC-1271 accepted alongside `ecrecover`, a post-quantum library already in use. Say where each is, so the plan can build on it.>

## Plan

### Wave 1: upgrades and configuration (no code change)

- [ ] <e.g. Node 18 → 24 in `functions/`: hybrid TLS for outbound calls>

### Wave 2: key exchange and encryption in our code

- [ ] …

### Wave 3: crypto agility

- [ ] <one module that chooses algorithms; version bytes on stored and sent formats; JWKS with key ids>

### Wave 4: signatures and certificates, as ecosystems support ML-DSA

- [ ] …

### Wave 5: blockchain readiness

- [ ] <one signing interface; ERC-1271 in contracts; key exposure; each chain's timeline>

## Blocked on others

| What | Waiting for | Mitigation meanwhile | How we'll know |
| --- | --- | --- | --- |
| <e.g. Identity provider's ID tokens are RS256> | <the provider> | <short token lifetimes; nothing long-lived signed with them> | <its JWKS lists an ML-DSA key> |
| <e.g. Site-to-site VPN uses DH group 20> | <cloud provider's ML-KEM support> | <sensitive traffic also wrapped in hybrid TLS> | <provider docs list ML-KEM> |

For systems that can't be upgraded at all, the mitigation is isolation, shorter-lived keys and a replacement date (`references/tls-and-infra.md`).

## Outside the repository

<What terminates TLS, where keys live, which third parties hold keys, what wasn't checked and why.>

## Method and limits

Inventory by pattern scan of source, configuration, key material, manifests and runtime versions; every P1, P2 and CHAIN finding outside tests read in context. Not covered: <dependencies' internals, runtime-chosen algorithms, infrastructure not in the repo, …>. Suppressed findings and their reasons are in `.quantum-safe-ignore` (or `.quantum-safe/ignore`).

## Appendix: inventory

<Paste or link `.quantum-safe/inventory.md`.>

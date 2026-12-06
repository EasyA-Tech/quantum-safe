# JWTs, signatures, passkeys and code signing

Signatures are P2 or P3: forging one needs a quantum computer to exist, but whoever verifies them has to be able to verify the new algorithm before you can switch. So the work splits into what you can do now (agility, shorter lifetimes, the parts you control on both ends) and what waits for an ecosystem.

## JWT, JOSE, COSE

- **Which algorithms are vulnerable:** `RS*`, `PS*`, `ES*`, `ES256K`, `EdDSA`. **Not:** `HS256/384/512` (HMAC). An HMAC-signed token used only between your own services is fine.
- **The standard:** ML-DSA for JOSE and COSE is RFC 9964 (May 2026), with algorithm names `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`. Library support is still arriving: check the library's changelog before planning on it.
- **Tokens issued by someone else** (Firebase Auth, Auth0, Cognito, Google, Apple, Microsoft Entra, any OIDC provider) are signed with the provider's keys, almost always RS256. Nothing to change in your code until the provider moves; when it does, a verifier that reads the algorithm from a configurable allowlist and keys from the JWKS by `kid` picks it up without a release. Mark these "blocked: provider" in the plan.
- **Tokens you issue and verify yourself:** you can move when your libraries can. Until then:
  - Keep lifetimes short (minutes for access tokens), so a future forgery is worth little.
  - Verify against an explicit allowlist of algorithms, held in config, never the token's own `alg` alone.
  - Publish keys through a JWKS with `kid`s, so a second key (ML-DSA) can be added alongside and switched to.
- **Webhooks and request signing** with HMAC are fine; with RSA/ECDSA, the same as JWTs.

## Passkeys and WebAuthn

Passkeys are ES256 (P-256 ECDSA) in practice. No authenticator or browser supports a post-quantum algorithm yet. Keep `pubKeyCredParams` and the server's accepted list configurable; nothing else to do now. Passkey signatures are fresh per login, so there's nothing to harvest.

## X.509 certificates

See `tls-and-infra.md`: public web certificates wait for browsers (Merkle Tree Certificates from 2027); private PKI can move to ML-DSA now (RFC 9881).

### A post-quantum private CA

If you run your own PKI (service-to-service mTLS, devices, VPNs, internal tools), plan the move in this order. Changing a root of trust is the slowest step, so start it first.

1. **Inventory the hierarchy.** Every root and intermediate, its algorithm, its expiry, where its key lives (HSM, KMS, file), and every place that trusts it: trust stores, device firmware, mobile apps, pinned keys, config. The scan's certificate and key findings are the start; trust stores outside the repository are a question for the owner.
2. **Check every relying party can verify ML-DSA.** OpenSSL 3.5+, Go 1.27+, pyca/cryptography 49+ and Bouncy Castle 1.79+ can (see `sources.md`); check anything else, and the JDK's certificate path validation, before relying on it. A relying party that can't is a blocker: name it.
3. **Choose the key store.** The CA's key must be generated and kept where it can sign with ML-DSA: an HSM with ML-DSA firmware, a cloud KMS that offers ML-DSA keys, or a CA product that supports them. Ask the vendor; HSM firmware upgrades are slow.
4. **Stand up the new hierarchy alongside the old one.** A new ML-DSA root (ML-DSA-87 where CNSA 2.0 applies, ML-DSA-65 otherwise) and intermediates. Distribute the new root to every trust store before issuing from it. Don't cross-sign it with the classical root and call it safe: a chain is only as strong as its weakest signature.
5. **Reissue leaf certificates** from the new hierarchy, group by group, starting where both ends are yours. Where some relying parties can't verify ML-DSA yet, serve both chains, or use composite certificates if both ends' libraries support them.
6. **Retire the classical root** once nothing depends on it: remove it from trust stores, and record the date.

Key generation, ceremonies and trust-store changes are steps for a person: write them up, don't run them. If a provider runs the CA (a cloud private CA, a managed PKI), the work is to find out its ML-DSA plan and date, and record it as blocked until then.

## Code and firmware signing

The earliest deadline: CNSA 2.0 wants post-quantum software and firmware signing preferred from 2025 and exclusive by 2030, because a device in the field trusts its boot key for its whole life.

- **Firmware and boot chains** you control: LMS or XMSS (NIST SP 800-208, stateful hash-based) or ML-DSA/SLH-DSA. Stateful schemes need state management that never reuses a one-time key: use an HSM that supports them, never a file on a build machine.
- **App store signing** is the store's decision. Google Play generates ML-DSA app-signing keys from Android 17. Apple signs with its own keys. Nothing to change in the app.
- **Package and container signing** (npm provenance, Sigstore, cosign, GPG): follow the tool. Sigstore's certificates and Rekor log are classical today.
- **Git commit signing** (GPG, SSH): classical; no post-quantum option in git yet.

## Document signatures and long-term archives

Signatures that must stay valid for years (contracts, audit logs, receipts) are the exception to "signatures can wait": a forger in 2035 could produce a convincing signature dated 2026. Options: sign with ML-DSA or SLH-DSA now where you control verification, add a second post-quantum signature, or anchor hashes in a timestamping service so the signature's age can be proven.

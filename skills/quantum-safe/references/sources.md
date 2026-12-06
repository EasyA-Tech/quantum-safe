# Facts and sources (checked 2026-12-04)

Every version number and date the skill relies on, with where it came from. Post-quantum support moves fast: when a fact here matters to a decision, check the source again, and update this file (with the date) when it has changed. "Unverified" means no primary source was found.

## Standards and deadlines

| Fact | Source |
| --- | --- |
| FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA) final, August 2024 | https://csrc.nist.gov/projects/post-quantum-cryptography |
| FIPS 206 (FN-DSA / Falcon) not published, not even as a draft; NIST posted a revised plan 2026-09-28 | https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/7z-y5qp-W2Y/m/a11CmUsuBQAJ |
| HQC selected March 2025 as a backup KEM; standard expected 2027 | https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption |
| NIST IR 8547 final (2026-10-27): RSA, ECDSA, EdDSA, ECDH, DH deprecated after 2030 and disallowed after 2035, at every key size; 112-bit symmetric disallowed 2030 | https://csrc.nist.gov/pubs/ir/8547/final |
| US federal (EO 14412, OMB M-26-15): high-value systems need PQ key establishment by 2030-12-31, PQ signatures by 2031-12-31 | NIST IR 8547 final, above |
| NSA CNSA 2.0 (prefer by → exclusive by): software/firmware signing 2025 → 2030; browsers, servers, cloud 2025 → 2033; networking equipment 2026 → 2030; operating systems 2027 → 2033; everything 2035 | https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF (dates from secondary summaries; the PDF refused download) |
| EU coordinated roadmap: national plans by end of 2026, high-risk systems by end of 2030, the rest by 2035 | https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography |
| UK NCSC: discovery and plan by 2028, priority migrations by 2031, complete by 2035 | https://www.ncsc.gov.uk/guidance/pqc-migration-timelines |
| NSA advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956), early December 2026: six actions (`advisories.md`). Read only through reports: the PDF refused download | https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF (unverified); reported by https://postquantum.com/security-pqc/nsa-post-quantum-advisory/ and https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/ |

## Libraries and runtimes

| Runtime / library | Post-quantum support | Source |
| --- | --- | --- |
| OpenSSL | 3.5.0 (2025-04-08, LTS): ML-KEM, ML-DSA, SLH-DSA; default TLS key shares X25519MLKEM768 + X25519. 3.6 adds SecP256r1MLKEM768 | https://openssl-library.org/news/openssl-3.5-notes |
| BoringSSL | ML-KEM, ML-DSA, X25519MLKEM768 (no versioned releases) | https://boringssl.googlesource.com/boringssl/+/main/include/openssl/mldsa.h |
| AWS-LC | ML-KEM (FIPS 3.0 module), ML-DSA (FIPS 4.0 module) | https://aws.amazon.com/blogs/security/aws-lc-fips-3-0-first-cryptographic-library-to-include-ml-kem-in-fips-140-3-validation |
| Node.js | Hybrid TLS by default from 24.5.0 and 22.20.0; `crypto` ML-DSA keys 24.6.0, ML-KEM 24.7.0, SLH-DSA 24.8.0; WebCrypto ML-DSA/ML-KEM 24.7.0 (no SLH-DSA); all need Node built on OpenSSL 3.5+ | https://nodejs.org/api/crypto.md, https://nodejs.org/api/webcrypto.md, https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/ |
| Go | 1.24: `crypto/mlkem`, X25519MLKEM768 on by default in `crypto/tls`. 1.27 (Aug 2026): `crypto/mldsa`, ML-DSA in x509 and TLS 1.3, opt-in MLKEM1024. No SLH-DSA in the standard library | https://go.dev/doc/go1.27 |
| JDK | 24: ML-KEM (JEP 496) and ML-DSA (JEP 497). 27: hybrid TLS 1.3 by default, X25519MLKEM768 preferred (JEP 527) | https://openjdk.org/jeps/497, https://openjdk.org/jeps/527 |
| Bouncy Castle (Java) | 1.79 (2024-10): ML-KEM, ML-DSA, SLH-DSA; 1.80 keytool; 1.81 CMS | https://bouncycastle.org/resources/latest-nist-pqc-standards-and-more-bouncy-castle-java-1-79/ |
| pyca/cryptography (Python) | 47.0: ML-KEM, ML-DSA (AWS-LC/BoringSSL builds); 48.0: with OpenSSL 3.5+ too; 49: ML-DSA in X.509; 50: verified by default. No SLH-DSA | https://cryptography.io/en/latest/changelog/ |
| Rust | RustCrypto `ml-kem`, `ml-dsa`, `slh-dsa` (each says it has never been independently audited); rustls X25519MLKEM768 on by default since 0.23.27 | https://docs.rs/crate/rustls/latest/source/src/manual/defaults.rs |
| .NET | 10 (Nov 2025): `MLKem`, `MLDsa`, `SlhDsa`, `CompositeMLDsa` (the signature types are `[Experimental]`, SYSLIB5006). Hybrid TLS follows the OS (unverified) | https://learn.microsoft.com/dotnet/core/whats-new/dotnet-10/libraries |
| Apple | iOS/macOS 26: CryptoKit MLKEM768/1024, MLDSA65/87, X-Wing HPKE; URLSession and Network.framework offer X25519MLKEM768 by default | https://support.apple.com/guide/security/quantum-secure-cryptography-apple-devices-secc7c82e533/web |
| Android | 17: ML-DSA-65/87 in Keystore, ML-DSA in Verified Boot. Platform TLS default: unverified. Chrome and WebView hybrid since 131 | https://blog.google/security/security-for-the-quantum-era-implementing-post-quantum-cryptography-in-android/ |
| Dart / Flutter | `dart:io` negotiated X25519MLKEM768 by default in a test with Dart 3.13.7 (Flutter 3.47.9), 2026-12-04; first version with it unverified. No API to choose groups (dart-lang/sdk#63670). No audited PQ packages on pub.dev | https://github.com/dart-lang/sdk/issues/63670 |
| Browsers | Hybrid key exchange by default: Chrome/Edge 131+, Firefox 132+ (desktop), 145+ (Android), Safari 26+. No PQ signatures in any browser | https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/ |
| OpenSSH | sntrup761x25519-sha512 default since 9.0; mlkem768x25519-sha256 default since 10.0 (April 2025); 10.1 warns on non-PQ key exchange. No PQ host or user keys yet | https://www.openssh.org/pq.html |
| @noble/post-quantum (JS) | ML-KEM, ML-DSA, SLH-DSA, X-Wing and other hybrids; not independently audited; not constant-time | https://github.com/paulmillr/noble-post-quantum |
| Traefik | Built with Go 1.24 from v3.4 (v3.3 is Go 1.23), so v3.4+ offers X25519MLKEM768 unless `curvePreferences` is set. ACME `keyType` defaults to RSA4096 | https://github.com/traefik/traefik/blob/v3.4.0/go.mod, https://doc.traefik.io/traefik/https/acme/ |
| Caddy | v2.10.0 is built with Go 1.24 and lists X25519MLKEM768 first in its default curves | https://github.com/caddyserver/caddy/blob/v2.10.0/modules/caddytls/values.go |

## Protocols

| Fact | Source |
| --- | --- |
| ML-DSA in X.509: RFC 9881 (Oct 2025); ML-DSA in CMS: RFC 9882; ML-KEM in X.509: RFC 9935 | https://www.rfc-editor.org/info/rfc9881 |
| ML-DSA for JOSE and COSE: RFC 9964 (May 2026). Library support: unverified | https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/ |
| Chrome won't add PQ X.509 roots; it backs Merkle Tree Certificates, with a separate MTC root store phased in during 2027 | https://security.googleblog.com/2026/02/cultivating-robust-and-efficient.html |
| IKEv2 additional key exchanges: RFC 9370. strongSwan 6.0.0 (2024-12-03) adds ML-KEM as an additional exchange, e.g. `x25519-ke1_mlkem768`; both peers need overlapping-SA support (strongSwan 5.3.0+) | https://strongswan.org/blog/2024/12/03/strongswan-6.0.0-released.html, https://docs.strongswan.org/docs/latest/config/proposals.html |

## Blockchains

| Chain | Status | Source |
| --- | --- | --- |
| Bitcoin | BIP-360 "Pay-to-Merkle-Root" (P2MR), Draft: a Taproot-like output with no key-path spend; protects against long-exposure attacks, adds no PQ signature. BIP-361 (Draft, 2026): sunset of ECDSA/Schnorr spends in phases, needs a PQ signature BIP that doesn't exist yet | https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki, https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki |
| Ethereum | Hash-based signatures (leanSig/XMSS) planned for consensus; user accounts migrate by opting in through account abstraction plus a verification precompile. EIP-8051 (ML-DSA) and EIP-8052 (Falcon) precompiles are Drafts, scheduled for no fork | https://pq.ethereum.org, https://eips.ethereum.org/EIPS/eip-8051 |
| Solana | Opt-in Winternitz vaults (hash-based one-time signatures); `solana-winternitz` 0.1.x had a missing-checksum flaw, fixed in 0.2.0. Roadmap (2026-04): Falcon, in phases | https://solana.com/news/quantum-readiness |
| Algorand | Falcon-1024 in State Proofs since 2022; `falcon_verify` opcode (AVM v12) | https://algorand.co/technology/post-quantum |
| Sui | ML-DSA-65 accounts: testnet end of 2026, mainnet Q1 2027, same address and recovery phrase; SLH-DSA vaults in Move | https://www.sui.io/blog/suis-post-quantum-signature-schemes |
| Aptos | AIP-137 (SLH-DSA accounts) accepted, devnet only (secondary source) | https://cryptobriefing.com/aptos-aip-137-post-quantum-signatures/ |
| Cosmos | SDK v0.55: ML-DSA-65 account and consensus keys | https://docs.cosmos.network/sdk/latest/upgrade/v0.55-release |
| Cardano, Polkadot | Research and roadmaps only; nothing live | https://www.iog.io/news/cardano-vision-2026-the-research-program-securing-cardano, https://forum.polkadot.network/t/post-quantum-cryptography-roadmap-for-polkadot-and-jam/13232 |
| ZKNox ETHFALCON (Falcon variants) and ETHDILITHIUM (ML-DSA) Solidity verifiers: experimental, unaudited; Falcon verify about 1.4–1.8M gas depending on version | https://github.com/ZKNoxHQ/ETHFALCON |

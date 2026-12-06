# Algorithms: broken, weakened, and their replacements

## Broken by a large quantum computer (Shor's algorithm)

| Family | Examples | Replacement |
| --- | --- | --- |
| RSA | RSA-OAEP, RSA-PKCS#1 v1.5, RSA-PSS, RS256/PS256 | ML-KEM (encryption), ML-DSA or SLH-DSA (signatures) |
| Finite-field Diffie-Hellman, DSA | DH groups, DHE, DSA | ML-KEM, ML-DSA |
| Elliptic-curve key exchange | ECDH (P-256, P-384), X25519, X448, ECIES, HPKE with classical KEMs, NaCl `box` | Hybrid ML-KEM: X25519MLKEM768, X-Wing, HPKE with ML-KEM |
| Elliptic-curve signatures | ECDSA (P-256, secp256k1), EdDSA (Ed25519, Ed448), Schnorr, sr25519 | ML-DSA, SLH-DSA, FN-DSA (Falcon, not yet standardised) |
| Pairing-based | BLS12-381, BN254 signatures and SNARKs over them | No drop-in: hash-based aggregation and STARKs are the research direction |

Key size does not help: RSA-4096 and P-521 fall the same way as RSA-2048 and P-256.

## Weakened (Grover's algorithm), or already weak

| Algorithm | Status | Action |
| --- | --- | --- |
| AES-128 | Grover gives a quadratic speed-up in theory; in practice it parallelises badly, and NIST still counts AES-128 as category 1 | Use AES-256 for new long-lived data; no rush to re-encrypt |
| AES-256, ChaCha20 | Fine | None |
| SHA-256, SHA-384, SHA-512, SHA-3, BLAKE2/3 | Fine | None |
| HMAC with the above | Fine (HS256 JWTs are not quantum-vulnerable) | None |
| 3DES, RC4, Blowfish, MD5, SHA-1 | Broken or deprecated today, quantum aside | Replace regardless |

## The replacements

| Standard | Algorithm | Use | Notes |
| --- | --- | --- | --- |
| FIPS 203 | **ML-KEM** (from CRYSTALS-Kyber) | Key encapsulation | ML-KEM-768 is the default choice; ML-KEM-1024 for CNSA 2.0 |
| FIPS 204 | **ML-DSA** (from CRYSTALS-Dilithium) | Signatures | ML-DSA-65 is the usual choice; ML-DSA-87 for CNSA 2.0 |
| FIPS 205 | **SLH-DSA** (from SPHINCS+) | Signatures | Hash-based: the most conservative assumption, but large and slow signatures. Good for roots of trust and firmware |
| SP 800-208 | **LMS, XMSS** | Stateful hash-based signatures | Firmware and code signing only: the signer must never reuse state |
| FIPS 206 (pending) | **FN-DSA** (Falcon) | Signatures | Smaller signatures than ML-DSA; not yet published as of December 2026 |
| (pending, ~2027) | **HQC** | Key encapsulation | A backup to ML-KEM, on different maths |

Pre-standard names (Kyber, Dilithium, SPHINCS+, "Kyber768Draft00") are not the same algorithms as the standards and don't interoperate with them. Treat them as findings to move off.

## Hybrids

A hybrid combines a classical algorithm with a post-quantum one, so the result is secure if either holds. This guards against a flaw in the newer algorithms or their implementations, and keeps compliance regimes that still require a classical algorithm happy.

- **TLS:** `X25519MLKEM768` (the common default), `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`.
- **SSH:** `mlkem768x25519-sha256` (OpenSSH 10 default), `sntrup761x25519-sha512`.
- **General KEM:** X-Wing (ML-KEM-768 + X25519). Several libraries (CryptoKit, @noble/post-quantum, CIRCL) have it.
- **Signatures:** composite ML-DSA (ML-DSA paired with RSA, ECDSA or Ed25519 in one key and signature), from the IETF LAMPS drafts. .NET 10 has `CompositeMLDsa`; pyca/cryptography 51 has ML-DSA-44+Ed25519 for OpenSSH. Elsewhere, attach two independent signatures.

## Sizes (bytes)

| Algorithm | Public key | Private key | Ciphertext / signature |
| --- | ---: | ---: | ---: |
| X25519 / Ed25519 | 32 | 32 | 32 / 64 |
| ECDSA P-256 | 64 (33 compressed) | 32 | 64-72 |
| RSA-2048 | 256 | ~1,200 | 256 |
| ML-KEM-512 / 768 / 1024 | 800 / 1,184 / 1,568 | 1,632 / 2,400 / 3,168 (or a 64-byte seed) | 768 / 1,088 / 1,568 |
| ML-DSA-44 / 65 / 87 | 1,312 / 1,952 / 2,592 | 2,560 / 4,032 / 4,896 (or a 32-byte seed) | 2,420 / 3,309 / 4,627 |
| SLH-DSA-128s / 128f | 32 | 64 | 7,856 / 17,088 |
| Falcon-512 | 897 | 1,281 | ~666 |

Store ML-KEM and ML-DSA private keys as their seeds where the library allows: they are small, and the full key is derived from them.

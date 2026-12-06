# Priorities: what to fix first

## The two threats

**Harvest now, decrypt later.** An attacker records encrypted traffic or copies encrypted data today and decrypts it once a quantum computer exists. This only needs the attacker to be patient, so it applies **now** to anything whose secrecy has to outlast the arrival of that computer. What's exposed is anything whose confidentiality rests on public-key key exchange or encryption: TLS and SSH sessions (their key exchange), ECIES, sealed boxes, RSA-OAEP, HPKE, PGP-encrypted files, and envelope encryption where the data key is wrapped with RSA or ECDH.

**Forgery.** With a quantum computer, an attacker can derive a private key from its public key and sign as its owner: certificates, code and firmware signing, JWTs, SSH host keys, blockchain accounts. This needs the computer to exist first. But the verifiers, trust stores and hardware that check these signatures take years to replace, so the migration has to start well before.

## The ranking

| Priority | Rule of thumb |
| --- | --- |
| **P1** | Confidentiality that must outlast about 2030: key exchange and public-key encryption, TLS/SSH key exchange, anything that switches post-quantum off |
| **P2** | Trust that is long-lived or hard to change: CA and code-signing keys, firmware, device identity, keys committed to the repository, document signatures that must stay valid for years |
| **P3** | Signatures that live minutes or days: JWTs, session tokens, API request signing |
| **P4** | Symmetric and hash choices (AES-128, 3DES, RC4, MD5, SHA-1) |
| **CHAIN** | Blockchain keys: protocol-dependent, see `blockchain.md` |

## Adjusting it: Mosca's inequality

If **x** is how many years the data must stay secret, **y** how many years the migration will take, and **z** how many years until a cryptographically relevant quantum computer, then you have a problem if **x + y > z**.

Nobody knows z. Published expert surveys put a meaningful chance on the early-to-mid 2030s, and the official deadlines (NIST IR 8547: disallowed after 2035; CNSA 2.0: most categories exclusive by 2030-2033) are set on that basis. So:

- Medical records, legal and financial data, government data, private messages, long-term secrets: x is decades. P1, whatever the channel.
- Session traffic for a consumer app: x is the sensitivity of what crosses the wire. Passwords, tokens and personal data that stay valid for years count.
- Data that is public anyway, or useless in a week: low, whatever the algorithm.

Raise a P2 to P1 when the signature protects something that has to stay trustworthy for a decade (firmware on devices in the field, archival signatures). Lower a P1 when the data's lifetime is short and the channel will be upgraded by its vendor anyway (for example, a browser's TLS, which is already hybrid).

## What usually moves first

1. **Hybrid TLS by upgrading.** Recent OpenSSL, Go, Node, the JDK, rustls, browsers, iOS 26 and recent Dart all negotiate X25519MLKEM768 by default when both ends support it. Many P1 findings close with a version bump and no code change.
2. **SSH.** OpenSSH 10.0+ uses mlkem768x25519-sha256 by default. Upgrade servers and clients, and remove `KexAlgorithms` lines that pin classical algorithms.
3. **Application-level encryption** you control on both ends: move to hybrid ML-KEM.
4. **Agility.** One place that chooses algorithms; versioned formats.
5. **Signatures** as ecosystems support ML-DSA.

# What the rules get wrong

The scanner matches lines with regular expressions, so it reports anything that looks like the cryptography it knows. Check these before calling a finding real.

| Rule(s) | Often a false positive when | Check |
| --- | --- | --- |
| any | The line is in a comment, docs, a markdown string, tutorial or lesson content, or a code sample stored as data | `comment: true` findings have low confidence; for code inside strings, look at the surrounding lines |
| any | The file is a test, fixture or example (`test: true`) | Not a risk in itself, but it shows what the code under test does |
| `jwt.alg` | `"RS256"` etc. appear in a list of algorithms a library supports, or in a JWKS fetched at runtime | Find where tokens are actually signed or verified |
| `js.node.sign`, `go.*Sign*` | The key is HMAC or the call is something else named `sign` | Look at the key's type |
| `js.webcrypto.algorithm` | Matching a `name:` property in unrelated objects | Check it's passed to `crypto.subtle` |
| `chain.evm.sign-js` | `signMessage` / `signTransaction` on a non-EVM SDK, or a wrapper around a custody API | Find the chain and who holds the key |
| `chain.sui-aptos` (`Account.generate`) | A non-blockchain `Account` class | Check the import |
| `chain.hd-wallet` (`derivePath`) | Path helpers in unrelated code | Low confidence by design |
| `chain.sol.bls` | `bls12381` in Move or Sui code verifying randomness or a validator signature | Still pairing-based, but owned by the chain |
| `sym.aes128` | A name like `aes128` in an identifier, or AES-128 used for short-lived data | Low urgency either way |
| `hash.legacy` | MD5/SHA-1 for checksums, cache keys, ETags or git object ids | Not a security use: accept |
| `cfg.*` | Example configs, or configs for software you don't deploy | Check it is used |
| `key.private-key` | Throwaway keys for tests | Even test keys in a public repo should be clearly marked as such |
| `pqc.*` | A pre-standard name (Kyber, Dilithium, `X25519Kyber768Draft00`) | Reported as OK but should move to the standard (ML-KEM, ML-DSA) |

What the scanner **misses**:

- Cryptography inside dependencies (only their names are reported), the OS, the runtime's default TLS, a CDN or a KMS.
- Algorithms chosen at runtime from config or a database, or built from variables (`'ec' + suffix`).
- Languages and libraries it has no rules for. When a project uses one, search for the library's key-generation, sign, verify, encrypt and key-agreement calls by hand.
- Binary key files (DER), keystores (`.jks`, `.p12`), and keys held in environment variables or secret managers.

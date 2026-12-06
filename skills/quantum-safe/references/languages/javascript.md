# JavaScript and TypeScript

Examples run on 2026-12-04 with Node 24.22 (OpenSSL 3.5.9) and @noble/post-quantum 0.7.1.

## TLS

Node 24.5+ and 22.20+ offer X25519MLKEM768 by default, for `https`, `fetch` (undici) and `tls`. Upgrade, and remove any `ecdhCurve` option that leaves it out. Check with the client probe in `tls-and-infra.md`. Browsers already do it (Chrome 131+, Firefox 132+, Safari 26+).

## Key exchange and encryption: Node's `crypto` (24.7+, built on OpenSSL 3.5+)

```js
import { generateKeyPairSync, encapsulate, decapsulate } from 'node:crypto';

const { publicKey, privateKey } = generateKeyPairSync('ml-kem-768');
// Sender: a fresh 32-byte shared key, and the 1,088-byte ciphertext to send.
const { sharedKey, ciphertext } = encapsulate(publicKey);
// Recipient:
const same = decapsulate(privateKey, ciphertext);
```

Use the shared key with a KDF and AES-256-GCM, as you would an ECDH secret. Keys export as PEM/DER (`spki`, `pkcs8`) like any other `KeyObject`.

**Hybrid** (recommended over ML-KEM alone): use a library that implements one, such as X-Wing in @noble/post-quantum (below). Node's WebCrypto has hybrid KEMs from 26.10.

## Key exchange and encryption: any runtime (@noble/post-quantum)

Pure JavaScript, works in browsers, React Native and edge runtimes. **Not independently audited, and not constant-time**: say so when recommending it, and prefer the platform where there is one.

```js
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js'; // X-Wing: ML-KEM-768 + X25519

const { publicKey, secretKey } = ml_kem768_x25519.keygen();          // 1,216-byte public key
const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey); // 1,120-byte ciphertext
const same = ml_kem768_x25519.decapsulate(cipherText, secretKey);
```

`ml_kem768` (in `ml-kem.js`) is ML-KEM alone, with the same `keygen` / `encapsulate` / `decapsulate` shape.

**Replacing NaCl `box` / `crypto_box_seal` / ECIES:** encapsulate to the recipient's hybrid public key, derive an AES-256-GCM (or XChaCha20-Poly1305) key from the shared secret, encrypt, and send ciphertext + KEM ciphertext. Put a version byte first so old messages still decrypt.

## Signatures

```js
import { generateKeyPairSync, sign, verify } from 'node:crypto';

const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
const signature = sign(null, data, privateKey);   // 3,309 bytes; pass null as the algorithm
const ok = verify(null, data, publicKey, signature);
```

With @noble/post-quantum: `import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'`, then `ml_dsa65.keygen()`, `ml_dsa65.sign(msg, secretKey)`, `ml_dsa65.verify(sig, msg, publicKey)`. Mind the argument order: it differs between sign and verify.

## Libraries to move off

- `node-forge`, `node-rsa`, `jsrsasign`, `elliptic`: no post-quantum support. Use `node:crypto` (server) or @noble (anywhere).
- `tweetnacl`, `libsodium`: no post-quantum `box`. Replace `box` as above; `sign` waits on whoever verifies.
- `jsonwebtoken`, `jose`: see `../jwt-and-pki.md`. `jose` follows WebCrypto, so ML-DSA support follows the runtime.

## Blockchain SDKs (ethers, viem, web3.js, @solana/*, @mysten/sui, @cosmjs/*)

Don't change the signature scheme: see `../blockchain.md`. Do route all signing through one module.

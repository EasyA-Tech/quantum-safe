# Swift (iOS, macOS)

The APIs below are from Apple's iOS/macOS 26 documentation; they were not run for this skill (no Apple toolchain was available). Check names against the SDK in Xcode.

## TLS

On iOS/macOS 26, `URLSession` and Network.framework offer X25519MLKEM768 by default for TLS 1.3. Nothing to change in code: raise the deployment target over time, and remember that devices on older versions keep negotiating classical key exchange.

## CryptoKit (iOS/macOS 26)

```swift
import CryptoKit

// Key encapsulation
let privateKey = try MLKEM768.PrivateKey()
let result = try privateKey.publicKey.encapsulate()       // result.sharedSecret, result.encapsulated
let sharedSecret = try privateKey.decapsulate(result.encapsulated)

// Signatures
let signingKey = try MLDSA65.PrivateKey()
let signature = try signingKey.signature(for: data)
let ok = signingKey.publicKey.isValidSignature(signature, for: data)
```

`MLKEM1024` and `MLDSA87` too. For hybrid public-key encryption, HPKE with the X-Wing ciphersuite (ML-KEM-768 + X25519) replaces `HPKE.Ciphersuite.Curve25519_*` and `P256_*` suites. Private keys can live in the Secure Enclave on supported devices.

Gate the new code with `if #available(iOS 26, macOS 26, *)` and keep the classical path for older systems, with a version marker on anything stored or sent.

## What the scan finds

- `P256.Signing` / `Curve25519.Signing`: P2/P3; Secure Enclave keys are P-256, and a passkey or device-attestation flow is fixed by Apple's platform.
- `P256.KeyAgreement` / `Curve25519.KeyAgreement`, `SecKeyCreateEncryptedData`: P1. Move to MLKEM768 or X-Wing HPKE where iOS 26 is available.

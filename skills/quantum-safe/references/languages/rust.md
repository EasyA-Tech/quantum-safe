# Rust

Examples run on 2026-12-04 with `ml-kem` 0.3.4 and `ml-dsa` 0.1.2 (both with the `getrandom` feature). Both crates say they have **never been independently audited**: say so when recommending them, and prefer `aws-lc-rs` (FIPS-validated ML-KEM) for production key exchange.

## TLS

rustls 0.23.27+ offers X25519MLKEM768 by default (with the aws-lc-rs provider, preferred first). Upgrade, and check any custom `kx_groups`. `reqwest`, `hyper-rustls` and `tonic` follow rustls; with `native-tls` it's the OS's stack.

## Key exchange and encryption

```rust
use ml_kem::{MlKem768, kem::{Decapsulate, Encapsulate, Kem}};

let (dk, ek) = MlKem768::generate_keypair();
let (ciphertext, shared_send) = ek.encapsulate();
let shared_recv = dk.decapsulate(&ciphertext);
```

`aws-lc-rs` has ML-KEM under `aws_lc_rs::kem` (`DecapsulationKey::generate(&ML_KEM_768)`, then `encapsulation_key()`, `encapsulate()`, `decapsulate()`): check the docs for your version.

## Signatures

```rust
use ml_dsa::{MlDsa65, Generate, Keypair, SigningKey, Signer, Verifier};

let sk = SigningKey::<MlDsa65>::generate();
let sig = sk.sign(msg);
sk.verifying_key().verify(msg, &sig)?;
```

`slh-dsa` covers SLH-DSA with the same `signature` traits.

## Crates to look at

`rsa`, `p256`, `k256`, `ed25519-dalek`, `x25519-dalek`, `ring`: classical. `ring` has no post-quantum algorithms; `aws-lc-rs` is close to a drop-in for it and does.

# Python

Examples run on 2026-12-04 with pyca/cryptography 51.0.1.

## TLS

Python's `ssl` uses the OpenSSL it was built with. With OpenSSL 3.5+ the default offers X25519MLKEM768; older builds don't. Check `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"` in the production image, and the client probe in `../tls-and-infra.md`. Remove `set_ecdh_curve` calls. `requests`/`urllib3`/`httpx` follow `ssl`.

## Key exchange and encryption (pyca/cryptography 48+, or 47+ on AWS-LC/BoringSSL builds)

```python
from cryptography.hazmat.primitives.asymmetric import mlkem

private_key = mlkem.MLKEM768PrivateKey.generate()
shared_key, ciphertext = private_key.public_key().encapsulate()   # sender
same = private_key.decapsulate(ciphertext)                        # recipient
```

`MLKEM1024PrivateKey` too. Keys serialise with the usual `private_bytes` / `public_bytes`.

**Hybrid:** cryptography has no X-Wing yet. Either use liboqs-python, or run X25519 and ML-KEM side by side and derive one key from both: HKDF-SHA256 over `mlkem_secret + x25519_secret`, with the ML-KEM ciphertext, the X25519 ephemeral public key and the recipient's X25519 public key in `info`, so the key is bound to the whole exchange. Comment in the code which construction it is, and test that changing any one input changes the key.

## Signatures

```python
from cryptography.hazmat.primitives.asymmetric import mldsa

key = mldsa.MLDSA65PrivateKey.generate()
signature = key.sign(data)                 # 3,309 bytes
key.public_key().verify(signature, data)   # raises InvalidSignature
```

ML-DSA in X.509 needs 49+ (verified by default from 50). Composite ML-DSA-44+Ed25519 for OpenSSH keys from 51. No SLH-DSA.

## Libraries to move off

- `pycrypto` (dead since 2013), `rsa`, `ecdsa`: no post-quantum; move to `cryptography`.
- `pycryptodome`, `PyNaCl`: no post-quantum.
- `paramiko`: check its key-exchange list for hybrids; host and user keys stay classical.
- `pyjwt`, `python-jose`, `authlib`: see `../jwt-and-pki.md`.

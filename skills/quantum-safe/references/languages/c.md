# C, C++ and Objective-C (OpenSSL, libsodium)

## OpenSSL 3.5+

ML-KEM, ML-DSA and SLH-DSA are built into the default provider, and TLS offers X25519MLKEM768 by default. Upgrading OpenSSL is often the whole fix for TLS. Remove `SSL_CTX_set1_groups_list` / `set1_curves` calls that leave the hybrid out, or put `X25519MLKEM768` first.

```c
/* Key encapsulation */
EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
EVP_PKEY_encapsulate_init(ctx, NULL);
size_t ctlen = 0, sslen = 0;
EVP_PKEY_encapsulate(ctx, NULL, &ctlen, NULL, &sslen);      /* sizes */
/* allocate ct and ss, then: */
EVP_PKEY_encapsulate(ctx, ct, &ctlen, ss, &sslen);
/* recipient: EVP_PKEY_decapsulate_init + EVP_PKEY_decapsulate */

/* Signatures: an "ML-DSA-65" key with EVP_DigestSign / EVP_DigestVerify, passing NULL as the digest */
```

From the command line: `openssl genpkey -algorithm ML-DSA-65 -out key.pem`, `openssl genpkey -algorithm ML-KEM-768 -out kem.pem`. `openssl list -kem-algorithms` and `-signature-algorithms` show what a build has.

On OpenSSL 3.0-3.4, the oqs-provider adds the algorithms; upgrading is better.

## libsodium

No post-quantum algorithms. `crypto_box`, `crypto_box_seal` and `crypto_kx` are P1: move that traffic to an OpenSSL 3.5+ (or AWS-LC, or liboqs) hybrid KEM. `crypto_sign` waits on whoever verifies.

## Other libraries

- **AWS-LC / BoringSSL:** ML-KEM, ML-DSA and X25519MLKEM768 (AWS-LC's ML-KEM is FIPS-validated).
- **liboqs** (`OQS_KEM_new`, `OQS_SIG_new`): broad algorithm coverage, intended for prototyping and research by its own description; prefer the above for production.
- **mbedTLS, wolfSSL:** check the version's release notes for ML-KEM and hybrid TLS groups.

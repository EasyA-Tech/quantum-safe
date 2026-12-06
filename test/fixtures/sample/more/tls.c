SSL_CTX_set1_groups_list(ctx, "X25519:P-256"); // expect: P1
EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65"); // expect: OK
RSA_public_encrypt(len, in, out, rsa, RSA_PKCS1_OAEP_PADDING); // expect: P1
crypto_box_easy(c, m, mlen, n, pk, sk); // expect: P1

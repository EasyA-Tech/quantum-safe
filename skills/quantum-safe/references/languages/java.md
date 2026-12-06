# Java, Kotlin and the JVM

Example run on 2026-12-04 with OpenJDK 21.0.13 (a vendor build that has the JDK 24 algorithms). On a JDK without them, the same code works with Bouncy Castle 1.79+ as the provider.

## TLS

JDK 27 offers X25519MLKEM768 by default (JEP 527). On earlier JDKs that support the group, set `-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1`, or use Bouncy Castle's JSSE provider. Android apps use the platform's TLS stack, not the JDK's (see `dart.md` for the mobile picture).

## Key exchange and encryption (JDK 24+, JEP 496)

```java
KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();

KEM kem = KEM.getInstance("ML-KEM");
KEM.Encapsulated enc = kem.newEncapsulator(kp.getPublic()).encapsulate();
SecretKey senderKey = enc.key();
byte[] ciphertext = enc.encapsulation();

SecretKey recipientKey = kem.newDecapsulator(kp.getPrivate()).decapsulate(ciphertext);
```

Replaces `KeyAgreement.getInstance("ECDH"/"X25519")` and `Cipher.getInstance("RSA/...")`. For a hybrid, Bouncy Castle has X-Wing and composite KEMs.

## Signatures (JDK 24+, JEP 497)

```java
KeyPair kp = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
Signature s = Signature.getInstance("ML-DSA");
s.initSign(kp.getPrivate());
s.update(data);
byte[] sig = s.sign();   // 3,309 bytes
```

SLH-DSA: Bouncy Castle (`SLH-DSA-SHA2-128S` and friends). Composite ML-DSA, CMS and keytool support: Bouncy Castle 1.80/1.81.

## Libraries

- Move `bcprov-jdk15on` to `bcprov-jdk18on` 1.79+.
- `jjwt`, `nimbus-jose-jwt`, `java-jwt`: see `../jwt-and-pki.md`.
- `web3j`, `bitcoinj`: see `../blockchain.md`.

KeyPairGenerator g = KeyPairGenerator.getInstance("EC"); // expect: P2
KeyPairGenerator k = KeyPairGenerator.getInstance("ML-KEM-768"); // expect: OK
Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // expect: P1
KeyAgreement a = KeyAgreement.getInstance("X25519"); // expect: P1
Cipher aes = Cipher.getInstance("AES/GCM/NoPadding"); // expect: none
Credentials creds = Credentials.create(privateKey); // expect: CHAIN

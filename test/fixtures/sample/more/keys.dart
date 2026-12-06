final signer = ECDSASigner(SHA256Digest()); // expect: P2
final enc = OAEPEncoding(RSAEngine()); // expect: P1
final algo = X25519(); // expect: P1
final creds = EthPrivateKey.fromHex(hex); // expect: CHAIN

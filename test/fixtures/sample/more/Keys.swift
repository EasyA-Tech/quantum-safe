let key = P256.Signing.PrivateKey() // expect: P2
let agreement = Curve25519.KeyAgreement.PrivateKey() // expect: P1
let kem = try MLKEM768.PrivateKey() // expect: OK

using var rsa = RSA.Create(2048); // expect: P2
using var ecdh = ECDiffieHellman.Create(); // expect: P1
using MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // expect: OK
var creds = new SigningCredentials(key, SecurityAlgorithms.RsaSha256); // expect: P3

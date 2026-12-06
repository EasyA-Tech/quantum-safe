# .NET

The APIs below are from Microsoft's .NET 10 documentation; they were not run for this skill. `MLDsa`, `SlhDsa` and `CompositeMLDsa` are marked `[Experimental]` (SYSLIB5006) in .NET 10, so expect small API changes.

## TLS

`SslStream` and `HttpClient` use the OS's TLS (SChannel on Windows, OpenSSL on Linux, Apple's stack on macOS), so hybrid key exchange follows the OS and its OpenSSL version. On Linux, an image with OpenSSL 3.5+ offers X25519MLKEM768 by default.

## .NET 10

```csharp
using System.Security.Cryptography;

// Key encapsulation
using MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
key.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);
byte[] same = key.Decapsulate(ciphertext);

// Signatures
using MLDsa signer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
byte[] signature = signer.SignData(data);
bool ok = signer.VerifyData(data, signature);
```

Check `MLKem.IsSupported` / `MLDsa.IsSupported` first: support depends on the OS's crypto library. On older .NET, use Bouncy Castle (`BouncyCastle.Cryptography`).

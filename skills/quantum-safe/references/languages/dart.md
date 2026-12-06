# Dart and Flutter

## TLS: mostly already done

A Flutter app's HTTPS goes through one of three stacks, and which one decides its key exchange:

| Client | Stack | Hybrid X25519MLKEM768 |
| --- | --- | --- |
| `dart:io` `HttpClient`, `package:http` (default `IOClient`), `dio` (default adapter), WebSockets | Dart's own BoringSSL | Yes, by default in recent Dart: seen with Dart 3.13.7 (Flutter 3.47.9) on 2026-12-04. The first version with it is unverified |
| `cupertino_http` | Apple URLSession | Yes, on iOS/macOS 26 |
| `cronet_http`, WebViews | Chromium's network stack | WebView yes (Chrome 131+); Cronet unverified |
| Firebase, Google Maps and other plugins | The native SDK's own stack | Varies: iOS 26 yes; Android unverified |

`SecurityContext` has no way to choose TLS groups (dart-lang/sdk#63670), so there is nothing to configure. Check what the app actually negotiates with a probe run in the app (a debug build on a device), not on the development machine:

```dart
import 'dart:convert';
import 'dart:io';

Future<String?> tlsKeyExchange() async {
  final client = HttpClient();
  try {
    final req = await client.getUrl(Uri.parse('https://pq.cloudflareresearch.com/cdn-cgi/trace'));
    final body = await (await req.close()).transform(utf8.decoder).join();
    return RegExp(r'^kex=(.*)$', multiLine: true).firstMatch(body)?.group(1); // "X25519MLKEM768"
  } finally {
    client.close();
  }
}
```

Keep the Flutter SDK current: the hybrid comes with Dart, not with any package.

## Application-level cryptography

There is **no audited post-quantum Dart package** (December 2026). `pointycastle` and `package:cryptography` have no ML-KEM or ML-DSA, and the few community packages on pub.dev are unaudited. So:

- **Prefer moving the operation to the server**, over a TLS connection that is already hybrid. A client that encrypts data for the server can usually just send it.
- **Where it must happen on the device**, call the platform through a plugin or platform channel: CryptoKit on iOS/macOS 26 (`MLKEM768`, `MLDSA65`, X-Wing HPKE; see `swift.md`), and on Android, Keystore ML-DSA (Android 17+) or Bouncy Castle on older versions. Or bind a C library (AWS-LC, liboqs) with `dart:ffi`.
- **Don't** hand-port ML-KEM or ML-DSA to Dart.

## Common findings in Flutter apps

- `pointycastle` RSA/ECDSA, `encrypt`'s `RSA(...)`, `fast_rsa`: P1 if encrypting, P2 if signing. Same options as above.
- `web3dart`, `solana`, wallet SDKs (`reown_appkit`, Privy): CHAIN. See `../blockchain.md`.
- `dart_jsonwebtoken` with RS/ES algorithms: see `../jwt-and-pki.md`. Firebase Auth's ID tokens are RS256, signed by Google.
- `pointycastle` showing up only as a transitive dependency (`direct: no` in the report) is often unused for public-key work: check before planning anything.

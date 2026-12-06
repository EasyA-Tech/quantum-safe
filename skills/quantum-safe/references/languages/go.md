# Go

Examples run on 2026-12-04 with Go 1.24.7.

## TLS

Go 1.24+ offers `X25519MLKEM768` by default. Upgrade the toolchain (`go` and `toolchain` lines in `go.mod`), leave `tls.Config.CurvePreferences` unset (or put `tls.X25519MLKEM768` first), and remove `GODEBUG=tlsmlkem=0`. Go 1.27 adds opt-in `MLKEM1024` hybrids and ML-DSA certificates in TLS 1.3.

## Key exchange and encryption (`crypto/mlkem`, 1.24+)

```go
import "crypto/mlkem"

dk, err := mlkem.GenerateKey768()           // recipient's decapsulation key
ek := dk.EncapsulationKey()                 // send ek.Bytes() to the sender
sharedKey, ciphertext := ek.Encapsulate()   // sender
same, err := dk.Decapsulate(ciphertext)     // recipient
```

Store `dk.Bytes()` (the 64-byte seed) and rebuild with `mlkem.NewDecapsulationKey768`.

**Hybrid:** `github.com/cloudflare/circl/kem/xwing` (X-Wing), or `circl`'s other hybrids. HPKE with ML-KEM: `crypto/hpke` where your Go version has it, else circl.

## Signatures (`crypto/mldsa`, 1.27+)

ML-DSA is in the standard library from Go 1.27, and `crypto/x509` parses and verifies ML-DSA certificates. Before 1.27, use `github.com/cloudflare/circl/sign/mldsa/mldsa65`. SLH-DSA is not in the standard library.

## Packages to look at

- `golang.org/x/crypto/ssh`: check its key-exchange defaults for `mlkem768x25519-sha256`; host and user keys stay classical.
- `github.com/golang-jwt/jwt`, `go-jose`, `jwx`: see `../jwt-and-pki.md`.
- `filippo.io/age`: X25519 recipients are classical. Check whether your version has a post-quantum hybrid recipient type, and prefer it for new files.

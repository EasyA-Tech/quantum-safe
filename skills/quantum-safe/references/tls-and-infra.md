# TLS, SSH, certificates and key management

## TLS

**Confidentiality (P1)** depends on the key exchange. Hybrid `X25519MLKEM768` protects a session against harvest-now-decrypt-later, and it is negotiated only when **both** ends offer it. **Authentication (P2)** depends on the certificate's signature, which stays classical in the public web for now (see `jwt-and-pki.md`). Fix the key exchange first: it's the urgent half, and usually the cheap one.

### Who offers hybrid key exchange by default

See `sources.md` for versions and sources. In short: OpenSSL 3.5+, BoringSSL, AWS-LC, Go 1.24+, Node 24.5+ / 22.20+, JDK 27+, rustls 0.23.27+, OpenSSH 10.0+ (SSH), Chrome/Edge 131+, Firefox 132+, Safari 26+, iOS/macOS 26 URLSession, and recent Dart `dart:io`.

So for most services the work is:

1. **Upgrade** the TLS stack at every termination point: the CDN, load balancer, ingress, reverse proxy, service mesh, and the app itself for anything it terminates or dials.
2. **Remove pins** that exclude the hybrid group: explicit curve and group lists, `CurvePreferences`, `ssl_ecdh_curve`, `jdk.tls.namedGroups`, `Groups =` in `openssl.cnf`, and `GODEBUG=tlsmlkem=0`.
3. **Check** what is negotiated (below), outbound as well as inbound. Outbound calls to third-party APIs are often the ones left classical.

### Configuring it

```nginx
# nginx built against OpenSSL 3.5+
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

```ini
# openssl.cnf (OpenSSL 3.5+): the default already prefers the hybrid, so only set this to restrict
[system_default_sect]
Groups = X25519MLKEM768:X25519:secp256r1
```

```go
// Go 1.24+: leave CurvePreferences unset to get the default, which includes X25519MLKEM768.
// If you must set it, put the hybrid first:
cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}}
```

```text
# JDK (below 27, where it isn't the default yet but the group is supported):
-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1
```

Keep a classical group in the list: peers that don't support the hybrid still need one.

### Checking it

**A server you run** (needs OpenSSL 3.5+ on the machine you test from):

```bash
openssl s_client -connect example.com:443 -groups X25519MLKEM768 </dev/null 2>&1 | grep -iE 'group|temp key'
```

If the handshake fails, or reports a group other than X25519MLKEM768, the server doesn't offer it.

**A client** (the app's own outbound connections): make the request from the app's runtime to `https://pq.cloudflareresearch.com/cdn-cgi/trace` and read the `kex=` line. `kex=X25519MLKEM768` means the hybrid was negotiated.

```bash
node -e "fetch('https://pq.cloudflareresearch.com/cdn-cgi/trace').then(r=>r.text()).then(t=>console.log(t.match(/kex=.*/)[0]))"
python3 -c "import urllib.request as u;print([l for l in u.urlopen('https://pq.cloudflareresearch.com/cdn-cgi/trace').read().decode().splitlines() if l.startswith('kex=')])"
```

Run it from the same runtime and container image the service uses: a laptop's Node isn't the production one. A TLS-intercepting proxy in between (corporate or CI) will report its own key exchange, not the app's.

## SSH

OpenSSH 10.0+ uses `mlkem768x25519-sha256` by default, and 9.0+ `sntrup761x25519-sha512`. Upgrade both ends, and remove `KexAlgorithms` lines that leave the hybrids out. Check with `ssh -v host 2>&1 | grep 'kex: algorithm'`.

Host and user keys (RSA, ECDSA, Ed25519) are signatures: there is no post-quantum key type in OpenSSH yet. Keep them rotated; nothing more to do until there is.

Libraries (paramiko, golang.org/x/crypto/ssh, JSch, russh, SSH.NET) each need checking separately for hybrid key-exchange support.

## Certificates and private PKI

- **Public web certificates:** browsers accept no post-quantum certificates yet. Chrome plans Merkle Tree Certificates instead (2027). Nothing to do but keep certificate lifetimes short and automation in place.
- **Private PKI** (mTLS between services, device identity, internal CAs): you control both ends, so you can move. ML-DSA in X.509 is RFC 9881, supported by OpenSSL 3.5+, Go 1.27+, Bouncy Castle and pyca/cryptography 49+. Start with a new ML-DSA root and intermediate alongside the old ones, issue to services that can verify ML-DSA, and keep the classical chain until every relying party is updated. Roots outlive everything else: an ML-DSA-87 or SLH-DSA root is a reasonable choice for one meant to last.
- **Long-lived certificates** the scan finds (valid into the 2030s) with RSA or EC keys are P2: they will need replacing during their lifetime.
- **Private keys committed to the repository** are a problem today: rotate them, remove them from history, and move them to a secret store.

## Key management (KMS, HSM, secret managers)

- **Envelope encryption** with a symmetric KMS key (AES-256) is fine. Data keys wrapped with RSA or ECDH keys are P1.
- **Asymmetric KMS keys** (`RSA_*`, `ECC_*` key specs) are findings like any other. AWS KMS and Google Cloud KMS have added post-quantum signing keys; check your provider's current key specs and regions before planning around them.
- **HSMs:** ask the vendor for ML-KEM and ML-DSA firmware support and its FIPS 140-3 validation status. HSM firmware upgrades are slow: plan them early.
- **Certificate and key inventories** in Terraform (`tls_private_key`, `aws_kms_key`, `google_kms_crypto_key`, cert-manager `Certificate`) show up in the scan: change the algorithm there, not by hand.

## IPsec and VPNs

A VPN tunnel is key exchange like TLS: traffic recorded today can be decrypted later, so a tunnel carrying sensitive data is P1.

- **IKEv2 (IPsec):** RFC 9370 lets IKEv2 run additional key exchanges after the classical one, and ML-KEM is one of them. strongSwan 6.0 and later support it: add `-ke1_mlkem768` to a proposal, for example `proposals = aes256-sha256-x25519-ke1_mlkem768`, and the same in `esp_proposals` for the child SAs' rekeying. Both peers must support it, so roll it out with a proposal list that still accepts the classical one, then remove that once every peer has moved.
- **Libreswan and other IKE daemons:** check the version's documentation for ML-KEM; don't assume.
- **Cloud VPN gateways** (AWS Site-to-Site, Azure VPN Gateway, Google Cloud VPN) are configured with classical Diffie-Hellman group numbers. Ask the provider for ML-KEM support and its date; until then, record the tunnel as blocked with a mitigation (below).
- **WireGuard** uses Curve25519 and has no standard post-quantum mode. Its optional `PresharedKey` mixes a symmetric secret into every handshake, which protects recorded traffic as long as the pre-shared keys are distributed safely (not over the same tunnel). Never print the keys: the scanner reports where they are, not what they are.
- **IKE authentication** (certificates or raw keys) is a signature: P2, and it moves with your PKI.

Check what was actually negotiated, not just the config: `swanctl --list-sas` shows the key exchange methods in use.

## Systems that can't be upgraded yet

For each one, record why, who owns it, when that changes, and what reduces the exposure meanwhile:

- **Isolate it:** put it on a network segment that only reaches what it must, and carry its traffic over a link that is post-quantum (a hybrid TLS or IKEv2 tunnel, or a TLS-terminating proxy that speaks hybrid to the outside).
- **Shorten what it protects:** shorter certificate and key lifetimes, less data kept, less sensitive data sent through it.
- **Watch for classical key exchange:** where traffic can be observed, log the TLS groups and IKE methods negotiated, and alert on new classical-only connections.
- **Plan its replacement:** if it can never be upgraded, its replacement date is the fix.

Put each in the report's "Blocked on others" table with its mitigation.

## Things outside the repository

Ask, or check if you have access:

- What terminates TLS for each public endpoint (CDN, load balancer, gateway), and is hybrid key exchange on, to clients and to the origin?
- Which third-party APIs does the service call, and do they negotiate the hybrid (use the client check above from the service)?
- Which VPNs and site-to-site tunnels carry sensitive traffic? IPsec/IKEv2 has RFC 9370 for hybrid key exchange; WireGuard has no standard post-quantum mode, only an optional pre-shared key.
- Where are backups encrypted, and with what?
